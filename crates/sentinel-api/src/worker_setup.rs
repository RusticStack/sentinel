//! What the controller gives a machine that becomes a worker: the address to dial, the worker release for its
//! architecture, and the script that starts the installation.
//!
//! The script is the same for everyone and public. It names the controller's web address and the SHA-256 of each
//! worker archive, and no secret; that it does not name the controller's certificate either is deliberate, because
//! the link answers only peers that know it. Every value is checked against a conservative alphabet before it is
//! spliced in as a single-quoted shell word, so a configuration mistake cannot inject shell.

use std::{
    collections::VecDeque,
    fs::File,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Mutex,
};

use sentinel_auth::{release::MAX_SIGNATURE_BYTES, secret::Digest};
use sentinel_core::{TokenId, UnixMillis, hex};
use sentinel_link::address::{Endpoint, Host, canonical, is_private};
use serde::Deserialize;

use crate::evidence::sha256_hex;

const TEMPLATE: &str = include_str!("worker_install.sh");
const BEGIN: &str = "# --- settings begin ---\n";
const END: &str = "# --- settings end ---\n";
const MAX_SUMS_BYTES: u64 = 1 << 20;
const MAX_MANIFEST_BYTES: u64 = 32 << 10;
/// Longest value spliced into the script.
const MAX_VALUE: usize = 512;
const ARCHES: [&str; 2] = ["x86_64", "aarch64"];
pub const SCRIPT_PATH: &str = "/api/v1/worker/install.sh";
/// Enrollments whose secret a machine has shown but not spent yet, remembered for the page that waits.
const MAX_INSTALLING: usize = 64;

/// What the controller's configuration states. [`WorkerSetup::new`] judges it.
#[derive(Clone, Debug)]
pub struct Settings {
    /// The controller's public web address, where a machine redeems its enrollment.
    pub public_url: Option<String>,
    /// Where workers dial the link, if the operator states it.
    pub address: Option<Endpoint>,
    /// Where the link listens.
    pub listen: SocketAddr,
    /// The controller's link certificate.
    pub fingerprint: Digest,
    /// The directory with the worker archives and their `SHA256SUMS`.
    pub releases: PathBuf,
    /// Where machines download the archives instead of from this controller.
    pub mirror: Option<String>,
}

/// Why this controller cannot enroll workers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    PublicUrl,
    Address,
    Releases(String),
}

impl Problem {
    pub fn code(&self) -> &'static str {
        match self {
            Problem::PublicUrl => "public_url",
            Problem::Address => "address",
            Problem::Releases(_) => "releases",
        }
    }

    pub fn message(&self) -> String {
        match self {
            Problem::PublicUrl => {
                "set public_url to the controller's https:// address: a machine sends its enrollment secret there"
                    .into()
            }
            Problem::Address => {
                "the worker link listens on this machine only: set listen to an address workers can reach, such as 0.0.0.0:7443, or [workers] address if a proxy forwards to it"
                    .into()
            }
            Problem::Releases(why) => format!("no worker release to install: {why}"),
        }
    }
}

/// One worker archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Archive {
    pub arch: &'static str,
    pub sha256: String,
    pub url: String,
    pub(crate) path: PathBuf,
}

#[derive(Debug)]
pub struct Script {
    text: String,
    sha256: String,
    url: String,
}

impl Script {
    pub fn text(&self) -> &str {
        &self.text
    }

    /// SHA-256 of the exact bytes of [`text`](Self::text), in lower-case hex.
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    /// The command an administrator pastes on the machine. The script is a file that is checked before it runs. The
    /// secret goes in on standard input, so it is in no URL and no process's arguments. Where `sudo` is missing, on
    /// a root shell, the script runs directly.
    ///
    /// `network` is only written into the command: what jobs may reach is for whoever runs it as root to decide.
    pub fn command(&self, secret: &str, name: Option<&str>, network: Option<JobNetwork>) -> String {
        let name = name.map_or_default(|name| format!(" --name {name}"));
        let network = network.map_or("", |network| match network {
            JobNetwork::None => " --job-network none",
            JobNetwork::Egress => " --job-network egress",
        });
        format!(
            "f=$(mktemp) && curl -fsSL {url} -o \"$f\" \\\n  && echo \"{sha256}  $f\" | sha256sum -c --quiet - \\\n  && $(command -v sudo) sh \"$f\" install{name}{network} --with-packages <<'EOF'\n{secret}\nEOF\n",
            url = self.url,
            sha256 = self.sha256,
        )
    }
}

/// What the jobs of a new worker may reach.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobNetwork {
    None,
    Egress,
}

/// Whether `name` can stand unquoted in the pasted command.
pub fn is_worker_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Debug)]
pub struct WorkerSetup {
    listen: SocketAddr,
    address: Option<Endpoint>,
    fingerprint: String,
    archives: Vec<Archive>,
    script: Option<Script>,
    problems: Vec<Problem>,
    manifest: Option<(String, String)>,
    installing: Mutex<VecDeque<(TokenId, UnixMillis)>>,
}

/// The worker release this controller hands out is its own: the two always match.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// What a worker of that release calls itself.
pub const SOFTWARE: &str = concat!("sentinel ", env!("CARGO_PKG_VERSION"));

impl WorkerSetup {
    pub fn new(settings: Settings) -> WorkerSetup {
        let Settings {
            public_url,
            address,
            listen,
            fingerprint,
            releases,
            mirror,
        } = settings;
        let mut problems = Vec::new();
        let url = public_url
            .as_deref()
            .map(|url| url.trim_end_matches('/'))
            .filter(|url| is_word(url) && carries_a_secret(url));
        if url.is_none() {
            problems.push(Problem::PublicUrl);
        }
        let address = address.or_else(|| dialable(listen, url));
        if address.is_none() && url.is_some() {
            problems.push(Problem::Address);
        }
        let base = mirror.as_deref().map(|url| url.trim_end_matches('/'));
        let archives = match archives(&releases, base, url.unwrap_or_default()) {
            Ok(archives) => archives,
            Err(why) => {
                problems.push(Problem::Releases(why));
                Vec::new()
            }
        };
        let script = url
            .filter(|_| problems.is_empty())
            .map(|url| script(url, &archives));
        WorkerSetup {
            listen,
            address,
            fingerprint: hex::encode(&fingerprint.0),
            archives,
            script,
            problems,
            manifest: signed(&releases),
            installing: Mutex::default(),
        }
    }

    /// The script, once everything an enrollment needs is in place.
    pub fn script(&self) -> Result<&Script, &[Problem]> {
        self.script.as_ref().ok_or(&self.problems)
    }

    pub fn problems(&self) -> &[Problem] {
        &self.problems
    }

    /// Where workers dial the link.
    pub fn address(&self) -> Option<&Endpoint> {
        self.address.as_ref()
    }

    pub fn listen(&self) -> SocketAddr {
        self.listen
    }

    /// Whether only machines on a private network can reach the link.
    pub fn private(&self) -> bool {
        is_private(self.listen.ip())
            || matches!(&self.address, Some(Endpoint { host: Host::Ip(ip), .. }) if is_private(*ip))
    }

    /// The controller's link certificate fingerprint, in lower-case hex.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn archives(&self) -> &[Archive] {
        &self.archives
    }

    /// The manifest this release was published with, and its signature, as they are: a worker checks them itself. Absent in
    /// a build of one's own, and in a release that somebody installed from its package.
    pub fn manifest(&self) -> Option<(&str, &str)> {
        let (text, signature) = self.manifest.as_ref()?;
        Some((text, signature))
    }

    /// Notes that a machine showed the secret of a pending enrollment.
    pub fn note_installing(&self, enrollment: TokenId, expires: UnixMillis) {
        let mut installing = self.installing.lock().unwrap_or_else(|p| p.into_inner());
        if installing.iter().any(|(id, _)| *id == enrollment) {
            return;
        }
        let now = UnixMillis::now();
        installing.retain(|(_, until)| until.0 > now.0);
        if installing.len() == MAX_INSTALLING {
            installing.pop_front();
        }
        installing.push_back((enrollment, expires));
    }

    pub fn installing(&self, enrollment: TokenId) -> bool {
        self.installing
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .any(|(id, _)| *id == enrollment)
    }
}

/// An update puts them into the release, beside the directory with the archives.
fn signed(releases: &Path) -> Option<(String, String)> {
    let read = |name: &str, limit: u64| {
        let mut text = String::new();
        let file = File::open(releases.parent()?.join(name)).ok()?;
        file.take(limit + 1).read_to_string(&mut text).ok()?;
        (text.len() as u64 <= limit).then_some(text)
    };
    Some((
        read("release-manifest.json", MAX_MANIFEST_BYTES)?,
        read("release-manifest.json.sig", MAX_SIGNATURE_BYTES as u64)?,
    ))
}

/// Where workers reach a link that listens on `listen`: an address of its own as it is, and every address under the
/// name the controller is known by.
fn dialable(listen: SocketAddr, url: Option<&str>) -> Option<Endpoint> {
    let ip = canonical(listen.ip());
    let web = url.and_then(|url| url::Url::parse(url).ok());
    let web = web.as_ref().and_then(url::Url::host);
    let local = match &web {
        Some(url::Host::Domain(name)) => *name == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        // Without a web address only the controller's own machine can enroll.
        None => true,
    };
    if ip.is_loopback() && !local {
        return None;
    }
    if !ip.is_unspecified() {
        return Some(listen.into());
    }
    let host = match web? {
        url::Host::Domain(name) => Host::name(name).ok()?,
        url::Host::Ipv4(ip) => Host::Ip(ip.into()),
        url::Host::Ipv6(ip) => Host::Ip(ip.into()),
    };
    Some(Endpoint {
        host,
        port: listen.port(),
    })
}

/// Whether an enrollment secret may be sent to `url`: over HTTPS, or in the clear to this machine itself.
fn carries_a_secret(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|url| match url.scheme() {
        "https" => url.host().is_some(),
        "http" => match url.host() {
            Some(url::Host::Domain(name)) => name == "localhost",
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        },
        _ => false,
    })
}

/// The archives of this version that `SHA256SUMS` lists and the directory holds. The digests are the file's: a
/// machine checks what it downloads against them, so hashing the archives here as well would prove nothing more.
fn archives(dir: &Path, mirror: Option<&str>, url: &str) -> Result<Vec<Archive>, String> {
    let sums = dir.join("SHA256SUMS");
    let mut text = String::new();
    File::open(&sums)
        .and_then(|file| file.take(MAX_SUMS_BYTES).read_to_string(&mut text))
        .map_err(|error| format!("cannot read {}: {error}", sums.display()))?;
    let mut found = Vec::new();
    for arch in ARCHES {
        let name = archive_name(arch);
        let Some(sha256) = text.lines().find_map(|line| {
            let (digest, file) = line.trim().split_once(char::is_whitespace)?;
            (file.trim_start().trim_start_matches('*') == name).then_some(digest)
        }) else {
            continue;
        };
        let path = dir.join(&name);
        if !is_hex64(sha256) || (mirror.is_none() && !path.is_file()) {
            return Err(format!("{} is not as SHA256SUMS lists it", path.display()));
        }
        let url = match mirror {
            Some(base) => format!("{base}/{name}"),
            None => format!("{url}/api/v1/worker/releases/{sha256}"),
        };
        found.push(Archive {
            arch,
            sha256: sha256.to_owned(),
            url,
            path,
        });
    }
    if found.is_empty() {
        return Err(format!(
            "{} lists no worker archive of version {VERSION}",
            sums.display()
        ));
    }
    if found.iter().any(|a| !is_word(&a.url)) {
        return Err("the mirror's URL holds a character a URL here may not".into());
    }
    Ok(found)
}

pub fn archive_name(arch: &str) -> String {
    format!("sentinel-{VERSION}-{arch}-linux-worker.tar.gz")
}

fn script(url: &str, archives: &[Archive]) -> Script {
    let (Some(begin), Some(end)) = (TEMPLATE.find(BEGIN), TEMPLATE.find(END)) else {
        unreachable!("the template is committed with its settings markers");
    };
    let mut text = String::with_capacity(TEMPLATE.len() + 1024);
    text.push_str(&TEMPLATE[..begin + BEGIN.len()]);
    let mut put = |name: &str, value: &str| {
        text.push_str(name);
        text.push_str("='");
        text.push_str(value);
        text.push_str("'\n");
    };
    put("CONTROLLER_URL", url);
    put("VERSION", VERSION);
    for (arch, suffix) in ARCHES.into_iter().zip(["X86_64", "AARCH64"]) {
        let archive = archives.iter().find(|a| a.arch == arch);
        put(
            &format!("ARCHIVE_URL_{suffix}"),
            archive.map_or("", |a| a.url.as_str()),
        );
        put(
            &format!("ARCHIVE_SHA256_{suffix}"),
            archive.map_or("", |a| a.sha256.as_str()),
        );
    }
    text.push_str(&TEMPLATE[end..]);
    Script {
        sha256: sha256_hex(text.as_bytes()),
        url: format!("{url}{SCRIPT_PATH}"),
        text,
    }
}

/// A shell word that is safe inside single quotes, and unquoted in the command shown to the administrator.
fn is_word(value: &str) -> bool {
    value.len() <= MAX_VALUE
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b':' | b'/' | b'.' | b'-' | b'_' | b'[' | b']' | b'%' | b'~' | b'+'
                )
        })
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn releases(arches: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let mut sums = String::from("not a digest  other-file\n");
        for arch in arches {
            std::fs::write(dir.path().join(archive_name(arch)), "archive").unwrap();
            sums.push_str(&format!("{SHA}  {}\n", archive_name(arch)));
        }
        std::fs::write(dir.path().join("SHA256SUMS"), sums).unwrap();
        dir
    }

    fn setup(dir: &Path, url: &str, listen: &str, address: Option<&str>) -> WorkerSetup {
        WorkerSetup::new(Settings {
            public_url: Some(url.into()),
            address: address.map(|a| a.parse().unwrap()),
            listen: listen.parse().unwrap(),
            fingerprint: Digest([0x44; 32]),
            releases: dir.into(),
            mirror: None,
        })
    }

    fn dialed(url: &str, listen: &str, address: Option<&str>) -> Option<String> {
        let dir = releases(&["x86_64"]);
        setup(dir.path(), url, listen, address)
            .address()
            .map(ToString::to_string)
    }

    #[test]
    fn workers_are_sent_to_the_controllers_name_or_to_the_one_address_it_listens_on() {
        let web = "https://ci.example.com";
        let at = |listen, address| dialed(web, listen, address);
        assert_eq!(at("0.0.0.0:7443", None).unwrap(), "ci.example.com:7443");
        assert_eq!(at("[::]:8443", None).unwrap(), "ci.example.com:8443");
        assert_eq!(at("100.64.0.5:7443", None).unwrap(), "100.64.0.5:7443");
        assert_eq!(at("127.0.0.1:7443", None), None);
        assert_eq!(
            at("127.0.0.1:7443", Some("link.example.com:443")).unwrap(),
            "link.example.com:443",
            "a proxy on this machine forwards to it"
        );
        assert_eq!(
            dialed("http://127.0.0.1:7080", "127.0.0.1:7443", None).unwrap(),
            "127.0.0.1:7443"
        );
        assert_eq!(
            dialable("127.0.0.1:7443".parse().unwrap(), None),
            Some("127.0.0.1:7443".parse().unwrap())
        );
    }

    #[test]
    fn a_controller_that_cannot_enroll_says_what_is_missing() {
        let dir = releases(&["x86_64"]);
        let codes = |s: WorkerSetup| s.problems().iter().map(Problem::code).collect::<Vec<_>>();
        let https = "https://ci.example.com";
        assert!(codes(setup(dir.path(), https, "0.0.0.0:7443", None)).is_empty());
        assert_eq!(
            codes(setup(
                dir.path(),
                "http://ci.example.com",
                "0.0.0.0:7443",
                None
            )),
            ["public_url"]
        );
        assert_eq!(
            codes(setup(dir.path(), https, "127.0.0.1:7443", None)),
            ["address"]
        );
        let empty = releases(&[]);
        assert_eq!(
            codes(setup(empty.path(), https, "0.0.0.0:7443", None)),
            ["releases"]
        );
        std::fs::remove_file(dir.path().join(archive_name("x86_64"))).unwrap();
        assert_eq!(
            codes(setup(dir.path(), https, "0.0.0.0:7443", None)),
            ["releases"]
        );
    }

    #[test]
    fn the_script_holds_the_digests_and_not_the_controllers_certificate() {
        let dir = releases(&["x86_64"]);
        let setup = setup(dir.path(), "https://ci.example.com", "0.0.0.0:7443", None);
        let script = setup.script().unwrap();
        let text = script.text();
        assert!(text.contains("CONTROLLER_URL='https://ci.example.com'\n"));
        assert!(text.contains(&format!("ARCHIVE_SHA256_X86_64='{SHA}'\n")));
        assert!(text.contains(&format!(
            "ARCHIVE_URL_X86_64='https://ci.example.com/api/v1/worker/releases/{SHA}'\n"
        )));
        assert!(text.contains("ARCHIVE_URL_AARCH64=''\n"));
        assert!(!text.contains(setup.fingerprint()));
        assert!(!text.contains(sentinel_link::tls::Knock::of(&Digest([0x44; 32])).label()));
        assert_eq!(script.sha256(), sha256_hex(text.as_bytes()));
    }

    #[test]
    fn a_mirror_replaces_the_download_and_needs_no_local_copy() {
        let dir = releases(&["aarch64"]);
        std::fs::remove_file(dir.path().join(archive_name("aarch64"))).unwrap();
        let setup = WorkerSetup::new(Settings {
            public_url: Some("https://ci.example.com".into()),
            address: None,
            listen: "0.0.0.0:7443".parse().unwrap(),
            fingerprint: Digest([0; 32]),
            releases: dir.path().into(),
            mirror: Some("https://mirror.example.com/sentinel/".into()),
        });
        assert_eq!(
            setup.archives()[0].url,
            format!(
                "https://mirror.example.com/sentinel/{}",
                archive_name("aarch64")
            )
        );
        assert!(setup.script().is_ok());
    }

    #[test]
    fn worker_names_stand_unquoted_in_a_command() {
        for name in ["build-1", "a", "rack.2_x"] {
            assert!(is_worker_name(name), "{name}");
        }
        for name in ["", "-x", "a b", "a;b", "$(id)", "a'b", &"x".repeat(65)] {
            assert!(!is_worker_name(name), "{name}");
        }
    }
}
