//! The configuration files. They hold what a program must know before it has a database: addresses, paths, keys and, on
//! a worker, what its owner allows jobs to do. What an administrator changes while the controller runs is in the
//! database ([`sentinel_store::settings`]).

use std::{
    net::SocketAddr,
    path::{Component, Path, PathBuf},
};

use sentinel::{LogFormat, LogLevel};
use serde::{Deserialize, de::DeserializeOwned};

use super::Error;
use crate::cli::ServiceArgs;

const MAX_BYTES: u64 = 64 << 10;

/// What both roles have.
#[derive(Clone)]
pub struct Common {
    pub data_dir: PathBuf,
    pub log_format: LogFormat,
    pub log_level: LogLevel,
}

impl Common {
    fn new(
        args: &ServiceArgs,
        file: (Option<PathBuf>, Option<LogFormat>, Option<LogLevel>),
        default: &str,
    ) -> Result<Common, Error> {
        let data_dir = args
            .data_dir
            .clone()
            .or(file.0)
            .unwrap_or_else(|| default.into());
        let parts = || data_dir.components();
        if !data_dir.is_absolute()
            || !parts().any(|part| matches!(part, Component::Normal(_)))
            || parts().any(|part| matches!(part, Component::ParentDir))
        {
            return Err(Error::config(
                "data_dir must be an absolute, non-root path without '..' components",
            ));
        }
        match std::fs::metadata(&data_dir) {
            Ok(meta) if !meta.is_dir() => {
                return Err(Error::config("data_dir exists but is not a directory"));
            }
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(Error::config(format!("cannot inspect data_dir: {error}")));
            }
            _ => {}
        }
        Ok(Common {
            data_dir,
            log_format: args.log_format.or(file.1).unwrap_or_default(),
            log_level: args.log_level.or(file.2).unwrap_or_default(),
        })
    }

    pub fn announce_valid(&self, role: &str, rest: &str) {
        sentinel::outln!(
            "{role} configuration valid; data_dir={}; log_format={:?}; log_level={:?}; {rest}",
            self.data_dir.display(),
            self.log_format,
            self.log_level,
        );
    }
}

fn read<T: DeserializeOwned + Default>(path: Option<&Path>) -> Result<T, Error> {
    let Some(path) = path else {
        return Ok(T::default());
    };
    // A device or a pipe could hold the start up for ever.
    let regular = std::fs::metadata(path)
        .map_err(|error| Error::config(format!("cannot inspect configuration file: {error}")))?
        .is_file();
    if !regular {
        return Err(Error::config("configuration must be a regular file"));
    }
    let text = sentinel::bounded::text(path, MAX_BYTES)
        .map_err(|error| Error::config(format!("cannot read configuration file: {error}")))?;
    toml::from_str(&text).map_err(|error| Error::config(complaint(&text, &error)))
}

/// Where the file is wrong and what belongs there. Never what is there: it can be a credential pasted into the wrong
/// place.
fn complaint(text: &str, error: &toml::de::Error) -> String {
    let at = error
        .span()
        .map_or_default(|span| span.start)
        .min(text.len());
    let before = text.get(..at).unwrap_or("");
    let line = before.matches('\n').count() + 1;
    let column = before.chars().rev().take_while(|c| *c != '\n').count() + 1;
    let message = error.message();
    let what = match message.split_once("expected ") {
        Some((_, expected)) if message.starts_with("unknown field") => {
            format!(
                "no such setting here; there is {}",
                expected.trim_start_matches("one of ")
            )
        }
        Some((_, expected)) => format!("expected {expected}"),
        None if message.starts_with("duplicate key") => "the setting is there twice".to_owned(),
        None if message.starts_with("missing field") => message.to_owned(),
        None => "this is not valid TOML".to_owned(),
    };
    format!("configuration file, line {line}, column {column}: {what}")
}

#[cfg(feature = "server")]
pub use server::{ServerConfig, load as server};
#[cfg(feature = "worker")]
pub use worker::{WorkerConfig, load as worker};

#[cfg(feature = "server")]
fn address(text: &str, name: &str, like: &str) -> Result<SocketAddr, Error> {
    text.parse().map_err(|_| {
        Error::config(format!(
            "{name} must be an IP address and port, as in {like}"
        ))
    })
}

#[cfg(feature = "server")]
mod server {
    use sentinel_link::address::Endpoint;

    use super::*;

    const MAX_TRUSTED_PROXIES: usize = 64;

    #[derive(Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ServerFile {
        data_dir: Option<PathBuf>,
        log_format: Option<LogFormat>,
        log_level: Option<LogLevel>,
        listen: Option<String>,
        api_listen: Option<String>,
        public_url: Option<String>,
        trusted_proxies: Option<Vec<String>>,
        workers: Option<Workers>,
        backup: Option<Backup>,
        mail: Option<Mail>,
    }

    /// How machines become workers. Everything has a working default.
    #[derive(Clone, Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Workers {
        /// Where workers dial the link, `host:port`; by default the host of public_url and the port of listen.
        pub address: Option<String>,
        /// The directory with the worker archives and their `SHA256SUMS`; by default `workers` in the installation
        /// this program runs from.
        pub releases: Option<PathBuf>,
        /// The https:// directory machines download the archives from instead of from this controller.
        pub mirror: Option<String>,
    }

    #[derive(Clone, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Backup {
        pub dir: PathBuf,
    }

    #[derive(Clone, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Mail {
        api_key_file: PathBuf,
        from: String,
    }

    pub struct ServerConfig {
        pub common: Common,
        pub listen: SocketAddr,
        pub api_listen: SocketAddr,
        pub public_url: Option<String>,
        pub trusted_proxies: Vec<sentinel_api::TrustedProxy>,
        pub workers: Workers,
        pub backup: Option<Backup>,
        pub mail: Option<(PathBuf, sentinel_mail::Sender)>,
    }

    pub fn load(args: &ServiceArgs) -> Result<ServerConfig, Error> {
        let file: ServerFile = read(args.config.as_deref())?;
        let common = Common::new(
            args,
            (file.data_dir, file.log_format, file.log_level),
            "/var/lib/sentinel",
        )?;
        let listen = file.listen.as_deref().unwrap_or("127.0.0.1:7443");
        let api_listen = file.api_listen.as_deref().unwrap_or("127.0.0.1:7080");
        if let Some(url) = &file.public_url
            && sentinel::client::normalize_server(url).ok().as_ref() != Some(url)
        {
            return Err(Error::config(
                "public_url must be an absolute URL such as https://ci.example.com: lower-case scheme and host, no trailing slash, query or fragment, and http only for a loopback host",
            ));
        }
        let trusted_proxies = match &file.trusted_proxies {
            None => Some(sentinel_api::TrustedProxy::loopback()),
            Some(list) if list.len() > MAX_TRUSTED_PROXIES => None,
            Some(list) => list
                .iter()
                .map(|proxy| sentinel_api::TrustedProxy::parse(proxy))
                .collect(),
        };
        let trusted_proxies = trusted_proxies.ok_or_else(|| {
            Error::config(
                "trusted_proxies must list at most 64 IP addresses or CIDR networks with zero host bits, as in [\"127.0.0.1\", \"10.0.0.0/24\"]",
            )
        })?;
        let workers = file.workers.unwrap_or_default();
        workers.check()?;
        if let Some(backup) = &file.backup {
            backup.check(&common.data_dir)?;
        }
        let mail = file
            .mail
            .map(|mail| mail.check(file.public_url.is_some()))
            .transpose()?;
        Ok(ServerConfig {
            listen: address(listen, "listen", "0.0.0.0:7443")?,
            api_listen: address(api_listen, "api_listen", "127.0.0.1:7080")?,
            public_url: file.public_url,
            trusted_proxies,
            workers,
            backup: file.backup,
            mail,
            common,
        })
    }

    impl Workers {
        fn check(&self) -> Result<(), Error> {
            if let Some(address) = &self.address
                && address.parse::<Endpoint>().is_err()
            {
                return Err(Error::config(
                    "[workers] address must be a host name or IP address and a port, as in ci.example.com:7443",
                ));
            }
            if self.releases.as_ref().is_some_and(|dir| !dir.is_absolute()) {
                return Err(Error::config("[workers] releases must be an absolute path"));
            }
            if self
                .mirror
                .as_ref()
                .is_some_and(|url| !url.starts_with("https://"))
            {
                return Err(Error::config("[workers] mirror must be an https:// URL"));
            }
            Ok(())
        }

        pub fn setup(
            &self,
            public_url: Option<&str>,
            listen: SocketAddr,
            fingerprint: sentinel_auth::secret::Digest,
        ) -> sentinel_api::WorkerSetup {
            let beside = || {
                let program = std::env::current_exe().ok()?;
                Some(program.parent()?.parent()?.join("workers"))
            };
            sentinel_api::WorkerSetup::new(sentinel_api::WorkerSetupSettings {
                public_url: public_url.map(str::to_owned),
                address: self.address.as_ref().and_then(|text| text.parse().ok()),
                listen,
                fingerprint,
                releases: self.releases.clone().or_else(beside).unwrap_or_default(),
                mirror: self.mirror.clone(),
            })
        }
    }

    impl Backup {
        fn check(&self, data_dir: &Path) -> Result<(), Error> {
            if !self.dir.is_absolute() {
                return Err(Error::config("[backup] dir must be an absolute path"));
            }
            if self.dir.starts_with(data_dir) || data_dir.starts_with(&self.dir) {
                return Err(Error::config(
                    "[backup] dir must be outside data_dir (and not contain it): a backup on the disk it protects protects nothing",
                ));
            }
            Ok(())
        }
    }

    impl Mail {
        fn check(self, has_url: bool) -> Result<(PathBuf, sentinel_mail::Sender), Error> {
            if !self.api_key_file.is_absolute() {
                return Err(Error::config(
                    "[mail] api_key_file must be an absolute path",
                ));
            }
            let from = sentinel_mail::Sender::parse(&self.from)
                .map_err(|reason| Error::config(format!("[mail] {reason}")))?;
            if !has_url {
                return Err(Error::config(
                    "[mail] needs public_url: the links in messages are built on it",
                ));
            }
            Ok((self.api_key_file, from))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn parse<T: DeserializeOwned>(text: &str) -> T {
            toml::from_str(text).unwrap()
        }

        #[test]
        fn worker_settings_name_a_place_to_dial_and_absolute_paths() {
            let check = |text: &str| parse::<Workers>(text).check();
            assert!(check("").is_ok());
            assert!(
                check("address = 'ci.example.com:7443'\nreleases = '/srv/workers'\nmirror = 'https://m.example.com'")
                    .is_ok()
            );
            for bad in [
                "address = 'ci.example.com'",
                "releases = 'workers'",
                "mirror = 'http://m.example.com'",
            ] {
                assert!(check(bad).is_err(), "{bad}");
            }
        }

        #[test]
        fn backups_stay_off_the_disk_they_protect() {
            let data = Path::new("/var/lib/sentinel");
            let check = |dir: &str| parse::<Backup>(&format!("dir = '{dir}'")).check(data);
            assert!(check("/mnt/backup").is_ok());
            for bad in ["backup", "/var/lib/sentinel/backups", "/var/lib"] {
                assert!(check(bad).is_err(), "{bad}");
            }
        }

        #[test]
        fn mail_needs_a_key_file_a_sender_and_a_public_url_and_is_refused_without_an_echo() {
            let check = |file: &str, from: &str, url: bool| {
                parse::<Mail>(&format!("api_key_file = '{file}'\nfrom = '{from}'"))
                    .check(url)
                    .map_err(|error| error.message)
            };
            let sender = "Sentinel <ci@example.com>";
            assert!(check("/etc/sentinel/resend-key", sender, true).is_ok());
            for (file, from, url) in [
                ("relative/key", sender, true),
                ("/etc/key", sender, false),
                ("/etc/key", "", true),
                ("/etc/key", "canary", true),
                ("/etc/key", "a@@canary.example", true),
                ("/etc/key", "Evil <canary@example.com", true),
            ] {
                let error = check(file, from, url).expect_err(from);
                assert!(
                    !error.contains("canary") && !error.contains("relative"),
                    "{error}"
                );
            }
        }

        #[test]
        fn a_mistake_is_named_by_its_place_and_what_belongs_there_and_never_echoed() {
            let complain = |text: &str| {
                complaint(text, &toml::from_str::<ServerFile>(text).err().expect(text))
            };
            let unknown = complain("data_dir = '/x'\nresend_api_key = 're_canary'\n");
            assert!(
                unknown.contains("line 2, column 1") && unknown.contains("`api_listen`"),
                "{unknown}"
            );
            let typed = complain("listen = '127.0.0.1:1'\ntrusted_proxies = 're_canary'\n");
            assert!(
                typed.contains("line 2") && typed.contains("sequence"),
                "{typed}"
            );
            let level = complain("log_level = 're_canary'\n");
            assert!(level.contains("`debug`"), "{level}");
            let twice = complain("listen = 're_canary'\nlisten = 're_canary'\n");
            assert!(
                twice.contains("line 2") && twice.contains("twice"),
                "{twice}"
            );
            let broken = complain("listen = 're_canary\n");
            assert!(broken.contains("line 1"), "{broken}");
            for text in [unknown, typed, level, twice, broken] {
                assert!(
                    !text.contains("canary") && !text.contains("resend"),
                    "{text}"
                );
            }
        }
    }
}

#[cfg(feature = "worker")]
mod worker {
    use sentinel_link::address::Endpoint;
    use sentinel_worker::{
        host::Preference,
        microvm::net::{Guard, MAX_PRIVATE, Net},
        podman::Network,
        runner,
    };

    use super::*;

    const EGRESS_LABEL: &str = "egress";
    const MAX_LABELS: usize = 16;

    #[derive(Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WorkerFile {
        data_dir: Option<PathBuf>,
        log_format: Option<LogFormat>,
        log_level: Option<LogLevel>,
        controller: Option<String>,
        controller_fingerprint: Option<String>,
        controller_fingerprint_also: Option<Vec<String>>,
        labels: Option<Vec<String>>,
        job_network: Option<String>,
        job_private_networks: Option<Vec<String>>,
        manual_destinations: Option<Vec<String>>,
        isolation: Option<String>,
        microvm: Option<Microvm>,
        runner: Option<Runner>,
        metrics_listen: Option<String>,
    }

    /// The files a microVM needs.
    #[derive(Clone, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Microvm {
        pub firecracker: PathBuf,
        pub kernel: PathBuf,
        pub windows: Option<WindowsMachines>,
    }

    /// What Windows jobs run in.
    #[derive(Clone, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct WindowsMachines {
        pub cloud_hypervisor: PathBuf,
        pub firmware: PathBuf,
        pub agent: PathBuf,
        /// The name of the image, which was built on this machine.
        pub image: String,
        /// An evaluation of Windows may take jobs.
        #[serde(default)]
        pub trial: bool,
    }

    /// The runners this worker starts.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Runner {
        /// `registry/repository@sha256:<64 hex>`: a tag is another image tomorrow.
        image: String,
        /// `container` (the default) or `microvm`.
        sandbox: Option<String>,
    }

    pub struct WorkerConfig {
        pub common: Common,
        pub controller: Endpoint,
        pub fingerprint: [u8; 32],
        pub also_fingerprints: Vec<[u8; 32]>,
        pub labels: Vec<String>,
        pub job_network: Network,
        pub manual_destinations: Vec<String>,
        pub isolation: Preference,
        pub microvm: Option<Microvm>,
        pub runner: Option<(runner::Image, runner::Sandbox)>,
        pub metrics_listen: Option<SocketAddr>,
    }

    pub fn load(args: &ServiceArgs) -> Result<WorkerConfig, Error> {
        let file: WorkerFile = read(args.config.as_deref())?;
        let common = Common::new(
            args,
            (file.data_dir, file.log_format, file.log_level),
            "/var/lib/sentinel-worker",
        )?;
        let (Some(controller), Some(fingerprint)) = (file.controller, file.controller_fingerprint)
        else {
            return Err(Error::config(
                "this worker is not enrolled: its configuration needs controller and controller_fingerprint, which enrolling writes",
            ));
        };
        let controller = controller.parse().map_err(|_| {
            Error::config(
                "controller must be a host name or IP address and a port, as in ci.example.com:7443",
            )
        })?;
        let fingerprint = parse_hex32(&fingerprint).ok_or_else(|| {
            Error::config(
                "controller_fingerprint must be the 64 lower-case hex characters the controller printed",
            )
        })?;
        let also = file.controller_fingerprint_also.unwrap_or_default();
        let also_fingerprints = also
            .iter()
            .map(|text| parse_hex32(text))
            .collect::<Option<Vec<_>>>()
            .filter(|also| also.len() < sentinel_link::tls::MAX_PINS)
            .ok_or_else(|| {
                Error::config(
                    "controller_fingerprint_also must list at most 3 fingerprints of 64 lower-case hex characters",
                )
            })?;
        let mut labels = file.labels.unwrap_or_default();
        let valid = |label: &String| {
            (1..=128).contains(&label.len()) && !label.chars().any(char::is_control)
        };
        if labels.len() > MAX_LABELS || !labels.iter().all(valid) {
            return Err(Error::config(
                "labels must be at most 16 entries of 1-128 bytes without control characters",
            ));
        }
        // Checked without egress too, but no error then: `sentinel-worker job-network none` leaves the line as it is.
        let named = file.job_private_networks.unwrap_or_default();
        let private: Vec<Net> = named.iter().filter_map(|text| Net::private(text)).collect();
        if private.len() != named.len() || private.len() > MAX_PRIVATE {
            return Err(Error::config(
                "job_private_networks must be at most 16 networks inside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 100.64.0.0/10, each by its first address, as in 10.20.0.0/16",
            ));
        }
        let job_network = match file.job_network.as_deref() {
            None | Some("none") => Network::None,
            Some("egress") => Network::Egress(Guard {
                private: private.into(),
                ..Guard::default()
            }),
            Some(_) => {
                return Err(Error::config("job_network must be \"none\" or \"egress\""));
            }
        };
        // Advertised, so a pipeline that needs the network selects it with `runs_on.labels: [egress]`.
        if job_network.is_egress() && !labels.iter().any(|label| label == EGRESS_LABEL) {
            if labels.len() == MAX_LABELS {
                return Err(Error::config(
                    "job_network = \"egress\" adds the egress label, and labels already holds 16",
                ));
            }
            labels.push(EGRESS_LABEL.to_owned());
        }
        let manual_destinations = file.manual_destinations.unwrap_or_default();
        sentinel_protocol::source::validate_manual_destinations(&manual_destinations)
            .map_err(Error::config)?;
        let isolation = match file.isolation.as_deref() {
            None | Some("auto") => Preference::Auto,
            Some("container") => Preference::Container,
            Some("microvm") => Preference::Microvm,
            Some(_) => {
                return Err(Error::config(
                    "isolation must be \"auto\", \"container\" or \"microvm\"",
                ));
            }
        };
        let runner = file
            .runner
            .map(|runner| runner.check(&job_network, file.microvm.is_some()))
            .transpose()?;
        let metrics_listen = file
            .metrics_listen
            .as_deref()
            .map(|text| {
                text.parse::<SocketAddr>()
                    .ok()
                    .filter(|address| address.ip().is_loopback())
                    .ok_or_else(|| {
                        Error::config(
                            "metrics_listen must be a loopback address and port, as in 127.0.0.1:9464",
                        )
                    })
            })
            .transpose()?;
        Ok(WorkerConfig {
            common,
            controller,
            fingerprint,
            also_fingerprints,
            labels,
            job_network,
            manual_destinations,
            isolation,
            microvm: file.microvm,
            runner,
            metrics_listen,
        })
    }

    impl Runner {
        fn check(
            self,
            network: &Network,
            microvm: bool,
        ) -> Result<(runner::Image, runner::Sandbox), Error> {
            let image = runner::Image::parse(&self.image).ok_or_else(|| {
                Error::config(
                    "runner.image must be pinned by digest, as in ghcr.io/owner/runner@sha256:<64 hex>",
                )
            })?;
            // A runner registers with GitHub and fetches its job from it: without a network it can never come online, and
            // its registration would be spent for nothing.
            if !network.is_egress() {
                return Err(Error::config(
                    "runner mode needs the network: [runner] requires job_network = \"egress\"",
                ));
            }
            let sandbox = match self.sandbox.as_deref() {
                None | Some("container") => runner::Sandbox::Container,
                Some("microvm") if microvm => runner::Sandbox::Microvm,
                Some("microvm") => {
                    return Err(Error::config(
                        "runner.sandbox = \"microvm\" needs the [microvm] section",
                    ));
                }
                Some(_) => {
                    return Err(Error::config(
                        "runner.sandbox must be \"container\" or \"microvm\"",
                    ));
                }
            };
            Ok((image, sandbox))
        }
    }

    fn parse_hex32(text: &str) -> Option<[u8; 32]> {
        let nibble = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        let text = text.as_bytes();
        if text.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (byte, pair) in out.iter_mut().zip(text.as_chunks::<2>().0) {
            *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
        }
        Some(out)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn windows_is_set_up_beside_microvms_and_an_evaluation_only_on_request() {
            let parse = |more: &str| {
                let text = format!(
                    "[microvm]\nfirecracker = '/a/firecracker'\nkernel = '/a/vmlinux'\n{more}"
                );
                toml::from_str::<WorkerFile>(&text).map(|file| file.microvm.unwrap().windows)
            };
            const FILES: &str = "[microvm.windows]\ncloud_hypervisor = '/a/ch'\nfirmware = '/a/CLOUDHV.fd'\nagent = '/a/agent.exe'\nimage = 'server'\n";
            assert!(parse("").unwrap().is_none());
            assert!(!parse(FILES).unwrap().unwrap().trial);
            let trial = parse(&format!("{FILES}trial = true\n"));
            assert!(trial.unwrap().unwrap().trial);
            assert!(parse("[microvm.windows]\nimage = 'server'\n").is_err());
            assert!(parse(&format!("{FILES}product_key = 'x'\n")).is_err());
        }
    }
}
