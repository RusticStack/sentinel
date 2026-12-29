//! What Podman says of a pull that failed, for its two readers. Whoever may read the run learns what concerns the image the
//! job names. The mirrors, proxies, files and addresses of the machine are its operator's, who reads them in the worker's
//! journal; that in turn does not name the job's image, which may say whose it is.

use std::net::IpAddr;

const ADDRESS: &str = "(address)";
/// Podman's words for the failures of all mirrors, which it puts before that of the registry itself.
const MIRRORS: &str = "(Mirrors also failed: ";
const MIRRORS_END: &str = "]): ";
/// What a registry's error codes read as. A registry adds words of its own behind them.
const CODES: [&str; 8] = [
    "manifest unknown",
    "name unknown",
    "blob unknown",
    "unauthorized",
    "authentication required",
    "requested access to the resource is denied",
    "denied",
    "toomanyrequests",
];
const JOURNAL_CHARS: usize = 4000;

/// The image a job names, as Podman may write it.
struct Image<'a> {
    host: &'a str,
    path: &'a str,
}

impl<'a> Image<'a> {
    fn of(image: &'a str) -> Image<'a> {
        let name = image.split_once('@').map_or(image, |(name, _)| name);
        let (host, path) = match name.split_once('/') {
            Some((host, path)) if host.contains(['.', ':']) || host == "localhost" => (host, path),
            _ => ("docker.io", name),
        };
        Image {
            host,
            path: path.strip_prefix("library/").unwrap_or(path),
        }
    }

    fn is_hub(&self) -> bool {
        self.host == "docker.io"
    }

    fn is_host(&self, host: &str) -> bool {
        host == self.host
            || self
                .host
                .split_once(':')
                .is_some_and(|(name, _)| name == host)
            || self.is_hub()
                && ["registry-1.docker.io", "auth.docker.io", "index.docker.io"].contains(&host)
    }

    /// Whether `word` is this image: with its registry, or as Podman shortens it.
    fn is(&self, word: &str) -> bool {
        let name = word.split_once('@').map_or(word, |(name, _)| name);
        let path = name
            .strip_prefix(self.host)
            .and_then(|rest| rest.strip_prefix('/'));
        let path = match path {
            Some(path) => path,
            None if self.is_hub() => name,
            None => return false,
        };
        path.strip_prefix("library/").unwrap_or(path) == self.path
    }
}

/// For the run's page.
pub(crate) fn for_the_job(stderr: &[u8], image: &str, stored_as: &str) -> String {
    let mut text = said(stderr, image, stored_as);
    if let Some(start) = text.find(MIRRORS) {
        match text[start..].rfind(MIRRORS_END) {
            Some(end) => text.replace_range(start..start + end + MIRRORS_END.len(), ""),
            None => text.truncate(start),
        }
    }
    // The page a server answers with instead of a registry's words.
    if let Some(at) = text.find("StatusCode: ") {
        let code = at + "StatusCode: ".len();
        let digits = text[code..].bytes().take_while(u8::is_ascii_digit).count();
        text.truncate(code + digits);
    }
    // Go names the authorities it tried and the names a certificate has.
    if let Some(at) = text.find(" (possibly because of ") {
        text.truncate(at);
    }
    if let Some(at) = text.find("certificate is valid for ") {
        text.truncate(at + "certificate is valid for ".len());
        text.push_str("other names");
    }
    let image = Image::of(image);
    let mut elsewhere = false;
    let mut text = words(&text, |before, word| {
        let shown = foreign(&image, before, word)?;
        elsewhere |= ["registry", "in"].contains(&before);
        Some(shown)
    });
    // The operator sends this registry's pulls to another one, whose own words may name what it calls the image.
    if elsewhere
        && let Some(end) = CODES
            .iter()
            .filter_map(|code| Some(text.find(&format!(": {code}"))? + 2 + code.len()))
            .min()
    {
        text.truncate(end);
    }
    crate::redact::excerpt(text.as_bytes())
}

/// For the worker's journal.
pub(crate) fn for_the_operator(stderr: &[u8], image: &str, stored_as: &str) -> String {
    let text = said(stderr, image, stored_as);
    let image = Image::of(image);
    let text = words(&text, |before, word| {
        let (scheme, rest) = match word.split_once("://") {
            Some((scheme, rest)) => (format!("{scheme}://"), rest),
            None => (String::new(), word),
        };
        if image.is(rest) {
            return Some(format!("{scheme}(image)"));
        }
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        let private = !image.is_hub() && image.is_host(host);
        let shown = if private { "(registry)" } else { host };
        let path = path.split_once('@').map_or(path, |(path, _)| path);
        if let Some(at) = path.rfind(image.path)
            && (path.len() == at + image.path.len() || !scheme.is_empty())
            && !host.is_empty()
        {
            let prefix = path[..at].trim_end_matches("library/");
            return Some(format!("{scheme}{shown}/{prefix}(image)"));
        }
        (private && (!scheme.is_empty() || ["lookup", "registry"].contains(&before)))
            .then(|| format!("{scheme}{shown}"))
    });
    text.chars().take(JOURNAL_CHARS).collect()
}

/// The error on one line: Podman breaks it between two mirrors, and 4.9 also before the cause.
fn said(stderr: &[u8], image: &str, stored_as: &str) -> String {
    let text = String::from_utf8_lossy(stderr);
    let mut lines = text
        .lines()
        .skip_while(|line| !line.starts_with("Error: "))
        .peekable();
    let text = if lines.peek().is_none() {
        crate::redact::excerpt(stderr)
    } else {
        let lines: Vec<&str> = lines.map(str::trim).filter(|l| !l.is_empty()).collect();
        lines.join(" ")
    };
    let name = |image: &str| image.split_once('@').map(|(name, _)| name.to_owned());
    match (name(stored_as), name(image)) {
        (Some(stored), Some(real)) if stored != real => text.replace(&stored, &real),
        _ => text,
    }
}

/// `text` with the words that `shown` has something else for. It is told the word before, too.
fn words(text: &str, mut shown: impl FnMut(&str, &str) -> Option<String>) -> String {
    const AROUND: &str = "\"'`()[]{}<>,;=";
    let mut out = String::with_capacity(text.len());
    let mut before = "";
    for piece in text.split_inclusive(|c: char| c.is_whitespace() || AROUND.contains(c)) {
        let word = piece.trim_end_matches(|c: char| {
            c.is_whitespace() || AROUND.contains(c) || ":.".contains(c)
        });
        if word.is_empty() {
            out.push_str(piece);
            continue;
        }
        match shown(before, word) {
            Some(shown) => {
                out.push_str(&shown);
                out.push_str(&piece[word.len()..]);
            }
            None => out.push_str(piece),
        }
        before = word;
    }
    out
}

/// What stands for a word that says something about the machine and not about the image.
fn foreign(image: &Image<'_>, before: &str, word: &str) -> Option<String> {
    if word.starts_with("docker-credential-") {
        return Some("(credential helper)".to_owned());
    }
    if let Some((scheme, rest)) = word.split_once("://") {
        if image.is(rest) {
            return None;
        }
        let host = rest.split(['/', '?']).next().unwrap_or_default();
        return Some(if image.is_host(host) {
            format!("{scheme}://{host}")
        } else {
            ADDRESS.to_owned()
        });
    }
    if word.len() > 1 && word.starts_with('/') {
        return Some("(path)".to_owned());
    }
    // A proxy may have a name without a dot, which only its place in the sentence tells from any other word.
    let address = before == "lookup" || is_address(word);
    (address && !image.is(word) && !image.is_host(word)).then(|| ADDRESS.to_owned())
}

fn is_address(word: &str) -> bool {
    if let Some((_, behind)) = word.split_once('@')
        && !behind.starts_with("sha256:")
        && !behind.starts_with("sha512:")
    {
        return true;
    }
    let host = word.split(['/', '@']).next().unwrap_or_default();
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    match host.rsplit_once(':') {
        Some((name, port)) if !name.is_empty() && port.parse::<u16>().is_ok() => true,
        Some(_) => false,
        None => {
            host == "localhost"
                || host.rsplit_once('.').is_some_and(|(name, last)| {
                    !name.is_empty()
                        && last.len() > 1
                        && last.starts_with(|c: char| c.is_ascii_alphabetic())
                })
        }
    }
}

/// The directories of the worker and of its Podman, by whose names a job's error would tell how the machine is set up.
pub(crate) fn without_own_directories(text: String, root: &std::path::Path) -> String {
    let below = |name: &str, dir: &str| {
        std::env::var_os(name).map(|base| std::path::PathBuf::from(base).join(dir))
    };
    let dirs = [
        Some(root.to_owned()),
        below("XDG_DATA_HOME", "containers"),
        below("HOME", ".local/share/containers"),
        below("XDG_RUNTIME_DIR", ""),
    ];
    dirs.iter()
        .flatten()
        .filter_map(|dir| dir.to_str())
        .map(|dir| dir.trim_end_matches('/'))
        .filter(|dir| dir.len() > 1)
        .fold(text, |text, dir| {
            if text.contains(dir) {
                text.replace(dir, "(worker)")
            } else {
                text
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HUB: &str = "docker.io/library/busybox@sha256:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

    /// What Podman 4.9.3, 5.7.0 and 6.1.3 wrote for `podman pull -q` of an image that is not there, by the operator's
    /// configuration: the file names the case after `###`.
    fn recorded() -> Vec<(&'static str, &'static str, &'static str)> {
        include_str!("../tests/recorded/podman-pull-errors.txt")
            .split("### ")
            .skip(1)
            .map(|case| {
                let (head, text) = case.split_once('\n').unwrap();
                let (version, name) = head.split_once(' ').unwrap();
                (version, name, text)
            })
            .collect()
    }

    fn image(case: &str) -> (String, String) {
        let digest = HUB.split_once('@').unwrap().1;
        let image = match case {
            "denied" => format!("docker.io/acme-none/app@{digest}"),
            "unknown-host" => format!("registry.example.invalid/acme/app@{digest}"),
            "ip" => format!("1.1.1.1/acme/app@{digest}"),
            _ => HUB.to_owned(),
        };
        let stored = if case == "opaque-mirror" {
            format!("image.invalid/0011@{digest}")
        } else {
            image.clone()
        };
        (image, stored)
    }

    #[test]
    fn a_failed_pull_tells_the_job_nothing_of_the_operators_network() {
        let cases = recorded();
        assert_eq!(cases.len(), 54);
        for (version, name, text) in cases {
            let (image, stored) = image(name);
            let told = for_the_job(text.as_bytes(), &image, &stored);
            for secret in [
                "corp",
                "127.0.0",
                "mirror",
                "Mirror",
                "5999",
                "5918",
                "3199",
                "3128",
                "squid",
                "/DIR",
                "hub/",
                "remote",
                "vault",
                "image.invalid",
                "html",
            ] {
                assert!(!told.contains(secret), "{version} {name}: {told}");
            }
            assert!(told.starts_with("Error: "), "{version} {name}: {told}");
        }
    }

    #[test]
    fn a_failed_pull_still_tells_the_job_why() {
        for (version, name, text) in recorded() {
            let (image, stored) = image(name);
            let told = for_the_job(text.as_bytes(), &image, &stored);
            let why = match name {
                "two-mirrors" | "plain-missing" | "opaque-mirror" => {
                    "in docker.io/library/busybox: manifest unknown"
                }
                "denied" => {
                    "in docker.io/acme-none/app: requested access to the resource is denied"
                }
                "moved" | "blocked" => "lookup (address) on (address): no such host",
                "http-server" if version == "6.1" => {
                    "http: server gave HTTP response to HTTPS client"
                }
                "http-server" => "tls: first record does not look like a TLS handshake",
                "broken-conf" => "expected value but found '\\n' instead",
                "proxy-refused" => {
                    "proxyconnect tcp: dial tcp (address): connect: connection refused"
                }
                "proxy-unknown" | "mirrored-proxy" => {
                    "proxyconnect tcp: dial tcp: lookup (address) on (address): no such host"
                }
                "proxy-bare" if version == "6.1" => "lookup (address): no such host",
                "proxy-bare" => "lookup (address) on (address): server misbehaving",
                "helper" => {
                    "exec: \"(credential helper)\": executable file not found in $PATH, out: ``"
                }
                "bad-auth" => "invalid character 'o' in literal null (expecting 'u')",
                "no-auth" => "(path): no such file or directory",
                "cert-dir" => "x509: certificate signed by unknown authority",
                "unknown-host" => "lookup registry.example.invalid on (address): no such host",
                "ip" => "StatusCode: 404",
                other => panic!("no expectation for {other}"),
            };
            // That of 6.1 is Fedora's, which asks the C library and is not told which server answered.
            let why = match version {
                "6.1" => why.replace(" on (address)", ""),
                _ => why.to_owned(),
            };
            assert!(told.ends_with(&why), "{version} {name}: {told}");
        }
    }

    #[test]
    fn the_operator_reads_the_whole_error_but_not_whose_image_it_was() {
        for (version, name, text) in recorded() {
            let (image, stored) = image(name);
            let told = for_the_operator(text.as_bytes(), &image, &stored);
            for foreign in ["busybox", "acme", "registry.example", "image.invalid"] {
                assert!(!told.contains(foreign), "{version} {name}: {told}");
            }
            let theirs: &[&str] = match name {
                "two-mirrors" => &[
                    "mirror-one.corp.invalid:5000/hub/path/(image)",
                    "dial tcp 127.0.0.1:5999: connect: connection refused",
                    "manifest unknown",
                ],
                "moved" => &["lookup registry.corp.invalid"],
                "opaque-mirror" => &["lookup mirror-one.corp.invalid", "manifest unknown"],
                "proxy-refused" => &["registry-1.docker.io", "dial tcp 127.0.0.1:3199"],
                "proxy-bare" => &["lookup squid"],
                "helper" => &["docker-credential-corp-vault"],
                "bad-auth" => &["/DIR/bad.json"],
                _ => &[],
            };
            for part in theirs {
                assert!(told.contains(part), "{version} {name}: {part} in {told}");
            }
        }
    }

    #[test]
    fn a_registry_that_stands_in_for_the_named_one_does_not_speak_for_itself() {
        let text = "Error: initializing source docker://busybox@sha256:a1: reading manifest sha256:a1 in registry.corp.invalid/hub-proxy/library/busybox: unauthorized: project corp-hub not found";
        assert_eq!(
            for_the_job(text.as_bytes(), HUB, HUB),
            "Error: initializing source docker://busybox@sha256:a1: reading manifest sha256:a1 in (address): unauthorized"
        );
        let text = "Error: initializing source docker://registry.test/acme/app@sha256:a1: reading manifest sha256:a1 in registry.test/acme/app: denied: the plan of acme has ended";
        assert!(
            for_the_job(text.as_bytes(), "registry.test/acme/app@sha256:a1", "")
                .ends_with("in registry.test/acme/app: denied: the plan of acme has ended")
        );
    }

    #[test]
    fn a_directory_of_the_worker_is_not_named() {
        let root = std::path::Path::new("/srv/ci/worker");
        assert_eq!(
            without_own_directories(
                "container start: Error: statfs /srv/ci/worker/workspaces/x: no such file".into(),
                root
            ),
            "container start: Error: statfs (worker)/workspaces/x: no such file"
        );
        assert_eq!(
            without_own_directories("open /etc/app.toml: denied".into(), root),
            "open /etc/app.toml: denied"
        );
    }
}
