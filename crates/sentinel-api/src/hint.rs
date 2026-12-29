//! What a person can do about a job that failed for something the sandbox does not give it: the network, which it has
//! only on a worker whose owner allows it, or a system to install packages into. The answer is a hint beside the failure
//! and decides nothing.

use sentinel_protocol::{
    logs::Frame,
    summary::{AttemptSummary, StepRecord},
};

use crate::{error_line, reason::Last};

const NO_NETWORK: &str = "This job had no network. To give it one, let it run on a worker that allows it: \
     runs_on: { labels: [egress] }";

const NO_INSTALL: &str = "This job ran in a container, where root cannot act for other users, so many system packages \
     cannot be installed. Use an image that has what it needs, or let it run in a microVM: \
     runs_on: { isolation: microvm }";

/// How resolvers and network stacks say that nothing can be reached, in lower case. A refused connection or a timeout is
/// not among them: a job without network has those with its own services too.
const UNREACHABLE: [&str; 13] = [
    "could not resolve host",
    "couldn't resolve host",
    "unable to resolve host address",
    "temporary failure in name resolution",
    "temporary failure resolving",
    "name or service not known",
    "failed to lookup address information",
    "getaddrinfo eai_again",
    "getaddrinfo enotfound",
    "network is unreachable",
    "dial tcp: lookup ",
    "wget: bad address ",
    "java.net.unknownhostexception",
];

/// How package managers say, in lower case, that a container kept them from it: apt-get, rpm, and the scripts of a package
/// that adds an account. The others are from workers whose containers have a read-only system.
const NOT_INSTALLED: [&str; 7] = [
    "setgroups (1: operation not permitted)",
    "unpacking of archive failed on file ",
    "failure while writing changes to /etc/",
    "read-only file system",
    "not using locking for read only lock file",
    "/usr is configured to be read-only",
    "enoent: no such file or directory, mkdir '/usr/",
];

/// The words for the failed step whose log these frames end, or `None` when it lacked neither.
pub(crate) fn of(
    summary: &AttemptSummary,
    failed: Option<&StepRecord>,
    frames: &[Frame],
) -> Option<&'static str> {
    failed?.outcome.exit_code()?;
    // A microVM's system can be written.
    let container = summary.guest_image.is_none();
    let offline = summary.network == Some(false);
    if !container && !offline {
        return None;
    }
    let last = Last::of(frames);
    let says = |forms: &[&str]| {
        last.lines
            .iter()
            .any(|line| says_one(&last.bytes[line.clone()], forms))
    };
    if container && says(&NOT_INSTALLED) {
        Some(NO_INSTALL)
    } else if offline && says(&UNREACHABLE) {
        Some(NO_NETWORK)
    } else {
        None
    }
}

fn says_one(line: &[u8], forms: &[&str]) -> bool {
    let text = error_line::readable(line).to_ascii_lowercase();
    let text = text.trim();
    // A test that passed may have such words in its name.
    let passed = text.starts_with("ok ")
        || text.starts_with("--- pass")
        || text.starts_with("pass")
        || text.starts_with('\u{2713}')
        || text.ends_with(" ok");
    !passed && forms.iter().any(|form| text.contains(form))
}

#[cfg(test)]
mod tests {
    use sentinel_protocol::{
        logs::Stream,
        summary::{GuestImageRecord, StepOutcome},
    };

    use super::*;

    fn asked(network: Option<bool>, outcome: StepOutcome, log: &str) -> Option<&'static str> {
        asked_in(false, network, outcome, log)
    }

    fn asked_in(
        microvm: bool,
        network: Option<bool>,
        outcome: StepOutcome,
        log: &str,
    ) -> Option<&'static str> {
        let summary = AttemptSummary {
            guest_image: microvm.then(|| GuestImageRecord {
                digest: "sha256:0".into(),
                rootfs_bytes: 1,
                built: false,
                build_ns: None,
            }),
            network,
            steps: vec![StepRecord {
                index: 0,
                id: "deps".into(),
                outcome,
                allowed: false,
                duration_ns: None,
            }],
            ..AttemptSummary::default()
        };
        let frame = Frame {
            seq: 1,
            step: 0,
            stream: Stream::Stderr,
            bytes: log.as_bytes().to_vec(),
        };
        of(&summary, summary.failed_step(true), &[frame])
    }

    const FAILED: StepOutcome = StepOutcome::Failed { code: 1 };

    #[test]
    fn what_tools_say_without_a_network_is_recognized() {
        for line in [
            "curl: (6) Could not resolve host: example.com",
            "fatal: unable to access 'https://example.com/a.git/': Could not resolve host: example.com",
            "wget: unable to resolve host address 'example.com'",
            "wget: bad address 'example.com'",
            "Temporary failure in name resolution",
            "Err:1 http://deb.example.com stable InRelease  Temporary failure resolving 'deb.example.com'",
            "ping: example.com: Name or service not known",
            "npm error request to https://registry.example.com/a failed, reason: getaddrinfo EAI_AGAIN registry.example.com",
            "Error: getaddrinfo ENOTFOUND example.com",
            "connect: Network is unreachable",
            "go: example.com/a@v1.0.0: Get \"https://example.com/\": dial tcp: lookup example.com on 10.0.0.1:53: no such host",
            "  dns error: failed to lookup address information: Try again",
            "\u{1b}[31mjava.net.UnknownHostException: example.com\u{1b}[0m",
        ] {
            assert_eq!(asked(Some(false), FAILED, line), Some(NO_NETWORK), "{line}");
        }
    }

    #[test]
    fn nothing_is_said_of_a_job_that_had_the_network_or_failed_otherwise() {
        let line = "curl: (6) Could not resolve host: example.com\n";
        assert_eq!(asked(Some(false), FAILED, line), Some(NO_NETWORK));
        assert_eq!(asked(Some(true), FAILED, line), None);
        assert_eq!(asked(None, FAILED, line), None, "not known is not none");
        for outcome in [
            StepOutcome::TimedOut,
            StepOutcome::OutOfMemory,
            StepOutcome::Signaled { signal: 9 },
        ] {
            assert_eq!(asked(Some(false), outcome, line), None);
        }
        for other in [
            "error: assertion failed",
            "connect to 127.0.0.1 port 5432: Connection refused",
            "test client::network is unreachable ... ok",
            "ok 4 - temporary failure in name resolution is retried",
        ] {
            assert_eq!(asked(Some(false), FAILED, other), None, "{other}");
        }
    }

    /// Each line as the tool printed it in a job's container: Debian 13, Ubuntu 24.04, Alpine 3, Fedora 43, UBI 9 and Node.js
    /// 24 images.
    #[test]
    fn a_container_that_cannot_be_installed_into_names_the_ways_out() {
        for line in [
            "E: setgroups 65534 failed - setgroups (1: Operation not permitted)\nE: Method http has died unexpectedly!",
            "E: Method gave invalid 400 URI Failure message: Failed to setgroups - setgroups (1: Operation not permitted)",
            "error: unpacking of archive failed on file /usr/bin/funzip;6b33b23d: cpio: open failed - No such file or directory",
            ">>> [RPM] unpacking of archive failed on file /usr/bin/rg;6b33b250: cpio: open f",
            "groupadd: failure while writing changes to /etc/gshadow",
            "E: List directory /var/lib/apt/lists/partial is missing. - Acquire (30: Read-only file system)",
            "W: Not using locking for read only lock file /var/lib/dpkg/lock\nE: Unable to locate package ripgrep",
            "dpkg: error: unable to access the dpkg database directory /var/lib/dpkg: Read-only file system",
            "ERROR: Unable to open log: Read-only file system",
            "Error: /usr is configured to be read-only. You may be running an image-based or immutable operating system.",
            "Config error: [Errno 30] Read-only file system: '/var/log/dnf.log': '/var/log/dnf.log'",
            "npm error enoent ENOENT: no such file or directory, mkdir '/usr/local/lib/node_modules/cowsay'",
        ] {
            for network in [Some(true), Some(false), None] {
                assert_eq!(asked(network, FAILED, line), Some(NO_INSTALL), "{line}");
            }
        }
        assert_eq!(
            asked(Some(true), FAILED, "E: Unable to locate package ripgrep"),
            None
        );
    }

    #[test]
    fn a_microvm_is_not_called_a_container() {
        let line =
            "touch: /proc/a: Read-only file system\ncurl: (6) Could not resolve host: example.com";
        assert_eq!(asked(Some(false), FAILED, line), Some(NO_INSTALL));
        assert_eq!(asked_in(true, Some(false), FAILED, line), Some(NO_NETWORK));
        assert_eq!(asked_in(true, Some(true), FAILED, line), None);
    }

    #[test]
    fn only_the_end_of_a_log_is_read() {
        let mut log = "curl: (6) Could not resolve host: example.com\n".to_owned();
        log.push_str(&"building\n".repeat(19));
        assert_eq!(asked(Some(false), FAILED, &log), Some(NO_NETWORK));
        log.push_str("building\n");
        assert_eq!(asked(Some(false), FAILED, &log), None);
        let long = format!("{}could not resolve host", "x".repeat(1 << 20));
        assert_eq!(asked(Some(false), FAILED, &long), None);
    }
}
