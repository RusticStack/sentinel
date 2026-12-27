//! Whether a job failed for want of the network, which it has only on a worker whose owner allows it. The answer is a
//! hint beside the failure and decides nothing.

use sentinel_protocol::{
    logs::Frame,
    summary::{AttemptSummary, StepOutcome},
};

use crate::{error_line, reason::Last};

pub(crate) const WORDS: &str = "This job had no network. To give it one, let it run on a worker that allows it: \
     runs_on: { labels: [egress] }";

/// How resolvers and network stacks say that nothing can be reached, in lower case. A refused connection or a timeout is
/// not among them: a job without network has those with its own services too.
const FORMS: [&str; 13] = [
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

/// The words for the failed step whose log these frames end, or `None` when the network was not what it lacked.
pub(crate) fn of(summary: &AttemptSummary, frames: &[Frame]) -> Option<&'static str> {
    if summary.network != Some(false) {
        return None;
    }
    let failed = summary.steps.iter().find(|record| {
        !matches!(
            record.outcome,
            StepOutcome::Passed | StepOutcome::Skipped | StepOutcome::NotRun
        )
    })?;
    if !matches!(failed.outcome, StepOutcome::Failed { .. }) {
        return None;
    }
    let last = Last::of(frames);
    last.lines
        .iter()
        .any(|line| unreachable(&last.bytes[line.clone()]))
        .then_some(WORDS)
}

fn unreachable(line: &[u8]) -> bool {
    let text = error_line::readable(line).to_ascii_lowercase();
    let text = text.trim();
    // A test that passed may have such words in its name.
    let passed = text.starts_with("ok ")
        || text.starts_with("--- pass")
        || text.starts_with("pass")
        || text.starts_with('\u{2713}')
        || text.ends_with(" ok");
    !passed && FORMS.iter().any(|form| text.contains(form))
}

#[cfg(test)]
mod tests {
    use sentinel_protocol::{logs::Stream, summary::StepRecord};

    use super::*;

    fn asked(network: Option<bool>, outcome: StepOutcome, log: &str) -> Option<&'static str> {
        let summary = AttemptSummary {
            network,
            steps: vec![StepRecord {
                index: 0,
                id: "deps".into(),
                outcome,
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
        of(&summary, &[frame])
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
            assert_eq!(asked(Some(false), FAILED, line), Some(WORDS), "{line}");
        }
    }

    #[test]
    fn nothing_is_said_of_a_job_that_had_the_network_or_failed_otherwise() {
        let line = "curl: (6) Could not resolve host: example.com\n";
        assert_eq!(asked(Some(false), FAILED, line), Some(WORDS));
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

    #[test]
    fn only_the_end_of_a_log_is_read() {
        let mut log = "curl: (6) Could not resolve host: example.com\n".to_owned();
        log.push_str(&"building\n".repeat(19));
        assert_eq!(asked(Some(false), FAILED, &log), Some(WORDS));
        log.push_str("building\n");
        assert_eq!(asked(Some(false), FAILED, &log), None);
        let long = format!("{}could not resolve host", "x".repeat(1 << 20));
        assert_eq!(asked(Some(false), FAILED, &long), None);
    }
}
