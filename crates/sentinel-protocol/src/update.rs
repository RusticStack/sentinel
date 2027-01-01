//! What the parts of an update say to each other: which version, what was asked for, and how it went.

use std::{cmp::Ordering, fmt, str::FromStr};

use serde::{Deserialize, Serialize};

use crate::negotiate::ProtocolVersion;

/// The first version of the link in which a controller tells a worker to update itself.
pub const SELF_UPDATE: ProtocolVersion = ProtocolVersion(5);

/// The unit that waits for a request, by product. The controller and the worker take its presence for their machine's
/// readiness to update them.
pub const SERVER_UNIT: &str = "sentinel-update.path";
pub const WORKER_UNIT: &str = "sentinel-worker-update.path";

pub const MAX_VERSION_BYTES: usize = 64;
/// A request is one line.
pub const MAX_REQUEST_BYTES: usize = 128;
/// A status holds the end of what the installer said.
pub const MAX_STATUS_BYTES: usize = 16 << 10;
pub const MAX_MESSAGE_BYTES: usize = 4 << 10;

/// The version of a release: three numbers, and for a candidate what follows the dash. Ordered as semantic versions are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    numbers: [u32; 3],
    /// Empty for a release.
    candidate: String,
}

impl Version {
    /// Whether it is offered only to those who try releases out. A build between two releases, `-dev`, is none.
    pub fn is_candidate(&self) -> bool {
        !self.candidate.is_empty() && self.candidate != "dev"
    }

    pub fn is_release(&self) -> bool {
        self.candidate.is_empty()
    }

    /// The version in what a worker says of its software: `sentinel 1.2.3`.
    pub fn of_software(label: &str) -> Option<Version> {
        label.rsplit_once(' ')?.1.parse().ok()
    }
}

impl FromStr for Version {
    type Err = &'static str;

    /// What `scripts/release/set-version.sh` takes. The text becomes part of addresses and file names, so nothing else
    /// does.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const WRONG: &str = "a version looks like 1.2.3 or 1.3.0-rc.1";
        if text.len() > MAX_VERSION_BYTES {
            return Err(WRONG);
        }
        let (numbers, candidate) = match text.split_once('-') {
            Some((_, "")) => return Err(WRONG),
            Some((numbers, candidate)) => (numbers, candidate),
            None => (text, ""),
        };
        let mut parts = numbers.split('.');
        let mut number = || {
            let part = parts.next().filter(|p| {
                !p.is_empty()
                    && p.bytes().all(|b| b.is_ascii_digit())
                    && (*p == "0" || !p.starts_with('0'))
            })?;
            part.parse::<u32>().ok()
        };
        let numbers = [
            number().ok_or(WRONG)?,
            number().ok_or(WRONG)?,
            number().ok_or(WRONG)?,
        ];
        let named =
            |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric());
        if parts.next().is_some() || !(candidate.is_empty() || candidate.split('.').all(named)) {
            return Err(WRONG);
        }
        Ok(Version {
            numbers,
            candidate: candidate.to_owned(),
        })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [major, minor, patch] = self.numbers;
        write!(f, "{major}.{minor}.{patch}")?;
        if !self.candidate.is_empty() {
            write!(f, "-{}", self.candidate)?;
        }
        Ok(())
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.numbers.cmp(&other.numbers).then_with(|| {
            match (self.candidate.is_empty(), other.candidate.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => parts(&self.candidate).cmp(parts(&other.candidate)),
            }
        })
    }
}

/// Numbers come before words, and a longer list after the one it begins with.
fn parts(candidate: &str) -> impl Iterator<Item = (bool, u64, &str)> {
    candidate.split('.').map(|part| match part.parse::<u64>() {
        Ok(number) if part.bytes().all(|b| b.is_ascii_digit()) => (false, number, ""),
        _ => (true, 0, part),
    })
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Serialize for Version {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Version {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// What a service without rights asks of root: a version, and a number by which it knows the answer. There is no more to
/// say, so a service that somebody took over cannot say more either.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub number: u64,
    pub version: Version,
    /// A person wants it, so a version that this machine went back from before is tried again.
    pub again: bool,
}

impl fmt::Display for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let again = if self.again { " again" } else { "" };
        writeln!(f, "{} {}{again}", self.number, self.version)
    }
}

impl Request {
    pub fn parse(bytes: &[u8]) -> Option<Request> {
        let text = str::from_utf8(bytes).ok()?;
        let (number, version) = text.strip_suffix('\n').unwrap_or(text).split_once(' ')?;
        let (version, again) = match version.strip_suffix(" again") {
            Some(version) => (version, true),
            None => (version, false),
        };
        Some(Request {
            number: number.parse().ok()?,
            version: version.parse().ok()?,
            again,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// The manifest and its signature.
    Checking,
    Downloading,
    /// The new release's installer has taken over.
    Installing,
    Done,
    /// Nothing was changed.
    Refused,
    /// The new release did not come up, and the one before runs again. Nobody tries it again unasked.
    Failed,
}

impl Phase {
    pub fn is_over(self) -> bool {
        matches!(self, Phase::Done | Phase::Refused | Phase::Failed)
    }
}

/// How the last update went, as root writes it down for the service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// The request it answers; none for an update somebody started on the machine.
    pub request: Option<u64>,
    pub version: Version,
    pub phase: Phase,
    pub started_ms: i64,
    pub at_ms: i64,
    /// Why it ended, or the last lines of the installer.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    /// A version somebody went back from by hand, or that was taken back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avoid: Option<Version>,
}

impl Status {
    pub fn parse(bytes: &[u8]) -> Option<Status> {
        if bytes.len() > MAX_STATUS_BYTES {
            return None;
        }
        let mut status: Status = serde_json::from_slice(bytes).ok()?;
        status.message = shortened(&status.message);
        Some(status)
    }
}

/// The end of a message, within its bound and without control characters.
pub fn shortened(message: &str) -> String {
    let from = message.len().saturating_sub(MAX_MESSAGE_BYTES);
    message[message.ceil_char_boundary(from)..]
        .chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .collect::<String>()
        .trim()
        .to_owned()
}

/// A worker's update that ended without the new release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ended {
    /// Of the request it was told.
    pub number: u64,
    pub reason: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(text: &str) -> Version {
        text.parse().unwrap()
    }

    #[test]
    fn versions_are_ordered_as_semantic_versions() {
        let rising = [
            "0.1.0",
            "0.2.0-alpha",
            "0.2.0-alpha.1",
            "0.2.0-dev",
            "0.2.0-rc.2",
            "0.2.0-rc.10",
            "0.2.0",
            "0.2.1",
            "0.10.0",
            "1.0.0",
        ];
        for pair in rising.windows(2) {
            assert!(version(pair[0]) < version(pair[1]), "{pair:?}");
            assert_eq!(version(pair[0]).to_string(), pair[0]);
        }
        // One word with the number in it, as in rc1, is compared as text.
        assert!(version("1.0.0-rc1") < version("1.0.0-rc2"));
        assert!(version("1.0.0-rc.1").is_candidate());
        assert!(!version("1.0.0-dev").is_candidate() && !version("1.0.0-dev").is_release());
        assert!(version("1.0.0").is_release());
    }

    #[test]
    fn nothing_but_a_version_is_one() {
        for text in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "v1.2.3",
            "1.2.3-",
            "1.2.3-a..b",
            "1.2.3-a/b",
            "1.2.3+1",
            "01.2.3",
            "1.2.3\n",
            " 1.2.3",
            "1.2.-3",
            "../1.2.3",
            "99999999999.0.0",
            "1.2.3-rc_1",
            "latest",
        ] {
            assert!(text.parse::<Version>().is_err(), "{text:?}");
        }
        assert!(
            format!("1.2.3-{}", "a".repeat(MAX_VERSION_BYTES))
                .parse::<Version>()
                .is_err()
        );
        assert_eq!(
            Version::of_software("sentinel 0.3.0"),
            Some(version("0.3.0"))
        );
        assert_eq!(Version::of_software("0.3.0"), None);
    }

    #[test]
    fn a_request_is_a_number_and_a_version_and_nothing_else() {
        for (again, text) in [(false, "7 1.2.3\n"), (true, "7 1.2.3 again\n")] {
            let request = Request {
                number: 7,
                version: version("1.2.3"),
                again,
            };
            assert_eq!(request.to_string(), text);
            assert_eq!(Request::parse(text.as_bytes()), Some(request));
        }
        for bytes in [
            &b""[..],
            b"7",
            b"7 ",
            b"7 1.2.3 x",
            b"7 1.2.3 again again",
            b"7 again",
            b"7 1.2.3\n\n",
            b"-1 1.2.3",
            b"7 https://example.com",
            b"7 1.2.3\0",
            b"\xff 1.2.3",
        ] {
            assert_eq!(Request::parse(bytes), None, "{bytes:?}");
        }
    }

    #[test]
    fn a_status_is_bounded_and_survives_a_field_from_later() {
        let text = r#"{"request":7,"version":"1.2.3","phase":"failed","started_ms":1,"at_ms":2,"message":"a\u001b[31mb","avoid":"1.2.3","later":true}"#;
        let status = Status::parse(text.as_bytes()).unwrap();
        assert_eq!((status.phase, &*status.message), (Phase::Failed, "a[31mb"));
        assert_eq!(status.avoid, Some(version("1.2.3")));
        assert!(Status::parse(&vec![b' '; MAX_STATUS_BYTES + 1]).is_none());
        let long = "ä".repeat(MAX_MESSAGE_BYTES);
        assert!(shortened(&long).len() <= MAX_MESSAGE_BYTES);
    }
}
