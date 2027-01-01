//! What a worker says of the Windows image its jobs start from.

use serde::{Deserialize, Serialize};

/// From this version on a worker states its image and takes the key that activates it.
pub const WINDOWS_IMAGES: crate::negotiate::ProtocolVersion = crate::negotiate::ProtocolVersion(4);
const MAX_TEXT: usize = 1024;

/// The right to use an image.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Licence {
    /// Microsoft's evaluation, until it ends.
    Trial { ends_ms: i64 },
    /// `channel` is which kind of key it was, in Windows' words.
    Activated { edition: String, channel: String },
    /// Windows was not activated, for this reason.
    Refused { reason: String },
}

/// The reason of a worker that keeps a copy which Microsoft may have activated. Every version shows it, and those that know it
/// let an administrator go on from there without asking about another activation.
const KEPT: &str = "Microsoft may have activated it, and this worker keeps that copy. Activate it again to go on from there: that asks Microsoft for nothing";

/// The codes that Microsoft describes as an error of its own service (<https://support.microsoft.com/help/10738>). They say
/// nothing about the key. A worker tries again after one of them, a few times.
pub const SERVICE_ERRORS: [&str; 6] = [
    "0x87E10BC6",
    "0xC004C012",
    "0xC004C013",
    "0xC004C014",
    "0xC0000272",
    "0xD0000272",
];

impl Licence {
    pub fn kept() -> Self {
        Self::Refused {
            reason: KEPT.into(),
        }
    }

    pub fn is_kept(&self) -> bool {
        matches!(self, Self::Refused { reason } if reason == KEPT)
    }

    /// Whether Microsoft's service had an error when it was asked. The first code is its answer; others may follow from
    /// Windows' logs.
    pub fn is_service_error(&self) -> bool {
        let Self::Refused { reason } = self else {
            return false;
        };
        let code = reason
            .match_indices("0x")
            .filter_map(|(at, _)| reason.get(at..at + 10))
            .find(|code| code[2..].bytes().all(|byte| byte.is_ascii_hexdigit()));
        code.is_some_and(|code| {
            SERVICE_ERRORS
                .iter()
                .any(|known| known.eq_ignore_ascii_case(code))
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Image {
    pub name: String,
    /// Every image has its own, also one that came from another by its activation.
    pub id: String,
    pub licence: Licence,
    /// Why it takes no jobs, if it takes none.
    pub refusal: Option<String>,
    /// It is being activated.
    pub activating: bool,
    /// Why the last activation that was asked for left the image as it was.
    pub failed: Option<String>,
}

impl Image {
    /// Whether a page may show it and a row may hold it.
    pub fn is_sound(&self) -> bool {
        let licence: [&str; 2] = match &self.licence {
            Licence::Trial { .. } => ["", ""],
            Licence::Activated { edition, channel } => [edition, channel],
            Licence::Refused { reason } => [reason, ""],
        };
        [&*self.name, &*self.id]
            .into_iter()
            .chain(licence)
            .chain(self.refusal.as_deref())
            .chain(self.failed.as_deref())
            .all(|text| text.len() <= MAX_TEXT && !text.contains(char::is_control))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "Error: CODE ..." is what `slmgr.vbs` writes.
    #[test]
    fn only_microsoft_s_answer_says_whether_its_service_had_an_error() {
        let service = |reason: &str| {
            Licence::Refused {
                reason: reason.into(),
            }
            .is_service_error()
        };
        assert!(service("Error: 0x87E10BC6"));
        assert!(service(
            "Error: 0x87e10bc6 run 'slui.exe 0x2a 0x87E10BC6' Security-SPP 8198: hr=0xC004C003"
        ));
        for other in [
            "Error: 0xC004C003 The activation server determined the specified product key is blocked. Security-SPP 8198: hr=0x87E10BC6",
            "its activation was cut off before Microsoft was asked",
            "0x",
            "0xé87E10BC6",
        ] {
            assert!(!service(other), "{other}");
        }
        assert!(!Licence::kept().is_service_error());
    }
}
