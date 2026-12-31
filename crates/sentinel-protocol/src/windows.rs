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

impl Licence {
    pub fn kept() -> Self {
        Self::Refused {
            reason: KEPT.into(),
        }
    }

    pub fn is_kept(&self) -> bool {
        matches!(self, Self::Refused { reason } if reason == KEPT)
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
