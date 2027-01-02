//! What a worker says of itself, and when it says it again.

use std::sync::Arc;

use sentinel_protocol::{negotiate::Profile, update::SELF_UPDATE, windows::WINDOWS_IMAGES};

use super::{Executor, Link};
use crate::{Error, Result, session::messages::ClientMessage};

/// How busy the host has been since the last call, as `Availability::load_ns` counts it: busy CPU time per 100 ms.
/// `None` when there is nothing to compare with yet.
pub type LoadSource = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

impl Link {
    pub fn send_profile(&mut self, profile: &Profile) -> Result<()> {
        if let Some(what) = profile.invalid() {
            return Err(Error::Protocol(what));
        }
        self.tx.send(&ClientMessage::Profile(profile.clone()))?;
        self.profile = Some(profile.clone());
        Ok(())
    }

    pub fn set_availability_sent(&mut self, version: u64) {
        self.availability_sent = version;
    }

    pub(super) fn state_windows(&mut self, executor: &dyn Executor) -> Result<()> {
        if self.negotiated.protocol < WINDOWS_IMAGES {
            return Ok(());
        }
        if let Some(image) = executor.windows_image()
            && self.windows.as_ref() != Some(&image)
        {
            self.tx.send(&ClientMessage::WindowsImage(image.clone()))?;
            self.windows = Some(image);
        }
        Ok(())
    }

    pub(super) fn state_update(&mut self, executor: &dyn Executor) -> Result<()> {
        if self.negotiated.protocol < SELF_UPDATE {
            return Ok(());
        }
        if let Some(ended) = executor.update_ended()
            && self.update_ended.as_ref() != Some(&ended)
        {
            self.tx.send(&ClientMessage::UpdateEnded(ended.clone()))?;
            self.update_ended = Some(ended);
        }
        Ok(())
    }

    /// States what changed enough to matter. `asked` for the disk, it states every change of that.
    pub(super) fn refresh_profile(&mut self, executor: &dyn Executor, asked: bool) -> Result<()> {
        let availability = executor
            .availability()
            .filter(|(version, _)| *version != self.availability_sent);
        let Some(sent) = self
            .profile
            .as_ref()
            .map(|p| (p.disk_bytes, p.availability.load_ns))
        else {
            return Ok(());
        };
        let disk = executor
            .disk_room()
            .filter(|room| disk_moved(sent.0, *room) || (asked && sent.0 != *room));
        let load = self
            .load_source
            .as_ref()
            .and_then(|source| source())
            .filter(|load| sent.1.abs_diff(*load) >= LOAD_REFRESH_NS);
        if availability.is_none() && disk.is_none() && load.is_none() {
            return Ok(());
        }
        let Some(mut profile) = self.profile.clone() else {
            return Ok(());
        };
        if let Some((_, availability)) = &availability {
            profile.availability.images = availability.images.clone();
            profile.availability.cache_bytes = availability.cache_bytes;
            profile.availability.missing_images = availability.missing_images.clone();
        }
        if let Some(room) = disk {
            profile.disk_bytes = room;
        }
        if let Some(load) = load {
            profile.availability.load_ns = load;
        }
        if profile.invalid().is_some() {
            return Ok(());
        }
        self.tx.send(&ClientMessage::Profile(profile.clone()))?;
        self.profile = Some(profile);
        if let Some((version, _)) = availability {
            self.availability_sent = version;
        }
        Ok(())
    }

    pub fn set_load_source(&mut self, source: LoadSource) {
        self.load_source = Some(source);
    }
}

/// A measured disk figure is re-sent only when it moved by this much or by a sixteenth, so a busy host's
/// byte-by-byte churn is not a profile message per heartbeat.
const DISK_REFRESH_MIN_BYTES: u64 = 256 << 20;

/// The host's load is re-sent once it moved by half a core, the least that changes where a job should go.
const LOAD_REFRESH_NS: u64 = 50_000_000;

fn disk_moved(sent: u64, now: u64) -> bool {
    sent.abs_diff(now) >= disk_slack(sent)
}

/// How far the disk of a worker that stated `sent` can be from that without another word of it.
pub(crate) fn disk_slack(sent: u64) -> u64 {
    DISK_REFRESH_MIN_BYTES.max(sent / 16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_measured_disk_is_resent_only_when_it_moved_enough() {
        const GIB: u64 = 1 << 30;
        assert!(!disk_moved(100 * GIB, 100 * GIB + (1 << 20)));
        assert!(!disk_moved(100 * GIB, 100 * GIB - 5 * GIB));
        assert!(disk_moved(100 * GIB, 100 * GIB - 7 * GIB));
        assert!(disk_moved(100 * GIB, 100 * GIB + 7 * GIB));
        assert!(!disk_moved(2 * GIB, 2 * GIB - (200 << 20)));
        assert!(disk_moved(2 * GIB, 2 * GIB - (300 << 20)));
        assert!(disk_moved(0, GIB));
    }
}
