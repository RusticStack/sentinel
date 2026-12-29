//! The last warnings and errors of a process, for the people who administer it. In memory and bounded: a start empties
//! it, and the journal has all of it.

use std::{
    collections::VecDeque,
    sync::{Mutex, PoisonError},
};

use crate::UnixMillis;

/// Entries kept; a new one replaces the oldest.
pub const KEPT: usize = 256;
/// Of one entry's text. The rest is cut off.
pub const MAX_TEXT: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub error: bool,
    /// The name that does not change with the wording.
    pub event: String,
    pub text: String,
    pub first: UnixMillis,
    pub last: UnixMillis,
    /// How often exactly this was said while it was kept.
    pub times: u64,
}

#[derive(Debug)]
pub struct ServiceLog {
    started: UnixMillis,
    entries: Mutex<VecDeque<Entry>>,
}

impl ServiceLog {
    #[must_use]
    pub fn new(started: UnixMillis) -> Self {
        Self {
            started,
            entries: Mutex::default(),
        }
    }

    #[must_use]
    pub fn started(&self) -> UnixMillis {
        self.started
    }

    /// What repeats is counted, so that one fault does not push out all others.
    pub fn keep(&self, error: bool, event: &str, text: &str, now: UnixMillis) {
        let short = |text: &str, most: usize| text[..text.floor_char_boundary(most)].to_owned();
        let (event, text) = (short(event, 64), short(text, MAX_TEXT));
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let same = |each: &Entry| each.error == error && each.event == event && each.text == text;
        let again = entries
            .iter()
            .position(same)
            .and_then(|at| entries.remove(at));
        let entry = match again {
            Some(entry) => Entry {
                last: now,
                times: entry.times + 1,
                ..entry
            },
            None => Entry {
                error,
                event,
                text,
                first: now,
                last: now,
                times: 1,
            },
        };
        if entries.len() == KEPT {
            entries.pop_front();
        }
        entries.push_back(entry);
    }

    /// The newest first.
    #[must_use]
    pub fn entries(&self) -> Vec<Entry> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.iter().rev().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_newest_are_kept_and_what_repeats_is_counted() {
        let log = ServiceLog::new(UnixMillis(1));
        log.keep(false, "mail_degraded", "refused", UnixMillis(2));
        for at in 0..KEPT as i64 - 1 {
            log.keep(false, "poll_failed", &at.to_string(), UnixMillis(3 + at));
        }
        log.keep(false, "mail_degraded", "refused", UnixMillis(900));
        log.keep(true, "thread_ended", &"é".repeat(MAX_TEXT), UnixMillis(901));
        let entries = log.entries();
        assert_eq!(entries.len(), KEPT);
        assert!(entries[0].error && entries[0].text.len() <= MAX_TEXT);
        let mail = &entries[1];
        assert_eq!((mail.times, mail.first.0, mail.last.0), (2, 2, 900));
        assert_eq!(entries[KEPT - 1].text, "1", "the oldest made room");
    }
}
