//! What was worked out or fetched lately, kept while there is room for it.

use std::{
    collections::VecDeque,
    sync::{Mutex, MutexGuard},
};

const MAX_ENTRIES: usize = 256;

/// At most 256 entries and `BYTES` of values; the one unused longest goes first.
pub(crate) struct Recent<K, V, const BYTES: usize> {
    /// Newest last, each with its size.
    entries: Mutex<VecDeque<(K, V, usize)>>,
}

impl<K, V, const BYTES: usize> Default for Recent<K, V, BYTES> {
    fn default() -> Self {
        Self {
            entries: Mutex::default(),
        }
    }
}

impl<K: PartialEq, V: Clone, const BYTES: usize> Recent<K, V, BYTES> {
    fn entries(&self) -> MutexGuard<'_, VecDeque<(K, V, usize)>> {
        self.entries.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn held(&self, key: &K) -> Option<V> {
        let mut entries = self.entries();
        let at = entries.iter().position(|(k, ..)| k == key)?;
        let entry = entries.remove(at)?;
        let value = entry.1.clone();
        entries.push_back(entry);
        Some(value)
    }

    pub(crate) fn keep(&self, key: K, value: V, bytes: usize) {
        let mut entries = self.entries();
        entries.retain(|(k, ..)| *k != key);
        entries.push_back((key, value, bytes));
        let mut total: usize = entries.iter().map(|(.., bytes)| bytes).sum();
        while entries.len() > MAX_ENTRIES || total > BYTES {
            let Some((.., oldest)) = entries.pop_front() else {
                break;
            };
            total -= oldest;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_entry_unused_longest_goes_when_the_bound_is_reached() {
        let recent = Recent::<u32, &str, 100>::default();
        recent.keep(1, "a", 40);
        recent.keep(2, "b", 40);
        assert_eq!(recent.held(&1), Some("a"));
        recent.keep(3, "c", 40);
        assert_eq!(recent.held(&2), None);
        assert_eq!(recent.held(&1), Some("a"));
        recent.keep(1, "d", 10);
        assert_eq!(recent.held(&1), Some("d"));
        assert_eq!(recent.held(&3), Some("c"));
        recent.keep(4, "too large for all of it", 101);
        assert!(recent.entries().is_empty());
        for n in 0..1000 {
            recent.keep(n, "", 0);
        }
        assert_eq!(recent.entries().len(), MAX_ENTRIES);
    }
}
