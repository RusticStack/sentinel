use std::{fs, path::Path};

use sentinel_protocol::binary::take;

use super::sidecars::body;
use crate::{Error, Result};

pub(super) const INDEX_MAGIC: &[u8; 4] = b"SNLI";
pub(super) const INDEX_FORMAT: u16 = 1;
pub(super) const INDEX_ENTRY_BYTES: usize = 41;
pub(super) const KIND_CHECKPOINT: u8 = 1;
/// The entry of a closed segment, written once its bytes are on disk. Checkpoints after the last one are provisional:
/// a reopen drops them and decodes the segments they name again.
pub(super) const KIND_SEAL: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Entry {
    pub(super) kind: u8,
    pub(super) seq: u64,
    pub(super) seg: u32,
    pub(super) step: u32,
    pub(super) line: u64,
    pub(super) bytes: u64,
    pub(super) ms: i64,
}

impl Entry {
    pub(super) fn bytes(&self) -> [u8; INDEX_ENTRY_BYTES] {
        let mut out = [0u8; INDEX_ENTRY_BYTES];
        out[0] = self.kind;
        out[1..9].copy_from_slice(&self.seq.to_le_bytes());
        out[9..13].copy_from_slice(&self.seg.to_le_bytes());
        out[13..17].copy_from_slice(&self.step.to_le_bytes());
        out[17..25].copy_from_slice(&self.line.to_le_bytes());
        out[25..33].copy_from_slice(&self.bytes.to_le_bytes());
        out[33..41].copy_from_slice(&self.ms.to_le_bytes());
        out
    }

    pub(super) fn decode(bytes: &[u8; INDEX_ENTRY_BYTES]) -> Option<Entry> {
        let mut rest = &bytes[..];
        let [kind] = take(&mut rest)?;
        if kind != KIND_CHECKPOINT && kind != KIND_SEAL {
            return None;
        }
        Some(Entry {
            kind,
            seq: u64::from_le_bytes(take(&mut rest)?),
            seg: u32::from_le_bytes(take(&mut rest)?),
            step: u32::from_le_bytes(take(&mut rest)?),
            line: u64::from_le_bytes(take(&mut rest)?),
            bytes: u64::from_le_bytes(take(&mut rest)?),
            ms: i64::from_le_bytes(take(&mut rest)?),
        })
    }
}

pub(super) fn seek_start(entries: &[Entry], after: u64, replay: bool) -> u32 {
    let mut start = 0u32;
    for entry in entries {
        if entry.seq <= after {
            start = if entry.kind == KIND_SEAL && !replay {
                entry.seg.saturating_add(1)
            } else {
                entry.seg
            };
        }
    }
    start
}

pub(super) fn read_index(bytes: &[u8]) -> Result<Vec<Entry>> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let entries = body(bytes, INDEX_MAGIC, INDEX_FORMAT).ok_or(Error::Corrupt("log index"))?;
    let (entries, _) = entries.as_chunks();
    Ok(entries.iter().map_while(Entry::decode).collect())
}

/// The index entries when they are in the order every seek relies on (lines, sequences and segments never
/// decrease); an absent, torn or reordered index reads as empty and the seek falls back to the segments.
pub(super) fn usable_index(dir: &Path) -> Vec<Entry> {
    let bytes = fs::read(dir.join("index")).unwrap_or_default();
    let entries = read_index(&bytes).unwrap_or_default();
    if entries
        .windows(2)
        .all(|w| w[0].line <= w[1].line && w[0].seq <= w[1].seq && w[0].seg <= w[1].seg)
    {
        entries
    } else {
        Vec::new()
    }
}
