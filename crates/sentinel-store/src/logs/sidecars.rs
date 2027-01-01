//! The small files beside the segments: `end`, `holes` and `jump`.

use std::{
    fs::{self, File},
    io::Write,
    path::Path,
};

use sentinel_protocol::binary::{self, take};

use super::holes::add_hole;
use crate::{Result, objects::sync_dir};

const END_MAGIC: &[u8; 4] = b"SNLE";
const END_FORMAT: u16 = 1;

pub(super) const HOLES_MAGIC: &[u8; 4] = b"SNLH";
pub(super) const HOLES_FORMAT: u16 = 1;
pub const MAX_HOLES: usize = 4096;

/// The `jump` sidecar: the lowest sequence the log ever lacked when a later one arrived. A filled hole leaves no
/// other trace, and a line number from stored order is only exact below it.
const JUMP_MAGIC: &[u8; 4] = b"SNLJ";
const JUMP_FORMAT: u16 = 1;

/// What follows the header of a sidecar file, `None` when it is not of that kind and format.
pub(super) fn body<'a>(bytes: &'a [u8], magic: &[u8; 4], format: u16) -> Option<&'a [u8]> {
    bytes
        .strip_prefix(magic)?
        .strip_prefix(&format.to_le_bytes())
}

pub(super) fn sweep_tmp(dir: &Path) {
    if let Ok(read) = fs::read_dir(dir) {
        for entry in read.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.ends_with(".tmp"))
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

pub(super) fn end_marker(dir: &Path) -> Option<(u64, Vec<(u64, u64)>)> {
    let bytes = fs::read(dir.join("end")).ok()?;
    let mut rest = body(&bytes, END_MAGIC, END_FORMAT)?;
    let last_seq = u64::from_le_bytes(take(&mut rest)?);
    let count = u32::from_le_bytes(take(&mut rest)?) as usize;
    let gaps = binary::ranges(rest.get(..count.checked_mul(16)?)?).collect();
    Some((last_seq, gaps))
}

/// Writes a sidecar file so that a crash leaves the old one or the new one.
pub(super) fn put_sidecar(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let tmp = dir.join(format!("{name}.tmp"));
    let mut file = File::create(&tmp)?;
    file.write_all(bytes)?;
    file.sync_data()?;
    drop(file);
    fs::rename(&tmp, dir.join(name))?;
    sync_dir(dir)
}

/// What makes a log complete for `has_end`, a follower and a reopen. An end record without it is a finish that was cut
/// short, and the next open writes it.
pub(super) fn write_end_marker(dir: &Path, last_seq: u64, gaps: &[(u64, u64)]) -> Result<()> {
    let mut bytes = Vec::with_capacity(18 + gaps.len() * 16);
    bytes.extend_from_slice(END_MAGIC);
    bytes.extend_from_slice(&END_FORMAT.to_le_bytes());
    bytes.extend_from_slice(&last_seq.to_le_bytes());
    bytes.extend_from_slice(&(gaps.len() as u32).to_le_bytes());
    binary::put_ranges(&mut bytes, gaps);
    put_sidecar(dir, "end", &bytes)
}

pub(super) fn read_holes(dir: &Path) -> Vec<(u64, u64)> {
    let bytes = fs::read(dir.join("holes")).unwrap_or_default();
    let count_and_holes = |mut rest: &[u8]| {
        let count = u32::from_le_bytes(take(&mut rest)?) as usize;
        (count <= MAX_HOLES && rest.len() == count * 16).then(|| binary::ranges(rest).collect())
    };
    let read: Vec<_> = body(&bytes, HOLES_MAGIC, HOLES_FORMAT)
        .and_then(count_and_holes)
        .unwrap_or_default();
    let mut holes = Vec::with_capacity(read.len());
    for (from, to) in read {
        add_hole(&mut holes, from, to);
    }
    holes
}

pub(super) fn write_first_hole(dir: &Path, seq: u64) -> Result<()> {
    let mut bytes = JUMP_MAGIC.to_vec();
    bytes.extend_from_slice(&JUMP_FORMAT.to_le_bytes());
    bytes.extend_from_slice(&seq.to_le_bytes());
    put_sidecar(dir, "jump", &bytes)
}

/// The lowest sequence the log ever lacked, `None` when it never did. A sidecar that exists but cannot be read
/// or decoded says `0`: the log may have healed a hole, so no line past the first is exact.
pub(super) fn read_first_hole(dir: &Path) -> Option<u64> {
    let bytes = match fs::read(dir.join("jump")) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some(0),
    };
    let seq = body(&bytes, JUMP_MAGIC, JUMP_FORMAT).and_then(|rest| rest.try_into().ok());
    Some(seq.map_or(0, u64::from_le_bytes))
}
