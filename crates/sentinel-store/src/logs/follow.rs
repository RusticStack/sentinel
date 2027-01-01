use std::path::Path;

use sentinel_core::{AttemptId, JobId, RunId};
use sentinel_protocol::logs::{Frame, Record};

use super::{
    LogStore,
    index::{KIND_SEAL, usable_index},
    read::newlines,
    segments::{seg_decoder_at, seg_path, segs},
    sidecars::end_marker,
};
use crate::{Error, Result};

impl LogStore {
    /// Where a follower that already has the frames up to `after` starts; `NotFound` until the log holds anything.
    pub fn position(
        &self,
        run: RunId,
        job: JobId,
        attempt: AttemptId,
        after: u64,
    ) -> Result<Position> {
        position(&self.attempt_dir(run, job, attempt), after)
    }

    /// What was stored since `at`, up to `bytes` of payload (one frame at least), leaving `at` behind it.
    pub fn follow(
        &self,
        run: RunId,
        job: JobId,
        attempt: AttemptId,
        at: &mut Position,
        bytes: u64,
    ) -> Result<Followed> {
        follow(&self.attempt_dir(run, job, attempt), at, bytes)
    }
}

/// How far a follower has read one attempt's log, in stored order. Everything it needs to go on is here, so a follower
/// with nothing to read holds no file and no buffer.
#[derive(Clone, Copy, Debug)]
pub struct Position {
    /// Frames up to this sequence were the reader's before it began.
    after: u64,
    seg: u32,
    /// Bytes of whole records of `seg` already read, uncompressed.
    offset: u64,
    /// The highest sequence passed.
    seen: u64,
    lines: u64,
}

impl Position {
    /// The sequence a later follower continues after.
    pub fn seen(&self) -> u64 {
        self.seen.max(self.after)
    }
}

#[derive(Debug)]
pub struct Followed {
    pub frames: Vec<Frame>,
    /// Sequences the frames pass over: missing, unless a later read brings them.
    pub gaps: Vec<(u64, u64)>,
    /// The 1-based line the first frame starts on, counted over the stored frames in stored order.
    pub first_line: u64,
    /// More is stored than this read took.
    pub more: bool,
    /// The log has ended and all of it was read: every gap it was left with.
    pub ended: Option<Vec<(u64, u64)>>,
}

/// The start of a read after frame `after`; `NotFound` until the log holds anything.
fn position(dir: &Path, after: u64) -> Result<Position> {
    let first = segs(dir)?.keys().next().copied();
    if first.is_none() && end_marker(dir).is_none() {
        return Err(Error::NotFound);
    }
    let sealed = usable_index(dir)
        .into_iter()
        .rfind(|e| e.kind == KIND_SEAL && e.seq <= after);
    Ok(match sealed {
        Some(e) => Position {
            after,
            seg: e.seg.saturating_add(1),
            offset: 0,
            seen: e.seq,
            lines: e.line,
        },
        None => Position {
            after,
            seg: first.unwrap_or(0),
            offset: 0,
            seen: 0,
            lines: 0,
        },
    })
}

/// Reads on from `at` until `bytes` of payload are taken or nothing more is stored, and moves `at` past what it
/// returns.
fn follow(dir: &Path, at: &mut Position, bytes: u64) -> Result<Followed> {
    let mut out = Followed {
        frames: Vec::new(),
        gaps: Vec::new(),
        first_line: at.lines + 1,
        more: false,
        ended: None,
    };
    let mut taken = 0u64;
    loop {
        // Both looked at before the segment is read: whatever was written before them is then in this read.
        let marker = end_marker(dir);
        let next = at.seg.saturating_add(1);
        let sealed = [false, true]
            .into_iter()
            .any(|compressed| seg_path(dir, next, compressed).exists());
        if let Some(mut decoder) = seg_decoder_at(dir, at.seg, at.offset)? {
            let start = at.offset;
            while let Some(record) = decoder.next()? {
                if let Record::Frame(frame) = record {
                    let lines = newlines(&frame);
                    if frame.seq > at.after {
                        let len = frame.bytes.len() as u64;
                        if !out.frames.is_empty() && taken + len > bytes {
                            out.more = true;
                            return Ok(out);
                        }
                        let expected = at.seen() + 1;
                        if frame.seq > expected {
                            out.gaps.push((expected, frame.seq - 1));
                        }
                        if out.frames.is_empty() {
                            out.first_line = at.lines + 1;
                        }
                        taken += len;
                        at.seen = at.seen.max(frame.seq);
                        out.frames.push(frame);
                    } else {
                        at.seen = at.seen.max(frame.seq);
                    }
                    at.lines += lines;
                }
                at.offset = start + decoder.complete;
            }
        }
        if sealed {
            at.seg = next;
            at.offset = 0;
        } else {
            out.ended = marker.map(|(_, gaps)| gaps);
            return Ok(out);
        }
    }
}
