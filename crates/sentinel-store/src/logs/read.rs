use std::{
    collections::VecDeque,
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    path::Path,
};

use sentinel_core::{AttemptId, JobId, RunId};
use sentinel_protocol::logs::{Frame, Record};

use super::{
    LogStore,
    holes::{add_hole, fill_hole, merge_holes},
    index::{
        Entry, INDEX_ENTRY_BYTES, INDEX_FORMAT, INDEX_MAGIC, KIND_CHECKPOINT, KIND_SEAL,
        read_index, seek_start,
    },
    segments::{listed_seg_decoder, segs},
    sidecars::{body, end_marker, read_holes},
};
use crate::{Error, Result};

impl LogStore {
    pub fn tail(
        &self,
        run: RunId,
        job: JobId,
        attempt: AttemptId,
        after: u64,
        limit: usize,
        step: Option<u32>,
    ) -> Result<Tail> {
        read_dir(&self.attempt_dir(run, job, attempt), after, limit, step)
    }

    pub fn tail_page(
        &self,
        run: RunId,
        job: JobId,
        attempt: AttemptId,
        after: u64,
        page: Page,
        step: Option<u32>,
    ) -> Result<Tail> {
        read_page(&self.attempt_dir(run, job, attempt), after, page, step)
    }

    pub fn newest_page(
        &self,
        run: RunId,
        job: JobId,
        attempt: AttemptId,
        page: Page,
        step: Option<u32>,
    ) -> Result<Tail> {
        read_newest(&self.attempt_dir(run, job, attempt), page, step)
    }

    pub fn last_seq(&self, run: RunId, job: JobId, attempt: AttemptId) -> Result<Option<u64>> {
        if let Some((seq, _)) = self.frontier(attempt) {
            return Ok(Some(seq));
        }
        let dir = self.attempt_dir(run, job, attempt);
        if let Some((seq, _)) = end_marker(&dir) {
            return Ok(Some(seq));
        }
        let path = dir.join("index");
        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let len = file.metadata()?.len();
        if len < 6 {
            return Ok(None);
        }
        let mut header = [0u8; 6];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut header)?;
        body(&header, INDEX_MAGIC, INDEX_FORMAT).ok_or(Error::Corrupt("log index"))?;
        let valid_len = len - 6;
        if valid_len < INDEX_ENTRY_BYTES as u64 {
            return Ok(None);
        }
        let end = len - (valid_len % INDEX_ENTRY_BYTES as u64);
        if end < INDEX_ENTRY_BYTES as u64 + 6 {
            return Ok(None);
        }
        file.seek(SeekFrom::Start(end - INDEX_ENTRY_BYTES as u64))?;
        let mut encoded = [0u8; INDEX_ENTRY_BYTES];
        file.read_exact(&mut encoded)?;
        let entry = Entry::decode(&encoded).ok_or(Error::Corrupt("log index"))?;
        // Up to `INDEX_EVERY` frames were stored after the last checkpoint, so it is where to start and not the answer.
        let mut last = entry.seq;
        let start = seek_start(std::slice::from_ref(&entry), entry.seq, false);
        'decode: for (n, compressed) in segs(&dir)?.range(start..) {
            let Some(mut decoder) = listed_seg_decoder(&dir, *n, *compressed)? else {
                break;
            };
            while let Some(record) = decoder.next()? {
                match record {
                    Record::Frame(frame) => last = last.max(frame.seq),
                    Record::End { last_seq, .. } => {
                        last = last.max(last_seq);
                        break 'decode;
                    }
                }
            }
        }
        Ok(Some(last))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tail {
    pub frames: Vec<Frame>,
    /// The 1-based line the first frame starts on, counted as [`seek_line`](super::seek_line) counts: over the stored
    /// frames, in stored order. `None` without a frame, or when the index that says how many lines came before is lost.
    pub first_line: Option<u64>,
    pub complete: bool,
    pub gaps: Vec<(u64, u64)>,
    pub next_after: Option<u64>,
    pub step_done: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Page {
    pub limit: usize,
    pub bytes: u64,
    pub scan: u64,
}

impl Page {
    #[must_use]
    pub const fn frames(limit: usize) -> Page {
        Page {
            limit,
            bytes: u64::MAX,
            scan: u64::MAX,
        }
    }
}

pub const PAGE_BYTES: u64 = 1 << 20;
/// Decoded past `after` for one page: a step filter over a long log answers with `next_after` instead of reading on.
pub const PAGE_SCAN_BYTES: u64 = 16 << 20;

pub fn read_dir(dir: &Path, after: u64, limit: usize, step: Option<u32>) -> Result<Tail> {
    read_page(dir, after, Page::frames(limit), step)
}

pub fn read_page(dir: &Path, after: u64, page: Page, step: Option<u32>) -> Result<Tail> {
    let segs = segs(dir)?;
    let marker = end_marker(dir);
    if segs.is_empty() && marker.is_none() {
        return Err(Error::NotFound);
    }
    let index_bytes = fs::read(dir.join("index")).unwrap_or_default();
    let entries = read_index(&index_bytes).unwrap_or_default();
    let start = seek_start(&entries, after, false);
    let mut tail = Tail {
        frames: Vec::new(),
        first_line: None,
        complete: marker.is_some(),
        gaps: Vec::new(),
        next_after: None,
        step_done: step.is_some_and(|want| step_moved_on(&entries, want)),
    };
    let from_start = start == segs.keys().next().copied().unwrap_or(0);
    // Lines before the frame at hand.
    let mut lines = if from_start {
        Some(0)
    } else {
        entries
            .iter()
            .rfind(|e| e.kind == KIND_SEAL && e.seg.checked_add(1) == Some(start))
            .map(|e| e.line)
    };
    let mut prev_seq = 0u64;
    let mut consumed = after;
    let (mut taken, mut scanned) = (0u64, 0u64);
    'decode: for (n, compressed) in segs.range(start..) {
        let Some(mut decoder) = listed_seg_decoder(dir, *n, *compressed)? else {
            break;
        };
        while let Some(record) = decoder.next()? {
            match record {
                Record::Frame(frame) => {
                    // A read from the middle cannot tell a jump from a hole that was filled earlier: only the marker
                    // or the `holes` file names its gaps.
                    if from_start {
                        if prev_seq > 0 && frame.seq > prev_seq + 1 {
                            add_hole(&mut tail.gaps, prev_seq + 1, frame.seq - 1);
                        } else if frame.seq <= prev_seq {
                            fill_hole(&mut tail.gaps, frame.seq);
                        }
                    }
                    prev_seq = prev_seq.max(frame.seq);
                    if frame.seq <= after {
                        lines = lines.map(|n| n + newlines(&frame));
                        continue;
                    }
                    let len = frame.bytes.len() as u64;
                    let wanted = step.is_none_or(|s| frame.step == s);
                    let full = wanted
                        && (tail.frames.len() >= page.limit
                            || (!tail.frames.is_empty() && taken.saturating_add(len) > page.bytes));
                    if full || (consumed > after && scanned.saturating_add(len) > page.scan) {
                        tail.next_after = Some(consumed);
                        break 'decode;
                    }
                    scanned += len;
                    consumed = consumed.max(frame.seq);
                    if tail.frames.is_empty() {
                        if wanted {
                            tail.first_line = lines.map(|n| n + 1);
                        } else {
                            lines = lines.map(|n| n + newlines(&frame));
                        }
                    }
                    if wanted {
                        taken += len;
                        tail.frames.push(frame);
                    }
                }
                Record::End { last_seq, gaps } => {
                    tail.complete = true;
                    merge_holes(&mut tail.gaps, &gaps);
                    if last_seq > prev_seq {
                        add_hole(&mut tail.gaps, prev_seq + 1, last_seq);
                    }
                    break 'decode;
                }
            }
        }
    }
    match marker {
        Some((_, gaps)) => merge_holes(&mut tail.gaps, &gaps),
        None => merge_holes(&mut tail.gaps, &read_holes(dir)),
    }
    Ok(tail)
}

pub fn read_newest(dir: &Path, page: Page, step: Option<u32>) -> Result<Tail> {
    let segs = segs(dir)?;
    let marker = end_marker(dir);
    if segs.is_empty() && marker.is_none() {
        return Err(Error::NotFound);
    }
    let index_bytes = fs::read(dir.join("index")).unwrap_or_default();
    let entries = read_index(&index_bytes).unwrap_or_default();
    let mut tail = Tail {
        frames: Vec::new(),
        first_line: None,
        complete: marker.is_some(),
        gaps: Vec::new(),
        next_after: None,
        step_done: step.is_some_and(|want| step_moved_on(&entries, want)),
    };
    let mut until = u64::MAX;
    let mut end: Option<&Entry> = entries.last();
    if let Some(want) = step {
        match entries
            .iter()
            .rposition(|e| e.kind == KIND_CHECKPOINT && e.step == want)
        {
            Some(last) => {
                if let Some(next) = entries[last + 1..]
                    .iter()
                    .find(|e| e.kind == KIND_CHECKPOINT && e.step != want)
                {
                    until = next.seq.saturating_sub(1);
                    end = Some(next);
                }
            }
            None if !entries.is_empty() => {
                merge_newest_gaps(dir, marker, &mut tail);
                return Ok(tail);
            }
            None => {}
        }
    }
    let after = match end {
        Some(end) => entries
            .iter()
            .filter(|e| e.seq <= until && e.seq < end.seq)
            .filter(|e| {
                end.seq.saturating_sub(e.seq) >= page.limit as u64
                    || end.bytes.saturating_sub(e.bytes) >= page.bytes
            })
            .map(|e| e.seq)
            .next_back()
            .unwrap_or(0),
        None => 0,
    };
    let start = seek_start(&entries, after, false);
    let mut window: VecDeque<Frame> = VecDeque::new();
    let (mut held, mut scanned, mut consumed) = (0u64, 0u64, after);
    'decode: for (n, compressed) in segs.range(start..) {
        let Some(mut decoder) = listed_seg_decoder(dir, *n, *compressed)? else {
            break;
        };
        while let Some(record) = decoder.next()? {
            match record {
                Record::Frame(frame) => {
                    if frame.seq <= after {
                        continue;
                    }
                    if frame.seq > until {
                        break 'decode;
                    }
                    let len = frame.bytes.len() as u64;
                    if scanned > 0 && scanned.saturating_add(len) > page.scan {
                        tail.next_after = Some(consumed);
                        break 'decode;
                    }
                    scanned += len;
                    consumed = consumed.max(frame.seq);
                    if step.is_some_and(|want| frame.step != want) {
                        continue;
                    }
                    held += len;
                    window.push_back(frame);
                    while window.len() > page.limit.max(1)
                        || (window.len() > 1 && held > page.bytes)
                    {
                        if let Some(old) = window.pop_front() {
                            held -= old.bytes.len() as u64;
                        }
                    }
                }
                Record::End { gaps, .. } => {
                    tail.complete = true;
                    merge_holes(&mut tail.gaps, &gaps);
                    break 'decode;
                }
            }
        }
    }
    tail.frames = window.into();
    merge_newest_gaps(dir, marker, &mut tail);
    Ok(tail)
}

fn merge_newest_gaps(dir: &Path, marker: Option<(u64, Vec<(u64, u64)>)>, tail: &mut Tail) {
    match marker {
        Some((_, gaps)) => merge_holes(&mut tail.gaps, &gaps),
        None => merge_holes(&mut tail.gaps, &read_holes(dir)),
    }
}

pub(super) fn newlines(frame: &Frame) -> u64 {
    memchr::memchr_iter(b'\n', &frame.bytes).count() as u64
}

fn step_moved_on(entries: &[Entry], want: u32) -> bool {
    let last_want = entries
        .iter()
        .filter(|e| e.step == want)
        .map(|e| e.seq)
        .max()
        .unwrap_or(0);
    entries.iter().any(|e| e.step > want && e.seq > last_want)
}
