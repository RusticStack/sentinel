use std::{fs, path::Path};

use sentinel_core::{AttemptId, JobId, RunId, hex};
use sentinel_protocol::logs::{Frame, Record};

use super::{
    LogStore,
    index::{read_index, seek_start},
    segments::{listed_seg_decoder, segs},
    sidecars::end_marker,
};
use crate::{Error, Result};

impl LogStore {
    pub fn search(
        &self,
        run: RunId,
        job: JobId,
        attempt: AttemptId,
        query: SearchQuery<'_>,
    ) -> Result<Search> {
        let mut scanner = Scanner::new(query)?;
        search_dir(&self.attempt_dir(run, job, attempt), &mut scanner)
    }
}

pub const SEARCH_SCAN_BYTES: u64 = 4 << 20;
pub const MATCH_TEXT_BYTES: usize = 512;
pub const MAX_NEEDLE: usize = 256;
const LEAD: usize = MATCH_TEXT_BYTES / 4;
const LOOK_BEHIND: usize = MAX_NEEDLE - 1;

const CARRY_FORMAT: u8 = 1;
const CARRY_OPEN: u8 = 1;
const CARRY_REPORTED: u8 = 2;
const CARRY_STREAM_BYTES: usize = 1 + 4 + 1;
const CARRY_MAX_BYTES: usize = 1 + 8 + 2 + 2 * (CARRY_STREAM_BYTES + LOOK_BEHIND);
pub const MAX_CARRY_TEXT: usize = 2 * CARRY_MAX_BYTES;

#[derive(Clone, Copy, Debug)]
pub struct SearchQuery<'a> {
    pub needle: &'a [u8],
    pub after: u64,
    pub limit: usize,
    pub budget: u64,
    pub carry: Option<&'a str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Match {
    pub seq: u64,
    pub step: u32,
    pub stream: sentinel_protocol::logs::Stream,
    pub text: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Search {
    pub matches: Vec<Match>,
    pub next_after: Option<u64>,
    pub carry: Option<String>,
    pub complete: bool,
    /// Payload bytes of the frames scanned past `after`, what a caller sharing one budget across logs subtracts.
    pub scanned: u64,
}

/// What a search keeps of a stream's unfinished line, so a needle split across frames, segments or requests is found,
/// and its line reported, once. A needle with a newline in it is only found within one frame.
#[derive(Clone, Copy)]
struct Carry {
    open: bool,
    reported: bool,
    step: u32,
    len: usize,
    buf: [u8; LOOK_BEHIND],
}

impl Carry {
    const CLOSED: Carry = Carry {
        open: false,
        reported: false,
        step: 0,
        len: 0,
        buf: [0; LOOK_BEHIND],
    };

    const fn continues(&self, frame: &Frame) -> bool {
        self.open && self.step == frame.step
    }

    fn restart(&mut self, bytes: &[u8], reported: bool, keep: usize) {
        self.open = !bytes.is_empty();
        self.reported = reported;
        self.len = 0;
        self.extend(bytes, keep);
    }

    fn extend(&mut self, bytes: &[u8], keep: usize) {
        if bytes.len() >= keep {
            self.buf[..keep].copy_from_slice(&bytes[bytes.len() - keep..]);
            self.len = keep;
            return;
        }
        let kept = self.len.min(keep - bytes.len());
        self.buf.copy_within(self.len - kept..self.len, 0);
        self.buf[kept..kept + bytes.len()].copy_from_slice(bytes);
        self.len = kept + bytes.len();
    }
}

struct Scanner<'n> {
    finder: memchr::memmem::Finder<'n>,
    needle: usize,
    keep: usize,
    after: u64,
    limit: usize,
    budget: u64,
    scanned: u64,
    seeded: bool,
    started: bool,
    out: Search,
    carry: [Carry; 2],
}

impl<'n> Scanner<'n> {
    fn new(query: SearchQuery<'n>) -> Result<Scanner<'n>> {
        let mut scanner = Scanner {
            finder: memchr::memmem::Finder::new(query.needle),
            needle: query.needle.len(),
            keep: query.needle.len().saturating_sub(1).min(LOOK_BEHIND),
            after: query.after,
            limit: query.limit,
            budget: query.budget,
            scanned: 0,
            seeded: false,
            started: false,
            out: Search::default(),
            carry: [Carry::CLOSED, Carry::CLOSED],
        };
        if let Some(text) = query.carry {
            scanner
                .seed(text.as_bytes())
                .ok_or(Error::InvalidInput("search carry"))?;
            scanner.seeded = true;
        }
        Ok(scanner)
    }

    fn frame(&mut self, frame: &Frame) -> bool {
        if frame.seq <= self.after {
            if !self.seeded && !self.started {
                self.replay(frame);
            }
            return true;
        }
        let len = frame.bytes.len() as u64;
        if self.out.matches.len() >= self.limit
            || (self.started && self.scanned.saturating_add(len) > self.budget)
        {
            self.out.next_after = Some(self.after);
            self.out.carry = Some(self.carry_text());
            return false;
        }
        self.started = true;
        let bytes = &frame.bytes[..];
        let mut from = self.across(frame);
        let mut tail_reported = from > bytes.len();
        while from < bytes.len()
            && let Some(at) = self.finder.find(&bytes[from..])
        {
            let at = from + at;
            let line_start = memchr::memrchr(b'\n', &bytes[..at]).map_or(0, |i| i + 1);
            let line_end = memchr::memchr(b'\n', &bytes[at..]).map_or(bytes.len(), |i| at + i);
            let start = line_start.max(at.saturating_sub(LEAD));
            let end = trim_cr(bytes, start, line_end.min(start + MATCH_TEXT_BYTES));
            self.out.matches.push(Match {
                seq: frame.seq,
                step: frame.step,
                stream: frame.stream,
                text: bytes[start..end].to_vec(),
            });
            tail_reported = line_end == bytes.len();
            from = line_end + 1;
        }
        self.remember(frame, tail_reported);
        self.scanned += len;
        self.after = frame.seq;
        true
    }

    fn finish(&mut self, complete: bool) -> Search {
        let mut out = std::mem::take(&mut self.out);
        out.complete = complete && out.next_after.is_none();
        out.scanned = self.scanned;
        out
    }

    fn across(&mut self, frame: &Frame) -> usize {
        let carry = &self.carry[frame.stream as usize - 1];
        if !carry.continues(frame) {
            return 0;
        }
        let bytes = &frame.bytes[..];
        let first_line = memchr::memchr(b'\n', bytes).unwrap_or(bytes.len());
        if carry.reported {
            return first_line + 1;
        }
        let Some(at) = self.cross(carry, &bytes[..first_line]) else {
            return 0;
        };
        let lead = &carry.buf[at..carry.len];
        let end = trim_cr(bytes, 0, first_line.min(MATCH_TEXT_BYTES - lead.len()));
        let mut text = Vec::with_capacity(lead.len() + end);
        text.extend_from_slice(lead);
        text.extend_from_slice(&bytes[..end]);
        self.out.matches.push(Match {
            seq: frame.seq,
            step: frame.step,
            stream: frame.stream,
            text,
        });
        first_line + 1
    }

    fn cross(&self, carry: &Carry, line: &[u8]) -> Option<usize> {
        let n = self.needle;
        if !(2..=MAX_NEEDLE).contains(&n) || carry.len == 0 || line.is_empty() {
            return None;
        }
        let head = line.len().min(n - 1);
        let mut window = [0u8; 2 * LOOK_BEHIND];
        window[..carry.len].copy_from_slice(&carry.buf[..carry.len]);
        window[carry.len..carry.len + head].copy_from_slice(&line[..head]);
        self.finder.find(&window[..carry.len + head])
    }

    fn replay(&mut self, frame: &Frame) {
        let bytes = &frame.bytes[..];
        let carry = &self.carry[frame.stream as usize - 1];
        let tail_reported = match memchr::memrchr(b'\n', bytes) {
            Some(nl) => self.finder.find(&bytes[nl + 1..]).is_some(),
            None if carry.continues(frame) => {
                carry.reported
                    || self.cross(carry, bytes).is_some()
                    || self.finder.find(bytes).is_some()
            }
            None => self.finder.find(bytes).is_some(),
        };
        self.remember(frame, tail_reported);
    }

    fn remember(&mut self, frame: &Frame, tail_reported: bool) {
        let keep = self.keep;
        let carry = &mut self.carry[frame.stream as usize - 1];
        let bytes = &frame.bytes[..];
        match memchr::memrchr(b'\n', bytes) {
            Some(nl) => carry.restart(&bytes[nl + 1..], tail_reported, keep),
            None if carry.continues(frame) => {
                carry.reported |= tail_reported;
                carry.extend(bytes, keep);
            }
            None => carry.restart(bytes, tail_reported, keep),
        }
        carry.step = frame.step;
    }

    fn carry_text(&self) -> String {
        let mut raw = [0u8; CARRY_MAX_BYTES];
        raw[0] = CARRY_FORMAT;
        raw[1..9].copy_from_slice(&self.after.to_le_bytes());
        raw[9..11].copy_from_slice(&(self.needle.min(usize::from(u16::MAX)) as u16).to_le_bytes());
        let mut at = 11;
        for carry in &self.carry {
            raw[at] = if carry.open { CARRY_OPEN } else { 0 }
                | if carry.reported { CARRY_REPORTED } else { 0 };
            raw[at + 1..at + 5].copy_from_slice(&carry.step.to_le_bytes());
            raw[at + 5] = carry.len as u8;
            at += CARRY_STREAM_BYTES;
            raw[at..at + carry.len].copy_from_slice(&carry.buf[..carry.len]);
            at += carry.len;
        }
        hex::encode(&raw[..at])
    }

    fn seed(&mut self, text: &[u8]) -> Option<()> {
        let mut raw = [0u8; CARRY_MAX_BYTES];
        let raw = raw.get_mut(..text.len() / 2)?;
        hex::decode(text, raw)?;
        let (&format, rest) = raw.split_first()?;
        let (after, rest) = rest.split_first_chunk::<8>()?;
        let (needle, mut rest) = rest.split_first_chunk::<2>()?;
        if format != CARRY_FORMAT
            || u64::from_le_bytes(*after) != self.after
            || usize::from(u16::from_le_bytes(*needle)) != self.needle.min(usize::from(u16::MAX))
        {
            return None;
        }
        for carry in &mut self.carry {
            let (&flags, r) = rest.split_first()?;
            let (step, r) = r.split_first_chunk::<4>()?;
            let (&len, r) = r.split_first()?;
            let len = usize::from(len);
            let open = flags & CARRY_OPEN != 0;
            if flags & !(CARRY_OPEN | CARRY_REPORTED) != 0
                || len > self.keep
                || r.len() < len
                || (!open && (flags != 0 || len != 0))
            {
                return None;
            }
            carry.open = open;
            carry.reported = flags & CARRY_REPORTED != 0;
            carry.step = u32::from_le_bytes(*step);
            carry.len = len;
            carry.buf[..len].copy_from_slice(&r[..len]);
            rest = &r[len..];
        }
        rest.is_empty().then_some(())
    }
}

fn trim_cr(bytes: &[u8], start: usize, end: usize) -> usize {
    if end > start && bytes[end - 1] == b'\r' {
        end - 1
    } else {
        end
    }
}

fn search_dir(dir: &Path, scanner: &mut Scanner<'_>) -> Result<Search> {
    let segs = segs(dir)?;
    let marker = end_marker(dir).is_some();
    if segs.is_empty() && !marker {
        return Err(Error::NotFound);
    }
    let index_bytes = fs::read(dir.join("index")).unwrap_or_default();
    let entries = read_index(&index_bytes).unwrap_or_default();
    let start = seek_start(&entries, scanner.after, !scanner.seeded);
    let mut ended = marker;
    'decode: for (n, compressed) in segs.range(start..) {
        let Some(mut decoder) = listed_seg_decoder(dir, *n, *compressed)? else {
            break;
        };
        while let Some(record) = decoder.next()? {
            match record {
                Record::Frame(frame) => {
                    if !scanner.frame(&frame) {
                        return Ok(scanner.finish(false));
                    }
                }
                Record::End { .. } => {
                    ended = true;
                    break 'decode;
                }
            }
        }
    }
    Ok(scanner.finish(ended))
}
