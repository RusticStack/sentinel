mod reopen;

use std::{
    fs::{File, OpenOptions},
    io::{Seek, SeekFrom, Write},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};

use sentinel_core::{AttemptId, JobId, RunId, UnixMillis};
use sentinel_protocol::{
    binary,
    logs::{FRAME_HEADER_BYTES, Frame, Record},
};

use super::{
    LogStore, MAX_HOLES,
    holes::{add_hole, fill_hole, in_hole, merge_holes},
    index::{Entry, INDEX_ENTRY_BYTES, KIND_CHECKPOINT, KIND_SEAL},
    segments::seg_path,
    sidecars::{
        HOLES_FORMAT, HOLES_MAGIC, end_marker, put_sidecar, write_end_marker, write_first_hole,
    },
};
use crate::{Error, Result, objects::sync_dir};

const SEGMENT_BYTES: u64 = 4 << 20;
const INDEX_EVERY: u32 = 64;
const MAX_MARKER_GAPS: usize = 1024;

/// Two descriptors each. An attempt whose end never comes (a lost worker, a lapsed lease) would hold its writer for
/// the life of the process; one that was closed is reopened from disk by the next frame.
pub const MAX_OPEN_WRITERS: usize = 1024;
const MAX_PROVEN: usize = 4 * MAX_OPEN_WRITERS;
pub const WRITER_IDLE: Duration = Duration::from_secs(600);

struct Open {
    dir: PathBuf,
    seg: u32,
    file: Option<File>,
    seg_len: u64,
    /// How much of the segment a sync has proven to be on the disk.
    synced_len: u64,
    index: File,
    index_len: u64,
    last_seq: u64,
    holes: Vec<(u64, u64)>,
    holes_dirty: bool,
    first_hole: Option<u64>,
    len: u64,
    lines: u64,
    step: u32,
    since_index: u32,
    seg_checkpointed: bool,
    ended: Option<u64>,
    /// A frame did not fit the byte cap: nothing more is stored, so the tail is one gap and not a gap per long line.
    full: bool,
    scratch: Vec<u8>,
    dirty: bool,
}

/// Each attempt has its own lock, so one log's `fdatasync` never delays another's frame. The map's lock only finds it.
pub(super) struct Slot {
    open: Mutex<Option<Open>>,
    touched: AtomicU64,
    /// Whether the end of the log is stored, and then the last sequence, for those who must not wait for the lock:
    /// a flush holds it. The sequence is stored first and says nothing while the end is unknown.
    end: AtomicU8,
    last_seq: AtomicU64,
}

impl Slot {
    fn publish(&self, open: Option<&Open>) {
        let end = match open {
            None => END_UNKNOWN,
            Some(w) => {
                self.last_seq.store(w.last_seq, Ordering::Release);
                if w.ended.is_some() {
                    END_STORED
                } else {
                    END_MISSING
                }
            }
        };
        self.end.store(end, Ordering::Release);
    }
}

/// The log is not open, or was given up in the middle of a write: the file says.
const END_UNKNOWN: u8 = 0;
const END_MISSING: u8 = 1;
const END_STORED: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Appended {
    Stored {
        through: u64,
    },
    Duplicate {
        through: u64,
    },
    /// Past the byte cap, below the disk floor or beyond what the gap list can say: the frame is gone, and its
    /// sequence is part of a gap the log declares.
    Dropped {
        through: u64,
    },
}

impl LogStore {
    pub fn open_writers(&self) -> usize {
        self.open.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    pub fn close_idle(&self, idle: Duration) -> usize {
        let cutoff = self.now_ms().saturating_sub(idle.as_millis() as u64);
        let mut map = self.open.lock().unwrap_or_else(|p| p.into_inner());
        let before = map.len();
        // Only the map holds an idle slot's Arc, so nobody can be inside it or clone it without the map lock.
        map.retain(|attempt, slot| {
            let keep = Arc::strong_count(slot) > 1 || slot.touched.load(Ordering::Relaxed) > cutoff;
            if !keep {
                self.close(*attempt, slot);
            }
            keep
        });
        before - map.len()
    }

    /// Closes the log of a slot that nobody else holds any more.
    fn close(&self, attempt: AttemptId, slot: &Slot) {
        let mut open = slot.open.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(w) = open.take() {
            self.remember(attempt, &w);
        }
    }

    fn remember(&self, attempt: AttemptId, w: &Open) {
        if w.file.is_none() || w.ended.is_some() {
            return;
        }
        let mut proven = self.proven.lock().unwrap_or_else(|p| p.into_inner());
        // Logs that never go on leave their entry behind. Forgetting one costs a copy of a segment.
        if proven.len() >= MAX_PROVEN {
            proven.clear();
        }
        proven.insert(attempt, (w.seg, w.synced_len));
    }

    /// Closes a log that could not be written or synced, without the frames no sync has proven: the kernel reports a
    /// failed write once, and a later sync would succeed although they are not on the disk. The worker sends them again.
    fn give_up(&self, attempt: AttemptId, open: &mut Option<Open>) {
        if let Some(w) = open.take() {
            self.remember(attempt, &w);
            if let Some(file) = &w.file {
                let _ = file.set_len(w.synced_len);
            }
        }
    }

    fn slot(&self, attempt: AttemptId) -> Arc<Slot> {
        let now = self.now_ms();
        let mut map = self.open.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(slot) = map.get(&attempt) {
            slot.touched.store(now, Ordering::Relaxed);
            return Arc::clone(slot);
        }
        if map.len() >= self.max_open {
            let lru = map
                .iter()
                .filter(|(_, s)| Arc::strong_count(s) == 1)
                .min_by_key(|(_, s)| s.touched.load(Ordering::Relaxed))
                .map(|(id, _)| *id);
            if let Some(id) = lru
                && let Some(slot) = map.remove(&id)
            {
                self.close(id, &slot);
            }
        }
        let slot = Arc::new(Slot {
            open: Mutex::new(None),
            touched: AtomicU64::new(now),
            end: AtomicU8::new(END_UNKNOWN),
            last_seq: AtomicU64::new(0),
        });
        map.insert(attempt, Arc::clone(&slot));
        slot
    }

    fn with_writer<T>(
        &self,
        run: RunId,
        job: JobId,
        attempt: AttemptId,
        f: impl FnOnce(&mut Open) -> Result<T>,
    ) -> Result<T> {
        let slot = self.slot(attempt);
        let mut guard = slot.open.lock().unwrap_or_else(|p| p.into_inner());
        if guard.is_none() {
            *guard = Some(self.open_attempt(run, job, attempt)?);
        }
        let result = f(guard.as_mut().expect("opened above"));
        if matches!(result, Err(Error::Io(_))) {
            self.give_up(attempt, &mut guard);
        }
        slot.publish(guard.as_ref());
        result
    }

    /// Waits for no flush. It can read a file: ask before the store's writer transaction, not inside it.
    pub fn has_end(&self, run: RunId, job: JobId, attempt: AttemptId) -> bool {
        let end = self
            .open
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&attempt)
            .map_or(END_UNKNOWN, |slot| slot.end.load(Ordering::Acquire));
        match end {
            END_UNKNOWN => end_marker(&self.attempt_dir(run, job, attempt)).is_some(),
            end => end == END_STORED,
        }
    }

    pub fn forget(&self, attempt: AttemptId) -> bool {
        self.open
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&attempt)
            .is_some()
    }

    pub fn append(
        &self,
        run: RunId,
        job: JobId,
        attempt: AttemptId,
        frame: &Frame,
    ) -> Result<Appended> {
        let appended = self.with_writer(run, job, attempt, |w| self.append_to(w, frame, true))?;
        if matches!(appended, Appended::Stored { .. }) {
            self.changes.nudge();
        }
        Ok(appended)
    }

    /// The frame is not on disk yet: it may be acknowledged only after `sync`.
    pub fn append_deferred(
        &self,
        run: RunId,
        job: JobId,
        attempt: AttemptId,
        frame: &Frame,
    ) -> Result<Appended> {
        let appended = self.with_writer(run, job, attempt, |w| self.append_to(w, frame, false))?;
        if matches!(appended, Appended::Stored { .. }) {
            self.changes.nudge();
        }
        Ok(appended)
    }

    /// Returns the last sequence of the log as it then is on the disk. Frames beyond it were given up since they were
    /// appended, and are not to be acknowledged.
    pub fn sync(&self, attempt: AttemptId) -> Result<u64> {
        let slot = self
            .open
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&attempt)
            .map(Arc::clone)
            .ok_or(Error::Conflict)?;
        let mut guard = slot.open.lock().unwrap_or_else(|p| p.into_inner());
        let Some(w) = guard.as_mut() else {
            return Err(Error::Conflict);
        };
        let result = sync_dirty(w).map(|()| w.last_seq);
        if result.is_err() {
            self.give_up(attempt, &mut guard);
            slot.publish(None);
        }
        result
    }

    fn append_to(&self, w: &mut Open, frame: &Frame, durable: bool) -> Result<Appended> {
        if w.ended.is_some() {
            return Err(Error::Conflict);
        }
        if frame.seq <= w.last_seq && !in_hole(&w.holes, frame.seq) {
            persist_holes(w)?;
            sync_dirty(w)?;
            return Ok(Appended::Duplicate {
                through: w.last_seq,
            });
        }
        let record_len = (FRAME_HEADER_BYTES + frame.bytes.len()) as u64;
        w.full |= w.len + record_len > self.max_bytes;
        if w.full || crowds(w, frame.seq) || self.admission.get().is_some_and(|a| !a.headroom()) {
            if durable {
                sync_dirty(w)?;
            }
            // Not persisted here: until a later frame or the end is stored, a reopen sees the log end before the
            // gap, and whichever comes next declares it again from its own sequence.
            if frame.seq > w.last_seq {
                add_hole(&mut w.holes, w.last_seq + 1, frame.seq);
                w.last_seq = frame.seq;
                w.holes_dirty = true;
            }
            return Ok(Appended::Dropped {
                through: w.last_seq,
            });
        }
        w.scratch.clear();
        sentinel_protocol::logs::encode_frame(
            frame.seq,
            frame.step,
            frame.stream,
            &frame.bytes,
            &mut w.scratch,
        )
        .map_err(|_| Error::InvalidInput("log frame"))?;
        if w.seg_len > 0 && w.seg_len + record_len > SEGMENT_BYTES {
            self.seal(w)?;
        }
        if w.first_hole.is_none() && (frame.seq > w.last_seq + 1 || !w.holes.is_empty()) {
            // Once per log, before the first frame past a hole is written: a filled hole leaves no other trace, so a
            // reader that sees the frames behind it must already find the record. A refused jump leaves it
            // conservative, never wrong.
            let first = w.holes.first().map_or(w.last_seq + 1, |hole| hole.0);
            write_first_hole(&w.dir, first)?;
            w.first_hole = Some(first);
        }
        let first_of_seg = w.file.is_none();
        if first_of_seg {
            w.file = Some(
                OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(false)
                    .open(seg_path(&w.dir, w.seg, false))?,
            );
            // A segment's directory entry must be durable before a frame in it is acknowledged.
            sync_dir(&w.dir)?;
        }
        let file = w.file.as_mut().expect("opened above");
        file.write_all(&w.scratch)?;
        if durable {
            // Covers every deferred frame written before this one too.
            file.sync_data()?;
            w.synced_len = w.seg_len + record_len;
        }
        w.dirty = !durable;
        let step_changed = frame.step != w.step;
        w.seg_len += record_len;
        w.len += record_len;
        w.lines += memchr::memchr_iter(b'\n', &frame.bytes).count() as u64;
        if frame.seq <= w.last_seq {
            // A late frame gets no index entry: every seek relies on entries in sequence order.
            fill_hole(&mut w.holes, frame.seq);
            w.holes_dirty = true;
        } else {
            if frame.seq > w.last_seq + 1 {
                add_hole(&mut w.holes, w.last_seq + 1, frame.seq - 1);
                w.holes_dirty = true;
            }
            w.last_seq = frame.seq;
            w.step = frame.step;
            w.since_index += 1;
            if !w.seg_checkpointed || step_changed || w.since_index >= INDEX_EVERY {
                checkpoint(w);
                w.since_index = 0;
                w.seg_checkpointed = true;
            }
        }
        persist_holes(w)?;
        Ok(Appended::Stored {
            through: w.last_seq,
        })
    }

    fn seal(&self, w: &mut Open) -> Result<()> {
        persist_holes(w)?;
        // The segment reaches the disk before the seal entry that covers it: a durable entry names the frames and
        // lines the log holds through its last one, and a crash between the two must not leave an index claiming
        // a segment whose tail was never written — a reader would trust it, and the worker's resends would read as
        // duplicates nothing can fill.
        w.dirty = true;
        sync_dirty(w)?;
        let mut entry = Vec::with_capacity(INDEX_ENTRY_BYTES);
        seal_entry(w, w.seg, &mut entry);
        index_write(w, &entry)?;
        w.index.sync_data()?;
        w.file = None;
        self.compressor.enqueue(seg_path(&w.dir, w.seg, false));
        w.seg += 1;
        w.seg_len = 0;
        w.synced_len = 0;
        w.since_index = 0;
        w.seg_checkpointed = false;
        Ok(())
    }

    /// Repeating it with the same `last_seq` succeeds, so a worker that missed the answer can send the end again.
    pub fn finish(
        &self,
        run: RunId,
        job: JobId,
        attempt: AttemptId,
        last_seq: u64,
        gaps: &[(u64, u64)],
    ) -> Result<()> {
        let fresh = self.with_writer(run, job, attempt, |w| {
            if let Some(ended) = w.ended {
                return if ended == last_seq {
                    Ok(false)
                } else {
                    Err(Error::Conflict)
                };
            }
            if last_seq < w.last_seq {
                return Err(Error::Conflict);
            }
            let merged = merged_gaps(w, last_seq, gaps);
            w.scratch.clear();
            Record::End {
                last_seq,
                gaps: gaps.to_vec(),
            }
            .encode(&mut w.scratch)
            .map_err(|_| Error::InvalidInput("log end"))?;
            if w.file.is_none() {
                w.file = Some(
                    OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(false)
                        .open(seg_path(&w.dir, w.seg, false))?,
                );
            }
            w.file
                .as_mut()
                .expect("opened above")
                .write_all(&w.scratch)?;
            w.file.as_mut().expect("opened above").sync_data()?;
            self.seal(w)?;
            write_end_marker(&w.dir, last_seq, &merged)?;
            w.ended = Some(last_seq);
            Ok(true)
        })?;
        self.open
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&attempt);
        if fresh {
            self.changes.nudge();
        }
        Ok(())
    }

    /// How far an open log is, and whether it has ended. Waits for no flush: one thread asks this for every event
    /// stream. A frame that is being written may be in the files before it counts here.
    pub fn frontier(&self, attempt: AttemptId) -> Option<(u64, bool)> {
        let map = self.open.lock().unwrap_or_else(|p| p.into_inner());
        let slot = map.get(&attempt)?;
        match slot.end.load(Ordering::Acquire) {
            END_UNKNOWN => None,
            end => Some((slot.last_seq.load(Ordering::Acquire), end == END_STORED)),
        }
    }
}

fn sync_dirty(w: &mut Open) -> Result<()> {
    if w.dirty {
        if let Some(file) = w.file.as_ref() {
            file.sync_data()?;
        }
        w.dirty = false;
        w.synced_len = w.seg_len;
    }
    Ok(())
}

/// Syncs the frames first: a hole that is closed on disk while the frame that closed it is not would have the resend
/// answered as a duplicate, and the loss could never be filled.
fn persist_holes(w: &mut Open) -> Result<()> {
    if !w.holes_dirty {
        return Ok(());
    }
    sync_dirty(w)?;
    let mut bytes = Vec::with_capacity(10 + w.holes.len() * 16);
    bytes.extend_from_slice(HOLES_MAGIC);
    bytes.extend_from_slice(&HOLES_FORMAT.to_le_bytes());
    bytes.extend_from_slice(&(w.holes.len() as u32).to_le_bytes());
    binary::put_ranges(&mut bytes, &w.holes);
    put_sidecar(&w.dir, "holes", &bytes)?;
    w.holes_dirty = false;
    Ok(())
}

fn index_write(w: &mut Open, bytes: &[u8]) -> Result<()> {
    if w.index_len == u64::MAX {
        // Neither written nor cut back: only a reopen, which an I/O error causes, knows where it ends.
        return Err(std::io::Error::other("log index").into());
    }
    match w.index.write_all(bytes) {
        Ok(()) => {
            w.index_len += bytes.len() as u64;
            Ok(())
        }
        Err(e) => {
            if w.index.set_len(w.index_len).is_err()
                || w.index.seek(SeekFrom::Start(w.index_len)).is_err()
            {
                w.index_len = u64::MAX;
            }
            Err(e.into())
        }
    }
}

fn checkpoint(w: &mut Open) {
    let entry = Entry {
        kind: KIND_CHECKPOINT,
        seq: w.last_seq,
        seg: w.seg,
        step: w.step,
        line: w.lines,
        bytes: w.len,
        ms: UnixMillis::now().0,
    };
    let _ = index_write(w, &entry.bytes());
}

fn seal_entry(w: &Open, seg: u32, out: &mut Vec<u8>) {
    let entry = Entry {
        kind: KIND_SEAL,
        seq: w.last_seq,
        seg,
        step: w.step,
        line: w.lines,
        bytes: w.len,
        ms: UnixMillis::now().0,
    };
    out.extend_from_slice(&entry.bytes());
}

/// Whether storing `seq` could take the hole list past what the sidecar can hold. The last entry is kept for the
/// open range that takes the rest of such a log.
fn crowds(w: &Open, seq: u64) -> bool {
    if w.holes.len() + 1 < MAX_HOLES {
        return false;
    }
    w.holes.len() >= MAX_HOLES
        || seq > w.last_seq + 1
        || w.holes.iter().any(|(from, to)| *from < seq && seq < *to)
}

fn merged_gaps(w: &Open, last_seq: u64, declared: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut gaps = w.holes.clone();
    merge_holes(&mut gaps, declared);
    if last_seq > w.last_seq {
        add_hole(&mut gaps, w.last_seq + 1, last_seq);
    }
    // Joining two gaps may call stored frames missing, never the reverse.
    while gaps.len() > MAX_MARKER_GAPS {
        let mut best = 0;
        for i in 1..gaps.len() - 1 {
            if gaps[i + 1].0 - gaps[i].1 < gaps[best + 1].0 - gaps[best].1 {
                best = i;
            }
        }
        gaps[best].1 = gaps[best + 1].1;
        gaps.remove(best + 1);
    }
    gaps
}
