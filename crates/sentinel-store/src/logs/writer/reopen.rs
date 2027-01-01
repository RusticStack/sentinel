use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

use sentinel_core::{AttemptId, JobId, RunId, UnixMillis};
use sentinel_protocol::logs::{FRAME_HEADER_BYTES, Frame, Record};

use super::{INDEX_EVERY, Open, index_write, merged_gaps, seal_entry};
use crate::{
    Error, Result,
    logs::{
        LogStore,
        holes::{add_hole, fill_hole, merge_holes},
        index::{
            Entry, INDEX_ENTRY_BYTES, INDEX_FORMAT, INDEX_MAGIC, KIND_CHECKPOINT, KIND_SEAL,
            read_index,
        },
        segments::{seg_decoder, seg_path, segs},
        sidecars::{
            body, end_marker, read_first_hole, read_holes, sweep_tmp, write_end_marker,
            write_first_hole,
        },
    },
    objects::sync_dir,
};

impl LogStore {
    pub(super) fn open_attempt(&self, run: RunId, job: JobId, attempt: AttemptId) -> Result<Open> {
        let dir = self.attempt_dir(run, job, attempt);
        {
            let _tree = self.tree.lock().unwrap_or_else(|p| p.into_inner());
            fs::create_dir_all(&dir)?;
        }
        // Every directory entry that leads to the files is synced, or a power cut could take an acknowledged frame
        // with the directory it is in.
        let mut at = dir.as_path();
        while let Some(parent) = at.parent() {
            sync_dir(parent)?;
            if parent == self.dir {
                break;
            }
            at = parent;
        }
        sweep_tmp(&dir);
        let segs = segs(&dir)?;
        for (n, compressed) in &segs {
            if *compressed {
                let plain = seg_path(&dir, *n, false);
                if plain.exists() {
                    let _ = fs::remove_file(plain);
                }
            }
        }
        let proven = self
            .proven
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&attempt);
        let index_path = dir.join("index");
        let ended = end_marker(&dir).map(|m| m.0);
        let mut w = Open {
            dir,
            seg: 0,
            file: None,
            seg_len: 0,
            synced_len: 0,
            index: OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .open(&index_path)?,
            index_len: 0,
            last_seq: 0,
            holes: Vec::new(),
            holes_dirty: false,
            first_hole: None,
            len: 0,
            lines: 0,
            step: 0,
            since_index: 0,
            seg_checkpointed: false,
            ended,
            full: false,
            scratch: Vec::new(),
            dirty: false,
        };
        if w.ended.is_some() {
            sync_dir(&w.dir)?;
            for (n, compressed) in &segs {
                if !compressed {
                    self.compressor.enqueue(seg_path(&w.dir, *n, false));
                }
            }
            return Ok(w);
        }
        let persisted = read_holes(&w.dir);
        w.holes.clone_from(&persisted);
        // A live log from before the sidecar still names its open holes: the lowest one is a sound first hole.
        let recorded = read_first_hole(&w.dir);
        w.first_hole = match (recorded, persisted.first()) {
            (Some(at), Some(&(from, _))) => Some(at.min(from)),
            (Some(at), None) => Some(at),
            (None, Some(&(from, _))) => Some(from),
            (None, None) => None,
        };
        let index_bytes = fs::read(&index_path).unwrap_or_default();
        let valid = body(&index_bytes, INDEX_MAGIC, INDEX_FORMAT).is_some();
        let entries = if valid {
            read_index(&index_bytes)?
        } else {
            Vec::new()
        };
        let mut covered = None;
        let mut keep = 6usize;
        for (at, entry) in entries.iter().enumerate() {
            if entry.kind == KIND_SEAL {
                covered = Some(entry.seg);
                keep = 6 + (at + 1) * INDEX_ENTRY_BYTES;
                w.last_seq = entry.seq;
                w.len = entry.bytes;
                w.lines = entry.line;
                w.step = entry.step;
            }
        }
        if valid {
            w.index.set_len(keep as u64)?;
        } else {
            w.index.set_len(0)?;
            w.index.write_all(INDEX_MAGIC)?;
            w.index.write_all(&INDEX_FORMAT.to_le_bytes())?;
            keep = 6;
        }
        w.index_len = keep as u64;
        w.index.seek(SeekFrom::End(0))?;
        let top = segs.keys().next_back().copied();
        let mut pending = Vec::new();
        let mut queue = Vec::new();
        for (n, compressed) in &segs {
            let (n, compressed) = (*n, *compressed);
            if covered.is_some_and(|c| n <= c) {
                if !compressed {
                    queue.push(seg_path(&w.dir, n, false));
                }
                continue;
            }
            let mut decoder = match seg_decoder(&w.dir, n, compressed) {
                Err(Error::Corrupt(_)) => continue,
                decoder => decoder?,
            };
            let mut advanced = false;
            let mut ended = false;
            // Nothing past the first invalid record can be trusted: it is cut below, and the frames it held become a
            // gap unless the worker sends them again.
            while let Some(record) = decoder.next_sound()? {
                match record {
                    Record::Frame(frame) => {
                        advanced |= fold_frame(&mut w, n, &frame, !advanced, &mut pending);
                    }
                    Record::End { last_seq, gaps } => {
                        w.ended = Some(last_seq);
                        merge_holes(&mut w.holes, &gaps);
                        ended = true;
                    }
                }
            }
            if compressed {
                continue;
            }
            let complete_len = decoder.complete;
            let path = seg_path(&w.dir, n, false);
            // A resend of what is kept here is acknowledged as a duplicate, so it has to be on the disk.
            let file = match proven {
                Some((seg, len)) if seg == n && len <= complete_len => {
                    go_on(&path, len, complete_len)?
                }
                _ => renew(&path, complete_len)?,
            };
            if ended || top != Some(n) {
                seal_entry(&w, n, &mut pending);
                queue.push(path);
            } else {
                w.seg = n;
                w.seg_len = complete_len;
                w.synced_len = complete_len;
                w.seg_checkpointed = advanced;
                w.file = Some(file);
            }
        }
        // A finished log whose `end` file was lost must not come back as a live one: its end record is in the last
        // closed segment.
        if w.ended.is_none()
            && let Some(n) = top
            && covered == Some(n)
        {
            match seg_decoder(&w.dir, n, segs[&n]) {
                Err(Error::Corrupt(_)) => {}
                decoder => {
                    let mut decoder = decoder?;
                    while let Some(record) = decoder.next_sound()? {
                        if let Record::End { last_seq, gaps } = record {
                            w.ended = Some(last_seq);
                            merge_holes(&mut w.holes, &gaps);
                        }
                    }
                }
            }
        }
        w.holes.retain(|(from, _)| *from <= w.last_seq);
        w.holes_dirty = w.holes != persisted;
        if let Some(last) = w.ended {
            write_end_marker(&w.dir, last, &merged_gaps(&w, last, &[]))?;
            w.file = None;
        } else if w.file.is_none() {
            w.seg = top.map_or(0, |n| n + 1);
        }
        // Durable before a seal entry covers the segment that held the jump, or the evidence is lost with it.
        if w.first_hole != recorded
            && let Some(at) = w.first_hole
        {
            write_first_hole(&w.dir, at)?;
        }
        if !pending.is_empty() {
            index_write(&mut w, &pending)?;
            w.index.sync_data()?;
        }
        for path in queue {
            self.compressor.enqueue(path);
        }
        Ok(w)
    }
}

/// Opens a segment whose first `proven` bytes are known to be on the disk, and writes what follows them again, up to
/// `len`. That was never acknowledged, so it may be cut first.
fn go_on(path: &Path, proven: u64, len: u64) -> Result<File> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let mut tail = vec![0; (len - proven) as usize];
    file.seek(SeekFrom::Start(proven))?;
    file.read_exact(&mut tail)?;
    file.set_len(proven)?;
    file.seek(SeekFrom::Start(proven))?;
    if !tail.is_empty() {
        file.write_all(&tail)?;
        file.sync_data()?;
    }
    Ok(file)
}

/// Replaces a segment by a copy of its first `len` bytes that is on the disk. A sync of the file itself would prove
/// nothing: an earlier one may have failed, perhaps in another process.
fn renew(path: &Path, len: u64) -> Result<File> {
    let tmp = path.with_extension("tmp");
    let mut file = File::create(&tmp)?;
    crate::objects::rewrite(&mut File::open(path)?, &mut file, len)?;
    file.sync_data()?;
    fs::rename(&tmp, path)?;
    sync_dir(path.parent().expect("a segment is in a directory"))?;
    Ok(file)
}

fn fold_frame(w: &mut Open, seg: u32, frame: &Frame, first: bool, pending: &mut Vec<u8>) -> bool {
    if frame.seq > w.last_seq + 1 {
        add_hole(&mut w.holes, w.last_seq + 1, frame.seq - 1);
        let missing = w.last_seq + 1;
        if w.first_hole.is_none_or(|at| missing < at) {
            w.first_hole = Some(missing);
        }
    }
    let step_changed = frame.step != w.step;
    w.len += (FRAME_HEADER_BYTES + frame.bytes.len()) as u64;
    w.lines += memchr::memchr_iter(b'\n', &frame.bytes).count() as u64;
    if frame.seq <= w.last_seq {
        fill_hole(&mut w.holes, frame.seq);
        return false;
    }
    w.last_seq = frame.seq;
    w.step = frame.step;
    w.since_index += 1;
    if first || step_changed || w.since_index >= INDEX_EVERY {
        let entry = Entry {
            kind: KIND_CHECKPOINT,
            seq: frame.seq,
            seg,
            step: w.step,
            line: w.lines,
            bytes: w.len,
            ms: UnixMillis::now().0,
        };
        pending.extend_from_slice(&entry.bytes());
        w.since_index = 0;
    }
    true
}
