//! A frame is acknowledged only after it is written and fdatasynced; the worker may then drop it from its spool.
//!
//! In `<run>/<job>/<attempt>`, `seg-NNNNNN` hold the records (`.z` once compressed), `holes` the open holes of a live
//! log, `jump` the first sequence ever missing, `end` the mark that the log is complete. `index` only saves time and is
//! rebuilt when damaged. A frame that will never arrive is part of a declared gap: a log never reads as whole over a loss.

mod compressor;
mod follow;
mod holes;
mod index;
mod outline;
mod read;
mod removal;
mod search;
mod seek;
mod segments;
mod sidecars;
mod writer;

use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    thread::JoinHandle,
    time::Instant,
};

use sentinel_core::{AttemptId, JobId, RunId};

use crate::{Changes, Result, objects::sync_dir, space::Admission};

pub use follow::{Followed, Position};
pub use outline::{Outline, Point, outline};
pub use read::{PAGE_BYTES, PAGE_SCAN_BYTES, Page, Tail, read_dir, read_newest, read_page};
pub use search::{
    MATCH_TEXT_BYTES, MAX_CARRY_TEXT, MAX_NEEDLE, Match, SEARCH_SCAN_BYTES, Search, SearchQuery,
};
pub use seek::{LineSeek, TimeSeek, seek_line, seek_time};
pub use sidecars::MAX_HOLES;
pub use writer::{Appended, MAX_OPEN_WRITERS, WRITER_IDLE};

use compressor::Compressor;
use segments::{seg_path, segs};
use sidecars::{end_marker, sweep_tmp};
use writer::Slot;

pub const LOGS_DIR: &str = "logs";
pub const MAX_LOG_BYTES: u64 = 256 << 20;

pub struct LogStore {
    dir: PathBuf,
    open: Mutex<HashMap<AttemptId, Arc<Slot>>>,
    epoch: Instant,
    max_open: usize,
    changes: Changes,
    compressor: Arc<Compressor>,
    worker: Mutex<Option<JoinHandle<()>>>,
    admission: OnceLock<Arc<Admission>>,
    max_bytes: u64,
    sweep_cursor: Mutex<Option<String>>,
    /// The last segment of a log that this process closed, and how much of it a sync had proven: only the rest is
    /// written again when the log is opened again.
    proven: Mutex<HashMap<AttemptId, (u32, u64)>>,
    /// Held while a log's directories are made, and while empty ones are removed: a new log's run and job
    /// directories are empty until the next one is in them.
    tree: Mutex<()>,
}

impl LogStore {
    pub fn open(dir: impl Into<PathBuf>) -> Result<LogStore> {
        Self::open_with_limit(dir, MAX_LOG_BYTES)
    }

    pub fn open_with_limit(dir: impl Into<PathBuf>, max_bytes: u64) -> Result<LogStore> {
        let dir = dir.into();
        if !dir.is_dir() {
            fs::create_dir_all(&dir)?;
            if let Some(parent) = dir.parent() {
                sync_dir(parent)?;
            }
        }
        let compressor = Arc::new(Compressor::default());
        let worker = {
            let compressor = Arc::clone(&compressor);
            sentinel_core::vital::spawn("sentinel-logzip", move || compressor.run())?
        };
        let store = LogStore {
            dir,
            open: Mutex::new(HashMap::new()),
            epoch: Instant::now(),
            max_open: MAX_OPEN_WRITERS,
            changes: Changes::default(),
            compressor,
            worker: Mutex::new(Some(worker)),
            admission: OnceLock::new(),
            max_bytes,
            sweep_cursor: Mutex::new(None),
            proven: Mutex::new(HashMap::new()),
            tree: Mutex::new(()),
        };
        store.sweep();
        Ok(store)
    }

    #[must_use]
    pub fn with_max_open(mut self, max: usize) -> LogStore {
        self.max_open = max.max(1);
        self
    }

    pub fn set_admission(&self, admission: Arc<Admission>) {
        let _ = self.admission.set(admission);
    }

    pub fn changes(&self) -> &Changes {
        &self.changes
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    pub fn stored_bytes(&self, run: RunId, job: JobId, attempt: AttemptId) -> u64 {
        let dir = self.attempt_dir(run, job, attempt);
        match fs::read_dir(&dir) {
            Ok(read) => read
                .flatten()
                .filter_map(|e| e.metadata().ok())
                .filter(|m| m.is_file())
                .map(|m| m.len())
                .sum(),
            Err(_) => 0,
        }
    }

    pub fn attempt_dir(&self, run: RunId, job: JobId, attempt: AttemptId) -> PathBuf {
        self.dir
            .join(run.to_string())
            .join(job.to_string())
            .join(attempt.to_string())
    }

    fn sweep(&self) {
        let Ok(runs) = fs::read_dir(&self.dir) else {
            return;
        };
        for run in runs.flatten() {
            let Ok(jobs) = fs::read_dir(run.path()) else {
                continue;
            };
            for job in jobs.flatten() {
                let Ok(attempts) = fs::read_dir(job.path()) else {
                    continue;
                };
                for attempt in attempts.flatten() {
                    let dir = attempt.path();
                    if !dir.is_dir() {
                        continue;
                    }
                    sweep_tmp(&dir);
                    let Ok(segs) = segs(&dir) else {
                        continue;
                    };
                    let ended = end_marker(&dir).is_some();
                    let top = segs.keys().next_back().copied();
                    for (n, compressed) in &segs {
                        if *compressed {
                            let plain = seg_path(&dir, *n, false);
                            if plain.exists() {
                                let _ = fs::remove_file(plain);
                            }
                        } else if ended || top != Some(*n) {
                            self.compressor.enqueue(seg_path(&dir, *n, false));
                        }
                    }
                }
            }
        }
    }
}

impl Drop for LogStore {
    fn drop(&mut self) {
        self.compressor.close();
        if let Some(worker) = self.worker.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = worker.join();
        }
    }
}
