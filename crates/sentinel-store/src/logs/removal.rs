use std::{
    fs,
    path::{Path, PathBuf},
};

use sentinel_core::{AttemptId, JobId, RunId};

use super::LogStore;
use crate::Result;

const SWEEP_BUDGET: u32 = 4096;

impl LogStore {
    pub fn sweep_dirs(&self, limit: u32, mut gone: impl FnMut(AttemptId) -> bool) -> Result<u32> {
        if limit == 0 {
            return Ok(0);
        }
        let held: std::collections::HashSet<AttemptId> = self
            .open
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .copied()
            .collect();
        let resume = self
            .sweep_cursor
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let mut runs: Vec<(String, PathBuf)> = match fs::read_dir(&self.dir) {
            Ok(read) => read
                .flatten()
                .filter_map(|e| Some((e.file_name().into_string().ok()?, e.path())))
                .filter(|(name, _)| resume.as_ref().is_none_or(|r| name > r))
                .collect(),
            Err(_) => return Ok(0),
        };
        runs.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let mut swept = 0u32;
        let mut seen = 0u32;
        let mut stopped = None;
        for (name, run_path) in runs {
            if let Ok(jobs) = fs::read_dir(&run_path) {
                for job in jobs.flatten() {
                    let Ok(attempts) = fs::read_dir(job.path()) else {
                        continue;
                    };
                    for attempt in attempts.flatten() {
                        let dir = attempt.path();
                        if !dir.is_dir() {
                            continue;
                        }
                        seen += 1;
                        let Ok(id) = attempt.file_name().to_string_lossy().parse::<AttemptId>()
                        else {
                            continue;
                        };
                        if !held.contains(&id) && gone(id) && remove_log(&dir) {
                            swept += 1;
                        }
                    }
                    self.remove_empty(&job.path());
                }
                self.remove_empty(&run_path);
            }
            if swept >= limit || seen >= SWEEP_BUDGET {
                stopped = Some(name);
                break;
            }
        }
        *self.sweep_cursor.lock().unwrap_or_else(|p| p.into_inner()) = stopped;
        Ok(swept)
    }

    pub fn remove(&self, run: RunId, job: JobId, attempt: AttemptId) -> Result<()> {
        self.forget(attempt);
        let dir = self.attempt_dir(run, job, attempt);
        match fs::remove_dir_all(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        if let Some(parent) = dir.parent() {
            self.remove_empty(parent);
            if let Some(run_dir) = parent.parent() {
                self.remove_empty(run_dir);
            }
        }
        Ok(())
    }

    /// Removes a run's or a job's directory once nothing is in it.
    fn remove_empty(&self, dir: &Path) {
        let _tree = self.tree.lock().unwrap_or_else(|p| p.into_inner());
        let _ = fs::remove_dir(dir);
    }
}

/// Removes the directory of a released log. The compressor may still be replacing a segment in it, and a file that
/// appears while the directory is emptied keeps it: it is emptied again, and left to the next pass after that.
fn remove_log(dir: &Path) -> bool {
    (0..3).any(|_| fs::remove_dir_all(dir).is_ok())
}
