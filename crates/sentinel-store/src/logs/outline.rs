use std::path::Path;

use sentinel_core::{AttemptId, JobId, RunId, UnixMillis};

use super::{
    LogStore,
    index::{Entry, usable_index},
    segments::segs,
    sidecars::end_marker,
};
use crate::{Error, Result};

impl LogStore {
    /// See [`outline`].
    pub fn outline(
        &self,
        run: RunId,
        job: JobId,
        attempt: AttemptId,
        limit: usize,
    ) -> Result<Outline> {
        outline(&self.attempt_dir(run, job, attempt), limit)
    }
}

/// Where a log stood when a frame of it was stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point {
    pub seq: u64,
    /// Complete lines up to and with the frame.
    pub lines: u64,
    /// Bytes stored up to and with the frame, each frame's own head included.
    pub bytes: u64,
    pub at: UnixMillis,
    pub step: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outline {
    pub points: Vec<Point>,
    /// The log has its end marker, and the last point is its end.
    pub complete: bool,
}

/// How a log grew, in at most `limit` points, from the checkpoints alone. Time is divided evenly and the first and last
/// checkpoint of every part are kept, so a silence stays visible however many checkpoints there are.
pub fn outline(dir: &Path, limit: usize) -> Result<Outline> {
    let complete = end_marker(dir).is_some();
    let entries = usable_index(dir);
    if entries.is_empty() && !complete && segs(dir)?.is_empty() {
        return Err(Error::NotFound);
    }
    let point = |e: &Entry| Point {
        seq: e.seq,
        lines: e.line,
        bytes: e.bytes,
        at: UnixMillis(e.ms),
        step: e.step,
    };
    let mut points: Vec<Point> = Vec::with_capacity(entries.len().min(limit));
    if entries.len() <= limit {
        points.extend(entries.iter().map(point));
    } else {
        let first = entries.iter().map(|e| e.ms).min().unwrap_or(0);
        let last = entries.iter().map(|e| e.ms).max().unwrap_or(0);
        let parts = (limit / 2).max(1) as i64;
        let width = (last - first) / parts + 1;
        let part = |e: &Entry| (e.ms - first) / width;
        for run in entries.chunk_by(|a, b| part(a) == part(b)) {
            points.push(point(&run[0]));
            if run.len() > 1 {
                points.push(point(&run[run.len() - 1]));
            }
        }
        if points.len() > limit {
            // A clock that was set back makes parts repeat.
            let every = points.len().div_ceil(limit.max(1));
            let last = points[points.len() - 1];
            points = points.into_iter().step_by(every).collect();
            *points.last_mut().expect("not empty") = last;
        }
    }
    points.dedup_by(|b, a| (a.seq, a.lines, a.bytes) == (b.seq, b.lines, b.bytes));
    Ok(Outline { points, complete })
}

#[cfg(test)]
mod outline_tests {
    use std::{assert_matches, fs};

    use super::*;
    use crate::logs::index::{INDEX_FORMAT, INDEX_MAGIC, KIND_CHECKPOINT};

    fn index(entries: impl Iterator<Item = (u64, i64)>) -> (tempfile::TempDir, usize) {
        let dir = tempfile::tempdir().unwrap();
        let mut bytes = INDEX_MAGIC.to_vec();
        bytes.extend_from_slice(&INDEX_FORMAT.to_le_bytes());
        let mut n = 0;
        for (seq, ms) in entries {
            let entry = Entry {
                kind: KIND_CHECKPOINT,
                seq,
                seg: 0,
                step: 0,
                line: seq,
                bytes: seq * 100,
                ms,
            };
            bytes.extend_from_slice(&entry.bytes());
            n += 1;
        }
        fs::write(dir.path().join("index"), bytes).unwrap();
        (dir, n)
    }

    #[test]
    fn an_outline_is_short_and_keeps_the_ends_and_the_silences() {
        // A checkpoint a millisecond, ten minutes of nothing, and as many again.
        let silence = 600_000;
        let (dir, n) = index((1..=40_000u64).map(|seq| {
            let ms = seq as i64 + if seq > 20_000 { silence } else { 0 };
            (seq, ms)
        }));
        assert_eq!(n, 40_000);
        for limit in [16, 512] {
            let points = outline(dir.path(), limit).unwrap().points;
            assert!(points.len() <= limit, "{} of {limit}", points.len());
            assert_eq!((points[0].seq, points[points.len() - 1].seq), (1, 40_000));
            assert!(points.windows(2).all(|p| p[0].seq < p[1].seq));
            let widest = points
                .windows(2)
                .max_by_key(|p| p[1].at.0 - p[0].at.0)
                .unwrap();
            assert_eq!((widest[0].seq, widest[1].seq), (20_000, 20_001));
        }
        let (dir, _) = index((1..=10u64).map(|seq| (seq, 7)));
        assert_eq!(outline(dir.path(), 16).unwrap().points.len(), 10);
    }

    #[test]
    fn a_clock_that_steps_back_does_not_lengthen_an_outline() {
        let (dir, _) = index((1..=10_000u64).map(|seq| (seq, (seq as i64 % 2) * 1_000_000)));
        let points = outline(dir.path(), 64).unwrap().points;
        assert!(points.len() <= 64);
        assert_eq!(points[points.len() - 1].seq, 10_000);
        let empty = tempfile::tempdir().unwrap();
        assert_matches!(outline(empty.path(), 64), Err(Error::NotFound));
    }
}
