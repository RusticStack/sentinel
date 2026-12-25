//! What acknowledging a job's log costs, per frame and per burst.
//!
//! The controller appends every frame it has received, syncs the segment once and answers with one acknowledgement.
//! This stores the same frames at several burst sizes on the file system under the directory given. The order of the
//! sizes reverses every round, so drift lands on all of them alike.

use std::{fs, path::Path, time::Instant};

use sentinel_core::{AttemptId, JobId, RunId};
use sentinel_protocol::logs::{Frame, Stream};
use sentinel_store::logs::LogStore;

use crate::{err, spread};

const FRAME_BYTES: usize = 256;

/// The whole time, and every sync's.
fn store(dir: &Path, frames: usize, burst: usize) -> Result<(u64, Vec<u64>), String> {
    let logs = LogStore::open(dir.to_path_buf()).map_err(err("open"))?;
    let (run, job, attempt) = (RunId::new(), JobId::new(), AttemptId::new());
    let mut syncs = Vec::with_capacity(frames / burst + 1);
    let started = Instant::now();
    for seq in 1..=frames {
        let frame = Frame {
            seq: seq as u64,
            step: 0,
            stream: Stream::Stdout,
            bytes: vec![b'x'; FRAME_BYTES],
        };
        logs.append_deferred(run, job, attempt, &frame)
            .map_err(err("append"))?;
        if seq % burst == 0 || seq == frames {
            let sync = Instant::now();
            logs.sync(attempt).map_err(err("sync"))?;
            syncs.push(sync.elapsed().as_nanos() as u64);
        }
    }
    Ok((started.elapsed().as_nanos() as u64, syncs))
}

pub fn run(dir: &Path, quick: bool) -> Result<serde_json::Value, String> {
    let (frames, rounds) = if quick { (64, 1) } else { (4096, 5) };
    let bursts = [1, 8, 64, 256];
    let mut taken: Vec<(Vec<u64>, Vec<u64>)> = vec![Default::default(); bursts.len()];
    for round in 0..rounds {
        let mut order: Vec<usize> = (0..bursts.len()).collect();
        if round % 2 == 1 {
            order.reverse();
        }
        for i in order {
            let root = dir.join(format!("{round}-{i}"));
            let (whole, syncs) = store(&root, frames, bursts[i])?;
            fs::remove_dir_all(&root).map_err(err("remove"))?;
            taken[i].0.push(whole / frames as u64);
            taken[i].1.extend(syncs);
        }
    }
    let bursts: Vec<_> = bursts
        .iter()
        .zip(taken)
        .map(|(burst, (per_frame, syncs))| {
            serde_json::json!({ "frames": burst, "per_frame_ns": spread(per_frame), "sync_ns": spread(syncs) })
        })
        .collect();
    Ok(serde_json::json!({ "frames": frames, "frame_bytes": FRAME_BYTES, "bursts": bursts }))
}
