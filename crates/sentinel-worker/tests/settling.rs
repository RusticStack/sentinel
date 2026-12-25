#![cfg(target_os = "linux")]

//! What a job leaves is put away after its verdict: a real controller, link, executor and rootless container.

#[path = "support/live.rs"]
mod live;

use std::{path::Path, sync::Arc, time::Duration};

use live::{DIGEST, IMAGE, Live, eventually, require_podman};
use sentinel_core::{JobId, JobState, Outcome, WorkerId};
use sentinel_store::dispatch;
use sentinel_worker::executor::Executor;

const MINUTE: Duration = Duration::from_secs(60);

fn start() -> (Live, Arc<Executor>) {
    require_podman();
    Live::start(|dir: &Path, worker: WorkerId| {
        Executor::start(dir.to_path_buf(), worker, |_| {}, false).unwrap()
    })
}

fn outcome(live: &Live, job: JobId) -> Option<Outcome> {
    match live.job(job).state {
        JobState::Terminal(outcome) => Some(outcome),
        _ => None,
    }
}

fn ended(live: &Live, job: JobId) -> Outcome {
    eventually("the job ended", 2 * MINUTE, || outcome(live, job).is_some());
    outcome(live, job).unwrap()
}

/// When the attempt's verdict was recorded, and when what it reserved was free again.
fn times(live: &Live, job: JobId) -> (i64, Option<i64>) {
    let attempt = live.attempt(job).unwrap();
    live.store
        .read(|c| {
            Ok(c.query_row(
                "SELECT released_ms, freed_ms FROM attempts WHERE id = ?1",
                [attempt.as_bytes()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap()
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1)"]
fn the_job_that_needs_a_cache_starts_on_the_verdict_and_finds_it_sealed() {
    let (live, executor) = start();
    let cache = "    cache: [{name: deps, class: dependencies, key: one, paths: [/deps]}]\n    resources: {cpu: 1, memory: 256MiB}\n";
    // Many files, so that sealing them takes longer than starting the next job.
    let yaml = format!(
        "schema: 1\non: [push]\njobs:\n  install:\n    image: {IMAGE}@{DIGEST}\n{cache}    steps: [{{id: a, run: 'cd /deps && for d in $(seq 200); do mkdir $d; for f in $(seq 100); do echo $f > $d/$f; done; done'}}]\n  use:\n    needs: [install]\n    image: {IMAGE}@{DIGEST}\n{cache}    steps: [{{id: a, run: 'test $(cat /deps/200/100) = 100'}}]\n"
    );
    let (_, jobs) = live.enqueue(&yaml);
    assert_eq!(ended(&live, jobs[0]), Outcome::Passed);
    assert_eq!(ended(&live, jobs[1]), Outcome::Passed);
    eventually("nothing held", MINUTE, || executor.state_is_idle());
    let worker = live.worker;
    eventually("the machine is free", MINUTE, || {
        let left = live.store.read(|c| dispatch::settling(c, worker)).unwrap();
        left.is_empty()
    });
    let (verdict, free) = times(&live, jobs[0]);
    assert!(
        verdict < free.unwrap(),
        "the verdict came before the cleanup ended"
    );
    live.stop();
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1)"]
fn no_process_of_a_job_outlives_its_verdict() {
    let (live, executor) = start();
    let marker = format!("left-behind-{}", live.worker);
    let yaml = format!(
        "schema: 1\non: [push]\njobs:\n  one:\n    image: {IMAGE}@{DIGEST}\n    resources: {{cpu: 1, memory: 256MiB}}\n    steps: [{{id: a, run: 'sh -c \"while true; do sleep 1; done\" {marker} >/dev/null 2>&1 & sleep 1'}}]\n"
    );
    let running = || {
        let processes = std::fs::read_dir("/proc").unwrap();
        processes
            .filter_map(|entry| std::fs::read(entry.ok()?.path().join("cmdline")).ok())
            .any(|line| String::from_utf8_lossy(&line).contains(&marker))
    };
    let (_, jobs) = live.enqueue(&yaml);
    eventually("the process left behind runs", 2 * MINUTE, running);
    assert_eq!(ended(&live, jobs[0]), Outcome::Passed);
    assert!(!running(), "it still runs after the verdict");
    eventually("nothing held", MINUTE, || executor.state_is_idle());
    live.stop();
}
