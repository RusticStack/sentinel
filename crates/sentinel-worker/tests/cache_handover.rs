#![cfg(target_os = "linux")]

//! A microVM hands its caches over after the verdict. What goes wrong then may cost the caches, and nothing else.

#[path = "support/isolation.rs"]
mod isolation;
#[path = "support/live.rs"]
mod live;

use std::{
    fs,
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use live::{DIGEST, IMAGE, Live, Seat, eventually};
use sentinel_cache::scope::{CURRENT_NAME, WRITING_NAME};
use sentinel_core::{JobId, JobState, Outcome, RunId, UnixMillis, WorkerId};
use sentinel_protocol::{
    negotiate::{Capabilities, SUPPORTED_MAX},
    summary::AttemptSummary,
};
use sentinel_store::{
    artifacts::{self, State},
    dispatch,
};
use sentinel_worker::{executor::Executor, microvm, workspace::WORKSPACES_DIR};

const MINUTE: Duration = Duration::from_secs(60);
/// Of one MiB each, so that handing them over takes a good part of a second.
const FILES: usize = 500;
const CAPABILITIES: Capabilities = Capabilities::REQUIRED.union(Capabilities::OS_LINUX);

fn executor(dir: &Path, worker: WorkerId) -> Executor {
    let executor = Executor::start(dir.to_path_buf(), worker, |_| {}, false).unwrap();
    executor.set_runtime(isolation::warm_runtime().unwrap());
    executor
}

fn require() {
    isolation::require();
    assert!(isolation::microvm(), "SENTINEL_MICROVM_TESTS=1 is required");
}

fn join(live: &mut Live) -> Arc<Executor> {
    live.join(executor, SUPPORTED_MAX.0, CAPABILITIES)
}

fn enqueue(live: &Live, key: &str, run: &str) -> (RunId, JobId) {
    let (id, jobs) = live.enqueue(&format!(
        "schema: 1
on: [push]
jobs:
  one:
    image: {IMAGE}@{DIGEST}
    resources: {{ cpu: 2, memory: 512MiB, disk: 4GiB }}
    timeout: 5m
    cache: [{{ name: deps, class: dependencies, key: {key}, paths: [vendor] }}]
    artifacts: [{{ name: out, paths: [out] }}]
    steps:
      - id: a
        run: |
          echo made > out
          {run}
"
    ));
    (id, jobs[0])
}

/// A job that fills its cache, or says that it found the whole of it.
fn fill(live: &Live, key: &str) -> (RunId, JobId) {
    let run = format!(
        "if [ -d vendor/f ]; then echo \"found $(ls vendor/f | wc -l)\"; else echo found nothing; mkdir -p vendor/f; for n in $(seq {FILES}); do (echo $n; head -c 1048576 /dev/zero) > vendor/f/$n; done; fi"
    );
    enqueue(live, key, &run)
}

fn passed(live: &Live, job: JobId) {
    eventually("the job ended", 4 * MINUTE, || {
        matches!(live.job(job).state, JobState::Terminal(_))
    });
    let outcome = live.job(job).state;
    assert_eq!(
        outcome,
        JobState::Terminal(Outcome::Passed),
        "{}",
        detail(live, job)
    );
}

fn detail(live: &Live, job: JobId) -> String {
    let attempt = live.attempt(job).unwrap();
    let read = |c: &_| dispatch::attempt_summary(c, live.tenant, attempt);
    let summary = live.store.read(read).unwrap();
    summary.map_or_default(|bytes| AttemptSummary::decode(&bytes).unwrap().detail)
}

/// What the job printed and what became of its caches, for a failure's message.
fn told(live: &Live, run: RunId, job: JobId) -> String {
    let attempt = live.attempt(job).unwrap();
    let log = live.logs.tail(run, job, attempt, 0, 1_000, None);
    let printed: Vec<_> = log
        .iter()
        .flat_map(|tail| &tail.frames)
        .map(|frame| String::from_utf8_lossy(&frame.bytes))
        .collect();
    let read = |c: &_| dispatch::attempt_summary(c, live.tenant, attempt);
    let summary = live.store.read(read).unwrap();
    let caches = summary.map(|bytes| AttemptSummary::decode(&bytes).unwrap().caches);
    format!("{printed:?} {caches:?}")
}

/// How many files of the cache of `job` are on the host already.
fn copied(live: &Live, job: JobId) -> usize {
    let Some(attempt) = live.attempt(job) else {
        return 0;
    };
    let workspace = live
        .worker_dir
        .join(WORKSPACES_DIR)
        .join(attempt.to_string());
    fs::read_dir(workspace.join("vendor/f")).map_or(0, Iterator::count)
}

/// Everything called `name` among the worker's caches.
fn cached(live: &Live, name: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut dirs = vec![live.worker_dir.join(sentinel_cache::attach::ROOT_DIR)];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            if entry.file_name() == name {
                found.push(entry.path());
            } else if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                dirs.push(entry.path());
            }
        }
    }
    found
}

/// Generations that are being written now.
fn storing(live: &Live) -> bool {
    let writing = cached(live, WRITING_NAME);
    writing
        .iter()
        .any(|dir| fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_some()))
}

fn processes(needle: &str) -> usize {
    let me = std::process::id().to_string();
    fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter(|entry| entry.file_name() != *me)
        .filter_map(|entry| fs::read(entry.path().join("cmdline")).ok())
        .filter(|line| String::from_utf8_lossy(line).contains(needle))
        .count()
}

fn loop_devices(needle: &str) -> usize {
    fs::read_dir("/sys/block")
        .unwrap()
        .flatten()
        .filter_map(|entry| fs::read_to_string(entry.path().join("loop/backing_file")).ok())
        .filter(|file| file.contains(needle))
        .count()
}

/// Waits until nothing of a job is left on the machine, and the controller knows it.
fn cleared(live: &Live, executor: &Executor) {
    // The guest whose snapshot is being made is no job's, and a slow disk takes its time.
    microvm::settle_templates(&live.worker_dir);
    eventually("the attempt is put away", MINUTE, || {
        executor.state_is_idle()
            && microvm::owned(&live.worker_dir).is_empty()
            && fs::read_dir(live.worker_dir.join(WORKSPACES_DIR)).map_or(0, Iterator::count) == 0
    });
    eventually("the machine is free", MINUTE, || {
        let left = live.store.read(|c| dispatch::settling(c, live.worker));
        left.unwrap().is_empty()
    });
    let dir = live.worker_dir.to_str().unwrap();
    eventually("the processes of the machine are gone", MINUTE / 6, || {
        processes(dir) == 0
    });
    assert_eq!(loop_devices(dir), 0);
}

/// Why a machine booted tells of the memory and the snapshots that a worker of several organizations has.
#[test]
#[ignore = "needs a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_job_is_not_told_why_its_machine_did_not_start_from_a_snapshot() {
    require();
    let mut live = Live::without_worker(None);
    let executor = join(&mut live);
    let (_, first) = enqueue(&live, "one", "true");
    passed(&live, first);
    cleared(&live, &executor);
    let snapshots = live.worker_dir.join(microvm::DIR).join("snapshots");
    let made: Vec<_> = fs::read_dir(&snapshots).unwrap().flatten().collect();
    assert_eq!(made.len(), 1);
    // One that cannot be restored, so that the next machine has a reason to boot.
    for name in ["state", "state.json"] {
        let state = made[0].path().join(name);
        if let Ok(meta) = fs::metadata(&state) {
            fs::write(&state, vec![0xA5; meta.len() as usize]).unwrap();
        }
    }
    let (_, second) = enqueue(&live, "two", "true");
    passed(&live, second);
    assert!(!made[0].path().exists(), "the second one started from it");
    let told = detail(&live, second);
    assert!(
        !told.contains("snapshot") && !told.contains("cold"),
        "{told}"
    );
    cleared(&live, &executor);
}

/// The worker's process, which the test kills.
struct Victim(Child);

impl Drop for Victim {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The test starts itself again as the worker that is killed. The controller stays.
#[test]
#[ignore = "needs a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_worker_killed_while_it_stores_the_caches_of_a_microvm_loses_them_and_not_the_verdict() {
    const SEAT: &str = "SENTINEL_TEST_SEAT";
    const DIR: &str = "SENTINEL_TEST_DIR";
    if let Ok(seat) = std::env::var(SEAT) {
        let seat = Seat::read(&seat);
        let dir = PathBuf::from(std::env::var_os(DIR).unwrap());
        let executor = executor(&dir, seat.worker());
        let handle = sentinel_link::worker::Handle::new();
        let _ = seat.hold(&executor, &handle, SUPPORTED_MAX.0, CAPABILITIES);
        return;
    }
    require();
    for copying in [true, false] {
        let mut live = Live::without_worker(None);
        let mut victim = Victim(
            Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact"])
                .arg("a_worker_killed_while_it_stores_the_caches_of_a_microvm_loses_them_and_not_the_verdict")
                .env(SEAT, live.seat().write())
                .env(DIR, &live.worker_dir)
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let (_, job) = fill(&live, "one");
        eventually(
            "the verdict is in and the caches are on their way",
            4 * MINUTE,
            || {
                assert_eq!(victim.0.try_wait().unwrap(), None);
                let there = if copying {
                    copied(&live, job) > 0
                } else {
                    storing(&live)
                };
                there && live.job(job).state == JobState::Terminal(Outcome::Passed)
            },
        );
        victim.0.kill().unwrap();
        assert_eq!(victim.0.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert_eq!(
            cached(&live, CURRENT_NAME),
            Vec::<PathBuf>::new(),
            "killed too late"
        );
        let came = copied(&live, job);
        assert_eq!(came < FILES, copying, "{came} files came over");
        let first = live.attempt(job).unwrap();
        assert!(!copying || microvm::exists(&live.worker_dir, first));

        let executor = join(&mut live);
        cleared(&live, &executor);
        assert_eq!(live.job(job).state, JobState::Terminal(Outcome::Passed));
        assert_eq!(live.attempt(job), Some(first), "it does not run again");
        assert_eq!(cached(&live, CURRENT_NAME), Vec::<PathBuf>::new());
        for found in ["found nothing".to_owned(), format!("found {FILES}")] {
            let (run, job) = fill(&live, "one");
            passed(&live, job);
            assert!(
                live.printed(run, job, &found),
                "{found}: {}",
                told(&live, run, job)
            );
            cleared(&live, &executor);
        }
        assert!(
            !storing(&live),
            "what the killed worker had written is gone"
        );
        live.stop();
    }
}

#[test]
#[ignore = "needs a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_cancel_after_the_verdict_changes_nothing_and_a_worker_that_stops_then_stores_nothing_half() {
    require();
    let mut live = Live::without_worker(None);
    let mut executor = join(&mut live);
    let handing_over = |live: &Live, key: &str| {
        let (run, job) = fill(live, key);
        eventually(
            "the verdict is in and the caches are on their way",
            4 * MINUTE,
            || copied(live, job) > 0 && live.job(job).state == JobState::Terminal(Outcome::Passed),
        );
        (run, job)
    };

    let (run, job) = handing_over(&live, "canceled");
    let tenant = live.tenant;
    live.store
        .writer()
        .write(move |tx| dispatch::cancel_run(tx, tenant, run, UnixMillis::now()))
        .unwrap();
    live.controller().wake();
    assert!(copied(&live, job) < FILES, "canceled too late");
    cleared(&live, &executor);
    assert_eq!(live.job(job).state, JobState::Terminal(Outcome::Passed));
    assert_eq!(cached(&live, CURRENT_NAME).len(), 1);
    let (run, job) = fill(&live, "canceled");
    passed(&live, job);
    assert!(live.printed(run, job, &format!("found {FILES}")));
    cleared(&live, &executor);

    let (_, job) = handing_over(&live, "stopped");
    let began = Instant::now();
    executor.shutdown(MINUTE);
    let took = began.elapsed();
    assert!(took < MINUTE / 2, "the worker took {took:?} to stop");
    cleared(&live, &executor);
    live.leave();
    drop(executor);
    assert_eq!(live.job(job).state, JobState::Terminal(Outcome::Passed));
    assert_eq!(cached(&live, CURRENT_NAME).len(), 1, "of the first cache");

    executor = join(&mut live);
    let (run, job) = fill(&live, "stopped");
    passed(&live, job);
    assert!(live.printed(run, job, "found nothing"));
    cleared(&live, &executor);
    assert!(!storing(&live));
    live.stop();
}

/// Killing ends the first two at once. The kernel does not end a process that waits for a frozen file system.
#[test]
#[ignore = "needs a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_process_that_will_not_end_costs_a_microvm_job_its_caches_and_never_its_result() {
    require();
    let mut live = Live::without_worker(None);
    let executor = join(&mut live);
    let shapes = [
        (
            "deaf",
            "(trap '' TERM INT HUP; while :; do sleep 1; done) &",
            true,
        ),
        (
            "forking",
            "r() { r & }; for n in 1 2 3 4 5 6 7 8; do r; done",
            true,
        ),
        (
            "stuck",
            "mkdir /raw; mount -t ext4 /dev/vdb /raw || exit 1; (while :; do echo x >> vendor/churn; done) & sleep 1; fsfreeze --freeze /raw || exit 1; sleep 1; grep State /proc/$!/status",
            false,
        ),
    ];
    for (key, stray, stored) in shapes {
        let before = cached(&live, CURRENT_NAME).len();
        let script =
            format!("mkdir -p vendor; echo lib > vendor/lib; {stray}\n          echo last-line");
        let (run, job) = enqueue(&live, key, &script);
        eventually("the step ended", MINUTE, || {
            live.printed(run, job, "last-line")
        });
        let began = Instant::now();
        passed(&live, job);
        let verdict = began.elapsed();
        cleared(&live, &executor);
        let settled = began.elapsed();
        eprintln!("{key}: verdict after {verdict:?}, all put away after {settled:?}");
        assert!(settled < MINUTE, "{key}: {verdict:?}, {settled:?}");
        let attempt = live.attempt(job).unwrap();
        let out = live
            .store
            .read(|c| artifacts::for_attempt(c, attempt))
            .unwrap();
        assert!(matches!(out[..], [(_, State::Captured)]), "{key}");
        let now = cached(&live, CURRENT_NAME).len();
        assert_eq!(now - before, usize::from(stored), "{key}");
        let note = detail(&live, job);
        assert_eq!(note.contains("did not end"), !stored, "{key}: {note}");
        if key == "stuck" {
            assert!(live.printed(run, job, "(disk sleep)"));
        }
    }
    live.stop();
}
