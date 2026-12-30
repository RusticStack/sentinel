#![cfg(target_os = "linux")]

//! What a machine where other people have root keeps, once a real controller, link, executor and sandbox ran jobs there.

#[path = "support/isolation.rs"]
mod isolation;
#[path = "support/live.rs"]
mod live;

use std::{
    fs,
    os::unix::process::ExitStatusExt,
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};

use live::{DIGEST, IMAGE, Live, eventually};
use sentinel_auth::sealed::Key;
use sentinel_core::{JobId, JobState, Outcome, RunId, WorkerId};
use sentinel_protocol::{negotiate::Capabilities, summary::AttemptSummary};
use sentinel_store::{auth::Authority, dispatch, workers};
use sentinel_worker::{executor::Executor, podman, tenants::Tenants};

const MINUTE: Duration = Duration::from_secs(60);
/// In the repository, see `Live`.
const SOURCE: &str = "hello from git";
/// Written by the job into its cache.
const CACHED: &str = "kept-by-the-job-5b1f";

fn start() -> (Live, Arc<Executor>) {
    isolation::require();
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("master.key");
    Key::create(&path).unwrap();
    Live::start_with(
        |dir, worker| {
            let executor = Executor::start(dir.to_path_buf(), worker, |_| {}, false).unwrap();
            isolation::apply(&executor);
            executor
        },
        10,
        Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
        Some(Arc::new(Key::load(&path).unwrap())),
    )
}

fn mark(live: &Live, exposed: bool) {
    let worker = live.worker;
    live.store
        .writer()
        .write(move |tx| workers::set_exposed(tx, Authority::HostLocal, worker, exposed))
        .unwrap();
    live.controller().wake();
}

fn enqueue(live: &Live, then: &str) -> (RunId, JobId) {
    let (run, jobs) = live.enqueue(&format!(
        "schema: 1
on: [push]
jobs:
  one:
    image: {IMAGE}@{DIGEST}
    resources: {{ cpu: 1, memory: 256MiB }}
    cache: [{{ name: deps, class: dependencies, key: one, paths: [/deps] }}]
    steps:
      - id: a
        run: 'if [ -f /deps/mark ]; then echo it-was-warm; else echo it-was-cold; echo {CACHED} > /deps/mark; fi; {then}'
"
    ));
    (run, jobs[0])
}

/// Runs the job and says whether it found its cache.
fn warm(live: &Live, executor: &Executor) -> bool {
    let (run, job) = enqueue(live, "true");
    eventually("the job ended", 3 * MINUTE, || {
        matches!(live.job(job).state, JobState::Terminal(_))
    });
    assert_eq!(live.job(job).state, JobState::Terminal(Outcome::Passed));
    let warm = live.printed(run, job, "it-was-warm");
    assert_ne!(warm, live.printed(run, job, "it-was-cold"));
    let attempt = live.attempt(job).unwrap();
    let summary = live
        .store
        .read(|c| dispatch::attempt_summary(c, live.tenant, attempt));
    let detail = AttemptSummary::decode(&summary.unwrap().unwrap())
        .unwrap()
        .detail;
    assert!(
        !detail.contains("copied into the microVM"),
        "a cache was not shown on its drive: {detail}"
    );
    eventually("nothing held", MINUTE, || executor.state_is_idle());
    warm
}

/// The files on the worker that show the source or what the job cached. Some belong to users of the job's namespace.
fn readable(worker_dir: &Path) -> Vec<String> {
    let output = sentinel_worker::podman::command()
        // By zero bytes instead of lines: the disk of a microVM is mostly a hole, which is one line of gigabytes.
        .args([
            "unshare", "grep", "-rlazF", "-e", SOURCE, "-e", CACHED, "--",
        ])
        .arg(worker_dir)
        .args(
            [sentinel_worker::runtime_dir(worker_dir)]
                .iter()
                .filter(|p| p.exists()),
        )
        .output()
        .unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// Whether Podman's database still tells of a container that had something of this worker mounted.
fn remembered(worker_dir: &Path) -> bool {
    let database = podman::run_root().unwrap().join("db.sql");
    let dir = worker_dir.to_str().unwrap().as_bytes();
    fs::read(database).is_ok_and(|bytes| bytes.windows(dir.len()).any(|w| w == dir))
}

fn entries(dir: &Path) -> usize {
    fs::read_dir(dir).map_or(0, |entries| entries.count())
}

/// Whether the file system encrypts, which says what a marked machine keeps.
fn encrypts(worker_dir: &Path) -> bool {
    Tenants::new(worker_dir.to_owned()).encrypts()
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_marked_machine_shows_nothing_between_jobs_and_keeps_its_caches_where_they_are_encrypted() {
    let (live, executor) = start();
    let dir = live.worker_dir.clone();
    assert!(!warm(&live, &executor));
    assert!(warm(&live, &executor));
    assert!(!readable(&dir).is_empty(), "the search finds what is there");

    mark(&live, true);
    eventually("what lay there in plain is gone", MINUTE, || {
        readable(&dir).is_empty() && entries(&dir.join("mirrors")) == 0
    });
    assert!(!warm(&live, &executor), "the wiped cache is a miss");
    for _ in 0..2 {
        eventually("nothing of the job can be read", MINUTE, || {
            readable(&dir).is_empty()
        });
        eventually("Podman has forgotten the job", MINUTE, || !remembered(&dir));
        assert_eq!(entries(&dir.join("mirrors")), 0);
        assert_eq!(entries(&dir.join("workspaces")), 0);
        assert_eq!(entries(&dir.join("tenants")) > 0, encrypts(&dir));
        assert_eq!(warm(&live, &executor), encrypts(&dir));
    }

    mark(&live, false);
    eventually("what was encrypted is gone", MINUTE, || {
        entries(&dir.join("tenants")) == 0
    });
    assert!(!warm(&live, &executor));
    assert!(warm(&live, &executor));
    live.stop();
}

/// The test starts itself again as the worker that is killed.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_marked_machine_whose_worker_is_killed_in_a_job_shows_nothing_once_it_starts_again() {
    const VICTIM: &str = "SENTINEL_TEST_VICTIM";
    if let Some(told) = std::env::var_os(VICTIM) {
        let (live, _executor) = start();
        mark(&live, true);
        let (run, job) = enqueue(&live, "echo it-runs; sleep 300");
        eventually("the job runs", 3 * MINUTE, || {
            live.printed(run, job, "it-runs")
        });
        let next = Path::new(&told).with_extension("tmp");
        fs::write(
            &next,
            format!("{}\n{}", live.worker, live.worker_dir.display()),
        )
        .unwrap();
        fs::rename(next, told).unwrap();
        std::thread::sleep(5 * MINUTE);
        return;
    }

    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let told = temp.path().join("victim");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "a_marked_machine_whose_worker_is_killed_in_a_job_shows_nothing_once_it_starts_again",
        ])
        .env(VICTIM, &told)
        .env("TMPDIR", temp.path())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    eventually("the victim's job runs", 4 * MINUTE, || {
        assert_eq!(child.try_wait().unwrap(), None);
        told.exists()
    });
    child.kill().unwrap();
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));

    let told = fs::read_to_string(told).unwrap();
    let (worker, dir) = told.split_once('\n').unwrap();
    let (worker, dir) = (worker.parse::<WorkerId>().unwrap(), Path::new(dir));
    assert!(!readable(dir).is_empty(), "a killed worker removes nothing");

    let executor = Executor::start(dir.to_path_buf(), worker, |_| {}, false).unwrap();
    isolation::apply(&executor);
    eventually("what the killed worker left is gone", MINUTE, || {
        readable(dir).is_empty() && !remembered(dir)
    });
    assert_eq!(isolation::sandboxes(worker, dir), 0);
}
