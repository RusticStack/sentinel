#![cfg(target_os = "linux")]

#[path = "support/live.rs"]
mod live;
#[path = "support/shim_dir.rs"]
mod shim_dir;

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use live::{DIGEST, IMAGE, Live, eventually, require_podman};
use sentinel_core::{AttemptId, JobState, Outcome, UnixMillis};
use sentinel_link::session::{ArtifactCode, Executor as LinkExecutor, JobContext, Offer, Reporter};
use sentinel_protocol::negotiate::Capabilities;
use sentinel_store::dispatch;
use sentinel_worker::{
    executor::{Executor, Notice},
    podman, runner,
};

static SERIAL: Mutex<()> = Mutex::new(());

const SHIM: &str = r#"#!/bin/sh
dir="$(dirname "$0")"
line="$*"
# Global flags (`--log-level=error` and, for a private store, `--root` and `--runroot`) precede the subcommand, so
# find it instead of assuming the first argument is it. The arguments are left untouched for the real runtime below.
sub=""
after=""
expect=""
for arg in "$@"; do
  if [ -n "$expect" ]; then expect=""; continue; fi
  if [ -n "$sub" ]; then after="$arg"; break; fi
  case "$arg" in
    --root|--runroot) expect=x ;;
    -*) ;;
    *) sub="$arg" ;;
  esac
done
if [ "$sub" = run ]; then echo "$line" >> "$dir/creates"; fi
if [ -e "$dir/copying" ]; then echo "$line" >> "$dir/beside-copy"; fi
once() { rm "$dir/$1" 2>/dev/null; }
case "$sub $after" in
  "rm "*|rm|"pod rm")
    if [ -e "$dir/broken-rm" ]; then echo "Error: database is locked" >&2; exit 125; fi ;;
esac
if [ "$sub" = unshare ] && [ -e "$dir/broken-unshare" ]; then exit 125; fi
case "$sub $after" in
  "run "*)
    if once fail-run; then REAL "$@"; exit 125; fi ;;
  "start "*)
    if once fail-start; then echo "Error: database is locked" >&2; exit 125; fi ;;
  "exec "*)
    if once fail-exec; then echo "Error: database is locked" >&2; exit 125; fi
    if [ -e "$dir/slow-exec" ]; then sleep "$(cat "$dir/slow-exec")"; fi ;;
  "pod rm")
    if [ -e "$dir/slow-rm" ]; then sleep "$(cat "$dir/slow-rm")"; fi ;;
  "create "*)
    if [ -e "$dir/slow-copy" ]; then
      touch "$dir/copying"
      while [ -e "$dir/slow-copy" ]; do sleep 0.1; done
      rm "$dir/copying"
    fi ;;
  "rm "*|rm)
    if once fail-rm; then exit 125; fi
    if [ -e "$dir/slow-rm" ]; then sleep "$(cat "$dir/slow-rm")"; fi ;;
esac
exec REAL "$@"
"#;

fn shim() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let real = std::process::Command::new("sh")
            .args(["-c", "command -v podman"])
            .output()
            .unwrap();
        let real = String::from_utf8(real.stdout).unwrap().trim().to_owned();
        assert!(!real.is_empty(), "podman not found");
        let dir = shim_dir::create("executor-faults");
        let path = dir.join("podman");
        fs::write(&path, SHIM.replace("REAL", &real)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        let joined = format!(
            "{}:{}",
            dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        // SAFETY: set once, before any test in this binary spawns a helper
        // (every test calls `shim()` first, and `OnceLock` serializes it).
        unsafe {
            std::env::set_var("PATH", joined);
        }
        dir
    })
}

type HeldSpec = (AttemptId, JobContext, Vec<u8>);

struct Probe {
    inner: Executor,
    skew_ms: i64,
    offers: Mutex<Vec<Offer>>,
    cancels: AtomicUsize,
    stalled: AtomicBool,
    stops: Mutex<Vec<Duration>>,
    notices: Arc<Mutex<Vec<String>>>,
    held_specs: Mutex<Option<Vec<HeldSpec>>>,
}

impl Probe {
    fn start(dir: &std::path::Path, worker: sentinel_core::WorkerId, skew_ms: i64) -> Probe {
        let notices = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&notices);
        let inner = Executor::start(
            dir.to_path_buf(),
            worker,
            move |notice: Notice| log.lock().unwrap().push(format!("{notice:?}")),
            false,
        )
        .unwrap();
        inner.set_cancel_grace(Duration::from_secs(2));
        Probe {
            inner,
            skew_ms,
            offers: Mutex::new(Vec::new()),
            cancels: AtomicUsize::new(0),
            stalled: AtomicBool::new(false),
            stops: Mutex::new(Vec::new()),
            notices,
            held_specs: Mutex::new(None),
        }
    }

    fn noticed(&self, what: &str) -> bool {
        self.notices
            .lock()
            .unwrap()
            .iter()
            .any(|n| n.contains(what))
    }

    fn notices_of(&self, what: &str) -> usize {
        self.notices
            .lock()
            .unwrap()
            .iter()
            .filter(|n| n.starts_with(what))
            .count()
    }

    fn hold_specs(&self) {
        *self.held_specs.lock().unwrap() = Some(Vec::new());
    }

    fn specs_held(&self) -> usize {
        self.held_specs.lock().unwrap().as_ref().map_or(0, Vec::len)
    }

    fn release_specs(&self) {
        let held = self.held_specs.lock().unwrap().take().unwrap_or_default();
        for (attempt, context, bytes) in held {
            self.inner.spec(attempt, context, bytes);
        }
    }

    fn offer_again(&self, offer: &Offer) -> bool {
        let take = self.inner.offered(offer);
        if take {
            self.inner.accepted(offer.attempt);
        }
        take
    }
}

impl LinkExecutor for Probe {
    fn withhold(&self) -> sentinel_link::session::Capacity {
        self.inner.withhold()
    }
    fn withholds_otherwise(&self) -> bool {
        self.inner.withholds_otherwise()
    }
    fn accepted(&self, attempt: AttemptId) {
        self.inner.accepted(attempt);
    }
    fn offered(&self, offer: &Offer) -> bool {
        self.offers.lock().unwrap().push(offer.clone());
        self.inner.offered(offer)
    }
    fn stop(&self, attempt: AttemptId) {
        let started = Instant::now();
        self.inner.stop(attempt);
        self.stops.lock().unwrap().push(started.elapsed());
    }
    fn cancel(&self, attempt: AttemptId) {
        self.cancels.fetch_add(1, Ordering::SeqCst);
        self.inner.cancel(attempt);
    }
    fn held(&self) -> Vec<AttemptId> {
        self.inner.held()
    }
    fn renewed(&self, until: UnixMillis) {
        if self.stalled.load(Ordering::SeqCst) {
            return;
        }
        self.inner.renewed(UnixMillis(until.0 - self.skew_ms));
    }
    fn renewed_at(&self, until: UnixMillis, sent: Instant) {
        if self.stalled.load(Ordering::SeqCst) {
            return;
        }
        self.inner
            .renewed_at(UnixMillis(until.0 - self.skew_ms), sent);
    }
    fn attached(&self, reporter: Reporter) {
        self.inner.attached(reporter);
    }
    fn detached(&self) {
        self.inner.detached();
    }
    fn spec(&self, attempt: AttemptId, context: JobContext, bytes: Vec<u8>) {
        {
            let mut held = self.held_specs.lock().unwrap();
            if let Some(held) = held.as_mut() {
                held.push((attempt, context, bytes));
                return;
            }
        }
        self.inner.spec(attempt, context, bytes);
    }
    fn no_spec(&self, attempt: AttemptId) {
        self.inner.no_spec(attempt);
    }
    fn bulk_detached(&self) {
        self.inner.bulk_detached();
    }
    fn log_acked(&self, attempt: AttemptId, through: u64) {
        self.inner.log_acked(attempt, through);
    }
    fn log_refused(&self, attempt: AttemptId) {
        self.inner.log_refused(attempt);
    }
    fn log_ended(&self, attempt: AttemptId) {
        self.inner.log_ended(attempt);
    }
    fn artifact_granted(&self, attempt: AttemptId, name: &str) {
        self.inner.artifact_granted(attempt, name);
    }
    fn artifact_verdict(&self, attempt: AttemptId, name: &str, code: ArtifactCode) {
        self.inner.artifact_verdict(attempt, name, code);
    }
    fn availability(&self) -> Option<(u64, sentinel_protocol::negotiate::Availability)> {
        self.inner.availability()
    }
}

fn one_job(steps: &str) -> String {
    format!(
        "schema: 1\non: [push]\njobs:\n  work:\n    image: {IMAGE}@{DIGEST}\n    resources: {{ cpu: 1, memory: 128MiB }}\n    steps:\n{steps}"
    )
}

/// Lease expiry is measured on the worker's monotonic clock, so a skewed wall clock cannot end live work.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_worker_clock_a_minute_ahead_never_ends_live_work() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    shim();
    let (live, probe) = Live::start(|dir, worker| Probe::start(dir, worker, 60_000));
    let (_, jobs) = live.enqueue(&one_job(
        "      - id: wait\n        run: 'sleep 40; echo done'\n",
    ));
    eventually("the job ended", Duration::from_secs(120), || {
        matches!(live.job(jobs[0]).state, JobState::Terminal(_))
    });
    let job = live.job(jobs[0]);
    assert_eq!(
        (job.state, job.failure_class),
        (JobState::Terminal(Outcome::Passed), None),
        "notices: {:?}",
        probe.notices.lock().unwrap()
    );
    assert!(!probe.noticed("LeaseLost"));
    live.stop();
}

/// The other half of the lease rule: with no renewal, the worker ends its work before the controller could
/// have expired it, and reports nothing (the controller settles the attempt by expiry).
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_lease_that_is_never_renewed_ends_the_work_and_reports_nothing() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    shim();
    let (live, probe) = Live::start(|dir, worker| Probe::start(dir, worker, 0));
    probe.stalled.store(true, Ordering::SeqCst);
    let (_, jobs) = live.enqueue(&one_job(
        "      - id: wait\n        run: 'echo started; sleep 300'\n",
    ));
    let began = Instant::now();
    eventually("the lease lost", Duration::from_secs(90), || {
        probe.noticed("LeaseLost")
    });
    assert!(
        began.elapsed() < Duration::from_secs(60),
        "the worker kept its work {:?} past a lease of 30 s",
        began.elapsed()
    );
    eventually("containers gone", Duration::from_secs(30), || {
        podman::owned(live.worker).unwrap().is_empty()
    });
    // A forced verdict would be a cancel nobody asked for; the job is either still held or expired by the
    // controller, never recorded as the user's cancel.
    let row = live.job(jobs[0]);
    assert_ne!(
        row.state,
        JobState::Terminal(Outcome::Canceled),
        "{:?}",
        probe.notices.lock().unwrap()
    );
    assert_ne!(
        row.failure_class,
        Some(sentinel_core::FailureClass::Canceled)
    );
    live.stop();
}

/// How many processes of this machine run `sleep` for that long.
fn sleeping(seconds: u32) -> usize {
    let wanted = format!("sleep\0{seconds}\0");
    fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter(|entry| {
            fs::read(entry.path().join("cmdline")).is_ok_and(|line| line == wanted.as_bytes())
        })
        .count()
}

/// Removals fail from here until the guard goes.
fn break_removals() -> impl Sized {
    let broken = shim().join("broken-rm");
    fs::write(&broken, "").unwrap();
    std::mem::DropGuard::new((), move |()| {
        let _ = fs::remove_file(&broken);
    })
}

/// The controller gives the jobs to another machine once their lease is over, whatever Podman does here.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn no_job_outlives_its_lease_when_podman_removes_nothing() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    shim();
    let (live, probe) = live_with_services();
    // One alone and one with a service; the shell of the image has a `sleep` of its own, which has no process.
    let wait = "      - id: wait\n        run: 'echo x > /dev/shm/x; exec sleep 3179'\n";
    live.enqueue(&one_job(wait));
    live.enqueue(&job_with_service("ready: 'true'", wait).replace("sleep 600", "sleep 3178"));
    eventually("both steps started", Duration::from_secs(120), || {
        sleeping(3179) == 2 && sleeping(3178) == 1
    });
    let broken = break_removals();
    probe.stalled.store(true, Ordering::SeqCst);
    eventually("everything ended", Duration::from_secs(30), || {
        sleeping(3179) == 0 && sleeping(3178) == 0
    });
    eventually("it is said", Duration::from_secs(30), || {
        probe.notices_of("CleanupFailed") >= 2
    });
    // Nothing takes memory any more, so nothing is reserved for it.
    let began = Instant::now();
    while !probe.inner.state_is_idle() {
        assert!(
            began.elapsed() < Duration::from_secs(180),
            "held {:?}: {:?}",
            probe.inner.held(),
            probe.notices.lock().unwrap()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let left = podman::owned(live.worker).unwrap();
    assert!(left.len() >= 2, "{left:?}");
    drop(broken);
    eventually("the containers are gone", Duration::from_secs(90), || {
        podman::owned(live.worker).unwrap().is_empty()
    });
    live.stop();
}

/// Without `podman unshare` nobody can say whether the memory of the job is free.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_job_that_cannot_be_ended_holds_its_own_share_of_the_machine_and_no_more() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    shim();
    let mut live = Live::with_shared_pool();
    let probe = live.join(
        |dir, worker| Probe::start(dir, worker, 0),
        5,
        Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
    );
    let asks = |cpu: u32, memory: &str, steps: &str| {
        one_job(steps).replace(
            "cpu: 1, memory: 128MiB",
            &format!("cpu: {cpu}, memory: {memory}"),
        )
    };
    // The worker has four cores and 4 GiB.
    let (_, stuck) = live.enqueue(&asks(
        1,
        "3GiB",
        "      - id: wait\n        run: 'exec sleep 3177'\n",
    ));
    let stuck = stuck[0];
    eventually("the step started", Duration::from_secs(120), || {
        sleeping(3177) == 1
    });
    let broken = break_removals();
    let unshare = shim().join("broken-unshare");
    fs::write(&unshare, "").unwrap();
    let unshare = std::mem::DropGuard::new(unshare, |file| {
        let _ = fs::remove_file(file);
    });
    probe.stalled.store(true, Ordering::SeqCst);
    eventually("the lease lost", Duration::from_secs(60), || {
        probe.noticed("LeaseLost")
    });
    probe.stalled.store(false, Ordering::SeqCst);
    eventually("the job ended", Duration::from_secs(90), || {
        live.job(stuck).state == JobState::Terminal(Outcome::InfraFailed)
    });

    live.as_another_organization();
    let (_, large) = live.enqueue(&asks(1, "2GiB", ECHO));
    let (_, small) = live.enqueue(&asks(1, "512MiB", ECHO));
    eventually("the small job ran", Duration::from_secs(120), || {
        live.job(small[0]).state == JobState::Terminal(Outcome::Passed)
    });
    assert!(!probe.inner.state_is_idle(), "nothing was stuck");
    assert_eq!(live.job(large[0]).state, JobState::Queued);

    drop((unshare, broken));
    eventually("the large job ran", Duration::from_secs(180), || {
        live.job(large[0]).state == JobState::Terminal(Outcome::Passed)
    });
    live.stop();
}

/// The worker ends while the container of a job is still there: the next one removes it before it takes work, and what the
/// job reserved comes back once.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_container_that_could_not_be_removed_goes_with_the_next_start() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    shim();
    let (mut live, probe) = Live::start(|dir, worker| Probe::start(dir, worker, 0));
    let broken = break_removals();
    let (_, jobs) = live.enqueue(&one_job(ECHO));
    eventually("the removal failed", Duration::from_secs(120), || {
        probe.noticed("CleanupFailed")
    });
    // The worker says so without waiting until the controller has its verdict.
    eventually("the job ended", Duration::from_secs(30), || {
        live.job(jobs[0]).state == JobState::Terminal(Outcome::Passed)
    });
    live.leave();
    drop(probe);
    assert_eq!(podman::owned(live.worker).unwrap().len(), 1);
    drop(broken);

    let probe = live.join(
        |dir, worker| Probe::start(dir, worker, 0),
        5,
        Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
    );
    assert!(probe.noticed("containers_removed: 1"));
    assert!(podman::owned(live.worker).unwrap().is_empty());
    let worker = live.worker;
    eventually("nothing is reserved", Duration::from_secs(60), || {
        let settling = live.store.read(|c| dispatch::settling(c, worker)).unwrap();
        settling.is_empty() && probe.inner.held().is_empty()
    });
    let (_, jobs) = live.enqueue(&one_job(ECHO));
    eventually("the next job ended", Duration::from_secs(120), || {
        live.job(jobs[0]).state == JobState::Terminal(Outcome::Passed)
    });
    assert_eq!(probe.notices_of("Started("), 1, "nothing ran twice");
    live.stop();
}

/// What a job leaves is put away after its verdict, and no lease is about that any more.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_lease_lost_while_the_caches_are_put_away_changes_nothing() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let slow = shim().join("slow-rm");
    let (live, probe) = Live::start(|dir, worker| Probe::start(dir, worker, 0));
    fs::write(&slow, "40").unwrap();
    let _fast = std::mem::DropGuard::new((), |()| {
        let _ = fs::remove_file(&slow);
    });
    let (_, jobs) = live.enqueue(&format!(
        "{}    cache: [{{ name: deps, class: dependencies, key: one, paths: [/deps] }}]\n",
        one_job("      - id: work\n        run: 'echo made > /deps/mark'\n")
    ));
    eventually("the job ended", Duration::from_secs(120), || {
        live.job(jobs[0]).state == JobState::Terminal(Outcome::Passed)
    });
    probe.stalled.store(true, Ordering::SeqCst);
    // The lease the worker knows of ends while the container is still being removed.
    eventually("all is put away", Duration::from_secs(90), || {
        probe.inner.state_is_idle()
    });
    assert!(probe.noticed("Sealed"));
    assert!(!probe.noticed("LeaseLost") && !probe.noticed("CleanupFailed"));
    assert!(podman::owned(live.worker).unwrap().is_empty());
    assert_eq!(live.job(jobs[0]).state, JobState::Terminal(Outcome::Passed));
    live.stop();
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_stop_order_never_holds_the_heartbeat_thread() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let dir = shim();
    let slow = dir.join("slow-rm");
    let (live, probe) = Live::start(|dir, worker| Probe::start(dir, worker, 0));
    let (run, jobs) = live.enqueue(&one_job(
        "      - id: wait\n        run: 'echo started; sleep 300'\n",
    ));
    let job = jobs[0];
    eventually("the step started", Duration::from_secs(120), || {
        live.printed(run, job, "started")
    });
    fs::write(&slow, "3").unwrap();
    let worker = live.worker;
    let attempt = live.attempt(job).unwrap();
    let fence = live.job(job).fence;
    live.store
        .writer()
        .write(move |tx| dispatch::abandon(tx, worker, attempt, fence, UnixMillis::now(), None))
        .unwrap();
    eventually("the stop order", Duration::from_secs(30), || {
        !probe.stops.lock().unwrap().is_empty()
    });
    let held_for = probe.stops.lock().unwrap()[0];
    assert!(
        held_for < Duration::from_millis(500),
        "stop held the heartbeat thread for {held_for:?}"
    );
    eventually("the container removed", Duration::from_secs(30), || {
        podman::owned(worker).unwrap().is_empty()
    });
    fs::remove_file(&slow).unwrap();
    assert_eq!(live.controller().connected(), vec![worker]);
    assert!(probe.noticed("Stopped"));
    live.stop();
}

/// A duplicate offer must never start the attempt again: its workspace already exists.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_repeated_offer_is_acknowledged_again_and_never_started_twice() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let creates = shim().join("creates");
    let _ = fs::remove_file(&creates);
    let (live, probe) = Live::start(|dir, worker| Probe::start(dir, worker, 0));
    probe.hold_specs();
    let (run, jobs) = live.enqueue(&one_job(
        "      - id: work\n        run: 'echo started; sleep 5; echo done'\n",
    ));
    let job = jobs[0];
    eventually("the spec held back", Duration::from_secs(60), || {
        probe.specs_held() > 0
    });
    let offer = probe.offers.lock().unwrap()[0].clone();
    assert_eq!(Some(offer.attempt), live.attempt(job));

    assert!(
        probe.offer_again(&offer),
        "awaiting: not acknowledged again"
    );
    assert_eq!(probe.inner.held(), vec![offer.attempt]);
    probe.release_specs();

    eventually("the step started", Duration::from_secs(120), || {
        live.printed(run, job, "started")
    });
    assert!(probe.offer_again(&offer), "running: not acknowledged again");
    assert_eq!(probe.inner.held(), vec![offer.attempt]);

    eventually("the job ended", Duration::from_secs(120), || {
        matches!(live.job(job).state, JobState::Terminal(_))
    });
    let row = live.job(job);
    assert_eq!(
        (row.state, row.failure_class),
        (JobState::Terminal(Outcome::Passed), None),
        "notices: {:?}",
        probe.notices.lock().unwrap()
    );
    assert!(live.printed(run, job, "done"));
    assert_eq!(live.attempt(job), Some(offer.attempt), "no second attempt");
    eventually("the attempt is put away", Duration::from_secs(60), || {
        probe.notices_of("Finished(") > 0
    });
    assert_eq!(
        (probe.notices_of("Started("), probe.notices_of("Finished(")),
        (1, 1),
        "notices: {:?}",
        probe.notices.lock().unwrap()
    );
    assert!(!probe.noticed("SpecRefused"));
    let created = fs::read_to_string(&creates).unwrap_or_default();
    assert_eq!(created.lines().count(), 1, "podman create calls: {created}");
    eventually("nothing held", Duration::from_secs(30), || {
        probe.inner.held().is_empty()
    });
    live.stop();
}

/// A cancel the controller sends while the worker still waits for the spec must not be lost: the attempt
/// starts canceled and never runs its steps.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_cancel_that_arrives_before_the_spec_cancels_the_attempt() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    shim();
    let (live, probe) = Live::start(|dir, worker| Probe::start(dir, worker, 0));
    probe.hold_specs();
    let (run, jobs) = live.enqueue(&one_job(
        "      - id: work\n        run: 'echo must-not-run; sleep 5'\n",
    ));
    let job = jobs[0];
    eventually("the spec held back", Duration::from_secs(60), || {
        probe.specs_held() > 0
    });
    let (tenant, id) = (live.tenant, job);
    live.store
        .writer()
        .write(move |tx| dispatch::cancel(tx, tenant, id, UnixMillis::now()))
        .unwrap();
    eventually(
        "the cancel reached the worker",
        Duration::from_secs(30),
        || probe.cancels.load(Ordering::SeqCst) >= 1,
    );
    probe.release_specs();
    eventually("the job canceled", Duration::from_secs(60), || {
        matches!(live.job(job).state, JobState::Terminal(_))
    });
    let row = live.job(job);
    assert_eq!(
        (row.state, row.failure_class),
        (
            JobState::Terminal(Outcome::Canceled),
            Some(sentinel_core::FailureClass::Canceled)
        ),
        "notices: {:?}",
        probe.notices.lock().unwrap()
    );
    assert!(!live.printed(run, job, "must-not-run"));
    eventually("nothing held", Duration::from_secs(30), || {
        probe.inner.held().is_empty()
    });
    live.stop();
}

/// A busy machine takes a while to remove a container. That is no failure to report and leaves none behind.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_removal_that_takes_its_time_is_waited_for() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let slow = shim().join("slow-rm");
    let (live, probe) = Live::start(|dir, worker| Probe::start(dir, worker, 0));
    fs::write(&slow, "15").unwrap();
    let _fast = std::mem::DropGuard::new((), |()| {
        let _ = fs::remove_file(&slow);
    });
    let (_, jobs) = live.enqueue(&one_job("      - id: work\n        run: 'echo done'\n"));
    eventually("the job ended", Duration::from_secs(120), || {
        live.job(jobs[0]).state == JobState::Terminal(Outcome::Passed)
    });
    eventually("nothing held", Duration::from_secs(60), || {
        probe.inner.state_is_idle()
    });
    assert!(!probe.noticed("CleanupFailed"));
    assert!(podman::owned(live.worker).unwrap().is_empty());
    live.stop();
}

/// The removal takes longer than the worker waits for one after a verdict: the job stays passed, what it reserved is given
/// back, and the container goes once removals work again.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_slow_removal_fails_no_job_and_keeps_no_capacity() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let slow = shim().join("slow-rm");
    let (live, probe) = Live::start(|dir, worker| Probe::start(dir, worker, 0));
    fs::write(&slow, "75").unwrap();
    let _fast = std::mem::DropGuard::new((), |()| {
        let _ = fs::remove_file(&slow);
    });
    let worker = live.worker;
    let (_, jobs) = live.enqueue(&one_job("      - id: work\n        run: 'echo done'\n"));
    eventually("the job ended", Duration::from_secs(120), || {
        matches!(live.job(jobs[0]).state, JobState::Terminal(_))
    });
    let ended = Instant::now();
    assert_eq!(live.job(jobs[0]).state, JobState::Terminal(Outcome::Passed));
    eventually("the capacity is free", Duration::from_secs(90), || {
        let settling = live.store.read(|c| dispatch::settling(c, worker)).unwrap();
        settling.is_empty() && probe.inner.state_is_idle()
    });
    println!("free after {:?}", ended.elapsed());
    assert!(probe.noticed("CleanupFailed"), "the removal was not slow");
    assert!(!podman::owned(worker).unwrap().is_empty());
    fs::write(&slow, "15").unwrap();
    let (_, jobs) = live.enqueue(&one_job("      - id: work\n        run: 'echo again'\n"));
    eventually("the next job ended", Duration::from_secs(120), || {
        live.job(jobs[0]).state == JobState::Terminal(Outcome::Passed)
    });
    eventually("the containers are gone", Duration::from_secs(150), || {
        podman::owned(worker).unwrap().is_empty()
    });
    println!("gone after {:?}", ended.elapsed());
    assert_eq!(live.controller().connected(), vec![worker]);
    live.stop();
}

/// While Podman copies an image for a user mapping, every other call of it waits for the store's lock: `ps`, `image exists`
/// and `run` took as long as the copy, 88 s for a Go toolchain with Podman 5.7.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_job_waits_for_an_image_that_is_being_prepared_and_says_so() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let dir = shim();
    let (slow, beside) = (dir.join("slow-copy"), dir.join("beside-copy"));
    let _ = fs::remove_file(&beside);
    let (live, probe) = Live::start(|dir, worker| Probe::start(dir, worker, 0));
    let (_, jobs) = live.enqueue(&one_job("      - id: work\n        run: 'true'\n"));
    eventually("the image is here", Duration::from_secs(120), || {
        live.job(jobs[0]).state == JobState::Terminal(Outcome::Passed)
            && podman::owned(live.worker).unwrap().is_empty()
    });

    fs::write(&slow, "").unwrap();
    let _fast = std::mem::DropGuard::new((), |()| {
        let _ = fs::remove_file(&slow);
    });
    probe.inner.set_runner_policy(runner::Policy {
        image: runner::Image::parse(&format!("{IMAGE}@{DIGEST}")),
        ..Default::default()
    });
    probe.inner.prepare_runner_image();
    eventually("the copy began", Duration::from_secs(30), || {
        dir.join("copying").exists()
    });
    let (run, jobs) = live.enqueue(&one_job("      - id: work\n        run: 'echo done'\n"));
    eventually("the job says why it waits", Duration::from_secs(30), || {
        live.printed(run, jobs[0], "preparing an image")
    });
    std::thread::sleep(Duration::from_secs(3));
    let calls = fs::read_to_string(&beside).unwrap_or_default();
    assert!(
        !calls.contains("sentinel-"),
        "started beside the copy: {calls}"
    );
    assert!(!matches!(live.job(jobs[0]).state, JobState::Terminal(_)));

    fs::remove_file(&slow).unwrap();
    eventually("the job ended", Duration::from_secs(60), || {
        matches!(live.job(jobs[0]).state, JobState::Terminal(_))
    });
    assert_eq!(live.job(jobs[0]).state, JobState::Terminal(Outcome::Passed));
    assert!(live.printed(run, jobs[0], "done"));
    assert!(probe.noticed("RunnerImageReady"));
    live.stop();
}

/// The next job waits for the cache, and not for the end of the container that filled it.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_cache_is_there_for_the_next_job_before_the_container_that_filled_it_is_gone() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let slow = shim().join("slow-rm");
    let (live, probe) = Live::start(|dir, worker| Probe::start(dir, worker, 0));
    fs::write(&slow, "25").unwrap();
    let _fast = std::mem::DropGuard::new((), |()| {
        let _ = fs::remove_file(&slow);
    });
    let job = format!(
        "{}    cache: [{{ name: deps, class: dependencies, key: one, paths: [/deps] }}]\n",
        one_job(
            "      - id: work\n        run: 'cat /deps/mark || { echo it-was-cold; sleep 20; }; echo it-was-warm > /deps/mark'\n"
        )
    );
    let ended = |job| live.job(job).state == JobState::Terminal(Outcome::Passed);
    let (first_run, first) = live.enqueue(&job);
    eventually("the first job ended", Duration::from_secs(120), || {
        ended(first[0])
    });
    assert!(live.printed(first_run, first[0], "it-was-cold"));
    let (run, second) = live.enqueue(&job);
    eventually("the second job ended", Duration::from_secs(120), || {
        ended(second[0])
    });
    // It waits for a quarter of the first one's 20 s, and the removal takes longer than that.
    assert!(live.printed(run, second[0], "it-was-warm"));
    fs::remove_file(&slow).unwrap();
    eventually("nothing held", Duration::from_secs(90), || {
        probe.inner.state_is_idle()
    });
    live.stop();
}

fn job_with_service(service: &str, steps: &str) -> String {
    format!(
        "{}    services: {{ db: {{ image: {IMAGE}@{DIGEST}, command: sleep 600, {service} }} }}\n",
        one_job(steps)
    )
}

/// Services need a container, and only a worker that states it gets such a job.
fn live_with_services() -> (Live, Arc<Probe>) {
    let able = Capabilities::OS_LINUX.union(Capabilities::ISOLATION_CONTAINER);
    Live::start_with(
        |dir, worker| Probe::start(dir, worker, 0),
        5,
        Capabilities::REQUIRED.union(able),
        None,
    )
}

const ECHO: &str = "      - id: work\n        run: 'echo done'\n";

/// Podman gives up with 125 and these words when others hold its database for too long. No step ran.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_job_whose_service_podman_could_not_start_or_ask_runs_again_by_itself() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let fail = ["fail-start", "fail-exec"].map(|name| shim().join(name));
    let (live, probe) = live_with_services();
    for once in &fail {
        fs::write(once, "").unwrap();
    }
    let (_, jobs) = live.enqueue(&job_with_service("ready: 'true'", ECHO));
    eventually("the job ended", Duration::from_secs(180), || {
        matches!(live.job(jobs[0]).state, JobState::Terminal(_))
    });
    assert!(!fail.iter().any(|once| once.exists()), "nothing failed");
    assert_eq!(
        live.job(jobs[0]).state,
        JobState::Terminal(Outcome::Passed),
        "{:?}",
        live.job(jobs[0]).failure_class
    );
    assert_eq!(probe.offers.lock().unwrap().len(), 3);
    live.stop();
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn what_podman_takes_to_ask_a_service_is_not_the_services_time() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let slow = shim().join("slow-exec");
    let (live, probe) = live_with_services();
    fs::write(&slow, "8").unwrap();
    let _fast = std::mem::DropGuard::new((), |()| {
        let _ = fs::remove_file(&slow);
    });
    let (_, jobs) = live.enqueue(&job_with_service("ready: 'true', timeout: 3s", ECHO));
    eventually("the job ended", Duration::from_secs(120), || {
        matches!(live.job(jobs[0]).state, JobState::Terminal(_))
    });
    assert_eq!(
        live.job(jobs[0]).state,
        JobState::Terminal(Outcome::Passed),
        "{:?}",
        live.job(jobs[0]).failure_class
    );
    assert_eq!(probe.offers.lock().unwrap().len(), 1);
    live.stop();
}

/// Podman made the container and then failed, and so did its removal.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn the_container_of_a_failed_start_goes_although_its_first_removal_failed() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let dir = shim();
    let (fail_run, fail_rm) = (dir.join("fail-run"), dir.join("fail-rm"));
    let (live, probe) = Live::start(|dir, worker| Probe::start(dir, worker, 0));
    fs::write(&fail_run, "").unwrap();
    fs::write(&fail_rm, "").unwrap();
    let (_, jobs) = live.enqueue(&one_job(ECHO));
    eventually("the job ended", Duration::from_secs(120), || {
        live.job(jobs[0]).state == JobState::Terminal(Outcome::Passed)
    });
    assert!(!fail_run.exists() && !fail_rm.exists());
    assert_eq!(probe.offers.lock().unwrap().len(), 2);
    eventually("the containers are gone", Duration::from_secs(90), || {
        podman::owned(live.worker).unwrap().is_empty()
    });
    live.stop();
}

/// A removal that takes longer than ten seconds is a slow one, not a failed one: the worker would start over with a pause.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_starting_worker_is_patient_with_the_removal_of_what_was_left() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let slow = shim().join("slow-rm");
    let temp = tempfile::tempdir().unwrap();
    let (root, worker, attempt) = (
        temp.path(),
        sentinel_core::WorkerId::new(),
        AttemptId::new(),
    );
    let workspace = root.join("workspaces").join(attempt.to_string());
    fs::create_dir_all(&workspace).unwrap();
    let left = podman::Container::start(
        root,
        worker,
        attempt,
        &format!("{IMAGE}@{DIGEST}"),
        podman::Limits {
            cpu_millis: 1_000,
            memory_bytes: 128 << 20,
            pids: 64,
            disk_bytes: 1 << 30,
            lifetime_secs: 600,
        },
        &workspace,
        &[],
        &podman::Store::Shared,
        podman::Network::None,
    )
    .unwrap();
    std::mem::forget(left);
    fs::write(&slow, "14").unwrap();
    let _fast = std::mem::DropGuard::new((), |()| {
        let _ = fs::remove_file(&slow);
    });
    let recovered = sentinel_worker::recovery::recover(root, worker);
    assert!(podman::owned(worker).unwrap().is_empty());
    assert_eq!(recovered.unwrap().0.containers_removed, 1);
}

/// The services share nothing with the job that a cache is made from.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_slow_removal_of_the_services_does_not_hold_back_the_caches() {
    require_podman();
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let slow = shim().join("slow-rm");
    let (live, probe) = live_with_services();
    fs::write(&slow, "20").unwrap();
    let _fast = std::mem::DropGuard::new((), |()| {
        let _ = fs::remove_file(&slow);
    });
    let (_, jobs) = live.enqueue(&format!(
        "{}    cache: [{{ name: deps, class: dependencies, key: one, paths: [/deps] }}]\n",
        job_with_service(
            "ready: 'true'",
            "      - id: work\n        run: 'echo made > /deps/mark'\n"
        )
    ));
    eventually("the job ended", Duration::from_secs(120), || {
        live.job(jobs[0]).state == JobState::Terminal(Outcome::Passed)
    });
    eventually("the cache is stored", Duration::from_secs(90), || {
        probe.noticed("Sealed")
    });
    assert!(
        !podman::owned(live.worker).unwrap().is_empty(),
        "the services were removed first"
    );
    fs::remove_file(&slow).unwrap();
    live.stop();
}
