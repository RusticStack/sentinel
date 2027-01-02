use std::{
    assert_matches,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_auth::secret::Secret;
use sentinel_core::{
    AttemptId, Event, FailureClass, Fence, JobState, Outcome, PoolId, RepoId, RunId, TenantId,
    UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions as P, Principal},
};
use sentinel_link::{
    Error,
    controller::{Controller, RECONCILE_INTERVAL},
    identity::Identity,
    session::{self, Capacity, Executor, Offer, Rejection},
    tls, worker,
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::cache::Trust;
use sentinel_protocol::logs::{Frame, Stream};
use sentinel_protocol::negotiate::{Arch, Capabilities, Hello, ProtocolVersion, SUPPORTED_MAX};
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind, provisioning},
    dispatch,
    logs::LogStore,
    runs,
    tenancy::{self, PoolKind},
    touched, workers,
};

const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const CAPACITY: Capacity = Capacity {
    cpu_millis: 4_000,
    memory_bytes: 8 << 30,
};

struct Deployment {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    logs: Arc<LogStore>,
    objects: Arc<sentinel_store::objects::Objects>,
    controller: Option<Controller>,
    identity_files: (std::path::PathBuf, std::path::PathBuf),
    tenant: TenantId,
    repo: RepoId,
    pool: PoolId,
}

fn deployment() -> Deployment {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let (root, tenant, repo, pool) = (UserId::new(), TenantId::new(), RepoId::new(), PoolId::new());
    store
        .writer()
        .write(move |tx| {
            provisioning::insert_human(tx, root, "Root", true, UnixMillis(1))?;
            auth::create_namespace(
                tx,
                Principal::new(root, P::ALL, None, None),
                tenant,
                Namespace::parse("acme").unwrap(),
                NamespaceKind::Organization,
                UnixMillis(1),
            )?;
            sentinel_store::jobs::insert_repo(tx, tenant, repo, "app", UnixMillis(1))?;
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                pool,
                "builders",
                PoolKind::Dedicated(tenant),
                UnixMillis(1),
            )
        })
        .unwrap();
    let identity = Identity::generate("controller").unwrap();
    let files = (dir.path().join("c.crt"), dir.path().join("c.key"));
    identity.save(&files.0, &files.1).unwrap();
    let logs = Arc::new(LogStore::open(dir.path().join("logs")).unwrap());
    let objects =
        Arc::new(sentinel_store::objects::Objects::open(dir.path().join("objects")).unwrap());
    let controller = Controller::start(
        Arc::clone(&store),
        Arc::clone(&logs),
        Arc::clone(&objects),
        identity,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    Deployment {
        _dir: dir,
        store,
        logs,
        objects,
        controller: Some(controller),
        identity_files: files,
        tenant,
        repo,
        pool,
    }
}

impl Deployment {
    fn controller(&self) -> &Controller {
        self.controller.as_ref().unwrap()
    }

    fn enrollment(&self, lifetime_ms: i64) -> Secret {
        let pool = self.pool;
        self.store
            .writer()
            .write(move |tx| {
                workers::issue_enrollment(
                    tx,
                    Authority::HostLocal,
                    pool,
                    lifetime_ms,
                    UnixMillis::now(),
                )
            })
            .unwrap()
            .secret
    }

    fn connect(
        &self,
        identity: Identity,
        worker: WorkerId,
        enrollment: Option<&Secret>,
    ) -> Result<session::Link, Error> {
        if let Some(secret) = enrollment {
            sentinel_link::testing::enroll(&self.store, secret, worker, &identity).unwrap();
        }
        let config = tls::client(identity, self.controller().fingerprint()).unwrap();
        let mut link = session::connect(
            &self.controller().local_addr().into(),
            &Default::default(),
            &config,
            worker,
            hello(),
            CAPACITY,
        )?;
        link.send_profile(&sentinel_protocol::negotiate::Profile {
            disk_bytes: 64 << 30,
            ..Default::default()
        })?;
        Ok(link)
    }

    fn run(&self, yaml: &str) -> (RunId, Vec<JobId>) {
        let (tenant, repo, run) = (self.tenant, self.repo, RunId::new());
        let spec = RunSpec::new(
            PinnedSource::new("https://github.com/o/r.git", SHA, Some("refs/heads/main")).unwrap(),
            compile_str(yaml).unwrap(),
        )
        .unwrap();
        let ids = self
            .store
            .writer()
            .write(move |tx| {
                let ids = runs::create_run(tx, tenant, repo, run, &spec, UnixMillis::now())?;
                for job in &ids {
                    runs::resolve_image(tx, tenant, *job, DIGEST, "linux/amd64")?;
                }
                Ok(ids)
            })
            .unwrap();
        self.controller().wake();
        (run, ids)
    }

    fn state(&self, job: JobId) -> JobState {
        let tenant = self.tenant;
        self.store
            .read(|c| sentinel_store::jobs::get_job(c, tenant, job))
            .unwrap()
            .state
    }
}

use sentinel_core::JobId;

fn hello() -> Hello {
    Hello {
        protocol_min: ProtocolVersion(1),
        protocol_max: SUPPORTED_MAX,
        capabilities: Capabilities::REQUIRED
            .union(Capabilities::OS_LINUX)
            .union(Capabilities::REFLINK),
        arch: Arch::X86_64,
        software: "test".into(),
    }
}

type SpecRecord = (AttemptId, Option<session::JobContext>, Vec<u8>);

struct Recorder {
    taken: Mutex<Option<(Offer, Instant)>>,
    offers: Mutex<mpsc::Sender<(Offer, Instant)>>,
    held: Mutex<Vec<AttemptId>>,
    stopped: Mutex<Vec<AttemptId>>,
    canceled: Mutex<Vec<AttemptId>>,
    renewed: AtomicI64,
    decline_once: Mutex<Vec<JobId>>,
    reporter: Mutex<Option<session::Reporter>>,
    specs: Mutex<Vec<SpecRecord>>,
    log_acks: Mutex<Vec<(AttemptId, u64)>>,
    log_refusals: Mutex<Vec<AttemptId>>,
    log_ends: Mutex<Vec<AttemptId>>,
    artifact_held: Mutex<Vec<(AttemptId, String, Vec<u32>)>>,
    artifact_grants: Mutex<Vec<(AttemptId, String)>>,
    artifact_verdicts: Mutex<Vec<(AttemptId, String, session::ArtifactCode)>>,
}

impl Recorder {
    fn new() -> (Arc<Recorder>, mpsc::Receiver<(Offer, Instant)>) {
        let (tx, rx) = mpsc::channel();
        (
            Arc::new(Recorder {
                taken: Mutex::new(None),
                offers: Mutex::new(tx),
                held: Mutex::new(Vec::new()),
                stopped: Mutex::new(Vec::new()),
                canceled: Mutex::new(Vec::new()),
                renewed: AtomicI64::new(0),
                decline_once: Mutex::new(Vec::new()),
                reporter: Mutex::new(None),
                specs: Mutex::new(Vec::new()),
                log_acks: Mutex::new(Vec::new()),
                log_refusals: Mutex::new(Vec::new()),
                log_ends: Mutex::new(Vec::new()),
                artifact_held: Mutex::new(Vec::new()),
                artifact_grants: Mutex::new(Vec::new()),
                artifact_verdicts: Mutex::new(Vec::new()),
            }),
            rx,
        )
    }

    fn release(&self, attempt: AttemptId) {
        self.held.lock().unwrap().retain(|a| *a != attempt);
    }
}

impl Executor for Recorder {
    fn offered(&self, offer: &Offer) -> bool {
        let mut decline = self.decline_once.lock().unwrap();
        let take = match decline.iter().position(|j| *j == offer.job) {
            Some(i) => {
                decline.remove(i);
                false
            }
            None => true,
        };
        let offer = (offer.clone(), Instant::now());
        if take {
            self.held.lock().unwrap().push(offer.0.attempt);
            *self.taken.lock().unwrap() = Some(offer);
        } else {
            let _ = self.offers.lock().unwrap().send(offer);
        }
        take
    }
    fn accepted(&self, _: AttemptId) {
        // Only now does the controller know that the attempt is held here, and what is reported before is stale.
        if let Some(taken) = self.taken.lock().unwrap().take() {
            let _ = self.offers.lock().unwrap().send(taken);
        }
    }
    fn stop(&self, attempt: AttemptId) {
        self.stopped.lock().unwrap().push(attempt);
        self.release(attempt);
    }
    fn cancel(&self, attempt: AttemptId) {
        self.canceled.lock().unwrap().push(attempt);
    }
    fn held(&self) -> Vec<AttemptId> {
        self.held.lock().unwrap().clone()
    }
    fn renewed(&self, until: UnixMillis) {
        self.renewed.store(until.0, Ordering::SeqCst);
    }
    fn attached(&self, reporter: session::Reporter) {
        *self.reporter.lock().unwrap() = Some(reporter);
    }
    fn detached(&self) {
        self.reporter.lock().unwrap().take();
    }
    fn spec(&self, attempt: AttemptId, context: session::JobContext, bytes: Vec<u8>) {
        self.specs
            .lock()
            .unwrap()
            .push((attempt, Some(context), bytes));
    }
    fn no_spec(&self, attempt: AttemptId) {
        self.specs.lock().unwrap().push((attempt, None, Vec::new()));
    }
    fn log_acked(&self, attempt: AttemptId, through: u64) {
        self.log_acks.lock().unwrap().push((attempt, through));
    }
    fn log_refused(&self, attempt: AttemptId) {
        self.log_refusals.lock().unwrap().push(attempt);
    }
    fn log_ended(&self, attempt: AttemptId) {
        self.log_ends.lock().unwrap().push(attempt);
    }
    fn artifact_granted(&self, attempt: AttemptId, name: &str) {
        self.artifact_grants
            .lock()
            .unwrap()
            .push((attempt, name.to_owned()));
    }
    fn artifact_held(&self, attempt: AttemptId, name: &str, held: &[u32]) {
        self.artifact_held
            .lock()
            .unwrap()
            .push((attempt, name.to_owned(), held.to_vec()));
    }
    fn artifact_verdict(&self, attempt: AttemptId, name: &str, code: session::ArtifactCode) {
        self.artifact_verdicts
            .lock()
            .unwrap()
            .push((attempt, name.to_owned(), code));
    }
}

struct WorkerProcess {
    handle: Arc<worker::Handle>,
    events: Arc<Mutex<Vec<String>>>,
    thread: Option<thread::JoinHandle<Result<(), Error>>>,
}

impl WorkerProcess {
    fn start(
        d: &Deployment,
        identity: Identity,
        id: WorkerId,
        enrollment: Option<Secret>,
        executor: Arc<Recorder>,
    ) -> WorkerProcess {
        let handle = Arc::new(worker::Handle::new());
        let events = Arc::new(Mutex::new(Vec::new()));
        let config = worker::Config {
            controller: d.controller().local_addr().into(),
            dialed: Default::default(),
            server: d.controller().fingerprint(),
            also_pinned: Vec::new(),
            worker: id,
            hello: hello(),
            capacity: CAPACITY,
            profile: sentinel_protocol::negotiate::Profile {
                disk_bytes: 64 << 30,
                ..sentinel_protocol::negotiate::Profile::default()
            },
            remote_cache: false,
        };
        let (grip, log) = (Arc::clone(&handle), Arc::clone(&events));
        if let Some(secret) = &enrollment {
            sentinel_link::testing::enroll(&d.store, secret, config.worker, &identity).unwrap();
        }
        let thread = thread::spawn(move || {
            worker::run(config, identity, &*executor, &grip, &|event| {
                log.lock().unwrap().push(format!("{event:?}"));
            })
        });
        WorkerProcess {
            handle,
            events,
            thread: Some(thread),
        }
    }

    fn wait_for(&self, needle: &str, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while self
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.contains(needle))
            .count()
            < count
        {
            assert!(
                Instant::now() < deadline,
                "{:?}",
                self.events.lock().unwrap()
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn stop(mut self) -> Result<(), Error> {
        let asked = Instant::now();
        self.handle.stop();
        let outcome = self.thread.take().unwrap().join().unwrap();
        assert!(asked.elapsed() < Duration::from_secs(2));
        outcome
    }
}

fn eventually(what: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

struct Idle;
impl Executor for Idle {
    fn offered(&self, _: &Offer) -> bool {
        true
    }
    fn stop(&self, _: AttemptId) {}
    fn cancel(&self, _: AttemptId) {}
    fn held(&self) -> Vec<AttemptId> {
        Vec::new()
    }
    fn renewed(&self, _: UnixMillis) {}
    fn attached(&self, _: session::Reporter) {}
    fn detached(&self) {}
    fn spec(&self, _: AttemptId, _: session::JobContext, _: Vec<u8>) {}
    fn no_spec(&self, _: AttemptId) {}
    fn log_acked(&self, _: AttemptId, _: u64) {}
    fn log_refused(&self, _: AttemptId) {}
}

#[test]
fn an_enrolled_worker_heartbeats_reconnects_and_is_refused_after_revocation() {
    let d = deployment();
    let secret = d.enrollment(60_000);
    let (worker, identity) = (WorkerId::new(), Identity::generate("worker-1").unwrap());
    let (cert, key) = (d._dir.path().join("w.crt"), d._dir.path().join("w.key"));
    identity.save(&cert, &key).unwrap();
    let load = || Identity::load(&cert, &key).unwrap();

    let refused = d.connect(load(), worker, None).unwrap_err();
    assert_matches!(
        refused,
        Error::Rejected(Rejection::NotEnrolled),
        "{refused}"
    );

    let mut link = d.connect(load(), worker, Some(&secret)).unwrap();
    assert_eq!(link.worker, worker);
    assert_eq!(link.negotiated.protocol, SUPPORTED_MAX);
    for _ in 0..3 {
        link.beat(&Idle).unwrap();
    }
    let stored = || {
        d.store
            .read(|conn| workers::authenticate(conn, &load().fingerprint()))
            .unwrap()
    };
    assert_eq!(stored().pool, d.pool);
    // A beat is answered before what it says is written.
    eventually("the beat in the store", || stored().last_seen.is_some());
    assert_eq!(
        d.store
            .read(|c| dispatch::free_capacity(c, worker))
            .unwrap(),
        dispatch::Capacity {
            cpu_millis: 4_000,
            memory_bytes: 8 << 30,
            disk_bytes: 64 << 30
        }
    );
    eventually("fleet registration", || {
        d.controller().connected() == vec![worker]
    });
    drop(link);
    eventually("fleet removal", || d.controller().connected().is_empty());

    let mut again = d.connect(load(), worker, None).unwrap();
    again.beat(&Idle).unwrap();
    drop(again);

    d.store
        .writer()
        .write(move |tx| workers::revoke(tx, Authority::HostLocal, worker, UnixMillis::now()))
        .unwrap();
    let refused = d.connect(load(), worker, None).unwrap_err();
    assert_matches!(refused, Error::Rejected(Rejection::Revoked), "{refused}");
    assert!(refused.to_string().contains("revoked"), "{refused}");
    eventually("rejection count", || {
        d.controller().stats().rejected.load(Ordering::SeqCst) == 2
    });
    assert_eq!(d.controller().stats().admitted.load(Ordering::SeqCst), 2);
    assert_eq!(
        d.controller()
            .stats()
            .revoked_refused
            .load(Ordering::SeqCst),
        1
    );
}

/// No table says who is connected, so the lists of workers learn it from the session itself.
#[test]
fn a_worker_that_leaves_or_comes_back_is_a_change_of_that_worker() {
    let d = deployment();
    let secret = d.enrollment(60_000);
    let (worker, identity) = (WorkerId::new(), Identity::generate("worker-1").unwrap());
    let (cert, key) = (d._dir.path().join("w.crt"), d._dir.path().join("w.key"));
    identity.save(&cert, &key).unwrap();
    let load = || Identity::load(&cert, &key).unwrap();
    let told = || {
        let mut marks = Vec::new();
        d.store.touched().take(&mut marks);
        marks
            .iter()
            .any(|m| m.scope == touched::Scope::Worker(*worker.as_bytes()))
    };
    let connected = || d.controller().connected() == vec![worker];
    let mut link = d.connect(load(), worker, Some(&secret)).unwrap();
    link.beat(&Idle).unwrap();
    eventually("fleet registration", connected);
    eventually("the first session", told);
    // A beat is answered before what it says is recorded, and the first says that the worker was seen.
    let settle = || thread::sleep(Duration::from_millis(500));
    settle();
    told();
    link.beat(&Idle).unwrap();
    settle();
    assert!(!told(), "a heartbeat is no change");
    drop(link);
    eventually("the end of the session", told);
    let _again = d.connect(load(), worker, None).unwrap();
    eventually("the next session", told);
}

/// One certificate is one worker: presenting it under another worker's identifier is refused as an identity
/// conflict and changes nothing.
#[test]
fn a_certificate_that_belongs_to_another_worker_is_refused() {
    let d = deployment();
    let (first, second) = (WorkerId::new(), WorkerId::new());
    let identity = Identity::generate("first").unwrap();
    let (cert, key) = (d._dir.path().join("f.crt"), d._dir.path().join("f.key"));
    identity.save(&cert, &key).unwrap();
    let load = || Identity::load(&cert, &key).unwrap();
    let secret = d.enrollment(60_000);
    drop(d.connect(load(), first, Some(&secret)).unwrap());
    // The controller counts an admission in its own accept task, so the count is sampled only once
    // that first session is counted; read earlier, it would rise under the refusals below.
    eventually("the first admission", || {
        d.controller().stats().admitted.load(Ordering::SeqCst) == 1
    });
    let before = d.controller().stats().admitted.load(Ordering::SeqCst);

    // The same certificate under another worker identifier: a copy of the identity, not a reconnect.
    let copied = d.connect(load(), second, None).unwrap_err();
    assert_matches!(copied, Error::Rejected(Rejection::Identity), "{copied}");
    // The refusal admitted nothing and did not change the enrolled worker; the real machine reconnects.
    assert_eq!(
        d.controller().stats().admitted.load(Ordering::SeqCst),
        before
    );
    drop(d.connect(load(), first, None).unwrap());
    assert!(!d.store.read(move |c| workers::revoked(c, first)).unwrap());
}

/// A controller whose certificate was replaced does not answer the old knock, so a worker that pins both tries the
/// next one.
#[test]
fn a_worker_finds_the_controller_by_any_certificate_it_pins() {
    let d = deployment();
    let retired = Identity::generate("retired").unwrap().fingerprint();
    let (worker, identity) = (WorkerId::new(), Identity::generate("w").unwrap());
    sentinel_link::testing::enroll(&d.store, &d.enrollment(60_000), worker, &identity).unwrap();
    let handle = Arc::new(worker::Handle::new());
    let config = worker::Config {
        controller: d.controller().local_addr().into(),
        dialed: Default::default(),
        server: retired,
        also_pinned: vec![d.controller().fingerprint()],
        worker,
        hello: hello(),
        capacity: CAPACITY,
        profile: Default::default(),
        remote_cache: false,
    };
    let grip = Arc::clone(&handle);
    let running = thread::spawn(move || worker::run(config, identity, &Idle, &grip, &|_| {}));
    eventually("the session", || d.controller().connected() == vec![worker]);
    handle.stop();
    running.join().unwrap().unwrap();

    let current = d.controller().fingerprint();
    for pins in [Vec::new(), vec![current; tls::MAX_PINS + 1]] {
        assert!(tls::client_pinned(Identity::generate("w").unwrap(), &pins).is_err());
    }
}

#[test]
fn a_controller_other_than_the_pinned_one_does_not_answer() {
    let d = deployment();
    let wrong = Identity::generate("not-the-controller")
        .unwrap()
        .fingerprint();
    let failure = session::connect(
        &d.controller().local_addr().into(),
        &Default::default(),
        &tls::client(Identity::generate("w").unwrap(), wrong).unwrap(),
        WorkerId::new(),
        hello(),
        CAPACITY,
    )
    .unwrap_err();
    assert_matches!(failure, Error::NoAnswer, "{failure}");
}

/// A controller and a worker from different releases meet at the highest protocol both speak. A pair
/// with nothing in common is refused as a value, the refusal says which side has to move, and the
/// enrolled worker keeps the protocol it last negotiated: a refused hello renegotiates nothing.
#[test]
fn a_worker_from_another_release_is_refused_and_told_which_side_must_move() {
    let d = deployment();
    let secret = d.enrollment(60_000);
    let worker = WorkerId::new();
    let identity = Identity::generate("w").unwrap();
    let fingerprint = identity.fingerprint();
    let (cert, key) = (d._dir.path().join("w.crt"), d._dir.path().join("w.key"));
    identity.save(&cert, &key).unwrap();
    drop(d.connect(identity, worker, Some(&secret)).unwrap());
    let stored = || {
        d.store
            .read(move |c| Ok(workers::authenticate(c, &fingerprint)?.negotiated.protocol))
            .unwrap()
    };
    assert_eq!(stored(), ProtocolVersion(hello().protocol_max.0));

    let offer = |min: u16, max: u16| -> Error {
        let config = tls::client(
            Identity::load(&cert, &key).unwrap(),
            d.controller().fingerprint(),
        )
        .unwrap();
        session::connect(
            &d.controller().local_addr().into(),
            &Default::default(),
            &config,
            worker,
            Hello {
                protocol_min: ProtocolVersion(min),
                protocol_max: ProtocolVersion(max),
                ..hello()
            },
            CAPACITY,
        )
        .unwrap_err()
    };

    // Older than anything this controller serves: the worker is the one to upgrade.
    let behind = offer(0, 0);
    let Error::Rejected(why) = &behind else {
        panic!("expected a refusal, got {behind}");
    };
    assert_eq!(
        *why,
        Rejection::UnsupportedVersion {
            supported_min: sentinel_protocol::negotiate::SUPPORTED_MIN.0,
            supported_max: SUPPORTED_MAX.0,
            upgrade_worker: true,
        }
    );
    assert!(
        why.reason().contains("upgrade the worker"),
        "{}",
        why.reason()
    );

    // Newer than anything this controller serves (a rolled-back controller): it is the one to upgrade.
    let ahead = offer(SUPPORTED_MAX.0 + 1, SUPPORTED_MAX.0 + 2);
    let Error::Rejected(why) = &ahead else {
        panic!("expected a refusal, got {ahead}");
    };
    assert_matches!(
        why,
        Rejection::UnsupportedVersion {
            upgrade_worker: false,
            ..
        }
    );
    assert!(
        why.reason().contains("upgrade the controller"),
        "{}",
        why.reason()
    );

    // Neither refusal renegotiated anything: the enrolled worker keeps the version it last spoke.
    assert_eq!(stored(), ProtocolVersion(hello().protocol_max.0));
}

const PIPELINE: &str = "schema: 1
on: [push]
jobs:
  build:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB }
    steps: [{ id: s, run: 'true' }]
  lint:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB }
    steps: [{ id: s, run: 'true' }]
  test:
    image: alpine:3
    needs: [build]
    resources: { cpu: 2, memory: 2GiB }
    steps: [{ id: s, run: 'true' }]
";

#[test]
fn queued_work_reaches_a_connected_worker_on_the_wake_and_completion_queues_dependents() {
    let d = deployment();
    let secret = d.enrollment(60_000);
    let (recorder, offers) = Recorder::new();
    let id = WorkerId::new();
    let process = WorkerProcess::start(
        &d,
        Identity::generate("w").unwrap(),
        id,
        Some(secret),
        Arc::clone(&recorder),
    );
    process.wait_for("Connected", 1);
    eventually("fleet", || d.controller().connected() == vec![id]);

    let woken = Instant::now();
    let (_, ids) = d.run(PIPELINE);
    let (build, lint, test) = (ids[0], ids[1], ids[2]);
    let first = offers.recv_timeout(Duration::from_secs(5)).unwrap();
    let second = offers.recv_timeout(Duration::from_secs(5)).unwrap();
    let latency = second.1.duration_since(woken);
    assert!(
        latency < RECONCILE_INTERVAL / 2,
        "offers took {latency:?}; the wake did not fire"
    );
    let mut placed = [first.0.job, second.0.job];
    placed.sort();
    let mut expected = [build, lint];
    expected.sort();
    assert_eq!(placed, expected);
    assert_eq!(first.0.image_digest, DIGEST);
    assert!(offers.recv_timeout(Duration::from_millis(300)).is_err());
    assert_eq!(d.state(test), JobState::Blocked);

    eventually("acknowledgements", || {
        d.controller().stats().acknowledged.load(Ordering::SeqCst) == 2
    });
    let held = d.store.read(|c| dispatch::held_by(c, id)).unwrap();
    assert_eq!(held.len(), 2);
    assert!(held.iter().all(|h| h.acknowledged));
    assert_eq!(
        d.store
            .read(|c| dispatch::free_capacity(c, id))
            .unwrap()
            .cpu_millis,
        2_000
    );
    assert_eq!(d.state(build), JobState::Leased);

    let build_attempt = if first.0.job == build {
        &first.0
    } else {
        &second.0
    };
    let (attempt, fence) = (build_attempt.attempt, build_attempt.fence);
    let reporter = recorder.reporter.lock().unwrap().clone().unwrap();
    reporter.need_spec(attempt).unwrap();
    eventually("spec", || !recorder.specs.lock().unwrap().is_empty());
    let (spec_attempt, context, bytes) = recorder.specs.lock().unwrap()[0].clone();
    assert_eq!(spec_attempt, attempt);
    let spec = RunSpec::decode(&bytes).unwrap();
    assert_eq!(spec.pipeline.jobs.len(), 3);
    let context = context.unwrap();
    assert_eq!((context.job, context.job_name.as_str()), (build, "build"));
    assert_eq!(context.repo_name, "app");
    assert_eq!(context.sha, SHA);
    assert!(context.needs.is_empty() && !context.cancelled);
    assert_eq!(context.tenant, d.tenant);
    assert_eq!(context.trust, Trust::Unprotected);
    reporter.need_spec(AttemptId::new()).unwrap();
    eventually("no spec", || recorder.specs.lock().unwrap().len() == 2);
    assert!(recorder.specs.lock().unwrap()[1].2.is_empty());

    let (run, job) = (build_attempt.run, build_attempt.job);
    let text = |seq: u64, s: &str| Frame {
        seq,
        step: 0,
        stream: Stream::Stdout,
        bytes: s.as_bytes().to_vec(),
    };
    reporter.log(attempt, &text(1, "one\n")).unwrap();
    reporter.log(attempt, &text(2, "two\n")).unwrap();
    eventually("log acks", || {
        recorder.log_acks.lock().unwrap().last() == Some(&(attempt, 2))
    });
    let tail = d.logs.tail(run, job, attempt, 0, 10, None).unwrap();
    assert_eq!(tail.frames.len(), 2);
    assert!(!tail.complete);
    let acked = recorder.log_acks.lock().unwrap().len();
    reporter.log(attempt, &text(2, "two\n")).unwrap();
    eventually("duplicate acked", || {
        recorder.log_acks.lock().unwrap().len() == acked + 1
    });
    assert_eq!(
        d.logs
            .tail(run, job, attempt, 0, 10, None)
            .unwrap()
            .frames
            .len(),
        2
    );
    reporter.log(attempt, &text(9, "nine\n")).unwrap();
    eventually("jump stored", || {
        recorder.log_acks.lock().unwrap().last() == Some(&(attempt, 9))
    });
    let foreign = AttemptId::new();
    reporter.log(foreign, &text(1, "x")).unwrap();
    eventually("foreign refused", || {
        recorder.log_refusals.lock().unwrap().as_slice() == [foreign]
    });
    assert_matches!(
        d.logs.tail(run, job, foreign, 0, 10, None),
        Err(sentinel_store::Error::NotFound)
    );
    reporter.log_end(attempt, 2, &[]).unwrap();
    eventually("short end refused", || {
        recorder.log_refusals.lock().unwrap().as_slice() == [foreign, attempt]
    });
    reporter.log_end(attempt, 9, &[]).unwrap();
    eventually("log complete", || {
        d.logs
            .tail(run, job, attempt, 0, 10, None)
            .unwrap()
            .complete
    });
    assert_eq!(
        d.logs.tail(run, job, attempt, 0, 10, None).unwrap().gaps,
        vec![(3, 8)]
    );
    eventually("only the accepted end acknowledged", || {
        recorder.log_ends.lock().unwrap().as_slice() == [attempt]
    });

    recorder.release(attempt);
    for event in [
        Event::StepsStarted,
        Event::FinalizationStarted,
        Event::Passed,
    ] {
        reporter.report(attempt, fence, event).unwrap();
    }
    let woken = Instant::now();
    eventually("terminal", || {
        d.state(build) == JobState::Terminal(Outcome::Passed)
    });
    reporter.report(attempt, Fence(0), Event::Passed).unwrap();
    eventually("stale report counted", || {
        d.controller().stats().stale_reports.load(Ordering::SeqCst) == 1
    });
    let third = offers.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(third.0.job, test);
    assert!(third.1.duration_since(woken) < RECONCILE_INTERVAL / 2);
    assert_eq!(third.0.cpu_millis, 2_000);

    let before = recorder.renewed.load(Ordering::SeqCst);
    eventually("renewal", || {
        recorder.renewed.load(Ordering::SeqCst) > before
    });
    assert!(recorder.stopped.lock().unwrap().is_empty());

    let (test_attempt, test_fence) = (third.0.attempt, third.0.fence);
    let tenant = d.tenant;
    assert_eq!(
        d.store
            .writer()
            .write(move |tx| dispatch::cancel(tx, tenant, test, UnixMillis::now()))
            .unwrap(),
        dispatch::Cancelled::Requested
    );
    eventually("cancel delivered", || {
        recorder.canceled.lock().unwrap().contains(&test_attempt)
    });
    assert_eq!(d.state(test), JobState::Leased);
    reporter
        .report(
            test_attempt,
            test_fence,
            Event::Failed(sentinel_core::FailureClass::Canceled),
        )
        .unwrap();
    eventually("canceled", || {
        d.state(test) == JobState::Terminal(Outcome::Canceled)
    });
    recorder.release(test_attempt);

    let (lint_attempt, lint_fence) = if first.0.job == lint {
        (first.0.attempt, first.0.fence)
    } else {
        (second.0.attempt, second.0.fence)
    };
    reporter
        .abandon(lint_attempt, Fence(lint_fence.0 + 7))
        .unwrap();
    eventually("stale abandon counted", || {
        d.controller().stats().stale_reports.load(Ordering::SeqCst) == 2
    });
    assert_eq!(d.state(lint), JobState::Leased);
    reporter.abandon(lint_attempt, lint_fence).unwrap();
    eventually("abandoned", || {
        d.state(lint) == JobState::Terminal(Outcome::InfraFailed)
    });
    // Counted only after the change of state is stored.
    eventually("abandon counted", || {
        d.controller().stats().abandoned.load(Ordering::SeqCst) == 1
    });
    recorder.release(lint_attempt);

    process.stop().unwrap();
    eventually("fleet removal", || d.controller().connected().is_empty());
    assert!(
        d.store
            .read(|c| dispatch::held_by(c, id))
            .unwrap()
            .is_empty()
    );
}

const ONE_JOB: &str = "schema: 1
on: [push]
jobs:
  only:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB }
    steps: [{ id: s, run: 'true' }]
";

/// Starts a worker, runs one job to an acknowledged lease, then records a cancel and hints
/// the controller just after a renewal; returns how long the cancel took to reach the worker.
fn cancel_latency() -> Duration {
    let d = deployment();
    let secret = d.enrollment(60_000);
    let (recorder, offers) = Recorder::new();
    let id = WorkerId::new();
    let process = WorkerProcess::start(
        &d,
        Identity::generate("w").unwrap(),
        id,
        Some(secret),
        Arc::clone(&recorder),
    );
    let (_, ids) = d.run(ONE_JOB);
    let offer = offers.recv_timeout(Duration::from_secs(5)).unwrap().0;
    eventually("acknowledgement", || {
        d.controller().stats().acknowledged.load(Ordering::SeqCst) == 1
    });
    let before = recorder.renewed.load(Ordering::SeqCst);
    eventually("renewal", || {
        recorder.renewed.load(Ordering::SeqCst) > before
    });
    let (tenant, job) = (d.tenant, ids[0]);
    let asked = Instant::now();
    assert_eq!(
        d.store
            .writer()
            .write(move |tx| dispatch::cancel(tx, tenant, job, UnixMillis::now()))
            .unwrap(),
        dispatch::Cancelled::Requested
    );
    d.controller().cancel_hint();
    eventually("cancel delivered", || {
        recorder.canceled.lock().unwrap().contains(&offer.attempt)
    });
    let latency = asked.elapsed();
    assert_eq!(d.state(job), JobState::Leased);
    process.stop().unwrap();
    latency
}

#[test]
fn a_hinted_cancel_is_pushed_without_waiting_for_its_heartbeat() {
    let latency = cancel_latency();
    // The renewal just landed, so the next heartbeat is about HEARTBEAT_INTERVAL (5 s) away.
    assert!(
        latency < Duration::from_secs(1),
        "pushed cancel took {latency:?}"
    );
}

#[test]
fn a_worker_that_stops_cleanly_leaves_its_running_jobs_lease_in_place() {
    let d = deployment();
    let secret = d.enrollment(60_000);
    let (recorder, offers) = Recorder::new();
    let id = WorkerId::new();
    let process = WorkerProcess::start(
        &d,
        Identity::generate("w").unwrap(),
        id,
        Some(secret),
        Arc::clone(&recorder),
    );
    let (_, ids) = d.run(ONE_JOB);
    let offer = offers.recv_timeout(Duration::from_secs(5)).unwrap().0;
    eventually("attempt held and acknowledged", || {
        d.store
            .read(|c| dispatch::held_by(c, id))
            .unwrap()
            .iter()
            .any(|h| h.attempt == offer.attempt && h.acknowledged)
    });
    process.stop().unwrap();
    eventually("session gone", || d.controller().connected().is_empty());
    // The attempt stays the worker's until its lease lapses: a clean stop reports nothing and releases nothing.
    let held = d.store.read(|c| dispatch::held_by(c, id)).unwrap();
    assert!(held.iter().any(|h| h.attempt == offer.attempt), "{held:?}");
    assert_eq!(d.state(ids[0]), JobState::Leased);
}

#[test]
fn a_declined_offer_returns_to_the_queue_and_is_reoffered_under_a_higher_fence() {
    let d = deployment();
    let secret = d.enrollment(60_000);
    let (recorder, offers) = Recorder::new();
    let id = WorkerId::new();
    let (_, ids) = d.run(
        "schema: 1
on: [push]
jobs:
  only:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB }
    steps: [{ id: s, run: 'true' }]
",
    );
    recorder.decline_once.lock().unwrap().push(ids[0]);
    let process = WorkerProcess::start(
        &d,
        Identity::generate("w").unwrap(),
        id,
        Some(secret),
        Arc::clone(&recorder),
    );
    let declined = offers.recv_timeout(Duration::from_secs(5)).unwrap().0;
    assert_eq!(declined.fence, Fence(1));
    eventually("lapse", || {
        d.controller().stats().lapsed.load(Ordering::SeqCst) == 1
    });
    let again = offers
        .recv_timeout(RECONCILE_INTERVAL + Duration::from_secs(5))
        .unwrap()
        .0;
    assert_eq!(again.job, ids[0]);
    assert_eq!(again.fence, Fence(2));
    assert_ne!(again.attempt, declined.attempt);
    eventually("acknowledgement", || {
        d.controller().stats().acknowledged.load(Ordering::SeqCst) == 1
    });
    let held = d.store.read(|c| dispatch::held_by(c, id)).unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].attempt, again.attempt);
    process.stop().unwrap();
}

#[test]
fn a_dispatcher_with_nothing_to_watch_rests_until_the_store_changes() {
    let d = deployment();
    let passes = || d.controller().stats().passes.load(Ordering::SeqCst);
    let during = |time: Duration| {
        let before = passes();
        thread::sleep(time);
        passes() - before
    };
    eventually("the first pass", || passes() > 0);
    // For what the start itself committed.
    thread::sleep(RECONCILE_INTERVAL);
    assert_eq!(during(RECONCILE_INTERVAL * 3), 0);

    let before = passes();
    d.store.changes().nudge();
    let changed = Instant::now();
    eventually("a pass for the change", || passes() > before);
    assert!(changed.elapsed() < RECONCILE_INTERVAL);

    let (_, ids) = d.run(
        "schema: 1
on: [push]
jobs:
  only:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB }
    steps: [{ id: s, run: 'true' }]
",
    );
    assert_eq!(d.state(ids[0]), JobState::Queued);
    thread::sleep(RECONCILE_INTERVAL);
    assert!(
        during(RECONCILE_INTERVAL * 3) >= 2,
        "a queued job can time out"
    );
}

#[test]
fn an_approval_runs_out_on_time_while_the_dispatcher_rests() {
    let d = deployment();
    let asked = Instant::now();
    let (_, ids) = d.run(
        "schema: 1
on: [push]
jobs:
  only:
    image: alpine:3
    approval: { ask: 'Deploy?', timeout: 7s }
    resources: { cpu: 1, memory: 1GiB }
    steps: [{ id: s, run: 'true' }]
",
    );
    assert_eq!(d.state(ids[0]), JobState::Blocked);
    while !d.state(ids[0]).is_terminal() {
        assert!(asked.elapsed() < Duration::from_secs(9), "late");
        thread::sleep(Duration::from_millis(20));
    }
    assert!(asked.elapsed() >= Duration::from_millis(6_900));
    let passes = d.controller().stats().passes.load(Ordering::SeqCst);
    assert!(passes <= 4, "{passes} passes for one question");
}

#[test]
fn an_unacknowledged_offer_lapses_and_the_late_acknowledgement_is_stale() {
    let d = deployment();
    let secret = d.enrollment(60_000);
    let id = WorkerId::new();
    let mut link = d
        .connect(Identity::generate("w").unwrap(), id, Some(&secret))
        .unwrap();
    eventually("fleet", || d.controller().connected() == vec![id]);
    let (_, ids) = d.run(
        "schema: 1
on: [push]
jobs:
  only:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB }
    steps: [{ id: s, run: 'true' }]
",
    );
    eventually("offer sent", || {
        d.controller().stats().offers.load(Ordering::SeqCst) == 1
    });
    let first = d.store.read(|c| dispatch::held_by(c, id)).unwrap();
    assert_eq!((first.len(), first[0].acknowledged), (1, false));
    thread::sleep(Duration::from_millis(
        dispatch::OFFER_ACK_MS as u64 + RECONCILE_INTERVAL.as_millis() as u64 + 500,
    ));
    eventually("lapse", || {
        d.controller().stats().lapsed.load(Ordering::SeqCst) >= 1
    });
    link.beat(&Idle).unwrap();
    eventually("fresh acknowledgement", || {
        d.store
            .read(|c| dispatch::held_by(c, id))
            .unwrap()
            .iter()
            .any(|h| h.acknowledged && h.fence == Fence(2))
    });
    let held = d.store.read(|c| dispatch::held_by(c, id)).unwrap();
    assert_eq!(held.len(), 1, "{held:?}");
    assert_ne!(held[0].attempt, first[0].attempt);
    assert_eq!(d.state(ids[0]), JobState::Leased);
}

/// A shutdown closes the sessions the controller knows, and a bulk connection is refused without one.
#[test]
fn a_worker_is_welcomed_only_once_the_controller_knows_its_session() {
    let mut d = deployment();
    let identity = Identity::generate("w").unwrap();
    let id = WorkerId::new();
    sentinel_link::testing::enroll(&d.store, &d.enrollment(60_000), id, &identity).unwrap();
    let client = tls::client(identity, d.controller().fingerprint()).unwrap();
    let link = session::connect(
        &d.controller().local_addr().into(),
        &Default::default(),
        &client,
        id,
        hello(),
        CAPACITY,
    )
    .unwrap();
    assert_eq!(d.controller().connected(), [id]);
    let _bulk = link.bulk_dialer().open().unwrap();
    eventually("the bulk connection attached", || {
        d.controller().stats().bulk_attached.load(Ordering::SeqCst) == 1
    });
    assert!(
        d.controller
            .take()
            .unwrap()
            .shutdown(Duration::from_secs(5))
    );
}

#[test]
fn a_worker_that_connects_during_a_shutdown_does_not_hold_it_up() {
    let mut d = deployment();
    let identity = Identity::generate("w").unwrap();
    let id = WorkerId::new();
    sentinel_link::testing::enroll(&d.store, &d.enrollment(60_000), id, &identity).unwrap();
    let client = tls::client(identity, d.controller().fingerprint()).unwrap();
    // Between the two, so that the connection is accepted before the shutdown and its first byte arrives after.
    let between = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = between.local_addr().unwrap();
    let (accepted, begun) = mpsc::channel();
    let (go, gate) = mpsc::channel::<()>();
    let controller = d.controller().local_addr();
    thread::spawn(move || {
        let (near, _) = between.accept().unwrap();
        let far = std::net::TcpStream::connect(controller).unwrap();
        accepted.send(()).unwrap();
        gate.recv().unwrap();
        let (mut from, mut to) = (near.try_clone().unwrap(), far.try_clone().unwrap());
        thread::spawn(move || std::io::copy(&mut from, &mut to));
        let _ = std::io::copy(&mut &far, &mut &near);
        let _ = near.shutdown(std::net::Shutdown::Both);
    });
    let worker = thread::spawn(move || {
        session::connect(
            &addr.into(),
            &Default::default(),
            &client,
            id,
            hello(),
            CAPACITY,
        )
    });
    begun.recv().unwrap();
    thread::sleep(Duration::from_millis(200));
    let running = d.controller.take().unwrap();
    let stopping = thread::spawn(move || running.shutdown(Duration::from_secs(5)));
    thread::sleep(Duration::from_millis(200));
    go.send(()).unwrap();
    assert!(stopping.join().unwrap(), "a session outlived the shutdown");
    assert!(worker.join().unwrap().is_err());
}

#[test]
fn a_worker_reconnects_with_backoff_after_the_controller_restarts() {
    let mut d = deployment();
    let secret = d.enrollment(60_000);
    let (recorder, _offers) = Recorder::new();
    let id = WorkerId::new();
    let addr = d.controller().local_addr();
    let process = WorkerProcess::start(
        &d,
        Identity::generate("w").unwrap(),
        id,
        Some(secret),
        Arc::clone(&recorder),
    );
    process.wait_for("Connected { worker: wrk_", 1);
    assert!(
        d.controller
            .take()
            .unwrap()
            .shutdown(Duration::from_secs(5))
    );
    process.wait_for("Disconnected", 1);
    process.wait_for("Backoff", 1);
    let identity = Identity::load(&d.identity_files.0, &d.identity_files.1).unwrap();
    d.controller = Some(
        Controller::start(
            Arc::clone(&d.store),
            Arc::clone(&d.logs),
            Arc::clone(&d.objects),
            identity,
            addr,
        )
        .unwrap(),
    );
    process.wait_for("Connected { worker: wrk_", 2);
    eventually("fleet", || d.controller().connected() == vec![id]);
    process.stop().unwrap();
}

const ARTIFACT_PIPELINE: &str = "schema: 1
on: [push]
jobs:
  build:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB }
    steps: [{ id: s, run: 'true' }]
    artifacts:
      - { name: dist, paths: ['out/**'], when: always, required: true }
      - { name: cov, paths: ['coverage/**'], when: always }
";

/// Two independent jobs of one run, each declaring one artifact: a publication that dies on one job leaves the
/// other job's publication in the same run's budget.
const PAIR_PIPELINE: &str = "schema: 1
on: [push]
jobs:
  first:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB }
    steps: [{ id: s, run: 'true' }]
    artifacts:
      - { name: dist, paths: ['out/**'], when: always }
  second:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB }
    steps: [{ id: s, run: 'true' }]
    artifacts:
      - { name: dist, paths: ['out/**'], when: always }
";

#[test]
fn artifact_publication_commits_and_refusals_are_terminal() {
    let d = deployment();
    let secret = d.enrollment(60_000);
    let (recorder, offers) = Recorder::new();
    let id = WorkerId::new();
    let process = WorkerProcess::start(
        &d,
        Identity::generate("w").unwrap(),
        id,
        Some(secret),
        Arc::clone(&recorder),
    );
    process.wait_for("Connected", 1);

    let (run, ids) = d.run(ARTIFACT_PIPELINE);
    let offer = offers.recv_timeout(Duration::from_secs(5)).unwrap().0;
    eventually("attempt held", || {
        d.store
            .read(|c| dispatch::held_by(c, id))
            .unwrap()
            .iter()
            .any(|h| h.attempt == offer.attempt && h.acknowledged)
    });
    let reporter = recorder.reporter.lock().unwrap().clone().unwrap();

    reporter.artifact_begin(offer.attempt, "dist").unwrap();
    eventually("grant", || {
        recorder
            .artifact_grants
            .lock()
            .unwrap()
            .iter()
            .any(|(a, n)| *a == offer.attempt && n == "dist")
    });
    offer_files(
        &reporter,
        offer.attempt,
        "dist",
        &[("out/a.txt", 4, b"data")],
    );
    reporter
        .artifact_file(offer.attempt, "out/a.txt", 4, 0o644)
        .unwrap();
    reporter.artifact_data(offer.attempt, 0, b"data").unwrap();
    reporter.artifact_end(offer.attempt, "dist").unwrap();
    eventually("stored verdict", || {
        recorder
            .artifact_verdicts
            .lock()
            .unwrap()
            .iter()
            .any(|v| v.0 == offer.attempt && v.1 == "dist" && v.2 == session::ArtifactCode::Stored)
    });

    let tenant = d.tenant;
    let rows = d
        .store
        .read(move |c| sentinel_store::artifacts::for_run(c, tenant, run))
        .unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.state, sentinel_store::artifacts::State::Captured);
    assert_eq!((row.entries, row.bytes), (1, 4));
    let manifest = d
        .store
        .read(|c| {
            d.objects.manifest(
                c,
                tenant,
                sentinel_store::objects::Kind::Artifact,
                &sentinel_store::artifacts::manifest_name(ids[0], "dist"),
                row.manifest_version,
            )
        })
        .unwrap();
    assert_eq!(manifest.entries.len(), 1);
    assert_eq!(manifest.entries[0].path, "out/a.txt");
    assert_eq!(manifest.entries[0].mode, 0o644);
    let mut body = Vec::new();
    d.store
        .read(|c| {
            d.objects
                .read(c, tenant, manifest.entries[0].digest, &mut body)
        })
        .unwrap();
    assert_eq!(body, b"data");

    reporter.artifact_absent(offer.attempt, "cov", 0).unwrap();
    eventually("absent verdict", || {
        recorder
            .artifact_verdicts
            .lock()
            .unwrap()
            .iter()
            .any(|v| v.1 == "cov" && v.2 == session::ArtifactCode::Absent)
    });
    let rows = d
        .store
        .read(move |c| sentinel_store::artifacts::for_run(c, tenant, run))
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .any(|r| r.name == "cov" && r.state == sentinel_store::artifacts::State::Absent)
    );

    // What the steps wrote about themselves needs no declaration, and is no artifact of the run's list.
    use sentinel_protocol::step_summary;
    let text = b"## 3 passed";
    let entry = step_summary::entry(0, "test");
    let name = step_summary::ARTIFACT;
    reporter.artifact_begin(offer.attempt, name).unwrap();
    offer_files(&reporter, offer.attempt, name, &[(&entry, 11, text)]);
    reporter
        .artifact_file(offer.attempt, &entry, 11, 0o644)
        .unwrap();
    reporter.artifact_data(offer.attempt, 0, text).unwrap();
    reporter.artifact_end(offer.attempt, name).unwrap();
    eventually("stored summaries", || {
        recorder
            .artifact_verdicts
            .lock()
            .unwrap()
            .iter()
            .any(|v| v.1 == name && v.2 == session::ArtifactCode::Stored)
    });
    let (listed, reports, summaries) = d
        .store
        .read(move |c| {
            use sentinel_store::artifacts;
            Ok((
                artifacts::for_run(c, tenant, run)?.len(),
                artifacts::captured_for_attempt(c, tenant, offer.attempt, 8)?.len(),
                artifacts::step_summaries(c, tenant, run, None)?,
            ))
        })
        .unwrap();
    assert_eq!((listed, reports), (2, 1));
    assert_eq!(summaries.len(), 1);
    assert_eq!((summaries[0].bytes, summaries[0].entries), (11, 1));

    reporter
        .artifact_begin(offer.attempt, "undeclared")
        .unwrap();
    reporter.artifact_begin(offer.attempt, "dist").unwrap();
    // A worker that lost the first answer with its connection asks again, and is told what is recorded.
    reporter.artifact_absent(offer.attempt, "cov", 1).unwrap();
    eventually("a refusal and the recorded answers", || {
        let v = recorder.artifact_verdicts.lock().unwrap();
        let count = |name, code| v.iter().filter(|v| v.1 == name && v.2 == code).count();
        count("undeclared", session::ArtifactCode::NotDeclared) == 1
            && count("dist", session::ArtifactCode::Stored) == 2
            && count("cov", session::ArtifactCode::Absent) == 2
    });
    process.stop().unwrap();
}

/// Everything a test needs to drive one attempt of `ARTIFACT_PIPELINE` by hand.
struct Publication {
    process: WorkerProcess,
    offers: mpsc::Receiver<(Offer, Instant)>,
    recorder: Arc<Recorder>,
    reporter: session::Reporter,
    attempt: AttemptId,
    fence: Fence,
    run: RunId,
    job: JobId,
}

/// A connected worker holding the one attempt of `ARTIFACT_PIPELINE`.
fn artifact_session(d: &Deployment) -> Publication {
    let secret = d.enrollment(60_000);
    let (recorder, offers) = Recorder::new();
    let id = WorkerId::new();
    let process = WorkerProcess::start(
        d,
        Identity::generate("w").unwrap(),
        id,
        Some(secret),
        Arc::clone(&recorder),
    );
    process.wait_for("Connected", 1);
    let (run, _) = d.run(ARTIFACT_PIPELINE);
    let offer = offers.recv_timeout(Duration::from_secs(5)).unwrap().0;
    eventually("attempt held", || {
        d.store
            .read(|c| dispatch::held_by(c, id))
            .unwrap()
            .iter()
            .any(|h| h.attempt == offer.attempt && h.acknowledged)
    });
    let reporter = recorder.reporter.lock().unwrap().clone().unwrap();
    eventually("the bulk connection", || reporter.route().attached == 1);
    Publication {
        process,
        offers,
        recorder,
        reporter,
        attempt: offer.attempt,
        fence: offer.fence,
        run,
        job: offer.job,
    }
}

fn artifact_attempt(
    d: &Deployment,
) -> (
    WorkerProcess,
    Arc<Recorder>,
    session::Reporter,
    AttemptId,
    RunId,
) {
    let p = artifact_session(d);
    (p.process, p.recorder, p.reporter, p.attempt, p.run)
}

fn verdict_seen(
    recorder: &Recorder,
    attempt: AttemptId,
    name: &str,
    code: session::ArtifactCode,
) -> bool {
    recorder
        .artifact_verdicts
        .lock()
        .unwrap()
        .iter()
        .any(|v| v.0 == attempt && v.1 == name && v.2 == code)
}

fn granted(recorder: &Recorder, attempt: AttemptId, name: &str) -> bool {
    recorder
        .artifact_grants
        .lock()
        .unwrap()
        .iter()
        .any(|(a, n)| *a == attempt && n == name)
}

fn limits(run_artifact_bytes: u64) -> sentinel_store::retention::Deployment {
    sentinel_store::retention::Deployment {
        run_artifact_bytes,
        ..sentinel_store::retention::Deployment::default()
    }
}

fn repo_quota(d: &Deployment, bytes: u64) {
    let (tenant, repo) = (d.tenant, d.repo);
    let policy = sentinel_store::retention::Policy {
        quota_bytes: Some(bytes),
        ..Default::default()
    };
    d.store
        .writer()
        .write(move |tx| {
            sentinel_store::retention::set(
                tx,
                &sentinel_store::auth::Authority::HostLocal,
                &sentinel_store::retention::Deployment::default(),
                tenant,
                Some(repo),
                policy,
                UnixMillis::now(),
            )
            .map(|_| ())
        })
        .unwrap();
}

#[test]
fn the_run_budget_refuses_an_offer_that_would_pass_it_and_holds_nothing_for_it() {
    let d = deployment();
    d.objects.set_deployment(limits(8));
    let (process, recorder, reporter, attempt, run) = artifact_attempt(&d);

    reporter.artifact_begin(attempt, "dist").unwrap();
    eventually("grant", || granted(&recorder, attempt, "dist"));
    offer_files(
        &reporter,
        attempt,
        "dist",
        &[("out/a.txt", 4, b"data"), ("out/b.txt", 5, b"other")],
    );
    eventually("budget verdict", || {
        verdict_seen(&recorder, attempt, "dist", session::ArtifactCode::TooLarge)
    });
    let (tenant, repo) = (d.tenant, d.repo);
    let rows = d
        .store
        .read(move |c| sentinel_store::artifacts::for_run(c, tenant, run))
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, sentinel_store::artifacts::State::Failed);

    // The refused offer holds nothing, so a whole budget's worth fits.
    reporter.artifact_begin(attempt, "cov").unwrap();
    eventually("second grant", || granted(&recorder, attempt, "cov"));
    offer_files(
        &reporter,
        attempt,
        "cov",
        &[("coverage/c.txt", 8, b"12345678")],
    );
    reporter
        .artifact_file(attempt, "coverage/c.txt", 8, 0o644)
        .unwrap();
    reporter.artifact_data(attempt, 0, b"12345678").unwrap();
    reporter.artifact_end(attempt, "cov").unwrap();
    eventually("stored", || {
        verdict_seen(&recorder, attempt, "cov", session::ArtifactCode::Stored)
    });
    let usage = d
        .store
        .read(move |c| sentinel_store::retention::repo_usage(c, tenant, repo))
        .unwrap();
    assert_eq!(usage.artifact_bytes, 8);
    process.stop().unwrap();
}

#[test]
fn an_offer_past_the_run_budget_is_refused_and_the_controller_keeps_placing_work() {
    let d = deployment();
    d.objects.set_deployment(limits(8));
    let p = artifact_session(&d);
    let offered = |path: &str, body: &[u8]| session::Offered {
        path: path.into(),
        len: body.len() as u64,
        mode: 0o644,
        digest: *blake3::hash(body).as_bytes(),
    };

    p.reporter.artifact_begin(p.attempt, "dist").unwrap();
    eventually("grant", || granted(&p.recorder, p.attempt, "dist"));
    p.reporter
        .artifact_offer(
            p.attempt,
            "dist",
            &[offered("out/a.txt", b"123456789")],
            true,
        )
        .unwrap();
    eventually("budget verdict", || {
        verdict_seen(
            &p.recorder,
            p.attempt,
            "dist",
            session::ArtifactCode::TooLarge,
        )
    });

    // The refused offer charged nothing: a whole budget's worth is still accepted.
    p.reporter.artifact_begin(p.attempt, "cov").unwrap();
    eventually("second grant", || granted(&p.recorder, p.attempt, "cov"));
    p.reporter
        .artifact_offer(
            p.attempt,
            "cov",
            &[offered("coverage/c.txt", b"12345678")],
            true,
        )
        .unwrap();
    eventually("the offer's answer", || {
        p.recorder
            .artifact_held
            .lock()
            .unwrap()
            .iter()
            .any(|(attempt, name, held)| *attempt == p.attempt && name == "cov" && held.is_empty())
    });
    let (_, next) = d.run(ARTIFACT_PIPELINE);
    let (offer, _) = p.offers.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(offer.job, next[0], "placement goes on");
    p.process.stop().unwrap();
}

fn verdicts_of(recorder: &Recorder, name: &str) -> Vec<session::ArtifactCode> {
    recorder
        .artifact_verdicts
        .lock()
        .unwrap()
        .iter()
        .filter(|v| v.1 == name)
        .map(|v| v.2)
        .collect()
}

/// Offers the files of a granted artifact, each as its path, its length and the bytes its digest is taken over.
fn offer_files(
    reporter: &session::Reporter,
    attempt: AttemptId,
    name: &str,
    files: &[(&str, u64, &[u8])],
) {
    let entries: Vec<session::Offered> = files
        .iter()
        .map(|&(path, len, body)| session::Offered {
            path: path.into(),
            digest: *blake3::hash(body).as_bytes(),
            len,
            mode: 0o644,
        })
        .collect();
    reporter
        .artifact_offer(attempt, name, &entries, true)
        .unwrap();
}

/// Publishes `cov` in one file of 8 bytes and waits for it to be stored.
fn publish_cov(recorder: &Recorder, reporter: &session::Reporter, attempt: AttemptId) {
    reporter.artifact_begin(attempt, "cov").unwrap();
    eventually("the next artifact's grant", || {
        granted(recorder, attempt, "cov")
    });
    offer_files(
        reporter,
        attempt,
        "cov",
        &[("coverage/c.txt", 8, b"12345678")],
    );
    reporter
        .artifact_file(attempt, "coverage/c.txt", 8, 0o644)
        .unwrap();
    reporter.artifact_data(attempt, 0, b"12345678").unwrap();
    reporter.artifact_end(attempt, "cov").unwrap();
    eventually("the next artifact stored", || {
        verdict_seen(recorder, attempt, "cov", session::ArtifactCode::Stored)
    });
}

/// The worker learns of a refusal only after it has sent more: those frames belong to nobody, and must neither end
/// the session nor be answered a second time.
#[test]
fn frames_behind_a_refused_artifact_are_dropped() {
    let d = deployment();
    d.objects.set_deployment(limits(8));
    let (process, recorder, reporter, attempt, _) = artifact_attempt(&d);
    reporter.artifact_begin(attempt, "dist").unwrap();
    eventually("grant", || granted(&recorder, attempt, "dist"));
    offer_files(
        &reporter,
        attempt,
        "dist",
        &[("out/a.txt", 9, b"123456789"), ("out/b.txt", 1, b"1")],
    );
    reporter
        .artifact_file(attempt, "out/a.txt", 9, 0o644)
        .unwrap();
    reporter.artifact_data(attempt, 0, b"123456789").unwrap();
    reporter
        .artifact_file(attempt, "out/b.txt", 1, 0o644)
        .unwrap();
    reporter.artifact_data(attempt, 0, b"1").unwrap();
    reporter.artifact_end(attempt, "dist").unwrap();

    publish_cov(&recorder, &reporter, attempt);
    assert_eq!(
        verdicts_of(&recorder, "dist"),
        [session::ArtifactCode::TooLarge]
    );
    assert_eq!(
        d.controller().stats().sessions_ended.load(Ordering::SeqCst),
        0
    );
    process.stop().unwrap();
}

/// A session lost mid-upload takes the upload with it: the attempt, still held after the reconnect, publishes its
/// next artifact, against the whole budget.
#[test]
fn an_attempt_publishes_again_after_its_session_was_lost_mid_upload() {
    let d = deployment();
    d.objects.set_deployment(limits(8));
    let (process, recorder, reporter, attempt, _) = artifact_attempt(&d);
    reporter.artifact_begin(attempt, "dist").unwrap();
    eventually("grant", || granted(&recorder, attempt, "dist"));
    offer_files(&reporter, attempt, "dist", &[("out/a.txt", 8, b"1234")]);
    reporter
        .artifact_file(attempt, "out/a.txt", 8, 0o644)
        .unwrap();
    reporter.artifact_data(attempt, 0, b"1234").unwrap();

    let worker = d.controller().connected()[0];
    assert!(d.controller().handle().disconnect(worker));
    process.wait_for("Connected", 2);
    eventually("the new session's reporter", || {
        recorder.reporter.lock().unwrap().is_some()
    });
    let reporter = recorder.reporter.lock().unwrap().clone().unwrap();
    publish_cov(&recorder, &reporter, attempt);
    process.stop().unwrap();
}

struct StopOnDrop<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[test]
fn an_artifact_is_interrupted_with_its_bulk_connection_and_the_session_goes_on() {
    let d = deployment();
    d.objects.set_deployment(limits(8));
    let (worker, identity) = (WorkerId::new(), Identity::generate("w").unwrap());
    sentinel_link::testing::enroll(&d.store, &d.enrollment(60_000), worker, &identity).unwrap();
    let mut link = session::connect(
        &d.controller().local_addr().into(),
        &Default::default(),
        &tls::client(identity, d.controller().fingerprint()).unwrap(),
        worker,
        hello(),
        CAPACITY,
    )
    .unwrap();
    link.send_profile(&sentinel_protocol::negotiate::Profile {
        disk_bytes: 64 << 30,
        ..Default::default()
    })
    .unwrap();
    let mut bulk = link.bulk_dialer().open().unwrap();
    let carrier = bulk.sender();
    let (recorder, offers) = Recorder::new();
    let stop = std::sync::atomic::AtomicBool::new(false);
    thread::scope(|scope| {
        // A failed assertion ends both loops too, or the scope would wait for them for good.
        let _stop = StopOnDrop(&stop);
        let control = scope.spawn(|| link.run(&*recorder, || stop.load(Ordering::SeqCst)));
        let bulk = scope.spawn(|| bulk.run(&*recorder, || stop.load(Ordering::SeqCst)));
        d.run(ARTIFACT_PIPELINE);
        let attempt = offers
            .recv_timeout(Duration::from_secs(10))
            .unwrap()
            .0
            .attempt;
        eventually("acknowledgement", || {
            d.controller().stats().acknowledged.load(Ordering::SeqCst) == 1
        });
        let reporter = recorder.reporter.lock().unwrap().clone().unwrap();
        reporter.artifact_begin(attempt, "dist").unwrap();
        eventually("grant", || granted(&recorder, attempt, "dist"));
        offer_files(&reporter, attempt, "dist", &[("out/a.txt", 8, b"1234")]);
        reporter
            .artifact_file(attempt, "out/a.txt", 8, 0o644)
            .unwrap();
        reporter.artifact_data(attempt, 0, b"1234").unwrap();

        carrier.close();
        assert!(bulk.join().unwrap().is_err());
        assert_eq!(
            verdicts_of(&recorder, "dist"),
            [session::ArtifactCode::Interrupted],
            "the worker learns at once that it has to begin the artifact again"
        );
        assert!(reporter.artifact_data(attempt, 1, b"5678").is_err());
        publish_cov(&recorder, &reporter, attempt);
        assert!(!control.is_finished(), "the session itself goes on");
        stop.store(true, Ordering::SeqCst);
        control.join().unwrap().unwrap();
    });
}

/// The worker sends no body for what the tenant already holds, so the object has to outlast the offer even when
/// nothing else references it any more.
#[test]
fn a_held_object_is_kept_until_the_artifact_that_was_told_so_is_settled() {
    let d = deployment();
    let body = b"already here";
    let staged = d
        .objects
        .stage(
            d.tenant,
            &body[..],
            u64::MAX,
            sentinel_store::objects::Expect::default(),
        )
        .unwrap();
    let objects = Arc::clone(&d.objects);
    d.store
        .writer()
        .write(move |tx| {
            objects.commit(tx, &staged)?;
            tx.execute("UPDATE object_unreferenced SET created_ms = 1", [])?;
            Ok(())
        })
        .unwrap();
    let leases = || {
        d.store
            .read(|c| {
                Ok(c.query_row("SELECT count(*) FROM object_leases", [], |r| {
                    r.get::<_, i64>(0)
                })?)
            })
            .unwrap()
    };
    let p = artifact_session(&d);
    let offer = |name: &str, path: &str| {
        p.reporter.artifact_begin(p.attempt, name).unwrap();
        eventually("grant", || granted(&p.recorder, p.attempt, name));
        let entry = session::Offered {
            path: path.into(),
            len: body.len() as u64,
            mode: 0o644,
            digest: *blake3::hash(body).as_bytes(),
        };
        p.reporter
            .artifact_offer(p.attempt, name, &[entry], true)
            .unwrap();
        eventually("held", || {
            p.recorder
                .artifact_held
                .lock()
                .unwrap()
                .iter()
                .any(|(_, held_for, held)| held_for == name && held == &[0])
        });
    };

    offer("dist", "out/a.txt");
    let objects = Arc::clone(&d.objects);
    d.store
        .writer()
        .write(move |tx| objects.reclaim(tx, UnixMillis::now(), 16).map(|_| ()))
        .unwrap();
    p.reporter.artifact_end(p.attempt, "dist").unwrap();
    eventually("stored", || {
        verdict_seen(
            &p.recorder,
            p.attempt,
            "dist",
            session::ArtifactCode::Stored,
        )
    });
    assert_eq!(leases(), 0, "the manifest references it now");

    offer("cov", "coverage/c.txt");
    assert_eq!(leases(), 1);
    p.reporter.artifact_absent(p.attempt, "cov", 1).unwrap();
    eventually("given up", || {
        verdict_seen(
            &p.recorder,
            p.attempt,
            "cov",
            session::ArtifactCode::CaptureFailed,
        )
    });
    assert_eq!(leases(), 0, "an artifact given up holds nothing");
    p.process.stop().unwrap();
}

#[test]
fn a_committed_run_budget_refuses_the_next_artifact_at_begin() {
    let d = deployment();
    d.objects.set_deployment(limits(4));
    let (process, recorder, reporter, attempt, _) = artifact_attempt(&d);

    reporter.artifact_begin(attempt, "dist").unwrap();
    eventually("grant", || granted(&recorder, attempt, "dist"));
    offer_files(&reporter, attempt, "dist", &[("out/a.txt", 4, b"data")]);
    reporter
        .artifact_file(attempt, "out/a.txt", 4, 0o644)
        .unwrap();
    reporter.artifact_data(attempt, 0, b"data").unwrap();
    reporter.artifact_end(attempt, "dist").unwrap();
    eventually("stored", || {
        verdict_seen(&recorder, attempt, "dist", session::ArtifactCode::Stored)
    });
    reporter.artifact_begin(attempt, "cov").unwrap();
    eventually("refused at begin", || {
        verdict_seen(&recorder, attempt, "cov", session::ArtifactCode::TooLarge)
    });
    assert!(!granted(&recorder, attempt, "cov"));
    process.stop().unwrap();
}

#[test]
fn the_repository_quota_binds_at_commit_not_only_at_begin() {
    let d = deployment();
    repo_quota(&d, 6);
    let (process, recorder, reporter, attempt, run) = artifact_attempt(&d);
    let (tenant, repo) = (d.tenant, d.repo);

    // Two 4-byte files pass the begin check, which cannot know the size, but would
    // leave the repository at 8 of 6, so the commit refuses and keeps nothing.
    reporter.artifact_begin(attempt, "dist").unwrap();
    eventually("grant", || granted(&recorder, attempt, "dist"));
    offer_files(
        &reporter,
        attempt,
        "dist",
        &[("out/a.txt", 4, b"data"), ("out/b.txt", 4, b"data")],
    );
    for path in ["out/a.txt", "out/b.txt"] {
        reporter.artifact_file(attempt, path, 4, 0o644).unwrap();
        reporter.artifact_data(attempt, 0, b"data").unwrap();
    }
    reporter.artifact_end(attempt, "dist").unwrap();
    eventually("commit refused", || {
        verdict_seen(&recorder, attempt, "dist", session::ArtifactCode::TooLarge)
    });
    let rows = d
        .store
        .read(move |c| sentinel_store::artifacts::for_run(c, tenant, run))
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, sentinel_store::artifacts::State::Failed);
    let usage = d
        .store
        .read(move |c| sentinel_store::retention::repo_usage(c, tenant, repo))
        .unwrap();
    assert_eq!(usage.total(), 0, "a refused artifact leaves no usage");
    let held = d
        .store
        .read(move |c| sentinel_store::retention::tenant_usage(c, tenant))
        .unwrap();
    assert_eq!(held.total(), 0, "its staged objects were discarded");

    // Exactly the quota fits.
    reporter.artifact_begin(attempt, "cov").unwrap();
    eventually("second grant", || granted(&recorder, attempt, "cov"));
    offer_files(
        &reporter,
        attempt,
        "cov",
        &[("coverage/c.txt", 6, b"123456")],
    );
    reporter
        .artifact_file(attempt, "coverage/c.txt", 6, 0o644)
        .unwrap();
    reporter.artifact_data(attempt, 0, b"123456").unwrap();
    reporter.artifact_end(attempt, "cov").unwrap();
    eventually("stored", || {
        verdict_seen(&recorder, attempt, "cov", session::ArtifactCode::Stored)
    });
    let usage = d
        .store
        .read(move |c| sentinel_store::retention::repo_usage(c, tenant, repo))
        .unwrap();
    assert_eq!(usage.artifact_bytes, 6);
    process.stop().unwrap();
}

#[test]
fn a_repository_at_its_quota_is_refused_at_begin() {
    let d = deployment();
    repo_quota(&d, 4);
    let (process, recorder, reporter, attempt, _) = artifact_attempt(&d);

    reporter.artifact_begin(attempt, "cov").unwrap();
    eventually("grant", || granted(&recorder, attempt, "cov"));
    offer_files(&reporter, attempt, "cov", &[("coverage/c.txt", 4, b"data")]);
    reporter
        .artifact_file(attempt, "coverage/c.txt", 4, 0o644)
        .unwrap();
    reporter.artifact_data(attempt, 0, b"data").unwrap();
    reporter.artifact_end(attempt, "cov").unwrap();
    eventually("stored", || {
        verdict_seen(&recorder, attempt, "cov", session::ArtifactCode::Stored)
    });
    reporter.artifact_begin(attempt, "dist").unwrap();
    eventually("refused at begin", || {
        verdict_seen(&recorder, attempt, "dist", session::ArtifactCode::TooLarge)
    });
    assert!(!granted(&recorder, attempt, "dist"));
    process.stop().unwrap();
}

/// A publication that began inside the attempt's lease finishes after a cancel released the attempt: it commits
/// nothing and records nothing, and its staged objects are given back.
#[test]
fn a_publication_racing_a_cancel_commits_nothing() {
    let d = deployment();
    let p = artifact_session(&d);
    let (tenant, run) = (d.tenant, p.run);
    p.reporter.artifact_begin(p.attempt, "dist").unwrap();
    eventually("grant", || granted(&p.recorder, p.attempt, "dist"));
    offer_files(&p.reporter, p.attempt, "dist", &[("out/a.txt", 4, b"data")]);
    p.reporter
        .artifact_file(p.attempt, "out/a.txt", 4, 0o644)
        .unwrap();
    p.reporter.artifact_data(p.attempt, 0, b"data").unwrap();

    let job = p.job;
    assert_eq!(
        d.store
            .writer()
            .write(move |tx| dispatch::cancel(tx, tenant, job, UnixMillis::now()))
            .unwrap(),
        dispatch::Cancelled::Requested
    );
    p.reporter
        .report(p.attempt, p.fence, Event::Failed(FailureClass::Canceled))
        .unwrap();
    eventually("canceled", || {
        d.state(p.job) == JobState::Terminal(Outcome::Canceled)
    });

    // The refusal may already have answered the data, and then there is no publication left to end.
    let ended = p.reporter.artifact_end(p.attempt, "dist");
    std::assert_matches!(ended, Ok(()) | Err(sentinel_link::Error::Lost));
    eventually("stale verdict", || {
        verdict_seen(&p.recorder, p.attempt, "dist", session::ArtifactCode::Stale)
    });
    // Finalization records the declarations the attempt never published; nothing of the upload itself did.
    let rows = d
        .store
        .read(move |c| sentinel_store::artifacts::for_run(c, tenant, run))
        .unwrap();
    assert!(
        rows.iter()
            .all(|r| r.state != sentinel_store::artifacts::State::Captured),
        "{rows:?}"
    );
    let usage = d
        .store
        .read(move |c| sentinel_store::retention::tenant_usage(c, tenant))
        .unwrap();
    assert_eq!(usage.total(), 0, "the staged objects were discarded");
    p.process.stop().unwrap();
}

/// The same window, closed by a lease that lapsed and was reconciled instead of by a cancel.
#[test]
fn a_publication_after_lease_loss_commits_nothing() {
    let d = deployment();
    let p = artifact_session(&d);
    let (tenant, run) = (d.tenant, p.run);
    p.reporter.artifact_begin(p.attempt, "dist").unwrap();
    eventually("grant", || granted(&p.recorder, p.attempt, "dist"));
    offer_files(&p.reporter, p.attempt, "dist", &[("out/a.txt", 4, b"data")]);
    p.reporter
        .artifact_file(p.attempt, "out/a.txt", 4, 0o644)
        .unwrap();
    p.reporter.artifact_data(p.attempt, 0, b"data").unwrap();

    let attempt = p.attempt;
    let later = UnixMillis(UnixMillis::steady().0 + 2 * sentinel_store::dispatch::DEFAULT_LEASE_MS);
    assert_eq!(
        d.store
            .writer()
            .write({
                let leases = Arc::clone(d.store.leases());
                move |tx| dispatch::expire(tx, &leases, attempt, later, None)
            })
            .unwrap(),
        JobState::Terminal(Outcome::InfraFailed)
    );
    // As above: the refusal may already have answered the data.
    let ended = p.reporter.artifact_end(p.attempt, "dist");
    std::assert_matches!(ended, Ok(()) | Err(sentinel_link::Error::Lost));
    eventually("stale verdict", || {
        verdict_seen(&p.recorder, p.attempt, "dist", session::ArtifactCode::Stale)
    });
    let rows = d
        .store
        .read(move |c| sentinel_store::artifacts::for_run(c, tenant, run))
        .unwrap();
    assert!(
        rows.iter()
            .all(|r| r.state != sentinel_store::artifacts::State::Captured),
        "{rows:?}"
    );

    // A publication begun after the attempt was released never even gets its grant.
    p.reporter.artifact_begin(p.attempt, "cov").unwrap();
    eventually("refused at begin", || {
        verdict_seen(&p.recorder, p.attempt, "cov", session::ArtifactCode::Stale)
    });
    assert!(!granted(&p.recorder, p.attempt, "cov"));
    p.process.stop().unwrap();
}

/// The worker dies with an entry half sent and never reaches `ArtifactEnd`: the controller is holding a staging
/// file, a space charge and the run's artifact budget for an attempt that is over. Nothing may keep them, because
/// another job of the same run publishes against the same budget while the crashed attempt's bytes are still there.
#[test]
fn a_crashed_publication_gives_back_its_staged_bytes_and_its_run_budget() {
    let d = deployment();
    d.objects.set_deployment(limits(8));
    let secret = d.enrollment(60_000);
    let (recorder, offers) = Recorder::new();
    let id = WorkerId::new();
    let process = WorkerProcess::start(
        &d,
        Identity::generate("w").unwrap(),
        id,
        Some(secret),
        Arc::clone(&recorder),
    );
    process.wait_for("Connected", 1);
    let (run, ids) = d.run(PAIR_PIPELINE);
    let mut placed: Vec<(sentinel_core::JobId, Offer)> = (0..2)
        .map(|_| offers.recv_timeout(Duration::from_secs(10)).unwrap().0)
        .map(|offer| (offer.job, offer))
        .collect();
    let crashed = placed.remove(0);
    let survivor = placed.remove(0);
    let reporter = recorder.reporter.lock().unwrap().clone().unwrap();
    eventually("both attempts held", || {
        let held = d.store.read(|c| dispatch::held_by(c, id)).unwrap();
        held.iter().filter(|h| h.acknowledged).count() == 2
    });

    reporter.artifact_begin(crashed.1.attempt, "dist").unwrap();
    eventually("grant", || granted(&recorder, crashed.1.attempt, "dist"));
    offer_files(
        &reporter,
        crashed.1.attempt,
        "dist",
        &[("out/a.bin", 6, b"123")],
    );
    reporter
        .artifact_file(crashed.1.attempt, "out/a.bin", 6, 0o644)
        .unwrap();
    reporter
        .artifact_data(crashed.1.attempt, 0, b"123")
        .unwrap();
    eventually("the half-sent entry is staged", || staged_bytes(&d) == 3);

    // The crash: the worker is gone and nothing more arrives for this attempt. Its lease lapses and the
    // controller's own dispatch pass expires it, exactly as a killed worker's would.
    let attempt = crashed.1.attempt;
    d.store.leases().cut(id, attempt, UnixMillis(0));
    d.controller().wake();
    eventually("the crashed attempt is expired", || {
        d.state(crashed.0).is_terminal()
    });
    eventually(
        "the staged bytes of the crashed publication are gone",
        || staged_bytes(&d) == 0,
    );

    // The other job of the run is untouched and publishes against the same budget the crashed attempt held.
    reporter.artifact_begin(survivor.1.attempt, "dist").unwrap();
    eventually("survivor grant", || {
        granted(&recorder, survivor.1.attempt, "dist")
    });
    offer_files(
        &reporter,
        survivor.1.attempt,
        "dist",
        &[("out/a.bin", 8, b"12345678")],
    );
    reporter
        .artifact_file(survivor.1.attempt, "out/a.bin", 8, 0o644)
        .unwrap();
    reporter
        .artifact_data(survivor.1.attempt, 0, b"12345678")
        .unwrap();
    reporter.artifact_end(survivor.1.attempt, "dist").unwrap();
    eventually("stored", || {
        verdict_seen(
            &recorder,
            survivor.1.attempt,
            "dist",
            session::ArtifactCode::Stored,
        )
    });
    let tenant = d.tenant;
    let usage = d
        .store
        .read(move |c| sentinel_store::retention::tenant_usage(c, tenant))
        .unwrap();
    assert_eq!(usage.total(), 8, "one artifact's bytes, no staging left");
    let _ = (run, ids);
    process.stop().unwrap();
}

struct HalfSent {
    process: WorkerProcess,
    recorder: Arc<Recorder>,
    offers: mpsc::Receiver<(Offer, Instant)>,
    reporter: session::Reporter,
    worker: WorkerId,
    offer: Offer,
}

/// A worker that holds a job and has sent half of the one file of its artifact.
fn half_sent(d: &Deployment) -> HalfSent {
    let secret = d.enrollment(60_000);
    let (recorder, offers) = Recorder::new();
    let id = WorkerId::new();
    let process = WorkerProcess::start(
        d,
        Identity::generate("w").unwrap(),
        id,
        Some(secret),
        Arc::clone(&recorder),
    );
    process.wait_for("Connected", 1);
    d.objects.set_deployment(limits(8));
    d.run(PAIR_PIPELINE);
    let offer = offers.recv_timeout(Duration::from_secs(10)).unwrap().0;
    let attempt = offer.attempt;
    let reporter = recorder.reporter.lock().unwrap().clone().unwrap();
    eventually("the attempt is held", || {
        let held = d.store.read(|c| dispatch::held_by(c, id)).unwrap();
        held.iter().any(|h| h.acknowledged)
    });
    reporter.artifact_begin(attempt, "dist").unwrap();
    eventually("grant", || granted(&recorder, attempt, "dist"));
    offer_files(&reporter, attempt, "dist", &[("out/a.bin", 6, b"123")]);
    reporter
        .artifact_file(attempt, "out/a.bin", 6, 0o644)
        .unwrap();
    reporter.artifact_data(attempt, 0, b"123").unwrap();
    eventually("the half-sent entry is staged", || staged_bytes(d) == 3);
    HalfSent {
        process,
        recorder,
        offers,
        reporter,
        worker: id,
        offer,
    }
}

/// The writer gives no answer in time to whoever asks for the end of an attempt, and writes it all the same.
fn an_end_written_unheard(ask: impl FnOnce(&Deployment, &session::Reporter, WorkerId, &Offer)) {
    let d = deployment();
    let half = half_sent(&d);
    let store = Arc::clone(&d.store);
    let (begun, begins) = std::sync::mpsc::channel();
    let stalled = thread::spawn(move || {
        // Longer than anyone waits for the writer, and over before the dispatcher tries again.
        let _ = store.writer().raw(move |_| {
            let _ = begun.send(());
            thread::sleep(Duration::from_secs(11));
            Ok(())
        });
    });
    begins.recv().unwrap();
    ask(&d, &half.reporter, half.worker, &half.offer);
    stalled.join().unwrap();
    eventually("the staged bytes are gone", || staged_bytes(&d) == 0);
    half.process.stop().unwrap();
}

#[test]
fn an_upload_that_is_being_synced_when_its_job_ends_does_not_hold_up_the_next_offer() {
    let d = deployment();
    let half = half_sent(&d);
    let attempt = half.offer.attempt;
    let deadline = Duration::from_secs(10);
    // The other job of the same run.
    half.offers.recv_timeout(deadline).unwrap();
    d.controller().while_upload_syncs(attempt, || {
        d.store.leases().cut(half.worker, attempt, UnixMillis(0));
        d.controller().wake();
        eventually("the job has ended", || {
            d.state(half.offer.job).is_terminal()
        });
        let (_, jobs) = d.run(PAIR_PIPELINE);
        let next = half.offers.recv_timeout(deadline).unwrap().0;
        assert!(jobs.contains(&next.job));
        assert_eq!(staged_bytes(&d), 3);
    });
    eventually("the staged bytes are gone", || staged_bytes(&d) == 0);
    half.process.stop().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn a_log_that_is_being_flushed_when_its_job_ends_does_not_hold_up_the_next_offer() {
    let d = deployment();
    let half = half_sent(&d);
    let attempt = half.offer.attempt;
    let deadline = Duration::from_secs(10);
    // The other job of the same run.
    half.offers.recv_timeout(deadline).unwrap();
    half.reporter.log(attempt, &line(1)).unwrap();
    eventually("the line is stored", || {
        let acks = half.recorder.log_acks.lock().unwrap();
        acks.contains(&(attempt, 1))
    });
    // The end of the log goes into a pipe that nobody reads, so the log is in hand until the test reads it.
    let dir = d.logs.attempt_dir(half.offer.run, half.offer.job, attempt);
    let pipe = dir.join("end.tmp");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    half.reporter.log_end(attempt, 1, &[]).unwrap();
    thread::sleep(Duration::from_millis(500));

    d.store.leases().cut(half.worker, attempt, UnixMillis(0));
    d.controller().wake();
    eventually("the job has ended", || {
        d.state(half.offer.job).is_terminal()
    });
    let (_, jobs) = d.run(PAIR_PIPELINE);
    let next = half.offers.recv_timeout(deadline).unwrap().0;
    assert!(jobs.contains(&next.job));

    let log_state = || {
        let (tenant, run, job) = (d.tenant, half.offer.run, half.offer.job);
        let run = d
            .store
            .read(|c| sentinel_store::status::run(c, tenant, run));
        let jobs = run.unwrap().jobs;
        jobs.iter().find(|j| j.id == job).unwrap().log_state
    };
    assert_eq!(log_state(), Some(dispatch::LogState::Incomplete));

    // Only a pipe somebody is writing to has anything in it.
    assert!(!std::fs::read(&pipe).unwrap().is_empty());
    // It cannot be synced either, so storing the end fails. The worker has no answer and says it again.
    eventually("the log is complete after all", || {
        let reporter = half.recorder.reporter.lock().unwrap().clone();
        let _ = reporter.unwrap().log_end(attempt, 1, &[]);
        thread::sleep(Duration::from_millis(100));
        log_state() == Some(dispatch::LogState::Complete)
    });
    eventually("the end is acknowledged", || {
        half.recorder.log_ends.lock().unwrap().contains(&attempt)
    });
    half.process.stop().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn a_job_that_ends_before_its_output_is_synced_does_not_cost_the_worker_its_connection() {
    let d = deployment();
    let half = half_sent(&d);
    let other = half.offers.recv_timeout(Duration::from_secs(10)).unwrap().0;
    // A log is opened by reading what it lacks. From a pipe that waits until somebody writes, and so the test decides
    // when the controller goes on.
    let gate = |offer: &Offer| {
        let dir = d.logs.attempt_dir(offer.run, offer.job, offer.attempt);
        std::fs::create_dir_all(&dir).unwrap();
        let pipe = dir.join("holes");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        pipe
    };
    let open = |pipe: &std::path::Path| {
        drop(std::fs::OpenOptions::new().write(true).open(pipe).unwrap());
    };
    let (ending, going_on) = (gate(&half.offer), gate(&other));
    half.reporter.log(half.offer.attempt, &line(1)).unwrap();
    half.reporter.log(other.attempt, &line(1)).unwrap();
    // Both have arrived when the first is stored, so they are synced together.
    thread::sleep(Duration::from_millis(200));
    open(&ending);
    let stats = d.controller().stats();
    eventually("the first line is stored", || {
        stats.log_frames.load(Ordering::SeqCst) == 1
    });
    d.store
        .leases()
        .cut(half.worker, half.offer.attempt, UnixMillis(0));
    d.controller().wake();
    eventually("the ended job is let go of", || staged_bytes(&d) == 0);
    open(&going_on);
    eventually("the other job's line is acknowledged", || {
        let acks = half.recorder.log_acks.lock().unwrap();
        acks.contains(&(other.attempt, 1))
    });
    assert_eq!(stats.bulk_attached.load(Ordering::SeqCst), 1);
    half.process.stop().unwrap();
}

#[test]
fn a_decline_that_was_written_unheard_lets_go_of_what_the_attempt_had_begun() {
    an_end_written_unheard(|_, reporter, _, offer| {
        reporter.decline(offer.attempt, offer.fence).unwrap();
    });
}

#[test]
fn an_abandon_that_was_written_unheard_lets_go_of_what_the_attempt_had_begun() {
    an_end_written_unheard(|_, reporter, _, offer| {
        reporter.abandon(offer.attempt, offer.fence).unwrap();
    });
}

#[test]
fn a_lease_that_ran_out_unheard_lets_go_of_what_the_attempt_had_begun() {
    an_end_written_unheard(|d, _, id, offer| {
        d.store.leases().cut(id, offer.attempt, UnixMillis(0));
        d.controller().wake();
    });
}

/// Bytes under the objects store's staging directory: what an in-flight publication has written but not committed.
fn staged_bytes(d: &Deployment) -> u64 {
    let tmp = d
        ._dir
        .path()
        .join("objects")
        .join(sentinel_store::objects::TMP_DIR);
    std::fs::read_dir(tmp)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .filter_map(|entry| entry.metadata().ok())
                .map(|meta| meta.len())
                .sum()
        })
        .unwrap_or(0)
}

#[test]
fn the_durable_log_end_is_acknowledged() {
    let d = deployment();
    let secret = d.enrollment(60_000);
    let (recorder, offers) = Recorder::new();
    let id = WorkerId::new();
    let process = WorkerProcess::start(
        &d,
        Identity::generate("w").unwrap(),
        id,
        Some(secret),
        Arc::clone(&recorder),
    );
    process.wait_for("Connected", 1);

    let (run, _) = d.run(PIPELINE);
    let offer = offers.recv_timeout(Duration::from_secs(5)).unwrap().0;
    eventually("attempt held", || {
        d.store
            .read(|c| dispatch::held_by(c, id))
            .unwrap()
            .iter()
            .any(|h| h.attempt == offer.attempt && h.acknowledged)
    });
    let reporter = recorder.reporter.lock().unwrap().clone().unwrap();
    reporter
        .log(
            offer.attempt,
            &Frame {
                seq: 1,
                step: 0,
                stream: Stream::Stdout,
                bytes: b"a\n".to_vec(),
            },
        )
        .unwrap();
    eventually("frame acked", || {
        recorder.log_acks.lock().unwrap().last() == Some(&(offer.attempt, 1))
    });
    reporter.log_end(offer.attempt, 1, &[]).unwrap();
    // LogEndAck crosses the wire only after the end marker and its row are durable.
    eventually("end acknowledged", || {
        recorder.log_ends.lock().unwrap().as_slice() == [offer.attempt]
    });
    assert!(
        d.logs
            .tail(run, offer.job, offer.attempt, 0, 10, None)
            .unwrap()
            .complete
    );
    let tenant = d.tenant;
    let view = d
        .store
        .read(move |c| sentinel_store::status::run(c, tenant, run))
        .unwrap();
    assert_eq!(
        view.jobs
            .iter()
            .find(|j| j.id == offer.job)
            .unwrap()
            .log_state,
        Some(dispatch::LogState::Complete)
    );
    process.stop().unwrap();
}

fn line(seq: u64) -> Frame {
    Frame {
        seq,
        step: 0,
        stream: Stream::Stdout,
        bytes: b"line\n".to_vec(),
    }
}

#[test]
fn output_the_controller_has_no_room_for_is_a_declared_gap_and_the_log_still_closes() {
    use sentinel_store::space::{Admission, Watermarks};
    let d = deployment();
    let marks = Watermarks {
        reserve: 1_000,
        low: 2_000,
        high: 4_000,
        floor: 500,
    };
    let free = Arc::new(AtomicU64::new(100));
    let probe = Arc::clone(&free);
    d.logs.set_admission(Arc::new(
        Admission::with_probe(marks, move || Ok(probe.load(Ordering::SeqCst))).unwrap(),
    ));
    let p = artifact_session(&d);
    let acked = |through| {
        p.recorder
            .log_acks
            .lock()
            .unwrap()
            .contains(&(p.attempt, through))
    };
    p.reporter.log(p.attempt, &line(1)).unwrap();
    eventually("the dropped frame's answer", || acked(1));
    free.store(1 << 40, Ordering::SeqCst);
    // The probe's answer is cached for a second.
    thread::sleep(Duration::from_millis(1_200));
    p.reporter.log(p.attempt, &line(2)).unwrap();
    eventually("the stored frame's answer", || acked(2));
    p.reporter.log_end(p.attempt, 2, &[]).unwrap();
    eventually("end acknowledged", || {
        p.recorder.log_ends.lock().unwrap().contains(&p.attempt)
    });
    assert!(p.recorder.log_refusals.lock().unwrap().is_empty());
    let tail = d.logs.tail(p.run, p.job, p.attempt, 0, 10, None).unwrap();
    assert_eq!(
        tail.frames.iter().map(|f| f.seq).collect::<Vec<_>>(),
        vec![2]
    );
    assert_eq!(tail.gaps, vec![(1, 1)]);
    p.process.stop().unwrap();
}

#[test]
fn a_damaged_log_does_not_end_the_workers_session() {
    let d = deployment();
    let p = artifact_session(&d);
    let dir = d.logs.attempt_dir(p.run, p.job, p.attempt);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("seg-000000"), [7u8; 64]).unwrap();

    p.reporter.log(p.attempt, &line(1)).unwrap();
    eventually("the frame's answer", || {
        p.recorder
            .log_acks
            .lock()
            .unwrap()
            .contains(&(p.attempt, 1))
    });
    p.reporter.log_end(p.attempt, 1, &[]).unwrap();
    eventually("end acknowledged", || {
        p.recorder.log_ends.lock().unwrap().contains(&p.attempt)
    });
    assert_eq!(
        d.controller().stats().sessions_ended.load(Ordering::SeqCst),
        0
    );
    assert_eq!(
        d.logs
            .tail(p.run, p.job, p.attempt, 0, 10, None)
            .unwrap()
            .frames
            .len(),
        1
    );
    p.process.stop().unwrap();
}

#[test]
fn the_context_carries_the_tenant_and_derived_cache_trust() {
    let d = deployment();
    let secret = d.enrollment(60_000);
    let (recorder, offers) = Recorder::new();
    let id = WorkerId::new();
    let process = WorkerProcess::start(
        &d,
        Identity::generate("w").unwrap(),
        id,
        Some(secret),
        Arc::clone(&recorder),
    );
    process.wait_for("Connected", 1);

    let (_, _) = d.run(PIPELINE);
    let offer = offers.recv_timeout(Duration::from_secs(5)).unwrap().0;
    eventually("attempt held", || {
        d.store
            .read(|c| dispatch::held_by(c, id))
            .unwrap()
            .iter()
            .any(|h| h.attempt == offer.attempt && h.acknowledged)
    });
    let reporter = recorder.reporter.lock().unwrap().clone().unwrap();
    reporter.need_spec(offer.attempt).unwrap();
    eventually("spec", || !recorder.specs.lock().unwrap().is_empty());
    let (_, context, bytes) = recorder.specs.lock().unwrap()[0].clone();
    assert_eq!(RunSpec::decode(&bytes).unwrap().pipeline.jobs.len(), 3);
    let context = context.unwrap();
    assert_eq!(context.tenant, d.tenant);
    assert_eq!(context.trust, Trust::Unprotected);
    assert_eq!(context.event.name, "manual");
    assert_eq!(context.job, offer.job);
    process.stop().unwrap();
}

fn tenant_thresholds(d: &Deployment, quota: u64, soft: u8, hard: u8) {
    d.objects
        .set_deployment(sentinel_store::retention::Deployment {
            tenant_quota_bytes: quota,
            soft_percent: soft,
            hard_percent: hard,
            ..sentinel_store::retention::Deployment::default()
        });
}

fn publish(reporter: &session::Reporter, attempt: AttemptId, name: &str, path: &str, bytes: &[u8]) {
    reporter.artifact_begin(attempt, name).unwrap();
    offer_files(
        reporter,
        attempt,
        name,
        &[(path, bytes.len() as u64, bytes)],
    );
    reporter
        .artifact_file(attempt, path, bytes.len() as u64, 0o644)
        .unwrap();
    reporter.artifact_data(attempt, 0, bytes).unwrap();
    reporter.artifact_end(attempt, name).unwrap();
}

#[test]
fn an_artifact_past_the_tenant_hard_threshold_is_refused_and_its_row_names_why() {
    let d = deployment();
    tenant_thresholds(&d, 1_000, 50, 80);
    let (process, recorder, reporter, attempt, run) = artifact_attempt(&d);
    let (tenant, repo) = (d.tenant, d.repo);

    // 799 bytes is past the soft threshold of 500 and inside the hard one of 800.
    publish(&reporter, attempt, "dist", "out/a.bin", &[b'a'; 799]);
    eventually("first stored", || {
        verdict_seen(&recorder, attempt, "dist", session::ArtifactCode::Stored)
    });
    // Two more bytes would pass the hard threshold, which the begin check cannot know yet.
    publish(&reporter, attempt, "cov", "coverage/c.bin", &[b'c'; 2]);
    eventually("refused at commit", || {
        verdict_seen(
            &recorder,
            attempt,
            "cov",
            session::ArtifactCode::QuotaExceeded,
        )
    });
    let rows = d
        .store
        .read(move |c| sentinel_store::artifacts::for_run(c, tenant, run))
        .unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0].state, sentinel_store::artifacts::State::Captured);
    assert_eq!(rows[0].failure, None);
    let refusal = rows[1].failure.clone().expect("the refusal is recorded");
    assert_eq!(rows[1].state, sentinel_store::artifacts::State::Failed);
    assert_eq!(rows[1].bytes, 0, "a refused artifact holds no bytes");
    for part in [
        "quota_exceeded",
        "799 bytes stored",
        "800 byte hard threshold",
        "80%",
        "largest classes artifacts=799",
    ] {
        assert!(refusal.contains(part), "{part} in {refusal}");
    }

    // The refusal discarded what it staged: the tenant and the repository hold the 799 bytes it had.
    let held = d
        .store
        .read(move |c| sentinel_store::retention::tenant_usage(c, tenant))
        .unwrap();
    assert_eq!(held.total(), 799);
    let usage = d
        .store
        .read(move |c| sentinel_store::retention::repo_usage(c, tenant, repo))
        .unwrap();
    assert_eq!(usage.artifact_bytes, 799);
    process.stop().unwrap();
}

#[test]
fn a_job_at_the_tenant_hard_threshold_keeps_logging_and_finishes() {
    let d = deployment();
    tenant_thresholds(&d, 8, 50, 100);
    let (process, recorder, reporter, attempt, run) = artifact_attempt(&d);
    let tenant = d.tenant;
    publish(&reporter, attempt, "dist", "out/a.bin", &[b'a'; 8]);
    eventually("at the threshold", || {
        verdict_seen(&recorder, attempt, "dist", session::ArtifactCode::Stored)
    });

    // The next artifact is refused at the begin, before a byte streams.
    reporter.artifact_begin(attempt, "cov").unwrap();
    eventually("refused at begin", || {
        verdict_seen(
            &recorder,
            attempt,
            "cov",
            session::ArtifactCode::QuotaExceeded,
        )
    });
    assert!(!granted(&recorder, attempt, "cov"));

    // Logs are counted and never refused, and the job still runs to its verdict.
    let frame = |seq: u64, s: &str| Frame {
        seq,
        step: 0,
        stream: Stream::Stdout,
        bytes: s.as_bytes().to_vec(),
    };
    reporter.log(attempt, &frame(1, "still running\n")).unwrap();
    eventually("log acked at the limit", || {
        recorder.log_acks.lock().unwrap().last() == Some(&(attempt, 1))
    });
    reporter.log_end(attempt, 1, &[]).unwrap();
    reporter.log_end(attempt, 1, &[]).unwrap();
    assert!(
        recorder.log_refusals.lock().unwrap().is_empty(),
        "a log end is not refused at the tenant's limit"
    );
    // The attempt is still the worker's and its reports are still taken: a tenant at its limit loses artifacts,
    // never its running work.
    assert!(recorder.held().contains(&attempt));
    reporter
        .report(attempt, Fence(0), Event::StepsStarted)
        .unwrap();
    reporter.report(attempt, Fence(0), Event::Passed).unwrap();
    let held = d
        .store
        .read(move |c| sentinel_store::retention::tenant_usage(c, tenant))
        .unwrap();
    assert_eq!(held.object_bytes, 8);
    // The frames are on the attempt's log, not only acknowledged over the wire.
    let job = d
        .store
        .read(move |c| sentinel_store::jobs::for_run(c, tenant, run))
        .unwrap()[0]
        .0;
    let tail = d.logs.tail(run, job, attempt, 0, 10, None).unwrap();
    assert_eq!(tail.frames.len(), 1, "the log line stored at the limit");
    process.stop().unwrap();
}

#[test]
fn the_tenant_cache_gives_way_before_the_artifact_is_refused() {
    use sentinel_cache::{
        remote::{Receiving, STORE_BUDGET_BYTES, Upload},
        scope::{Os, Platform, Scope},
    };
    use sentinel_protocol::cache::{Class, Trust};

    let d = deployment();
    tenant_thresholds(&d, 8, 50, 100);
    let store_root = d._dir.path().join("remote-cache");
    let scope = |repo, name: &str| {
        Scope::new(
            d.tenant,
            repo,
            Class::Dependencies,
            Trust::Protected,
            Platform {
                os: Os::Linux,
                arch: Arch::X86_64,
            },
            Scope::toolchain_digest(b"eviction at the tenant limit"),
            name,
        )
        .unwrap()
    };
    let ours = scope(d.repo, "deps");
    let elsewhere = scope(RepoId::new(), "deps");
    let stream = vec![7u8; 4096];
    for entry in [&ours, &elsewhere] {
        let upload = Upload::of(
            *AttemptId::new().as_bytes(),
            entry,
            "deps-key",
            stream.len() as u64,
        );
        let mut receiving = Receiving::begin(&store_root, &upload, STORE_BUDGET_BYTES).unwrap();
        receiving.push(0, &stream).unwrap();
        receiving.end(*blake3::hash(&stream).as_bytes()).unwrap();
    }
    let entry_of =
        |scope: &Scope| scope.entry_dir(&store_root.join(scope.repo.to_string()), "deps-key");
    assert!(entry_of(&ours).exists() && entry_of(&elsewhere).exists());
    d.controller().set_remote_cache(store_root.clone());

    let (process, recorder, reporter, attempt, _) = artifact_attempt(&d);
    publish(&reporter, attempt, "dist", "out/a.bin", &[b'a'; 8]);
    eventually("at the threshold", || {
        verdict_seen(&recorder, attempt, "dist", session::ArtifactCode::Stored)
    });
    // The refusal evicts the tenant's cache first: its own repository gives up its bundle, nothing else does.
    reporter.artifact_begin(attempt, "cov").unwrap();
    eventually("refused at begin", || {
        verdict_seen(
            &recorder,
            attempt,
            "cov",
            session::ArtifactCode::QuotaExceeded,
        )
    });
    assert!(
        !entry_of(&ours).exists(),
        "the tenant's bundle gave way to its artifacts"
    );
    assert!(
        entry_of(&elsewhere).exists(),
        "another tenant's bundle is not this tenant's to give up"
    );
    process.stop().unwrap();
}

/// A worker with a Windows image, and the keys it was sent.
#[derive(Default)]
struct Images {
    keys: Mutex<Vec<(String, String, Vec<u8>)>>,
}

impl Executor for Images {
    fn offered(&self, _: &Offer) -> bool {
        false
    }
    fn stop(&self, _: AttemptId) {}
    fn cancel(&self, _: AttemptId) {}
    fn held(&self) -> Vec<AttemptId> {
        Vec::new()
    }
    fn renewed(&self, _: UnixMillis) {}
    fn attached(&self, _: session::Reporter) {}
    fn detached(&self) {}
    fn spec(&self, _: AttemptId, _: session::JobContext, _: Vec<u8>) {}
    fn no_spec(&self, _: AttemptId) {}
    fn log_acked(&self, _: AttemptId, _: u64) {}
    fn log_refused(&self, _: AttemptId) {}
    fn windows_image(&self) -> Option<sentinel_protocol::windows::Image> {
        Some(sentinel_protocol::windows::Image {
            name: "server".into(),
            id: "sha256:1".into(),
            licence: sentinel_protocol::windows::Licence::Trial { ends_ms: 1 },
            refusal: Some("it has ended".into()),
            // As if it had begun at once, so that the request stays open here.
            activating: !self.keys.lock().unwrap().is_empty(),
            failed: None,
        })
    }
    fn activate_windows(
        &self,
        image: String,
        edition: String,
        key: sentinel_protocol::secrets::SecretBytes,
    ) {
        let key = key.as_slice().to_vec();
        self.keys.lock().unwrap().push((image, edition, key));
    }
}

/// Each time may use up an activation, so a key sent twice is as wrong as one that is never sent.
#[test]
fn the_product_key_goes_once_to_the_worker_whose_image_is_activated() {
    use sentinel_store::{windows_images, windows_key};
    const KEY: &str = "AAAAA-BBBBB-CCCCC-DDDDD-EEE12";
    let d = deployment();
    let path = d._dir.path().join("master.key");
    sentinel_auth::sealed::Key::create(&path).unwrap();
    let master = Arc::new(sentinel_auth::sealed::Key::load(&path).unwrap());
    d.controller().set_source_key(Arc::clone(&master));
    let sealed = windows_key::Sealed::new(&master, "ServerDatacenter", KEY).unwrap();
    d.store
        .writer()
        .write(move |tx| {
            windows_key::set(tx, Authority::HostLocal, None, &sealed, UnixMillis::now())
        })
        .unwrap();
    let ask = |worker| {
        d.store
            .writer()
            .write(move |tx| {
                windows_images::ask(
                    tx,
                    Authority::HostLocal,
                    None,
                    worker,
                    false,
                    UnixMillis::now(),
                )
            })
            .unwrap();
        d.controller().wake();
    };
    let shown = |worker| {
        let all = d.store.read(windows_images::shown).unwrap();
        all.into_iter().find(|image| image.worker == worker)
    };
    let connect = |name: &str, protocol: ProtocolVersion| {
        let (worker, identity) = (WorkerId::new(), Identity::generate(name).unwrap());
        let secret = d.enrollment(60_000);
        sentinel_link::testing::enroll(&d.store, &secret, worker, &identity).unwrap();
        let config = tls::client(identity, d.controller().fingerprint()).unwrap();
        let hello = Hello {
            protocol_max: protocol,
            ..hello()
        };
        let mut link = session::connect(
            &d.controller().local_addr().into(),
            &Default::default(),
            &config,
            worker,
            hello,
            CAPACITY,
        )
        .unwrap();
        link.send_profile(&Default::default()).unwrap();
        (worker, link)
    };

    let (worker, mut link) = connect("new", SUPPORTED_MAX);
    let (other, mut other_link) = connect("other", SUPPORTED_MAX);
    let (executor, bystander) = (Images::default(), Images::default());
    eventually("both images", || {
        link.beat(&executor).unwrap();
        other_link.beat(&bystander).unwrap();
        shown(worker).is_some() && shown(other).is_some()
    });
    // Nobody has asked.
    d.controller().wake();
    link.beat(&executor).unwrap();
    assert!(executor.keys.lock().unwrap().is_empty());
    ask(worker);
    eventually("the key", || {
        link.beat(&executor).unwrap();
        !executor.keys.lock().unwrap().is_empty()
    });
    for _ in 0..20 {
        d.controller().wake();
        link.beat(&executor).unwrap();
        other_link.beat(&bystander).unwrap();
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        *executor.keys.lock().unwrap(),
        [(
            "sha256:1".to_owned(),
            "ServerDatacenter".to_owned(),
            KEY.as_bytes().to_vec()
        )]
    );
    assert!(bystander.keys.lock().unwrap().is_empty());
    assert!(shown(worker).unwrap().asked.unwrap().given);

    // A worker that does not know the message states no image either, so nothing can be asked of it.
    let (old, mut old_link) = connect("old", ProtocolVersion(3));
    let executor = Images::default();
    for _ in 0..5 {
        old_link.beat(&executor).unwrap();
    }
    assert!(shown(old).is_none());
}

/// A worker whose machine can update it, what it was told, and how it says that went.
#[derive(Default)]
struct Follows {
    told: Mutex<Vec<(u64, String)>>,
    ended: Mutex<Option<sentinel_protocol::update::Ended>>,
}

impl Executor for Follows {
    fn offered(&self, _: &Offer) -> bool {
        false
    }
    fn stop(&self, _: AttemptId) {}
    fn cancel(&self, _: AttemptId) {}
    fn held(&self) -> Vec<AttemptId> {
        Vec::new()
    }
    fn renewed(&self, _: UnixMillis) {}
    fn attached(&self, _: session::Reporter) {}
    fn detached(&self) {}
    fn spec(&self, _: AttemptId, _: session::JobContext, _: Vec<u8>) {}
    fn no_spec(&self, _: AttemptId) {}
    fn log_acked(&self, _: AttemptId, _: u64) {}
    fn log_refused(&self, _: AttemptId) {}
    fn update(&self, request: sentinel_protocol::update::Request) {
        assert!(!request.again, "nobody pressed a button");
        self.told
            .lock()
            .unwrap()
            .push((request.number, request.version.to_string()));
    }
    fn update_ended(&self) -> Option<sentinel_protocol::update::Ended> {
        self.ended.lock().unwrap().clone()
    }
}

#[test]
fn workers_are_told_to_update_one_after_another_and_none_after_one_that_failed() {
    use sentinel_store::updates::{self, Progress};
    let d = deployment();
    let connect = |name: &str, protocol: ProtocolVersion, capabilities: Capabilities| {
        let (worker, identity) = (WorkerId::new(), Identity::generate(name).unwrap());
        let secret = d.enrollment(60_000);
        sentinel_link::testing::enroll(&d.store, &secret, worker, &identity).unwrap();
        let config = tls::client(identity, d.controller().fingerprint()).unwrap();
        let hello = Hello {
            protocol_max: protocol,
            capabilities: hello().capabilities.union(capabilities),
            software: "sentinel 1.0.0".into(),
            ..hello()
        };
        let mut link = session::connect(
            &d.controller().local_addr().into(),
            &Default::default(),
            &config,
            worker,
            hello,
            CAPACITY,
        )
        .unwrap();
        link.send_profile(&Default::default()).unwrap();
        (worker, link, Follows::default())
    };
    let progress = |worker: WorkerId| {
        let all = d.store.read(updates::followers).unwrap();
        let follower = all.into_iter().find(|f| f.worker == worker).unwrap();
        follower.progress
    };
    let mut workers = [
        connect("one", SUPPORTED_MAX, Capabilities::UPDATES),
        connect("two", SUPPORTED_MAX, Capabilities::UPDATES),
        // It knows the message, and nothing on its machine would do it.
        connect("unable", SUPPORTED_MAX, Capabilities::default()),
        connect("old", ProtocolVersion(4), Capabilities::UPDATES),
    ];
    for (_, link, executor) in &mut workers {
        link.beat(executor).unwrap();
    }
    assert!(
        d.store
            .read(updates::followers)
            .unwrap()
            .iter()
            .all(|f| f.progress.is_none())
    );

    d.controller()
        .set_release("1.1.0".parse().unwrap(), Duration::ZERO);
    let told = |all: &[(WorkerId, session::Link, Follows)]| -> Vec<(usize, u64, String)> {
        let of = |(at, (_, _, executor)): (usize, &(WorkerId, session::Link, Follows))| {
            let told = executor.told.lock().unwrap().clone();
            told.into_iter()
                .map(move |(number, version)| (at, number, version))
        };
        all.iter().enumerate().flat_map(of).collect()
    };
    let deadline = Instant::now() + Duration::from_secs(40);
    while told(&workers).is_empty() {
        assert!(Instant::now() < deadline, "no worker was told");
        d.controller().wake();
        for (_, link, executor) in &mut workers {
            link.beat(executor).unwrap();
        }
        thread::sleep(Duration::from_millis(50));
    }
    let first = told(&workers);
    let (at, number, version) = first[0].clone();
    assert!(at < 2, "told one that cannot");
    assert_eq!(version, "1.1.0");
    assert_matches!(progress(workers[at].0), Some((Progress::Told, _)));

    let ended = sentinel_protocol::update::Ended {
        number,
        reason: "it does not start".into(),
    };
    *workers[at].2.ended.lock().unwrap() = Some(ended);
    let worker = workers[at].0;
    eventually("the failure", || {
        let (_, link, executor) = &mut workers[at];
        link.beat(executor).unwrap();
        progress(worker) == Some((Progress::Failed, Some("it does not start".into())))
    });
    // Longer than the controller rests between two looks.
    let until = Instant::now() + Duration::from_secs(7);
    while Instant::now() < until {
        d.controller().wake();
        for (_, link, executor) in &mut workers {
            link.beat(executor).unwrap();
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(told(&workers), first, "the series ended");
}
