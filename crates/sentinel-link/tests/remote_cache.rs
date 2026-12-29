use std::{
    io::Cursor,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use sentinel_cache::remote::{Chunk, Grant, Need, Refusal, Sink, Upload};
use sentinel_core::{
    AttemptId, Event, PoolId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions as P, Principal},
};
use sentinel_link::{
    controller::Controller,
    identity::Identity,
    session::{self, Capacity, Executor, Offer},
    worker,
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::{
    cache::{Class, Trust},
    negotiate::{Arch, Availability, Capabilities, Hello, ProtocolVersion},
};
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind, provisioning},
    logs::LogStore,
    runs,
    tenancy::{self, PoolKind},
    workers,
};

const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const PIPELINE: &str = "schema: 1\non: [push]\njobs:\n  build:\n    image: alpine:3\n    steps: [{ id: s, run: 'true' }]\n";

struct Deployment {
    dir: tempfile::TempDir,
    store: Arc<Store>,
    controller: Controller,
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
    let logs = Arc::new(LogStore::open(dir.path().join("logs")).unwrap());
    let objects =
        Arc::new(sentinel_store::objects::Objects::open(dir.path().join("objects")).unwrap());
    let controller = Controller::start(
        Arc::clone(&store),
        logs,
        objects,
        Identity::generate("controller").unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    controller.set_remote_cache(dir.path().join("remote-cache"));
    Deployment {
        dir,
        store,
        controller,
        tenant,
        repo,
        pool,
    }
}

impl Deployment {
    fn enrollment(&self) -> sentinel_auth::secret::Secret {
        let pool = self.pool;
        self.store
            .writer()
            .write(move |tx| {
                workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, UnixMillis::now())
            })
            .unwrap()
            .secret
    }

    fn run(&self) {
        let (tenant, repo, run) = (self.tenant, self.repo, RunId::new());
        let spec = RunSpec::new(
            PinnedSource::new("https://github.com/o/r.git", SHA, Some("refs/heads/main")).unwrap(),
            compile_str(PIPELINE).unwrap(),
        )
        .unwrap();
        self.store
            .writer()
            .write(move |tx| {
                let ids = runs::create_run(tx, tenant, repo, run, &spec, UnixMillis::now())?;
                for job in &ids {
                    runs::resolve_image(tx, tenant, *job, DIGEST, "linux/amd64")?;
                }
                Ok(ids)
            })
            .unwrap();
        self.controller.wake();
    }
}

struct Holder {
    taken: Mutex<Option<Offer>>,
    offers: Mutex<mpsc::Sender<Offer>>,
    held: Mutex<Vec<AttemptId>>,
    reporter: Mutex<Option<session::Reporter>>,
    availability: Mutex<Option<(u64, Availability)>>,
    logged: std::sync::atomic::AtomicBool,
}

impl Holder {
    fn new() -> (Arc<Holder>, mpsc::Receiver<Offer>) {
        let (tx, rx) = mpsc::channel();
        (
            Arc::new(Holder {
                taken: Mutex::new(None),
                offers: Mutex::new(tx),
                held: Mutex::new(Vec::new()),
                reporter: Mutex::new(None),
                availability: Mutex::new(None),
                logged: Default::default(),
            }),
            rx,
        )
    }

    fn reporter(&self) -> session::Reporter {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(r) = self.reporter.lock().unwrap().clone() {
                return r;
            }
            assert!(Instant::now() < deadline, "no session");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Executor for Holder {
    fn offered(&self, offer: &Offer) -> bool {
        self.held.lock().unwrap().push(offer.attempt);
        *self.taken.lock().unwrap() = Some(offer.clone());
        true
    }
    fn accepted(&self, _: AttemptId) {
        // Only now does the controller know that the attempt is held here, and what is reported before is stale.
        if let Some(taken) = self.taken.lock().unwrap().take() {
            let _ = self.offers.lock().unwrap().send(taken);
        }
    }
    fn stop(&self, attempt: AttemptId) {
        self.held.lock().unwrap().retain(|a| *a != attempt);
    }
    fn cancel(&self, _: AttemptId) {}
    fn held(&self) -> Vec<AttemptId> {
        self.held.lock().unwrap().clone()
    }
    fn renewed(&self, _: UnixMillis) {}
    fn attached(&self, reporter: session::Reporter) {
        *self.reporter.lock().unwrap() = Some(reporter);
    }
    fn detached(&self) {
        self.reporter.lock().unwrap().take();
    }
    fn spec(&self, _: AttemptId, _: session::JobContext, _: Vec<u8>) {}
    fn no_spec(&self, _: AttemptId) {}
    fn log_acked(&self, _: AttemptId, _: u64) {
        self.logged
            .store(true, std::sync::atomic::Ordering::Release);
    }
    fn log_refused(&self, _: AttemptId) {}
    fn availability(&self) -> Option<(u64, Availability)> {
        self.availability.lock().unwrap().clone()
    }
}

struct WorkerProcess {
    handle: Arc<worker::Handle>,
    thread: Option<thread::JoinHandle<Result<(), sentinel_link::Error>>>,
}

impl WorkerProcess {
    fn start(d: &Deployment, id: WorkerId, executor: Arc<Holder>) -> WorkerProcess {
        Self::start_with(d, id, executor, sentinel_protocol::negotiate::SUPPORTED_MAX)
    }

    fn start_with(
        d: &Deployment,
        id: WorkerId,
        executor: Arc<Holder>,
        protocol_max: ProtocolVersion,
    ) -> WorkerProcess {
        let handle = Arc::new(worker::Handle::new());
        let config = worker::Config {
            controller: d.controller.local_addr().into(),
            dialed: Default::default(),
            server: d.controller.fingerprint(),
            also_pinned: Vec::new(),
            worker: id,
            hello: Hello {
                protocol_min: ProtocolVersion(1),
                protocol_max,
                capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                arch: Arch::X86_64,
                software: "test".into(),
            },
            capacity: Capacity {
                cpu_millis: 4_000,
                memory_bytes: 8 << 30,
            },
            profile: sentinel_protocol::negotiate::Profile {
                // A profile-protocol worker states its scratch disk; zero offers none,
                // and every job declares some.
                disk_bytes: 64 << 30,
                ..sentinel_protocol::negotiate::Profile::default()
            },
            remote_cache: true,
        };
        let enrollment = d.enrollment();
        let grip = Arc::clone(&handle);
        let identity = Identity::generate("w").unwrap();
        sentinel_link::testing::enroll(&d.store, &enrollment, config.worker, &identity).unwrap();
        let thread =
            thread::spawn(move || worker::run(config, identity, &*executor, &grip, &|_| {}));
        WorkerProcess {
            handle,
            thread: Some(thread),
        }
    }
}

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        self.handle.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn eventually(what: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(20));
    }
}

fn upload(d: &Deployment, attempt: AttemptId, stream: &[u8]) -> Upload {
    Upload {
        attempt: *attempt.as_bytes(),
        tenant: *d.tenant.as_bytes(),
        repo: *d.repo.as_bytes(),
        class: Class::Dependencies.to_u8(),
        trust: Trust::Unprotected.to_u8(),
        os: sentinel_cache::remote::OS_LINUX,
        arch: sentinel_cache::remote::ARCH_X86_64,
        toolchain: [5; 32],
        name: "deps".into(),
        key: "deps-remote".into(),
        total: stream.len() as u64,
    }
}

fn need(u: &Upload, attempt: AttemptId) -> Need {
    Need {
        attempt: *attempt.as_bytes(),
        tenant: u.tenant,
        repo: u.repo,
        class: u.class,
        trust: u.trust,
        os: u.os,
        arch: u.arch,
        toolchain: u.toolchain,
        name: u.name.clone(),
        key: u.key.clone(),
        offset: 0,
        have: *blake3::Hasher::new().finalize().as_bytes(),
    }
}

#[derive(Default)]
struct Collect {
    grant: Option<Grant>,
    bytes: Vec<u8>,
    chunks: usize,
    stop_after: Option<usize>,
}

impl Sink for Collect {
    fn canceled(&self) -> bool {
        false
    }
    fn plan(&mut self, grant: &Grant) -> Result<(), Refusal> {
        self.grant = Some(*grant);
        Ok(())
    }
    fn chunk(&mut self, chunk: &Chunk) -> Result<(), Refusal> {
        if chunk.offset != self.bytes.len() as u64 {
            return Err(Refusal::Store);
        }
        self.bytes.extend_from_slice(&chunk.bytes);
        if chunk.prefix != *blake3::hash(&self.bytes).as_bytes() {
            return Err(Refusal::Store);
        }
        self.chunks += 1;
        if self.stop_after.is_some_and(|n| self.chunks >= n) {
            return Err(Refusal::Aborted);
        }
        Ok(())
    }
}

fn next_attempt(d: &Deployment, offers: &mpsc::Receiver<Offer>) -> Offer {
    d.run();
    offers.recv_timeout(Duration::from_secs(10)).unwrap()
}

fn finish(d: &Deployment, reporter: &session::Reporter, offer: &Offer) {
    let attempt = offer.attempt;
    eventually("the offer acknowledged", || {
        d.store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT acked_ms IS NOT NULL FROM attempts WHERE id = ?1",
                    [attempt.as_bytes()],
                    |r| r.get::<_, bool>(0),
                )?)
            })
            .unwrap_or(false)
    });
    for event in [
        Event::PreparationStarted,
        Event::StepsStarted,
        Event::FinalizationStarted,
        Event::Passed,
    ] {
        reporter.report(attempt, offer.fence, event).unwrap();
    }
    eventually("the attempt released", || {
        d.store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT released_ms IS NOT NULL FROM attempts WHERE id = ?1",
                    [attempt.as_bytes()],
                    |r| r.get::<_, bool>(0),
                )?)
            })
            .unwrap_or(false)
    });
}

/// A worker that lacks the cache has a job that wants it, and is gone again.
fn another_worker_asks(d: &Deployment, cache: &Upload) {
    let (holder, offers) = Holder::new();
    let _worker = WorkerProcess::start(d, WorkerId::new(), Arc::clone(&holder));
    let offer = next_attempt(d, &offers);
    let reporter = holder.reporter();
    let answer = reporter.remote_cache().unwrap().fetch(
        &need(cache, offer.attempt),
        Instant::now() + Duration::from_secs(20),
        &mut Collect::default(),
    );
    assert_eq!(answer, Err(Refusal::NoBundle));
    finish(d, &reporter, &offer);
}

#[test]
fn an_offer_after_the_terminal_report_is_stored_and_serves_the_next_attempt() {
    let d = deployment();
    let (holder, offers) = Holder::new();
    let stream: Vec<u8> = (0..600_000u32).map(|i| (i % 251) as u8).collect();
    another_worker_asks(&d, &upload(&d, AttemptId::new(), &stream));
    let _worker = WorkerProcess::start(&d, WorkerId::new(), Arc::clone(&holder));
    let offer = next_attempt(&d, &offers);
    let first = offer.attempt;
    let reporter = holder.reporter();
    finish(&d, &reporter, &offer);
    let remote = reporter.remote_cache().expect("a remote cache");
    let offered = upload(&d, first, &stream);
    remote
        .offer(
            &offered,
            Instant::now() + Duration::from_secs(20),
            &mut Cursor::new(stream.clone()),
        )
        .expect("an offer of a just-released attempt is stored");

    holder.held.lock().unwrap().retain(|a| *a != first);
    let second = next_attempt(&d, &offers).attempt;
    let mut full = Collect::default();
    remote
        .fetch(
            &need(&offered, second),
            Instant::now() + Duration::from_secs(20),
            &mut full,
        )
        .unwrap();
    assert_eq!(full.bytes, stream);

    let mut cut = Collect {
        stop_after: Some(1),
        ..Collect::default()
    };
    assert_eq!(
        remote.fetch(
            &need(&offered, second),
            Instant::now() + Duration::from_secs(20),
            &mut cut
        ),
        Err(Refusal::Aborted)
    );
    let started = Instant::now();
    let clean = loop {
        let mut again = Collect::default();
        match remote.fetch(
            &need(&offered, second),
            Instant::now() + Duration::from_secs(20),
            &mut again,
        ) {
            Ok(()) => break again,
            Err(Refusal::Busy) => {
                assert!(started.elapsed() < Duration::from_secs(10), "never drained");
                thread::sleep(Duration::from_millis(20));
            }
            Err(other) => panic!("a clean fetch after a cancel failed: {other}"),
        }
    };
    assert_eq!(clean.bytes, stream);

    let denied_before = d
        .controller
        .stats()
        .cache_denied
        .load(std::sync::atomic::Ordering::Relaxed);
    let (other_holder, _other_offers) = Holder::new();
    let _other = WorkerProcess::start(&d, WorkerId::new(), Arc::clone(&other_holder));
    let intruder = other_holder.reporter().remote_cache().unwrap();
    let stolen = upload(&d, second, b"not yours");
    assert_eq!(
        intruder.offer(
            &stolen,
            Instant::now() + Duration::from_secs(10),
            &mut Cursor::new(b"not yours".to_vec())
        ),
        Err(Refusal::Denied)
    );
    assert!(
        d.controller
            .stats()
            .cache_denied
            .load(std::sync::atomic::Ordering::Relaxed)
            > denied_before
    );
    // The gate binds a need to the attempt the asking worker holds, so a bundle another tenant's attempt
    // owns is never even opened for it, whichever side asked first.
    let opened_before = d
        .controller
        .stats()
        .cache_denied
        .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        intruder.fetch(
            &need(&offered, second),
            Instant::now() + Duration::from_secs(10),
            &mut Collect::default()
        ),
        Err(Refusal::Denied)
    );
    assert!(
        d.controller
            .stats()
            .cache_denied
            .load(std::sync::atomic::Ordering::Relaxed)
            > opened_before
    );
}

#[test]
fn a_copy_is_made_only_for_a_worker_that_lacks_the_cache_and_once() {
    let d = deployment();
    let stream = b"what the job built".to_vec();
    another_worker_asks(&d, &upload(&d, AttemptId::new(), &stream));
    let (holder, offers) = Holder::new();
    let _worker = WorkerProcess::start(&d, WorkerId::new(), Arc::clone(&holder));
    let attempt = next_attempt(&d, &offers).attempt;
    let remote = holder.reporter().remote_cache().unwrap();
    let soon = || Instant::now() + Duration::from_secs(20);
    let offer = |cache: &Upload| {
        remote
            .offer(cache, soon(), &mut Cursor::new(stream.clone()))
            .map(|_| ())
    };
    let fetch =
        |cache: &Upload| remote.fetch(&need(cache, attempt), soon(), &mut Collect::default());

    let own = Upload {
        name: "own".into(),
        ..upload(&d, attempt, &stream)
    };
    assert_eq!(
        offer(&own),
        Err(Refusal::Denied),
        "no other machine uses it"
    );
    assert_eq!(fetch(&own), Err(Refusal::NoBundle));
    assert_eq!(
        offer(&own),
        Err(Refusal::Denied),
        "only the worker that has it now"
    );

    let wanted = upload(&d, attempt, &stream);
    offer(&wanted).unwrap();
    assert_eq!(
        offer(&wanted),
        Err(Refusal::Denied),
        "the controller has it"
    );
    fetch(&wanted).unwrap();
}

#[test]
fn what_another_machine_will_miss_is_copied_before_it_asks() {
    let d = deployment();
    let stream = b"what the job built".to_vec();
    let with = |attempt, key: &str| Upload {
        key: key.into(),
        ..upload(&d, attempt, &stream)
    };
    let (theirs, their_offers) = Holder::new();
    let other = WorkerId::new();
    let _other = WorkerProcess::start(&d, other, Arc::clone(&theirs));
    let their_attempt = next_attempt(&d, &their_offers).attempt;
    let (holder, offers) = Holder::new();
    theirs.held.lock().unwrap().clear();
    d.store
        .writer()
        .write(move |tx| workers::drain(tx, Authority::HostLocal, other, UnixMillis::now()))
        .unwrap();
    let _worker = WorkerProcess::start(&d, WorkerId::new(), Arc::clone(&holder));
    let attempt = next_attempt(&d, &offers).attempt;
    let (their_remote, remote) = (
        theirs.reporter().remote_cache().unwrap(),
        holder.reporter().remote_cache().unwrap(),
    );
    let soon = || Instant::now() + Duration::from_secs(20);
    let offer = |remote: &dyn sentinel_cache::remote::Remote, cache: &Upload| {
        remote
            .offer(cache, soon(), &mut Cursor::new(stream.clone()))
            .map(|_| ())
    };

    let cold = with(their_attempt, "lock-1");
    assert_eq!(
        their_remote.fetch(&need(&cold, their_attempt), soon(), &mut Collect::default()),
        Err(Refusal::NoBundle)
    );
    assert_eq!(offer(&*their_remote, &cold), Err(Refusal::Denied));
    assert_eq!(
        offer(&*remote, &with(attempt, "lock-1")),
        Err(Refusal::Denied),
        "the other machine built it as well"
    );
    assert_eq!(
        offer(&*remote, &with(attempt, "lock-2")),
        Err(Refusal::Denied),
        "a machine that takes no jobs needs none"
    );

    d.store
        .writer()
        .write(move |tx| workers::undrain(tx, Authority::HostLocal, other))
        .unwrap();
    let huge = Upload {
        total: 1 << 40,
        ..with(attempt, "lock-3")
    };
    assert_eq!(offer(&*remote, &huge), Err(Refusal::TooLarge));
    offer(&*remote, &with(attempt, "lock-3")).expect("nothing of it was copied yet");
    offer(&*remote, &with(attempt, "lock-4")).unwrap();
    let mut got = Collect::default();
    their_remote
        .fetch(
            &need(&with(their_attempt, "lock-4"), their_attempt),
            soon(),
            &mut got,
        )
        .unwrap();
    assert_eq!(got.bytes, stream);
}

/// A disk that stands still for a moment and then takes everything.
struct Stalling<'a> {
    bytes: Vec<u8>,
    stall: &'a dyn Fn(),
}

impl Sink for Stalling<'_> {
    fn canceled(&self) -> bool {
        false
    }
    fn plan(&mut self, _: &Grant) -> Result<(), Refusal> {
        Ok(())
    }
    fn chunk(&mut self, chunk: &Chunk) -> Result<(), Refusal> {
        if self.bytes.is_empty() {
            (self.stall)();
        }
        self.bytes.extend_from_slice(&chunk.bytes);
        Ok(())
    }
}

#[test]
fn a_disk_slower_than_the_line_slows_a_fetch_and_does_not_end_it() {
    let d = deployment();
    let stream: Vec<u8> = (0..12u32 << 20).map(|i| (i % 251) as u8).collect();
    another_worker_asks(&d, &upload(&d, AttemptId::new(), &stream));
    let (holder, offers) = Holder::new();
    let _worker = WorkerProcess::start(&d, WorkerId::new(), Arc::clone(&holder));
    let attempt = next_attempt(&d, &offers).attempt;
    let reporter = holder.reporter();
    let remote = reporter.remote_cache().unwrap();
    let cache = upload(&d, attempt, &stream);
    let soon = || Instant::now() + Duration::from_secs(20);
    remote
        .offer(&cache, soon(), &mut Cursor::new(&stream))
        .unwrap();
    let mut slow = Stalling {
        bytes: Vec::new(),
        stall: &|| {
            thread::sleep(Duration::from_secs(1));
            reporter
                .log(
                    attempt,
                    &sentinel_protocol::logs::Frame {
                        seq: 1,
                        step: 0,
                        stream: sentinel_protocol::logs::Stream::Stdout,
                        bytes: b"still here\n".to_vec(),
                    },
                )
                .unwrap();
            eventually("the log line stored", || {
                holder.logged.load(std::sync::atomic::Ordering::Acquire)
            });
        },
    };
    remote
        .fetch(&need(&cache, attempt), soon(), &mut slow)
        .unwrap();
    assert!(slow.bytes == stream);
}

#[test]
fn a_worker_that_gives_no_credit_is_sent_the_whole_cache() {
    let d = deployment();
    // More pieces than the window, and few enough that they wait in the worker's queue and the socket.
    let stream = vec![7u8; 70 * sentinel_protocol::limits::MAX_CACHE_CHUNK_BYTES];
    another_worker_asks(&d, &upload(&d, AttemptId::new(), &stream));
    let (holder, offers) = Holder::new();
    let _worker = WorkerProcess::start_with(
        &d,
        WorkerId::new(),
        Arc::clone(&holder),
        ProtocolVersion(sentinel_protocol::negotiate::FETCH_CREDIT.0 - 1),
    );
    let attempt = next_attempt(&d, &offers).attempt;
    let remote = holder.reporter().remote_cache().unwrap();
    let cache = upload(&d, attempt, &stream);
    let soon = || Instant::now() + Duration::from_secs(20);
    remote
        .offer(&cache, soon(), &mut Cursor::new(&stream))
        .unwrap();
    let mut quick = Stalling {
        bytes: Vec::new(),
        stall: &|| {},
    };
    remote
        .fetch(&need(&cache, attempt), soon(), &mut quick)
        .unwrap();
    assert!(quick.bytes == stream);
}

#[test]
fn a_copy_is_written_slowly_and_holds_up_no_log() {
    let d = deployment();
    let stream = vec![7u8; 30 << 20];
    another_worker_asks(&d, &upload(&d, AttemptId::new(), &stream));
    let (holder, offers) = Holder::new();
    let _worker = WorkerProcess::start(&d, WorkerId::new(), Arc::clone(&holder));
    let attempt = next_attempt(&d, &offers).attempt;
    let reporter = holder.reporter();
    let remote = reporter.remote_cache().unwrap();
    let wanted = upload(&d, attempt, &stream);
    let started = Instant::now();
    thread::scope(|scope| {
        let copy = scope.spawn(|| {
            remote.offer(
                &wanted,
                started + Duration::from_secs(60),
                &mut Cursor::new(&stream),
            )
        });
        thread::sleep(Duration::from_millis(300));
        let logged = Instant::now();
        reporter
            .log(
                attempt,
                &sentinel_protocol::logs::Frame {
                    seq: 1,
                    step: 0,
                    stream: sentinel_protocol::logs::Stream::Stdout,
                    bytes: b"still here\n".to_vec(),
                },
            )
            .unwrap();
        eventually("the log line stored", || {
            holder.logged.load(std::sync::atomic::Ordering::Acquire)
        });
        let waited = logged.elapsed();
        assert!(waited < Duration::from_millis(500), "{waited:?}");
        assert!(!copy.is_finished());
        copy.join().unwrap().unwrap();
    });
    // 30 MiB at 20 MiB a second.
    assert!(started.elapsed() > Duration::from_millis(1300));
}

#[test]
fn a_worker_that_cannot_wait_for_the_controller_sends_no_copy() {
    let d = deployment();
    let stream = b"what the job built".to_vec();
    another_worker_asks(&d, &upload(&d, AttemptId::new(), &stream));
    let (holder, offers) = Holder::new();
    let _worker = WorkerProcess::start_with(
        &d,
        WorkerId::new(),
        Arc::clone(&holder),
        ProtocolVersion(sentinel_protocol::negotiate::CACHE_CREDIT.0 - 1),
    );
    let attempt = next_attempt(&d, &offers).attempt;
    let remote = holder.reporter().remote_cache().unwrap();
    let offered = remote.offer(
        &upload(&d, attempt, &stream),
        Instant::now() + Duration::from_secs(20),
        &mut Cursor::new(&stream),
    );
    assert_eq!(offered, Err(Refusal::Denied));
}

#[test]
fn the_profile_carries_and_refreshes_measured_availability() {
    let d = deployment();
    let (holder, _offers) = Holder::new();
    *holder.availability.lock().unwrap() = Some((
        1,
        Availability {
            images: vec![[0xaa; 8]],
            cache_bytes: 4096,
            load_ns: 0,
            missing_images: Vec::new(),
        },
    ));
    let id = WorkerId::new();
    let _worker = WorkerProcess::start(&d, id, Arc::clone(&holder));
    let row = |store: &Store| -> (Vec<u8>, i64) {
        store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT avail_images, cache_bytes FROM workers WHERE id = ?1",
                    [id.as_bytes()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .unwrap_or_default()
    };
    eventually("the opening profile", || row(&d.store).0 == vec![0xaa; 8]);
    assert_eq!(row(&d.store).1, 4096);
    *holder.availability.lock().unwrap() = Some((
        2,
        Availability {
            images: vec![[0xbb; 8], [0xaa; 8]],
            cache_bytes: 8192,
            load_ns: 0,
            missing_images: Vec::new(),
        },
    ));
    eventually("the refreshed profile", || {
        let (images, bytes) = row(&d.store);
        images.len() == 16 && bytes == 8192
    });
    let _ = &d.dir;
}
