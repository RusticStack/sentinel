//! A worker that measures its own disk keeps the controller's figure current: a host whose caches, mirrors
//! and images grow (or shrink) re-sends the scratch disk it can offer, and an operator-stated figure is never
//! replaced. Identities of one machine share the file system, so the figure each measures already excludes
//! what the others keep there.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_auth::secret::Secret;
use sentinel_core::{
    AttemptId, PoolId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions, Principal},
};
use sentinel_link::{
    controller::Controller,
    identity::Identity,
    session::{self, Capacity, Executor, Offer},
    worker,
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::negotiate::{Arch, Capabilities, Hello, Profile, ProtocolVersion};
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind, provisioning},
    dispatch, jobs, runs,
    tenancy::{self, PoolKind},
    workers,
};

const GIB: u64 = 1 << 30;

struct Deployment {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    _logs: Arc<sentinel_store::logs::LogStore>,
    _objects: Arc<sentinel_store::objects::Objects>,
    controller: Controller,
    pool: PoolId,
}

fn deployment() -> Deployment {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let pool = PoolId::new();
    store
        .writer()
        .write(move |tx| {
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                pool,
                "farm",
                PoolKind::Shared,
                UnixMillis(1),
            )
        })
        .unwrap();
    let logs = Arc::new(sentinel_store::logs::LogStore::open(dir.path().join("logs")).unwrap());
    let objects =
        Arc::new(sentinel_store::objects::Objects::open(dir.path().join("objects")).unwrap());
    let controller = Controller::start(
        Arc::clone(&store),
        Arc::clone(&logs),
        Arc::clone(&objects),
        Identity::generate("controller").unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    Deployment {
        _dir: dir,
        store,
        _logs: logs,
        _objects: objects,
        controller,
        pool,
    }
}

impl Deployment {
    fn enrollment(&self) -> Secret {
        let pool = self.pool;
        self.store
            .writer()
            .write(move |tx| {
                workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, UnixMillis::now())
            })
            .unwrap()
            .secret
    }

    /// Queues a job that needs that much disk.
    fn queue(&self, gib: u64) {
        let (tenant, repo, run) = (TenantId::new(), RepoId::new(), RunId::new());
        let yaml = format!(
            "schema: 1\non: [push]\njobs:\n  a:\n    image: a:1\n    resources: {{ cpu: 1, memory: 1GiB, disk: {gib}GiB }}\n    steps: [{{ id: s, run: 'true' }}]\n"
        );
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let source = PinnedSource::new("https://github.com/o/r.git", sha, None).unwrap();
        let spec = RunSpec::new(source, compile_str(&yaml).unwrap()).unwrap();
        let (pool, root, now) = (self.pool, UserId::new(), UnixMillis::now());
        self.store
            .writer()
            .write(move |tx| {
                provisioning::insert_human(tx, root, "Root", true, now)?;
                let slug = format!("t{gib}");
                let slug = Namespace::parse(&slug).unwrap();
                let by = Principal::new(root, Permissions::ALL, None, None);
                auth::create_namespace(tx, by, tenant, slug, NamespaceKind::Organization, now)?;
                tenancy::grant_pool(tx, Authority::HostLocal, pool, tenant, now)?;
                jobs::insert_repo(tx, tenant, repo, "app", now)?;
                for job in runs::create_run(tx, tenant, repo, run, &spec, now)? {
                    let digest = format!("sha256:{}", "a".repeat(64));
                    runs::resolve_image(tx, tenant, job, &digest, "linux/amd64")?;
                }
                Ok(())
            })
            .unwrap();
    }

    /// The disk the controller offers `worker`, once the worker is enrolled.
    fn offered_disk(&self, worker: WorkerId) -> Option<i64> {
        self.store
            .read(move |c| dispatch::free_capacity(c, worker))
            .ok()
            .map(|free| free.disk_bytes)
    }
}

/// An executor that holds nothing and reports whatever disk room the test sets (`None`: a fixed statement).
struct Measured {
    load: Arc<AtomicU64>,
    room: AtomicU64,
    fixed: bool,
    held: Mutex<Vec<AttemptId>>,
    offered: AtomicU64,
}

impl Measured {
    fn new(room: u64, fixed: bool) -> Arc<Measured> {
        Arc::new(Measured {
            load: Arc::new(AtomicU64::new(0)),
            room: AtomicU64::new(room),
            fixed,
            held: Mutex::new(Vec::new()),
            offered: AtomicU64::new(0),
        })
    }
}

impl Executor for Measured {
    fn offered(&self, _: &Offer) -> bool {
        self.offered.fetch_add(1, Ordering::SeqCst);
        false
    }
    fn stop(&self, _: AttemptId) {}
    fn cancel(&self, _: AttemptId) {}
    fn held(&self) -> Vec<AttemptId> {
        self.held.lock().unwrap().clone()
    }
    fn renewed(&self, _: UnixMillis) {}
    fn attached(&self, _: session::Reporter) {}
    fn detached(&self) {}
    fn spec(&self, _: AttemptId, _: session::JobContext, _: Vec<u8>) {}
    fn no_spec(&self, _: AttemptId) {}
    fn log_acked(&self, _: AttemptId, _: u64) {}
    fn log_refused(&self, _: AttemptId) {}
    fn disk_room(&self) -> Option<u64> {
        (!self.fixed).then(|| self.room.load(Ordering::SeqCst))
    }
}

struct WorkerProcess {
    handle: Arc<worker::Handle>,
    thread: Option<thread::JoinHandle<()>>,
}

fn start(d: &Deployment, executor: Arc<Measured>, connect_disk: u64) -> (WorkerProcess, WorkerId) {
    let handle = Arc::new(worker::Handle::new());
    let load = Arc::clone(&executor.load);
    handle.set_load_source(Arc::new(move || Some(load.load(Ordering::SeqCst))));
    let id = WorkerId::new();
    let config = worker::Config {
        controller: d.controller.local_addr().into(),
        dialed: Default::default(),
        server: d.controller.fingerprint(),
        also_pinned: Vec::new(),
        worker: id,
        hello: Hello {
            protocol_min: ProtocolVersion(1),
            protocol_max: sentinel_protocol::negotiate::SUPPORTED_MAX,
            capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
            arch: Arch::X86_64,
            software: "host-disk".into(),
        },
        capacity: Capacity {
            cpu_millis: 4_000,
            memory_bytes: 8 * GIB,
        },
        profile: Profile {
            disk_bytes: connect_disk,
            ..Profile::default()
        },
        remote_cache: false,
    };
    let enrollment = d.enrollment();
    let grip = Arc::clone(&handle);
    let identity = Identity::generate("w").unwrap();
    sentinel_link::testing::enroll(&d.store, &enrollment, config.worker, &identity).unwrap();
    let thread = thread::spawn(move || {
        let _ = worker::run(config, identity, &*executor, &grip, &|_| {});
    });
    (
        WorkerProcess {
            handle,
            thread: Some(thread),
        },
        id,
    )
}

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        self.handle.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn eventually(what: &str, within: Duration, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + within;
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_measured_disk_follows_the_host_as_its_caches_grow_and_shrink() {
    let d = deployment();
    let executor = Measured::new(100 * GIB, false);
    let (_process, id) = start(&d, Arc::clone(&executor), 100 * GIB);
    eventually("the connect-time disk", Duration::from_secs(20), || {
        d.offered_disk(id) == Some((100 * GIB) as i64)
    });
    // Caches, mirrors and images fill the file system: the next heartbeat carries the smaller room.
    executor.room.store(60 * GIB, Ordering::SeqCst);
    eventually("the shrunken disk", Duration::from_secs(30), || {
        d.offered_disk(id) == Some((60 * GIB) as i64)
    });
    // A small wobble is not worth a profile message; the controller keeps the last figure it was sent.
    executor.room.store(60 * GIB + (10 << 20), Ordering::SeqCst);
    thread::sleep(Duration::from_secs(7));
    assert_eq!(d.offered_disk(id), Some((60 * GIB) as i64));
    // Space returning is offered again.
    executor.room.store(90 * GIB, Ordering::SeqCst);
    eventually("the recovered disk", Duration::from_secs(30), || {
        d.offered_disk(id) == Some((90 * GIB) as i64)
    });
}

/// Placement yields to work Sentinel did not offer, whenever that work comes and goes.
#[test]
fn a_hosts_load_is_restated_as_it_changes() {
    let d = deployment();
    let executor = Measured::new(100 * GIB, false);
    let (_process, id) = start(&d, Arc::clone(&executor), 100 * GIB);
    eventually("the connect-time profile", Duration::from_secs(20), || {
        d.offered_disk(id) == Some((100 * GIB) as i64)
    });
    let handle = d.controller.handle();
    let finish = || handle.placement_ranking()[0].expected_finish_ns;
    let idle = finish();
    // The first beat records when the worker was seen.
    thread::sleep(Duration::from_secs(1));
    let commits = d.store.changes().generation();
    executor.load.store(300_000_000, Ordering::SeqCst);
    eventually("three busy cores", Duration::from_secs(20), || {
        finish() > idle
    });
    let busy = finish();
    executor.load.store(100_000_000, Ordering::SeqCst);
    eventually("one busy core", Duration::from_secs(20), || finish() < busy);
    assert!(finish() > idle);
    assert_eq!(
        d.store.changes().generation(),
        commits,
        "a load is no reason to write, nor to wake whoever waits for a commit"
    );
}

#[test]
fn a_job_does_not_wait_for_disk_that_is_free_but_was_not_worth_stating() {
    let d = deployment();
    let executor = Measured::new(100 * GIB, false);
    let (_process, id) = start(&d, Arc::clone(&executor), 100 * GIB);
    eventually("the connect-time disk", Duration::from_secs(20), || {
        d.offered_disk(id) == Some((100 * GIB) as i64)
    });
    executor.room.store(103 * GIB, Ordering::SeqCst);
    // More than the worker can have by now without having said so: no reason to ask.
    d.queue(200);
    thread::sleep(Duration::from_secs(7));
    assert_eq!(d.offered_disk(id), Some((100 * GIB) as i64));
    assert_eq!(executor.offered.load(Ordering::SeqCst), 0);

    d.queue(102);
    eventually("the offer", Duration::from_secs(20), || {
        executor.offered.load(Ordering::SeqCst) > 0
    });
    // Until its refusal arrives, the job holds what it was offered.
    eventually("the stated disk", Duration::from_secs(20), || {
        d.offered_disk(id) == Some((103 * GIB) as i64)
    });
}

#[test]
fn a_stated_disk_is_never_replaced_by_a_measurement() {
    let d = deployment();
    let executor = Measured::new(10 * GIB, true);
    let (_process, id) = start(&d, Arc::clone(&executor), 40 * GIB);
    eventually("the stated disk", Duration::from_secs(20), || {
        d.offered_disk(id) == Some((40 * GIB) as i64)
    });
    executor.room.store(5 * GIB, Ordering::SeqCst);
    thread::sleep(Duration::from_secs(7));
    assert_eq!(d.offered_disk(id), Some((40 * GIB) as i64));
}
