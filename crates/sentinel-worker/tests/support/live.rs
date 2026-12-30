//! Shared by several test binaries, so it names no `sentinel_worker` item and asks `podman` directly.

#![allow(dead_code)]

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use sentinel_auth::secret::Digest;
use sentinel_core::{
    AttemptId, DeliveryId, JobId, PoolId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions as P, Principal},
};
use sentinel_link::{
    controller::Controller,
    identity::Identity,
    session::{Capacity, Executor},
    worker::{self, Handle},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::negotiate::{Arch, Capabilities, Hello, ProtocolVersion};
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind, provisioning},
    dispatch,
    jobs::JobRow,
    logs::LogStore,
    provenance::{self, Provenance},
    runs,
    tenancy::{self, PoolKind},
    workers,
};

pub const IMAGE: &str = "docker.io/library/busybox";
pub const DIGEST: &str = "sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";

pub fn require_podman() {
    assert!(
        std::env::var_os("SENTINEL_PODMAN_TESTS").is_some(),
        "set SENTINEL_PODMAN_TESTS=1 as a rootless Podman account"
    );
}

pub fn eventually(what: &str, within: Duration, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + within;
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(25));
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

pub struct Live {
    pub temp: tempfile::TempDir,
    pub store: Arc<Store>,
    pub logs: Arc<LogStore>,
    pub controller: Option<Controller>,
    pub tenant: TenantId,
    pub repo_id: RepoId,
    pub pool: PoolId,
    pub root: UserId,
    pub worker: WorkerId,
    pub storage: sentinel_auth::storage::StorageKey,
    pub worker_dir: PathBuf,
    pub repo: PathBuf,
    pub sha: String,
    handle: Arc<Handle>,
    link: Option<thread::JoinHandle<sentinel_link::Result<()>>>,
    settled: bool,
}

/// What a worker, in this process or another, needs to connect as the one that is enrolled.
pub struct Seat {
    controller: SocketAddr,
    server: Digest,
    worker: WorkerId,
    identity: PathBuf,
}

impl Seat {
    const CERT: &str = "worker.crt";
    const KEY: &str = "worker.key";

    /// As text, for another process; [`Seat::read`] is the way back.
    pub fn write(&self) -> String {
        let server: String = self.server.0.iter().map(|b| format!("{b:02x}")).collect();
        let (controller, worker) = (&self.controller, self.worker);
        format!("{controller}|{server}|{worker}|{}", self.identity.display())
    }

    pub fn read(text: &str) -> Seat {
        let parts: Vec<&str> = text.splitn(4, '|').collect();
        let byte = |n: usize| u8::from_str_radix(&parts[1][2 * n..2 * n + 2], 16).unwrap();
        Seat {
            controller: parts[0].parse().unwrap(),
            server: Digest(std::array::from_fn(byte)),
            worker: parts[2].parse().unwrap(),
            identity: PathBuf::from(parts[3]),
        }
    }

    pub fn worker(&self) -> WorkerId {
        self.worker
    }

    /// Works for the controller until `handle` is stopped.
    pub fn hold(
        &self,
        executor: &impl Executor,
        handle: &Handle,
        protocol_max: u16,
        capabilities: Capabilities,
    ) -> sentinel_link::Result<()> {
        let config = worker::Config {
            controller: self.controller.into(),
            dialed: Default::default(),
            server: self.server,
            also_pinned: Vec::new(),
            worker: self.worker,
            hello: Hello {
                protocol_min: ProtocolVersion(1),
                protocol_max: ProtocolVersion(protocol_max),
                capabilities,
                arch: Arch::X86_64,
                software: "test".into(),
            },
            capacity: Capacity {
                cpu_millis: 4_000,
                memory_bytes: 4 << 30,
            },
            profile: sentinel_protocol::negotiate::Profile {
                // A profile-protocol worker must state its scratch disk; zero offers none and every job declares some.
                disk_bytes: 64 << 30,
                ..sentinel_protocol::negotiate::Profile::default()
            },
            remote_cache: false,
        };
        let at = |name| self.identity.join(name);
        let identity = Identity::load(&at(Self::CERT), &at(Self::KEY))?;
        worker::run(config, identity, executor, handle, &|_| {})
    }
}

pub fn containers_of(worker: WorkerId) -> Option<Vec<String>> {
    // Not `podman::command`, because the unit tests of the worker have this file too.
    let output = Command::new("podman")
        .arg("--transient-store")
        .args(["ps", "-a", "--filter"])
        .arg(format!("label=io.sentinel.worker={worker}"))
        .args(["--format", "{{.Names}}"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::to_owned)
            .collect(),
    )
}

impl Live {
    pub fn start<E: Executor + Send + Sync + 'static>(
        make: impl FnOnce(&Path, WorkerId) -> E,
    ) -> (Live, Arc<E>) {
        Self::start_with(
            make,
            5,
            Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
            None,
        )
    }

    pub fn start_with<E: Executor + Send + Sync + 'static>(
        make: impl FnOnce(&Path, WorkerId) -> E,
        protocol_max: u16,
        capabilities: Capabilities,
        key: Option<Arc<sentinel_auth::sealed::Key>>,
    ) -> (Live, Arc<E>) {
        let mut live = Self::without_worker(key);
        let executor = live.join(make, protocol_max, capabilities);
        (live, executor)
    }

    /// A controller whose one worker is enrolled and not there.
    pub fn without_worker(key: Option<Arc<sentinel_auth::sealed::Key>>) -> Live {
        Self::with_pool(key, false)
    }

    /// The same with a pool that further organizations can be let into.
    pub fn with_shared_pool() -> Live {
        Self::with_pool(None, true)
    }

    fn with_pool(key: Option<Arc<sentinel_auth::sealed::Key>>, shared: bool) -> Live {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("origin");
        fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-q", "--initial-branch=main"]);
        fs::write(repo.join("greeting.txt"), "hello from git\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-q", "-m", "one"]);
        let sha = git(&repo, &["rev-parse", "HEAD"]);

        let store =
            Arc::new(Store::open(temp.path().join("metadata.sqlite"), Durability::Normal).unwrap());
        let (root, tenant, repo_id, pool) =
            (UserId::new(), TenantId::new(), RepoId::new(), PoolId::new());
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
                auth::set_membership(
                    tx,
                    Principal::new(root, P::ALL, None, None),
                    tenant,
                    root,
                    sentinel_core::auth::Role::TenantAdmin,
                )?;
                sentinel_store::jobs::insert_repo(tx, tenant, repo_id, "app", UnixMillis(1))?;
                tenancy::create_pool(
                    tx,
                    Authority::HostLocal,
                    pool,
                    "builders",
                    if shared {
                        PoolKind::Shared
                    } else {
                        PoolKind::Dedicated(tenant)
                    },
                    UnixMillis(1),
                )?;
                if shared {
                    tenancy::grant_pool(tx, Authority::HostLocal, pool, tenant, UnixMillis(1))?;
                    tenancy::bound_pool(tx, Authority::HostLocal, pool, 100)?;
                }
                Ok(())
            })
            .unwrap();
        let logs = Arc::new(LogStore::open(temp.path().join("logs")).unwrap());
        let objects =
            Arc::new(sentinel_store::objects::Objects::open(temp.path().join("objects")).unwrap());
        let controller = Controller::start(
            Arc::clone(&store),
            Arc::clone(&logs),
            objects,
            Identity::generate("controller").unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        if let Some(key) = &key {
            controller.set_source_key(Arc::clone(key));
        }
        let enrollment = store
            .writer()
            .write(move |tx| {
                workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, UnixMillis::now())
            })
            .unwrap()
            .secret;

        let worker_dir = temp.path().join("worker");
        fs::create_dir(&worker_dir).unwrap();
        let worker_id = WorkerId::new();
        let identity = Identity::generate("worker").unwrap();
        identity
            .save(&temp.path().join(Seat::CERT), &temp.path().join(Seat::KEY))
            .unwrap();
        sentinel_link::testing::enroll(&store, &enrollment, worker_id, &identity).unwrap();
        Live {
            temp,
            store,
            logs,
            controller: Some(controller),
            tenant,
            repo_id,
            pool,
            root,
            worker: worker_id,
            storage: sentinel_auth::storage::StorageKey::derive(
                key.as_deref(),
                worker_id.as_bytes(),
                tenant.as_bytes(),
            ),
            worker_dir,
            repo,
            sha,
            handle: Arc::new(Handle::new()),
            link: None,
            settled: false,
        }
    }

    pub fn seat(&self) -> Seat {
        Seat {
            controller: self.controller().local_addr(),
            server: self.controller().fingerprint(),
            worker: self.worker,
            identity: self.temp.path().to_owned(),
        }
    }

    /// Starts the worker in this process, in the place of one that is gone.
    pub fn join<E: Executor + Send + Sync + 'static>(
        &mut self,
        make: impl FnOnce(&Path, WorkerId) -> E,
        protocol_max: u16,
        capabilities: Capabilities,
    ) -> Arc<E> {
        let executor = Arc::new(make(&self.worker_dir, self.worker));
        self.handle = Arc::new(Handle::new());
        let (seat, held, handle) = (self.seat(), Arc::clone(&executor), Arc::clone(&self.handle));
        self.link = Some(thread::spawn(move || {
            seat.hold(&*held, &handle, protocol_max, capabilities)
        }));
        let there = vec![self.worker];
        eventually("worker connected", Duration::from_secs(60), || {
            self.controller().connected() == there
        });
        executor
    }

    /// Ends the session of the worker in this process.
    pub fn leave(&mut self) {
        self.handle.stop();
        if let Some(link) = self.link.take() {
            let _ = link.join();
        }
    }

    pub fn controller(&self) -> &Controller {
        self.controller.as_ref().expect("running")
    }

    /// Lets a second organization into a shared pool, whose jobs are enqueued from here on.
    pub fn as_another_organization(&mut self) {
        let (root, pool) = (self.root, self.pool);
        let (tenant, repo) = (TenantId::new(), RepoId::new());
        self.store
            .writer()
            .write(move |tx| {
                let who = Principal::new(root, P::ALL, None, None);
                auth::create_namespace(
                    tx,
                    who,
                    tenant,
                    Namespace::parse("other").unwrap(),
                    NamespaceKind::Organization,
                    UnixMillis(1),
                )?;
                sentinel_store::jobs::insert_repo(tx, tenant, repo, "app", UnixMillis(1))?;
                tenancy::grant_pool(tx, Authority::HostLocal, pool, tenant, UnixMillis(1))
            })
            .unwrap();
        (self.tenant, self.repo_id) = (tenant, repo);
    }

    pub fn enqueue(&self, yaml: &str) -> (RunId, Vec<JobId>) {
        self.enqueue_pinned(yaml, DIGEST)
    }

    pub fn enqueue_pinned(&self, yaml: &str, digest: &str) -> (RunId, Vec<JobId>) {
        self.enqueue_with(yaml, digest, None)
    }

    /// A push run: secrets reach only a run with the repository's own pipeline, so a test of their delivery needs this provenance.
    pub fn enqueue_push(&self, yaml: &str) -> (RunId, Vec<JobId>) {
        self.enqueue_with(yaml, DIGEST, Some("push"))
    }

    pub fn enqueue_with(
        &self,
        yaml: &str,
        digest: &str,
        trigger: Option<&'static str>,
    ) -> (RunId, Vec<JobId>) {
        let digest = digest.to_owned();
        let sha = self.sha.clone();
        let spec = RunSpec::new(
            PinnedSource::new(self.repo.to_str().unwrap(), &self.sha, Some("main")).unwrap(),
            compile_str(yaml).unwrap(),
        )
        .unwrap();
        let (tenant, repo_id, run) = (self.tenant, self.repo_id, RunId::new());
        let ids = self
            .store
            .writer()
            .write(move |tx| {
                let ids = runs::create_run(tx, tenant, repo_id, run, &spec, UnixMillis::now())?;
                for job in &ids {
                    runs::resolve_image(tx, tenant, *job, &digest, "linux/amd64")?;
                }
                if let Some(trigger) = trigger {
                    // The secret gate reads the delivery, not the trigger text.
                    let delivery = DeliveryId::new();
                    tx.execute(
                        "INSERT INTO webhook_deliveries(id, tenant_id, repo_id, provider,
external_id, event, ref_name, old_sha, new_sha, state, received_ms,
                            settled_ms, authentication)
                         VALUES (?1, ?2, ?3, 'github', ?4, 'push', 'refs/heads/main', ?5, ?5, 2,
                            ?6, ?6, 2)",
                        rusqlite::params![
                            delivery.as_bytes(),
                            tenant.as_bytes(),
                            repo_id.as_bytes(),
                            delivery.to_string(),
                            sha,
                            UnixMillis::now().0
                        ],
                    )?;
                    provenance::insert(
                        tx,
                        &Provenance {
                            tenant,
                            repo: repo_id,
                            trigger: trigger.into(),
                            delivery: Some(delivery),
                            provider: Some("github".into()),
                            ref_name: Some("refs/heads/main".into()),
                            old_sha: None,
                            new_sha: Some(sha.clone()),
                            head_sha: None,
                            base_sha: None,
                            merge_sha: None,
                            pipeline_sha: sha,
                            pipeline_path: Some(".sentinel.yml".into()),
                            pipeline_digest: [0; 16],
                            pr_number: None,
                            group_ref: None,
                        },
                        run,
                        UnixMillis::now(),
                    )?;
                }
                Ok(ids)
            })
            .unwrap();
        self.controller().wake();
        (run, ids)
    }

    pub fn job(&self, job: JobId) -> JobRow {
        self.store
            .read(|c| sentinel_store::jobs::get_job(c, self.tenant, job))
            .unwrap()
    }

    pub fn attempt(&self, job: JobId) -> Option<AttemptId> {
        self.store
            .read(|c| dispatch::latest_attempt(c, self.tenant, job))
            .unwrap()
    }

    pub fn printed(&self, run: RunId, job: JobId, needle: &str) -> bool {
        self.attempt(job).is_some_and(|attempt| {
            self.logs
                .tail(run, job, attempt, 0, 1_000, None)
                .map(|t| {
                    t.frames
                        .iter()
                        .any(|f| String::from_utf8_lossy(&f.bytes).contains(needle))
                })
                .unwrap_or(false)
        })
    }

    pub fn stop(mut self) {
        self.leave();
        if let Some(controller) = self.controller.take() {
            assert!(controller.shutdown(Duration::from_secs(10)));
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let left = containers_of(self.worker).expect("podman ps");
            if left.is_empty() {
                break;
            }
            assert!(Instant::now() < deadline, "containers left: {left:?}");
            thread::sleep(Duration::from_millis(100));
        }
        self.settled = true;
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        self.handle.stop();
        for name in containers_of(self.worker).unwrap_or_default() {
            let _ = Command::new("podman")
                .arg("--transient-store")
                .args(["rm", "-f", "-t", "0", "--", &name])
                .output();
        }
    }
}
