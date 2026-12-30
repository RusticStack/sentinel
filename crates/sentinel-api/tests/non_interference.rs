//! One deployment serves organizations that must not be able to tell that the others exist. The same world is built twice,
//! once with organization B alone and once with A beside it on the same machine, and everything B can ask is asked in
//! both: whatever the answers differ in, A told B.
//!
//! The command-line client has no other source than these answers, so what holds for them holds for what it prints.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, BufReader, Read as _, Write as _},
    net::TcpStream,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_core::{
    ArtifactId, AttemptId, Event, FailureClass, Fence, GithubAppId, InstallationId, JobId, PoolId,
    RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions as P, Principal, Role},
};
use sentinel_link::{
    controller::Controller,
    identity::Identity,
    session::{Executor, JobContext, Offer, Reporter},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::{
    logs::{Frame, Stream},
    negotiate::{Arch, Capabilities, Hello, ProtocolVersion},
    summary::{AttemptSummary, StepOutcome, StepRecord},
};
use sentinel_store::{
    Durability, Store, artifacts,
    auth::{self, Authority, NamespaceKind},
    checks, dispatch, email, github_app, local_auth,
    logs::LogStore,
    objects::{Digest, Entry, Expect, Kind, Objects},
    registration::{self, Admission, Applicant, DeploymentPolicy, Terms},
    runs, space,
    tenancy::{self, PoolKind},
    tokens::{self, Grant},
    workers,
};
use serde_json::{Map, Value, json};

#[path = "support/access.rs"]
mod access;
#[path = "support/served.rs"]
mod served;

use access::{Body, Target, accepted_body, filled};

const PASSWORD: &str = "an acceptable member password";
const OTHER_PASSWORD: &str = "what a stranger would choose";
const DIGEST: &str = "sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const PUBLIC_URL: &str = "https://ci.example.test";

/// What may differ, and why it cannot be otherwise. An entry that nothing needs any more fails the test.
const PERMITTED: &[(&str, &str)] = &[(
    "bea PUT /api/v1/tenants/{}/members/{} by A's identifier",
    "whoever holds an account's random identifier was given it",
)];

/// Streams do not end, so they are read by a test of their own.
const STREAMS: &[&str] = &[
    "GET /api/v1/events",
    "GET /api/v1/runs/{}/events",
    "GET /api/v1/attempts/{}/logs/stream",
];

/// A machine that takes every offer and never ends a job.
#[derive(Default)]
struct Keeps(Mutex<Vec<AttemptId>>);

impl Executor for Keeps {
    fn offered(&self, offer: &Offer) -> bool {
        self.0.lock().unwrap().push(offer.attempt);
        true
    }
    fn stop(&self, attempt: AttemptId) {
        self.0.lock().unwrap().retain(|held| *held != attempt);
    }
    fn cancel(&self, _: AttemptId) {}
    fn held(&self) -> Vec<AttemptId> {
        self.0.lock().unwrap().clone()
    }
    fn renewed(&self, _: UnixMillis) {}
    fn attached(&self, _: Reporter) {}
    fn detached(&self) {}
    fn spec(&self, _: AttemptId, _: JobContext, _: Vec<u8>) {}
    fn no_spec(&self, _: AttemptId) {}
    fn log_acked(&self, _: AttemptId, _: u64) {}
    fn log_refused(&self, _: AttemptId) {}
}

/// Who asks.
struct Caller {
    name: &'static str,
    headers: Vec<(String, String)>,
}

struct World {
    dir: tempfile::TempDir,
    store: Arc<Store>,
    key: Arc<sentinel_auth::sealed::Key>,
    /// The GitHub Apps in force.
    apps: sentinel_github::apps::Apps,
    /// A's App and its installation, or what somebody might guess.
    foreign_app: GithubAppId,
    foreign_installation: InstallationId,
    logs: Arc<LogStore>,
    objects: Arc<Objects>,
    controller: Controller,
    server: Option<sentinel_api::Server>,
    base: String,
    root: UserId,
    pool: PoolId,
    worker: WorkerId,
    stop: Arc<AtomicBool>,
    /// Identifiers this world made, by what they stand for.
    names: BTreeMap<String, String>,
    callers: Vec<Caller>,
    own: Target,
    /// What A calls its things where A is; what somebody might guess where it is not.
    foreign: Target,
    asked: AtomicU32,
}

impl Drop for World {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown();
        }
        self.stop.store(true, Ordering::Release);
    }
}

fn eventually<T>(what: &str, mut look: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(found) = look() {
            return found;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

fn pipeline(cpu: u32) -> String {
    format!(
        "schema: 1
on: [push]
jobs:
  build:
    image: docker.io/library/busybox@{DIGEST}
    resources: {{ cpu: {cpu}, memory: 1GiB }}
    steps: [{{ id: s, run: 'true' }}]
  test:
    image: docker.io/library/busybox@{DIGEST}
    needs: [build]
    steps: [{{ id: s, run: 'true' }}]
"
    )
}

/// What one organization is made of.
struct Org {
    slug: &'static str,
    home: &'static str,
    repo: &'static str,
    admin: &'static str,
    reader: &'static str,
    /// The processors its running job holds of the eight there are.
    cpu: u32,
}

const A: Org = Org {
    slug: "aspen",
    home: "ada-home",
    repo: "app",
    admin: "ada",
    reader: "abe",
    cpu: 3,
};
const B: Org = Org {
    slug: "birch",
    home: "bea-home",
    repo: "site",
    admin: "bea",
    reader: "ben",
    cpu: 2,
};
/// A member of B, and of A where there is one.
const SHARED: &str = "cleo";
/// The proven address of a member of A.
const A_MAILBOX: &str = "abe@example.com";
const A_ONLY: &[u8] = b"aspen-bytes";
/// Kept by both, so that one organization's upload could stand in for another's.
const REPORT: &[u8] = b"report-bytes";

impl World {
    fn new(beside: bool) -> World {
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
        let logs = Arc::new(LogStore::open(dir.path().join("logs")).unwrap());
        let objects = Arc::new(Objects::open(dir.path()).unwrap());
        let key_path = dir.path().join("master.key");
        sentinel_auth::sealed::Key::create(&key_path).unwrap();
        let key = Arc::new(sentinel_auth::sealed::Key::load(&key_path).unwrap());
        let now = UnixMillis::now();
        let root = local_auth::bootstrap(
            &store,
            "root",
            "Root",
            b"an operator password, long enough",
            now,
        )
        .unwrap();
        email::set_delivery(&store, true, Some(PUBLIC_URL), now).unwrap();
        let (pool, spare, worker) = (PoolId::new(), PoolId::new(), WorkerId::new());
        let enrollment = store
            .writer()
            .write(move |tx| {
                registration::set_policy(
                    tx,
                    Authority::HostLocal,
                    // Strangers may apply, so what registration answers is asked as well.
                    DeploymentPolicy {
                        registration: registration::Registration::ApprovalRequired,
                        ..registration::policy(tx)?
                    },
                    now,
                )?;
                for (pool, name) in [(pool, "builders"), (spare, "spare")] {
                    tenancy::create_pool(
                        tx,
                        Authority::HostLocal,
                        pool,
                        name,
                        PoolKind::Shared,
                        now,
                    )?;
                }
                workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, now)
            })
            .unwrap()
            .secret;
        let controller = Controller::start(
            Arc::clone(&store),
            Arc::clone(&logs),
            Arc::clone(&objects),
            Identity::generate("controller").unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let github = sentinel_api::GithubAppSetup::default();
        let apps = github.apps.clone();
        let server = sentinel_api::Server::start_with(
            sentinel_api::Config {
                listen: "127.0.0.1:0".parse().unwrap(),
                store: Arc::clone(&store),
                logs: Arc::clone(&logs),
                objects: Arc::clone(&objects),
                controller: controller.handle(),
                secret_key: Some(Arc::clone(&key)),
                sessions: local_auth::Policy::default(),
                intake: None,
                public_url: None,
                trusted_proxies: sentinel_api::TrustedProxy::loopback(),
            },
            sentinel_api::Options {
                github_app: github,
                ..Default::default()
            },
        )
        .unwrap();
        let identity = Identity::generate("machine").unwrap();
        sentinel_link::testing::enroll(&store, &enrollment, worker, &identity).unwrap();
        let mut link = sentinel_link::session::connect(
            &controller.local_addr().into(),
            &Default::default(),
            &sentinel_link::tls::client(identity, controller.fingerprint()).unwrap(),
            worker,
            Hello {
                protocol_min: ProtocolVersion(1),
                protocol_max: sentinel_protocol::negotiate::SUPPORTED_MAX,
                capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                arch: Arch::X86_64,
                software: "test".into(),
            },
            sentinel_link::session::Capacity {
                cpu_millis: 8_000,
                memory_bytes: 16 << 30,
            },
        )
        .unwrap();
        link.send_profile(&sentinel_protocol::negotiate::Profile {
            disk_bytes: 64 << 30,
            ..Default::default()
        })
        .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let gone = Arc::clone(&stop);
        thread::spawn(move || {
            let _ = link.run(&Keeps::default(), || gone.load(Ordering::Acquire));
        });
        let unknown = || Target {
            org: A.slug.into(),
            home: A.home.into(),
            repo: A.repo.into(),
            home_repo: "notes".into(),
            ..Target::guess()
        };
        let mut world = World {
            base: format!("http://{}", server.local_addr()),
            dir,
            store,
            logs,
            objects,
            controller,
            server: Some(server),
            root,
            pool,
            worker,
            stop,
            names: BTreeMap::new(),
            key,
            apps,
            foreign_app: GithubAppId::new(),
            foreign_installation: InstallationId::new(),
            callers: Vec::new(),
            own: unknown(),
            foreign: unknown(),
            asked: AtomicU32::new(0),
        };
        world.name("pool", pool);
        world.name("worker", worker);
        world.name("root", root);
        let kept = world
            .objects
            .stage(TenantId::new(), A_ONLY, u64::MAX, Expect::default())
            .unwrap()
            .digest()
            .to_string();
        world.name("what only A has", &kept);
        world.foreign.digest = kept;
        let shared = world.person(SHARED);
        if beside {
            world.foreign = world.organization(&A, shared);
        }
        world.own = world.organization(&B, shared);
        for (what, target) in [
            ("foreign", world.foreign.clone()),
            ("own", world.own.clone()),
        ] {
            for (part, value) in [
                ("run", target.run),
                ("job", target.job),
                ("attempt", target.attempt),
                ("artifact", target.artifact),
                ("upload", target.upload),
                ("user", target.user),
                ("worker", target.worker),
                ("pool", target.pool),
            ] {
                world
                    .names
                    .entry(value)
                    .or_insert_with(|| format!("<{what} {part}>"));
            }
        }
        world.callers = vec![
            world.session(B.admin),
            world.session(B.reader),
            world.service(),
            Caller {
                name: "nobody",
                headers: Vec::new(),
            },
        ];
        world
    }

    fn name(&mut self, what: &str, id: impl std::fmt::Display) {
        self.names.insert(id.to_string(), format!("<{what}>"));
    }

    #[track_caller]
    fn write<T: Send + 'static>(
        &self,
        run: impl FnOnce(&rusqlite::Transaction<'_>) -> sentinel_store::Result<T> + Send + 'static,
    ) -> T {
        self.store.writer().write(run).unwrap()
    }

    fn person(&mut self, username: &'static str) -> UserId {
        let invitation = self
            .write(|tx| {
                registration::invite(
                    tx,
                    Authority::HostLocal,
                    Terms::default(),
                    UnixMillis::now(),
                )
            })
            .secret;
        let admitted = registration::register(
            &self.store,
            Applicant::Local {
                display_name: username,
                username,
                password: PASSWORD.as_bytes(),
            },
            Some(&invitation),
            UnixMillis::now(),
        )
        .unwrap();
        let Admission::Admitted(user) = admitted else {
            panic!("{admitted:?}");
        };
        self.name(username, user);
        user
    }

    fn admin(&self, user: UserId) -> Principal {
        Principal::new(user, P::ALL, None, None)
    }

    fn organization(&mut self, org: &Org, shared: UserId) -> Target {
        let (admin, reader) = (self.person(org.admin), self.person(org.reader));
        let (tenant, home, repo) = (TenantId::new(), TenantId::new(), RepoId::new());
        for (what, id) in [("organization", tenant), ("home", home)] {
            self.name(&format!("{} {what}", org.slug), id);
        }
        self.name(&format!("{} repository", org.slug), repo);
        let (root, pool, now) = (self.admin(self.root), self.pool, UnixMillis::now());
        let (slug, home_slug, name) = (org.slug, org.home, org.repo);
        self.write(move |tx| {
            for (id, slug, kind) in [
                (tenant, slug, NamespaceKind::Organization),
                (home, home_slug, NamespaceKind::Personal(admin)),
            ] {
                auth::create_namespace(tx, root, id, Namespace::parse(slug).unwrap(), kind, now)?;
            }
            auth::set_membership(tx, root, tenant, admin, Role::TenantAdmin)?;
            auth::set_membership(tx, root, tenant, reader, Role::Reader)?;
            auth::set_membership(tx, root, tenant, shared, Role::Operator)?;
            auth::create_repo(tx, root, tenant, repo, name, now)?;
            auth::create_repo(tx, root, home, RepoId::new(), "notes", now)?;
            let by = Principal::new(admin, P::ALL, None, None);
            auth::set_repo_grant(tx, by, repo, reader, P::READ)?;
            tx.execute(
                "UPDATE users SET email = display_name || '@example.com', email_verified_ms = 1
                 WHERE id = ?1",
                [reader.as_bytes()],
            )?;
            tenancy::grant_pool(tx, Authority::HostLocal, pool, tenant, now)
        });
        let caller = self.session(org.admin);
        let set = |method: &str, path: String, body: Body, expected: u16| {
            let answer = self.ask(&caller, method, &path, &body);
            assert_eq!(answer.status, expected, "{method} {path}: {}", answer.body);
            serde_json::from_str::<Value>(&answer.body).unwrap_or_default()
        };
        for path in [
            format!("/api/v1/tenants/{slug}/secrets/TOKEN?repo={name}"),
            format!("/api/v1/tenants/{slug}/secrets/SHARED"),
        ] {
            set("PUT", path, Body::Raw(b"a-secret-value"), 200);
        }
        // The same address is invited by each: whoever comes second must not notice.
        for address in ["someone@example.com", &format!("{slug}@example.com")] {
            set(
                "POST",
                format!("/api/v1/tenants/{slug}/invitations"),
                Body::Json(json!({ "email": address, "role": "reader" })),
                201,
            );
        }
        let upload = set(
            "POST",
            format!("/api/v1/tenants/{slug}/uploads"),
            Body::Json(json!({ "len": 4 })),
            201,
        );
        let failed = self.run(tenant, repo, admin, 1);
        let (attempt, fence) = self.placed(tenant, failed.1[0]);
        self.log(
            failed.0,
            failed.1[0],
            attempt,
            "error: it does not compile\n",
        );
        self.logs
            .finish(failed.0, failed.1[0], attempt, 1, &[])
            .unwrap();
        self.fail(attempt, fence);
        let live = self.run(tenant, repo, admin, org.cpu);
        let (attempt, _) = self.placed(tenant, live.1[0]);
        self.log(
            live.0,
            live.1[0],
            attempt,
            "hello from the build\nsecond line\n",
        );
        let (artifact, digest) = self.artifact(tenant, live.0, live.1[0], attempt);
        self.name("report", &digest);
        let (app, installation) = self.github(tenant, org);
        if org.slug == A.slug {
            (self.foreign_app, self.foreign_installation) = (app, installation);
        }
        // A machine and bytes that only this organization has.
        let (digest, pool, worker) = if org.slug == A.slug {
            let (pool, worker) = self.own_machine(tenant);
            let kept = self.store_bytes(tenant, A_ONLY).to_string();
            (kept, pool, worker)
        } else {
            (digest, self.pool, self.worker)
        };
        // Larger than what either organization's own running job leaves of the machine.
        let waits = self.run(tenant, repo, admin, 7);
        for (what, (run, jobs)) in [("failed", &failed), ("live", &live), ("waiting", &waits)] {
            self.name(&format!("{slug} {what} run"), run);
            for (index, job) in jobs.iter().enumerate() {
                self.name(&format!("{slug} {what} job {index}"), job);
            }
        }
        let (live_job, waits_job) = (live.1[0], waits.1[0]);
        self.write(move |tx| {
            for (job, user) in [(live_job, admin), (waits_job, admin)] {
                sentinel_store::operations::record(
                    tx,
                    tenant,
                    sentinel_store::operations::Action::RerunJob,
                    *job.as_bytes(),
                    sentinel_store::operations::Actor::Session(user),
                    now,
                )?;
            }
            Ok(())
        });
        Target {
            org: slug.into(),
            home: org.home.into(),
            repo: name.into(),
            home_repo: "notes".into(),
            run: live.0.to_string(),
            job: live.1[0].to_string(),
            attempt: attempt.to_string(),
            artifact: artifact.to_string(),
            digest,
            upload: upload["upload"].as_str().unwrap().to_owned(),
            user: shared.to_string(),
            worker: worker.to_string(),
            pool: pool.to_string(),
            repo_id: repo.to_string(),
        }
    }

    fn own_machine(&self, tenant: TenantId) -> (PoolId, WorkerId) {
        let (pool, worker, now) = (PoolId::new(), WorkerId::new(), UnixMillis::now());
        let enrollment = self.write(move |tx| {
            let kind = PoolKind::Dedicated(tenant);
            tenancy::create_pool(tx, Authority::HostLocal, pool, "aspen-only", kind, now)?;
            workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, now)
        });
        let identity = Identity::generate("machine").unwrap();
        sentinel_link::testing::enroll(&self.store, &enrollment.secret, worker, &identity).unwrap();
        (pool, worker)
    }

    fn store_bytes(&self, tenant: TenantId, bytes: &[u8]) -> Digest {
        let staged = self
            .objects
            .stage(tenant, bytes, u64::MAX, Expect::default())
            .unwrap();
        let digest = staged.digest();
        let objects = Arc::clone(&self.objects);
        self.write(move |tx| objects.commit(tx, &staged).map(|_| ()));
        digest
    }

    fn run(&self, tenant: TenantId, repo: RepoId, user: UserId, cpu: u32) -> (RunId, Vec<JobId>) {
        let source = PinnedSource::new(
            "https://github.com/o/r.git",
            COMMIT,
            Some("refs/heads/main"),
        )
        .unwrap();
        let spec = RunSpec::new(source, compile_str(&pipeline(cpu)).unwrap()).unwrap();
        let by = self.admin(user);
        let made = self.write(move |tx| {
            let (run, now) = (RunId::new(), UnixMillis::now());
            let jobs = auth::create_run(tx, by, repo, run, &spec, now)?;
            for job in &jobs {
                runs::resolve_image(tx, tenant, *job, DIGEST, "linux/amd64")?;
            }
            checks::record_run(tx, tenant, run, now)?;
            Ok((run, jobs))
        });
        self.controller.wake();
        made
    }

    /// The attempt the controller made of a job, once the machine has it.
    fn placed(&self, tenant: TenantId, job: JobId) -> (AttemptId, Fence) {
        eventually("a job to be placed", || {
            self.store
                .read(|c| {
                    use rusqlite::OptionalExtension as _;
                    Ok(c.query_row(
                        "SELECT id, fence FROM attempts
                         WHERE tenant_id = ?1 AND job_id = ?2 AND acked_ms IS NOT NULL",
                        rusqlite::params![tenant.as_bytes(), job.as_bytes()],
                        |r| Ok((r.get::<_, [u8; 16]>(0)?, r.get::<_, i64>(1)?)),
                    )
                    .optional()?)
                })
                .unwrap()
                .map(|(id, fence)| (AttemptId::from_bytes(id).unwrap(), Fence(fence as u64)))
        })
    }

    fn log(&self, run: RunId, job: JobId, attempt: AttemptId, text: &str) {
        for (seq, line) in (1..).zip(text.split_inclusive('\n')) {
            self.logs
                .append(
                    run,
                    job,
                    attempt,
                    &Frame {
                        seq,
                        step: 0,
                        stream: Stream::Stdout,
                        bytes: line.as_bytes().to_vec(),
                    },
                )
                .unwrap();
        }
    }

    fn fail(&self, attempt: AttemptId, fence: Fence) {
        let summary = AttemptSummary {
            steps: vec![StepRecord {
                index: 0,
                id: "s".into(),
                outcome: StepOutcome::Failed { code: 1 },
                allowed: false,
                duration_ns: Some(1_000_000),
            }],
            ..AttemptSummary::default()
        }
        .encode()
        .unwrap();
        let worker = self.worker;
        self.write(move |tx| {
            for event in [
                Event::PreparationStarted,
                Event::StepsStarted,
                Event::FinalizationStarted,
                Event::Failed(FailureClass::CommandFailed),
            ] {
                let last = matches!(event, Event::Failed(_)).then_some(&summary[..]);
                let now = UnixMillis::steady();
                dispatch::report(tx, worker, attempt, fence, event, last, now, None)?;
            }
            dispatch::log_ended(tx, attempt)
        });
    }

    fn artifact(
        &self,
        tenant: TenantId,
        run: RunId,
        job: JobId,
        attempt: AttemptId,
    ) -> (ArtifactId, String) {
        let staged = self
            .objects
            .stage(tenant, REPORT, u64::MAX, Expect::default())
            .unwrap();
        let digest = staged.digest().to_string();
        let objects = Arc::clone(&self.objects);
        let artifact = self.write(move |tx| {
            objects.commit(tx, &staged)?;
            let version = objects.commit_manifest(
                tx,
                tenant,
                Kind::Artifact,
                &artifacts::manifest_name(job, "report"),
                &[Entry {
                    path: "out/report.txt".into(),
                    digest: staged.digest(),
                    len: staged.len(),
                    mode: 0o644,
                }],
            )?;
            let now = UnixMillis::now();
            artifacts::record(
                tx,
                tenant,
                run,
                job,
                attempt,
                "report",
                artifacts::State::Captured,
                Some(version),
                1,
                staged.len(),
                UnixMillis(now.0 + 7 * 86_400_000),
                now,
            )
        });
        (artifact, digest)
    }

    /// The organization's own GitHub App, in force and installed on its account.
    fn github(&mut self, tenant: TenantId, org: &Org) -> (GithubAppId, InstallationId) {
        let (app, number) = (GithubAppId::new(), u64::from(org.cpu));
        self.name(&format!("{} App", org.slug), app);
        let public = github_app::Public {
            web_url: "https://github.com".into(),
            // Nothing listens there: no test may reach GitHub.
            api_url: "https://127.0.0.1:9".into(),
            app_id: number,
            slug: format!("{}-ci", org.slug),
            name: format!("{} CI", org.slug),
            owner: org.slug.into(),
            owner_id: number,
            html_url: format!("https://github.com/apps/{}-ci", org.slug),
            client_id: Some(format!("Iv1.{}", org.slug)),
        };
        let (secret, hook) = (Some("client secret"), Some("hook secret"));
        let sealed = github_app::seal(&self.key, app, number, "no key", secret, hook);
        let (root, slug, now) = (self.admin(self.root), org.slug, UnixMillis::now());
        self.write(move |tx| {
            github_app::store(tx, app, Some(tenant), &public, &sealed, None, now)?;
            let seen = github_app::Observed {
                external_id: number,
                account_id: number,
                login: slug,
                personal: false,
                suspended: false,
                permissions_valid: true,
                runner: sentinel_core::RunnerPermissions::ALL,
                write: sentinel_core::WritePermissions::ALL,
            };
            github_app::bind(tx, root, app, tenant, &seen, now).map(|_| ())
        });
        let (facts, installation) = self
            .store
            .read(|c| {
                let id: [u8; 16] = c.query_row(
                    "SELECT id FROM installations WHERE app_id = ?1",
                    [app.as_bytes()],
                    |r| r.get(0),
                )?;
                let facts = github_app::owned(c, Some(tenant))?.expect("an App");
                Ok((facts, InstallationId::from_bytes(id).unwrap()))
            })
            .unwrap();
        self.name(&format!("{} installation", org.slug), installation);
        sentinel_api::put_in_force(&self.store, &self.key, &self.apps, facts).unwrap();
        (app, installation)
    }

    /// A browser session that has just proved itself again.
    fn session(&self, name: &'static str) -> Caller {
        let nobody = Caller {
            name,
            headers: Vec::new(),
        };
        let login = Body::Json(json!({ "username": name, "password": PASSWORD }));
        let answer = self.ask(&nobody, "POST", "/api/v1/login", &login);
        assert_eq!(answer.status, 200, "{}", answer.body);
        let cookie = answer
            .headers
            .iter()
            .find_map(|h| h.strip_prefix("set-cookie: "))
            .and_then(|v| v.split(';').next())
            .unwrap()
            .to_owned();
        let body: Value = serde_json::from_str(&answer.body).unwrap();
        self.write(|tx| {
            tx.execute(
                "UPDATE sessions SET stepped_up_ms = ?1 WHERE stepped_up_ms IS NULL",
                [UnixMillis::now().0],
            )?;
            Ok(())
        });
        Caller {
            name,
            headers: vec![
                ("cookie".into(), cookie),
                (
                    "x-sentinel-csrf".into(),
                    body["csrf"].as_str().unwrap().to_owned(),
                ),
            ],
        }
    }

    fn service(&mut self) -> Caller {
        let (account, org) = (UserId::new(), self.own.org.clone());
        self.name("service account", account);
        let admin = self.admin(self.root);
        let tenant = self
            .store
            .read(|c| sentinel_store::lookup::tenant_by_slug(c, &org))
            .unwrap();
        self.write(move |tx| {
            auth::create_service_account(
                tx,
                Authority::Credential {
                    principal: admin,
                    stepped_up: true,
                },
                tenant,
                account,
                "birch-bot",
                Role::Operator,
                Some("a test"),
                UnixMillis::now(),
            )?;
            let repo = sentinel_store::lookup::repo_by_name(tx, tenant, B.repo)?;
            auth::set_repo_grant(tx, admin, repo, account, P::REPOSITORY)
        });
        let granted = tokens::provision(
            &self.store,
            Grant {
                user: account,
                name: "bot",
                permissions: P::REPOSITORY,
                tenant: Some(tenant),
                repo: None,
                lifetime_ms: 600_000,
            },
            UnixMillis::now(),
        )
        .unwrap();
        Caller {
            name: "birch-bot",
            headers: vec![(
                "authorization".into(),
                format!("Bearer {}", sentinel_auth::token::format(&granted.secret)),
            )],
        }
    }

    /// A program B's administrator let in over MCP.
    fn agent(&self) -> Caller {
        use sentinel_auth::oauth::{Kind, format, pkce};
        use sentinel_core::auth::{Audience, Scopes};
        use sentinel_store::oauth::{self, McpClientSpec, McpRegistrationKind, code};
        const BACK: &str = "http://127.0.0.1:49152/callback";
        let (client, now) = ("birch-agent", UnixMillis::now());
        let registration = McpClientSpec {
            id: client,
            name: "Agent",
            max_scopes: Scopes::MCP,
            kind: McpRegistrationKind::Dynamic,
            metadata_url: None,
        };
        oauth::register_mcp_client(&self.store, &registration, &[BACK]).unwrap();
        let label = format!("<{}>", B.admin);
        let (admin, _) = self.names.iter().find(|(_, name)| **name == label).unwrap();
        let verifier = pkce::verifier();
        let approval = code::Approval {
            client_id: client,
            redirect_uri: BACK,
            code_challenge: &pkce::challenge(&verifier),
            authority: Authority::credential(self.admin(admin.parse().unwrap())),
            scopes: Scopes::MCP,
            tenant: None,
            repo: None,
            audience: Audience::Mcp,
        };
        let code = code::approve(&self.store, &approval, now).unwrap();
        let resource = Some(Audience::Mcp);
        let granted =
            code::exchange(&self.store, client, &code, BACK, &verifier, resource, now).unwrap();
        Caller {
            name: "bea's agent",
            headers: vec![(
                "authorization".into(),
                format!("Bearer {}", format(Kind::Access, &granted.access)),
            )],
        }
    }

    fn ask(&self, caller: &Caller, method: &str, path: &str, body: &Body) -> Answer {
        let asked = self.asked.fetch_add(1, Ordering::Relaxed);
        let [_, a, b, c] = asked.to_be_bytes();
        let mut headers = caller.headers.clone();
        headers.extend([
            // Each from an address of its own: what an address may do in a minute is not what is asked here.
            ("x-forwarded-for".into(), format!("10.{a}.{b}.{c}")),
            ("idempotency-key".into(), format!("ask-{asked}")),
            (
                "if-match".into(),
                match (method, path) {
                    (_, p) if p.contains("/secrets/import") => "TOKEN=1".into(),
                    ("PUT", _) if path.contains("/secrets/") && self.own.run.is_empty() => {
                        "0".into()
                    }
                    ("PUT", _) if path.contains("/secrets/") => self.version(path),
                    _ => "1".into(),
                },
            ),
        ]);
        request(&self.base, method, path, body, &headers)
    }

    /// The version a secret has, 0 for one that is not there yet.
    fn version(&self, path: &str) -> String {
        let name = path.rsplit('/').next().unwrap_or_default();
        let name = name.split('?').next().unwrap_or_default().to_owned();
        let slug = path.split('/').nth(4).unwrap_or_default().to_owned();
        let version: i64 = self
            .store
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT COALESCE(MAX(s.current_version), 0) FROM secrets s JOIN tenants t ON t.id = s.tenant_id
                     WHERE t.slug = ?1 AND s.name = ?2",
                    [slug, name],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        version.to_string()
    }

    /// An answer without what is another one each time: times, random identifiers and secrets, durations.
    fn plain(&self, answer: &Answer) -> String {
        let body = match serde_json::from_str::<Value>(&answer.body) {
            Ok(value) => self.value("", value).to_string(),
            Err(_) => {
                let mut body = answer.body.clone();
                // The time and the checksum in the header of a tar archive.
                if body.get(257..262) == Some("ustar") {
                    body.replace_range(136..156, "<time and sum>");
                }
                self.text(&body)
            }
        };
        let headers: Vec<String> = answer.headers.iter().map(|h| self.text(h)).collect();
        format!("{} {} {body}", answer.status, headers.join(" | "))
    }

    fn value(&self, key: &str, value: Value) -> Value {
        match value {
            Value::Object(fields) => Value::Object(
                fields
                    .into_iter()
                    .map(|(name, value)| {
                        let plain = self.value(&name, value);
                        (self.text(&name), plain)
                    })
                    .collect::<Map<_, _>>(),
            ),
            Value::Array(items) => {
                let mut items: Vec<Value> = items
                    .into_iter()
                    .map(|item| self.value(key, item))
                    .collect();
                if BY_IDENTIFIER.contains(&key) {
                    items.sort_by_key(Value::to_string);
                }
                Value::Array(items)
            }
            Value::Number(_) if MEASURED.contains(&key) => json!("<measured>"),
            // Where a session was used from: every question here comes from another address.
            Value::String(_) if key == "address" => json!("<caller>"),
            Value::Number(n) if n.as_i64().is_some_and(|n| n > 1_600_000_000_000) => {
                json!("<time>")
            }
            Value::String(text) => match serde_json::from_str::<Value>(&text) {
                // An MCP tool answers with JSON inside a string.
                Ok(inner @ (Value::Object(_) | Value::Array(_))) => {
                    Value::String(self.value("", inner).to_string())
                }
                _ => Value::String(self.text(&text)),
            },
            other => other,
        }
    }

    fn text(&self, text: &str) -> String {
        let text = &text.replace(self.base.trim_start_matches("http://"), "<address>");
        let mut out = String::with_capacity(text.len());
        let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
        let mut rest = &text[..];
        while let Some(start) = rest.find(part) {
            out.push_str(&rest[..start]);
            rest = &rest[start..];
            let end = rest.find(|c| !part(c)).unwrap_or(rest.len());
            let word = &rest[..end];
            rest = &rest[end..];
            let identifier = word.split_once('_').is_some_and(|(kind, id)| {
                kind.len() == 3 && id.len() == 36 && id.matches('-').count() == 4
            });
            let random = word.len() >= 16
                && word.bytes().any(|b| b.is_ascii_digit())
                && word.bytes().all(|b| b.is_ascii_hexdigit())
                || word.len() >= 40 && word.bytes().any(|b| b.is_ascii_digit());
            if let Some(name) = self.names.get(word) {
                out.push_str(name);
            } else if identifier {
                out.push_str("<identifier>");
            } else if word.len() == 13 && word.starts_with('1') && word.parse::<i64>().is_ok() {
                out.push_str("<time>");
            } else if random && word != COMMIT && !DIGEST.ends_with(word) {
                out.push_str(&format!("<random {}>", word.len()));
            } else {
                out.push_str(word);
            }
        }
        out.push_str(rest);
        out
    }

    /// Everything about B that leaves the deployment without being asked for: its checks and its mails.
    fn sent(&self) -> Vec<String> {
        let org = self.own.org.clone();
        let mut sent: Vec<String> = self
            .store
            .read(move |c| {
                let mut stmt = c.prepare(
                    "SELECT p.name, p.status, p.conclusion, p.title, p.summary, p.seq
                     FROM check_publications p JOIN tenants t ON t.id = p.tenant_id
                     WHERE t.slug = ?1",
                )?;
                let rows = stmt.query_map([org], |r| {
                    Ok(format!(
                        "check {} {} {:?} {} {} {}",
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?
                    ))
                })?;
                Ok(rows.collect::<Result<_, _>>()?)
            })
            .unwrap();
        let key = sentinel_auth::sealed::Key::load(&self.dir.path().join("master.key")).unwrap();
        let mails = self
            .store
            .read(|c| email::due(c, UnixMillis(i64::MAX / 2), 100))
            .unwrap();
        for mail in &mails {
            let message = mail.open(&key).unwrap();
            if message.body().contains(&self.own.org) {
                sent.push(format!(
                    "mail {} {} {}",
                    mail.recipient,
                    message.subject(),
                    message.body()
                ));
            }
        }
        let mut sent: Vec<String> = sent.iter().map(|s| self.text(s)).collect();
        sent.sort();
        sent
    }
}

/// Lists in the order of random identifiers.
/// The jobs that wait for others have no time, and those of two runs come as their identifiers do.
const BY_IDENTIFIER: &[&str] = &[
    "members",
    "grants",
    "repos",
    "repositories",
    "accounts",
    "jobs",
];

/// Numbers a clock or a machine gave.
const MEASURED: &[&str] = &[
    "age_ms",
    "rtt_ns",
    "bytes_in",
    "bytes_out",
    "retry_after_ms",
    // How long each of the last runs took.
    "results",
];

struct Answer {
    status: u16,
    /// Without the date and what repeats the body's length.
    headers: Vec<String>,
    body: String,
}

fn request(
    base: &str,
    method: &str,
    path: &str,
    body: &Body,
    headers: &[(String, String)],
) -> Answer {
    let (kind, bytes): (&str, Vec<u8>) = match body {
        Body::None => ("", Vec::new()),
        Body::Json(value) if path.starts_with("/oauth") => {
            let mut form = String::new();
            for (name, value) in value.as_object().into_iter().flatten() {
                form.push_str(&format!("{name}={}&", value.as_str().unwrap_or_default()));
            }
            ("application/x-www-form-urlencoded", form.into_bytes())
        }
        Body::Json(value) => ("application/json", value.to_string().into_bytes()),
        Body::Raw(bytes) => ("application/octet-stream", bytes.to_vec()),
    };
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(60)))
            .build(),
    );
    let url = format!("{base}{path}");
    let mut request = match method {
        "GET" => agent.get(&url).force_send_body(),
        "POST" => agent.post(&url),
        "PUT" => agent.put(&url),
        "PATCH" => agent.patch(&url),
        "DELETE" => agent.delete(&url).force_send_body(),
        other => unreachable!("{other}"),
    };
    for (name, value) in headers {
        request = request.header(name, value);
    }
    if !kind.is_empty() {
        request = request.header("content-type", kind);
    }
    if path == "/mcp" {
        request = request.header("accept", "application/json, text/event-stream");
    }
    let response = if kind.is_empty() {
        request.send_empty()
    } else {
        request.send(&bytes[..])
    }
    .unwrap();
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .filter(|(name, _)| !matches!(name.as_str(), "date" | "content-length"))
        .map(|(name, value)| format!("{name}: {}", String::from_utf8_lossy(value.as_bytes())))
        .collect();
    let body = response.into_body().read_to_vec().unwrap_or_default();
    Answer {
        status,
        headers,
        body: String::from_utf8_lossy_owned(body),
    }
}

/// Both worlds, asked the same things in the same order.
struct Pair {
    alone: World,
    beside: World,
    differences: Vec<String>,
    used: BTreeSet<&'static str>,
}

impl Pair {
    fn new() -> Pair {
        let (alone, beside) = thread::scope(|scope| {
            let alone = scope.spawn(|| World::new(false));
            let beside = World::new(true);
            (alone.join().unwrap(), beside)
        });
        Pair {
            alone,
            beside,
            differences: Vec::new(),
            used: BTreeSet::new(),
        }
    }

    fn compare(&mut self, what: &str, look: impl Fn(&World) -> String) {
        let (mut alone, mut beside) = (String::new(), String::new());
        // What is still being worked out settles; what A changes stays.
        for _ in 0..if what.contains(" GET ") { 8 } else { 1 } {
            (alone, beside) = (look(&self.alone), look(&self.beside));
            // Then both are asked again when both have a place. One that A keeps used up refuses beside A each time.
            for _ in 0..3 {
                if !limited_in_one(what, &alone, &beside) {
                    break;
                }
                thread::sleep(Duration::from_millis(1_100));
                (alone, beside) = (look(&self.alone), look(&self.beside));
            }
            if alone == beside {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
        if let Some((name, _)) = PERMITTED.iter().find(|(name, _)| *name == what) {
            self.used.insert(name);
            return;
        }
        let difference = format!(
            "{what}\n    B alone:  {}\n    beside A: {}",
            around(&alone, &beside),
            around(&beside, &alone)
        );
        eprintln!("{what}\n    B alone, whole:  {alone}\n    beside A, whole: {beside}");
        self.differences.push(difference);
    }

    fn route(&mut self, route: &str, caller: usize, foreign: bool) {
        let (method, _) = route.split_once(' ').unwrap();
        let whose = if foreign { "A's" } else { "its own" };
        let name = self.alone.callers[caller].name;
        self.compare(&format!("{name} {route} {whose}"), |world| {
            let target = if foreign { &world.foreign } else { &world.own };
            let (path, body) = question(route, target);
            let answer = world.ask(&world.callers[caller], method, &path, &body);
            // Mail has an hourly limit per account and setup one for everybody, which both worlds reach together.
            assert!(
                answer.status != 429 || route.contains("email") || route.contains("/setup"),
                "{route}: {}",
                answer.body
            );
            world.plain(&answer)
        });
    }
}

/// Whether the limit for setup, one for everybody, refused in one of two worlds and not in the other. It gives a place back
/// each second, which can come between the two questions.
fn limited_in_one(what: &str, alone: &str, beside: &str) -> bool {
    what.contains("/setup") && alone.starts_with("429 ") != beside.starts_with("429 ")
}

/// The part of a text that is not in the other, with a little before it.
fn around(text: &str, other: &str) -> String {
    let same = text
        .bytes()
        .zip(other.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    let from = text.floor_char_boundary(same.saturating_sub(120));
    let to = text.floor_char_boundary((same + 240).min(text.len()));
    text[from..to].to_owned()
}

/// How a route is asked for something of the target.
fn question(route: &str, target: &Target) -> (String, Body) {
    let waiting = |body| match body {
        // Runs somebody starts here wait in both worlds: a free machine would tell them apart.
        Body::Json(mut value) if value.get("pipeline").is_some() => {
            value["pipeline"] = json!(pipeline(7));
            Body::Json(value)
        }
        other => other,
    };
    match route {
        "GET /dl/{}" => (format!("/dl/{}", "0".repeat(64)), Body::None),
        "POST /api/v1/intake/{}" => (
            format!("/api/v1/intake/{}", RepoId::new()),
            Body::Json(json!({})),
        ),
        "GET /api/v1/runs/{}/wait" => (
            format!("/api/v1/runs/{}/wait?timeout_ms=1", target.run),
            Body::None,
        ),
        "GET /api/v1/worker/releases/{}" => ("/api/v1/worker/releases/none".into(), Body::None),
        "POST /api/v1/login" => (
            "/api/v1/login".into(),
            Body::Json(json!({ "username": A.reader, "password": "a wrong password" })),
        ),
        "POST /api/v1/register" => (
            "/api/v1/register".into(),
            Body::Json(json!({ "email": "someone@example.com", "password": PASSWORD })),
        ),
        "POST /api/v1/me/email" => (
            "/api/v1/me/email".into(),
            Body::Json(json!({ "email": "aspen@example.com" })),
        ),
        _ => (filled(route, target), waiting(accepted_body(route))),
    }
}

/// Reads before writes, and what takes things or the caller away last.
fn order(route: &str) -> (u8, &str) {
    let rank = match route.split_once(' ').unwrap() {
        ("GET", _) => 0,
        (_, "/api/v1/logout" | "/api/v1/password") => 9,
        ("DELETE", _) => 2,
        (_, path) if path.ends_with("/cancel") => 3,
        _ => 1,
    };
    (rank, route)
}

#[test]
fn nothing_an_organization_can_ask_tells_that_another_one_is_there() {
    let mut pair = Pair::new();
    let served = served::served();
    let mut routes: Vec<&str> = served
        .iter()
        .map(String::as_str)
        .filter(|route| !STREAMS.contains(route))
        .collect();
    routes.sort_by_key(|route| order(route));
    let reads = routes
        .iter()
        .take_while(|route| order(route).0 == 0)
        .count();

    let sent = |pair: &mut Pair| {
        pair.compare("what is sent", |world| world.sent().join("\n"));
    };
    sent(&mut pair);
    let all: Vec<&str> = routes.iter().chain(&routes[..reads]).copied().collect();
    for route in all {
        for foreign in [true, false] {
            for caller in (0..pair.alone.callers.len()).rev() {
                if order(route).0 == 9 {
                    continue;
                }
                pair.route(route, caller, foreign);
            }
        }
    }
    guesses(&mut pair);
    tools(&mut pair);
    sent(&mut pair);
    for route in routes.iter().filter(|route| order(route).0 == 9) {
        pair.route(route, 1, false);
    }

    assert!(
        pair.differences.is_empty(),
        "{} answers tell that A is there:\n{}",
        pair.differences.len(),
        pair.differences.join("\n")
    );
    let unused: Vec<_> = PERMITTED
        .iter()
        .filter(|(name, _)| !pair.used.contains(name))
        .collect();
    assert!(unused.is_empty(), "no longer needed: {unused:?}");
}

/// Names and identifiers of A, put where B may put names and identifiers.
fn guesses(pair: &mut Pair) {
    let members = |world: &World, user: &str| {
        (
            format!("/api/v1/tenants/{}/members/{user}", world.own.org),
            Body::Json(json!({ "role": "reader" })),
        )
    };
    type Guess = (&'static str, &'static str, fn(&World) -> (String, Body));
    let guesses: &[Guess] = &[
        ("POST a new address that is A's member's", "POST", |_| {
            (
                "/api/v1/me/email".into(),
                Body::Json(json!({ "email": A_MAILBOX })),
            )
        }),
        ("POST a registration of A's member", "POST", |_| {
            (
                "/api/v1/register".into(),
                Body::Json(json!({ "email": A_MAILBOX, "password": OTHER_PASSWORD })),
            )
        }),
        ("POST a second link to A's member", "POST", |_| {
            (
                "/api/v1/email/resend".into(),
                Body::Json(json!({ "email": A_MAILBOX, "password": OTHER_PASSWORD })),
            )
        }),
        (
            "POST a sign-in with the password registered",
            "POST",
            |_| {
                (
                    "/api/v1/login".into(),
                    Body::Json(json!({ "username": A_MAILBOX, "password": OTHER_PASSWORD })),
                )
            },
        ),
        ("POST another link to the address", "POST", |_| {
            ("/api/v1/me/email/resend".into(), Body::Json(json!({})))
        }),
        ("GET what the account says of it", "GET", |_| {
            ("/api/v1/me".into(), Body::None)
        }),
        ("POST a sign-in as A's member", "POST", |_| {
            (
                "/api/v1/login".into(),
                Body::Json(json!({ "username": A_MAILBOX, "password": "a wrong password" })),
            )
        }),
        ("POST an invitation to A's member", "POST", |world| {
            (
                format!("/api/v1/tenants/{}/invitations", world.own.org),
                Body::Json(json!({ "email": A_MAILBOX })),
            )
        }),
        ("POST a repository named like A's", "POST", |world| {
            (
                format!("/api/v1/tenants/{}/repos", world.own.org),
                Body::Json(json!({ "name": A.repo })),
            )
        }),
        ("POST an invitation to who A invited", "POST", |world| {
            (
                format!("/api/v1/tenants/{}/invitations", world.own.org),
                Body::Json(json!({ "email": "aspen@example.com" })),
            )
        }),
        (
            "POST a service account named like A's member",
            "POST",
            |world| {
                (
                    format!("/api/v1/tenants/{}/service-accounts", world.own.org),
                    Body::Json(json!({ "name": A.reader })),
                )
            },
        ),
        ("GET an object of A's content", "GET", |world| {
            (
                format!(
                    "/api/v1/tenants/{}/objects/{}",
                    world.own.org, world.foreign.digest
                ),
                Body::None,
            )
        }),
        ("GET the runs of everybody", "GET", |_| {
            ("/api/v1/runs?limit=100".into(), Body::None)
        }),
        ("GET the runs of A", "GET", |_| {
            (format!("/api/v1/runs?tenant={}", A.slug), Body::None)
        }),
        ("GET the runs of A's repository", "GET", |_| {
            (
                format!("/api/v1/runs?repository={}/{}", A.slug, A.repo),
                Body::None,
            )
        }),
    ];
    for (what, method, of) in guesses {
        let caller = pair.alone.callers[0].name;
        pair.compare(&format!("{caller} {what}"), |world| {
            let (path, body) = of(world);
            world.plain(&world.ask(&world.callers[0], method, &path, &body))
        });
    }
    for (what, path) in [
        ("GET /api/v1/sign-in for A", "/api/v1/sign-in"),
        ("GET /auth/github/start for A", "/auth/github/start"),
    ] {
        pair.compare(&format!("nobody {what}"), |world| {
            let path = format!("{path}?organization={}", A.slug);
            world.plain(&world.ask(&world.callers[3], "GET", &path, &Body::None))
        });
    }
    pair.compare("bea POST a link through A's App", |world| {
        let (path, body) = (
            "/api/v1/identities/github/link",
            Body::Json(json!({ "organization": A.slug })),
        );
        world.plain(&world.ask(&world.callers[0], "POST", path, &body))
    });
    pair.compare("nobody POST to the webhook of A's App", |world| {
        let path = format!("/api/v1/hooks/github/{}", world.foreign_app);
        world.plain(&world.ask(&world.callers[3], "POST", &path, &Body::Json(json!({}))))
    });
    for method in ["PUT", "DELETE"] {
        pair.compare(&format!("bea {method} A's installation"), |world| {
            let path = format!(
                "/api/v1/tenants/{}/github/installations/{}",
                world.own.org, world.foreign_installation
            );
            let body = match method {
                "PUT" => json!({ "follow": true }),
                _ => json!({}),
            };
            world.plain(&world.ask(&world.callers[0], method, &path, &Body::Json(body)))
        });
    }
    pair.compare("bea GET the repositories of A's installation", |world| {
        let path = format!(
            "/api/v1/tenants/{}/github/repositories?installation={}",
            world.own.org, world.foreign_installation
        );
        world.plain(&world.ask(&world.callers[0], "GET", &path, &Body::None))
    });
    pair.compare("bea PUT a member by A's user name", |world| {
        let (path, body) = members(world, A.reader);
        world.plain(&world.ask(&world.callers[0], "PUT", &path, &body))
    });
    pair.compare(
        "bea PUT /api/v1/tenants/{}/members/{} by A's identifier",
        |world| {
            let label = format!("<{}>", A.reader);
            let id = world.names.iter().find(|(_, name)| **name == label);
            let id = id.map_or_else(|| UserId::new().to_string(), |(id, _)| id.clone());
            let (path, body) = members(world, &id);
            world.plain(&world.ask(&world.callers[0], "PUT", &path, &body))
        },
    );
}

/// Every tool of the MCP server, with its own arguments and with A's.
fn tools(pair: &mut Pair) {
    let call = |world: &World, session: &mut Caller, method: &str, params: Value| {
        let body = Body::Json(json!({
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params
        }));
        let answer = world.ask(session, "POST", "/mcp", &body);
        if let Some(id) = answer
            .headers
            .iter()
            .find_map(|h| h.strip_prefix("mcp-session-id: "))
        {
            session.headers.push(("mcp-session-id".into(), id.into()));
            session
                .headers
                .push(("mcp-protocol-version".into(), "2025-11-25".into()));
        }
        answer
    };
    let mut sessions = Vec::new();
    for world in [&pair.alone, &pair.beside] {
        let mut session = world.agent();
        let started = call(
            world,
            &mut session,
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1" }
            }),
        );
        assert_eq!(started.status, 200, "{}", started.body);
        let ready = Body::Json(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        world.ask(&session, "POST", "/mcp", &ready);
        sessions.push((world.base.clone(), session));
    }
    let of = |world: &World| -> Caller {
        let (_, session) = sessions
            .iter()
            .find(|(base, _)| *base == world.base)
            .unwrap();
        Caller {
            name: session.name,
            headers: session.headers.clone(),
        }
    };
    let listed = call(&pair.alone, &mut of(&pair.alone), "tools/list", json!({}));
    let listed: Value = serde_json::from_str(&listed.body).unwrap();
    let listed = listed["result"]["tools"].as_array().unwrap();
    assert!(listed.len() > 10, "{listed:?}");
    for tool in listed {
        let name = tool["name"].as_str().unwrap();
        for foreign in [true, false] {
            let whose = if foreign { "A's" } else { "its own" };
            pair.compare(&format!("bea's agent, tool {name} {whose}"), |world| {
                let target = if foreign { &world.foreign } else { &world.own };
                let mut args = Map::new();
                for (field, schema) in tool["inputSchema"]["properties"].as_object().unwrap() {
                    if matches!(
                        schema["type"].as_str(),
                        Some("integer" | "number" | "boolean")
                    ) {
                        continue;
                    }
                    let value = match field.as_str() {
                        "tenant" => json!(target.org),
                        "repo" => json!(target.repo),
                        "run" => json!(target.run),
                        // One of the two is what "cancel" takes.
                        "job" if name == "cancel" => continue,
                        "job" => json!(target.job),
                        "attempt" => json!(target.attempt),
                        "artifact" => json!(target.artifact),
                        "path" | "entry" => json!("out/report.txt"),
                        "name" => json!("TOKEN"),
                        "pipeline" => json!(pipeline(7)),
                        "source" => json!("https://github.com/o/r.git"),
                        "sha" => json!(COMMIT),
                        "ref" => json!("main"),
                        "idempotency_key" => json!(format!("{name}-{foreign}")),
                        "timeout_ms" => json!(1),
                        "after" | "cursor" | "limit" | "since" | "budget" | "step" | "days" => {
                            continue;
                        }
                        // What the tool does without; one it needs has to be known here.
                        _ if !tool["inputSchema"]["required"]
                            .as_array()
                            .is_some_and(|needed| needed.contains(&json!(field))) =>
                        {
                            continue;
                        }
                        other => panic!("{name}: what is {other}?"),
                    };
                    args.insert(field.clone(), value);
                }
                let answer = call(
                    world,
                    &mut of(world),
                    "tools/call",
                    json!({ "name": name, "arguments": args }),
                );
                assert_eq!(answer.status, 200, "{name}: {}", answer.body);
                world.plain(&answer)
            });
        }
    }
}

/// One open stream, read the way a browser reads it.
struct Listener {
    lines: Arc<Mutex<Vec<String>>>,
    /// Every byte that came, comments too.
    raw: Arc<Mutex<String>>,
}

impl Listener {
    fn open(world: &World, caller: &Caller, path: &str) -> Listener {
        Listener::admitted(world, caller, path).unwrap()
    }

    /// The head of the answer when it is no stream.
    fn admitted(world: &World, caller: &Caller, path: &str) -> Result<Listener, String> {
        let mut socket = TcpStream::connect(world.base.trim_start_matches("http://")).unwrap();
        let mut head = format!("GET {path} HTTP/1.1\r\nhost: x\r\n");
        for (name, value) in &caller.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        socket.write_all(head.as_bytes()).unwrap();
        let mut reader = BufReader::new(socket);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut head).unwrap(), 0, "{head}");
        }
        if !head.starts_with("HTTP/1.1 200") {
            return Err(format!("{path}: {head}"));
        }
        let lines = Arc::new(Mutex::new(Vec::new()));
        let heard = Arc::clone(&lines);
        let raw = Arc::new(Mutex::new(String::new()));
        let bytes = Arc::clone(&raw);
        // Ends with the server, which closes what is open.
        thread::spawn(move || {
            loop {
                let mut size = String::new();
                if reader.read_line(&mut size).unwrap_or(0) == 0 {
                    return;
                }
                let Ok(size) = usize::from_str_radix(size.trim_end(), 16) else {
                    return;
                };
                let mut chunk = vec![0; size + 2];
                if reader.read_exact(&mut chunk).is_err() {
                    return;
                }
                let text = String::from_utf8_lossy(&chunk[..size]).into_owned();
                bytes.lock().unwrap().push_str(&text);
                let mut heard = heard.lock().unwrap();
                heard.extend(
                    text.lines()
                        // A comment keeps the connection open and says nothing.
                        .filter(|line| !line.is_empty() && !line.starts_with(':'))
                        .map(str::to_owned),
                );
            }
        });
        Ok(Listener { lines, raw })
    }
}

/// While A works on the same machine, nothing B listens to says a word; when B's own job moves, it does.
#[test]
fn what_another_organization_does_is_heard_by_nobody_else() {
    let world = World::new(true);
    let paths = [
        "/api/v1/events".to_owned(),
        format!("/api/v1/events?tenant={}", world.own.org),
        format!("/api/v1/runs/{}/events", world.own.run),
        format!("/api/v1/attempts/{}/logs/stream", world.own.attempt),
    ];
    let mut open = Vec::new();
    for caller in &world.callers[..3] {
        for path in &paths {
            open.push((
                format!("{} {path}", caller.name),
                Listener::open(&world, caller, path),
            ));
        }
    }
    let heard = |open: &[(String, Listener)]| -> Vec<(String, Vec<String>)> {
        open.iter()
            .map(|(who, l)| (who.clone(), std::mem::take(&mut *l.lines.lock().unwrap())))
            .collect()
    };
    let quiet = |open: &[(String, Listener)]| {
        // Changes are joined to one a second, so what is to come has come after two.
        thread::sleep(Duration::from_millis(2_500));
        heard(open)
    };
    // Why its first job failed is worked out in the background, and is B's own news.
    eventually("the reasons of the failures", || {
        let known = |c: &sentinel_store::Connection| -> sentinel_store::Result<i64> {
            Ok(c.query_row("SELECT COUNT(*) FROM attempt_failures", [], |r| r.get(0))?)
        };
        world.store.read(known).unwrap().ge(&2).then_some(())
    });
    quiet(&open);

    let slug = A.slug;
    let (tenant, repo) = world
        .store
        .read(move |c| {
            let tenant = sentinel_store::lookup::tenant_by_slug(c, slug)?;
            Ok((
                tenant,
                sentinel_store::lookup::repo_by_name(c, tenant, A.repo)?,
            ))
        })
        .unwrap();
    let shown = || -> Vec<String> {
        [
            format!("/api/v1/workers?tenant={}", world.own.org),
            format!("/api/v1/workers/{}/jobs", world.worker),
            format!("/api/v1/queue?tenant={}", world.own.org),
        ]
        .iter()
        .map(|path| world.plain(&world.ask(&world.callers[1], "GET", path, &Body::None)))
        .collect()
    };
    let before = shown();
    let (run, jobs) = world.run(tenant, repo, world.root_member(tenant), 1);
    let (attempt, fence) = world.placed(tenant, jobs[0]);
    world.log(run, jobs[0], attempt, "somebody else's line\n");
    assert_eq!(shown(), before, "while its job runs on the machine of both");
    world.fail(attempt, fence);
    assert_eq!(shown(), before, "after it");
    // Jobs were lost there, which may have been A's.
    let (worker, until) = (world.worker, UnixMillis::steady().0 + 60_000);
    let held_off = |until: Option<i64>| {
        world.write(move |tx| {
            let hold = "UPDATE workers SET held_off_until_ms = ?2 WHERE id = ?1";
            Ok(tx.execute(hold, rusqlite::params![worker.as_bytes(), until])?)
        })
    };
    held_off(Some(until));
    assert_eq!(shown(), before, "while the machine is held off");
    held_off(None);
    // Somebody fills the disk of all.
    let disk = |free: u64| {
        let marks = space::Watermarks {
            reserve: 1 << 20,
            low: 1 << 20,
            high: 2 << 20,
            floor: 1 << 17,
        };
        let disk = space::Admission::with_probe(marks, move || Ok(free)).unwrap();
        world.objects.set_admission(Arc::new(disk));
        // Room is measured, not told: any change makes the thread look.
        world.store.touched().worker(WorkerId::new());
    };
    disk(1 << 20);
    thread::sleep(Duration::from_millis(500));
    assert_eq!(shown(), before, "while placement is paused");
    disk(1 << 40);
    let (pool, now) = (world.pool, UnixMillis::now());
    world.write(move |tx| {
        tenancy::revoke_pool_grant(tx, Authority::HostLocal, pool, tenant, now)?;
        tenancy::grant_pool(tx, Authority::HostLocal, pool, tenant, now)
    });
    for (who, lines) in quiet(&open) {
        assert!(lines.is_empty(), "{who} heard {lines:?}");
    }

    let own: AttemptId = world.own.attempt.parse().unwrap();
    let (run, job) = (
        world.own.run.parse().unwrap(),
        world.own.job.parse().unwrap(),
    );
    let fence = world
        .store
        .read(move |c| {
            Ok(c.query_row(
                "SELECT fence FROM attempts WHERE id = ?1",
                [own.as_bytes()],
                |r| r.get::<_, i64>(0),
            )?)
        })
        .unwrap();
    world
        .logs
        .append(
            run,
            job,
            own,
            &Frame {
                seq: 3,
                step: 0,
                stream: Stream::Stdout,
                bytes: b"its own line\n".to_vec(),
            },
        )
        .unwrap();
    world.fail(own, Fence(fence as u64));
    for (who, lines) in quiet(&open) {
        assert!(!lines.is_empty(), "{who} did not hear its own job end");
    }

    // Whose limit is reached is not said: "for this organization" would tell of others.
    let (one, path) = (&world.callers[0], &paths[0]);
    let held: Vec<Listener> =
        std::iter::from_fn(|| Listener::admitted(&world, one, path).ok()).collect();
    assert!(held.len() < sentinel_api::STREAMS_PER_USER);
    let refused = world.ask(one, "GET", path, &Body::None);
    assert_eq!(refused.status, 429);
    let body: Value = serde_json::from_str(&refused.body).unwrap();
    assert_eq!(body["message"], "too many open streams; retry");
}

/// The stream of everything a person may see, which a page of the interface can be open on whatever it is about.
#[test]
fn a_stream_of_everything_says_nothing_of_an_organization_that_was_left_or_not_opened() {
    let world = World::new(true);
    let (slug, own) = (A.slug, B.slug);
    let (tenant, repo, birch, cleo) = world
        .store
        .read(move |c| {
            let tenant = sentinel_store::lookup::tenant_by_slug(c, slug)?;
            let cleo: [u8; 16] = c.query_row(
                "SELECT id FROM users WHERE display_name = ?1",
                [SHARED],
                |r| r.get(0),
            )?;
            Ok((
                tenant,
                sentinel_store::lookup::repo_by_name(c, tenant, A.repo)?,
                sentinel_store::lookup::tenant_by_slug(c, own)?,
                UserId::from_bytes(cleo).unwrap(),
            ))
        })
        .unwrap();
    let root = world.admin(world.root);
    world.write(move |tx| auth::set_repo_grant(tx, root, repo, cleo, P::READ));
    // Signed in through the App of B, which opens B only.
    let narrow = world.session(SHARED);
    world.write(move |tx| {
        // What a session opens is written once.
        tx.execute_batch("CREATE TEMP TABLE opened AS SELECT * FROM sessions")?;
        tx.execute("UPDATE opened SET tenant_id = ?1", [birch.as_bytes()])?;
        tx.execute("DELETE FROM sessions WHERE user_id = ?1", [cleo.as_bytes()])?;
        let back = "INSERT INTO sessions SELECT * FROM opened WHERE user_id = ?1";
        assert_eq!(tx.execute(back, [cleo.as_bytes()])?, 1);
        Ok(tx.execute_batch("DROP TABLE opened")?)
    });
    let whole = world.session(SHARED);
    let paths = ["/api/v1/events", "/api/v1/events?tenant=birch"];
    let open = |caller: &Caller| paths.map(|path| Listener::open(&world, caller, path));
    let (apart, alone, both) = (open(&narrow), open(&world.callers[0]), open(&whole));
    // Changes are joined to one a second, so what is to come has come after two. A beat comes every 15, whatever
    // anybody does, so on a slow machine one falls into the wait.
    let heard = || {
        thread::sleep(Duration::from_millis(2_500));
        [&apart, &alone, &both].map(|open| {
            open.each_ref().map(|l| {
                let raw = std::mem::take(&mut *l.raw.lock().unwrap());
                raw.split_inclusive("\n\n")
                    .filter(|frame| *frame != ":\n\n")
                    .collect::<String>()
            })
        })
    };
    eventually("the reasons of the failures", || {
        let waiting = |c: &sentinel_store::Connection| -> sentinel_store::Result<bool> {
            let sql = "SELECT EXISTS(SELECT 1 FROM test_outcome_queue)";
            Ok(c.query_row(sql, [], |r| r.get(0))?)
        };
        (!world.store.read(waiting).unwrap()).then_some(())
    });
    heard();

    let works = || {
        let (run, jobs) = world.run(tenant, repo, world.root_member(tenant), 1);
        let (attempt, fence) = world.placed(tenant, jobs[0]);
        world.log(run, jobs[0], attempt, "somebody else's line\n");
        world.fail(attempt, fence);
        let id = UserId::new();
        world.write(move |tx| {
            auth::provisioning::insert_human(tx, id, "newcomer", false, UnixMillis::now())?;
            auth::set_membership(tx, root, tenant, id, Role::Reader)?;
            auth::create_repo(
                tx,
                root,
                tenant,
                RepoId::new(),
                &id.to_string(),
                UnixMillis::now(),
            )
        });
    };
    works();
    let [narrowed, stranger, [everything, chosen]] = heard();
    assert!(everything.contains("event: changed"), "{everything}");
    assert_eq!(chosen, "");
    assert_eq!((narrowed, stranger), Default::default());

    world.write(move |tx| auth::remove_membership(tx, root, tenant, cleo, UnixMillis::now()));
    works();
    let [narrowed, stranger, [everything, chosen]] = heard();
    assert_eq!(
        everything.matches("event: ").count(),
        1,
        "that it is gone, once: {everything}"
    );
    assert_eq!(chosen, "");
    assert_eq!((narrowed, stranger), Default::default());
    works();
    assert_eq!(heard(), <[[String; 2]; 3]>::default(), "after it was left");
}

impl World {
    /// An administrator of the organization.
    fn root_member(&self, tenant: TenantId) -> UserId {
        self.store
            .read(move |c| {
                let id: [u8; 16] = c.query_row(
                    "SELECT user_id FROM memberships WHERE tenant_id = ?1 AND role = 3 LIMIT 1",
                    [tenant.as_bytes()],
                    |r| r.get(0),
                )?;
                Ok(UserId::from_bytes(id).unwrap())
            })
            .unwrap()
    }
}
