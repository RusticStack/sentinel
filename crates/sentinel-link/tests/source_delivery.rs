#![cfg(target_os = "linux")]

use std::{
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use sentinel_auth::sealed::Key;
use sentinel_core::{
    AttemptId, PoolId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions as P, Principal},
};
use sentinel_github::{app::App, apps::Apps, fake::FakeGithub};
use sentinel_link::{
    controller::Controller,
    identity::Identity,
    session::{self, Capacity, Executor, Offer},
    worker,
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::{
    negotiate::{Arch, Capabilities, Hello, ProtocolVersion},
    source::{Binding, Credential},
};
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind, provisioning},
    github_app, intake,
    logs::LogStore,
    provenance::{self, Provenance},
    registration, runs,
    sources::{self, Update},
    sources_forge,
    tenancy::{self, PoolKind},
    workers,
};

const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const REMOTE: &str = "https://git.example:8443/team/repo.git";
const SECRET: &str = "private-source-deploy-token";
const CAPACITY: Capacity = Capacity {
    cpu_millis: 4_000,
    memory_bytes: 8 << 30,
};

struct Deployment {
    dir: tempfile::TempDir,
    store: Arc<Store>,
    controller: Option<Controller>,
    pool: PoolId,
    tenant: TenantId,
    repo: RepoId,
    run: RunId,
}

impl Deployment {
    fn controller(&self) -> &Controller {
        self.controller.as_ref().unwrap()
    }
}

fn deployment() -> Deployment {
    deployment_of("", REMOTE)
}

/// `job` is what the job declares beside its image and its step.
fn deployment_of(job: &str, remote: &str) -> Deployment {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let key_path = dir.path().join("master.key");
    Key::create(&key_path).unwrap();
    let key = Key::load(&key_path).unwrap();
    let sealing = Key::load(&key_path).unwrap();
    let (owner, tenant, repo, pool, run) = (
        UserId::new(),
        TenantId::new(),
        RepoId::new(),
        PoolId::new(),
        RunId::new(),
    );
    let principal = Principal::new(owner, P::ALL, None, None);
    let binding = Binding {
        remote: remote.into(),
        allowed_refs: vec!["refs/heads/main".into()],
        pipeline_path: ".sentinel.yml".into(),
        trust: String::new(),
    };
    let credential = Credential::Https {
        username: "deploy".into(),
        secret: SECRET.into(),
    };
    let spec = RunSpec::new(
        PinnedSource::new(remote, SHA, Some("refs/heads/main")).unwrap(),
        compile_str(&format!(
            "schema: 1
on: [push]
jobs:
  build:
    image: alpine:3
{job}    steps: [{{ id: s, run: 'true' }}]
",
        ))
        .unwrap(),
    )
    .unwrap();
    let now = UnixMillis::now();
    store
        .writer()
        .write(move |tx| {
            provisioning::insert_human(tx, owner, "root", true, now)?;
            auth::create_namespace(
                tx,
                principal,
                tenant,
                Namespace::parse("acme").unwrap(),
                NamespaceKind::Organization,
                now,
            )?;
            auth::create_repo(tx, principal, tenant, repo, "app", now)?;
            auth::set_membership(
                tx,
                principal,
                tenant,
                owner,
                sentinel_core::auth::Role::TenantAdmin,
            )?;
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                pool,
                "builders",
                PoolKind::Dedicated(tenant),
                now,
            )?;
            sources::bind(
                tx,
                sentinel_store::registration::Authority::credential(principal),
                None,
                Update {
                    repo,
                    expected: 0,
                    binding: &binding,
                    credential: &credential,
                    forge: None,
                },
                &[
                    "https://git.example:8443".into(),
                    "https://github.com".into(),
                ],
                &key,
                now,
            )?;
            let ids = runs::create_run(tx, tenant, repo, run, &spec, now)?;
            for job in &ids {
                runs::resolve_image(tx, tenant, *job, DIGEST, "linux/amd64")?;
            }
            Ok(())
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
    controller.set_source_key(Arc::new(sealing));
    sentinel_store::settings::change(
        &store,
        sentinel_store::registration::Authority::HostLocal,
        serde_json::json!({ "source_destinations": ["https://git.example:8443"] }),
        UnixMillis::now(),
    )
    .unwrap();
    Deployment {
        dir,
        store,
        controller: Some(controller),
        pool,
        tenant,
        repo,
        run,
    }
}

fn hello() -> Hello {
    Hello {
        protocol_min: ProtocolVersion(1),
        protocol_max: sentinel_protocol::negotiate::SUPPORTED_MAX,
        capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
        arch: Arch::X86_64,
        software: "test".into(),
    }
}

type SpecRecord = (AttemptId, Option<session::JobContext>, Vec<u8>);

#[derive(Default)]
struct Captured {
    specs: Mutex<Vec<SpecRecord>>,
    reporter: Mutex<Option<session::Reporter>>,
    held: Mutex<Vec<AttemptId>>,
    secrets: Mutex<Vec<String>>,
}

impl Executor for Captured {
    fn offered(&self, offer: &Offer) -> bool {
        self.held.lock().unwrap().push(offer.attempt);
        true
    }
    fn accepted(&self, attempt: AttemptId) {
        if let Some(reporter) = self.reporter.lock().unwrap().clone() {
            reporter.need_spec(attempt).unwrap();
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
    fn spec(&self, attempt: AttemptId, context: session::JobContext, bytes: Vec<u8>) {
        self.specs
            .lock()
            .unwrap()
            .push((attempt, Some(context), bytes));
    }
    fn spec_with_secrets(
        &self,
        attempt: AttemptId,
        context: session::JobContext,
        bytes: Vec<u8>,
        secrets: sentinel_protocol::secrets::DeliveryBundle,
    ) {
        self.secrets.lock().unwrap().extend(
            secrets
                .values
                .iter()
                .map(|value| String::from_utf8(value.expose().to_vec()).unwrap()),
        );
        self.spec(attempt, context, bytes);
    }
    fn no_spec(&self, attempt: AttemptId) {
        self.specs.lock().unwrap().push((attempt, None, Vec::new()));
    }
    fn log_acked(&self, _: AttemptId, _: u64) {}
    fn log_refused(&self, _: AttemptId) {}
}

type WorkerResult = sentinel_link::Result<()>;

struct WorkerProcess {
    handle: Arc<worker::Handle>,
    thread: Option<thread::JoinHandle<WorkerResult>>,
}

impl WorkerProcess {
    fn start(d: &Deployment, executor: Arc<Captured>) -> WorkerProcess {
        let identity = Identity::generate("worker").unwrap();
        let id = WorkerId::new();
        let enrollment = {
            let pool = d.pool;
            d.store
                .writer()
                .write(move |tx| {
                    workers::issue_enrollment(
                        tx,
                        Authority::HostLocal,
                        pool,
                        60_000,
                        UnixMillis::now(),
                    )
                })
                .unwrap()
                .secret
        };
        let handle = Arc::new(worker::Handle::new());
        let config = worker::Config {
            controller: d.controller().local_addr().into(),
            dialed: Default::default(),
            server: d.controller().fingerprint(),
            also_pinned: Vec::new(),
            worker: id,
            hello: hello(),
            capacity: CAPACITY,
            profile: sentinel_protocol::negotiate::Profile {
                // A worker states its scratch disk; zero offers none,
                // and every job declares some.
                disk_bytes: 64 << 30,
                ..sentinel_protocol::negotiate::Profile::default()
            },
            remote_cache: false,
        };
        let grip = Arc::clone(&handle);
        let running = Arc::clone(&executor);
        sentinel_link::testing::enroll(&d.store, &enrollment, config.worker, &identity).unwrap();
        let thread =
            thread::spawn(move || worker::run(config, identity, &*running, &grip, &|_| {}));
        let deadline = Instant::now() + Duration::from_secs(10);
        while executor.reporter.lock().unwrap().is_none() {
            assert!(Instant::now() < deadline, "worker did not attach");
            thread::sleep(Duration::from_millis(20));
        }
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

fn first_spec(d: &Deployment) -> (Option<session::JobContext>, Vec<u8>) {
    first_answer(d, &Arc::new(Captured::default()))
}

fn first_answer(
    d: &Deployment,
    attempts: &Arc<Captured>,
) -> (Option<session::JobContext>, Vec<u8>) {
    d.controller().wake();
    let worker = WorkerProcess::start(d, Arc::clone(attempts));
    thread::sleep(Duration::from_millis(100));
    let deadline = Instant::now() + Duration::from_secs(10);
    let answer = loop {
        if let Some((_, context, bytes)) = attempts.specs.lock().unwrap().first().cloned() {
            break (context, bytes);
        }
        if let Some(reporter) = attempts.reporter.lock().unwrap().clone()
            && let Some(attempt) = attempts.held.lock().unwrap().first().copied()
        {
            let _ = reporter.need_spec(attempt);
        }
        assert!(
            Instant::now() < deadline,
            "spec answer did not arrive: {:?}",
            d.controller().stats()
        );
        thread::sleep(Duration::from_millis(50));
    };
    drop(worker);
    answer
}

#[test]
fn a_bound_source_reaches_a_current_worker_with_its_credential_and_event() {
    let d = deployment();
    let (context, bytes) = first_spec(&d);
    let context = context.expect("the worker receives the spec");
    assert!(RunSpec::decode(&bytes).is_ok());
    let access = context.source.expect("bound source must be delivered");
    assert_eq!(access.binding.remote, REMOTE);
    assert_eq!(
        access.credential,
        Credential::Https {
            username: "deploy".into(),
            secret: SECRET.into()
        }
    );
    assert_eq!(access.version, 1);
    assert!(access.expires_ms > UnixMillis::now().0 + 10 * 60 * 1000);
    assert!(!format!("{:?}", access.credential).contains(SECRET));
    assert_eq!(context.event.name, "manual");
    assert_eq!(context.event.key, "manual");
    assert!(context.event.base_ref.is_none());
    assert!(context.event.pr_number.is_none());
}

#[test]
fn a_run_from_before_a_rename_is_fetched_from_where_the_repository_is_now() {
    let d = deployment();
    let moved = REMOTE.replace("/repo.git", "/renamed.git");
    assert_ne!(moved, REMOTE);
    let (now, before) = (moved.clone(), format!("[\"{REMOTE}\"]"));
    d.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE source_bindings SET former = ?2,
                    binding = CAST(json_set(CAST(binding AS TEXT), '$.remote', ?1) AS BLOB)",
                [now, before],
            )?;
            Ok(())
        })
        .unwrap();
    let (context, bytes) = first_spec(&d);
    let access = context.expect("the job starts").source.unwrap();
    let spec = RunSpec::decode(&bytes).unwrap();
    assert_eq!(access.binding.remote, moved);
    assert_eq!(
        spec.source.repo, moved,
        "the worker fetches only the bound remote"
    );
}

const ON_GITHUB: &str = "https://github.com/team/repo.git";

/// Makes the deployment's repository one of a GitHub installation that was granted `contents` with this access, and its
/// run one of a push to `reference` that GitHub signed.
fn on_github(d: &Deployment, contents: &str, reference: &'static str) -> FakeGithub {
    let github = FakeGithub::start("unused");
    github.add_installation(
        42,
        &serde_json::json!({
            "id": 42, "app_id": 1, "suspended_at": null,
            "account": {"id": 73, "login": "team", "type": "Organization"},
            "permissions": {"checks": "write", "contents": contents, "metadata": "read", "pull_requests": "read"},
        })
        .to_string(),
    );
    github.add_repository(
        91,
        &serde_json::json!({"id": 91, "owner": {"id": 73}, "clone_url": ON_GITHUB}).to_string(),
    );
    let made = std::process::Command::new("openssl")
        .args(["genpkey", "-algorithm", "RSA"])
        .output()
        .expect("the openssl CLI must be installed to generate the test-only App key");
    let app = App::new(1, &String::from_utf8(made.stdout).unwrap())
        .unwrap()
        .with_endpoint(&github.base())
        .unwrap();
    d.controller()
        .set_source_apps(Apps::only(github_app::stand_in_id(), Arc::new(app)));
    let (tenant, repo, run) = (d.tenant, d.repo, d.run);
    let key = Key::load(&d.dir.path().join("master.key")).unwrap();
    d.store
        .writer()
        .write(move |tx| {
            let now = UnixMillis::now();
            github_app::stand_in(tx)?;
            let installation = sources_forge::refresh(
                tx,
                sources_forge::Snapshot {
                    app: github_app::stand_in_id(),
                    external_id: 42,
                    account_id: 73,
                    login: "team",
                    personal: false,
                    suspended: false,
                    permissions_valid: true,
                    runner: sentinel_core::RunnerPermissions::ALL,
                    write: sentinel_core::WritePermissions::ALL,
                    expected: 0,
                },
                now,
            )?;
            registration::bind_installation_trusted(tx, installation, tenant, now)?;
            let binding = Binding {
                remote: ON_GITHUB.into(),
                allowed_refs: vec!["refs/heads/*".into()],
                pipeline_path: ".sentinel.yml".into(),
                trust: String::new(),
            };
            sources::bind(
                tx,
                Authority::HostLocal,
                None,
                Update {
                    repo,
                    expected: 1,
                    binding: &binding,
                    credential: &Credential::Public,
                    forge: Some((installation, 91)),
                },
                &["https://github.com".into()],
                &key,
                now,
            )?;
            tx.execute(
                "UPDATE repos SET default_branch = 'main' WHERE id = ?1",
                [repo.as_bytes()],
            )?;
            let delivery = intake::accept(
                tx,
                repo,
                &intake::NewDelivery {
                    authentication: intake::Authentication::SignedWebhook,
                    provider: "github",
                    external_id: "push-1",
                    event: "push",
                    ref_name: reference,
                    old_sha: &"0".repeat(40),
                    new_sha: SHA,
                },
                None,
                now,
            )?
            .id();
            let provenance = Provenance {
                tenant,
                repo,
                trigger: "push".into(),
                provider: Some("github".into()),
                delivery: Some(delivery),
                ref_name: Some(reference.into()),
                old_sha: None,
                new_sha: Some(SHA.into()),
                head_sha: None,
                base_sha: None,
                merge_sha: None,
                pipeline_sha: SHA.into(),
                pipeline_path: Some(".sentinel.yml".into()),
                pipeline_digest: [0; 16],
                pr_number: None,
                group_ref: None,
            };
            provenance::insert(tx, &provenance, run, now)
        })
        .unwrap();
    github
}

fn told(d: &Deployment) -> String {
    let summary: Option<Vec<u8>> = d
        .store
        .read(|c| Ok(c.query_row("SELECT summary FROM attempts", [], |r| r.get(0))?))
        .unwrap();
    sentinel_protocol::summary::AttemptSummary::decode(&summary.expect("a summary"))
        .unwrap()
        .detail
}

const WRITES: &str = "    permissions: { contents: write }\n";

#[test]
fn a_job_gets_a_token_for_its_repository_with_what_it_declared() {
    let d = deployment_of(WRITES, ON_GITHUB);
    let github = on_github(&d, "write", "refs/heads/main");
    let attempts = Arc::new(Captured::default());
    let (context, _) = first_answer(&d, &attempts);
    assert!(context.is_some(), "the job starts");
    let delivered = attempts.secrets.lock().unwrap().clone();
    let live = github.live_tokens();
    // The other one alive is the source access of the checkout.
    let writes: Vec<_> = live
        .iter()
        .filter(|(_, permissions)| permissions["contents"] == "write")
        .collect();
    assert!(!delivered.is_empty() && writes.iter().any(|(token, _)| **token == delivered[0]));
    assert_eq!(
        live[&delivered[0]],
        serde_json::json!({"contents": "write", "metadata": "read"})
    );
    let noted: i64 = d
        .store
        .read(|c| Ok(c.query_row("SELECT count(*) FROM job_tokens", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(noted, writes.len() as i64);
}

#[test]
fn a_job_that_may_not_write_is_told_why_and_no_token_is_made() {
    for (contents, reference, why) in [
        ("write", "refs/heads/topic", "refs/heads/topic"),
        ("read", "refs/heads/main", "the App lacks a permission"),
    ] {
        let d = deployment_of(WRITES, ON_GITHUB);
        let github = on_github(&d, contents, reference);
        let (context, _) = first_spec(&d);
        assert!(context.is_none(), "the job must not start");
        let detail = told(&d);
        assert!(detail.contains(why), "{detail}");
        assert!(
            github
                .live_tokens()
                .values()
                .all(|permissions| permissions["contents"] != "write")
        );
    }
}
