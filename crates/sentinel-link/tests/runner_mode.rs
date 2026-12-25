//! Runner mode end to end on the controller: queued GitHub jobs become runners on a real worker session, and every
//! way a runner or its job can end.
//!
//! GitHub is a model on loopback that behaves as its documentation says: it lists runners by name, keeps a busy one,
//! refuses a second runner of a name, hands out jobs by its own choice, and answers a request only to a token that
//! has the permission for it.

use std::{
    collections::HashMap,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_auth::sealed::Key;
use sentinel_auth::secret::Secret;
use sentinel_core::{
    AttemptId, PoolId, RepoId, RunnerClass, RunnerLeaseId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions as P, Principal},
};
use sentinel_link::{
    Error,
    controller::Controller,
    identity::Identity,
    runner::Pace,
    session::{self, Capacity, Executor, Offer, RunnerLeaseWire},
    worker,
};
use sentinel_protocol::{
    negotiate::{Arch, Capabilities, Hello, Profile, ProtocolVersion, SUPPORTED_MAX},
    source::{Binding, Credential},
};
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind, provisioning},
    registration,
    runner::{self, JobState, Observed},
    runner_lease::{self, Lease},
    sources::{self, Update},
    sources_forge, tenancy, workers,
};
use serde_json::{Value, json};

const CLASS: &str = "sentinel-4vcpu-ubuntu-2404";
const REMOTE: &str = "https://github.com/acme/app.git";
/// The runner group the deployment names.
const GROUP: u64 = 3;
/// Longer than any test here: nothing idles out and nothing is compared.
const NEVER: i64 = 3_600_000;

fn at(ms: i64) -> UnixMillis {
    UnixMillis(ms)
}

// ---------------------------------------------------------------- GitHub, by its documentation

#[derive(Clone)]
struct Registered {
    id: u64,
    name: String,
    busy: bool,
}

struct Job {
    id: u64,
    run: u64,
    status: &'static str,
    conclusion: Option<&'static str>,
    runner: Option<String>,
    labels: Vec<&'static str>,
}

struct Model {
    visibility: &'static str,
    group_admits_public: bool,
    runners: Vec<Registered>,
    jobs: Vec<Job>,
    registered: u64,
    removed: Vec<u64>,
    /// Register the next runner, and lose the answer.
    lose_answer: bool,
    /// Every request takes this long.
    delay: Duration,
    canary: Option<String>,
    requests: Vec<String>,
    /// The permissions each token was given.
    tokens: HashMap<String, Value>,
}

struct Github {
    addr: SocketAddr,
    model: Arc<Mutex<Model>>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Github {
    fn start() -> Github {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let model = Arc::new(Mutex::new(Model {
            visibility: "private",
            group_admits_public: false,
            runners: Vec::new(),
            jobs: Vec::new(),
            registered: 0,
            removed: Vec::new(),
            lose_answer: false,
            delay: Duration::ZERO,
            canary: None,
            requests: Vec::new(),
            tokens: HashMap::new(),
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (model, stop) = (Arc::clone(&model), Arc::clone(&stop));
            thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let model = Arc::clone(&model);
                            thread::spawn(move || serve(stream, &model));
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            })
        };
        Github {
            addr,
            model,
            stop,
            thread: Some(thread),
        }
    }

    fn model(&self) -> std::sync::MutexGuard<'_, Model> {
        self.model.lock().unwrap()
    }

    fn registered(&self) -> u64 {
        self.model().registered
    }

    fn removed(&self) -> Vec<u64> {
        self.model().removed.clone()
    }

    /// The runners GitHub still has.
    fn runners(&self) -> Vec<Registered> {
        self.model().runners.clone()
    }

    fn job(&self, id: u64, run: u64, labels: Vec<&'static str>) {
        self.model().jobs.push(Job {
            id,
            run,
            status: "queued",
            conclusion: None,
            runner: None,
            labels,
        });
    }

    /// GitHub hands the job to the runner of that name.
    fn hand(&self, job: u64, runner: &str) {
        let mut model = self.model();
        if let Some(found) = model.runners.iter_mut().find(|r| r.name == runner) {
            found.busy = true;
        }
        let job = model.jobs.iter_mut().find(|j| j.id == job).unwrap();
        (job.status, job.runner) = ("in_progress", Some(runner.to_owned()));
    }

    /// The job ends, and the ephemeral runner that had it is gone with it.
    fn finish(&self, job: u64, conclusion: &'static str) {
        let mut model = self.model();
        let job = model.jobs.iter_mut().find(|j| j.id == job).unwrap();
        (job.status, job.conclusion) = ("completed", Some(conclusion));
        let runner = job.runner.clone();
        model
            .runners
            .retain(|r| Some(r.name.as_str()) != runner.as_deref());
    }
}

impl Drop for Github {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn serve(mut stream: TcpStream, model: &Mutex<Model>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    while let Some((method, path, token, body)) = read_request(&mut stream) {
        let delay = model.lock().unwrap().delay;
        thread::sleep(delay);
        let Some((status, reply)) =
            answer(&mut model.lock().unwrap(), &method, &path, &token, &body)
        else {
            return;
        };
        let text = if status == 204 {
            String::new()
        } else {
            reply.to_string()
        };
        let response = format!(
            "HTTP/1.1 {status} X\r\ncontent-length: {}\r\ncontent-type: application/json\r\nconnection: keep-alive\r\n\r\n{text}",
            text.len()
        );
        if stream.write_all(response.as_bytes()).is_err() {
            return;
        }
    }
}

fn runner_json(runner: &Registered) -> Value {
    json!({
        "id": runner.id,
        "name": runner.name,
        "os": "linux",
        "status": if runner.busy { "online" } else { "offline" },
        "busy": runner.busy,
        "ephemeral": true,
        "labels": [{"id": 1, "name": CLASS, "type": "custom"}],
    })
}

/// The documented job object: nothing in it says where the commit comes from.
fn job_json(job: &Job) -> Value {
    json!({
        "id": job.id,
        "run_id": job.run,
        "run_attempt": 1,
        "head_sha": "a".repeat(40),
        "head_branch": "main",
        "name": "build",
        "status": job.status,
        "conclusion": job.conclusion,
        "labels": job.labels,
        "runner_id": job.runner.as_ref().map(|_| 1),
        "runner_name": job.runner,
        "runner_group_id": null,
        "runner_group_name": null,
    })
}

/// One answer, or none when the connection is dropped instead.
fn answer(
    m: &mut Model,
    method: &str,
    target: &str,
    token: &str,
    body: &Value,
) -> Option<(u16, Value)> {
    m.requests.push(format!("{method} {target}"));
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let asked = |name: &str| {
        query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value)
    };
    let not_found = (404, json!({"message": "Not Found"}));
    let invalid = (422, json!({"message": "Validation Failed"}));
    if method == "GET" && path == "/app/installations/7" {
        return Some((
            200,
            json!({
                "id": 7,
                "app_id": 1,
                "suspended_at": null,
                "account": {"id": 73, "login": "acme", "type": "Organization"},
                "permissions": {
                    "contents": "read",
                    "checks": "write",
                    "actions": "read",
                    "organization_self_hosted_runners": "write",
                },
            }),
        ));
    }
    if method == "POST" && path.ends_with("/access_tokens") {
        let mut permissions = body["permissions"].clone();
        permissions["metadata"] = json!("read");
        let secret = format!("ghs_{}", m.tokens.len());
        m.tokens.insert(secret.clone(), permissions.clone());
        let expiry = (time::OffsetDateTime::now_utc() + time::Duration::minutes(55))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        return Some((
            201,
            json!({"token": secret, "expires_at": expiry, "permissions": permissions}),
        ));
    }
    let needs = if path.starts_with("/orgs/acme/actions/") {
        ("organization_self_hosted_runners", "write")
    } else if path.starts_with("/repos/acme/app/actions/") {
        ("actions", "read")
    } else {
        ("metadata", "read")
    };
    if m.tokens
        .get(token)
        .is_none_or(|granted| granted[needs.0] != needs.1)
    {
        return Some((
            403,
            json!({"message": "Resource not accessible by integration"}),
        ));
    }
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    Some(match (method, parts.as_slice()) {
        ("GET", ["repositories", "42"]) => (
            200,
            json!({
                "id": 42,
                "owner": {"id": 73},
                "clone_url": REMOTE,
                "private": m.visibility != "public",
                "visibility": m.visibility,
            }),
        ),
        ("GET", ["orgs", "acme", "actions", "runner-groups", "3"]) => (
            200,
            json!({
                "id": 3,
                "name": "sentinel",
                "visibility": "all",
                "default": false,
                "inherited": false,
                "allows_public_repositories": m.group_admits_public,
            }),
        ),
        ("POST", ["orgs", "acme", "actions", "runners", "generate-jitconfig"]) => {
            let (Some(name), Some(_), Some(_)) = (
                body["name"].as_str(),
                body["runner_group_id"].as_u64(),
                body["labels"].as_array().filter(|l| !l.is_empty()),
            ) else {
                return Some(invalid);
            };
            if m.runners.iter().any(|r| r.name == name) {
                return Some((409, json!({"message": "Already exists"})));
            }
            m.registered += 1;
            let runner = Registered {
                id: 90 + m.registered,
                name: name.to_owned(),
                busy: false,
            };
            m.runners.push(runner.clone());
            if std::mem::take(&mut m.lose_answer) {
                return None;
            }
            let config = m
                .canary
                .clone()
                .unwrap_or_else(|| format!("jit-config-{}", m.registered));
            (
                201,
                json!({"runner": runner_json(&runner), "encoded_jit_config": config}),
            )
        }
        ("GET", ["orgs", "acme", "actions", "runners"]) => {
            let runners: Vec<Value> = m
                .runners
                .iter()
                .filter(|r| asked("name").is_none_or(|name| r.name == name))
                .map(runner_json)
                .collect();
            (
                200,
                json!({"total_count": runners.len(), "runners": runners}),
            )
        }
        (_, ["orgs", "acme", "actions", "runners", id]) => {
            let id: u64 = id.parse().unwrap();
            match (method, m.runners.iter().position(|r| r.id == id)) {
                (_, None) => not_found,
                ("GET", Some(i)) => (200, runner_json(&m.runners[i])),
                // Not documented; a runner with a job is one GitHub will not let go of.
                ("DELETE", Some(i)) if m.runners[i].busy => invalid,
                ("DELETE", Some(i)) => {
                    m.runners.remove(i);
                    m.removed.push(id);
                    (204, Value::Null)
                }
                _ => not_found,
            }
        }
        ("GET", ["repos", "acme", "app", "actions", "runs"]) => {
            // A run is in progress as soon as one of its jobs is.
            let mut runs: Vec<u64> = m.jobs.iter().map(|j| j.run).collect();
            runs.sort_unstable();
            runs.dedup();
            let runs: Vec<Value> = runs
                .into_iter()
                .filter(|run| {
                    let of = || m.jobs.iter().filter(|j| j.run == *run);
                    let status = if of().all(|j| j.status == "queued") {
                        "queued"
                    } else if of().all(|j| j.status == "completed") {
                        "completed"
                    } else {
                        "in_progress"
                    };
                    asked("status").is_none_or(|wanted| wanted == status)
                })
                .map(|run| json!({"id": run}))
                .collect();
            (
                200,
                json!({"total_count": runs.len(), "workflow_runs": runs}),
            )
        }
        ("GET", ["repos", "acme", "app", "actions", "runs", run, "jobs"]) => {
            if !matches!(asked("filter"), None | Some("latest" | "all")) {
                return Some(invalid);
            }
            let run: u64 = run.parse().unwrap();
            let jobs: Vec<Value> = m
                .jobs
                .iter()
                .filter(|j| j.run == run)
                .map(job_json)
                .collect();
            (200, json!({"total_count": jobs.len(), "jobs": jobs}))
        }
        ("GET", ["repos", "acme", "app", "actions", "jobs", id]) => {
            let id: u64 = id.parse().unwrap();
            m.jobs
                .iter()
                .find(|j| j.id == id)
                .map_or(not_found, |job| (200, job_json(job)))
        }
        _ => not_found,
    })
}

/// Method, target, bearer token and body of the next request.
fn read_request(stream: &mut TcpStream) -> Option<(String, String, String, Value)> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let head = loop {
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
    };
    let text = String::from_utf8_lossy(&buffer[..head]).to_string();
    let mut lines = text.lines();
    let mut request = lines.next()?.split(' ');
    let (method, target) = (request.next()?.to_owned(), request.next()?.to_owned());
    let headers: HashMap<String, String> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = buffer[head + 4..].to_vec();
    while body.len() < length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    let token = headers
        .get("authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_owned();
    let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
    Some((method, target, token, body))
}

// ---------------------------------------------------------------- Sentinel, seeded

struct Deployment {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    controller: Controller,
    _files: (PathBuf, PathBuf),
    tenant: TenantId,
    repo: RepoId,
    pool: PoolId,
    github: Github,
}

fn test_key() -> &'static str {
    static KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let out = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("the openssl CLI must be installed to generate the test-only App key");
        assert!(out.status.success(), "openssl genpkey failed");
        String::from_utf8(out.stdout).expect("PEM is ASCII")
    })
}

fn deployment() -> Deployment {
    let github = Github::start();
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let (root, tenant, repo, pool) = (UserId::new(), TenantId::new(), RepoId::new(), PoolId::new());
    let key_path = dir.path().join("master.key");
    Key::create(&key_path).unwrap();
    let key = Arc::new(Key::load(&key_path).unwrap());
    store
        .writer()
        .write({
            let key = Arc::clone(&key);
            move |tx| {
                provisioning::insert_human(tx, root, "Root", true, at(1))?;
                auth::create_namespace(
                    tx,
                    Principal::new(root, P::ALL, None, None),
                    tenant,
                    Namespace::parse("acme").unwrap(),
                    NamespaceKind::Organization,
                    at(1),
                )?;
                sentinel_store::jobs::insert_repo(tx, tenant, repo, "app", at(1))?;
                tenancy::create_pool(
                    tx,
                    Authority::HostLocal,
                    pool,
                    "farm",
                    tenancy::PoolKind::Shared,
                    at(1),
                )?;
                tenancy::grant_pool(tx, Authority::HostLocal, pool, tenant, at(1))?;
                let installation = sources_forge::refresh(
                    tx,
                    sources_forge::Snapshot {
                        external_id: 7,
                        account_id: 73,
                        login: "acme",
                        personal: false,
                        suspended: false,
                        permissions_valid: true,
                        runner: sentinel_core::RunnerPermissions::ALL,
                        migration: sentinel_core::MigrationPermissions::ALL,
                        expected: 0,
                    },
                    at(1),
                )?;
                registration::bind_installation_trusted(tx, installation, tenant, at(1))?;
                let binding = Binding {
                    remote: REMOTE.into(),
                    allowed_refs: vec!["refs/heads/main".into()],
                    pipeline_path: ".sentinel.yml".into(),
                    trust: String::new(),
                };
                sources::bind(
                    tx,
                    Authority::HostLocal,
                    Some(root),
                    Update {
                        repo,
                        expected: 0,
                        binding: &binding,
                        credential: &Credential::Public,
                        forge: Some((installation, 42)),
                    },
                    &["https://github.com".into()],
                    &key,
                    at(1),
                )?;
                tx.execute(
                    "UPDATE tenants SET runner_mode = 1 WHERE id = ?1",
                    [tenant.as_bytes()],
                )?;
                Ok(())
            }
        })
        .unwrap();
    let identity = Identity::generate("controller").unwrap();
    let files = (dir.path().join("c.crt"), dir.path().join("c.key"));
    identity.save(&files.0, &files.1).unwrap();
    let logs = Arc::new(sentinel_store::logs::LogStore::open(dir.path().join("logs")).unwrap());
    let objects =
        Arc::new(sentinel_store::objects::Objects::open(dir.path().join("objects")).unwrap());
    let controller = Controller::start(
        Arc::clone(&store),
        logs,
        objects,
        identity,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let app = sentinel_github::app::App::new(1, test_key())
        .unwrap()
        .with_endpoint(&format!("http://{}", github.addr))
        .unwrap();
    controller.set_source_app(Arc::new(app));
    controller.set_source_key(key);
    Deployment {
        _dir: dir,
        store,
        controller,
        _files: files,
        tenant,
        repo,
        pool,
        github,
    }
}

impl Deployment {
    fn serve(&self, idle_ms: i64, reconcile_ms: i64) {
        sentinel_store::settings::change(
            &self.store,
            sentinel_store::registration::Authority::HostLocal,
            serde_json::json!({ "runners": { "classes": [CLASS], "group_id": GROUP } }),
            UnixMillis::now(),
        )
        .unwrap();
        self.controller.serve_runners(Pace {
            idle_ms,
            reconcile_ms,
        });
    }

    /// A `workflow_job` delivery about the job as GitHub has it now.
    fn deliver(&self, job: u64) {
        let (run, status, runner, conclusion) = {
            let model = self.github.model();
            let job = model.jobs.iter().find(|j| j.id == job).unwrap();
            (job.run, job.status, job.runner.clone(), job.conclusion)
        };
        let (tenant, repo) = (self.tenant, self.repo);
        self.store
            .writer()
            .write(move |tx| {
                runner::observe(
                    tx,
                    tenant,
                    repo,
                    &Observed {
                        job,
                        run,
                        class: RunnerClass::parse(CLASS).unwrap(),
                        state: match status {
                            "queued" => JobState::Queued,
                            "in_progress" => JobState::InProgress,
                            _ => JobState::Completed,
                        },
                        runner: runner.as_deref(),
                        conclusion,
                    },
                    UnixMillis::now(),
                )
            })
            .unwrap();
    }

    /// A job GitHub queued, and its delivery.
    fn queued(&self, job: u64) {
        self.github.job(job, job + 1_000, vec![CLASS]);
        self.deliver(job);
    }

    fn leases(&self) -> Vec<Lease> {
        let tenant = self.tenant;
        self.store
            .read(move |c| runner_lease::list(c, tenant))
            .unwrap()
    }

    fn job(&self, job: u64) -> Option<runner::RunnerJob> {
        let (tenant, repo) = (self.tenant, self.repo);
        self.store
            .read(move |c| runner::job(c, tenant, repo, job))
            .unwrap()
    }
}

// ---------------------------------------------------------------- the worker

/// A worker whose sandboxes run until they are stopped or `exit`.
#[derive(Default)]
struct Runners {
    offers: Mutex<Vec<RunnerLeaseWire>>,
    configs: Mutex<Vec<([u8; 16], Vec<u8>)>>,
    stopped: Mutex<Vec<[u8; 16]>>,
    held: Mutex<Vec<[u8; 16]>>,
    /// A stopped sandbox stays until `exit`.
    slow_to_stop: AtomicBool,
    reporter: Mutex<Option<session::Reporter>>,
}

impl Runners {
    fn configs(&self) -> usize {
        self.configs.lock().unwrap().len()
    }

    fn stopped(&self) -> Vec<[u8; 16]> {
        self.stopped.lock().unwrap().clone()
    }

    /// Nothing of the sandbox is left.
    fn exit(&self, lease: RunnerLeaseId) {
        self.held.lock().unwrap().retain(|l| l != lease.as_bytes());
        if let Some(reporter) = &*self.reporter.lock().unwrap() {
            let _ = reporter.runner_ended(*lease.as_bytes());
        }
    }
}

impl Executor for Runners {
    fn runner_offered(&self, lease: &RunnerLeaseWire) -> bool {
        self.offers.lock().unwrap().push(lease.clone());
        self.held.lock().unwrap().push(lease.lease);
        true
    }
    fn runner_config(&self, lease: [u8; 16], config: Vec<u8>) {
        self.configs.lock().unwrap().push((lease, config));
    }
    fn runner_stopped(&self, lease: [u8; 16]) {
        self.stopped.lock().unwrap().push(lease);
        if !self.slow_to_stop.load(Ordering::Acquire) {
            self.exit(RunnerLeaseId::from_bytes(lease).unwrap());
        }
    }
    fn runner_held(&self) -> Option<Vec<[u8; 16]>> {
        Some(self.held.lock().unwrap().clone())
    }
    fn offered(&self, _: &Offer) -> bool {
        false
    }
    fn stop(&self, _: AttemptId) {}
    fn cancel(&self, _: AttemptId) {}
    fn held(&self) -> Vec<AttemptId> {
        Vec::new()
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
    fn log_acked(&self, _: AttemptId, _: u64) {}
    fn log_refused(&self, _: AttemptId) {}
}

/// The network between a worker and its controller.
struct Wire {
    addr: SocketAddr,
    /// Connections of an earlier number are cut.
    generation: Arc<AtomicU16>,
}

impl Wire {
    fn to(controller: SocketAddr) -> Wire {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let generation = Arc::new(AtomicU16::new(0));
        let current = Arc::clone(&generation);
        thread::spawn(move || {
            for near in listener.incoming().flatten() {
                let Ok(far) = TcpStream::connect(controller) else {
                    continue;
                };
                let born = current.load(Ordering::Acquire);
                for (mut from, mut to) in [
                    (near.try_clone().unwrap(), far.try_clone().unwrap()),
                    (far, near),
                ] {
                    let current = Arc::clone(&current);
                    let _ = from.set_read_timeout(Some(Duration::from_millis(20)));
                    thread::spawn(move || {
                        let mut chunk = [0u8; 16 * 1024];
                        while current.load(Ordering::Acquire) == born {
                            match from.read(&mut chunk) {
                                Ok(0) => break,
                                Ok(n) if to.write_all(&chunk[..n]).is_ok() => {}
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) => {}
                                _ => break,
                            }
                        }
                        let _ = to.shutdown(std::net::Shutdown::Both);
                        let _ = from.shutdown(std::net::Shutdown::Both);
                    });
                }
            }
        });
        Wire { addr, generation }
    }

    fn cut(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
    }
}

struct Machine {
    id: WorkerId,
    runners: Arc<Runners>,
    wire: Wire,
    handle: Arc<worker::Handle>,
    connected: Arc<Mutex<usize>>,
    thread: Option<thread::JoinHandle<Result<(), Error>>>,
}

impl Machine {
    fn start(d: &Deployment, labels: &[&str]) -> Machine {
        let pool = d.pool;
        let enrollment: Secret = d
            .store
            .writer()
            .write(move |tx| {
                workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, UnixMillis::now())
            })
            .unwrap()
            .secret;
        let (id, runners) = (WorkerId::new(), Arc::new(Runners::default()));
        let wire = Wire::to(d.controller.local_addr());
        let handle = Arc::new(worker::Handle::new());
        let config = worker::Config {
            controller: wire.addr.into(),
            dialed: Default::default(),
            server: d.controller.fingerprint(),
            also_pinned: Vec::new(),
            worker: id,
            hello: Hello {
                protocol_min: ProtocolVersion(1),
                protocol_max: SUPPORTED_MAX,
                capabilities: Capabilities::REQUIRED,
                arch: Arch::X86_64,
                software: "runner".into(),
            },
            capacity: Capacity {
                cpu_millis: 16_000,
                memory_bytes: 64 << 30,
            },
            profile: Profile {
                labels: labels.iter().map(|l| (*l).to_owned()).collect(),
                ..Profile::default()
            },
            remote_cache: false,
        };
        let identity = Identity::generate("builder").unwrap();
        sentinel_link::testing::enroll(&d.store, &enrollment, id, &identity).unwrap();
        let connected = Arc::new(Mutex::new(0));
        let thread = thread::spawn({
            let (grip, seen) = (Arc::clone(&handle), Arc::clone(&connected));
            let executor = Arc::clone(&runners);
            move || {
                worker::run(config, identity, &*executor, &grip, &|event| {
                    if format!("{event:?}").starts_with("Connected") {
                        *seen.lock().unwrap() += 1;
                    }
                })
            }
        });
        let machine = Machine {
            id,
            runners,
            wire,
            handle,
            connected,
            thread: Some(thread),
        };
        eventually("a connected worker", || machine.connected() > 0);
        machine
    }

    fn connected(&self) -> usize {
        *self.connected.lock().unwrap()
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        self.handle.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn eventually(what: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(20));
    }
}

/// Long enough for several rounds, chores and heartbeats to do what they should not.
fn settle() {
    thread::sleep(Duration::from_secs(6));
}

// ---------------------------------------------------------------- the runners

#[test]
fn each_queued_job_gets_one_runner_that_stays_registered_while_it_lives() {
    let d = deployment();
    d.serve(NEVER, NEVER);
    let machines = [Machine::start(&d, &[CLASS]), Machine::start(&d, &[CLASS])];
    for job in 1..=3 {
        d.queued(job);
    }
    let configs = || machines.iter().map(|m| m.runners.configs()).sum::<usize>();
    eventually("a configuration for each job", || configs() == 3);
    // Past the chores' own interval, which is when registrations are removed.
    thread::sleep(Duration::from_secs(17));
    assert_eq!((d.github.registered(), configs()), (3, 3));
    assert_eq!(
        d.github.removed(),
        [0u64; 0],
        "a live runner lost its registration"
    );
    let mut names: Vec<String> = d.github.runners().into_iter().map(|r| r.name).collect();
    names.dedup();
    assert_eq!(names.len(), 3);
}

#[test]
fn a_finished_jobs_runner_frees_its_worker_only_when_its_sandbox_is_gone() {
    let d = deployment();
    d.serve(NEVER, NEVER);
    let machine = Machine::start(&d, &[CLASS]);
    machine.runners.slow_to_stop.store(true, Ordering::Release);
    d.queued(1);
    eventually("a runner", || machine.runners.configs() == 1);
    let name = d.github.runners()[0].name.clone();
    d.github.hand(1, &name);
    d.deliver(1);
    d.github.finish(1, "success");
    d.deliver(1);
    eventually("the stop", || !machine.runners.stopped().is_empty());
    settle();
    let over = d.leases()[0].clone();
    assert_eq!(over.reason.as_deref(), Some(runner_lease::JOB_COMPLETED));
    assert!(!over.released, "the sandbox is still there");
    machine.runners.exit(over.id);
    eventually("the capacity", || d.leases()[0].released);
}

#[test]
fn a_runner_that_exits_by_itself_ends_its_lease() {
    let d = deployment();
    d.serve(NEVER, NEVER);
    let machine = Machine::start(&d, &[CLASS]);
    d.queued(1);
    eventually("a runner", || machine.runners.configs() == 1);
    // Its job ran and both deliveries were lost.
    let name = d.github.runners()[0].name.clone();
    d.github.hand(1, &name);
    d.github.finish(1, "success");
    machine.runners.exit(d.leases()[0].id);
    eventually("the end of the lease", || d.leases()[0].released);
    assert_eq!(
        d.leases()[0].reason.as_deref(),
        Some(runner_lease::SANDBOX_GONE)
    );
}

#[test]
fn a_worker_whose_runner_dies_before_its_job_is_not_asked_again_at_once() {
    let d = deployment();
    d.serve(NEVER, NEVER);
    let machine = Machine::start(&d, &[CLASS]);
    d.queued(1);
    eventually("a runner", || machine.runners.configs() == 1);
    machine.runners.exit(d.leases()[0].id);
    eventually("the end of the lease", || d.leases()[0].released);
    settle();
    assert_eq!(d.github.registered(), 1);
    // The job is still wanted, and another machine gets it.
    let other = Machine::start(&d, &[CLASS]);
    eventually("a runner elsewhere", || other.runners.configs() == 1);
}

#[test]
fn an_idle_runner_is_let_go_by_github_before_it_is_stopped() {
    let d = deployment();
    d.serve(1_500, NEVER);
    let machine = Machine::start(&d, &[CLASS]);
    d.queued(1);
    eventually("the stop", || !machine.runners.stopped().is_empty());
    let first = d.leases()[0].clone();
    assert_eq!(first.reason.as_deref(), Some(runner_lease::IDLE));
    assert_eq!(first.runner, Some(d.github.removed()[0]));
    // The job still waits, so the next runner is for it.
    eventually("another runner", || d.github.registered() >= 2);
}

#[test]
fn a_busy_runner_whose_delivery_is_late_is_not_idle() {
    let d = deployment();
    d.serve(1_500, NEVER);
    let machine = Machine::start(&d, &[CLASS]);
    d.queued(1);
    eventually("a runner", || machine.runners.configs() == 1);
    let name = d.github.runners()[0].name.clone();
    d.github.hand(1, &name);
    settle();
    assert!(machine.runners.stopped().is_empty(), "a job was killed");
    assert_eq!(d.leases()[0].job, None, "nothing was delivered yet");
    d.deliver(1);
    assert_eq!(d.leases()[0].job, Some(1));
}

#[test]
fn a_job_taken_by_another_runner_leaves_the_one_made_for_it_to_idle_out() {
    let d = deployment();
    d.serve(3_000, NEVER);
    let machine = Machine::start(&d, &[CLASS]);
    d.queued(1);
    d.queued(2);
    eventually("two runners", || machine.runners.configs() == 2);
    // GitHub crosses them: the second job goes to the first runner, the first to a machine that is not ours.
    let first = d.leases()[0].clone();
    d.github.hand(2, &runner_lease::runner_name(first.id));
    d.github.hand(1, "somebody-elses-runner");
    d.deliver(2);
    d.deliver(1);
    eventually("the end of the runner nobody needs", || {
        d.leases()[1].reason.as_deref() == Some(runner_lease::IDLE)
    });
    settle();
    let kept = d.leases()[0].clone();
    assert_eq!((kept.job, kept.reason), (Some(2), None));
    assert_eq!(d.github.registered(), 2, "no job waits any more");
}

#[test]
fn a_lost_registration_answer_leaves_no_runner_behind() {
    let d = deployment();
    d.github.model().lose_answer = true;
    d.serve(NEVER, NEVER);
    let machine = Machine::start(&d, &[CLASS]);
    d.queued(1);
    eventually("a runner under another name", || {
        machine.runners.configs() == 1
    });
    let leases = d.leases();
    assert_eq!(leases.len(), 2);
    assert_eq!(
        leases[0].reason.as_deref(),
        Some(runner_lease::REGISTER_FAILED)
    );
    eventually("the first one's removal", || d.github.runners().len() == 1);
    assert_eq!(
        d.github.runners()[0].name,
        runner_lease::runner_name(leases[1].id)
    );
}

// ---------------------------------------------------------------- the link

#[test]
fn a_lost_link_changes_nothing_for_a_running_runner() {
    let d = deployment();
    d.serve(NEVER, NEVER);
    let machine = Machine::start(&d, &[CLASS]);
    d.queued(1);
    eventually("a runner", || machine.runners.configs() == 1);
    let name = d.github.runners()[0].name.clone();
    d.github.hand(1, &name);
    d.deliver(1);
    machine.wire.cut();
    eventually("the link back", || machine.connected() == 2);
    settle();
    let lease = d.leases()[0].clone();
    assert_eq!((lease.reason, lease.released), (None, false));
    assert!(machine.runners.stopped().is_empty());
    assert_eq!((machine.runners.configs(), d.github.registered()), (1, 1));
}

#[test]
fn a_worker_that_comes_back_without_its_runner_gives_the_job_a_new_one() {
    let d = deployment();
    d.serve(NEVER, NEVER);
    let machine = Machine::start(&d, &[CLASS]);
    d.queued(1);
    eventually("a runner", || machine.runners.configs() == 1);
    // The host restarted: its sandboxes went with it, and nobody was connected to say so.
    machine.runners.held.lock().unwrap().clear();
    machine.wire.cut();
    eventually("another runner", || machine.runners.configs() == 2);
    let leases = d.leases();
    assert!(leases[0].released && !leases[1].released);
    eventually("the first registration's end", || {
        d.leases()[0].unregistered
    });
}

#[test]
fn a_sandbox_the_controller_does_not_count_is_stopped() {
    let d = deployment();
    d.serve(NEVER, NEVER);
    let machine = Machine::start(&d, &[CLASS]);
    let stray = *RunnerLeaseId::new().as_bytes();
    machine.runners.held.lock().unwrap().push(stray);
    eventually("the stop", || machine.runners.stopped().contains(&stray));
}

// ---------------------------------------------------------------- what GitHub never told

#[test]
fn a_queued_job_nobody_announced_is_found_in_a_run_already_in_progress() {
    let d = deployment();
    d.github.job(51, 900, vec!["ubuntu-latest"]);
    d.github.job(52, 900, vec![CLASS]);
    d.github.job(53, 900, vec![CLASS]);
    d.github.hand(51, "GitHub Actions 7");
    d.github.finish(53, "success");
    d.serve(NEVER, 1_000);
    let machine = Machine::start(&d, &[CLASS]);
    eventually("a runner", || machine.runners.configs() == 1);
    assert_eq!(d.job(52).unwrap().state, JobState::Queued);
    assert!(d.job(51).is_none(), "another runner's label");
    settle();
    assert!(d.job(53).is_none(), "a finished job is no demand");
    assert_eq!(d.github.registered(), 1);
}

#[test]
fn a_cancelled_job_whose_delivery_was_lost_stops_asking_for_runners() {
    let d = deployment();
    d.serve(1_500, 1_000);
    let machine = Machine::start(&d, &[CLASS]);
    d.queued(1);
    eventually("a runner", || machine.runners.configs() >= 1);
    d.github.finish(1, "cancelled");
    eventually("the end of the job", || {
        d.job(1).unwrap().state == JobState::Completed
    });
    assert_eq!(d.job(1).unwrap().conclusion.as_deref(), Some("cancelled"));
    eventually("the end of every runner", || {
        d.leases().iter().all(|lease| lease.released)
    });
    let registered = d.github.registered();
    settle();
    assert_eq!(d.github.registered(), registered);
}

#[test]
fn a_start_and_an_end_that_were_never_delivered_are_read_from_github() {
    let d = deployment();
    d.serve(NEVER, 1_000);
    let machine = Machine::start(&d, &[CLASS]);
    machine.runners.slow_to_stop.store(true, Ordering::Release);
    d.queued(1);
    eventually("a runner", || machine.runners.configs() == 1);
    let name = d.github.runners()[0].name.clone();
    d.github.hand(1, &name);
    eventually("the binding", || d.leases()[0].job == Some(1));
    d.github.finish(1, "success");
    eventually("the end of the lease", || {
        d.leases()[0].reason.as_deref() == Some(runner_lease::JOB_COMPLETED)
    });
}

// ---------------------------------------------------------------- who is served

#[test]
fn only_a_private_repository_gets_a_runner() {
    for visibility in ["public", "internal"] {
        let d = deployment();
        d.github.model().visibility = visibility;
        d.serve(NEVER, NEVER);
        let machine = Machine::start(&d, &[CLASS]);
        d.queued(1);
        eventually("the refusal", || {
            d.leases()
                .first()
                .is_some_and(|l| l.reason.as_deref() == Some(runner_lease::PUBLIC))
        });
        settle();
        assert_eq!(d.github.registered(), 0, "{visibility}");
        assert_eq!(machine.runners.configs(), 0);
        assert!(d.job(1).is_none(), "its job is no demand");
        assert_eq!(d.leases().len(), 1);
    }
}

#[test]
fn a_repository_that_became_public_unannounced_loses_its_waiting_runner() {
    let d = deployment();
    d.serve(NEVER, 1_000);
    let machine = Machine::start(&d, &[CLASS]);
    d.queued(1);
    eventually("a runner", || machine.runners.configs() == 1);
    d.github.model().visibility = "public";
    eventually("its end", || !machine.runners.stopped().is_empty());
    eventually("no registration", || d.github.runners().is_empty());
}

#[test]
fn a_runner_group_open_to_public_repositories_gets_no_runner() {
    let d = deployment();
    d.github.model().group_admits_public = true;
    d.serve(NEVER, NEVER);
    let _machine = Machine::start(&d, &[CLASS]);
    d.queued(1);
    eventually("the refusal", || {
        d.leases().first().is_some_and(|l| l.reason.is_some())
    });
    settle();
    assert_eq!(d.github.registered(), 0);
    assert!(
        d.job(1).is_some(),
        "the job waits for the group to be fixed"
    );
    assert!(d.leases().len() < 5, "a failing repository is not hammered");
}

#[test]
fn a_worker_without_the_class_label_is_never_given_a_runner() {
    let d = deployment();
    d.serve(NEVER, NEVER);
    let machine = Machine::start(&d, &["egress"]);
    d.queued(1);
    settle();
    assert!(machine.runners.offers.lock().unwrap().is_empty());
    assert_eq!(d.github.registered(), 0);
}

// ---------------------------------------------------------------- GitHub's time is not ours

#[test]
fn a_github_that_does_not_answer_holds_up_neither_dispatch_nor_a_runner() {
    let d = deployment();
    d.serve(1_500, 1_000);
    let machine = Machine::start(&d, &[CLASS]);
    d.queued(1);
    eventually("a runner", || machine.runners.configs() == 1);
    let name = d.github.runners()[0].name.clone();
    d.github.hand(1, &name);
    d.deliver(1);
    d.github.model().delay = Duration::from_secs(8);
    d.queued(2);
    thread::sleep(Duration::from_secs(2));
    // Ending a revoked worker's session is the dispatcher's work, unless the worker still dials: the handshake would
    // tell it first.
    let bulk = &d.controller.stats().bulk_attached;
    let before = bulk.load(Ordering::Relaxed);
    let other = Machine::start(&d, &["egress"]);
    eventually("its second connection", || {
        bulk.load(Ordering::Relaxed) > before
    });
    let (id, revoked) = (other.id, &d.controller.stats().revoked_sessions);
    d.store
        .writer()
        .write(move |tx| workers::revoke(tx, Authority::HostLocal, id, UnixMillis::now()))
        .unwrap();
    d.controller.wake();
    let asked = Instant::now();
    eventually("the dispatcher", || revoked.load(Ordering::Relaxed) == 1);
    assert!(asked.elapsed() < Duration::from_secs(4), "it waited");
    assert!(machine.runners.stopped().is_empty());
    assert_eq!(d.leases()[0].reason, None);
}

// ---------------------------------------------------------------- the canary

/// A log sink that keeps every event this process emits, at every level.
struct LogSink(Arc<Mutex<Vec<u8>>>);

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogSink {
    type Writer = LogWriter;
    fn make_writer(&'a self) -> LogWriter {
        LogWriter(Arc::clone(&self.0))
    }
}

impl LogSink {
    /// The process's only subscriber, so every thread's events land here. One test per process
    /// (nextest), so nothing else has installed one.
    fn install() -> LogSink {
        let sink = LogSink(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(LogSink(Arc::clone(&sink.0)))
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_global_default(subscriber)
            .expect("the log sink is this test process's subscriber");
        sink
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// Every file under `dir`, as paths.
fn files(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => files(&path, out),
            Ok(_) => out.push(path),
            Err(_) => {}
        }
    }
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// The configuration is a credential: the frame to the lease's worker is the only place it may be.
#[test]
fn the_just_in_time_configuration_reaches_no_log_and_no_file() {
    const CANARY: &str = "sentinel-canary-9f4c1e7a2b6d31";
    let logs = LogSink::install();
    tracing::info!("canary-sink-live");
    let d = deployment();
    d.github.model().canary = Some(CANARY.to_owned());
    d.serve(NEVER, NEVER);
    let machine = Machine::start(&d, &[CLASS]);
    d.queued(1);
    eventually("the configuration", || machine.runners.configs() == 1);
    let (_, config) = machine.runners.configs.lock().unwrap()[0].clone();
    assert_eq!(config, CANARY.as_bytes());

    let logged = logs.text();
    assert!(logged.contains("canary-sink-live"));
    assert!(!logged.contains(CANARY), "it reached a log:\n{logged}");
    let mut paths = Vec::new();
    files(d._dir.path(), &mut paths);
    assert!(paths.iter().any(|p| p.ends_with("metadata.sqlite")));
    for path in &paths {
        let bytes = std::fs::read(path).unwrap_or_default();
        assert!(!contains(&bytes, CANARY), "it reached {}", path.display());
    }
    let requests = d.github.model().requests.clone();
    assert!(
        !requests.iter().any(|r| r.contains("secret")),
        "GitHub was asked for a secret: {requests:?}"
    );
}
