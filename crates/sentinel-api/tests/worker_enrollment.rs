//! Platform administrators issue worker enrollments, and machines inspect and redeem them.

use std::sync::Arc;

use sentinel_api::{WorkerSetup, WorkerSetupSettings, archive_name};
use sentinel_core::{
    PoolId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions, Principal},
};
use sentinel_link::{controller::Controller, identity::Identity};
use sentinel_protocol::negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion};
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind, provisioning},
    local_auth,
    logs::LogStore,
    objects::Objects,
    tenancy::{self, PoolKind},
    tokens::{self, Grant},
    workers::{self, Presentation},
};
use serde_json::{Value, json};

#[path = "support/cold.rs"]
mod cold;
#[path = "support/hold.rs"]
mod hold;

const PASSWORD: &str = "correct horse battery staple";
const ADDRESS: &str = "ci.example.test:7443";
/// The controller's web address as the script names it.
const WEB: &str = "http://127.0.0.1:8080";
const FINGERPRINT: [u8; 32] = [0xdd; 32];
/// What the worker archives of the tests hold.
const ARCHIVE: &[u8] = b"a worker archive";

struct Deployment {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    controller: Controller,
    server: Option<sentinel_api::Server>,
    base: String,
    pool: PoolId,
    root: UserId,
}

impl Drop for Deployment {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown();
        }
    }
}

fn setup(dir: &std::path::Path) -> Arc<WorkerSetup> {
    let releases = dir.join("workers");
    std::fs::create_dir_all(&releases).unwrap();
    let mut sums = String::new();
    for arch in ["x86_64", "aarch64"] {
        let name = archive_name(arch);
        let bytes = [ARCHIVE, arch.as_bytes()].concat();
        sums.push_str(&format!("{}  {name}\n", sha256_hex(&bytes)));
        std::fs::write(releases.join(name), bytes).unwrap();
    }
    std::fs::write(releases.join("SHA256SUMS"), sums).unwrap();
    Arc::new(WorkerSetup::new(WorkerSetupSettings {
        public_url: Some(WEB.into()),
        address: Some(ADDRESS.parse().unwrap()),
        listen: "0.0.0.0:7443".parse().unwrap(),
        fingerprint: sentinel_auth::secret::Digest(FINGERPRINT),
        releases,
        mirror: None,
    }))
}

fn deployment() -> Deployment {
    deployment_with(true)
}

/// `ready` false is a controller whose configuration cannot enroll workers.
fn deployment_with(ready: bool) -> Deployment {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let logs = Arc::new(LogStore::open(dir.path().join("logs")).unwrap());
    let key_path = dir.path().join("master.key");
    sentinel_auth::sealed::Key::create(&key_path).unwrap();
    let key = Arc::new(sentinel_auth::sealed::Key::load(&key_path).unwrap());
    let root = local_auth::bootstrap(
        &store,
        "root",
        "Root",
        PASSWORD.as_bytes(),
        UnixMillis::now(),
    )
    .unwrap();
    let pool = PoolId::new();
    store
        .writer()
        .write(move |tx| {
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                pool,
                "builders",
                PoolKind::Shared,
                UnixMillis::now(),
            )
        })
        .unwrap();
    let objects = Arc::new(Objects::open(dir.path()).unwrap());
    let controller = Controller::start(
        Arc::clone(&store),
        Arc::clone(&logs),
        Arc::clone(&objects),
        Identity::generate("controller").unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let setup = if ready {
        setup(dir.path())
    } else {
        Arc::new(WorkerSetup::new(WorkerSetupSettings {
            public_url: Some("http://ci.example.test".into()),
            address: None,
            listen: controller.local_addr(),
            fingerprint: controller.fingerprint(),
            releases: dir.path().join("absent"),
            mirror: None,
        }))
    };
    let server = sentinel_api::Server::start_with(
        sentinel_api::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            store: Arc::clone(&store),
            logs,
            objects,
            controller: controller.handle(),
            secret_key: Some(key),
            sessions: local_auth::Policy::default(),
            intake: None,
            public_url: None,
            trusted_proxies: sentinel_api::TrustedProxy::loopback(),
        },
        sentinel_api::Options {
            worker_setup: Some(setup),
            ..sentinel_api::Options::default()
        },
    )
    .unwrap();
    let base = format!("http://{}", server.local_addr());
    Deployment {
        _dir: dir,
        store,
        controller,
        server: Some(server),
        base,
        pool,
        root,
    }
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    text: String,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

fn send(
    d: &Deployment,
    method: &str,
    path: &str,
    body: Option<&Value>,
    headers: &[(&str, &str)],
) -> Reply {
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .build(),
    );
    let url = format!("{}{path}", d.base);
    let response = match method {
        "GET" | "DELETE" => {
            let mut request = if method == "GET" {
                agent.get(&url).force_send_body()
            } else {
                agent.delete(&url).force_send_body()
            };
            for (k, v) in headers {
                request = request.header(*k, *v);
            }
            request.send_empty()
        }
        _ => {
            let mut request = if method == "PUT" {
                agent.put(&url)
            } else {
                agent.post(&url)
            }
            .header("content-type", "application/json");
            for (k, v) in headers {
                request = request.header(*k, *v);
            }
            request.send(
                body.map_or_else(|| "{}".to_owned(), Value::to_string)
                    .as_bytes(),
            )
        }
    }
    .unwrap();
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(n, v)| {
            (
                n.as_str().to_ascii_lowercase(),
                v.to_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    let text = response.into_body().read_to_string().unwrap_or_default();
    Reply {
        status,
        headers,
        text,
    }
}

struct Session {
    cookie: String,
    csrf: String,
}

impl Session {
    fn headers(&self) -> [(&str, &str); 2] {
        [("cookie", &self.cookie), ("x-sentinel-csrf", &self.csrf)]
    }
}

fn sign_in(d: &Deployment) -> Session {
    let reply = send(
        d,
        "POST",
        "/api/v1/login",
        Some(&json!({ "username": "root", "password": PASSWORD })),
        &[],
    );
    assert_eq!(reply.status, 200, "{}", reply.text);
    Session {
        cookie: reply
            .header("set-cookie")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned(),
        csrf: reply.json()["csrf"].as_str().unwrap().to_owned(),
    }
}

fn step_up(d: &Deployment, session: &Session) {
    let reply = send(
        d,
        "POST",
        "/api/v1/step-up",
        Some(&json!({ "method": "password", "code": PASSWORD })),
        &session.headers(),
    );
    assert_eq!(reply.status, 200, "{}", reply.text);
}

fn administrator(d: &Deployment) -> Session {
    let session = sign_in(d);
    step_up(d, &session);
    session
}

fn issue(d: &Deployment, session: &Session, body: Value) -> Reply {
    send(
        d,
        "POST",
        "/api/v1/admin/worker-enrollments",
        Some(&body),
        &session.headers(),
    )
}

fn audit_events(d: &Deployment, session: &Session) -> Vec<String> {
    let reply = send(
        d,
        "GET",
        "/api/v1/admin/audit?limit=100",
        None,
        &session.headers(),
    );
    assert_eq!(reply.status, 200, "{}", reply.text);
    reply.json()["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["event"].as_str().unwrap().to_owned())
        .collect()
}

fn negotiated() -> Negotiated {
    Negotiated {
        protocol: ProtocolVersion(1),
        capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
        arch: Arch::X86_64,
    }
}

#[test]
fn issuing_needs_a_fresh_step_up_and_the_secret_is_returned_once() {
    let d = deployment();
    let body = json!({
        "pool": d.pool.to_string(),
        "job_network": "egress",
        "cpu_millis": 4000,
        "memory_bytes": 8_589_934_592u64,
        "priority": 5,
    });
    assert_eq!(
        send(
            &d,
            "POST",
            "/api/v1/admin/worker-enrollments",
            Some(&body),
            &[]
        )
        .status,
        401
    );

    let session = sign_in(&d);
    cold::forget_proof(&d.store, &session.cookie);
    let refused = issue(&d, &session, body.clone());
    assert_eq!(refused.status, 403, "{}", refused.text);
    assert_eq!(refused.json()["details"]["step_up"], true);

    // A bearer token never steps up: only a browser session can issue a machine's way into the fleet.
    let granted = tokens::provision(
        &d.store,
        Grant::new(d.root, "ops", sentinel_core::auth::Permissions::ALL),
        UnixMillis::now(),
    )
    .unwrap();
    let bearer = format!("Bearer {}", sentinel_auth::token::format(&granted.secret));
    let by_token = send(
        &d,
        "POST",
        "/api/v1/admin/worker-enrollments",
        Some(&body),
        &[("authorization", &bearer)],
    );
    assert_eq!(by_token.status, 403, "{}", by_token.text);

    step_up(&d, &session);
    let issued = issue(&d, &session, body);
    assert_eq!(issued.status, 201, "{}", issued.text);
    assert_eq!(issued.header("cache-control"), Some("no-store"));
    let issued = issued.json();
    let secret = issued["secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("sntl_") && secret.len() == "sntl_".len() + 64);
    let command = issued["command"].as_str().unwrap();
    assert!(
        command.contains(&secret) && command.contains(&format!("{WEB}/api/v1/worker/install.sh"))
    );
    assert!(command.contains(issued["script"]["sha256"].as_str().unwrap()));
    // No distribution comes with Podman, and the command has to do on a new machine.
    assert!(
        command.contains("install --job-network egress --with-packages <<"),
        "{command}"
    );
    // The secret goes to standard input: it is on a line of its own and in no word of a command.
    assert!(command.lines().any(|line| line == secret));
    assert_eq!(issued["host"]["cpu_millis"], 4000);
    assert_eq!(issued["host"]["priority"], 5);
    assert_eq!(issued["host"]["disk_bytes"], Value::Null);
    let id = issued["id"].as_str().unwrap();

    // Nothing the controller serves afterwards repeats the secret.
    let state = send(
        &d,
        "GET",
        &format!("/api/v1/admin/worker-enrollments/{id}"),
        None,
        &session.headers(),
    );
    assert_eq!(state.status, 200, "{}", state.text);
    assert_eq!(state.json()["state"], "waiting");
    assert_eq!(state.json()["machine"], Value::Null);
    assert_eq!(state.json()["host"]["memory_bytes"], 8_589_934_592u64);
    let audit = send(
        &d,
        "GET",
        "/api/v1/admin/audit?limit=100",
        None,
        &session.headers(),
    );
    for served in [&state.text, &audit.text] {
        assert!(!served.contains(&secret[5..]));
    }
    assert!(audit_events(&d, &session).contains(&"worker-enrollment-issued".to_owned()));
}

#[test]
fn issuing_refuses_what_cannot_work_with_a_stated_reason() {
    let d = deployment();
    let session = administrator(&d);
    let pool = d.pool.to_string();
    for (body, status) in [
        (json!({ "pool": pool, "transport": "direct" }), 400),
        (json!({ "pool": pool, "lifetime_ms": 0 }), 400),
        (json!({ "pool": pool, "lifetime_ms": 90_000_000 }), 400),
        (json!({ "pool": pool, "cpu_millis": 0 }), 400),
        (json!({ "pool": pool, "priority": 101 }), 400),
        (json!({ "pool": pool, "name": "a; reboot" }), 400),
        (json!({ "pool": pool, "job_network": "all" }), 400),
        (json!({ "pool": "not-a-pool" }), 400),
        (json!({ "pool": PoolId::new().to_string() }), 404),
    ] {
        let reply = issue(&d, &session, body.clone());
        assert_eq!(reply.status, status, "{body}: {}", reply.text);
    }

    // A controller that cannot enroll says what its operator has to change, everywhere it is asked.
    let d = deployment_with(false);
    let session = administrator(&d);
    let refused = issue(&d, &session, json!({ "pool": d.pool.to_string() }));
    assert_eq!(refused.status, 409, "{}", refused.text);
    let problems = refused.json()["details"]["problems"].clone();
    let codes: Vec<&str> = problems
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["code"].as_str().unwrap())
        .collect();
    assert_eq!(codes, ["public_url", "releases"]);
    let shown = send(
        &d,
        "GET",
        "/api/v1/admin/worker-setup",
        None,
        &session.headers(),
    );
    assert_eq!(shown.json()["ready"], false);
    assert_eq!(shown.json()["problems"], problems);
    for path in ["/api/v1/worker/install.sh", "/api/v1/worker/release"] {
        assert_eq!(send(&d, "GET", path, None, &[]).status, 409, "{path}");
    }
}

/// The controller of the test above has no public URL and nothing to install. A worker on its own machine needs neither.
#[test]
fn an_enrollment_made_on_the_controllers_host_needs_only_a_link_to_dial() {
    let d = deployment_with(false);
    let pool = d.pool;
    let issued = d
        .store
        .writer()
        .write(move |tx| {
            workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, UnixMillis::now())
        })
        .unwrap();
    let secret = sentinel_auth::token::format(&issued.secret);
    let reply = post_redeem(&d, &redeem_body(&secret, WorkerId::new(), PRINT_A));
    assert_eq!(reply.status, 200, "{}", reply.text);
    let link = reply.json()["controller"].as_str().unwrap().to_owned();
    assert!(link.starts_with("127.0.0.1:"), "{link}");
}

/// The script and the archives are public: a machine has nothing but the pasted command when it asks for them.
#[test]
fn a_machine_downloads_the_installer_and_its_release_by_digest() {
    let d = deployment();
    let admin = administrator(&d);
    let shown = send(
        &d,
        "GET",
        "/api/v1/admin/worker-setup",
        None,
        &admin.headers(),
    )
    .json();
    assert_eq!(shown["ready"], true);
    assert_eq!(shown["address"], ADDRESS);
    assert_eq!(shown["archs"], json!(["x86_64", "aarch64"]));
    assert!(shown["addresses"].is_array());

    let script = send(&d, "GET", "/api/v1/worker/install.sh", None, &[]);
    assert_eq!(script.status, 200, "{}", script.text);
    assert_eq!(
        script.header("content-type"),
        Some("text/x-shellscript; charset=utf-8")
    );
    assert_eq!(script.header("x-content-type-options"), Some("nosniff"));
    assert!(script.text.starts_with("#!/bin/sh\n"));
    assert_eq!(
        shown["script"]["sha256"],
        sha256_hex(script.text.as_bytes())
    );
    // Whoever fetches the script must not learn how to make the link answer.
    assert!(!script.text.contains(&"dd".repeat(32)));

    let release = send(&d, "GET", "/api/v1/worker/release", None, &[]).json();
    assert_eq!(release["version"], env!("CARGO_PKG_VERSION"));
    let archive = &release["archives"][0];
    assert_eq!(archive["arch"], "x86_64");
    let digest = archive["sha256"].as_str().unwrap();
    assert_eq!(
        archive["url"],
        format!("{WEB}/api/v1/worker/releases/{digest}")
    );
    assert!(script.text.contains(digest));
    let path = format!("/api/v1/worker/releases/{digest}");
    let download = send(&d, "GET", &path, None, &[]);
    assert_eq!(download.status, 200);
    assert_eq!(sha256_hex(download.text.as_bytes()), digest);
    for unknown in [
        "ff".repeat(32),
        "SHA256SUMS".into(),
        "..%2Fmaster.key".into(),
    ] {
        let path = format!("/api/v1/worker/releases/{unknown}");
        assert_eq!(send(&d, "GET", &path, None, &[]).status, 404, "{unknown}");
    }

    // One address is held to a few archives; they are large.
    let from = [("x-forwarded-for", "198.51.100.9")];
    let codes: Vec<u16> = (0..12)
        .map(|_| send(&d, "GET", &path, None, &from).status)
        .collect();
    assert_eq!(&codes[..5], &[200; 5], "{codes:?}");
    assert_eq!(&codes[10..], &[429; 2], "{codes:?}");
}

#[test]
fn withdrawing_closes_an_unspent_enrollment() {
    let d = deployment();
    let session = administrator(&d);
    let issued = issue(&d, &session, json!({ "pool": d.pool.to_string() })).json();
    let (id, secret) = (
        issued["id"].as_str().unwrap().to_owned(),
        issued["secret"].as_str().unwrap().to_owned(),
    );
    let path = format!("/api/v1/admin/worker-enrollments/{id}");
    assert_eq!(send(&d, "DELETE", &path, None, &[]).status, 401);
    assert_eq!(
        send(&d, "DELETE", &path, None, &session.headers()).status,
        204
    );
    assert_eq!(
        send(&d, "DELETE", &path, None, &session.headers()).status,
        404
    );
    let state = send(&d, "GET", &path, None, &session.headers());
    assert_eq!(state.json()["state"], "withdrawn");
    let late = post_redeem(&d, &redeem_body(&secret, WorkerId::new(), PRINT_A));
    assert_eq!(late.status, 403, "{}", late.text);
    assert!(audit_events(&d, &session).contains(&"worker-enrollment-revoked".to_owned()));
    assert_eq!(
        send(
            &d,
            "GET",
            "/api/v1/admin/worker-enrollments/tok_00000000-0000-4000-8000-000000000000",
            None,
            &session.headers()
        )
        .status,
        404
    );
}

#[test]
fn issuing_is_rate_limited_per_administrator() {
    let d = deployment();
    let session = administrator(&d);
    let body = json!({ "pool": d.pool.to_string() });
    let statuses: Vec<u16> = (0..8)
        .map(|_| issue(&d, &session, body.clone()).status)
        .collect();
    assert_eq!(&statuses[..5], &[201; 5], "{statuses:?}");
    assert!(statuses[5..].iter().all(|s| *s == 429), "{statuses:?}");
    let limited = issue(&d, &session, body);
    assert_eq!(limited.json()["details"]["retry_after_ms"], 6_000);
}

fn enroll_worker(d: &Deployment, secret: &str) -> sentinel_core::WorkerId {
    let secret = sentinel_auth::token::parse(secret).expect("a well-formed secret");
    let worker = sentinel_core::WorkerId::new();
    d.store
        .writer()
        .write(move |tx| {
            workers::redeem(
                tx,
                &secret,
                Presentation {
                    worker,
                    fingerprint: sentinel_auth::secret::Secret::generate().digest(),
                    name: "builder-1",
                    negotiated: negotiated(),
                },
                UnixMillis::now(),
                workers::UNATTRIBUTED,
            )
            .map(|_| ())
        })
        .unwrap();
    d.store
        .writer()
        .write(move |tx| {
            sentinel_store::dispatch::report_capacity(
                tx,
                worker,
                sentinel_store::dispatch::Capacity {
                    cpu_millis: 16_000,
                    memory_bytes: 64 << 30,
                    disk_bytes: 64 << 30,
                },
            )
        })
        .unwrap();
    worker
}

#[test]
fn an_administrator_reads_and_replaces_a_workers_host_policy_and_requests_its_uninstall() {
    let d = deployment();
    let session = administrator(&d);
    let issued = issue(
        &d,
        &session,
        json!({ "pool": d.pool.to_string(), "cpu_millis": 4000, "priority": 5 }),
    );
    assert_eq!(issued.status, 201, "{}", issued.text);
    let worker = enroll_worker(&d, issued.json()["secret"].as_str().unwrap());
    let path = format!("/api/v1/admin/workers/{worker}/policy");

    // Approved, reported and effective are three different facts: the host claims 16 cores, the
    // controller approved 4, and 4 is what it offers.
    let shown = send(&d, "GET", &path, None, &session.headers());
    assert_eq!(shown.status, 200, "{}", shown.text);
    let body = shown.json();
    assert_eq!(body["approved"]["cpu_millis"], 4000);
    assert_eq!(body["approved"]["priority"], 5);
    assert_eq!(body["reported"]["cpu_millis"], 16_000);
    assert_eq!(body["effective"]["cpu_millis"], 4000);
    assert_eq!(body["effective"]["memory_bytes"], 64u64 << 30);
    assert_eq!(
        body["usual_job"]["cpu_millis"], 2000,
        "a job that names none"
    );
    // Nothing is running, so nothing is reserved and the host is within its cap.
    assert_eq!(body["reserved"]["cpu_millis"], 0);
    assert_eq!(body["over_cap"]["over"], false);
    assert_eq!(body["over_cap"]["cpu_millis"], 0);

    // The placement order is readable by platform administrators only.
    let order = send(
        &d,
        "GET",
        "/api/v1/admin/placement",
        None,
        &session.headers(),
    );
    assert_eq!(order.status, 200, "{}", order.text);
    assert_eq!(order.json()["order"], "fastest");
    assert_eq!(order.json()["workers"], json!([]));
    assert_eq!(
        send(&d, "GET", "/api/v1/admin/placement", None, &[]).status,
        401
    );

    // Replacing the policy needs a fresh step-up and platform administration.
    let unsure = sign_in(&d);
    cold::forget_proof(&d.store, &unsure.cookie);
    let refused = send(
        &d,
        "PUT",
        &path,
        Some(&json!({ "cpu_millis": 8000 })),
        &unsure.headers(),
    );
    assert_eq!(refused.status, 403, "{}", refused.text);
    assert_eq!(refused.json()["details"]["step_up"], true);
    assert_eq!(
        send(&d, "PUT", &path, Some(&json!({ "cpu_millis": 8000 })), &[]).status,
        401
    );
    assert_eq!(
        send(&d, "GET", &path, None, &unsure.headers()).json()["approved"]["cpu_millis"],
        4000,
        "a refused change changes nothing"
    );

    let replaced = send(
        &d,
        "PUT",
        &path,
        Some(&json!({ "cpu_millis": 8000, "memory_bytes": 1u64 << 30, "priority": -20 })),
        &session.headers(),
    );
    assert_eq!(replaced.status, 200, "{}", replaced.text);
    let body = replaced.json();
    assert_eq!(body["approved"]["cpu_millis"], 8000);
    assert_eq!(body["approved"]["disk_bytes"], Value::Null);
    assert_eq!(body["approved"]["priority"], -20);
    assert_eq!(
        body["effective"]["cpu_millis"], 8000,
        "a raise applies at once"
    );
    assert_eq!(
        body["effective"]["memory_bytes"],
        1u64 << 30,
        "a reduction too"
    );
    assert!(audit_events(&d, &session).contains(&"worker-policy-changed".to_owned()));

    for bad in [
        json!({ "priority": 101 }),
        json!({ "cpu_millis": 0 }),
        json!({ "cpu_millis": 1, "tenant_priority": 3 }),
    ] {
        let rejected = send(&d, "PUT", &path, Some(&bad), &session.headers());
        assert_eq!(rejected.status, 400, "{bad}: {}", rejected.text);
    }
    let unknown = format!(
        "/api/v1/admin/workers/{}/policy",
        sentinel_core::WorkerId::new()
    );
    assert_eq!(
        send(&d, "GET", &unknown, None, &session.headers()).status,
        404
    );
    assert_eq!(
        send(&d, "PUT", &unknown, Some(&json!({})), &session.headers()).status,
        404
    );

    // Whether others have root there: no unless somebody says so, and only a fresh proof changes it.
    let exposed = format!("/api/v1/admin/workers/{worker}/exposed");
    assert_eq!(body["exposed"], false);
    let yes = json!({ "exposed": true });
    assert_eq!(
        send(&d, "PUT", &exposed, Some(&yes), &unsure.headers()).status,
        403
    );
    let marked = send(&d, "PUT", &exposed, Some(&yes), &session.headers());
    assert_eq!(marked.status, 200, "{}", marked.text);
    assert_eq!(marked.json()["exposed"], true);
    assert_eq!(
        send(&d, "GET", &path, None, &session.headers()).json()["exposed"],
        true
    );
    assert_eq!(
        send(&d, "PUT", &exposed, Some(&json!({})), &session.headers()).status,
        400
    );

    // An uninstall request is accepted and audited; the controller settles it once the work has drained.
    let uninstall = format!("/api/v1/admin/workers/{worker}/uninstall");
    assert_eq!(
        send(&d, "POST", &uninstall, None, &session.headers()).status,
        400,
        "a proof of some minutes ago is not enough"
    );
    let proof = json!({ "proof": { "confirm": "builder-1", "password": PASSWORD } });
    let accepted = send(&d, "POST", &uninstall, Some(&proof), &session.headers());
    assert_eq!(accepted.status, 202, "{}", accepted.text);
    assert_eq!(accepted.json()["uninstall"], "requested");
    assert!(audit_events(&d, &session).contains(&"worker-uninstall-requested".to_owned()));
    assert_eq!(
        send(
            &d,
            "POST",
            &format!(
                "/api/v1/admin/workers/{}/uninstall",
                sentinel_core::WorkerId::new()
            ),
            None,
            &session.headers()
        )
        .status,
        404
    );
}

/// A member of an organization of their own with a token holding `permissions`.
fn organization_member(
    d: &Deployment,
    slug: &'static str,
    role: sentinel_core::auth::Role,
    permissions: Permissions,
) -> String {
    let (root, tenant, user) = (d.root, TenantId::new(), UserId::new());
    let now = UnixMillis::now();
    d.store
        .writer()
        .write(move |tx| {
            let admin = Principal::new(root, Permissions::ALL, None, None);
            auth::create_namespace(
                tx,
                admin,
                tenant,
                Namespace::parse(slug).unwrap(),
                NamespaceKind::Organization,
                now,
            )?;
            provisioning::insert_human(tx, user, slug, false, now)?;
            auth::set_membership(tx, admin, tenant, user, role)
        })
        .unwrap();
    let granted = tokens::provision(&d.store, Grant::new(user, slug, permissions), now).unwrap();
    format!("Bearer {}", sentinel_auth::token::format(&granted.secret))
}

/// A tenant administrator with the strongest token the store allows it. The store refuses a
/// platform-scoped token for anyone but a super administrator, so the strongest credential a tenant
/// administrator can hold is every other permission.
fn tenant_administrator(d: &Deployment) -> String {
    organization_member(
        d,
        "acme",
        sentinel_core::auth::Role::TenantAdmin,
        Permissions::REPOSITORY.union(Permissions::TENANT_ADMIN),
    )
}

#[test]
fn only_a_platform_administrator_reaches_any_enrollment_or_host_route() {
    let d = deployment();
    let admin = administrator(&d);
    let issued = issue(&d, &admin, json!({ "pool": d.pool.to_string() }));
    assert_eq!(issued.status, 201, "{}", issued.text);
    let issued = issued.json();
    let id = issued["id"].as_str().unwrap().to_owned();
    let worker = {
        let direct = issue(&d, &admin, json!({ "pool": d.pool.to_string() }));
        enroll_worker(&d, direct.json()["secret"].as_str().unwrap())
    };
    let tenant = tenant_administrator(&d);
    let bearer = [("authorization", tenant.as_str())];

    let routes = [
        ("POST", "/api/v1/admin/worker-enrollments".to_owned()),
        ("GET", "/api/v1/admin/worker-enrollments".to_owned()),
        ("GET", format!("/api/v1/admin/worker-enrollments/{id}")),
        ("DELETE", format!("/api/v1/admin/worker-enrollments/{id}")),
        ("GET", "/api/v1/admin/workers".to_owned()),
        ("GET", format!("/api/v1/admin/workers/{worker}/policy")),
        ("PUT", format!("/api/v1/admin/workers/{worker}/policy")),
        ("POST", format!("/api/v1/admin/workers/{worker}/uninstall")),
        ("GET", "/api/v1/admin/placement".to_owned()),
        ("GET", "/api/v1/admin/worker-setup".to_owned()),
    ];
    let body = json!({ "pool": d.pool.to_string() });
    for (method, path) in &routes {
        let anonymous = send(&d, method, path, Some(&body), &[]);
        assert_eq!(anonymous.status, 401, "{method} {path}: {}", anonymous.text);
        let refused = send(&d, method, path, Some(&body), &bearer);
        assert!(
            matches!(refused.status, 403 | 404),
            "{method} {path} reached a tenant administrator: {} {}",
            refused.status,
            refused.text
        );
        assert!(!refused.text.contains(&id));
    }

    // Nothing the refused calls attempted took effect.
    let after = send(
        &d,
        "GET",
        &format!("/api/v1/admin/worker-enrollments/{id}"),
        None,
        &admin.headers(),
    );
    assert_eq!(after.json()["state"], "waiting");
    let events = audit_events(&d, &admin);
    for forbidden in [
        "worker-enrollment-revoked",
        "worker-uninstall-requested",
        "worker-policy-changed",
    ] {
        assert!(!events.contains(&forbidden.to_owned()), "{forbidden}");
    }
}

#[test]
fn listings_show_terms_and_host_policy_and_never_a_secret() {
    let d = deployment();
    let admin = administrator(&d);
    let first = issue(
        &d,
        &admin,
        json!({ "pool": d.pool.to_string(), "cpu_millis": 2000, "priority": 3 }),
    )
    .json();
    let second = issue(
        &d,
        &admin,
        json!({ "pool": d.pool.to_string(), "memory_bytes": 4_294_967_296u64 }),
    )
    .json();
    let (secret_a, secret_b) = (
        first["secret"].as_str().unwrap().to_owned(),
        second["secret"].as_str().unwrap().to_owned(),
    );
    let other = PoolId::new();
    d.store
        .writer()
        .write(move |tx| {
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                other,
                "elsewhere",
                PoolKind::Shared,
                UnixMillis::now(),
            )
        })
        .unwrap();
    let third = issue(&d, &admin, json!({ "pool": other.to_string() }));
    assert_eq!(third.status, 201, "{}", third.text);

    let all = send(
        &d,
        "GET",
        "/api/v1/admin/worker-enrollments",
        None,
        &admin.headers(),
    );
    assert_eq!(all.status, 200, "{}", all.text);
    assert_eq!(all.json()["enrollments"].as_array().unwrap().len(), 3);
    let narrowed = send(
        &d,
        "GET",
        &format!("/api/v1/admin/worker-enrollments?pool={}", d.pool),
        None,
        &admin.headers(),
    );
    let listed = narrowed.json();
    let rows = listed["enrollments"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r["pool"] == d.pool.to_string()));
    assert!(rows.iter().all(|r| r["state"] == "waiting"));
    let limited = rows.iter().find(|r| r["id"] == first["id"]).unwrap();
    assert_eq!(limited["host"]["cpu_millis"], 2000);
    assert_eq!(limited["host"]["priority"], 3);
    for served in [&all.text, &narrowed.text] {
        assert!(!served.contains(&secret_a[5..]) && !served.contains(&secret_b[5..]));
    }

    // Paging: one at a time, newest first, with a cursor.
    let page = send(
        &d,
        "GET",
        "/api/v1/admin/worker-enrollments?limit=1",
        None,
        &admin.headers(),
    )
    .json();
    assert_eq!(page["enrollments"].as_array().unwrap().len(), 1);
    assert!(page["next_before"].is_i64() || page["next_before"].is_u64());
    for bad in ["pool=not-an-id", "before=-1", "before=x"] {
        let rejected = send(
            &d,
            "GET",
            &format!("/api/v1/admin/worker-enrollments?{bad}"),
            None,
            &admin.headers(),
        );
        assert_eq!(rejected.status, 400, "{bad}: {}", rejected.text);
    }

    // A redeemed enrollment is listed as such, and its worker is listed with its host policy.
    let worker = enroll_worker(&d, &secret_a);
    let states: Vec<String> = send(
        &d,
        "GET",
        "/api/v1/admin/worker-enrollments",
        None,
        &admin.headers(),
    )
    .json()["enrollments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["state"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(states.iter().filter(|s| *s == "enrolled").count(), 1);

    let hosts = send(&d, "GET", "/api/v1/admin/workers", None, &admin.headers());
    assert_eq!(hosts.status, 200, "{}", hosts.text);
    let hosts = hosts.json();
    let listed = hosts["workers"].as_array().unwrap();
    assert_eq!(listed.len(), 1);
    let host = &listed[0];
    assert_eq!(host["id"], worker.to_string());
    assert_eq!(host["pool"], d.pool.to_string());
    assert_eq!(host["connected"], false);
    assert_eq!(host["ready"], false);
    assert_eq!(host["outdated"], false, "it has not said what it runs");
    assert_eq!(host["uninstall_requested_ms"], Value::Null);
    assert_eq!(host["host"]["approved"]["cpu_millis"], 2000);
    assert_eq!(host["host"]["approved"]["priority"], 3);
    assert_eq!(host["host"]["reported"]["cpu_millis"], 16_000);
    assert_eq!(host["host"]["effective"]["cpu_millis"], 2000);
    let text = hosts.to_string();
    assert!(!text.contains(&secret_a[5..]));
    assert!(!text.contains("fingerprint"));
    let elsewhere = send(
        &d,
        "GET",
        &format!("/api/v1/admin/workers?pool={other}"),
        None,
        &admin.headers(),
    );
    assert_eq!(elsewhere.json()["workers"], json!([]));

    // An uninstall request is visible on the listing.
    let uninstall = send(
        &d,
        "POST",
        &format!("/api/v1/admin/workers/{worker}/uninstall"),
        Some(&json!({ "proof": { "confirm": "builder-1", "password": PASSWORD } })),
        &admin.headers(),
    );
    assert_eq!(uninstall.status, 202, "{}", uninstall.text);
    let marked = send(&d, "GET", "/api/v1/admin/workers", None, &admin.headers()).json();
    // The deployment runs a real link controller, whose uninstall pass revokes a worker that holds no work
    // as soon as it ticks, and the listing shows live workers only: either the request is visible or it
    // has already settled and the worker is gone.
    match marked["workers"].as_array().and_then(|hosts| hosts.first()) {
        Some(host) => assert!(host["uninstall_requested_ms"].is_number(), "{marked}"),
        None => assert_eq!(marked["workers"], json!([]), "{marked}"),
    }
}

fn redeem_body(secret: &str, worker: WorkerId, fingerprint: &str) -> Value {
    json!({
        "secret": secret,
        "worker": worker.to_string(),
        "name": "build-1",
        "fingerprint": fingerprint,
        "arch": "x86_64",
    })
}

fn inspect(d: &Deployment, secret: &str) -> Reply {
    send(
        d,
        "POST",
        "/api/v1/worker-enrollments/inspect",
        Some(&json!({ "secret": secret })),
        &[],
    )
}

fn issue_secret(d: &Deployment, admin: &Session) -> (String, String) {
    let issued = issue(
        d,
        admin,
        json!({ "pool": d.pool.to_string(), "cpu_millis": 2000, "priority": 3 }),
    );
    assert_eq!(issued.status, 201, "{}", issued.text);
    let body = issued.json();
    (
        body["secret"].as_str().unwrap().to_owned(),
        body["id"].as_str().unwrap().to_owned(),
    )
}

fn post_redeem(d: &Deployment, body: &Value) -> Reply {
    send(
        d,
        "POST",
        "/api/v1/worker-enrollments/redeem",
        Some(body),
        &[],
    )
}

fn enrollment_state(d: &Deployment, admin: &Session, id: &str) -> String {
    let shown = send(
        d,
        "GET",
        &format!("/api/v1/admin/worker-enrollments/{id}"),
        None,
        &admin.headers(),
    );
    shown.json()["state"].as_str().unwrap().to_owned()
}

const PRINT_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const PRINT_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";

#[test]
fn a_machine_inspects_for_free_then_redeems_and_is_followed_until_it_connects() {
    let d = deployment();
    let admin = administrator(&d);
    let (secret, id) = issue_secret(&d, &admin);

    // Asking what the secret is for tells the machine where to dial, spends nothing, and shows on the page.
    for _ in 0..2 {
        let asked = inspect(&d, &secret);
        assert_eq!(asked.status, 200, "{}", asked.text);
        assert_eq!(asked.header("cache-control"), Some("no-store"));
        assert_eq!(asked.json()["controller"], ADDRESS);
        assert_eq!(asked.json()["controller_fingerprint"], "dd".repeat(32));
        assert_eq!(asked.json()["private"], false);
    }
    assert_eq!(enrollment_state(&d, &admin, &id), "installing");

    let identity = Identity::generate("w").unwrap();
    let print: String = identity
        .fingerprint()
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let worker = WorkerId::new();
    let reply = post_redeem(&d, &redeem_body(&secret, worker, &print));
    assert_eq!(reply.status, 200, "{}", reply.text);
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    let body = reply.json();
    assert_eq!(body["worker"], worker.to_string());
    assert_eq!(body["name"], "build-1");
    assert_eq!(body["pool"], "builders");
    assert_eq!(body["controller"], ADDRESS);
    assert_eq!(body["controller_fingerprint"], "dd".repeat(32));
    assert_eq!(body["host"]["cpu_millis"], 2000);
    assert!(!reply.text.contains(&secret[5..]));
    assert_eq!(enrollment_state(&d, &admin, &id), "enrolled");
    // Spent: there is nothing left to inspect.
    assert_eq!(inspect(&d, &secret).status, 403);

    // The same machine repeating the call (its answer was lost) gets the same answer and no second worker.
    let again = post_redeem(&d, &redeem_body(&secret, worker, &print));
    assert_eq!(again.status, 200, "{}", again.text);
    assert_eq!(again.json()["worker"], worker.to_string());

    let mut link = sentinel_link::session::connect(
        &d.controller.local_addr().into(),
        &Default::default(),
        &sentinel_link::tls::client(identity, d.controller.fingerprint()).unwrap(),
        worker,
        sentinel_protocol::negotiate::Hello {
            protocol_min: ProtocolVersion(1),
            protocol_max: sentinel_protocol::negotiate::SUPPORTED_MAX,
            capabilities: Capabilities::REQUIRED
                .union(Capabilities::OS_LINUX)
                .union(Capabilities::ISOLATION_CONTAINER),
            arch: Arch::X86_64,
            software: "sentinel 0.0.1".into(),
        },
        sentinel_link::session::Capacity {
            cpu_millis: 8_000,
            memory_bytes: 16 << 30,
        },
    )
    .unwrap();
    for _ in 0..200 {
        if enrollment_state(&d, &admin, &id) == "connected" {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let shown = send(
        &d,
        "GET",
        &format!("/api/v1/admin/worker-enrollments/{id}"),
        None,
        &admin.headers(),
    )
    .json();
    assert_eq!(shown["state"], "connected");
    let machine = &shown["machine"];
    assert_eq!(machine["id"], worker.to_string());
    assert_eq!(machine["name"], "build-1");
    assert_eq!(machine["source"], "127.0.0.1");
    assert_eq!(machine["ready"], true);
    assert_eq!(machine["isolation"], json!(["container"]));
    assert_eq!(machine["outdated"], true);
    assert_eq!(machine["missing_images"], json!([]));

    let engine = "registry.example/engine@sha256:1";
    let mut profile = sentinel_protocol::negotiate::Profile::default();
    profile.availability.missing_images = vec![engine.into()];
    link.send_profile(&profile).unwrap();
    let missing = || {
        let hosts = send(&d, "GET", "/api/v1/admin/workers", None, &admin.headers());
        hosts.json()["workers"][0]["missing_images"].clone()
    };
    for _ in 0..200 {
        if missing() != json!([]) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(missing(), json!([engine]));
    drop(link);
}

#[test]
fn every_way_a_secret_can_fail_is_one_answer_that_names_no_case() {
    let d = deployment();
    let admin = administrator(&d);
    let (spent, _) = issue_secret(&d, &admin);
    let first = post_redeem(&d, &redeem_body(&spent, WorkerId::new(), PRINT_A));
    assert_eq!(first.status, 200);
    let (withdrawn, id) = issue_secret(&d, &admin);
    let gone = send(
        &d,
        "DELETE",
        &format!("/api/v1/admin/worker-enrollments/{id}"),
        None,
        &admin.headers(),
    );
    assert_eq!(gone.status, 204);

    // Spent (by another machine), withdrawn and never issued: indistinguishable.
    let wrong = format!("sntl_{}", "ab".repeat(32));
    let answers: Vec<Reply> = [spent.as_str(), withdrawn.as_str(), wrong.as_str()]
        .into_iter()
        .map(|secret| post_redeem(&d, &redeem_body(secret, WorkerId::new(), PRINT_B)))
        .collect();
    for answer in &answers {
        assert_eq!(answer.status, 403, "{}", answer.text);
    }
    let messages: Vec<String> = answers
        .iter()
        .map(|a| a.json()["message"].as_str().unwrap().to_owned())
        .collect();
    assert!(
        messages.windows(2).all(|pair| pair[0] == pair[1]),
        "{messages:?}"
    );
    for secret in [&spent, &withdrawn, &wrong] {
        let answer = inspect(&d, secret);
        assert_eq!(answer.status, 403, "{}", answer.text);
        assert_eq!(answer.json()["message"], messages[0]);
    }
}

#[test]
fn a_taken_identity_is_a_conflict_that_leaves_the_secret_for_the_real_machine() {
    let d = deployment();
    let admin = administrator(&d);
    let (first, _) = issue_secret(&d, &admin);
    assert_eq!(
        post_redeem(&d, &redeem_body(&first, WorkerId::new(), PRINT_A)).status,
        200
    );
    let (second, id) = issue_secret(&d, &admin);
    let clash = post_redeem(&d, &redeem_body(&second, WorkerId::new(), PRINT_A));
    assert_eq!(clash.status, 409, "{}", clash.text);
    assert_eq!(enrollment_state(&d, &admin, &id), "waiting");
    let real = post_redeem(&d, &redeem_body(&second, WorkerId::new(), PRINT_B));
    assert_eq!(real.status, 200, "{}", real.text);
}

#[test]
fn redemption_takes_no_browser_or_oversized_requests() {
    let d = deployment();
    let valid = redeem_body(
        &format!("sntl_{}", "cd".repeat(32)),
        WorkerId::new(),
        PRINT_A,
    );
    let browser = send(
        &d,
        "POST",
        "/api/v1/worker-enrollments/redeem",
        Some(&valid),
        &[("origin", "https://evil.example")],
    );
    assert_eq!(browser.status, 403, "{}", browser.text);
    let huge = json!({ "secret": "x".repeat(4096) });
    let oversized = post_redeem(&d, &huge);
    assert_eq!(oversized.status, 413, "{}", oversized.text);
    // A secret in the URL is never read: the body is the only place for it.
    let in_url = send(
        &d,
        "POST",
        &format!(
            "/api/v1/worker-enrollments/redeem?secret=sntl_{}",
            "ab".repeat(32)
        ),
        Some(&json!({ "worker": WorkerId::new().to_string() })),
        &[],
    );
    assert_eq!(in_url.status, 400, "{}", in_url.text);
}

#[test]
fn guessing_is_rate_limited_per_address_and_the_audit_trail_stays_small() {
    let d = deployment();
    let admin = administrator(&d);
    let mut statuses = Vec::new();
    // Each request is a new connection from the trusted loopback proxy, so the client address is the forwarded
    // one; without it every connection would be keyed alone.
    for _ in 0..8 {
        let secret = format!("sntl_{}", "ef".repeat(32));
        let body = redeem_body(&secret, WorkerId::new(), PRINT_A);
        statuses.push(
            send(
                &d,
                "POST",
                "/api/v1/worker-enrollments/redeem",
                Some(&body),
                &[("x-forwarded-for", "198.51.100.7")],
            )
            .status,
        );
    }
    assert!(statuses.iter().take(5).all(|s| *s == 403), "{statuses:?}");
    assert!(statuses.iter().skip(5).all(|s| *s == 429), "{statuses:?}");
    let refused = audit_events(&d, &admin)
        .iter()
        .filter(|e| *e == "worker-enrollment-refused")
        .count();
    assert_eq!(refused, 5);

    // Who guesses does not lock out a machine with a good secret behind the same address.
    let (secret, _) = issue_secret(&d, &admin);
    for path in ["inspect", "redeem"] {
        let body = match path {
            "inspect" => json!({ "secret": secret }),
            _ => redeem_body(&secret, WorkerId::new(), PRINT_A),
        };
        let reply = send(
            &d,
            "POST",
            &format!("/api/v1/worker-enrollments/{path}"),
            Some(&body),
            &[("x-forwarded-for", "198.51.100.7")],
        );
        assert_eq!(reply.status, 200, "{path}: {}", reply.text);
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn no_credential_outlives_the_issuing_response() {
    let d = deployment();
    let admin = administrator(&d);
    let issued = issue(&d, &admin, json!({ "pool": d.pool.to_string() }));
    assert_eq!(issued.status, 201, "{}", issued.text);
    let issued = issued.json();
    let (id, secret) = (
        issued["id"].as_str().unwrap().to_owned(),
        issued["secret"].as_str().unwrap().to_owned(),
    );
    let canaries = [&secret[5..]];

    // Every read an administrator has, before the machine redeems.
    let reads = [
        "/api/v1/admin/worker-enrollments".to_owned(),
        format!("/api/v1/admin/worker-enrollments/{id}"),
        "/api/v1/admin/worker-setup".to_owned(),
        "/api/v1/worker/install.sh".to_owned(),
        "/api/v1/admin/workers".to_owned(),
        "/api/v1/admin/placement".to_owned(),
        "/api/v1/admin/pools".to_owned(),
        "/api/v1/admin/audit?limit=100".to_owned(),
    ];
    let mut served = Vec::new();
    for path in &reads {
        let reply = send(&d, "GET", path, None, &admin.headers());
        assert_eq!(reply.status, 200, "{path}: {}", reply.text);
        served.push(format!("{path}\n{:?}\n{}", reply.headers, reply.text));
    }

    // The machine redeems: its answer never repeats the secret.
    let reply = post_redeem(&d, &redeem_body(&secret, WorkerId::new(), PRINT_A));
    assert_eq!(reply.status, 200, "{}", reply.text);
    assert!(!reply.text.contains(&secret[5..]));
    // Another enrollment is withdrawn, and one more issued and redeemed.
    let (direct_secret, direct_id) = issue_secret(&d, &admin);
    let (_, withdrawn) = issue_secret(&d, &admin);
    let gone = send(
        &d,
        "DELETE",
        &format!("/api/v1/admin/worker-enrollments/{withdrawn}"),
        None,
        &admin.headers(),
    );
    assert_eq!(gone.status, 204);
    let direct = post_redeem(&d, &redeem_body(&direct_secret, WorkerId::new(), PRINT_B));
    assert_eq!(direct.status, 200, "{}", direct.text);
    assert!(!direct.text.contains(&direct_secret[5..]));

    // And every read again, after.
    for path in &reads {
        let reply = send(&d, "GET", path, None, &admin.headers());
        served.push(format!("{path}\n{:?}\n{}", reply.headers, reply.text));
    }
    served.push(
        send(
            &d,
            "GET",
            &format!("/api/v1/admin/worker-enrollments/{direct_id}"),
            None,
            &admin.headers(),
        )
        .text,
    );
    let served = served.join("\n");
    for canary in canaries {
        assert!(!served.contains(canary), "{canary} in an answer");
    }

    // Only the digest of the secret is stored.
    let mut files = 0;
    for entry in std::fs::read_dir(d._dir.path()).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !name.starts_with("metadata.sqlite") {
            continue;
        }
        files += 1;
        let bytes = std::fs::read(&path).unwrap();
        for canary in canaries.iter().chain(&[&direct_secret[5..]]) {
            assert!(
                !bytes.windows(canary.len()).any(|w| w == canary.as_bytes()),
                "{canary} in {name}"
            );
        }
    }
    assert!(files >= 1);
}

#[test]
fn a_member_and_a_tenant_administrator_are_refused_the_policy_routes_and_a_platform_administrator_is_not()
 {
    let d = deployment();
    let admin = administrator(&d);
    let issued = issue(
        &d,
        &admin,
        json!({ "pool": d.pool.to_string(), "cpu_millis": 4000, "priority": 5 }),
    );
    assert_eq!(issued.status, 201, "{}", issued.text);
    let worker = enroll_worker(&d, issued.json()["secret"].as_str().unwrap());
    let path = format!("/api/v1/admin/workers/{worker}/policy");

    let member = organization_member(
        &d,
        "team",
        sentinel_core::auth::Role::Operator,
        Permissions::REPOSITORY,
    );
    let tenant = tenant_administrator(&d);
    let replacement = json!({ "cpu_millis": 100, "priority": 100 });
    for (who, credential) in [("member", member), ("tenant administrator", tenant)] {
        let bearer = [("authorization", credential.as_str())];
        for (method, route, body) in [
            ("GET", path.as_str(), None),
            ("PUT", path.as_str(), Some(&replacement)),
            ("GET", "/api/v1/admin/placement", None),
        ] {
            let refused = send(&d, method, route, body, &bearer);
            assert_eq!(
                refused.status, 403,
                "{who} {method} {route}: {}",
                refused.text
            );
        }
    }

    let unchanged = send(&d, "GET", &path, None, &admin.headers());
    assert_eq!(unchanged.status, 200, "{}", unchanged.text);
    assert_eq!(unchanged.json()["approved"]["cpu_millis"], 4000);
    assert_eq!(unchanged.json()["approved"]["priority"], 5);
    assert!(
        !audit_events(&d, &admin).contains(&"worker-policy-changed".to_owned()),
        "a refused change is not audited as a change"
    );

    let allowed = send(&d, "PUT", &path, Some(&replacement), &admin.headers());
    assert_eq!(allowed.status, 200, "{}", allowed.text);
    assert_eq!(allowed.json()["approved"]["priority"], 100);
    assert_eq!(
        send(&d, "GET", "/api/v1/admin/placement", None, &admin.headers()).status,
        200
    );
}

/// A two-core, two-gibibyte job accepted by `worker` through the store's own placement, so the host
/// really holds the reservation.
fn run_job_on(d: &Deployment, pool: PoolId, worker: WorkerId) {
    use sentinel_core::RepoId;
    let (tenant, repo, run, root) = (
        TenantId::new(),
        RepoId::new(),
        sentinel_core::RunId::new(),
        d.root,
    );
    let now = UnixMillis::now();
    let spec = sentinel_pipeline::RunSpec::new(
        sentinel_pipeline::PinnedSource::new(
            "https://github.com/o/r.git",
            "0123456789abcdef0123456789abcdef01234567",
            Some("main"),
        )
        .unwrap(),
        sentinel_pipeline::compile_str(
            "schema: 1\non: [push]\njobs:\n  build:\n    image: alpine:3\n    resources: { cpu: 2, memory: 2GiB }\n    steps: [{ id: s, run: 'true' }]\n",
        )
        .unwrap(),
    )
    .unwrap();
    d.store
        .writer()
        .write(move |tx| {
            auth::create_namespace(
                tx,
                Principal::new(root, Permissions::ALL, None, None),
                tenant,
                Namespace::parse("owner").unwrap(),
                NamespaceKind::Organization,
                now,
            )?;
            sentinel_store::jobs::insert_repo(tx, tenant, repo, "app", now)?;
            tenancy::grant_pool(tx, Authority::HostLocal, pool, tenant, now)?;
            for job in sentinel_store::runs::create_run(tx, tenant, repo, run, &spec, now)? {
                sentinel_store::runs::resolve_image(
                    tx,
                    tenant,
                    job,
                    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "linux/amd64",
                )?;
            }
            Ok(())
        })
        .unwrap();
    let offer = d
        .store
        .writer()
        .write(move |tx| {
            use sentinel_store::dispatch;
            let offer = dispatch::place(tx, worker, pool, dispatch::DEFAULT_LEASE_MS, now)?;
            if let Some(offer) = &offer {
                dispatch::acknowledge(tx, worker, offer.attempt, offer.fence, now)?;
            }
            Ok(offer)
        })
        .unwrap()
        .expect("the job was placed on the worker");
    hold::hold(&d.store, worker, offer.attempt);
}

#[test]
fn a_reduction_under_running_work_shows_the_over_cap_state_and_a_raise_never_passes_the_report() {
    let d = deployment();
    let admin = administrator(&d);
    let issued = issue(&d, &admin, json!({ "pool": d.pool.to_string() }));
    assert_eq!(issued.status, 201, "{}", issued.text);
    let worker = enroll_worker(&d, issued.json()["secret"].as_str().unwrap());
    run_job_on(&d, d.pool, worker);
    let path = format!("/api/v1/admin/workers/{worker}/policy");

    let before = send(&d, "GET", &path, None, &admin.headers()).json();
    assert_eq!(before["reserved"]["cpu_millis"], 2000);
    assert_eq!(before["reserved"]["memory_bytes"], 2u64 << 30);
    assert_eq!(before["over_cap"]["over"], false);

    // Half the CPU and memory the accepted job holds: the answer to the change itself says so.
    let reduced = send(
        &d,
        "PUT",
        &path,
        Some(&json!({ "cpu_millis": 1000, "memory_bytes": 1u64 << 30 })),
        &admin.headers(),
    );
    assert_eq!(reduced.status, 200, "{}", reduced.text);
    let body = reduced.json();
    assert_eq!(body["effective"]["cpu_millis"], 1000);
    assert_eq!(body["effective"]["memory_bytes"], 1u64 << 30);
    assert_eq!(
        body["reserved"]["cpu_millis"], 2000,
        "running work is untouched"
    );
    assert_eq!(body["over_cap"]["over"], true);
    assert_eq!(body["over_cap"]["cpu_millis"], 1000);
    assert_eq!(body["over_cap"]["memory_bytes"], 1u64 << 30);
    assert_eq!(
        body["over_cap"]["disk_bytes"], 0,
        "a size the controller does not enforce is never over"
    );
    assert_eq!(
        send(&d, "GET", &path, None, &admin.headers()).json(),
        body,
        "a later read shows the same state"
    );

    // A ceiling above what the host reported (16 cores, 64 GiB) offers the report, not the ceiling.
    let raised = send(
        &d,
        "PUT",
        &path,
        Some(&json!({ "cpu_millis": 64_000, "memory_bytes": 1u64 << 40 })),
        &admin.headers(),
    );
    assert_eq!(raised.status, 200, "{}", raised.text);
    let body = raised.json();
    assert_eq!(body["approved"]["cpu_millis"], 64_000);
    assert_eq!(body["reported"]["cpu_millis"], 16_000);
    assert_eq!(body["effective"]["cpu_millis"], 16_000);
    assert_eq!(body["effective"]["memory_bytes"], 64u64 << 30);
    assert_eq!(body["over_cap"]["over"], false);

    // Removing the ceilings is also capped by the report.
    let removed = send(&d, "PUT", &path, Some(&json!({})), &admin.headers());
    assert_eq!(removed.status, 200, "{}", removed.text);
    assert_eq!(removed.json()["approved"]["cpu_millis"], Value::Null);
    assert_eq!(removed.json()["effective"]["cpu_millis"], 16_000);
}

#[test]
fn an_unknown_or_revoked_worker_is_not_found_and_a_malformed_identifier_is_invalid() {
    let d = deployment();
    let admin = administrator(&d);
    let issued = issue(&d, &admin, json!({ "pool": d.pool.to_string() }));
    let worker = enroll_worker(&d, issued.json()["secret"].as_str().unwrap());
    d.store
        .writer()
        .write(move |tx| workers::revoke(tx, Authority::HostLocal, worker, UnixMillis::now()))
        .unwrap();
    let revoked = format!("/api/v1/admin/workers/{worker}/policy");
    let unknown = format!("/api/v1/admin/workers/{}/policy", WorkerId::new());
    for path in [&revoked, &unknown] {
        for (method, body) in [("GET", None), ("PUT", Some(json!({ "cpu_millis": 1000 })))] {
            let reply = send(&d, method, path, body.as_ref(), &admin.headers());
            assert_eq!(reply.status, 404, "{method} {path}: {}", reply.text);
            assert_eq!(reply.json()["code"], "not_found", "{}", reply.text);
        }
    }
    assert!(
        !audit_events(&d, &admin).contains(&"worker-policy-changed".to_owned()),
        "a refused change is not audited as a change"
    );
    let malformed = send(
        &d,
        "PUT",
        "/api/v1/admin/workers/not-a-worker/policy",
        Some(&json!({})),
        &admin.headers(),
    );
    assert_eq!(malformed.status, 400, "{}", malformed.text);
}
