#![cfg(target_os = "linux")]

//! The vertical slice under the isolation of the run: rootless containers, or Firecracker microVMs with
//! `SENTINEL_MICROVM_TESTS=1` (see `support/isolation.rs`).

#[path = "support/isolation.rs"]
mod isolation;

use std::{
    fs,
    path::Path,
    process::Command,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use sentinel_core::{
    AttemptId, PoolId, RepoId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions as P, Principal, Role},
};
use sentinel_link::{
    controller::Controller,
    identity::Identity,
    session::Capacity,
    worker::{self, Handle},
};
use sentinel_protocol::negotiate::{Arch, Capabilities, Hello, ProtocolVersion};
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind},
    local_auth,
    logs::LogStore,
    tenancy::{self, PoolKind},
    tokens::{self, Grant},
    workers,
};
use sentinel_worker::{
    executor::{Executor, Notice},
    workspace::Workspace,
};

const IMAGE: &str = "docker.io/library/busybox";
const DIGEST: &str = "sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";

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

fn eventually(what: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(120);
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(25));
    }
}

/// As [`eventually`], with a description of what was left when the wait gives up.
fn eventually_described(
    what: &str,
    mut predicate: impl FnMut() -> bool,
    describe: impl Fn() -> String,
) {
    let deadline = Instant::now() + Duration::from_secs(120);
    while !predicate() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}: {}",
            describe()
        );
        thread::sleep(Duration::from_millis(25));
    }
}

struct Api {
    base: String,
    token: String,
}

impl Api {
    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> (u16, serde_json::Value) {
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .timeout_global(Some(Duration::from_secs(60)))
                .build(),
        );
        let url = format!("{}{path}", self.base);
        let auth = format!("Bearer {}", self.token);
        let response = match method {
            "GET" => agent.get(&url).header("authorization", &auth).call(),
            _ => agent
                .post(&url)
                .header("authorization", &auth)
                .header("content-type", "application/json")
                .send(body.unwrap_or(serde_json::json!({})).to_string().as_bytes()),
        }
        .unwrap();
        let status = response.status().as_u16();
        let text = response.into_body().read_to_string().unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or(serde_json::Value::Null),
        )
    }
    fn dispatch(&self, pipeline: &str, repo: &Path, sha: &str) -> serde_json::Value {
        let (status, run) = self.call(
            "POST",
            "/api/v1/tenants/acme/repos/app/runs",
            Some(serde_json::json!({
                "pipeline": pipeline,
                "source": { "repo": repo.to_str().unwrap(), "sha": sha, "ref": "main" }
            })),
        );
        assert_eq!(status, 201, "{run}");
        run
    }
    fn run(&self, id: &str) -> serde_json::Value {
        let (status, view) = self.call("GET", &format!("/api/v1/runs/{id}"), None);
        assert_eq!(status, 200, "{view}");
        view
    }
    fn job(&self, run: &str, name: &str) -> serde_json::Value {
        let view = self.run(run);
        view["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|j| j["name"] == name)
            .cloned()
            .unwrap()
    }
    fn logs(&self, attempt: &str) -> serde_json::Value {
        let (status, page) = self.call(
            "GET",
            &format!("/api/v1/attempts/{attempt}/logs?limit=500"),
            None,
        );
        assert_eq!(status, 200, "{page}");
        page
    }
}

fn pipeline(name: &str, script: &str) -> String {
    format!(
        "schema: 1\non: [push]\njobs:\n  {name}:\n    image: {IMAGE}@{DIGEST}\n    resources: {{ cpu: 1, memory: 128MiB }}\n    steps:\n      - id: s\n        run: '{script}'\n"
    )
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn the_vertical_slice_survives_cancel_network_loss_and_controller_restart() {
    isolation::require();
    // A deployment refuses local manual sources; this test process opts in.
    sentinel_store::sources::permit_any_manual_source_for_tests();
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("origin");
    fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "--initial-branch=main"]);
    fs::write(repo.join("greeting.txt"), "hello\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "one"]);
    let sha = git(&repo, &["rev-parse", "HEAD"]);

    let store =
        Arc::new(Store::open(temp.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let logs = Arc::new(LogStore::open(temp.path().join("logs")).unwrap());
    let (tenant, repo_id, pool) = (TenantId::new(), RepoId::new(), PoolId::new());
    let root = local_auth::bootstrap(
        &store,
        "root",
        "Root",
        b"correct horse battery staple",
        UnixMillis::now(),
    )
    .unwrap();
    store
        .writer()
        .write(move |tx| {
            let principal = Principal::new(root, P::ALL, None, None);
            auth::create_namespace(
                tx,
                principal,
                tenant,
                Namespace::parse("acme").unwrap(),
                NamespaceKind::Organization,
                UnixMillis::now(),
            )?;
            auth::set_membership(tx, principal, tenant, root, Role::TenantAdmin)?;
            auth::create_repo(tx, principal, tenant, repo_id, "app", UnixMillis::now())?;
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                pool,
                "builders",
                PoolKind::Dedicated(tenant),
                UnixMillis::now(),
            )
        })
        .unwrap();
    let token =
        tokens::provision(&store, Grant::new(root, "slice", P::ALL), UnixMillis::now()).unwrap();
    let controller_identity = Identity::generate("controller").unwrap();
    let (c_cert, c_key) = (temp.path().join("c.crt"), temp.path().join("c.key"));
    controller_identity.save(&c_cert, &c_key).unwrap();
    let objects = Arc::new(sentinel_store::objects::Objects::open(temp.path()).unwrap());
    let mut controller = Some(
        Controller::start(
            Arc::clone(&store),
            Arc::clone(&logs),
            Arc::clone(&objects),
            controller_identity,
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap(),
    );
    let link_addr = controller.as_ref().unwrap().local_addr();
    let fingerprint = controller.as_ref().unwrap().fingerprint();
    let api_server = sentinel_api::Server::start(sentinel_api::Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        store: Arc::clone(&store),
        logs: Arc::clone(&logs),
        objects: Arc::clone(&objects),
        controller: controller.as_ref().unwrap().handle(),
        secret_key: None,
        sessions: local_auth::Policy::default(),
        intake: None,
        public_url: None,
        trusted_proxies: sentinel_api::TrustedProxy::loopback(),
    })
    .unwrap();
    let api = Api {
        base: format!("http://{}", api_server.local_addr()),
        token: sentinel_auth::token::format(&token.secret),
    };
    let enrollment = store
        .writer()
        .write(move |tx| {
            workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, UnixMillis::now())
        })
        .unwrap()
        .secret;

    let worker_dir = temp.path().join("worker");
    fs::create_dir(&worker_dir).unwrap();
    let notices = Arc::new(Mutex::new(Vec::<String>::new()));
    let log = Arc::clone(&notices);
    let worker_id = WorkerId::new();
    let executor = Executor::start(
        worker_dir.clone(),
        worker_id,
        move |notice: Notice| {
            log.lock().unwrap().push(format!("{notice:?}"));
        },
        true,
    )
    .unwrap();
    executor.set_cancel_grace(Duration::from_secs(2));
    isolation::apply(&executor);
    executor.set_prepare_hold(Duration::from_secs(3));
    let handle = Arc::new(Handle::new());
    let link_thread = {
        let (executor, handle) = (executor.clone(), Arc::clone(&handle));
        let config = worker::Config {
            controller: link_addr.into(),
            dialed: Default::default(),
            server: fingerprint,
            also_pinned: Vec::new(),
            worker: worker_id,
            hello: Hello {
                protocol_min: ProtocolVersion(1),
                protocol_max: sentinel_protocol::negotiate::SUPPORTED_MAX,
                capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                arch: Arch::X86_64,
                software: "test".into(),
            },
            capacity: Capacity {
                cpu_millis: 4_000,
                memory_bytes: 4 << 30,
            },
            profile: sentinel_protocol::negotiate::Profile {
                // Zero would offer no scratch disk, and every job declares some.
                disk_bytes: 64 << 30,
                ..sentinel_protocol::negotiate::Profile::default()
            },
            remote_cache: false,
        };
        let identity = Identity::generate("worker").unwrap();
        sentinel_link::testing::enroll(&store, &enrollment, config.worker, &identity).unwrap();
        thread::spawn(move || worker::run(config, identity, &executor, &handle, &|_| {}))
    };
    let connected = |controller: &Option<Controller>| {
        controller.as_ref().unwrap().connected() == vec![worker_id]
    };
    eventually("worker connected", || connected(&controller));

    let ok = api.dispatch(&pipeline("ok", "cat greeting.txt; echo done"), &repo, &sha);
    let bad = api.dispatch(&pipeline("bad", "echo boom >&2; exit 7"), &repo, &sha);
    let (ok_id, bad_id) = (
        ok["id"].as_str().unwrap().to_owned(),
        bad["id"].as_str().unwrap().to_owned(),
    );
    eventually("ok passed", || api.run(&ok_id)["state"] == "passed");
    eventually("bad failed", || api.run(&bad_id)["state"] == "failed");
    let ok_job = api.job(&ok_id, "ok");
    let ok_log = api.logs(ok_job["attempt"].as_str().unwrap());
    assert_eq!(ok_log["complete"], true);
    let text: String = ok_log["frames"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["text"].as_str().unwrap())
        .collect();
    assert_eq!(text, "hello\ndone\n");
    let bad_job = api.job(&bad_id, "bad");
    assert_eq!(bad_job["failure_class"], "command_failed");
    let bad_log = api.logs(bad_job["attempt"].as_str().unwrap());
    assert!(
        bad_log["frames"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["stream"] == "stderr" && f["text"] == "boom\n")
    );

    let artifact_pipeline = "schema: 1\non: [push]\njobs:\n  pack:\n    image: ".to_owned()
        + IMAGE
        + "@"
        + DIGEST
        + "\n    resources: { cpu: 1, memory: 128MiB }\n    steps:\n      - id: s\n        run: 'mkdir -p out && echo report > out/report.txt'\n    artifacts:\n      - { name: report, paths: ['out/**'], when: always, required: true }\n      - { name: coverage, paths: ['cov/**'], when: always }\n";
    let packed = api.dispatch(&artifact_pipeline, &repo, &sha);
    let packed_id = packed["id"].as_str().unwrap().to_owned();
    eventually("pack passed", || api.run(&packed_id)["state"] == "passed");
    let (status, list) = api.call("GET", &format!("/api/v1/runs/{packed_id}/artifacts"), None);
    assert_eq!(status, 200, "{list}");
    let rows = list["artifacts"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    let report = rows.iter().find(|r| r["name"] == "report").unwrap();
    assert_eq!(report["state"], "captured");
    assert_eq!(report["job_name"], "pack");
    let coverage = rows.iter().find(|r| r["name"] == "coverage").unwrap();
    assert_eq!(coverage["state"], "absent");
    let (status, detail) = api.call(
        "GET",
        &format!(
            "/api/v1/runs/{packed_id}/artifacts/{}",
            report["id"].as_str().unwrap()
        ),
        None,
    );
    assert_eq!(status, 200, "{detail}");
    let entries = detail["manifest"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["path"], "out/report.txt");
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build(),
    );
    let got = agent
        .get(&format!(
            "{}/api/v1/tenants/acme/objects/{}",
            api.base,
            entries[0]["digest"].as_str().unwrap()
        ))
        .header("authorization", &format!("Bearer {}", api.token))
        .call()
        .unwrap();
    assert_eq!(got.status().as_u16(), 200);
    assert_eq!(got.into_body().read_to_string().unwrap(), "report\n");

    let required_missing = "schema: 1\non: [push]\njobs:\n  must:\n    image: ".to_owned()
        + IMAGE
        + "@"
        + DIGEST
        + "\n    resources: { cpu: 1, memory: 128MiB }\n    steps:\n      - id: s\n        run: 'true'\n    artifacts:\n      - { name: needed, paths: ['nope/**'], when: always, required: true }\n";
    let must = api.dispatch(&required_missing, &repo, &sha);
    let must_id = must["id"].as_str().unwrap().to_owned();
    // The job did not make the file, which is no fault of the machine.
    eventually("must failed", || api.run(&must_id)["state"] == "failed");
    assert_eq!(
        api.job(&must_id, "must")["failure_class"],
        "artifact_missing"
    );
    let (status, list) = api.call("GET", &format!("/api/v1/runs/{must_id}/artifacts"), None);
    assert_eq!(status, 200, "{list}");
    assert!(
        list["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "needed" && r["state"] == "absent"),
        "{list}"
    );

    // This worker negotiates a link without cancel push, so a cancel reaches it with the next heartbeat. The
    // hold lasts until a cancel arrives, so it only has to outlast one heartbeat for the cancel to find the
    // attempt still preparing, however long the executor takes to start a sandbox.
    executor.set_prepare_hold(sentinel_link::session::HEARTBEAT_INTERVAL + Duration::from_secs(5));
    let held = api.dispatch(&pipeline("held", "echo never"), &repo, &sha);
    let held_id = held["id"].as_str().unwrap().to_owned();
    eventually("held preparing", || {
        api.job(&held_id, "held")["state"] == "preparing"
    });
    executor.set_prepare_hold(Duration::from_secs(3));
    let (status, body) = api.call("POST", &format!("/api/v1/runs/{held_id}/cancel"), None);
    assert_eq!(status, 200, "{body}");
    eventually_described(
        "held canceled",
        || api.run(&held_id)["state"] == "canceled",
        || {
            format!(
                "run={} job={} notices={:?}",
                api.run(&held_id),
                api.job(&held_id, "held"),
                notices.lock().unwrap()
            )
        },
    );
    let held_job = api.job(&held_id, "held");
    assert_eq!(held_job["failure_class"], "canceled");
    let held_attempt = held_job["attempt"].as_str().unwrap();
    // The worker says so after it has reported, which is when the controller shows the run as canceled.
    eventually_described(
        "the worker finished the held attempt as canceled",
        || {
            notices.lock().unwrap().iter().any(|n| {
                n.starts_with(&format!("Finished({held_attempt},")) && n.contains("Failed(Canceled")
            })
        },
        || format!("{:?}", notices.lock().unwrap()),
    );

    let long = api.dispatch(
        &pipeline("long", "echo start; sleep 4; echo end"),
        &repo,
        &sha,
    );
    let long_id = long["id"].as_str().unwrap().to_owned();
    eventually("long running", || {
        api.job(&long_id, "long")["state"] == "running"
    });
    thread::sleep(Duration::from_millis(500));
    assert!(controller.as_ref().unwrap().handle().disconnect(worker_id));
    eventually("session dropped", || !connected(&controller));
    eventually("worker back", || connected(&controller));
    eventually("long passed", || api.run(&long_id)["state"] == "passed");
    let long_job = api.job(&long_id, "long");
    let long_log = api.logs(long_job["attempt"].as_str().unwrap());
    assert_eq!(long_log["complete"], true);
    let text: String = long_log["frames"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["text"].as_str().unwrap())
        .collect();
    assert_eq!(
        text, "start\nend\n",
        "no duplicated or lost frames across the loss"
    );
    let mut seqs: Vec<u64> = long_log["frames"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["seq"].as_u64().unwrap())
        .collect();
    let before = seqs.len();
    seqs.dedup();
    assert_eq!(seqs.len(), before);

    let slow = api.dispatch(&pipeline("slow", "echo a; sleep 5; echo b"), &repo, &sha);
    let slow_id = slow["id"].as_str().unwrap().to_owned();
    eventually("slow running", || {
        api.job(&slow_id, "slow")["state"] == "running"
    });
    assert!(controller.take().unwrap().shutdown(Duration::from_secs(5)));
    let restarted = Controller::start(
        Arc::clone(&store),
        Arc::clone(&logs),
        Arc::clone(&objects),
        Identity::load(&c_cert, &c_key).unwrap(),
        link_addr,
    )
    .unwrap();
    let settled = restarted.reconciled();
    assert_eq!(
        (settled.expired, settled.lapsed, settled.orphaned),
        (0, 0, 0),
        "a live lease is left alone"
    );
    controller = Some(restarted);
    eventually("worker back after restart", || connected(&controller));
    eventually("slow passed", || api.run(&slow_id)["state"] == "passed");
    let slow_job = api.job(&slow_id, "slow");
    let slow_log = api.logs(slow_job["attempt"].as_str().unwrap());
    let text: String = slow_log["frames"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["text"].as_str().unwrap())
        .collect();
    assert_eq!(text, "a\nb\n");
    assert_eq!(slow_job["fence"], 1, "one attempt, never replayed");

    let started = notices
        .lock()
        .unwrap()
        .iter()
        .filter(|n| n.starts_with("Started("))
        .count();
    assert_eq!(started, 7, "{:?}", notices.lock().unwrap());
    for id in [
        &ok_id, &bad_id, &packed_id, &must_id, &held_id, &long_id, &slow_id,
    ] {
        assert_eq!(api.run(id)["jobs"][0]["fence"], 1);
    }
    eventually("executor idle", || executor.state_is_idle());
    assert_eq!(isolation::sandboxes(worker_id, &worker_dir), 0);
    assert!(Workspace::leftovers(&worker_dir).unwrap().is_empty());
    assert!(
        sentinel_worker::spool::Spool::leftovers(&worker_dir)
            .unwrap()
            .is_empty()
    );
    assert!(
        sentinel_worker::recovery::leftovers(&worker_dir)
            .unwrap()
            .is_empty()
    );

    // A lease nobody renews. The controller is gone past the attempt's own lease, so the worker's deadline
    // ends its work and its report is suppressed (`Executor::send` skips a lost attempt), and the restart
    // settles the attempt by expiry instead of replaying it. The container is the proof that matters here: a
    // stale lease never leaves a step running, and it never becomes a second attempt.
    let lapse = api.dispatch(&pipeline("lapse", "echo started; sleep 300"), &repo, &sha);
    let lapse_id = lapse["id"].as_str().unwrap().to_owned();
    eventually("lapse running", || {
        api.job(&lapse_id, "lapse")["state"] == "running"
    });
    let lapse_attempt = api.job(&lapse_id, "lapse")["attempt"]
        .as_str()
        .unwrap()
        .to_owned();
    // A log page answers 404 until the attempt has stored its first frame, so this waits for the frame
    // rather than for the endpoint: it proves the step really ran in a container before the controller goes.
    eventually("lapse printed", || {
        let (status, page) = api.call(
            "GET",
            &format!("/api/v1/attempts/{lapse_attempt}/logs?limit=500"),
            None,
        );
        status == 200
            && page["frames"]
                .as_array()
                .is_some_and(|frames| !frames.is_empty())
    });
    assert!(controller.take().unwrap().shutdown(Duration::from_secs(5)));
    let lost = Instant::now();
    eventually_described(
        "the worker's own lease deadline ends the work",
        || isolation::sandboxes(worker_id, &worker_dir) == 0,
        || format!("notices={:?}", notices.lock().unwrap()),
    );
    assert!(
        lost.elapsed() < Duration::from_secs(60),
        "the worker kept its container {:?} past a lease of 30 s",
        lost.elapsed()
    );
    // Said once the sandboxes are gone.
    eventually_described(
        "the worker says that it lost the lease",
        || {
            let notices = notices.lock().unwrap();
            notices.iter().any(|n| n.starts_with("LeaseLost"))
        },
        || format!("notices={:?}", notices.lock().unwrap()),
    );
    // The controller writes the last lease it granted, and it may have renewed after the worker's own
    // deadline. Reconciliation rightly leaves an attempt whose lease still holds alone, so the restart
    // waits until the written lease has genuinely passed.
    let attempt_id: AttemptId = lapse_attempt.parse().unwrap();
    let lease_until: i64 = store
        .read(|c| {
            c.query_row(
                "SELECT lease_until_ms FROM attempts WHERE id = ?1",
                rusqlite::params![attempt_id.as_bytes()],
                |row| row.get(0),
            )
            .map_err(Into::into)
        })
        .unwrap();
    while UnixMillis::now().0 <= lease_until {
        thread::sleep(Duration::from_millis(50));
    }
    let restarted = Controller::start(
        Arc::clone(&store),
        Arc::clone(&logs),
        Arc::clone(&objects),
        Identity::load(&c_cert, &c_key).unwrap(),
        link_addr,
    )
    .unwrap();
    let settled = restarted.reconciled();
    assert_eq!(
        (settled.expired, settled.lapsed, settled.orphaned),
        (1, 0, 0),
        "a lease that passed while the controller was down is settled by expiry"
    );
    controller = Some(restarted);
    eventually("lapse settled", || {
        api.run(&lapse_id)["state"] == "infra_failed"
    });
    let lapsed = api.job(&lapse_id, "lapse");
    assert_eq!(lapsed["failure_class"], "lease_expired", "{lapsed}");
    assert_eq!(lapsed["fence"], 1, "a lapsed attempt is never replayed");
    assert_eq!(
        api.run(&lapse_id)["jobs"].as_array().unwrap().len(),
        1,
        "no dependent was decided and no second job exists"
    );
    eventually("worker back after the lapse", || connected(&controller));
    // What the worker keeps on disk is the lapsed attempt's own evidence, for the next start to deliver;
    // nothing else survived any of it.
    for leftovers in [
        Workspace::leftovers(&worker_dir).unwrap(),
        sentinel_worker::spool::Spool::leftovers(&worker_dir).unwrap(),
    ] {
        assert!(
            leftovers
                .iter()
                .all(|attempt| attempt.to_string() == lapse_attempt),
            "{leftovers:?}"
        );
    }
    assert!(
        sentinel_worker::recovery::leftovers(&worker_dir)
            .unwrap()
            .iter()
            .all(|marker| marker.attempt.to_string() == lapse_attempt),
        "{:?}",
        sentinel_worker::recovery::leftovers(&worker_dir).unwrap()
    );

    handle.stop();
    link_thread.join().unwrap().unwrap();
    api_server.shutdown();
    assert!(controller.take().unwrap().shutdown(Duration::from_secs(5)));
    let _ = UserId::new();
}
