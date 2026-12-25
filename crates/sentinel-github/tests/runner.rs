//! What runner mode asks GitHub for and how it reads the answers. Nothing here reaches the network: the
//! controller's own HTTP client talks to a scripted fake.

use std::{
    collections::VecDeque,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use sentinel_github::{
    app::App,
    runner::{Scope, Standing, Status, Unregistered},
};

const TOKEN: &str = "ghs_testtoken";
const REMOTE: &str = "https://github.com/acme/app.git";
const LABEL: &str = "sentinel-4vcpu-ubuntu-2404";
const REPOSITORY: Scope<'static> = Scope::Repository {
    owner: "acme",
    repo: "app",
};
const ORGANIZATION: Scope<'static> = Scope::Organization("acme");

struct Stub {
    addr: SocketAddr,
    data: Arc<Mutex<Data>>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

#[derive(Default)]
struct Data {
    scripted: VecDeque<(String, String, u16, serde_json::Value)>,
    requests: Vec<(String, String, String)>,
    permissions_seen: Vec<serde_json::Value>,
}

impl Stub {
    fn start() -> Stub {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let data = Arc::new(Mutex::new(Data::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (data, stop) = (Arc::clone(&data), Arc::clone(&stop));
            thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let data = Arc::clone(&data);
                            thread::spawn(move || serve(stream, &data));
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            })
        };
        Stub {
            addr,
            data,
            stop,
            thread: Some(thread),
        }
    }

    fn app(&self) -> App {
        App::new(1, test_key())
            .unwrap()
            .with_endpoint(&format!("http://{}", self.addr))
            .unwrap()
    }

    fn script(&self, method: &str, path: &str, status: u16, body: serde_json::Value) {
        self.data
            .lock()
            .unwrap()
            .scripted
            .push_back((method.into(), path.into(), status, body));
    }

    fn requests(&self) -> Vec<(String, String, String)> {
        self.data.lock().unwrap().requests.clone()
    }

    fn token(&self, app: &App) -> sentinel_github::app::Token {
        app.runner_token(7, 73, 42, &REPOSITORY, now()).unwrap()
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp() * 1_000
}

/// A throwaway RSA key, generated for this test alone: nothing is committed, and the App is only
/// ever asked to sign a JWT the fake never verifies.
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

fn serve(mut stream: TcpStream, data: &Arc<Mutex<Data>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    loop {
        let Some((method, path, body)) = read_request(&mut stream) else {
            return;
        };
        let (status, reply) = {
            let mut data = data.lock().unwrap();
            data.requests
                .push((method.clone(), path.clone(), body.clone()));
            let asked: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            if asked.get("permissions").is_some() {
                data.permissions_seen.push(asked.clone());
            }
            if let Some(index) = data
                .scripted
                .iter()
                .position(|(m, p, _, _)| *m == method && path.contains(p.as_str()))
            {
                let (_, _, status, body) = data.scripted.remove(index).unwrap();
                (status, body)
            } else if method == "GET" && path.starts_with("/app/installations/") {
                (200, installation_answer())
            } else if method == "POST" && path.ends_with("/access_tokens") {
                (201, token_answer(&asked))
            } else {
                (404, serde_json::json!({"message":"Not Found"}))
            }
        };
        // A 204 answer carries no body at all, as GitHub's removal does.
        let text = if status == 204 {
            String::new()
        } else {
            reply.to_string()
        };
        let response = format!(
            "HTTP/1.1 {status} X\r\ncontent-length: {}\r\ncontent-type: application/json\r\nconnection: keep-alive\r\n\r\n",
            text.len()
        );
        if stream.write_all(response.as_bytes()).is_err()
            || stream.write_all(text.as_bytes()).is_err()
        {
            return;
        }
    }
}

fn installation_answer() -> serde_json::Value {
    serde_json::json!({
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
    })
}

fn token_answer(asked: &serde_json::Value) -> serde_json::Value {
    let expiry = (time::OffsetDateTime::now_utc() + time::Duration::minutes(55))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("expiry");
    let mut permissions = asked["permissions"].clone();
    permissions["metadata"] = serde_json::json!("read");
    serde_json::json!({
        "token": TOKEN,
        "expires_at": expiry,
        "permissions": permissions,
    })
}

fn read_request(stream: &mut TcpStream) -> Option<(String, String, String)> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    while !buffer.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
    }
    let text = String::from_utf8_lossy(&buffer).to_string();
    let (head, rest) = text.split_once("\r\n\r\n")?;
    let mut lines = head.lines();
    let request = lines.next()?;
    let mut parts = request.split(' ');
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let length = lines
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .next()
        .unwrap_or(0);
    let mut body = rest.as_bytes()[..rest.len().min(length)].to_vec();
    while body.len() < length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    let body = String::from_utf8_lossy(&body).to_string();
    // A path may carry a query; keep it whole for the assertions, the fake matches by prefix.
    Some((method, path, body))
}

#[test]
fn a_runner_is_registered_where_the_account_kind_says_with_every_documented_field() {
    for (scope, path, permission) in [
        (
            REPOSITORY,
            "/repos/acme/app/actions/runners/generate-jitconfig",
            "administration",
        ),
        (
            ORGANIZATION,
            "/orgs/acme/actions/runners/generate-jitconfig",
            "organization_self_hosted_runners",
        ),
    ] {
        let stub = Stub::start();
        let app = stub.app();
        stub.script(
            "POST",
            path,
            201,
            serde_json::json!({
                "runner": {"id": 91, "name": "sentinel-0011"},
                "encoded_jit_config": "eyJzZWsiOnRydWV9",
            }),
        );
        let token = app.runner_token(7, 73, 42, &scope, now()).unwrap();
        let issued = app
            .generate_jitconfig(&token, &scope, "sentinel-0011", 3, LABEL)
            .unwrap();
        assert_eq!(issued.runner, 91);
        assert_eq!(issued.encoded, b"eyJzZWsiOnRydWV9");
        assert!(!format!("{issued:?}").contains("eyJzZWsi"), "never printed");
        let requests = stub.requests();
        let (_, _, body) = requests.iter().find(|(_, p, _)| p == path).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(body).unwrap(),
            serde_json::json!({
                "name": "sentinel-0011",
                "runner_group_id": 3,
                "labels": [LABEL],
            })
        );
        // The same token reads the repository's jobs, and nothing of another repository.
        let asked = stub.data.lock().unwrap().permissions_seen[0].clone();
        assert_eq!(
            asked,
            serde_json::json!({
                "permissions": {"actions": "read", permission: "write"},
                "repository_ids": [42],
            })
        );
    }
}

#[test]
fn a_registration_is_refused_only_when_github_says_so() {
    let stub = Stub::start();
    let app = stub.app();
    let token = stub.token(&app);
    let answered = |status: u16, body: serde_json::Value| {
        stub.script("POST", "generate-jitconfig", status, body);
        app.generate_jitconfig(&token, &REPOSITORY, "sentinel-0011", 1, LABEL)
            .unwrap_err()
    };
    let message = serde_json::json!({"message": "no"});
    for status in [403, 404, 422] {
        assert_eq!(answered(status, message.clone()), Unregistered::Refused);
    }
    // A taken name, a fault, or an answer without what it should hold: such a runner may exist.
    for status in [409, 500, 502] {
        assert_eq!(answered(status, message.clone()), Unregistered::Unknown);
    }
    let half = serde_json::json!({"runner": {"id": 91}});
    assert_eq!(answered(201, half), Unregistered::Unknown);
    for (name, group, label) in [
        ("", 1, LABEL),
        ("bad name", 1, LABEL),
        ("runner", 0, LABEL),
        ("runner", 1, "two words"),
    ] {
        let before = stub.requests().len();
        assert_eq!(
            app.generate_jitconfig(&token, &REPOSITORY, name, group, label)
                .unwrap_err(),
            Unregistered::Refused
        );
        assert_eq!(stub.requests().len(), before, "it was sent");
    }
}

#[test]
fn a_runner_is_found_by_its_exact_name() {
    let stub = Stub::start();
    let app = stub.app();
    let token = stub.token(&app);
    stub.script(
        "GET",
        "/repos/acme/app/actions/runners?name=sentinel-1",
        200,
        serde_json::json!({"total_count": 2, "runners": [
            {"id": 8, "name": "sentinel-10", "busy": false},
            {"id": 9, "name": "sentinel-1", "busy": false},
        ]}),
    );
    assert_eq!(
        app.runner_named(&token, &REPOSITORY, "sentinel-1").unwrap(),
        Some(9)
    );
    stub.script(
        "GET",
        "/repos/acme/app/actions/runners?name=sentinel-2",
        200,
        serde_json::json!({"total_count": 0, "runners": []}),
    );
    assert_eq!(
        app.runner_named(&token, &REPOSITORY, "sentinel-2").unwrap(),
        None
    );
    assert!(app.runner_named(&token, &REPOSITORY, "sentinel-3").is_err());
}

#[test]
fn a_busy_runner_is_one_github_keeps() {
    let stub = Stub::start();
    let app = stub.app();
    let token = stub.token(&app);
    let path = "/repos/acme/app/actions/runners/91";
    for (busy, standing) in [(true, Standing::Busy), (false, Standing::Free)] {
        stub.script(
            "GET",
            path,
            200,
            serde_json::json!({"id": 91, "name": "r", "status": "online", "busy": busy}),
        );
        assert_eq!(
            app.runner_standing(&token, &REPOSITORY, 91).unwrap(),
            standing
        );
    }
    assert_eq!(
        app.runner_standing(&token, &REPOSITORY, 91).unwrap(),
        Standing::Gone
    );
    let nothing = serde_json::Value::Null;
    for (status, gone) in [(204, true), (404, true), (422, false)] {
        stub.script("DELETE", path, status, nothing.clone());
        assert_eq!(app.remove_runner(&token, &REPOSITORY, 91).unwrap(), gone);
    }
    stub.script("DELETE", path, 500, nothing);
    assert!(app.remove_runner(&token, &REPOSITORY, 91).is_err());
}

#[test]
fn only_a_repository_stated_private_is_private() {
    let stub = Stub::start();
    let app = stub.app();
    let token = stub.token(&app);
    let asked = |private: serde_json::Value, visibility: serde_json::Value, remote: &str| {
        stub.script(
            "GET",
            "/repositories/42",
            200,
            serde_json::json!({
                "id": 42,
                "owner": {"id": 73},
                "clone_url": remote,
                "private": private,
                "visibility": visibility,
            }),
        );
        app.repository_private(&token, 42, 73, REMOTE)
    };
    assert!(asked(true.into(), "private".into(), REMOTE).unwrap());
    for (private, visibility) in [
        (false.into(), "public".into()),
        (true.into(), "internal".into()),
        (true.into(), serde_json::Value::Null),
        (serde_json::Value::Null, "private".into()),
    ] {
        assert!(!asked(private, visibility, REMOTE).unwrap());
    }
    let renamed = "https://github.com/acme/other.git";
    assert!(asked(true.into(), "private".into(), renamed).is_err());
}

#[test]
fn a_runner_group_is_asked_whether_it_admits_public_repositories() {
    let stub = Stub::start();
    let app = stub.app();
    let token = stub.token(&app);
    let path = "/orgs/acme/actions/runner-groups/3";
    for admits in [false, true] {
        stub.script(
            "GET",
            path,
            200,
            serde_json::json!({"id": 3, "allows_public_repositories": admits}),
        );
        assert_eq!(
            app.group_excludes_public(&token, "acme", 3).unwrap(),
            !admits
        );
    }
    stub.script("GET", path, 200, serde_json::json!({"id": 3}));
    assert!(app.group_excludes_public(&token, "acme", 3).is_err());
}

#[test]
fn waiting_jobs_are_read_from_queued_and_running_runs_by_their_own_status() {
    let stub = Stub::start();
    let app = stub.app();
    let token = stub.token(&app);
    for (status, run) in [("queued", 900), ("in_progress", 901)] {
        stub.script(
            "GET",
            &format!("/actions/runs?status={status}&per_page=5"),
            200,
            serde_json::json!({"total_count": 1, "workflow_runs": [{"id": run}]}),
        );
    }
    let job = |id: u64, run: u64, status: &str| {
        serde_json::json!({
            "id": id, "run_id": run, "status": status, "conclusion": null, "labels": [LABEL],
            "runner_id": null, "runner_name": null,
        })
    };
    stub.script(
        "GET",
        "/actions/runs/900/jobs?filter=latest&per_page=100",
        200,
        serde_json::json!({"total_count": 1, "jobs": [job(41, 900, "queued")]}),
    );
    stub.script(
        "GET",
        "/actions/runs/901/jobs?filter=latest&per_page=100",
        200,
        serde_json::json!({"total_count": 4, "jobs": [
            job(42, 901, "in_progress"),
            job(43, 901, "queued"),
            job(44, 901, "completed"),
            job(45, 901, "waiting"),
        ]}),
    );
    let jobs = app.queued_jobs(&token, "acme", "app", 5).unwrap();
    assert_eq!(
        jobs.iter().map(|j| (j.id, j.run)).collect::<Vec<_>>(),
        [(41, 900), (43, 901)]
    );
    assert_eq!(jobs[0].labels, [LABEL]);
    for (owner, repo) in [("../x", "app"), ("acme", "app/../../x"), ("", "app")] {
        assert!(app.queued_jobs(&token, owner, repo, 1).is_err());
        assert!(app.job(&token, owner, repo, 41).is_err());
    }
}

#[test]
fn one_job_is_read_by_its_id_and_a_deleted_one_is_gone() {
    let stub = Stub::start();
    let app = stub.app();
    let token = stub.token(&app);
    stub.script(
        "GET",
        "/repos/acme/app/actions/jobs/41",
        200,
        serde_json::json!({
            "id": 41, "run_id": 900, "status": "completed", "conclusion": "cancelled",
            "labels": [LABEL], "runner_id": 0, "runner_name": "",
        }),
    );
    let job = app.job(&token, "acme", "app", 41).unwrap().unwrap();
    assert_eq!(job.status, Status::Completed);
    assert_eq!(job.conclusion.as_deref(), Some("cancelled"));
    assert_eq!(job.runner, None, "it never had one");
    assert_eq!(app.job(&token, "acme", "app", 41).unwrap(), None);
}
