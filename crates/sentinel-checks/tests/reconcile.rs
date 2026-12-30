use std::{
    collections::VecDeque,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_auth::sealed::Key;
use sentinel_checks::reconcile::{Config, Notice, Reconcile};
use sentinel_core::{InstallationId, RepoId, TenantId, UnixMillis, UserId};
use sentinel_protocol::source::{Binding, Credential};
use sentinel_store::{
    Durability, Store, github_events,
    sources::{self},
    sources_forge::{self, Snapshot},
};

/// A test-only RSA key generated fresh for this test process with the `openssl`
/// CLI; it authenticates nothing and no private key is committed (see
/// `no_committed_keys` in the `sentinel` crate tests).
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

const INSTALLATION: u64 = 42;
const ACCOUNT: u64 = 73;
const GITHUB_REPO: u64 = 91;
const REMOTE: &str = "https://github.com/account/app.git";
const REF: &str = "refs/heads/main";

#[derive(Default)]
struct Data {
    scripted: VecDeque<(String, String, u16, serde_json::Value)>,
    installation_status: Option<u16>,
    installation: Option<serde_json::Value>,
    listed: Option<Vec<serde_json::Value>>,
    /// The list of webhook attempts by page, newest first.
    attempts: Vec<Vec<serde_json::Value>>,
    requests: Vec<String>,
}

struct Stub {
    addr: SocketAddr,
    data: Arc<Mutex<Data>>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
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

    fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn script(&self, method: &str, path: &str, status: u16, body: serde_json::Value) {
        self.data.lock().unwrap().scripted.push_back((
            method.to_owned(),
            path.to_owned(),
            status,
            body,
        ));
    }

    fn requests(&self) -> Vec<String> {
        self.data.lock().unwrap().requests.clone()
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

fn serve(mut stream: TcpStream, data: &Arc<Mutex<Data>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    loop {
        let Some((method, path)) = read_request(&mut stream) else {
            return;
        };
        let ((status, body), link) = {
            let mut data = data.lock().unwrap();
            data.requests.push(format!("{method} {path}"));
            let link = next_page(&data, &path);
            let answer = data
                .scripted
                .iter()
                .position(|(m, p, _, _)| *m == method && (p.is_empty() || path.contains(p)))
                .map(|index| {
                    let (_, _, status, body) = data.scripted.remove(index).unwrap();
                    (status, body)
                })
                .unwrap_or_else(|| default_reply(&data, &method, &path));
            (answer, link)
        };
        let text = body.to_string();
        let response = format!(
            "HTTP/1.1 {status} X\r\ncontent-length: {}\r\ncontent-type: application/json\r\n{link}connection: keep-alive\r\n\r\n",
            text.len()
        );
        if stream.write_all(response.as_bytes()).is_err()
            || stream.write_all(text.as_bytes()).is_err()
        {
            return;
        }
    }
}

/// The page a request for the list of webhook attempts names, and nothing for another request.
fn page_of(path: &str) -> Option<usize> {
    let query = path.strip_prefix("/app/hook/deliveries?per_page=100")?;
    let cursor = query.strip_prefix("&cursor=v1_");
    Some(cursor.map_or(0, |page| page.parse().unwrap()))
}

/// The `link` header of the documentation's "Using pagination in the REST API".
fn next_page(data: &Data, path: &str) -> String {
    match page_of(path) {
        Some(page) if page + 1 < data.attempts.len() => format!(
            "link: <https://api.github.com/app/hook/deliveries?per_page=100&cursor=v1_{}>; rel=\"next\"\r\n",
            page + 1
        ),
        _ => String::new(),
    }
}

fn read_request(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
        if let Some(position) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break position;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let mut lines = head.lines();
    let mut parts = lines.next().unwrap_or_default().split_whitespace();
    let (method, path) = (
        parts.next().unwrap_or_default().to_owned(),
        parts.next().unwrap_or_default().to_owned(),
    );
    // Consume the body too: on a keep-alive connection it would otherwise start the next request.
    let mut length = buffer.len() - (header_end + 4);
    let mut wanted = 0usize;
    for line in lines {
        if let Some((key, value)) = line.split_once(':')
            && key.trim().eq_ignore_ascii_case("content-length")
        {
            wanted = value.trim().parse().unwrap_or(0);
        }
    }
    while length < wanted {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => length += n,
        }
    }
    Some((method, path))
}

/// The fields of a listed repository that are read, as GitHub documents them for `GET /installation/repositories`.
fn listed(id: u64, login: &str, owner: u64, name: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "name": name,
        "full_name": format!("{login}/{name}"),
        "owner": {"id": owner, "login": login},
        "clone_url": format!("https://github.com/{login}/{name}.git"),
        "default_branch": "main",
        "private": true,
        "fork": false,
        "archived": false,
        "pushed_at": "2026-12-24T10:00:00Z",
    })
}

fn default_reply(data: &Data, method: &str, path: &str) -> (u16, serde_json::Value) {
    let expires = time::OffsetDateTime::now_utc() + time::Duration::hours(1);
    let expires = expires
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    if method == "GET" && path.contains(&format!("/app/installations/{INSTALLATION}")) {
        if let Some(status) = data.installation_status {
            return (status, serde_json::json!({"message": "Not Found"}));
        }
        return (
            200,
            data.installation.clone().unwrap_or_else(|| {
                serde_json::json!({
                    "id": INSTALLATION,
                    "app_id": 1234,
                    "account": {"id": ACCOUNT, "login": "account", "type": "Organization"},
                    "suspended_at": null,
                    "permissions": {"contents": "read", "checks": "write"},
                })
            }),
        );
    }
    if method == "POST" && path.contains("/access_tokens") {
        return (
            201,
            serde_json::json!({
                "token": "ghs_reconcile",
                "expires_at": expires,
                "permissions": {"contents": "read", "metadata": "read"},
            }),
        );
    }
    if method == "GET" && path.contains("/installation/repositories") {
        let repos = data
            .listed
            .clone()
            .unwrap_or_else(|| vec![listed(GITHUB_REPO, "account", ACCOUNT, "app")]);
        return (200, serde_json::json!({"repositories": repos}));
    }
    if method == "GET"
        && let Some(page) = page_of(path)
    {
        return (
            200,
            data.attempts.get(page).cloned().unwrap_or_default().into(),
        );
    }
    if method == "POST" && path.starts_with("/app/hook/deliveries/") {
        return (202, serde_json::json!({}));
    }
    (404, serde_json::json!({"message": "not found"}))
}

struct Fixture {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    stub: Stub,
    app: Arc<sentinel_github::app::App>,
    repo: RepoId,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("master.key");
    Key::create(&key_path).unwrap();
    let key = Key::load(&key_path).unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let stub = Stub::start();
    let app = Arc::new(
        sentinel_github::app::App::new(1234, test_key())
            .unwrap()
            .with_endpoint(&stub.endpoint())
            .unwrap(),
    );
    let (tenant, repo) = (TenantId::new(), RepoId::new());
    let alice = UserId::new();
    let now = UnixMillis::now();
    store
        .writer()
        .write(move |tx| {
            sentinel_store::auth::provisioning::insert_human(tx, alice, "alice", true, now)?;
            sentinel_store::auth::create_namespace(
                tx,
                sentinel_core::auth::Principal::new(
                    alice,
                    sentinel_core::auth::Permissions::ALL,
                    None,
                    None,
                ),
                tenant,
                sentinel_core::auth::Namespace::parse("acme").unwrap(),
                sentinel_store::auth::NamespaceKind::Personal(alice),
                now,
            )?;
            sentinel_store::auth::create_repo(
                tx,
                sentinel_core::auth::Principal::new(
                    alice,
                    sentinel_core::auth::Permissions::ALL,
                    None,
                    None,
                ),
                tenant,
                repo,
                "app",
                now,
            )?;
            sentinel_store::github_app::stand_in(tx)?;
            let installation = sources_forge::refresh(
                tx,
                Snapshot {
                    app: sentinel_store::github_app::stand_in_id(),
                    external_id: INSTALLATION,
                    account_id: ACCOUNT,
                    login: "account",
                    personal: false,
                    suspended: false,
                    permissions_valid: true,
                    runner: sentinel_core::RunnerPermissions::ALL,
                    write: sentinel_core::WritePermissions::ALL,
                    expected: 0,
                },
                now,
            )?;
            sentinel_store::registration::bind_installation_trusted(tx, installation, tenant, now)?;
            sources::bind(
                tx,
                sentinel_store::registration::Authority::HostLocal,
                Some(alice),
                sources::Update {
                    repo,
                    expected: 0,
                    binding: &Binding {
                        remote: REMOTE.into(),
                        allowed_refs: vec![REF.into()],
                        pipeline_path: ".sentinel.yml".into(),
                        trust: String::new(),
                    },
                    credential: &Credential::Public,
                    forge: Some((installation, GITHUB_REPO)),
                },
                &["https://github.com".into()],
                &key,
                now,
            )?;
            Ok(())
        })
        .unwrap();
    Fixture {
        _dir: dir,
        store,
        stub,
        app,
        repo,
    }
}

fn start(f: &Fixture, notices: Arc<Mutex<Vec<String>>>) -> Reconcile {
    Reconcile::start(
        Arc::clone(&f.store),
        sentinel_github::apps::Apps::only(
            sentinel_store::github_app::stand_in_id(),
            Arc::clone(&f.app),
        ),
        Config {
            idle: Duration::from_millis(20),
            ..Config::default()
        },
        move |notice| {
            eprintln!("reconcile: {notice:?}");
            if let Notice::Installation { outcome } = notice {
                notices.lock().unwrap().push(outcome.clone());
            }
        },
    )
}

fn binding_revoked(f: &Fixture) -> bool {
    f.store
        .read(|c| {
            Ok(c.query_row(
                "SELECT revoked FROM source_bindings WHERE repo_id=?1",
                [f.repo.as_bytes()],
                |r| r.get(0),
            )?)
        })
        .unwrap()
}

fn installation_disabled(f: &Fixture) -> bool {
    f.store
        .read(|c| {
            Ok(c.query_row(
                "SELECT suspended AND NOT permissions_valid FROM installations",
                [],
                |r| r.get::<_, bool>(0),
            )?)
        })
        .unwrap()
}

fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(20));
    }
}

fn until_stub(f: &Fixture, what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        if Instant::now() >= deadline {
            panic!(
                "timed out waiting for {what}\nrequests: {:?}",
                f.stub.requests()
            );
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn notices_have(notices: &Arc<Mutex<Vec<String>>>, outcome: &str) -> bool {
    notices.lock().unwrap().iter().any(|o| o == outcome)
}

fn binding(f: &Fixture) -> (sources::Metadata, String) {
    let repo = f.repo;
    f.store
        .read(move |c| {
            Ok((
                sources::load_metadata(c, repo)?,
                c.query_row(
                    "SELECT name FROM repos WHERE id=?1",
                    [repo.as_bytes()],
                    |r| r.get(0),
                )?,
            ))
        })
        .unwrap()
}

/// Asks the lane for another pass, as a webhook does.
fn nudge(f: &Fixture) {
    f.store
        .writer()
        .write(|tx| {
            let id: [u8; 16] = tx.query_row("SELECT id FROM installations", [], |r| r.get(0))?;
            github_events::schedule(
                tx,
                InstallationId::from_bytes(id).unwrap(),
                UnixMillis::now(),
            )
        })
        .unwrap();
}

#[test]
fn one_pass_asks_for_the_installation_once_and_changes_nothing_that_is_in_step() {
    let f = fixture();
    let notices = Arc::new(Mutex::new(Vec::new()));
    let lane = start(&f, Arc::clone(&notices));
    until_stub(&f, "the periodic refresh", || {
        notices_have(&notices, "refreshed")
    });
    drop(lane);
    let (meta, _) = binding(&f);
    assert_eq!((meta.revoked, meta.version), (false, 1));
    let requests = f.stub.requests();
    let of_it = |path: &&String| !path.contains("/app/hook/");
    assert_eq!(requests.iter().filter(of_it).count(), 3, "{requests:?}");
}

#[test]
fn a_renamed_repository_is_followed_and_a_dropped_one_returns_when_github_shows_it_again() {
    let f = fixture();
    let show = |repos: Vec<serde_json::Value>| {
        f.stub.data.lock().unwrap().listed = Some(repos);
        nudge(&f);
    };
    show(vec![listed(GITHUB_REPO, "account", ACCOUNT, "renamed")]);
    let lane = start(&f, Arc::new(Mutex::new(Vec::new())));
    until("the new remote", || {
        binding(&f).0.binding.remote == "https://github.com/account/renamed.git"
    });
    let (meta, name) = binding(&f);
    assert!(!meta.revoked);
    assert_eq!(meta.former, [REMOTE]);
    assert_eq!(meta.binding.allowed_refs, [REF], "the settings stay");
    assert_eq!(name, "renamed");

    show(Vec::new());
    until("the lost access", || binding(&f).0.revoked);
    assert!(binding(&f).0.lost);
    show(vec![listed(GITHUB_REPO, "account", ACCOUNT, "renamed")]);
    until("the return", || !binding(&f).0.revoked);

    let mut archived = listed(GITHUB_REPO, "account", ACCOUNT, "renamed");
    archived["archived"] = true.into();
    show(vec![archived]);
    until("the archived repository", || binding(&f).0.revoked);
    // It went to another account that this installation happens to see: not this tenant's any more.
    show(vec![listed(GITHUB_REPO, "other", 999, "renamed")]);
    thread::sleep(Duration::from_millis(300));
    assert!(binding(&f).0.revoked);
    drop(lane);
}

#[test]
fn a_gone_installation_disables_issuance_and_revokes_bindings() {
    let f = fixture();
    f.stub.data.lock().unwrap().installation_status = Some(404);
    let notices = Arc::new(Mutex::new(Vec::new()));
    let lane = start(&f, Arc::clone(&notices));
    until("the installation removal", || {
        installation_disabled(&f) && binding_revoked(&f)
    });
    drop(lane);
}

#[test]
fn a_suspended_installation_stays_disabled_until_the_api_clears_it() {
    let f = fixture();
    f.stub.data.lock().unwrap().installation = Some(serde_json::json!({
        "id": INSTALLATION,
        "app_id": 1234,
        "account": {"id": ACCOUNT, "login": "account", "type": "Organization"},
        "suspended_at": "2026-01-01T00:00:00Z",
        "permissions": {"contents": "read", "checks": "write"},
    }));
    let notices = Arc::new(Mutex::new(Vec::new()));
    let lane = start(&f, Arc::clone(&notices));
    until("the suspended refresh", || {
        notices_have(&notices, "refreshed")
    });
    drop(lane);
    let suspended: bool = f
        .store
        .read(|c| Ok(c.query_row("SELECT suspended FROM installations", [], |r| r.get(0))?))
        .unwrap();
    assert!(suspended, "the API's suspension is durable");
    assert!(!binding_revoked(&f), "suspension alone does not revoke");
}

#[test]
fn a_transient_failure_retries_without_revoking() {
    let f = fixture();
    f.stub.script(
        "GET",
        "/installation/repositories",
        500,
        serde_json::json!({"message": "boom"}),
    );
    let notices = Arc::new(Mutex::new(Vec::new()));
    let lane = start(&f, Arc::clone(&notices));
    until("the retried pass", || notices_have(&notices, "refreshed"));
    let seen = notices.lock().unwrap().clone();
    assert!(seen.contains(&"retry".to_owned()), "{seen:?}");
    assert!(!binding_revoked(&f), "a 500 is not proof of removal");
    drop(lane);
}

#[test]
fn an_installation_that_cannot_be_read_is_retried_later_and_starves_nobody() {
    let f = fixture();
    f.store
        .writer()
        .write(|tx| {
            // Its number is not one, so its pass fails on the row's content, not on the database.
            tx.execute(
                "INSERT INTO installations(id, app_id, external_id, account_login, first_seen_ms)
                 VALUES (randomblob(16), ?1, 'not a number', 'broken', 1)",
                [sentinel_store::github_app::stand_in_id().as_bytes()],
            )?;
            tx.execute(
                "INSERT INTO github_refresh(id, next_ms)
                 SELECT id, external_id != 'not a number' FROM installations",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let notices = Arc::new(Mutex::new(Vec::new()));
    let lane = start(&f, Arc::clone(&notices));
    until("the work behind the unreadable row", || {
        notices_have(&notices, "refreshed")
    });
    let seen = notices.lock().unwrap().clone();
    assert_eq!(seen.first().map(String::as_str), Some("retry"), "{seen:?}");
    assert!(!seen.contains(&"store".to_owned()), "{seen:?}");
    drop(lane);
}

#[test]
fn a_lane_with_nothing_due_wakes_for_a_commit_without_polling() {
    let f = fixture();
    let notices = Arc::new(Mutex::new(Vec::new()));
    // The idle ceiling is far beyond the test, so only the commit notifier or a due time can wake the lane.
    let lane = {
        let notices = Arc::clone(&notices);
        Reconcile::start(
            Arc::clone(&f.store),
            sentinel_github::apps::Apps::only(
                sentinel_store::github_app::stand_in_id(),
                Arc::clone(&f.app),
            ),
            Config {
                idle: Duration::from_secs(120),
                ..Config::default()
            },
            move |notice| {
                if let Notice::Installation { outcome } = notice {
                    notices.lock().unwrap().push(outcome.clone());
                }
            },
        )
    };
    until_stub(&f, "the first passes", || {
        notices_have(&notices, "refreshed")
    });
    thread::sleep(Duration::from_millis(300));
    let before = notices.lock().unwrap().len();
    nudge(&f);
    until("the scheduled refresh", || {
        notices.lock().unwrap().len() > before
    });
    drop(lane);
}

#[test]
fn dropping_the_lane_joins_its_thread() {
    let f = fixture();
    let lane = start(&f, Arc::new(Mutex::new(Vec::new())));
    let started = Instant::now();
    drop(lane);
    assert!(started.elapsed() < Duration::from_secs(2));
}

const MINUTE: i64 = 60_000;

/// An attempt as "List deliveries for an app webhook" of GitHub's REST documentation shows it; the words of `status` are
/// those of its page about troubleshooting webhooks. The guid "is constant across redeliveries of the same delivery", says
/// its page about redelivering them by a script.
fn attempt(id: u64, guid: &str, age_ms: i64, again: bool, code: u16) -> serde_json::Value {
    let at = time::OffsetDateTime::now_utc() - time::Duration::milliseconds(age_ms);
    let at = at.format(&time::format_description::well_known::Rfc3339);
    serde_json::json!({
        "id": id, "guid": guid, "delivered_at": at.unwrap(), "redelivery": again, "duration": 0.03,
        "status": if code == 200 { "OK" } else { "timed out" }, "status_code": code, "event": "push",
        "action": null, "installation_id": INSTALLATION, "repository_id": GITHUB_REPO, "throttled_at": null,
    })
}

/// The lane with a look at the webhooks every 50 ms, and what it said about them.
fn looking(f: &Fixture) -> (Reconcile, Arc<Mutex<Vec<Notice>>>) {
    let told = Arc::new(Mutex::new(Vec::new()));
    let lane = Reconcile::start(
        Arc::clone(&f.store),
        sentinel_github::apps::Apps::only(
            sentinel_store::github_app::stand_in_id(),
            Arc::clone(&f.app),
        ),
        Config {
            idle: Duration::from_millis(20),
            look: Duration::from_millis(50),
            ..Config::default()
        },
        {
            let told = Arc::clone(&told);
            move |notice| told.lock().unwrap().push(notice.clone())
        },
    );
    (lane, told)
}

fn requests_with(f: &Fixture, start: &str) -> Vec<String> {
    let mut requests = f.stub.requests();
    requests.retain(|request| request.starts_with(start));
    requests
}

const LISTS: &str = "GET /app/hook/deliveries?";
const ASKS: &str = "POST /app/hook/deliveries/";

#[test]
fn a_webhook_that_no_attempt_brought_here_is_asked_for_once_and_the_others_are_not() {
    let f = fixture();
    f.stub.data.lock().unwrap().attempts = vec![
        vec![
            attempt(9, "arrived", 2 * MINUTE, false, 200),
            attempt(8, "arrived-since", 3 * MINUTE, true, 200),
            attempt(7, "refused", 15 * MINUTE, false, 502),
        ],
        vec![
            attempt(6, "arrived-since", 30 * MINUTE, false, 504),
            // Nothing answered: outside of what GitHub's own filter calls a failure.
            attempt(5, "unanswered", 40 * MINUTE, false, 0),
            attempt(4, "too-old", 25 * 60 * MINUTE, false, 504),
        ],
    ];
    let (lane, told) = looking(&f);
    until_stub(&f, "several looks", || requests_with(&f, LISTS).len() > 6);
    drop(lane);
    // In the order they were sent in, each once although it is looked at again and again.
    let path = |id: u64| format!("{ASKS}{id}/attempts");
    assert_eq!(requests_with(&f, ASKS), [path(5), path(7)]);
    // What was read is not read again.
    assert_eq!(
        requests_with(&f, &format!("{LISTS}per_page=100&cursor=")).len(),
        1
    );
    let told = told.lock().unwrap();
    let asked = told.iter().find_map(|notice| match notice {
        Notice::AskedAgain {
            delivery,
            age_ms,
            accepted,
        } => Some((delivery, *age_ms, *accepted)),
        _ => None,
    });
    let (delivery, age_ms, accepted) = asked.unwrap();
    assert_eq!(delivery.event.as_deref(), Some("push"));
    assert_eq!(delivery.repository, Some(GITHUB_REPO));
    assert_eq!(delivery.status.as_deref(), Some("timed out"));
    assert!((40 * MINUTE..42 * MINUTE).contains(&age_ms) && accepted);
}

/// An attempt that was asked for says nothing about the age of what it brings.
#[test]
fn a_webhook_first_sent_more_than_a_day_ago_is_not_asked_for() {
    let f = fixture();
    f.stub.data.lock().unwrap().attempts = vec![vec![
        attempt(9, "old", 60 * MINUTE, true, 504),
        attempt(8, "young", 60 * MINUTE, true, 504),
        attempt(7, "young", 23 * 60 * MINUTE, false, 504),
        attempt(6, "old", 25 * 60 * MINUTE, false, 504),
    ]];
    let (lane, _) = looking(&f);
    until_stub(&f, "several looks", || requests_with(&f, LISTS).len() > 3);
    drop(lane);
    assert_eq!(requests_with(&f, ASKS), [format!("{ASKS}8/attempts")]);
}

#[test]
fn a_list_without_an_end_is_cut_and_what_was_read_of_it_is_asked_for() {
    let f = fixture();
    let mut pages = vec![vec![attempt(1_000, "lost", 60 * MINUTE, false, 504)]];
    pages.extend((1..60).map(|n| {
        vec![attempt(
            1_000 - n,
            &format!("arrived-{n}"),
            61 * MINUTE,
            false,
            200,
        )]
    }));
    f.stub.data.lock().unwrap().attempts = pages;
    let (lane, told) = looking(&f);
    until_stub(&f, "the lost one to be asked for", || {
        !requests_with(&f, ASKS).is_empty()
    });
    drop(lane);
    let requests = f.stub.requests();
    let asked = requests.iter().position(|r| r.starts_with(ASKS)).unwrap();
    let before = requests[..asked].iter().filter(|r| r.starts_with(LISTS));
    assert_eq!(before.count(), 50);
    let told = told.lock().unwrap();
    assert!(
        told.iter()
            .any(|notice| matches!(notice, Notice::Cut { pages: 50, .. })),
        "{told:?}"
    );
}

#[test]
fn only_a_webhook_that_starts_work_is_asked_for() {
    let f = fixture();
    let events = [
        "installation",
        "installation_repositories",
        "repository",
        "organization",
        "member",
        "check_run",
        "check_suite",
        "push",
        "pull_request",
        "merge_group",
        "workflow_job",
    ];
    let mut list: Vec<_> = events
        .iter()
        .zip(1..)
        .map(|(event, id)| {
            let mut one = attempt(id, event, 60 * MINUTE, false, 504);
            one["event"] = (*event).into();
            one
        })
        .collect();
    list.reverse();
    f.stub.data.lock().unwrap().attempts = vec![list];
    let (lane, _) = looking(&f);
    until_stub(&f, "several looks", || requests_with(&f, LISTS).len() > 3);
    drop(lane);
    let path = |id: u64| format!("{ASKS}{id}/attempts");
    assert_eq!(requests_with(&f, ASKS), [8, 9, 10, 11].map(path));
}

#[test]
fn how_often_a_webhook_was_tried_is_known_from_the_list_after_a_restart() {
    let f = fixture();
    let failed = |id, guid, age| attempt(id, guid, age * MINUTE, id % 10 > 0, 504);
    let mut list = vec![
        failed(11, "just-tried", 1),
        failed(21, "tried-once-more", 10),
        failed(10, "just-tried", 60),
        failed(20, "tried-once-more", 60),
    ];
    // One attempt and five that were asked for.
    list.extend((0..6).map(|n| failed(35 - n, "given-up", 20 * 60 + n as i64)));
    f.stub.data.lock().unwrap().attempts = vec![list];
    let (lane, _) = looking(&f);
    until_stub(&f, "several looks", || requests_with(&f, LISTS).len() > 3);
    drop(lane);
    assert_eq!(requests_with(&f, ASKS), [format!("{ASKS}21/attempts")]);
}

#[test]
fn a_rate_limit_and_an_error_of_github_only_delay_the_webhooks_and_nothing_else() {
    let f = fixture();
    f.stub.data.lock().unwrap().attempts = vec![vec![attempt(7, "lost", MINUTE, false, 504)]];
    let sorry = serde_json::json!({"message": "You have exceeded a secondary rate limit."});
    f.stub.script("GET", "/app/hook/deliveries", 403, sorry);
    f.stub
        .script("GET", "/app/hook/deliveries", 502, serde_json::json!({}));
    f.stub.script(
        "POST",
        "/app/hook/deliveries/7/",
        500,
        serde_json::json!({}),
    );
    let (lane, told) = looking(&f);
    until_stub(&f, "the webhook to be asked for", || {
        let told = told.lock().unwrap();
        told.iter()
            .any(|notice| matches!(notice, Notice::AskedAgain { accepted: true, .. }))
    });
    drop(lane);
    assert_eq!(requests_with(&f, ASKS).len(), 2);
    let told = told.lock().unwrap();
    let count = |of: fn(&Notice) -> bool| told.iter().filter(|notice| of(notice)).count();
    assert_eq!(
        count(|n| matches!(n, Notice::Unlisted { .. })),
        1,
        "{told:?}"
    );
    assert_eq!(
        count(|n| matches!(n, Notice::Installation { outcome } if outcome == "refreshed")),
        1
    );
}
