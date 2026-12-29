//! Every CLI output passes [`assert_no_token_material`].
//! The server's clock cannot move, so grace-window cases call the store with a clock 61 s ahead.

use std::{
    assert_matches,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use sentinel_auth::{
    oauth::{self as forms, Kind, pkce},
    sealed::Key,
    secret::Secret,
};
use sentinel_core::{
    GrantId, RepoId, TenantId, UnixMillis, UserId,
    auth::{Audience, Namespace, Permissions as P, Principal, Role, Scopes},
};
use sentinel_github::{
    apps::{Apps, Registered, SignIn},
    fake::{Account, FakeGithub},
};
use sentinel_link::{controller::Controller, identity::Identity};
use sentinel_protocol::oauth::CLI_CLIENT_ID;
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind, provisioning},
    local_auth::{self, Event},
    logs::LogStore,
    oauth::{self, GrantKind, NewGrant, RefreshError},
    objects::Objects,
    registration::{self, Admission, Applicant, Terms},
    tokens::{self, Grant},
};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery staple";
const GITHUB_SECRET: &str = "e2e-github-client-secret";
const PROCESS_LIMIT: Duration = Duration::from_secs(90);

struct Deployment {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    _controller: Controller,
    #[cfg(target_os = "linux")]
    logs: Arc<LogStore>,
    server: Option<sentinel_api::Server>,
    base: String,
    root_token: String,
    dev: UserId,
    tenant: TenantId,
    root: UserId,
    repo: RepoId,
    github: Option<FakeGithub>,
}

impl Deployment {
    fn stop(&mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown();
        }
    }
}

impl Drop for Deployment {
    fn drop(&mut self) {
        self.stop();
    }
}

fn deployment() -> Deployment {
    deployment_with(false)
}

fn deployment_with(github_sign_in: bool) -> Deployment {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let key_path = dir.path().join("master.key");
    Key::create(&key_path).unwrap();
    let secret_key = Arc::new(Key::load(&key_path).unwrap());
    let logs = Arc::new(LogStore::open(dir.path().join("logs")).unwrap());
    let objects = Arc::new(Objects::open(dir.path()).unwrap());
    let now = UnixMillis::now();
    let root = local_auth::bootstrap(&store, "root", "Root", PASSWORD.as_bytes(), now).unwrap();
    let (dev, tenant, repo) = (UserId::new(), TenantId::new(), RepoId::new());
    let phc = sentinel_auth::password::hash(PASSWORD.as_bytes()).unwrap();
    store
        .writer()
        .write(move |tx| {
            let admin = Principal::new(root, P::ALL, None, None);
            provisioning::insert_human(tx, dev, "Dev", false, now)?;
            local_auth::provision_credential(tx, Authority::HostLocal, dev, "dev", &phc, now)?;
            auth::create_namespace(
                tx,
                admin,
                tenant,
                Namespace::parse("acme").unwrap(),
                NamespaceKind::Organization,
                now,
            )?;
            auth::set_membership(tx, admin, tenant, root, Role::TenantAdmin)?;
            auth::set_membership(tx, admin, tenant, dev, Role::Operator)?;
            auth::create_repo(tx, admin, tenant, repo, "app", now)?;
            auth::set_repo_grant(tx, admin, repo, dev, P::READ.union(P::RUN))
        })
        .unwrap();
    let granted =
        tokens::provision(&store, Grant::new(root, "e2e", P::ALL), UnixMillis::now()).unwrap();
    let controller = Controller::start(
        Arc::clone(&store),
        Arc::clone(&logs),
        Arc::clone(&objects),
        Identity::generate("controller").unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    controller.set_source_key(Arc::clone(&secret_key));
    let github = github_sign_in.then(|| FakeGithub::start(GITHUB_SECRET));
    let apps = Apps::default();
    if let Some(github) = &github {
        store
            .writer()
            .write(|tx| sentinel_store::github_app::stand_in(tx).map(drop))
            .unwrap();
        apps.put(Registered {
            id: sentinel_store::github_app::stand_in_id(),
            tenant: None,
            app: None,
            webhook_secret: None,
            sign_in: Some(SignIn {
                client_id: "Iv1.e2e0123456789".into(),
                client_secret: GITHUB_SECRET.into(),
                endpoints: github.endpoints(),
            }),
        });
    }
    let server = sentinel_api::Server::start_with(
        sentinel_api::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            store: Arc::clone(&store),
            logs: Arc::clone(&logs),
            objects,
            controller: controller.handle(),
            sessions: local_auth::Policy::default(),
            intake: None,
            public_url: None,
            secret_key: Some(secret_key),
            trusted_proxies: sentinel_api::TrustedProxy::loopback(),
        },
        sentinel_api::Options {
            github_app: sentinel_api::GithubAppSetup {
                apps,
                ..sentinel_api::GithubAppSetup::default()
            },
            ..sentinel_api::Options::default()
        },
    )
    .unwrap();
    let base = format!("http://{}", server.local_addr());
    assert_eq!(server.issuer(), base);
    Deployment {
        _dir: dir,
        store,
        _controller: controller,
        #[cfg(target_os = "linux")]
        logs,
        server: Some(server),
        base,
        root_token: sentinel_auth::token::format(&granted.secret),
        dev,
        tenant,
        root,
        repo,
        github,
    }
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Value,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
    fn text(&self) -> &str {
        self.body.as_str().unwrap_or_default()
    }
}

enum Body<'a> {
    None,
    Json(&'a Value),
    Form(&'a str),
}

fn request(method: &str, url: &str, body: Body<'_>, headers: &[(&str, &str)]) -> Reply {
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .build(),
    );
    let response = match method {
        "GET" => {
            let mut r = agent.get(url);
            for (k, v) in headers {
                r = r.header(*k, *v);
            }
            r.call()
        }
        _ => {
            let mut r = match method {
                "POST" => agent.post(url),
                "PUT" => agent.put(url),
                _ => unreachable!(),
            };
            for (k, v) in headers {
                r = r.header(*k, *v);
            }
            match body {
                Body::None => r.send_empty(),
                Body::Json(value) => r
                    .header("content-type", "application/json")
                    .send(value.to_string().as_bytes()),
                Body::Form(form) => r
                    .header("content-type", "application/x-www-form-urlencoded")
                    .send(form.as_bytes()),
            }
        }
    }
    .unwrap();
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_ascii_lowercase(),
                v.to_str().unwrap_or("").to_owned(),
            )
        })
        .collect();
    let text = response.into_body().read_to_string().unwrap_or_default();
    let body = if text.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or(Value::String(text))
    };
    Reply {
        status,
        headers,
        body,
    }
}

fn send(
    d: &Deployment,
    method: &str,
    path: &str,
    body: Body<'_>,
    headers: &[(&str, &str)],
) -> Reply {
    request(method, &format!("{}{path}", d.base), body, headers)
}

fn encode(pairs: &[(&str, &str)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

fn session(d: &Deployment, username: &str) -> String {
    let reply = send(
        d,
        "POST",
        "/api/v1/login",
        Body::Json(&json!({ "username": username, "password": PASSWORD })),
        &[],
    );
    assert_eq!(reply.status, 200, "{}", reply.body);
    reply
        .header("set-cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

fn stepped_root(d: &Deployment) -> [(&'static str, String); 2] {
    let reply = send(
        d,
        "POST",
        "/api/v1/login",
        Body::Json(&json!({ "username": "root", "password": PASSWORD })),
        &[],
    );
    assert_eq!(reply.status, 200, "{}", reply.body);
    let cookie = reply
        .header("set-cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let csrf = reply.body["csrf"].as_str().unwrap().to_owned();
    let proof = send(
        d,
        "POST",
        "/api/v1/step-up",
        Body::Json(&json!({ "method": "password", "code": PASSWORD })),
        &[("cookie", &cookie), ("x-sentinel-csrf", &csrf)],
    );
    assert_eq!(proof.status, 200, "{}", proof.body);
    [("cookie", cookie), ("x-sentinel-csrf", csrf)]
}

fn me(d: &Deployment, access: &str) -> Reply {
    send(
        d,
        "GET",
        "/api/v1/me",
        Body::None,
        &[("authorization", &format!("Bearer {access}"))],
    )
}

fn refresh_http(d: &Deployment, refresh: &str) -> Reply {
    send(
        d,
        "POST",
        "/oauth/token",
        Body::Form(&encode(&[
            ("grant_type", "refresh_token"),
            ("client_id", CLI_CLIENT_ID),
            ("refresh_token", refresh),
        ])),
        &[],
    )
}

fn grant_revoked(d: &Deployment, grant: GrantId) -> bool {
    d.store
        .read(|c| {
            Ok(c.query_row(
                "SELECT revoked_ms IS NOT NULL FROM oauth_grants WHERE id = ?1",
                [grant.as_bytes().as_slice()],
                |r| r.get::<_, bool>(0),
            )?)
        })
        .unwrap()
}

fn refresh_rows(d: &Deployment, grant: GrantId) -> i64 {
    d.store
        .read(|c| {
            Ok(c.query_row(
                "SELECT count(*) FROM oauth_refresh_tokens WHERE grant_id = ?1",
                [grant.as_bytes().as_slice()],
                |r| r.get::<_, i64>(0),
            )?)
        })
        .unwrap()
}

fn assert_no_token_material(what: &str, text: &str) {
    let mut from = 0;
    while let Some(at) = text[from..].find("sntl_") {
        let start = from + at + 5;
        let rest = &text[start..];
        let rest = ["at_", "rt_", "ac_", "dc_"]
            .iter()
            .find_map(|p| rest.strip_prefix(p))
            .unwrap_or(rest);
        let hex = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
        assert!(hex < 16, "token material in {what}: {text}");
        from = start;
    }
    assert!(
        !text.contains("sntl_dc_"),
        "a device code in {what}: {text}"
    );
}

struct Machine {
    dir: tempfile::TempDir,
}

impl Machine {
    fn new() -> Machine {
        Machine {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn config(&self) -> PathBuf {
        self.dir.path().join("config")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sentinel"));
        command
            .env("SENTINEL_CONFIG_DIR", self.config())
            .env("SENTINEL_CREDENTIAL_STORE", "file")
            .env_remove("SENTINEL_TOKEN")
            .env_remove("SENTINEL_SERVER")
            .env_remove("SENTINEL_PROFILE")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn spawn(&self, args: &[&str]) -> Running {
        Running::start(self.command(args).spawn().unwrap())
    }

    fn run(&self, args: &[&str]) -> Out {
        self.spawn(args).finish()
    }

    fn run_env(&self, env: &[(&str, &str)], args: &[&str]) -> Out {
        let mut command = self.command(args);
        for (k, v) in env {
            command.env(k, v);
        }
        Running::start(command.spawn().unwrap()).finish()
    }

    fn credentials(&self, profile: &str) -> Option<Value> {
        let path = self
            .config()
            .join("credentials")
            .join(format!("{profile}.json"));
        std::fs::read(path)
            .ok()
            .map(|b| serde_json::from_slice(&b).unwrap())
    }

    fn write_credentials(&self, profile: &str, blob: &Value) {
        let path = self
            .config()
            .join("credentials")
            .join(format!("{profile}.json"));
        std::fs::write(&path, blob.to_string()).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
    }

    fn profiles(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.config().join("profiles.json")).unwrap())
            .unwrap()
    }

    fn grant(&self, profile: &str) -> GrantId {
        self.profiles()["profiles"][profile]["grant"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    }
}

#[derive(Debug)]
struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

struct Running {
    child: Child,
    lines: Receiver<String>,
    stderr: Arc<Mutex<String>>,
    stdout: thread::JoinHandle<String>,
    stderr_reader: thread::JoinHandle<()>,
}

impl Running {
    fn start(mut child: Child) -> Running {
        let err = child.stderr.take().unwrap();
        let mut out = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        let stderr = Arc::new(Mutex::new(String::new()));
        let collected = Arc::clone(&stderr);
        let stderr_reader = thread::spawn(move || {
            for line in BufReader::new(err).lines() {
                let Ok(line) = line else { break };
                let mut all = collected.lock().unwrap();
                all.push_str(&line);
                all.push('\n');
                let _ = tx.send(line);
            }
        });
        let stdout = thread::spawn(move || {
            let mut text = String::new();
            let _ = out.read_to_string(&mut text);
            text
        });
        Running {
            child,
            lines,
            stderr,
            stdout,
            stderr_reader,
        }
    }

    fn line_with(&self, needle: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) if line.contains(needle) => return line,
                Ok(_) => {}
                Err(_) => panic!(
                    "no stderr line with {needle:?}: {}",
                    self.stderr.lock().unwrap()
                ),
            }
        }
    }

    fn finish(mut self) -> Out {
        let deadline = Instant::now() + PROCESS_LIMIT;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                panic!("the CLI did not finish: {}", self.stderr.lock().unwrap());
            }
            thread::sleep(Duration::from_millis(20));
        };
        let stdout = self.stdout.join().unwrap();
        self.stderr_reader.join().unwrap();
        let stderr = std::mem::take(&mut *self.stderr.lock().unwrap());
        assert_no_token_material("stdout", &stdout);
        assert_no_token_material("stderr", &stderr);
        Out {
            code: status.code().unwrap_or(-1),
            stdout,
            stderr,
        }
    }
}

fn hidden_fields(page: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for piece in page.split("<input type=\"hidden\" name=\"").skip(1) {
        let (name, rest) = piece.split_once('"').unwrap();
        let value = rest
            .strip_prefix(" value=\"")
            .unwrap()
            .split_once('"')
            .unwrap()
            .0
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&");
        out.push((name.to_owned(), value));
    }
    out
}

fn query_of(url: &str) -> Vec<(String, String)> {
    let query = url.split_once('?').map_or("", |(_, q)| q);
    form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect()
}

fn param<'a>(pairs: &'a [(String, String)], name: &str) -> &'a str {
    pairs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
        .unwrap_or_else(|| panic!("no {name} in {pairs:?}"))
}

fn authorize_url(login: &Running, d: &Deployment) -> String {
    let line = login.line_with("/oauth/authorize?");
    let url = line.trim().to_owned();
    assert!(
        url.starts_with(&format!("{}/oauth/authorize?", d.base)),
        "{url}"
    );
    url
}

fn consent_in_browser(d: &Deployment, url: &str, username: &str) {
    let cookie = session(d, username);
    let path = url.strip_prefix(&d.base).unwrap();
    let page = send(d, "GET", path, Body::None, &[("cookie", &cookie)]);
    assert_eq!(page.status, 200, "{}", page.body);
    let mut fields = hidden_fields(page.text());
    assert!(fields.iter().any(|(k, _)| k == "form_token"));
    fields.push(("decision".into(), "approve".into()));
    let pairs: Vec<(&str, &str)> = fields
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let back = send(
        d,
        "POST",
        "/oauth/authorize",
        Body::Form(&encode(&pairs)),
        &[("cookie", &cookie), ("origin", &d.base)],
    );
    assert_eq!(back.status, 303, "{}", back.body);
    let location = back.header("location").unwrap().to_owned();
    assert!(location.starts_with("http://127.0.0.1:"), "{location}");
    let landed = request("GET", &location, Body::None, &[]);
    assert_eq!(landed.status, 200);
    assert!(landed.text().contains("complete"), "{}", landed.text());
}

fn browser_login(d: &Deployment, m: &Machine, username: &str, profile: &str) -> Out {
    browser_login_with(d, m, username, profile, &[])
}

fn browser_login_with(
    d: &Deployment,
    m: &Machine,
    username: &str,
    profile: &str,
    extra: &[&str],
) -> Out {
    let mut args = vec![
        "auth",
        "login",
        "--server",
        &d.base,
        "--profile",
        profile,
        "--no-browser",
    ];
    args.extend_from_slice(extra);
    let login = m.spawn(&args);
    let url = authorize_url(&login, d);
    consent_in_browser(d, &url, username);
    let out = login.finish();
    assert_eq!(out.code, 0, "{out:?}");
    out
}

fn run_list(m: &Machine, profile: &str) -> Out {
    m.run(&[
        "run",
        "list",
        "--tenant",
        "acme",
        "--repo",
        "app",
        "--profile",
        profile,
    ])
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

struct Silent(TcpListener);

impl Silent {
    fn start() -> Silent {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        Silent(listener)
    }
    fn url(&self) -> String {
        format!("http://{}", self.0.local_addr().unwrap())
    }
    fn connections(&self) -> usize {
        let mut n = 0;
        while self.0.accept().is_ok() {
            n += 1;
        }
        n
    }
}

fn not_signed_in_hint(d: &Deployment, profile: &str) -> String {
    format!(
        "not signed in to {base} (profile {profile}); run: sentinel auth login --server {base} --profile {profile}",
        base = d.base
    )
}

#[test]
fn browser_login_then_status_and_commands_work() {
    let d = deployment();
    let m = Machine::new();
    let out = browser_login(&d, &m, "dev", "work");
    assert!(out.stdout.is_empty(), "login prints nothing on stdout");
    assert!(out.stderr.contains("Signed in to"), "{}", out.stderr);
    assert!(out.stderr.contains("as dev"), "{}", out.stderr);

    let status = m.run(&["auth", "status", "--json"]);
    assert_eq!(status.code, 0, "{status:?}");
    let doc: Value = serde_json::from_str(&status.stdout).unwrap();
    assert_eq!(doc["schema"], "sentinel.auth-status/1");
    assert_eq!(doc["profile"], "work");
    assert_eq!(doc["username"], "dev");
    assert_eq!(doc["server"], d.base.as_str());
    assert_eq!(
        (doc["signed_in"].as_bool(), doc["verified"].as_bool()),
        (Some(true), Some(true))
    );
    assert_eq!(doc["store"], "file");

    let runs = run_list(&m, "work");
    assert_eq!(runs.code, 0, "{runs:?}");
    let profiles = std::fs::read_to_string(m.config().join("profiles.json")).unwrap();
    assert!(!profiles.contains("sntl_"), "{profiles}");
    let grant = m.grant("work");
    let grants = d
        .store
        .read(|c| oauth::grants(c, Authority::HostLocal, d.dev, 10))
        .unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!((grants[0].id, grants[0].kind), (grant, GrantKind::Code));
}

fn stdio_list_runs(d: &Deployment, machine: &Machine, profile: &str) -> (Out, Vec<Value>) {
    let input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"stdio-test\",\"version\":\"1\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"list_runs\",\"arguments\":{\"tenant\":\"acme\",\"repo\":\"app\"}}}\n"
    );
    let mut command = machine.command(&["mcp", "--server", &d.base, "--profile", profile]);
    command.stdin(Stdio::piped());
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = Running::start(child).finish();
    let replies = out
        .stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (out, replies)
}

#[test]
fn mcp_stdio_reports_scope_denial_without_starting_an_oauth_redirect_flow() {
    let d = deployment();
    let root = stepped_root(&d);
    let headers = [
        (root[0].0, root[0].1.as_str()),
        (root[1].0, root[1].1.as_str()),
    ];
    let created = send(
        &d,
        "POST",
        "/api/v1/tenants/acme/service-accounts",
        Body::Json(&json!({ "name": "stdio-agent", "role": "operator" })),
        &headers,
    );
    assert_eq!(created.status, 201, "{}", created.body);
    let account = created.body["user"].as_str().unwrap().to_owned();
    let allowed = send(
        &d,
        "PUT",
        &format!("/api/v1/tenants/acme/service-accounts/{account}/repos/app"),
        Body::Json(&json!({ "access": ["read", "run"] })),
        &headers,
    );
    assert_eq!(allowed.status, 200, "{}", allowed.body);
    let issued = send(
        &d,
        "POST",
        &format!("/api/v1/tenants/acme/service-accounts/{account}/grants"),
        Body::Json(&json!({ "name": "stdio", "scope": "logs:read" })),
        &headers,
    );
    assert_eq!(issued.status, 201, "{}", issued.body);
    let machine = Machine::new();
    let file = machine.dir.path().join("stdio.grant");
    std::fs::write(&file, issued.body["refresh_token"].as_str().unwrap()).unwrap();
    let login = machine.run(&[
        "auth",
        "login",
        "--server",
        &d.base,
        "--profile",
        "stdio",
        "--grant-file",
        file.to_str().unwrap(),
    ]);
    assert_eq!(login.code, 0, "{login:?}");
    let grant = machine.grant("stdio");
    let grants_before: i64 = d
        .store
        .read(|connection| {
            Ok(connection.query_row("SELECT count(*) FROM oauth_grants", [], |row| row.get(0))?)
        })
        .unwrap();

    let (out, replies) = stdio_list_runs(&d, &machine, "stdio");
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(replies.len(), 2, "{out:?}");
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(replies[1]["id"], 2);
    let refusal = &replies[1]["result"]["structuredContent"];
    assert_eq!(replies[1]["result"]["isError"], true, "{refusal}");
    assert_eq!(refusal["code"], "forbidden", "{refusal}");
    assert_eq!(refusal["details"]["scope"], "runs:read", "{refusal}");

    d.store
        .writer()
        .write(move |tx| oauth::revoke_grant(tx, Authority::HostLocal, grant, UnixMillis::now()))
        .unwrap();
    let (revoked, replies) = stdio_list_runs(&d, &machine, "stdio");
    assert_eq!(revoked.code, 0, "{revoked:?}");
    assert_eq!(replies.len(), 2, "{revoked:?}");
    let refused = &replies[1]["result"]["structuredContent"];
    assert_eq!(replies[1]["result"]["isError"], true, "{refused}");
    assert_eq!(refused["code"], "client_unauthenticated", "{refused}");
    let message = refused["message"].as_str().unwrap();
    assert!(message.contains("invalid_grant"), "{message}");
    assert!(
        message.contains("run: sentinel auth login"),
        "the fix is a local sign-in: {message}"
    );
    for text in [&out.stdout, &out.stderr, &revoked.stdout, &revoked.stderr] {
        assert!(!text.contains("/oauth/authorize"), "{text}");
        assert!(!text.contains("/device"), "{text}");
    }
    let grants_after: i64 = d
        .store
        .read(|connection| {
            Ok(connection.query_row("SELECT count(*) FROM oauth_grants", [], |row| row.get(0))?)
        })
        .unwrap();
    assert_eq!(grants_before, grants_after);
    assert!(grant_revoked(&d, grant));
}

const CLI_SECRET: &[u8] = b"cli-provisioned-secret-plaintext";

/// A deployment whose CLI_TOKEN was set and bound to a job's step through the CLI by a delegated writer.
fn deployment_with_a_cli_secret() -> Deployment {
    let d = deployment();
    let root = Principal::new(d.root, P::ALL, None, None);
    let repo = d.repo;
    let dev = d.dev;
    d.store
        .writer()
        .write(move |tx| {
            auth::set_repo_grant(
                tx,
                root,
                repo,
                dev,
                P::READ.union(P::RUN).union(P::WRITE_SECRETS),
            )
        })
        .unwrap();
    let machine = Machine::new();
    let reader_login = browser_login(&d, &machine, "dev", "reader");
    assert_eq!(reader_login.code, 0, "{reader_login:?}");
    let value = CLI_SECRET;
    let input = machine.config().join("secret.txt");
    std::fs::write(&input, value).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&input, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let input = input.to_str().unwrap();
    let denied = machine.run(&[
        "secret",
        "--profile",
        "reader",
        "set",
        "CLI_TOKEN",
        "--tenant",
        "acme",
        "--repo",
        "app",
        "--file",
        input,
        "--if-version",
        "0",
    ]);
    assert_eq!(denied.code, 3, "{denied:?}");
    assert!(!denied.stdout.contains(std::str::from_utf8(value).unwrap()));
    assert!(!denied.stderr.contains(std::str::from_utf8(value).unwrap()));

    let writer_login = browser_login_with(
        &d,
        &machine,
        "dev",
        "writer",
        &["--scope", "secrets:metadata secrets:write"],
    );
    assert_eq!(writer_login.code, 0, "{writer_login:?}");
    let created = machine.run(&[
        "secret",
        "--profile",
        "writer",
        "--output",
        "json",
        "set",
        "CLI_TOKEN",
        "--tenant",
        "acme",
        "--repo",
        "app",
        "--file",
        input,
        "--if-version",
        "0",
    ]);
    assert_eq!(created.code, 0, "{created:?}");
    let metadata: Value = serde_json::from_str(&created.stdout).unwrap();
    assert_eq!(metadata["name"], "CLI_TOKEN");
    assert_eq!(metadata["version"], 1);
    assert!(!created.stdout.contains(std::str::from_utf8(value).unwrap()));
    assert!(!created.stderr.contains(std::str::from_utf8(value).unwrap()));

    let described = machine.run(&[
        "secret",
        "--profile",
        "writer",
        "--output",
        "json",
        "describe",
        "CLI_TOKEN",
        "--tenant",
        "acme",
        "--repo",
        "app",
    ]);
    assert_eq!(described.code, 0, "{described:?}");
    assert_eq!(
        serde_json::from_str::<Value>(&described.stdout).unwrap()["version"],
        1
    );
    assert!(
        !described
            .stdout
            .contains(std::str::from_utf8(value).unwrap())
    );
    assert!(
        !described
            .stderr
            .contains(std::str::from_utf8(value).unwrap())
    );

    let bound = machine.run(&[
        "secret",
        "--profile",
        "writer",
        "--output",
        "json",
        "bind",
        "CLI_TOKEN",
        "--tenant",
        "acme",
        "--repo",
        "app",
        "--job",
        "use",
        "--step",
        "read",
    ]);
    assert_eq!(bound.code, 0, "{bound:?}");
    let binding: Value = serde_json::from_str(&bound.stdout).unwrap();
    assert_eq!(
        (&binding["job"], &binding["step"]),
        (&json!("use"), &json!("read"))
    );
    let listed = machine.run(&[
        "secret",
        "--profile",
        "writer",
        "--output",
        "json",
        "bindings",
        "--tenant",
        "acme",
        "--repo",
        "app",
    ]);
    assert_eq!(listed.code, 0, "{listed:?}");
    let listed: Value = serde_json::from_str(&listed.stdout).unwrap();
    assert_eq!(listed["bindings"][0]["name"], "CLI_TOKEN");
    assert!(!format!("{listed}").contains(std::str::from_utf8(value).unwrap()));
    d
}

#[test]
fn a_delegated_cli_writer_can_provision_a_secret_for_a_job_without_disclosure() {
    deployment_with_a_cli_secret();
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_secret_provisioned_through_the_cli_reaches_a_rootless_job() {
    assert!(
        std::env::var_os("SENTINEL_PODMAN_TESTS").is_some(),
        "set SENTINEL_PODMAN_TESTS=1 as a rootless Podman account"
    );
    let d = deployment_with_a_cli_secret();
    secret_runtime::use_cli_secret_in_rootless_job(&d, CLI_SECRET);
}

#[test]
fn a_github_only_account_signs_the_cli_in_through_github() {
    let d = deployment_with(true);
    let github = d.github.as_ref().unwrap();
    let now = UnixMillis::now();
    let tenant = d.tenant;
    let invitation = d
        .store
        .writer()
        .write(move |tx| {
            registration::invite(
                tx,
                Authority::HostLocal,
                Terms {
                    tenant: Some(tenant),
                    role: Some(Role::Operator),
                    identity: Some(("github", "4242")),
                    ..Terms::default()
                },
                now,
            )
        })
        .unwrap();
    let octo = match registration::register(
        &d.store,
        Applicant::External {
            tenant: None,
            display_name: "Octo",
            provider: "github",
            subject: "4242",
        },
        Some(&invitation.secret),
        now,
    )
    .unwrap()
    {
        Admission::Admitted(user) => user,
        other => panic!("{other:?}"),
    };
    let (root, repo) = (d.root, d.repo);
    d.store
        .writer()
        .write(move |tx| {
            let admin = Principal::new(root, P::ALL, None, None);
            auth::set_repo_grant(tx, admin, repo, octo, P::READ.union(P::RUN))
        })
        .unwrap();
    github.sign_in_as(Some(Account {
        id: 4242,
        login: "octo".into(),
        email: "octo@example.com".into(),
    }));

    let m = Machine::new();
    let login = m.spawn(&[
        "auth",
        "login",
        "--server",
        &d.base,
        "--profile",
        "gh",
        "--no-browser",
    ]);
    let url = authorize_url(&login, &d);
    let mut pages = Vec::new();
    let page = request("GET", &url, Body::None, &[]);
    assert_eq!(page.status, 200);
    let text = page.text();
    let at = text
        .find("id=\"sentinel-github\" href=\"")
        .expect("a GitHub link")
        + 27;
    let start = text[at..].split('"').next().unwrap().replace("&amp;", "&");
    pages.push(text.to_owned());
    let started = request("GET", &start, Body::None, &[]);
    assert_eq!(started.status, 303);
    let signin_cookie = started
        .header("set-cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let at_github = request("GET", started.header("location").unwrap(), Body::None, &[]);
    assert_eq!(at_github.status, 302);
    let callback = at_github.header("location").unwrap().to_owned();
    let back = request(
        "GET",
        &callback,
        Body::None,
        &[("cookie", &signin_cookie), ("sec-fetch-site", "cross-site")],
    );
    assert_eq!(back.status, 200, "{}", back.text());
    pages.push(back.text().to_owned());
    let at = back.text().find("url=").unwrap() + 4;
    let hop = back.text()[at..].split('"').next().unwrap().to_owned();
    assert_eq!(hop, "/auth/github/finish");
    let done = request(
        "GET",
        &format!("{}{hop}", d.base),
        Body::None,
        &[
            ("cookie", &signin_cookie),
            ("sec-fetch-site", "same-origin"),
        ],
    );
    assert_eq!(done.status, 200, "{}", done.text());
    let session = done
        .headers
        .iter()
        .find(|(k, v)| k == "set-cookie" && v.starts_with("__Host-sentinel_session="))
        .map(|(_, v)| v.split(';').next().unwrap().to_owned())
        .expect("a session");
    pages.push(done.text().to_owned());
    let at = done.text().find("url=").unwrap() + 4;
    let target = done.text()[at..]
        .split('"')
        .next()
        .unwrap()
        .replace("&amp;", "&");
    assert_eq!(format!("{}{target}", d.base), url);

    let consent = request("GET", &url, Body::None, &[("cookie", &session)]);
    assert_eq!(consent.status, 200, "{}", consent.text());
    pages.push(consent.text().to_owned());
    let mut fields = hidden_fields(consent.text());
    fields.push(("decision".into(), "approve".into()));
    let pairs: Vec<(&str, &str)> = fields
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let back = send(
        &d,
        "POST",
        "/oauth/authorize",
        Body::Form(&encode(&pairs)),
        &[("cookie", &session), ("origin", &d.base)],
    );
    assert_eq!(back.status, 303, "{}", back.body);
    let landed = request("GET", back.header("location").unwrap(), Body::None, &[]);
    assert_eq!(landed.status, 200);
    let out = login.finish();
    assert_eq!(out.code, 0, "{out:?}");
    assert!(out.stderr.contains("Signed in to"), "{}", out.stderr);

    let runs = run_list(&m, "gh");
    assert_eq!(runs.code, 0, "{runs:?}");
    let status = m.run(&["auth", "status", "--json"]);
    assert_eq!(status.code, 0, "{status:?}");
    let doc: Value = serde_json::from_str(&status.stdout).unwrap();
    assert_eq!(doc["signed_in"], true);
    let grants = d
        .store
        .read(|c| oauth::grants(c, Authority::HostLocal, octo, 10))
        .unwrap();
    assert_eq!(grants.len(), 1);

    for text in pages.iter().chain([
        &out.stdout,
        &out.stderr,
        &runs.stdout,
        &runs.stderr,
        &status.stdout,
    ]) {
        assert_no_token_material("a GitHub sign-in page or output", text);
        assert!(!text.contains("gho_") && !text.contains("ghcode"), "{text}");
        assert!(!text.contains(GITHUB_SECRET), "{text}");
        for token in github.issued_tokens() {
            assert!(!text.contains(&token), "{text}");
        }
    }
}

#[test]
fn device_login_is_approved_on_the_device_page_and_never_shows_the_device_code() {
    let d = deployment();
    let m = Machine::new();
    let login = m.spawn(&[
        "auth",
        "login",
        "--device",
        "--server",
        &d.base,
        "--profile",
        "box",
    ]);
    let line = login.line_with("enter the code ");
    let display = line
        .split("enter the code ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    let user_code = forms::normalize_user_code(&display).unwrap();
    let cookie = session(&d, "dev");
    let page = send(
        &d,
        "GET",
        &format!("/device?user_code={user_code}"),
        Body::None,
        &[("cookie", &cookie)],
    );
    assert_eq!(page.status, 200, "{}", page.text());
    assert!(!page.text().contains("sntl_dc_"));
    let at = page.text().find("name=\"form_token\" value=\"").unwrap() + 25;
    let token = page.text()[at..at + 64].to_owned();
    let scopes: Vec<String> = [
        "runs:read",
        "runs:write",
        "logs:read",
        "artifacts:read",
        "cache:read",
    ]
    .iter()
    .map(|s| format!("scope_{s}"))
    .collect();
    let mut form = vec![
        ("user_code", user_code.as_str()),
        ("form_token", token.as_str()),
        ("action", "approve"),
    ];
    form.extend(scopes.iter().map(|s| (s.as_str(), "1")));
    let done = send(
        &d,
        "POST",
        "/device",
        Body::Form(&encode(&form)),
        &[("cookie", &cookie), ("origin", &d.base)],
    );
    assert_eq!(done.status, 200, "{}", done.text());
    assert!(!done.text().contains("sntl_dc_"));
    let out = login.finish();
    assert_eq!(out.code, 0, "{out:?}");
    assert!(out.stderr.contains(&display), "the user code is shown");
    assert!(out.stderr.contains("Signed in to"), "{}", out.stderr);
    let runs = run_list(&m, "box");
    assert_eq!(runs.code, 0, "{runs:?}");
    let grants = d
        .store
        .read(|c| oauth::grants(c, Authority::HostLocal, d.dev, 10))
        .unwrap();
    assert_eq!(grants[0].kind, GrantKind::Device);
}

#[test]
fn untrusted_redirects_wrong_verifiers_and_foreign_audiences_are_refused() {
    let d = deployment();
    let cookie = session(&d, "dev");
    let verifier = pkce::verifier();
    let challenge = pkce::challenge(&verifier);
    let authorize = |redirect: &str, extra: &[(&str, &str)]| {
        let mut pairs = vec![
            ("response_type", "code"),
            ("client_id", CLI_CLIENT_ID),
            ("redirect_uri", redirect),
            ("state", "s1"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        for (name, value) in extra {
            pairs.retain(|(k, _)| k != name);
            pairs.push((name, value));
        }
        send(
            &d,
            "GET",
            &format!("/oauth/authorize?{}", encode(&pairs)),
            Body::None,
            &[("cookie", &cookie)],
        )
    };
    for redirect in [
        "http://localhost:49152/callback",
        "https://127.0.0.1:49152/callback",
        "http://127.0.0.1:49152/other",
        "http://127.0.0.1:49152/callback?x=1",
        "https://evil.example/callback",
    ] {
        let reply = authorize(redirect, &[]);
        assert_eq!(reply.status, 400, "{redirect}");
        assert!(reply.header("location").is_none(), "{redirect}");
    }
    let good = "http://127.0.0.1:49152/callback";
    for (extra, error) in [
        (
            vec![("resource", "https://other.example/api/v1")],
            "invalid_target",
        ),
        (vec![("code_challenge_method", "plain")], "invalid_request"),
    ] {
        let reply = authorize(good, &extra);
        assert_eq!(reply.status, 303);
        let back = query_of(reply.header("location").unwrap());
        assert_eq!(param(&back, "error"), error);
        assert_eq!(param(&back, "iss"), d.base.as_str());
    }
    let page = authorize(good, &[("resource", &format!("{}/api/v1", d.base))]);
    assert_eq!(page.status, 200);
    let mut fields = hidden_fields(page.text());
    fields.push(("decision".into(), "approve".into()));
    let pairs: Vec<(&str, &str)> = fields
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let back = send(
        &d,
        "POST",
        "/oauth/authorize",
        Body::Form(&encode(&pairs)),
        &[("cookie", &cookie), ("origin", &d.base)],
    );
    let code = param(&query_of(back.header("location").unwrap()), "code").to_owned();
    let exchange = |verifier: &str| {
        send(
            &d,
            "POST",
            "/oauth/token",
            Body::Form(&encode(&[
                ("grant_type", "authorization_code"),
                ("client_id", CLI_CLIENT_ID),
                ("code", &code),
                ("redirect_uri", good),
                ("code_verifier", verifier),
            ])),
            &[],
        )
    };
    assert_eq!(exchange(&pkce::verifier()).body["error"], "invalid_grant");
    assert_eq!(exchange(&verifier).body["error"], "invalid_grant", "spent");
    let minted = oauth::issue_grant_trusted(
        &d.store,
        NewGrant {
            user: d.dev,
            client_id: CLI_CLIENT_ID,
            kind: GrantKind::Code,
            scopes: Scopes::CLI_DEFAULT,
            tenant: None,
            repo: None,
            audience: Audience::Api,
            name: None,
            lifetime_ms: oauth::LOGIN_GRANT_MS,
            created_by: None,
            created_session: None,
        },
        UnixMillis::now(),
    )
    .unwrap();
    let refresh = forms::format(Kind::Refresh, &minted.refresh);
    let access = forms::format(Kind::Access, &minted.access);
    let refused = me(&d, &refresh);
    assert_eq!(refused.status, 401);
    assert!(refused.header("www-authenticate").is_some());
    assert_eq!(refresh_http(&d, &access).body["error"], "invalid_grant");
    assert_eq!(me(&d, &access).status, 200);
}

#[test]
fn the_cli_refuses_a_callback_with_the_wrong_state_or_issuer() {
    let d = deployment();
    let m = Machine::new();
    let fake_code = forms::format(Kind::Code, &Secret::generate());
    for (what, wrong_state, iss) in [
        ("state", true, d.base.clone()),
        ("issuer", false, "http://127.0.0.1:1".to_owned()),
    ] {
        let login = m.spawn(&["auth", "login", "--server", &d.base, "--no-browser"]);
        let url = authorize_url(&login, &d);
        let pairs = query_of(&url);
        let redirect = param(&pairs, "redirect_uri").to_owned();
        let state = if wrong_state {
            "0".repeat(64)
        } else {
            param(&pairs, "state").to_owned()
        };
        let callback = format!(
            "{redirect}?{}",
            encode(&[("code", &fake_code), ("state", &state), ("iss", &iss)])
        );
        let landed = request("GET", &callback, Body::None, &[]);
        assert_eq!(landed.status, 400, "{what}");
        assert!(landed.text().contains("did not complete"), "{what}");
        if wrong_state {
            let own = format!(
                "{redirect}?{}",
                encode(&[
                    ("code", &fake_code),
                    ("state", param(&pairs, "state")),
                    ("iss", "http://127.0.0.1:1"),
                ])
            );
            assert_eq!(request("GET", &own, Body::None, &[]).status, 400);
        }
        let out = login.finish();
        assert_eq!(out.code, 3, "{what}: {out:?}");
        assert!(!out.stderr.contains(&fake_code), "the code is never echoed");
        assert!(
            !m.config().join("profiles.json").exists(),
            "{what}: nothing saved"
        );
    }
    let grants = d
        .store
        .read(|c| oauth::grants(c, Authority::HostLocal, d.dev, 10))
        .unwrap();
    assert!(grants.is_empty());
}

#[test]
fn four_processes_on_a_nearly_expired_profile_refresh_exactly_once() {
    let d = deployment();
    let m = Machine::new();
    browser_login(&d, &m, "dev", "race");
    let grant = m.grant("race");
    assert_eq!(refresh_rows(&d, grant), 1);
    let mut blob = m.credentials("race").unwrap();
    blob["access_expires_ms"] = json!(now_ms());
    m.write_credentials("race", &blob);
    let racers: Vec<Running> = (0..4)
        .map(|_| {
            m.spawn(&[
                "run",
                "list",
                "--tenant",
                "acme",
                "--repo",
                "app",
                "--profile",
                "race",
            ])
        })
        .collect();
    for racer in racers {
        let out = racer.finish();
        assert_eq!(out.code, 0, "{out:?}");
    }
    assert_eq!(refresh_rows(&d, grant), 2, "exactly one successor");
    assert!(!grant_revoked(&d, grant));
    let stored = m.credentials("race").unwrap();
    assert_ne!(stored["refresh"], blob["refresh"]);
    assert!(stored["access_expires_ms"].as_u64().unwrap() > now_ms() + 60_000);
    assert_eq!(run_list(&m, "race").code, 0);
}

fn trusted_grant(d: &Deployment) -> oauth::Minted {
    oauth::issue_grant_trusted(
        &d.store,
        NewGrant {
            user: d.dev,
            client_id: CLI_CLIENT_ID,
            kind: GrantKind::Code,
            scopes: Scopes::CLI_DEFAULT,
            tenant: None,
            repo: None,
            audience: Audience::Api,
            name: None,
            lifetime_ms: oauth::LOGIN_GRANT_MS,
            created_by: None,
            created_session: None,
        },
        UnixMillis::now(),
    )
    .unwrap()
}

#[test]
fn a_lost_refresh_response_is_recovered_inside_the_grace_window_and_replayed_outside_it() {
    let d = deployment();
    let minted = trusted_grant(&d);
    let first = forms::format(Kind::Refresh, &minted.refresh);
    let lost = refresh_http(&d, &first);
    assert_eq!(lost.status, 200, "{}", lost.body);
    let lost_access = lost.body["access_token"].as_str().unwrap().to_owned();
    let retry = refresh_http(&d, &first);
    assert_eq!(retry.status, 200, "{}", retry.body);
    let access = retry.body["access_token"].as_str().unwrap().to_owned();
    let second = retry.body["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(second, lost.body["refresh_token"].as_str().unwrap());
    assert_eq!(me(&d, &access).status, 200);
    assert_eq!(me(&d, &lost_access).status, 401, "the lost pair is dead");
    assert!(!grant_revoked(&d, minted.grant));
    let third = refresh_http(&d, &second);
    assert_eq!(third.status, 200);
    let access = third.body["access_token"].as_str().unwrap().to_owned();
    let latest = third.body["refresh_token"].as_str().unwrap().to_owned();
    let late = oauth::refresh(
        &d.store,
        CLI_CLIENT_ID,
        &forms::parse(Kind::Refresh, &second).unwrap(),
        None,
        None,
        UnixMillis(UnixMillis::now().0 + oauth::ROTATION_GRACE_MS + 1_000),
    );
    assert_matches!(late, Err(RefreshError::Replay));
    assert!(grant_revoked(&d, minted.grant));
    assert_eq!(me(&d, &access).status, 401);
    assert_eq!(refresh_http(&d, &latest).body["error"], "invalid_grant");
    let audit = d.store.read(|c| local_auth::recent_audit(c, 5)).unwrap();
    assert!(audit.iter().any(|a| a.event == Event::OAuthRefreshReplay));
}

#[test]
fn a_superseded_or_twice_used_refresh_token_revokes_its_grant() {
    let d = deployment();
    let minted = trusted_grant(&d);
    let first = forms::format(Kind::Refresh, &minted.refresh);
    let lost = refresh_http(&d, &first);
    let superseded = lost.body["refresh_token"].as_str().unwrap().to_owned();
    let recovered = refresh_http(&d, &first);
    assert_eq!(recovered.status, 200);
    let access = recovered.body["access_token"].as_str().unwrap().to_owned();
    let replay = refresh_http(&d, &superseded);
    assert_eq!(
        (replay.status, replay.body["error"].as_str()),
        (400, Some("invalid_grant"))
    );
    assert!(grant_revoked(&d, minted.grant));
    assert_eq!(me(&d, &access).status, 401);

    let minted = trusted_grant(&d);
    let first = forms::format(Kind::Refresh, &minted.refresh);
    let next = refresh_http(&d, &first);
    let successor = next.body["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(
        refresh_http(&d, &successor).status,
        200,
        "the successor is used"
    );
    assert_eq!(refresh_http(&d, &first).body["error"], "invalid_grant");
    assert!(grant_revoked(&d, minted.grant));
}

#[test]
fn removed_membership_and_suspension_stop_the_cli_with_actionable_exits() {
    let d = deployment();
    let m = Machine::new();
    browser_login(&d, &m, "dev", "p");
    assert_eq!(run_list(&m, "p").code, 0);
    let (tenant, dev) = (d.tenant, d.dev);
    let root = d
        .store
        .read(|c| sentinel_store::lookup::user_by_username(c, "root"))
        .unwrap();
    d.store
        .writer()
        .write(move |tx| {
            auth::remove_membership(
                tx,
                Principal::new(root, P::ALL, None, None),
                tenant,
                dev,
                UnixMillis::now(),
            )
        })
        .unwrap();
    let out = run_list(&m, "p");
    assert_matches!(out.code, 3 | 4, "{out:?}");
    assert!(out.stdout.is_empty());

    let d = deployment();
    let m = Machine::new();
    browser_login(&d, &m, "dev", "p");
    let dev = d.dev;
    d.store
        .writer()
        .write(move |tx| {
            local_auth::set_active(tx, Authority::HostLocal, dev, false, UnixMillis::now())
        })
        .unwrap();
    let out = run_list(&m, "p");
    assert_eq!(out.code, 3, "{out:?}");
    assert!(
        out.stderr.contains(&not_signed_in_hint(&d, "p")),
        "{}",
        out.stderr
    );
    assert!(grant_revoked(&d, m.grant("p")));
}

#[test]
fn a_server_other_than_the_profiles_is_refused_before_any_connection() {
    let d = deployment();
    let m = Machine::new();
    browser_login(&d, &m, "dev", "a");
    let other = Silent::start();
    let b = other.url();
    for (env, args) in [
        (
            vec![],
            vec![
                "run", "list", "--tenant", "acme", "--repo", "app", "--server", &b,
            ],
        ),
        (
            vec![("SENTINEL_SERVER", b.as_str())],
            vec!["run", "list", "--tenant", "acme", "--repo", "app"],
        ),
        (vec![], vec!["auth", "status", "--server", &b]),
        (vec![("SENTINEL_SERVER", b.as_str())], vec!["doctor"]),
    ] {
        let out = m.run_env(&env, &args);
        assert_eq!(out.code, 2, "{args:?} {env:?}: {out:?}");
        assert!(out.stderr.contains(&b), "{}", out.stderr);
    }
    assert_eq!(other.connections(), 0, "B never saw a connection");
    let same = format!("{}/", d.base.to_uppercase().replace("HTTP://", "http://"));
    let out = m.run(&[
        "run", "list", "--tenant", "acme", "--repo", "app", "--server", &same,
    ]);
    assert_eq!(out.code, 0, "{out:?}");
    let localhost = d.base.replace("127.0.0.1", "localhost");
    let out = m.run(&[
        "auth",
        "login",
        "--server",
        &localhost,
        "--profile",
        "b",
        "--no-browser",
    ]);
    assert_eq!(out.code, 2, "{out:?}");
    assert!(out.stderr.contains("issuer"), "{}", out.stderr);
}

#[test]
fn logout_revokes_on_the_server_and_offline_logout_exits_one() {
    let mut d = deployment();
    let m = Machine::new();
    browser_login(&d, &m, "dev", "p");
    let stored = m.credentials("p").unwrap();
    let (access, refresh) = (
        stored["access"].as_str().unwrap().to_owned(),
        stored["refresh"].as_str().unwrap().to_owned(),
    );
    assert_eq!(me(&d, &access).status, 200);
    let out = m.run(&["auth", "logout"]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(me(&d, &access).status, 401);
    assert_eq!(refresh_http(&d, &refresh).body["error"], "invalid_grant");
    assert!(m.credentials("p").is_none(), "the local credential is gone");
    let out = run_list(&m, "p");
    assert_eq!(out.code, 3, "{out:?}");
    assert!(
        out.stderr.contains(&not_signed_in_hint(&d, "p")),
        "{}",
        out.stderr
    );

    browser_login(&d, &m, "dev", "p");
    let grant = m.grant("p");
    d.stop();
    let out = m.run(&["auth", "logout", "--profile", "p"]);
    assert_eq!(out.code, 1, "{out:?}");
    assert!(out.stderr.contains("warning"), "{}", out.stderr);
    assert!(m.credentials("p").is_none());
    assert!(!grant_revoked(&d, grant), "the server never heard of it");
}

#[test]
fn a_service_grant_is_imported_and_used_without_any_prompt() {
    let d = deployment();
    let refused = send(
        &d,
        "POST",
        "/api/v1/tenants/acme/service-accounts",
        Body::Json(&json!({ "name": "deployer", "role": "operator" })),
        &[("authorization", &format!("Bearer {}", d.root_token))],
    );
    assert_eq!(refused.status, 403, "{}", refused.body);
    assert_eq!(refused.body["details"]["step_up"], true);
    let root = stepped_root(&d);
    let headers = [
        (root[0].0, root[0].1.as_str()),
        (root[1].0, root[1].1.as_str()),
    ];
    let created = send(
        &d,
        "POST",
        "/api/v1/tenants/acme/service-accounts",
        Body::Json(&json!({ "name": "deployer", "role": "operator" })),
        &headers,
    );
    assert_eq!(created.status, 201, "{}", created.body);
    let account = created.body["user"].as_str().unwrap().to_owned();
    let allowed = send(
        &d,
        "PUT",
        &format!("/api/v1/tenants/acme/service-accounts/{account}/repos/app"),
        Body::Json(&json!({ "access": ["read", "run"] })),
        &headers,
    );
    assert_eq!(allowed.status, 200, "{}", allowed.body);
    let issued = send(
        &d,
        "POST",
        &format!("/api/v1/tenants/acme/service-accounts/{account}/grants"),
        Body::Json(&json!({ "name": "ci", "scope": "runs:read runs:write" })),
        &headers,
    );
    assert_eq!(issued.status, 201, "{}", issued.body);
    let m = Machine::new();
    let file = m.dir.path().join("agent.token");
    std::fs::write(&file, issued.body["refresh_token"].as_str().unwrap()).unwrap();
    let out = m.run(&[
        "auth",
        "login",
        "--server",
        &d.base,
        "--profile",
        "agent",
        "--grant-file",
        file.to_str().unwrap(),
    ]);
    assert_eq!(out.code, 0, "{out:?}");
    let runs = run_list(&m, "agent");
    assert_eq!(runs.code, 0, "{runs:?}");
    let status = m.run(&["auth", "status", "--json", "--profile", "agent"]);
    let doc: Value = serde_json::from_str(&status.stdout).unwrap();
    assert_eq!(doc["user"], account.as_str());
    assert_eq!(doc["narrowing"]["tenant"], d.tenant.to_string());
    let audit = d.store.read(|c| local_auth::recent_audit(c, 10)).unwrap();
    for event in [Event::ServiceAccountCreated, Event::ServiceGrantIssued] {
        assert!(audit.iter().any(|a| a.event == event), "{event:?}");
    }
}

fn doctor(m: &Machine, env: &[(&str, &str)]) -> (Out, Value) {
    let out = m.run_env(env, &["doctor", "--json"]);
    let doc: Value =
        serde_json::from_str(&out.stdout).unwrap_or_else(|e| panic!("doctor --json: {e}: {out:?}"));
    assert_eq!(doc["schema"], "sentinel.doctor/1");
    (out, doc)
}

fn check<'a>(doc: &'a Value, name: &str) -> &'a Value {
    doc["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no {name} check: {doc}"))
}

#[test]
fn doctor_passes_every_check_for_a_working_profile_and_names_each_fix() {
    let mut d = deployment();
    let m = Machine::new();
    let (out, doc) = doctor(&m, &[]);
    assert_eq!(out.code, 3, "{out:?}");
    assert_eq!(check(&doc, "profile")["ok"], false);
    assert_eq!(
        check(&doc, "profile")["fix"],
        "sentinel auth login --server URL"
    );
    assert_eq!(check(&doc, "health")["skipped"], true);

    browser_login(&d, &m, "dev", "p");
    let grant = m.grant("p");
    let before = refresh_rows(&d, grant);
    let (out, doc) = doctor(&m, &[]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(doc["ok"], true);
    let names: Vec<&str> = doc["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "config_dir",
            "profile",
            "health",
            "issuer",
            "credential_store",
            "access_token",
            "refresh"
        ]
    );
    for c in doc["checks"].as_array().unwrap() {
        assert_eq!(c["ok"], true, "{c}");
        assert!(c["fix"].is_null());
    }
    assert!(
        check(&doc, "access_token")["detail"]
            .as_str()
            .unwrap()
            .contains("dev")
    );
    assert_eq!(
        refresh_rows(&d, grant),
        before + 1,
        "the refresh check rotated once"
    );
    assert!(!grant_revoked(&d, grant));
    let text = m.run(&["doctor"]);
    assert_eq!(text.code, 0, "{text:?}");
    assert_eq!(
        text.stdout.lines().filter(|l| l.starts_with("ok")).count(),
        7
    );

    let blob = m.credentials("p").unwrap();
    std::fs::remove_file(m.config().join("credentials").join("p.json")).unwrap();
    let (out, doc) = doctor(&m, &[]);
    assert_eq!(out.code, 3, "{out:?}");
    let store = check(&doc, "credential_store");
    assert_eq!(store["ok"], false);
    assert_eq!(
        store["fix"],
        format!("sentinel auth login --server {} --profile p", d.base).as_str()
    );
    assert_eq!(check(&doc, "access_token")["skipped"], true);
    m.write_credentials("p", &blob);

    d.stop();
    let (out, doc) = doctor(&m, &[]);
    assert_eq!(out.code, 6, "{out:?}");
    let health = check(&doc, "health");
    assert_eq!(health["ok"], false);
    assert!(health["fix"].as_str().unwrap().contains("/api/v1/health"));
    assert_eq!(
        check(&doc, "credential_store")["ok"],
        true,
        "local checks still run"
    );
    assert_eq!(check(&doc, "refresh")["skipped"], true);
    let error: Value = serde_json::from_str(out.stderr.trim()).unwrap();
    assert_eq!(error["schema"], "sentinel.error/1");
}

// A canary no token shape could produce on its own, so finding it in a report means the value was
// echoed rather than merely resembling a credential.
const STORED_CANARY: &str = "5ec4e7ca5ec4e7ca5ec4e7ca5ec4e7ca5ec4e7ca5ec4e7ca5ec4e7ca5ec4e7ca";

fn assert_no_canary(what: &str, text: &str) {
    assert!(
        !text.contains(STORED_CANARY),
        "doctor echoed a stored token in {what}: {text}"
    );
}

#[test]
fn doctor_never_prints_the_stored_credential() {
    let d = deployment();
    let m = Machine::new();
    browser_login(&d, &m, "dev", "p");
    let now = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let forged = |access_expires: u64, refresh_expires: u64| {
        serde_json::json!({
            "refresh": format!("sntl_rt_{STORED_CANARY}"),
            "access": format!("sntl_at_{STORED_CANARY}"),
            "access_expires_ms": access_expires,
            "refresh_expires_ms": refresh_expires,
        })
    };
    // A token the controller does not know: the access check is refused and the refresh check is
    // `invalid_grant`, so both read the stored value while reporting.
    m.write_credentials("p", &forged(1, now + 60 * 60 * 1000));
    for args in [
        &["doctor", "--json"][..],
        &["doctor"][..],
        &["doctor", "--output", "ndjson"][..],
    ] {
        let out = m.run(args);
        assert_eq!(out.code, 3, "{args:?}: {out:?}");
        assert_no_canary("stdout", &out.stdout);
        assert_no_canary("stderr", &out.stderr);
    }
    let (out, doc) = doctor(&m, &[]);
    assert_eq!(out.code, 3, "{out:?}");
    assert_eq!(check(&doc, "access_token")["ok"], false);
    assert_eq!(check(&doc, "refresh")["ok"], false);
    assert!(
        check(&doc, "refresh")["fix"]
            .as_str()
            .unwrap()
            .contains("auth login")
    );

    // An expired sign-in is refused without asking the controller.
    m.write_credentials("p", &forged(1, 1));
    let (out, doc) = doctor(&m, &[]);
    assert_eq!(out.code, 3, "{out:?}");
    assert_eq!(check(&doc, "credential_store")["ok"], false);
    assert_no_canary("stdout", &out.stdout);
    assert_no_canary("stderr", &out.stderr);

    // A damaged blob is reported as damaged: the bytes read from the store are never the detail.
    let path = m.config().join("credentials").join("p.json");
    std::fs::write(&path, format!("{{\"refresh\":\"sntl_rt_{STORED_CANARY}\"")).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let (out, doc) = doctor(&m, &[]);
    assert_eq!(out.code, 2, "{out:?}");
    let store = check(&doc, "credential_store");
    assert_eq!(store["ok"], false);
    assert!(
        store["detail"].as_str().unwrap().contains("damaged"),
        "{store}"
    );
    assert_no_canary("stdout", &out.stdout);
    assert_no_canary("stderr", &out.stderr);
    let text = m.run(&["doctor"]);
    assert_no_canary("stdout", &text.stdout);
    assert_no_canary("stderr", &text.stderr);
}

#[test]
fn doctor_refuses_a_configuration_directory_inside_a_git_work_tree() {
    let m = Machine::new();
    let repo = m.dir.path().join("repo");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    let inside = repo.join("sentinel");
    let (out, doc) = doctor(&m, &[("SENTINEL_CONFIG_DIR", inside.to_str().unwrap())]);
    assert_eq!(out.code, 2, "{out:?}");
    let config = check(&doc, "config_dir");
    assert_eq!(config["ok"], false);
    assert!(
        config["fix"]
            .as_str()
            .unwrap()
            .contains("SENTINEL_CONFIG_DIR")
    );
    assert_eq!(check(&doc, "profile")["skipped"], true);
    assert!(!Path::new(&inside).exists(), "nothing was created");
}

#[test]
fn a_missing_scope_names_the_login_that_asks_for_it() {
    let d = deployment();
    let m = Machine::new();
    browser_login_with(&d, &m, "dev", "narrow", &["--scope", "runs:read"]);
    assert_eq!(run_list(&m, "narrow").code, 0);
    let run = sentinel_core::RunId::new().to_string();
    let out = m.run(&["artifact", "list", &run, "--profile", "narrow"]);
    assert_eq!(out.code, 3, "{out:?}");
    let expected = format!(
        "sentinel auth login --server {} --profile narrow --scope \"runs:read artifacts:read\"",
        d.base
    );
    assert!(out.stderr.contains(&expected), "{}", out.stderr);
    let out = m.run(&["artifact", "list", &run, "--profile", "narrow", "--json"]);
    let error: Value = serde_json::from_str(out.stderr.trim()).unwrap();
    assert_eq!(
        (error["code"].as_str(), error["details"]["scope"].as_str()),
        (Some("forbidden"), Some("artifacts:read"))
    );
    // Every artifact surface asks for the same scope, and refuses before touching the filesystem.
    let tree = m.dir.path().join("tree");
    let artifact = sentinel_core::ArtifactId::new().to_string();
    for args in [
        vec!["artifact", "show", &run, &artifact, "--profile", "narrow"],
        vec![
            "artifact",
            "download",
            &run,
            &artifact,
            "--path",
            "out/report.txt",
            "--out",
            tree.join("report.txt").to_str().unwrap(),
            "--profile",
            "narrow",
        ],
        vec![
            "artifact",
            "download",
            &run,
            &artifact,
            "--all",
            "--out",
            tree.to_str().unwrap(),
            "--profile",
            "narrow",
        ],
        vec!["artifact", "link", &run, &artifact, "--profile", "narrow"],
    ] {
        let out = m.run(&args);
        assert_eq!(out.code, 3, "{args:?}: {out:?}");
        assert!(out.stderr.contains(&expected), "{args:?}: {}", out.stderr);
    }
    assert!(!tree.exists(), "a refused download wrote nothing");
}

#[cfg(target_os = "linux")]
mod secret_runtime {
    use super::*;
    use sentinel_core::{JobState, Outcome, PoolId, RunId, WorkerId};
    use sentinel_link::{
        session::Capacity,
        worker::{self, Handle},
    };
    use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
    use sentinel_protocol::negotiate::{Arch, Capabilities, Hello, Profile, ProtocolVersion};
    use sentinel_store::{
        dispatch, runs,
        secrets::{self, Scope},
        tenancy::{self, PoolKind},
        workers,
    };
    use sentinel_worker::{executor::Executor, podman};

    const IMAGE: &str = "docker.io/library/busybox";
    const DIGEST: &str = "sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";

    fn git(dir: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Sentinel test")
            .env("GIT_AUTHOR_EMAIL", "sentinel@example.test")
            .env("GIT_COMMITTER_NAME", "Sentinel test")
            .env("GIT_COMMITTER_EMAIL", "sentinel@example.test")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    fn tree_contains(root: &Path, needle: &[u8]) -> std::io::Result<bool> {
        for entry in std::fs::read_dir(root)? {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type()?;
            if kind.is_symlink() {
                continue;
            }
            if kind.is_dir() {
                if tree_contains(&path, needle)? {
                    return Ok(true);
                }
            } else if kind.is_file()
                && std::fs::read(path)?
                    .windows(needle.len())
                    .any(|window| window == needle)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn use_cli_secret_in_rootless_job(d: &Deployment, value: &[u8]) {
        let admin = Principal::new(d.root, P::ALL, None, None);
        let repo_id = d.repo;
        let pool = PoolId::new();
        let tenant = d.tenant;
        let now = UnixMillis::now();
        let enrollment = d
            .store
            .writer()
            .write(move |tx| {
                tenancy::create_pool(
                    tx,
                    Authority::HostLocal,
                    pool,
                    "secret-e2e",
                    PoolKind::Dedicated(tenant),
                    now,
                )?;
                workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, now)
            })
            .unwrap()
            .secret;
        let metadata = d
            .store
            .read(|conn| secrets::describe(conn, admin, Scope::Repo(d.repo), "CLI_TOKEN"))
            .unwrap();

        let source = tempfile::tempdir().unwrap();
        git(source.path(), &["init", "-q", "--initial-branch=main"]);
        std::fs::write(source.path().join("input.txt"), "source\n").unwrap();
        git(source.path(), &["add", "."]);
        git(source.path(), &["commit", "-q", "-m", "source"]);
        let sha = git(source.path(), &["rev-parse", "HEAD"]);
        let yaml = format!(
            "schema: 1\non: [push]\njobs:\n  use:\n    image: {IMAGE}\n    resources: {{ cpu: 1, memory: 128MiB }}\n    secrets: [CLI_TOKEN]\n    cache:\n      - {{ name: token-path, key: token-file, paths: [token] }}\n    artifacts:\n      - {{ name: token-path, paths: [token], when: always }}\n    steps:\n      - id: read\n        run: 'test -n \"$CLI_TOKEN\" && test \"$(cat /run/sentinel-secrets/token)\" = \"$CLI_TOKEN\" && test ! -f \"$SENTINEL_WORKSPACE/token\" && echo \"secret=$CLI_TOKEN\"'\n        secrets: [CLI_TOKEN]\n        secret_files: {{ CLI_TOKEN: token }}\n"
        );
        let spec = RunSpec::new(
            PinnedSource::new(source.path().to_str().unwrap(), &sha, Some("main")).unwrap(),
            compile_str(&yaml).unwrap(),
        )
        .unwrap();
        let run = RunId::new();
        let tenant = d.tenant;
        let ids = d
            .store
            .writer()
            .write(move |tx| {
                let ids = runs::create_run(tx, tenant, repo_id, run, &spec, UnixMillis::now())?;
                // Secrets reach a run only when its provenance names a delivery authenticated at intake.
                let delivery = sentinel_core::DeliveryId::new();
                let delivery_sha = sha.clone();
                tx.execute(
                    "INSERT INTO webhook_deliveries(id, tenant_id, repo_id, provider, external_id,
                        event, ref_name, old_sha, new_sha, state, received_ms, settled_ms, authentication)
                     VALUES (?1, ?2, ?3, 'github', ?4, 'push', 'refs/heads/main', ?5, ?5, 2, ?6, ?6, 2)",
                    rusqlite::params![
                        delivery.as_bytes(),
                        tenant.as_bytes(),
                        repo_id.as_bytes(),
                        delivery.to_string(),
                        delivery_sha,
                        UnixMillis::now().0
                    ],
                )?;
                sentinel_store::provenance::insert(
                    tx,
                    &sentinel_store::provenance::Provenance {
                        tenant,
                        repo: repo_id,
                        trigger: "push".into(),
                        delivery: Some(delivery),
                        provider: Some("github".into()),
                        ref_name: Some("refs/heads/main".into()),
                        old_sha: None,
                        new_sha: None,
                        head_sha: None,
                        base_sha: None,
                        merge_sha: None,
                        pipeline_sha: "0123456789abcdef0123456789abcdef01234567".into(),
                        pipeline_path: Some(".sentinel.yml".into()),
                        pipeline_digest: [0; 16],
                        pr_number: None,
                        group_ref: None,
                    },
                    run,
                    UnixMillis::now(),
                )?;
                runs::resolve_image(tx, tenant, ids[0], DIGEST, "linux/amd64")?;
                Ok(ids)
            })
            .unwrap();
        let job = ids[0];

        let worker_dir = source.path().join("worker");
        std::fs::create_dir(&worker_dir).unwrap();
        let worker_id = WorkerId::new();
        let executor = Executor::start(worker_dir.clone(), worker_id, |_| {}, true).unwrap();
        let handle = Arc::new(Handle::new());
        let config = worker::Config {
            controller: d._controller.local_addr().into(),
            dialed: Default::default(),
            server: d._controller.fingerprint(),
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
                memory_bytes: 1 << 30,
            },
            profile: Profile {
                disk_bytes: 64 << 30,
                ..Profile::default()
            },
            remote_cache: false,
        };
        let identity = Identity::generate("secret-cli-worker").unwrap();
        let worker_thread = {
            let (executor, handle) = (executor.clone(), Arc::clone(&handle));
            sentinel_link::testing::enroll(&d.store, &enrollment, config.worker, &identity)
                .unwrap();
            thread::spawn(move || worker::run(config, identity, &executor, &handle, &|_| {}))
        };
        let connect_deadline = Instant::now() + Duration::from_secs(120);
        while !d._controller.connected().contains(&worker_id) {
            assert!(Instant::now() < connect_deadline, "worker did not connect");
            thread::sleep(Duration::from_millis(25));
        }
        d._controller.wake();

        let state = || {
            d.store
                .read(|conn| sentinel_store::jobs::get_job(conn, tenant, job))
                .unwrap()
        };
        let job_deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let current = state();
            if current.state == JobState::Terminal(Outcome::Passed) {
                break;
            }
            assert!(
                Instant::now() < job_deadline,
                "CLI secret job did not pass: state={:?}, failure={:?}",
                current.state,
                current.failure_class
            );
            thread::sleep(Duration::from_millis(25));
        }
        // The verdict comes before the cleanup, which a worker that stops finishes first.
        handle.stop();
        worker_thread.join().unwrap().unwrap();
        executor.shutdown(Duration::from_secs(60));
        let attempt = d
            .store
            .read(|conn| dispatch::latest_attempt(conn, tenant, job))
            .unwrap()
            .unwrap();
        let tail = d.logs.tail(run, job, attempt, 0, 4096, None).unwrap();
        assert!(tail.complete);
        let log = tail
            .frames
            .iter()
            .flat_map(|frame| frame.bytes.iter().copied())
            .collect::<Vec<_>>();
        let log = String::from_utf8(log).unwrap();
        assert!(log.contains("secret=***"), "{log}");
        assert!(!log.contains(std::str::from_utf8(value).unwrap()));
        let artifacts = d
            .store
            .read(|conn| sentinel_store::artifacts::for_attempt(conn, attempt))
            .unwrap();
        assert_eq!(
            artifacts,
            vec![(
                "token-path".into(),
                sentinel_store::artifacts::State::Absent
            )],
            "the secret mount is outside the workspace artifact path"
        );
        assert!(
            !worker_dir
                .join("secret-delivery")
                .join(attempt.to_string())
                .exists(),
            "attempt secret scratch survived finalization"
        );
        assert!(
            !tree_contains(&worker_dir, value).unwrap(),
            "plaintext appeared in worker scratch or cache files"
        );
        let sealed: Vec<u8> = d
            .store
            .read(|conn| {
                Ok(conn.query_row(
                    "SELECT v.sealed FROM secret_versions v JOIN secrets s ON s.id=v.secret_id
                     WHERE s.id=?1 AND v.version=1",
                    [metadata.id.as_bytes()],
                    |row| row.get(0),
                )?)
            })
            .unwrap();
        assert!(!sealed.windows(value.len()).any(|part| part == value));
        let audit = d
            .store
            .read(|conn| {
                let mut stmt =
                    conn.prepare("SELECT action,result,step FROM secret_audit WHERE secret_id=?1")?;
                Ok(stmt
                    .query_map([metadata.id.as_bytes()], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, Option<String>>(2)?,
                        ))
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?)
            })
            .unwrap();
        assert!(audit.iter().any(|(action, result, step)| {
            action == "use" && result == "ok" && step.as_deref() == Some("read")
        }));
        assert!(!format!("{audit:?}").contains(std::str::from_utf8(value).unwrap()));
        assert!(podman::owned(worker_id).unwrap().is_empty());
    }
}
