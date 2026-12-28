//! The workflow inventory, the label change as a diff, and the pull request that makes it: read from
//! GitHub at a commit, written only by an administrator who just proved who they are.

use std::sync::Arc;

use sentinel_core::{
    RepoId, RunnerPermissions, TenantId, UnixMillis, UserId, WritePermissions,
    auth::{Namespace, Permissions, Principal, Role},
};
use sentinel_github::{fake::FakeGithub, workflows::BRANCH};
use sentinel_link::{controller::Controller, identity::Identity};
use sentinel_protocol::source::{Binding, Credential};
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind},
    local_auth, registration, runner,
    sources::{self, Update},
    sources_forge,
    tokens::{self, Grant},
};
use serde_json::{Value, json};

#[path = "support/cold.rs"]
mod cold;

const PASSWORD: &str = "correct horse battery staple";
const INSTALLATION: u64 = 42;
const ACCOUNT: u64 = 73;
const FORGE_REPO: u64 = 91;
const REMOTE: &str = "https://github.com/account/widget.git";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const LATER: &str = "89abcdef0123456789abcdef0123456789abcdef";
const CI: &str = ".github/workflows/ci.yml";
const REPO: &str = "/api/v1/tenants/acme/repos/widget/workflows";

const WORKFLOW: &str = "name: ci 🚀
on: [push, pull_request]
jobs:
  build:
    runs-on: ubuntu-latest  # hosted
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
        env:
          KEY: ${{ secrets.TEST_KEY }}
  release:
    runs-on: ubuntu-24.04
    environment: production
    steps:
      - run: cargo publish
  mac:
    runs-on: macos-14
    steps:
      - run: cargo test
  moved:
    runs-on: sentinel-4vcpu-ubuntu-2404
    steps:
      - run: cargo test
";

struct Deployment {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    _controller: Controller,
    server: Option<sentinel_api::Server>,
    github: FakeGithub,
    base: String,
    token: String,
    tenant: TenantId,
    repo: RepoId,
    root: UserId,
}

impl Drop for Deployment {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown();
        }
    }
}

/// A throwaway RSA key: the App only signs a JWT the fake never verifies.
fn test_key() -> &'static str {
    static KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let out = std::process::Command::new("openssl")
            .args(["genpkey", "-algorithm", "RSA"])
            .args(["-pkeyopt", "rsa_keygen_bits:2048"])
            .output()
            .expect("the openssl CLI must be installed to generate the test-only App key");
        assert!(out.status.success(), "openssl genpkey failed");
        String::from_utf8(out.stdout).expect("PEM is ASCII")
    })
}

fn snapshot(write: WritePermissions, expected: u64) -> sources_forge::Snapshot<'static> {
    sources_forge::Snapshot {
        app: sentinel_store::github_app::stand_in_id(),
        external_id: INSTALLATION,
        account_id: ACCOUNT,
        login: "account",
        personal: false,
        suspended: false,
        permissions_valid: true,
        runner: RunnerPermissions::ALL,
        write,
        expected,
    }
}

/// A private repository `account/widget` bound to `acme/widget`, runner mode on, and every write
/// permission granted.
fn deployment() -> Deployment {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    sentinel_store::settings::change(
        &store,
        sentinel_store::registration::Authority::HostLocal,
        json!({ "runners": { "classes": ["sentinel-4vcpu-ubuntu-2404"] } }),
        UnixMillis::now(),
    )
    .unwrap();
    let logs = Arc::new(sentinel_store::logs::LogStore::open(dir.path().join("logs")).unwrap());
    let key_path = dir.path().join("master.key");
    sentinel_auth::sealed::Key::create(&key_path).unwrap();
    let key = sentinel_auth::sealed::Key::load(&key_path).unwrap();
    let now = UnixMillis::now();
    let root = local_auth::bootstrap(&store, "root", "Root", PASSWORD.as_bytes(), now).unwrap();
    let (tenant, repo) = (TenantId::new(), RepoId::new());
    let owner = Principal::new(root, Permissions::ALL, None, None);
    store
        .writer()
        .write(move |tx| {
            auth::create_namespace(
                tx,
                owner,
                tenant,
                Namespace::parse("acme").unwrap(),
                NamespaceKind::Organization,
                now,
            )?;
            auth::set_membership(tx, owner, tenant, root, Role::TenantAdmin)?;
            auth::create_repo(tx, owner, tenant, repo, "widget", now)?;
            sentinel_store::github_app::stand_in(tx)?;
            let installation = sources_forge::refresh(tx, snapshot(WritePermissions::ALL, 0), now)?;
            registration::bind_installation_trusted(tx, installation, tenant, now)?;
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
                    forge: Some((installation, FORGE_REPO)),
                },
                &["https://github.com".into()],
                &key,
                now,
            )?;
            runner::set_mode(tx, Authority::HostLocal, tenant, true)
        })
        .unwrap();
    let granted = tokens::provision(
        &store,
        Grant::new(root, "test", Permissions::ALL),
        UnixMillis::now(),
    )
    .unwrap();
    let objects = Arc::new(sentinel_store::objects::Objects::open(dir.path()).unwrap());
    let controller = Controller::start(
        Arc::clone(&store),
        Arc::clone(&logs),
        Arc::clone(&objects),
        Identity::generate("controller").unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let github = FakeGithub::start("unused-oauth-secret");
    github.add_installation(
        INSTALLATION,
        &json!({
            "id": INSTALLATION,
            "app_id": 1,
            "account": {"id": ACCOUNT, "login": "account", "type": "Organization"},
            "suspended_at": null,
            "permissions": {
                "checks": "write",
                "contents": "write",
                "pull_requests": "write",
                "workflows": "write",
            },
        })
        .to_string(),
    );
    visible(&github, true);
    github.commit_workflows("account", "widget", COMMIT, &[("ci.yml", WORKFLOW)]);
    github.push("account", "widget", "main", COMMIT);
    let app = sentinel_github::app::App::new(1, test_key())
        .unwrap()
        .with_endpoint(&github.base())
        .unwrap();
    let server = sentinel_api::Server::start_with(
        sentinel_api::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            store: Arc::clone(&store),
            logs,
            objects,
            controller: controller.handle(),
            secret_key: Some(Arc::new(
                sentinel_auth::sealed::Key::load(&key_path).unwrap(),
            )),
            sessions: local_auth::Policy::default(),
            intake: None,
            public_url: None,
            trusted_proxies: sentinel_api::TrustedProxy::loopback(),
        },
        sentinel_api::Options {
            github_app: sentinel_api::GithubAppSetup {
                web_url: github.base(),
                api_url: github.base(),
                apps: sentinel_github::apps::Apps::only(
                    sentinel_store::github_app::stand_in_id(),
                    Arc::new(app),
                ),
                on_activate: None,
            },
            ..sentinel_api::Options::default()
        },
    )
    .unwrap();
    Deployment {
        base: format!("http://{}", server.local_addr()),
        _dir: dir,
        store,
        _controller: controller,
        server: Some(server),
        github,
        token: format!("Bearer {}", sentinel_auth::token::format(&granted.secret)),
        tenant,
        repo,
        root,
    }
}

fn visible(github: &FakeGithub, private: bool) {
    github.add_repository(
        FORGE_REPO,
        &json!({
            "id": FORGE_REPO,
            "owner": {"id": ACCOUNT, "login": "account"},
            "clone_url": REMOTE,
            "default_branch": "main",
            "private": private,
            "archived": false,
        })
        .to_string(),
    );
}

type Headers<'a> = &'a [(&'a str, &'a str)];

fn send(d: &Deployment, path: &str, body: Option<&Value>, headers: Headers<'_>) -> (u16, Value) {
    let (status, _, body) = exchange(d, path, body, headers);
    (status, body)
}

fn exchange(
    d: &Deployment,
    path: &str,
    body: Option<&Value>,
    headers: Headers<'_>,
) -> (u16, Option<String>, Value) {
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build(),
    );
    let mut request = ureq::http::Request::builder()
        .uri(format!("{}{path}", d.base))
        .method(if body.is_some() { "POST" } else { "GET" })
        .header("content-type", "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = agent
        .run(
            request
                .body(body.map(Value::to_string).unwrap_or_default())
                .unwrap(),
        )
        .unwrap();
    let status = response.status().as_u16();
    let cookie = response
        .headers()
        .get("set-cookie")
        .map(|value| value.to_str().unwrap().to_owned());
    let text = response.into_body().read_to_string().unwrap();
    (
        status,
        cookie,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

/// A browser session, its CSRF token beside it.
struct Session(String, String);

impl Session {
    fn start(d: &Deployment) -> Session {
        let login = json!({"username": "root", "password": PASSWORD});
        let (status, cookie, body) = exchange(d, "/api/v1/login", Some(&login), &[]);
        assert_eq!(status, 200, "{body}");
        let cookie = cookie.unwrap();
        Session(
            cookie.split(';').next().unwrap().to_owned(),
            body["csrf"].as_str().unwrap().to_owned(),
        )
    }

    fn stepped_up(d: &Deployment) -> Session {
        let session = Self::start(d);
        let proof = json!({"method": "password", "code": PASSWORD});
        let (status, body) = send(d, "/api/v1/step-up", Some(&proof), &session.headers());
        assert_eq!(status, 200, "{body}");
        session
    }

    fn headers(&self) -> [(&str, &str); 2] {
        [("cookie", &self.0), ("x-sentinel-csrf", &self.1)]
    }
}

fn read(d: &Deployment, query: &str) -> (u16, Value) {
    let path = format!("{REPO}{query}");
    send(d, &path, None, &[("authorization", &d.token)])
}

fn preview(d: &Deployment, body: &Value) -> (u16, Value) {
    let path = format!("{REPO}/preview");
    send(d, &path, Some(body), &[("authorization", &d.token)])
}

fn chosen(commit: &str, jobs: &[&str]) -> Value {
    let jobs: Vec<Value> = jobs
        .iter()
        .map(|job| json!({"workflow": CI, "job": job}))
        .collect();
    json!({"commit": commit, "jobs": jobs})
}

fn open(d: &Deployment, session: &Session, body: &Value) -> (u16, Value) {
    let path = format!("{REPO}/pull-request");
    send(d, &path, Some(body), &session.headers())
}

fn audit(d: &Deployment) -> Vec<String> {
    let repo = d.repo;
    d.store
        .read(move |c| {
            let mut stmt = c.prepare(
                "SELECT action FROM source_audit
                 WHERE repo_id = ?1 AND action LIKE 'runner_labels%' AND actor IS NOT NULL
                 ORDER BY seq",
            )?;
            let rows = stmt.query_map([repo.as_bytes()], |r| r.get(0))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .unwrap()
}

/// The text of the workflow the change's branch holds.
fn proposed(d: &Deployment) -> Option<String> {
    let head = d.github.branch("account", "widget", BRANCH)?;
    let files = d.github.files(&head);
    files
        .into_iter()
        .find(|(path, _, _)| path == CI)
        .map(|(_, _, text)| text)
}

const HOSTED: &str = "runs-on: ubuntu-latest  # hosted";
const MOVED: &str = "runs-on: sentinel-4vcpu-ubuntu-2404  # hosted";

#[test]
fn the_inventory_says_what_each_job_uses_where_it_can_run_and_what_blocks_it() {
    let d = deployment();
    let deployed = "on: push\njobs:\n  a:\n    runs-on: ubuntu-24.04-8core\n    steps: []\n";
    d.github.commit_workflows(
        "account",
        "widget",
        COMMIT,
        &[
            ("broken.yml", "on: push\njobs: {}\n"),
            ("ci.yml", WORKFLOW),
            ("large.yml", deployed),
        ],
    );
    let (status, body) = read(&d, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["schema"], "sentinel.workflow-inventory/1");
    assert_eq!(body["commit"], COMMIT);
    assert_eq!(body["default_branch"], "main");
    assert_eq!(body["private"], true);
    assert_eq!(body["runner_mode"], true);
    assert_eq!(body["missing"], json!([]));
    let [broken, ci, large] = body["workflows"].as_array().unwrap().as_slice() else {
        panic!("three workflows: {body}");
    };
    // A file nobody can read is named with its reason, and hides nothing.
    assert_eq!(broken["error"], "jobs: expected at least one job");
    assert_eq!(ci["name"], "ci 🚀");
    assert_eq!(ci["events"], json!(["push", "pull_request"]));
    let jobs = ci["jobs"].as_array().unwrap();
    let standing: Vec<&str> = jobs
        .iter()
        .map(|job| job["standing"].as_str().unwrap())
        .collect();
    assert_eq!(standing, ["movable", "movable", "blocked", "sentinel"]);
    assert_eq!(jobs[0]["to"]["label"], "sentinel-4vcpu-ubuntu-2404");
    assert!(jobs[0]["to"]["change"].as_str().unwrap().contains("latest"));
    assert_eq!(jobs[0]["uses"]["actions"], json!(["actions/checkout@v4"]));
    assert_eq!(jobs[0]["uses"]["secrets"], json!(["TEST_KEY"]));
    assert_eq!(jobs[0]["delivers"], json!([]));
    assert_eq!(jobs[1]["uses"]["environment"], "production");
    assert_eq!(jobs[1]["delivers"].as_array().unwrap().len(), 3);
    assert_eq!(jobs[2]["blocked"]["reason"], "macos");
    // The deployment serves one class, so a label for another is not offered.
    assert_eq!(large["jobs"][0]["blocked"]["reason"], "not_served");
    // An older commit is read as it was.
    let old = "on: push\njobs:\n  only:\n    runs-on: ubuntu-24.04\n    steps: []\n";
    d.github
        .commit_workflows("account", "widget", LATER, &[("ci.yml", old)]);
    let (status, body) = read(&d, &format!("?commit={LATER}"));
    assert_eq!((status, &body["commit"]), (200, &json!(LATER)));
    assert_eq!(body["workflows"][0]["jobs"][0]["job"], "only");
    let (status, _) = read(&d, &format!("?commit={}", "f".repeat(40)));
    assert_eq!(status, 404);
    assert_eq!(read(&d, "?commit=main").0, 400);
}

#[test]
fn a_preview_leaves_out_a_job_that_publishes_until_it_is_named() {
    let d = deployment();
    let (status, body) = preview(&d, &json!({}));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["commit"], COMMIT);
    let moved: Vec<&Value> = body["jobs"].as_array().unwrap().iter().collect();
    assert_eq!(moved.len(), 1, "{body}");
    assert_eq!(
        (&moved[0]["workflow"], &moved[0]["job"]),
        (&json!(CI), &json!("build"))
    );
    assert_eq!(body["held"][0]["job"], "release");
    let diff = body["workflows"][0]["diff"].as_str().unwrap();
    assert!(
        diff.contains(&format!("\n-    {HOSTED}\n+    {MOVED}\n")),
        "{diff}"
    );
    assert_eq!(diff.matches("\n-").count(), 1, "one line: {diff}");

    let (status, body) = preview(&d, &chosen(COMMIT, &["release", "release", "moved"]));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["jobs"].as_array().unwrap().len(), 1);
    assert_eq!(body["jobs"][0]["job"], "release");
    assert_eq!(body["held"], json!([]));

    let (status, body) = preview(&d, &chosen(COMMIT, &["mac"]));
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["details"]["reason"], "macos");
    assert_eq!(body["details"]["job"], "mac");
    assert_eq!(preview(&d, &chosen(COMMIT, &["absent"])).0, 400);
    // Nothing was written, and no token that could write was asked for.
    assert!(proposed(&d).is_none() && audit(&d).is_empty());
    let asked = d.github.received().join("\n");
    assert!(!asked.contains(r#""contents":"write""#));
}

#[test]
fn the_pull_request_moves_the_named_jobs_and_a_second_run_replaces_the_choice() {
    let d = deployment();
    let session = Session::stepped_up(&d);
    let (status, body) = open(&d, &session, &chosen(COMMIT, &["build"]));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["pull_request"]["state"], "opened");
    assert_eq!(body["pull_request"]["base"], "main");
    assert_eq!(proposed(&d).unwrap(), WORKFLOW.replace(HOSTED, MOVED));
    let pulls = d.github.pull_requests();
    assert_eq!(pulls.len(), 1);
    assert!(pulls[0].body.contains(
        "| `.github/workflows/ci.yml` | `build` | `ubuntu-latest` | `sentinel-4vcpu-ubuntu-2404` |"
    ));
    assert!(pulls[0].body.contains("press *Revert*"));

    // Naming only the release job puts `build` back and says what the job does.
    let (status, body) = open(&d, &session, &chosen(COMMIT, &["release"]));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["pull_request"]["state"], "updated");
    assert_eq!(body["pull_request"]["number"], 1);
    let text = proposed(&d).unwrap();
    assert!(text.contains(HOSTED) && !text.contains("ubuntu-24.04"));
    let pulls = d.github.pull_requests();
    assert_eq!(pulls.len(), 1);
    assert!(pulls[0].body.contains("**publishes or deploys**"));
    assert_eq!(
        audit(&d),
        [
            "runner_labels_requested",
            "runner_labels_opened",
            "runner_labels_requested",
            "runner_labels_updated"
        ]
    );
}

#[test]
fn a_moved_job_is_never_moved_again() {
    let d = deployment();
    let session = Session::stepped_up(&d);
    let merged = WORKFLOW.replace(HOSTED, MOVED);
    d.github
        .commit_workflows("account", "widget", LATER, &[("ci.yml", &merged)]);
    d.github.push("account", "widget", "main", LATER);
    let (status, body) = open(&d, &session, &chosen(LATER, &["build", "moved"]));
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["details"]["reason"], "no_change");
    assert!(proposed(&d).is_none() && audit(&d).is_empty());
}

#[test]
fn a_preview_of_workflows_that_changed_since_is_refused_and_other_commits_do_not_matter() {
    let d = deployment();
    let session = Session::stepped_up(&d);
    d.github
        .commit_workflows("account", "widget", LATER, &[("ci.yml", WORKFLOW)]);
    d.github.push("account", "widget", "main", LATER);
    let (status, body) = open(&d, &session, &chosen(COMMIT, &["build"]));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["commit"], LATER, "built on the branch as it is now");
    let head = d.github.branch("account", "widget", BRANCH).unwrap();
    assert_eq!(d.github.commit_facts(&head).0, [LATER]);

    let edited = WORKFLOW.replace("cargo test", "cargo nextest run");
    let newest = "c".repeat(40);
    d.github
        .commit_workflows("account", "widget", &newest, &[("ci.yml", &edited)]);
    d.github.push("account", "widget", "main", &newest);
    let (status, body) = open(&d, &session, &chosen(COMMIT, &["build"]));
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["details"]["reason"], "stale");
    assert_eq!(body["details"]["commit"], newest);
}

#[test]
fn only_an_administrator_who_just_proved_it_opens_the_pull_request() {
    let d = deployment();
    let body = chosen(COMMIT, &["build"]);
    let path = format!("{REPO}/pull-request");
    assert_eq!(send(&d, &path, Some(&body), &[]).0, 401);
    // A bearer credential never steps up, and neither does a session that has not.
    let (status, by_token) = send(&d, &path, Some(&body), &[("authorization", &d.token)]);
    assert_eq!(
        (status, &by_token["details"]["step_up"]),
        (403, &json!(true))
    );
    let session = Session::start(&d);
    cold::forget_proof(&d.store, &session.0);
    let (status, cold) = open(&d, &session, &body);
    assert_eq!((status, &cold["details"]["step_up"]), (403, &json!(true)));
    let no_csrf = [("cookie", session.0.as_str())];
    assert_eq!(send(&d, &path, Some(&body), &no_csrf).0, 403);
    // A reader sees nothing either: the inventory costs requests to GitHub and names secrets.
    let reader = tokens::provision(
        &d.store,
        Grant::new(d.root, "reader", Permissions::READ),
        UnixMillis::now(),
    )
    .unwrap();
    let reader = format!("Bearer {}", sentinel_auth::token::format(&reader.secret));
    assert_eq!(send(&d, REPO, None, &[("authorization", &reader)]).0, 403);
    let to_github = d.github.received();
    assert!(to_github.is_empty(), "refused before GitHub is asked");
    assert!(audit(&d).is_empty());
}

#[test]
fn a_repository_whose_moved_jobs_would_never_run_gets_no_pull_request() {
    let d = deployment();
    let session = Session::stepped_up(&d);
    let refused = |reason: &str| {
        let (status, body) = open(&d, &session, &chosen(COMMIT, &["build"]));
        assert_eq!(status, 409, "{body}");
        assert_eq!(body["details"]["reason"], reason, "{body}");
        body
    };
    visible(&d.github, false);
    refused("public");
    visible(&d.github, true);

    let report = |write| {
        d.store
            .writer()
            .write(move |tx| {
                let expected: i64 = tx.query_row(
                    "SELECT MAX(lifecycle_version) FROM installations",
                    [],
                    |r| r.get(0),
                )?;
                sentinel_store::github_app::stand_in(tx)?;
                sources_forge::refresh(tx, snapshot(write, expected as u64), UnixMillis::now())
            })
            .unwrap();
    };
    report(WritePermissions::grants(true, true, false));
    assert_eq!(
        refused("permissions")["details"]["missing"],
        json!(["workflows"])
    );
    // Reading needs none of them, and says what the write would lack.
    let (status, body) = read(&d, "");
    assert_eq!((status, &body["missing"]), (200, &json!(["workflows"])));
    report(WritePermissions::ALL);

    let tenant = d.tenant;
    d.store
        .writer()
        .write(move |tx| runner::set_mode(tx, Authority::HostLocal, tenant, false))
        .unwrap();
    refused("runner_mode_off");
    assert!(proposed(&d).is_none() && audit(&d).is_empty());
}

#[test]
fn a_write_github_or_a_person_stops_is_reported_and_recorded() {
    let d = deployment();
    let session = Session::stepped_up(&d);
    let body = chosen(COMMIT, &["build"]);
    assert_eq!(open(&d, &session, &body).0, 200);
    d.github
        .commit_workflows("account", "widget", LATER, &[("ci.yml", "on: push\n")]);
    d.github.push("account", "widget", BRANCH, LATER);
    let (status, answer) = open(&d, &session, &body);
    assert_eq!(status, 409, "{answer}");
    assert_eq!(answer["details"]["reason"], "branch_changed");
    assert_eq!(
        d.github.branch("account", "widget", BRANCH).as_deref(),
        Some(LATER)
    );
    let steps = audit(&d);
    assert_eq!(
        steps[2..],
        ["runner_labels_requested", "runner_labels_refused"]
    );
}

#[test]
fn text_from_a_workflow_cannot_break_out_of_the_pull_requests_table() {
    let d = deployment();
    let session = Session::stepped_up(&d);
    let name = "a`|b\n\n# c.yml";
    let path = format!(".github/workflows/{name}");
    d.github
        .commit_workflows("account", "widget", COMMIT, &[(name, WORKFLOW)]);
    let body = json!({"commit": COMMIT, "jobs": [{"workflow": path, "job": "build"}]});
    let (status, answer) = open(&d, &session, &body);
    assert_eq!(status, 200, "{answer}");
    let text = &d.github.pull_requests()[0].body;
    assert!(
        text.contains("| `.github/workflows/a  b  # c.yml` | `build` |"),
        "{text}"
    );
}
