//! From a bound GitHub App to a run without a command line: repositories listed and added, a first pipeline offered and
//! opened as a pull request, and a compile error read where the person looks. GitHub is the double whose answers have the
//! shape of its recorded ones; the Git server is a table of what each remote holds.

#[path = "support/cold.rs"]
mod cold;

#[path = "../../sentinel-intake/tests/registry/mod.rs"]
mod registry;

use std::{
    assert_matches,
    collections::HashMap,
    path::Path,
    sync::{Arc, Condvar, Mutex},
    thread,
    time::Duration,
};

use sentinel_core::{
    DeliveryId, RunnerPermissions, TenantId, UnixMillis, UserId, WritePermissions,
    auth::{Namespace, Permissions, Principal, Role},
};
use sentinel_git::{Branches, Error as GitError, FetchedFile, Overview, RefTip};
use sentinel_github::{fake::FakeGithub, workflows::PIPELINE_BRANCH};
use sentinel_intake::{
    Fetch, FileRequest, ListRequest, Lister, Outcome, Resolver,
    poll::TipRequest,
    resolve::{AncestryRequest, MergeRequest},
};
use sentinel_link::{controller::Controller, identity::Identity};
use sentinel_store::{
    Durability, Store,
    auth::{self, NamespaceKind},
    intake, local_auth, registration, sources_forge,
};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery staple";
const INSTALLATION: u64 = 42;
const ACCOUNT: u64 = 73;
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const LATER: &str = "89abcdef0123456789abcdef0123456789abcdef";
/// On main, below [`COMMIT`].
const OLDER: &str = "00112233445566778899aabbccddeeff00112233";
const TENANT: &str = "/api/v1/tenants/acme";
const SECRET: &str = "s3cret-deploy-token";

/// What each remote's default branch holds.
#[derive(Default)]
struct Shown(Mutex<HashMap<String, Overview>>);

impl Shown {
    fn put(&self, remote: &str, file: Option<&str>, root: &[&str]) {
        self.0.lock().unwrap().insert(
            remote.to_owned(),
            Overview {
                branch: Some("main".into()),
                commit: COMMIT.into(),
                file: file.map(|text| text.as_bytes().to_vec()),
                root: root.iter().map(|name| (*name).to_owned()).collect(),
            },
        );
    }
}

/// A Git server that takes a request and answers when it is told to.
const STALLED: &str = "https://configured.example/stalled.git";

#[derive(Default)]
struct Stall {
    /// How many wait, and whether they are let go.
    state: Mutex<(usize, bool)>,
    changed: Condvar,
}

impl Stall {
    fn wait(&self) {
        let mut state = self.state.lock().unwrap();
        state.0 += 1;
        self.changed.notify_all();
        drop(self.changed.wait_while(state, |state| !state.1).unwrap());
    }

    fn until_held(&self, count: usize) {
        let held = self.changed.wait_timeout_while(
            self.state.lock().unwrap(),
            Duration::from_secs(20),
            |state| state.0 < count,
        );
        assert!(!held.unwrap().1.timed_out(), "{count} lookups never waited");
    }

    fn release(&self) {
        self.state.lock().unwrap().1 = true;
        self.changed.notify_all();
    }
}

struct Remotes(Arc<Shown>, Arc<Stall>);

impl Fetch for Remotes {
    fn file_at(&self, request: FileRequest<'_>) -> Result<FetchedFile, GitError> {
        let shown = self.0.0.lock().unwrap();
        let bytes = shown
            .get(request.remote)
            .and_then(|found| found.file.clone());
        bytes.map_or(Err(GitError::Missing), |bytes| {
            Ok(FetchedFile {
                commit: request.sha.to_owned(),
                bytes,
            })
        })
    }

    fn merge_at(&self, _: MergeRequest<'_>) -> Result<FetchedFile, GitError> {
        Err(GitError::Merge)
    }

    fn is_ancestor(&self, request: AncestryRequest<'_>) -> Result<bool, GitError> {
        Ok((request.ancestor, request.tip) == (OLDER, COMMIT))
    }

    fn overview(&self, request: FileRequest<'_>) -> Result<Option<Overview>, GitError> {
        assert!(request.access.is_some());
        if request.remote == STALLED {
            self.1.wait();
        }
        Ok(self.0.0.lock().unwrap().get(request.remote).cloned())
    }

    fn branches(&self, request: FileRequest<'_>) -> Result<Branches, GitError> {
        assert!(request.access.is_some());
        let shown = self.0.0.lock().unwrap();
        Ok(shown.get(request.remote).map_or_default(|found| Branches {
            default: found.branch.clone(),
            tips: ["an-old-one", "main"]
                .map(|name| (name.to_owned(), found.commit.clone()))
                .into(),
        }))
    }
}

/// Every remote has one branch.
struct Main;

impl Lister for Main {
    fn refs(&self, _: &ListRequest<'_>) -> Result<Vec<RefTip>, GitError> {
        Ok(Vec::new())
    }

    fn tip(&self, request: &TipRequest<'_>) -> Result<sentinel_git::Asked, GitError> {
        let tip = (request.ref_name == "refs/heads/main").then(|| RefTip {
            name: request.ref_name.to_owned(),
            oid: COMMIT.to_owned(),
            peeled: None,
        });
        Ok(sentinel_git::Asked {
            tip,
            default: Some("main".into()),
        })
    }

    fn head(&self, _: &ListRequest<'_>) -> Result<Option<String>, GitError> {
        Ok(Some("main".into()))
    }
}

struct Deployment {
    dir: tempfile::TempDir,
    store: Arc<Store>,
    root: UserId,
    _controller: Controller,
    server: Option<sentinel_api::Server>,
    github: FakeGithub,
    registry: registry::Registry,
    shown: Arc<Shown>,
    stall: Arc<Stall>,
    resolver: Arc<Resolver>,
    base: String,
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

fn key(dir: &Path) -> sentinel_auth::sealed::Key {
    sentinel_auth::sealed::Key::load(&dir.join("master.key")).unwrap()
}

/// The organization `account` installed the App with `permissions` and the tenant `acme` holds the installation.
fn deployment_with(writes: WritePermissions) -> Deployment {
    let dir = tempfile::tempdir().unwrap();
    sentinel_auth::sealed::Key::create(&dir.path().join("master.key")).unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let logs = Arc::new(sentinel_store::logs::LogStore::open(dir.path().join("logs")).unwrap());
    let now = UnixMillis::now();
    let root = local_auth::bootstrap(&store, "root", "Root", PASSWORD.as_bytes(), now).unwrap();
    let tenant = TenantId::new();
    let owner = Principal::new(root, Permissions::ALL, None, None);
    store
        .writer()
        .write(move |tx| {
            let slug = Namespace::parse("acme").unwrap();
            auth::create_namespace(tx, owner, tenant, slug, NamespaceKind::Organization, now)?;
            auth::set_membership(tx, owner, tenant, root, Role::TenantAdmin)?;
            sentinel_store::github_app::stand_in(tx)?;
            let installation = sources_forge::refresh(
                tx,
                sources_forge::Snapshot {
                    app: sentinel_store::github_app::stand_in_id(),
                    external_id: INSTALLATION,
                    account_id: ACCOUNT,
                    login: "account",
                    personal: false,
                    suspended: false,
                    permissions_valid: true,
                    runner: RunnerPermissions::NONE,
                    write: writes,
                    expected: 0,
                },
                now,
            )?;
            registration::bind_installation_trusted(tx, installation, tenant, now)
        })
        .unwrap();
    sentinel_store::settings::change(
        &store,
        registration::Authority::HostLocal,
        json!({ "source_destinations": ["https://configured.example"] }),
        now,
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
            "permissions": {"checks": "write", "contents": "write", "pull_requests": "write"},
        })
        .to_string(),
    );
    let app = Arc::new(
        sentinel_github::app::App::new(1, test_key())
            .unwrap()
            .with_endpoint(&github.base())
            .unwrap(),
    );
    let shown = Arc::new(Shown::default());
    let stall = Arc::new(Stall::default());
    let registry = registry::Registry::start();
    let resolver = Arc::new(
        Resolver::new(
            Arc::clone(&store),
            Some(Arc::new(key(dir.path()))),
            sentinel_github::apps::Apps::only(
                sentinel_store::github_app::stand_in_id(),
                Arc::clone(&app),
            ),
            Arc::new(Remotes(Arc::clone(&shown), Arc::clone(&stall))),
            Arc::new(Main),
            dir.path().join("work"),
            sentinel_intake::resolve::Config::default(),
        )
        .unwrap()
        .with_images(Arc::new(sentinel_intake::Images::of_origin(
            &registry.origin,
        ))),
    );
    let server = sentinel_api::Server::start_with(
        sentinel_api::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            store: Arc::clone(&store),
            logs,
            objects,
            controller: controller.handle(),
            secret_key: Some(Arc::new(key(dir.path()))),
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
                    app,
                ),
                on_activate: None,
            },
            sources: Some(sentinel_api::Sources(Arc::clone(&resolver))),
            ..sentinel_api::Options::default()
        },
    )
    .unwrap();
    let base = format!("http://{}", server.local_addr());
    let deployment = Deployment {
        dir,
        store,
        root,
        _controller: controller,
        server: Some(server),
        github,
        registry,
        shown,
        stall,
        resolver,
        base,
    };
    for (id, name, pushed) in [
        (91, "widget", "2026-12-24T10:00:00Z"),
        (92, "docs", "2026-12-25T10:00:00Z"),
        (93, "attic", "2020-01-01T10:00:00Z"),
    ] {
        deployment.publish(id, ACCOUNT, name, pushed);
    }
    // Something of another account that GitHub lists for the installation all the same.
    deployment.publish(94, 999, "foreign", "2026-12-25T10:00:00Z");
    deployment
}

fn deployment() -> Deployment {
    deployment_with(WritePermissions::ALL)
}

impl Deployment {
    fn publish(&self, id: u64, owner: u64, name: &str, pushed: &str) {
        let login = if owner == ACCOUNT { "account" } else { "other" };
        self.github.add_repository(
            id,
            &json!({
                "id": id,
                "name": name,
                "full_name": format!("{login}/{name}"),
                "owner": {"id": owner, "login": login},
                "clone_url": remote(name),
                "default_branch": "main",
                "private": true,
                "fork": false,
                "archived": name == "attic",
                "pushed_at": pushed,
            })
            .to_string(),
        );
    }

    fn call(&self, who: &Session, method: &str, path: &str, body: Value) -> (u16, Value) {
        let (status, _, body) = self.exchange(who.headers(), method, path, &body);
        (status, body)
    }

    fn get(&self, who: &Session, path: &str) -> (u16, Value) {
        self.call(who, "GET", path, Value::Null)
    }

    fn exchange(
        &self,
        headers: [(&str, &str); 2],
        method: &str,
        path: &str,
        body: &Value,
    ) -> (u16, Option<String>, Value) {
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .allow_non_standard_methods(true)
                .build(),
        );
        let mut request = ureq::http::Request::builder()
            .uri(format!("{}{path}", self.base))
            .method(method)
            .header("content-type", "application/json");
        for (name, value) in headers.into_iter().filter(|(_, value)| !value.is_empty()) {
            request = request.header(name, value);
        }
        let body = if body.is_null() {
            String::new()
        } else {
            body.to_string()
        };
        let response = agent.run(request.body(body).unwrap()).unwrap();
        let status = response.status().as_u16();
        let cookie = response
            .headers()
            .get("set-cookie")
            .map(|value| value.to_str().unwrap().to_owned());
        let text = response.into_body().read_to_string().unwrap();
        assert!(!text.contains(SECRET), "an answer holds the credential");
        (
            status,
            cookie,
            serde_json::from_str(&text).unwrap_or(Value::Null),
        )
    }

    fn sign_in(&self) -> Session {
        let login = json!({"username": "root", "password": PASSWORD});
        let none = [("cookie", ""), ("x-sentinel-csrf", "")];
        let (status, cookie, body) = self.exchange(none, "POST", "/api/v1/login", &login);
        assert_eq!(status, 200, "{body}");
        let cookie = cookie.unwrap().split(';').next().unwrap().to_owned();
        cold::forget_proof(&self.store, &cookie);
        Session(cookie, body["csrf"].as_str().unwrap().to_owned())
    }

    fn step_up(&self, who: &Session) {
        let proof = json!({"method": "password", "code": PASSWORD});
        let (status, body) = self.call(who, "POST", "/api/v1/step-up", proof);
        assert_eq!(status, 200, "{body}");
    }

    fn installation(&self, who: &Session) -> String {
        let (status, body) = self.get(who, &format!("{TENANT}/github/installations"));
        assert_eq!(status, 200, "{body}");
        body["installations"][0]["id"].as_str().unwrap().to_owned()
    }

    fn add(&self, who: &Session, ids: &[u64]) -> (u16, Value) {
        let body = json!({"installation": self.installation(who), "repositories": ids});
        self.call(who, "POST", &format!("{TENANT}/github/repositories"), body)
    }

    /// A signed push GitHub delivers, resolved as the intake lane does.
    fn push(&self, id: u64, commit: &str) -> Outcome {
        let store = &self.store;
        let push = json!({
            "ref": "refs/heads/main",
            "before": "0".repeat(40),
            "after": commit,
            "installation": {"id": INSTALLATION},
            "repository": {"id": id},
            "head_commit": {"message": "Add CI", "author": {"name": "Ada"}},
        })
        .to_string();
        let secret = b"a-webhook-secret-value";
        let tag = aws_lc_rs::hmac::sign(
            &aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, secret),
            push.as_bytes(),
        );
        let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        let accepted = sentinel_intake::ingest::github(
            store,
            (sentinel_store::github_app::stand_in_id(), secret),
            "push",
            Some(&format!("push-{commit}-{id}")),
            Some(&format!("sha256={hex}")),
            push.as_bytes(),
            UnixMillis::now(),
        )
        .unwrap();
        let sentinel_intake::Github::Ingested(accepted) = accepted else {
            panic!("{accepted:?}");
        };
        let id: DeliveryId = accepted.id;
        store
            .writer()
            .write(move |tx| intake::resolve_due(tx, UnixMillis::now(), 10))
            .unwrap();
        let delivery = store.read(move |c| intake::get(c, id)).unwrap();
        self.resolver.resolve(&delivery, UnixMillis::now()).unwrap()
    }
}

fn remote(name: &str) -> String {
    let login = if name == "foreign" {
        "other"
    } else {
        "account"
    };
    format!("https://github.com/{login}/{name}.git")
}

/// A browser session, its CSRF token beside it.
struct Session(String, String);

impl Session {
    fn headers(&self) -> [(&str, &str); 2] {
        [("cookie", &self.0), ("x-sentinel-csrf", &self.1)]
    }
}

fn reason(body: &Value) -> &str {
    body["details"]["reason"].as_str().unwrap_or_default()
}

#[test]
fn a_repository_goes_from_the_list_to_a_run_through_the_interface() {
    let d = deployment();
    let who = d.sign_in();
    let list = format!("{TENANT}/github/repositories");
    let (status, body) = d.get(&who, &list);
    assert_eq!(status, 200, "{body}");
    let names: Vec<&str> = body["repositories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|repo| repo["full_name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["account/docs", "account/widget", "account/attic"]);
    assert!(body["repositories"][1]["added"].is_null());

    let (status, body) = d.add(&who, &[91]);
    assert_eq!(
        (status, &body["repositories"][0]["name"]),
        (200, &json!("widget"))
    );
    assert_eq!(d.add(&who, &[91]).1["repositories"][0]["state"], "already");
    assert_eq!(d.get(&who, &list).1["repositories"][1]["added"], "widget");
    let (status, body) = d.add(&who, &[93]);
    assert_eq!((status, reason(&body)), (409, "archived"));
    let (status, body) = d.add(&who, &[94]);
    assert_eq!((status, reason(&body)), (409, "not_visible"));

    // What it lacks is said, with something that fits.
    d.shown.put(&remote("widget"), None, &["Cargo.toml", "src"]);
    d.github.commit_files(
        "account",
        "widget",
        COMMIT,
        &[("Cargo.toml", "100644", b"[package]")],
    );
    d.github.push("account", "widget", "main", COMMIT);
    let page = format!("{TENANT}/repos/widget/pipeline");
    let (status, body) = d.get(&who, &page);
    assert_eq!((status, &body["state"]), (200, &json!("missing")));
    assert_eq!(body["starters"][0]["id"], "rust");
    assert_eq!(
        body["network"], false,
        "no worker gives jobs the network yet"
    );
    assert_eq!(
        body["pull_request"],
        json!({"allowed": true, "missing": []})
    );
    assert_eq!(
        body["new_file_url"],
        "https://github.com/account/widget/new/main?filename=.sentinel.yml"
    );
    let text = body["starters"][0]["text"].as_str().unwrap().to_owned();

    // The pull request, once the person proved who they are; a second one updates it.
    let propose = format!("{page}/pull-request");
    let (status, body) = d.call(&who, "POST", &propose, json!({ "text": text }));
    assert_eq!((status, &body["details"]["step_up"]), (403, &json!(true)));
    d.step_up(&who);
    let (status, body) = d.call(&who, "POST", &propose, json!({ "text": text }));
    assert_eq!(
        (status, &body["pull_request"]["state"]),
        (200, &json!("opened")),
        "{body}"
    );
    let edited = text.replace("--workspace", "--all");
    let (_, body) = d.call(&who, "POST", &propose, json!({ "text": edited }));
    assert_eq!(body["pull_request"]["state"], "updated");
    let head = d
        .github
        .branch("account", "widget", PIPELINE_BRANCH)
        .unwrap();
    let files = d.github.files(&head);
    assert!(
        files
            .iter()
            .any(|(path, _, text)| path == ".sentinel.yml" && *text == edited)
    );
    assert!(
        files
            .iter()
            .any(|(path, _, _)| path == ".github/workflows/Cargo.toml"),
        "the rest stays"
    );
    assert_eq!(d.github.pull_requests().len(), 1);

    // Merged: the push becomes a run whose image is the one the tag named then.
    let digest = format!("sha256:{}", "a".repeat(64));
    d.registry.tag("library/rust:1", &digest);
    d.shown.put(
        &remote("widget"),
        Some(&edited),
        &["Cargo.toml", ".sentinel.yml"],
    );
    let Outcome::Dispatched { run, .. } = d.push(91, LATER) else {
        panic!("no run");
    };
    let (_, body) = d.get(&who, &format!("/api/v1/runs/{run}/sources"));
    assert_eq!(body["images"][0]["image"], "rust:1");
    assert_eq!(body["images"][0]["digest"], digest);
    let (_, body) = d.get(&who, &page);
    assert_eq!(body["state"], "valid");
    assert_eq!(body["pipelines"], json!([{"name": null, "jobs": ["test"]}]));
}

#[test]
fn a_run_is_started_from_the_form_that_the_pipeline_at_that_commit_asks_for() {
    let d = deployment();
    let who = d.sign_in();
    d.add(&who, &[91]);
    let page = format!("{TENANT}/repos/widget/start");
    let (status, body) = d.get(&who, &page);
    assert_eq!((status, &body["state"]), (200, &json!("empty")), "{body}");

    let job = "{image: \"busybox:1\", steps: [{id: s, run: 'true'}]}";
    let text = format!(
        "schema: 1
pipelines:
  test: {{on: [push], jobs: {{unit: {job}}}}}
  deploy:
    on: [manual]
    inputs:
      target: {{type: choice, values: [staging, production], description: Where it goes}}
      count: {{type: integer, min: 1, max: 4, default: 2}}
    jobs: {{ship: {job}}}
"
    );
    d.shown
        .put(&remote("widget"), Some(&text), &[".sentinel.yml"]);
    let digest = format!("sha256:{}", "b".repeat(64));
    d.registry.tag("library/busybox:1", &digest);
    let (_, body) = d.get(&who, &page);
    assert_eq!(body["state"], "valid", "{body}");
    assert_eq!(body["branches"], json!(["main", "an-old-one"]));
    assert_eq!(body["branch"], "main");
    let told: Vec<_> = body["pipelines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|each| (&each["name"], &each["manual"]))
        .collect();
    let (yes, no) = (json!(true), json!(false));
    assert_eq!(told, [(&json!("deploy"), &yes), (&json!("test"), &no)]);
    assert_eq!(
        body["pipelines"][0]["inputs"],
        json!([
            {"name": "count", "type": "integer", "description": null, "default": 2, "min": 1, "max": 4},
            {"name": "target", "type": "choice", "description": "Where it goes", "default": null, "values": ["staging", "production"]},
        ])
    );

    // What was read goes back as it is.
    let start = |inputs: Value| {
        let ask = json!({"source": body["source"], "name": "deploy", "inputs": inputs});
        d.call(&who, "POST", &format!("{TENANT}/repos/widget/runs"), ask)
    };
    let (status, refusal) = start(json!({}));
    assert_eq!(
        (status, &refusal["message"]),
        (400, &json!("inputs.target: required"))
    );
    let (status, run) = start(json!({"target": "staging"}));
    assert_eq!(status, 201, "{run}");
    assert_eq!(
        (&run["trigger"], &run["ref"], &run["sha"]),
        (&json!("manual"), &json!("refs/heads/main"), &json!(COMMIT))
    );

    let (_, other) = d.get(&who, &format!("{page}?branch=an-old-one"));
    assert_eq!(other["source"]["ref"], "refs/heads/an-old-one");
    let (status, none) = d.get(&who, &format!("{page}?branch=a%2Fb"));
    assert_eq!((status, reason(&none)), (409, "no_branch"));
    d.shown.put(&remote("widget"), None, &[]);
    assert_eq!(d.get(&who, &page).1["state"], "missing");
}

#[test]
fn a_compile_error_is_read_with_its_line_in_the_interface() {
    let d = deployment();
    let who = d.sign_in();
    d.add(&who, &[91]);
    let broken = "schema: 1\non: [push]\njobs:\n  test:\n    image: busybox:1\n    steps: [{id: s, run: 'true'}]\n    timeuot: 5m\n";
    d.shown
        .put(&remote("widget"), Some(broken), &[".sentinel.yml"]);
    let (_, body) = d.get(&who, &format!("{TENANT}/repos/widget/pipeline"));
    assert_eq!(body["state"], "invalid");
    assert_eq!(body["error"]["line"], 7);
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("timeuot")
    );

    assert_matches!(
        d.push(91, LATER),
        Outcome::Failed {
            reason: "pipeline_invalid",
            ..
        }
    );
    let (status, body) = d.get(&who, &format!("{TENANT}/repos/widget/deliveries"));
    let row = &body["deliveries"][0];
    assert_eq!((status, &row["reason"]), (200, &json!("pipeline_invalid")));
    assert!(
        row["detail"].as_str().unwrap().starts_with("line 7: "),
        "{row}"
    );
    assert_eq!(row["subject"], "Add CI");
    assert_eq!(row["next_attempt_ms"], Value::Null);
    // No list of runs can show it, so the repository itself says it.
    let (_, home) = d.get(&who, "/api/v1/repositories/summary");
    let unstarted = &home["repositories"][0]["unstarted"];
    assert_eq!(unstarted["reason"], "pipeline_invalid", "{home}");
    assert_eq!(unstarted["detail"], row["detail"]);
    assert_eq!(unstarted["ref"], "refs/heads/main");
    d.shown.put(
        &remote("widget"),
        Some(
            &broken
                .replace("    timeuot: 5m\n", "")
                .replace("busybox:1", &format!("busybox@sha256:{}", "a".repeat(64))),
        ),
        &[".sentinel.yml"],
    );
    let _ = d.push(91, COMMIT);
    let (_, home) = d.get(&who, "/api/v1/repositories/summary");
    assert_eq!(home["repositories"][0]["unstarted"], Value::Null, "{home}");

    let propose = format!("{TENANT}/repos/widget/pipeline/pull-request");
    d.step_up(&who);
    let (status, body) = d.call(&who, "POST", &propose, json!({ "text": broken }));
    assert_eq!(
        (status, &body["details"]["line"]),
        (400, &json!(7)),
        "{body}"
    );
}

/// The fields are those of "List deliveries for an app webhook" in GitHub's REST documentation, the words of `status` those
/// of its page about troubleshooting webhooks.
#[test]
fn a_webhook_that_github_could_not_deliver_is_told_by_the_repository() {
    let d = deployment();
    let who = d.sign_in();
    d.add(&who, &[91, 92]);
    let ask = |name: &str| d.get(&who, &format!("{TENANT}/repos/{name}/undelivered"));
    assert_eq!(ask("widget"), (200, json!({ "undelivered": null })));
    let sent = |id: u64, installation: u64, repository: Option<u64>, status: &str, code: u16| {
        json!({
            "id": id, "guid": format!("guid-{id}"), "delivered_at": "2026-12-25T10:00:00Z", "redelivery": false,
            "duration": 10.0, "status": status, "status_code": code, "event": "push", "action": null,
            "installation_id": installation, "repository_id": repository, "throttled_at": null,
        })
    };
    let listed = |list: &[Value]| {
        d.github.replay(
            "/app/hook/deliveries?per_page=100",
            &json!(list).to_string(),
        )
    };
    listed(&[
        sent(9, INSTALLATION + 1, Some(91), "timed out", 504),
        sent(8, INSTALLATION, Some(92), "OK", 200),
        sent(7, INSTALLATION, Some(91), "failed to connect to host", 502),
        sent(6, INSTALLATION, Some(91), "OK", 200),
    ]);
    assert_eq!(
        ask("widget").1["undelivered"],
        json!({
            "event": "push", "at_ms": 1_798_192_800_000_i64,
            "status": "failed to connect to host", "status_code": 502,
        })
    );
    assert_eq!(ask("docs").1["undelivered"], Value::Null, "it arrived");
    // Later ones that arrived do not hide it, until one of its own attempts did.
    let lost = sent(7, INSTALLATION, Some(91), "timed out", 504);
    let later = sent(8, INSTALLATION, Some(91), "OK", 200);
    listed(&[later.clone(), lost.clone()]);
    assert_eq!(ask("widget").1["undelivered"]["status"], "timed out");
    let mut again = sent(9, INSTALLATION, Some(91), "OK", 200);
    again["guid"] = lost["guid"].clone();
    listed(&[again, later, lost]);
    assert_eq!(ask("widget").1["undelivered"], Value::Null);
    // One about the installation as a whole says it before the first push.
    listed(&[sent(9, INSTALLATION, None, "timed out", 504)]);
    assert_eq!(ask("docs").1["undelivered"]["status"], "timed out");

    // The App is the platform's, and its list as long as the work of every organization.
    let root = d.root;
    d.store
        .writer()
        .write(move |tx| {
            let now = UnixMillis::now();
            auth::provisioning::insert_human(tx, UserId::new(), "other", true, now)?;
            let demote = "UPDATE users SET super_admin = 0 WHERE id = ?1";
            Ok(tx.execute(demote, [root.as_bytes()])?)
        })
        .unwrap();
    assert_eq!(ask("docs"), (200, json!({ "undelivered": null })));
}

#[test]
fn a_removed_repository_returns_with_its_name_and_a_followed_account_says_so() {
    let d = deployment();
    let who = d.sign_in();
    let (_, added) = d.add(&who, &[91, 92]);
    let source = format!("{TENANT}/repos/widget/source");
    assert_eq!(d.call(&who, "DELETE", &source, Value::Null).0, 400);
    let proof = json!({ "proof": { "confirm": "widget", "password": PASSWORD } });
    let (status, body) = d.call(&who, "DELETE", &source, proof);
    assert_eq!(status, 200, "{body}");
    let (_, body) = d.get(&who, &source);
    assert_eq!(
        (&body["revoked"], &body["removed"]),
        (&json!(true), &json!("removed"))
    );
    let (_, listed) = d.get(&who, &format!("{TENANT}/github/repositories"));
    assert_eq!(listed["repositories"][1]["known"], "widget");
    assert!(listed["repositories"][1]["added"].is_null());
    let (_, again) = d.add(&who, &[91]);
    assert_eq!(
        again["repositories"][0]["repository"],
        added["repositories"][0]["repository"]
    );

    let installation = format!("{TENANT}/github/installations/{}", d.installation(&who));
    let (status, body) = d.call(&who, "PUT", &installation, json!({"follow": true}));
    assert_eq!((status, &body["follow"]), (200, &json!(true)));
    assert_eq!(body["repositories"], 2);
    let due = d
        .store
        .read(|c| sentinel_store::github_events::due(c, UnixMillis::now()))
        .unwrap();
    assert!(
        due.is_some(),
        "GitHub is asked at once, not in five minutes"
    );

    cold::forget_proof(&d.store, &who.0);
    let (status, _) = d.call(&who, "DELETE", &installation, Value::Null);
    assert_eq!(status, 403, "releasing an account needs a fresh proof");
    d.step_up(&who);
    let (status, body) = d.call(&who, "DELETE", &installation, Value::Null);
    assert_eq!(status, 200, "{body}");
    let (_, body) = d.get(&who, &source);
    assert_eq!(body["removed"], "access_lost");
}

#[test]
fn a_repository_of_any_git_server_is_added_with_a_credential_nobody_reads_back() {
    let d = deployment();
    let who = d.sign_in();
    let repos = format!("{TENANT}/repos");
    let body = json!({"name": "tool", "source": {
        "remote": "https://git.example.com/team/tool.git",
        "credential": {"kind": "https", "username": "deploy", "secret": SECRET},
        "polling": {"interval_ms": 60_000, "refs": ["refs/heads/main"]},
    }});
    let (status, refused) = d.call(&who, "POST", &repos, body.clone());
    assert_eq!(
        (status, &refused["details"]["step_up"]),
        (403, &json!(true))
    );
    d.step_up(&who);
    let (status, refused) = d.call(&who, "POST", &repos, body.clone());
    assert_eq!((status, reason(&refused)), (409, "destination_not_allowed"));
    let destination = refused["details"]["destination"].clone();
    assert_eq!(destination, "https://git.example.com");
    let approved = json!({ "source_destinations": ["https://configured.example", destination] });
    let (status, changed) = d.call(&who, "PATCH", "/api/v1/admin/settings", approved);
    assert_eq!(status, 200, "{changed}");
    let (status, created) = d.call(&who, "POST", &repos, body.clone());
    assert_eq!(status, 201, "{created}");
    let (status, taken) = d.call(&who, "POST", &repos, body);
    assert_eq!((status, taken["code"].as_str()), (409, Some("conflict")));

    let source = format!("{repos}/tool/source");
    let (_, held) = d.get(&who, &source);
    assert_eq!(held["polling"]["interval_ms"], 60_000);
    assert_eq!(held["allowed_refs"], json!(["refs/heads/*", "refs/tags/*"]));

    // Only a repository of a GitHub App has tokens for its jobs.
    assert!(held["write_refs"].is_null());

    // The stored credential stays through a change, except to another server.
    let change = json!({"version": 1, "allowed_refs": ["refs/heads/main"], "polling": null});
    let (status, held) = d.call(&who, "PUT", &source, change.clone());
    assert_eq!((status, &held["version"]), (200, &json!(2)), "{held}");
    assert!(held["polling"].is_null());
    let (status, stale) = d.call(&who, "PUT", &source, change);
    assert_eq!((status, reason(&stale)), (409, "version"));
    let moved = json!({"version": 2, "remote": "https://configured.example/team/tool.git"});
    let (status, refused) = d.call(&who, "PUT", &source, moved);
    assert_eq!(status, 400, "{refused}");
    let access = d.store.read(|c| {
        let repo = created["id"].as_str().unwrap().parse().unwrap();
        let tenant = sentinel_store::sources::repo_tenant(c, repo)?;
        sentinel_store::sources::issue(c, tenant, repo, &key(d.dir.path()), UnixMillis::now())
    });
    let sentinel_protocol::source::Credential::Https { secret, .. } = &access.unwrap().credential
    else {
        panic!("the credential is gone");
    };
    assert_eq!(secret, SECRET);

    let (_, token) = d.call(&who, "POST", &format!("{source}/hook-token"), Value::Null);
    assert!(
        token["url"]
            .as_str()
            .unwrap()
            .contains("/api/v1/intake/rep_"),
        "{token}"
    );
    let page = format!("{repos}/tool/pipeline");
    d.shown
        .put("https://git.example.com/team/tool.git", None, &["go.mod"]);
    let (_, body) = d.get(&who, &page);
    assert_eq!(body["starters"][0]["id"], "go");
    assert!(
        body["starters"][0]["text"]
            .as_str()
            .unwrap()
            .contains("on: [push]")
    );
    assert!(body["pull_request"].is_null());
    let text = body["starters"][0]["text"].clone();
    let (status, body) = d.call(
        &who,
        "POST",
        &format!("{page}/pull-request"),
        json!({ "text": text }),
    );
    assert_eq!((status, reason(&body)), (409, "not_github"));

    // Allowed no more: what was added from it is not read either.
    let fewer = json!({ "source_destinations": ["https://configured.example"] });
    let (status, _) = d.call(&who, "PATCH", "/api/v1/admin/settings", fewer);
    assert_eq!(status, 200);
    let (status, body) = d.get(&who, &page);
    assert_eq!((status, reason(&body)), (409, "no_source"));
}

#[test]
fn an_installation_that_may_not_write_offers_the_text_alone() {
    let d = deployment_with(WritePermissions::grants(true, false, false));
    let who = d.sign_in();
    d.step_up(&who);
    d.add(&who, &[91]);
    d.shown.put(&remote("widget"), None, &["README.md"]);
    let page = format!("{TENANT}/repos/widget/pipeline");
    let (_, body) = d.get(&who, &page);
    assert_eq!(
        body["pull_request"],
        json!({"allowed": false, "missing": ["pull_requests"]})
    );
    let text = body["starters"][0]["text"].clone();
    let (status, body) = d.call(
        &who,
        "POST",
        &format!("{page}/pull-request"),
        json!({ "text": text }),
    );
    assert_eq!((status, reason(&body)), (409, "permissions"));
    assert!(d.github.pull_requests().is_empty());
}

#[test]
fn a_pipeline_sent_along_needs_no_address_and_a_wrong_one_is_explained() {
    let d = deployment();
    let who = d.sign_in();
    d.add(&who, &[91]);
    let runs = format!("{TENANT}/repos/widget/runs");
    let image = format!("busybox@sha256:{}", "a".repeat(64));
    let pipeline = format!(
        "schema: 1\non: [manual]\njobs:\n  a: {{image: \"{image}\", steps: [{{id: s, run: 'true'}}]}}\n"
    );
    let send = |path: &str, source: Value| {
        d.call(
            &who,
            "POST",
            path,
            json!({"pipeline": pipeline, "source": source}),
        )
    };
    for source in [
        json!({"sha": COMMIT}),
        json!({"sha": COMMIT, "repo": remote("widget"), "ref": "refs/heads/main"}),
    ] {
        let (status, created) = send(&runs, source);
        assert_eq!(status, 201, "{created}");
    }
    // Another repository of the installation is no better known than one that does not exist.
    for repo in ["acme/widget".to_owned(), remote("nothing"), remote("tool")] {
        let (status, refused) = send(&runs, json!({"sha": COMMIT, "repo": repo}));
        assert_eq!(status, 400, "{refused}");
        assert_eq!(
            refused["message"],
            "source.repo: not this repository's source; leave it out"
        );
    }
    let (status, refused) = send(&runs, json!({"sha": COMMIT, "ref": "refs/pull/7/head"}));
    assert_eq!(
        (status, reason(&refused)),
        (409, "ref_not_allowed"),
        "{refused}"
    );
    // Nor does a stranger learn more than that there is nothing for them.
    let nowhere = format!("{TENANT}/repos/nowhere/runs");
    assert_eq!(send(&nowhere, json!({"sha": COMMIT, "repo": "a/b"})).0, 404);
}

#[test]
fn a_run_started_by_hand_may_name_an_image_by_tag() {
    let d = deployment();
    let who = d.sign_in();
    d.add(&who, &[91]);
    let runs = format!("{TENANT}/repos/widget/runs");
    let pipeline = "schema: 1\non: [manual]\njobs:\n  a: {image: \"busybox:1\", steps: [{id: s, run: 'true'}]}\n";
    let body = json!({"pipeline": pipeline, "source": {"repo": remote("widget"), "sha": COMMIT}});
    let (status, refused) = d.call(&who, "POST", &runs, body.clone());
    assert_eq!(status, 400, "{refused}");
    assert!(
        refused["message"]
            .as_str()
            .unwrap()
            .contains("jobs.a.image"),
        "{refused}"
    );
    d.registry.down(Some(503));
    assert_eq!(d.call(&who, "POST", &runs, body.clone()).0, 502);
    d.registry.down(None);
    d.registry
        .tag("library/busybox:1", &format!("sha256:{}", "b".repeat(64)));
    let (status, created) = d.call(&who, "POST", &runs, body);
    assert_eq!(status, 201, "{created}");

    // An image of a service is asked for like a job's own.
    let pipeline = "schema: 1\non: [manual]\njobs:\n  a:\n    image: \"busybox:1\"\n    services: {db: {image: \"postgres:18\"}}\n    steps: [{id: s, run: 'true'}]\n";
    let body = json!({"pipeline": pipeline, "source": {"repo": remote("widget"), "sha": COMMIT}});
    let (status, refused) = d.call(&who, "POST", &runs, body.clone());
    assert_eq!(status, 400, "{refused}");
    let message = refused["message"].as_str().unwrap();
    assert!(message.contains("jobs.a.services.db.image"), "{refused}");
    let digest = format!("sha256:{}", "c".repeat(64));
    d.registry.tag("library/postgres:18", &digest);
    let (status, created) = d.call(&who, "POST", &runs, body);
    assert_eq!(status, 201, "{created}");
    let run = created["id"].as_str().unwrap().parse().unwrap();
    let spec = d
        .store
        .read(move |c| {
            let tenant = sentinel_store::lookup::tenant_by_slug(c, "acme")?;
            sentinel_store::runs::get_run_spec(c, tenant, run)
        })
        .unwrap();
    assert!(format!("{:?}", spec.services).contains(&digest), "{spec:?}");
}

/// Whoever names a Git server decides how long a lookup takes.
#[test]
fn an_organization_whose_git_server_stalls_leaves_a_lookup_to_the_others() {
    let d = deployment();
    let who = d.sign_in();
    let now = UnixMillis::now();
    let root = d.root;
    d.store
        .writer()
        .write(move |tx| {
            let owner = Principal::new(root, Permissions::ALL, None, None);
            let (tenant, slug) = (TenantId::new(), Namespace::parse("beta").unwrap());
            auth::create_namespace(tx, owner, tenant, slug, NamespaceKind::Organization, now)?;
            auth::set_membership(tx, owner, tenant, root, Role::TenantAdmin)
        })
        .unwrap();
    d.step_up(&who);
    let healthy = "https://configured.example/healthy.git";
    d.shown.put(healthy, None, &["go.mod"]);
    for (tenant, remote) in [("acme", STALLED), ("beta", healthy)] {
        let body = json!({"name": "tool", "source": {
            "remote": remote,
            "credential": {"kind": "https", "username": "deploy", "secret": SECRET},
        }});
        let path = format!("/api/v1/tenants/{tenant}/repos");
        let (status, created) = d.call(&who, "POST", &path, body);
        assert_eq!(status, 201, "{created}");
    }
    let page = |tenant: &str| format!("/api/v1/tenants/{tenant}/repos/tool/pipeline");
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| d.get(&who, &page("acme")));
        }
        d.stall.until_held(4);
        // Off this thread, so that a fifth lookup that is let in fails the test instead of stalling it.
        let fifth = scope.spawn(|| d.get(&who, &page("acme")));
        thread::sleep(Duration::from_millis(500));
        let refused = fifth.is_finished();
        let theirs = d.get(&who, &page("beta"));
        d.stall.release();
        let (status, body) = fifth.join().unwrap();
        assert!(refused, "one organization took every lookup");
        assert_eq!((status, &body["code"]), (429, &json!("rate_limited")));
        assert_eq!(theirs.0, 200, "{}", theirs.1);
        assert_eq!(theirs.1["starters"][0]["id"], "go");
    });
}

#[test]
fn an_administrator_chooses_where_jobs_may_write() {
    let d = deployment();
    let who = d.sign_in();
    d.add(&who, &[91]);
    d.step_up(&who);
    let source = format!("{TENANT}/repos/widget/source");
    let put = |change: Value| d.call(&who, "PUT", &source, change);
    let (_, held) = d.get(&who, &source);
    assert_eq!(held["write_refs"]["chosen"], false, "{held}");
    let version = &held["version"];
    let (status, held) = put(json!({"version": version, "write_refs": ["refs/heads/release/*"]}));
    assert_eq!(
        (status, &held["write_refs"]),
        (
            200,
            &json!({"refs": ["refs/heads/release/*"], "chosen": true})
        ),
        "{held}"
    );
    // What is not named stays.
    let (_, held) = put(json!({"version": held["version"], "pipeline_path": "ci.yml"}));
    assert_eq!(held["write_refs"]["chosen"], true, "{held}");
    let (status, refused) = put(json!({"version": held["version"], "write_refs": ["main"]}));
    assert_eq!(status, 400, "{refused}");
    let (_, held) = put(json!({"version": held["version"], "write_refs": null}));
    assert_eq!(held["write_refs"]["chosen"], false, "{held}");
}

#[test]
fn a_repository_gets_a_bound_of_its_own_and_gives_it_back() {
    let d = deployment();
    let who = d.sign_in();
    d.add(&who, &[91]);
    let bound = format!("{TENANT}/repos/widget/bound");
    assert_eq!(d.get(&who, &bound).1["percent"], Value::Null);
    for (chosen, status) in [(json!(0), 400), (json!(101), 400), (json!(40), 200)] {
        let answer = d.call(&who, "PUT", &bound, json!({ "percent": chosen }));
        assert_eq!(answer.0, status, "{}", answer.1);
    }
    assert_eq!(d.get(&who, &bound).1["percent"], 40);
    let answer = d.call(&who, "PUT", &bound, json!({ "percent": null }));
    assert_eq!((answer.0, &answer.1["percent"]), (200, &Value::Null));
}

#[test]
fn a_run_started_by_hand_takes_the_pipeline_of_the_repository_and_its_token() {
    let d = deployment();
    let who = d.sign_in();
    d.add(&who, &[91]);
    let image = format!("busybox@sha256:{}", "b".repeat(64));
    let file = |on: &str, access: &str| {
        format!(
            "schema: 1\non: [{on}]\ninputs: {{version: {{type: string, max_length: 20, default: none}}}}\njobs:\n  a: {{image: \"{image}\", permissions: {{contents: {access}}}, steps: [{{id: s, run: 'true'}}]}}\n"
        )
    };
    let writes = file("manual", "write");
    d.shown.put(&remote("widget"), Some(&writes), &[]);
    let runs = format!("{TENANT}/repos/widget/runs");

    // Text that came along with the run is not what the repository holds.
    let sent = json!({"pipeline": writes, "source": {"repo": remote("widget"), "sha": COMMIT}});
    let (status, refused) = d.call(&who, "POST", &runs, sent);
    assert_eq!((status, reason(&refused)), (403, "pipeline_sent_along"));
    let told = refused["message"].as_str().unwrap();
    assert!(told.contains("without `pipeline`"), "{told}");

    let (status, run) = d.call(&who, "POST", &runs, json!({"inputs": {"version": "2.1.0"}}));
    assert_eq!(status, 201, "{run}");
    let started: (String, String, String) = d
        .store
        .read(|c| {
            Ok(c.query_row(
                "SELECT ref_name, new_sha, pipeline_path FROM run_provenance",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .unwrap();
    assert_eq!(
        started,
        (
            "refs/heads/main".into(),
            COMMIT.into(),
            ".sentinel.yml".into()
        )
    );
    let of = |source: Value| d.call(&who, "POST", &runs, json!({"source": source}));
    assert_eq!(of(json!({"ref": "main", "sha": OLDER})).0, 201);
    for (source, why) in [
        (json!({"sha": LATER}), "commit_not_on_ref"),
        (json!({"ref": "gone"}), "ref_missing"),
        (
            json!({"ref": "refs/pull/7/head", "sha": LATER}),
            "ref_not_allowed",
        ),
    ] {
        let (status, refused) = of(source);
        assert_eq!((status, reason(&refused)), (409, why), "{refused}");
    }
    assert_eq!(of(json!({"repo": "https://elsewhere.example/a"})).0, 400);
    d.shown
        .put(&remote("widget"), Some(&file("push", "write")), &[]);
    let (status, refused) = of(json!({}));
    assert_eq!((status, reason(&refused)), (409, "no_trigger"));

    // A service account writes only when its grant names it.
    d.shown.put(&remote("widget"), Some(&writes), &[]);
    let (root, service) = (d.root, UserId::new());
    let admin = Principal::new(root, Permissions::ALL, None, None);
    let (tenant, repo) = d
        .store
        .writer()
        .write(move |tx| {
            let tenant = sentinel_store::lookup::tenant_by_slug(tx, "acme")?;
            auth::create_service_account(
                tx,
                auth::Authority::Credential {
                    principal: admin,
                    stepped_up: true,
                },
                tenant,
                service,
                "nightly",
                Role::Operator,
                None,
                UnixMillis::now(),
            )?;

            let repo = sentinel_store::lookup::repo_by_name(tx, tenant, "widget")?;
            Ok((tenant, repo))
        })
        .unwrap();
    let grant = |permissions| {
        d.store
            .writer()
            .write(move |tx| auth::set_repo_grant(tx, admin, repo, service, permissions))
            .unwrap();
    };
    let may_run = Permissions::READ.union(Permissions::RUN);
    grant(may_run);
    let token = sentinel_store::tokens::provision(
        &d.store,
        sentinel_store::tokens::Grant {
            user: service,
            name: "nightly",
            permissions: Permissions::REPOSITORY,
            tenant: Some(tenant),
            repo: None,
            lifetime_ms: 600_000,
        },
        UnixMillis::now(),
    )
    .unwrap();
    let bearer = format!("Bearer {}", sentinel_auth::token::format(&token.secret));
    let start = || {
        let (status, _, body) = d.exchange(
            [("authorization", &bearer), ("cookie", "")],
            "POST",
            &runs,
            &json!({}),
        );
        (status, body)
    };
    let (status, refused) = start();
    assert_eq!((status, reason(&refused)), (403, "token_withheld"));
    assert!(refused["message"].as_str().unwrap().contains("`publish`"));
    grant(may_run.union(Permissions::PUBLISH));
    assert_eq!(start().0, 201);
    grant(may_run);
    d.shown
        .put(&remote("widget"), Some(&file("manual", "read")), &[]);
    assert_eq!(start().0, 201);
}

#[test]
fn a_run_started_by_hand_uses_the_secrets_its_commit_names() {
    let d = deployment();
    let who = d.sign_in();
    d.add(&who, &[91]);
    let digest = format!("sha256:{}", "c".repeat(64));
    d.registry.tag("acme/ci:1", &digest);
    d.registry.private("acme/ci", "dTpw");
    let text = "schema: 1\non: [manual]\njobs:\n  build:\n    image: ghcr.io/acme/ci:1\n    secrets: [REGISTRY]\n    registry_auth: REGISTRY\n    steps: [{ id: s, run: 'true' }]\n";
    d.shown.put(&remote("widget"), Some(text), &[]);
    let runs = format!("{TENANT}/repos/widget/runs");
    // Nothing is bound yet, so the registry is asked as anybody.
    let (status, refused) = d.call(&who, "POST", &runs, json!({}));
    assert_eq!(status, 400, "{refused}");

    let (root, sealing) = (d.root, key(d.dir.path()));
    d.store
        .writer()
        .write(move |tx| {
            use sentinel_store::secrets::{self, Scope};
            let admin = Principal::new(root, Permissions::ALL, None, None);
            let tenant = sentinel_store::lookup::tenant_by_slug(tx, "acme")?;
            let repo = sentinel_store::lookup::repo_by_name(tx, tenant, "widget")?;
            let update = secrets::Update {
                scope: Scope::Repo(repo),
                name: "REGISTRY",
                expected: 0,
                value: br#"{"auths":{"ghcr.io":{"auth":"dTpw"}}}"#,
            };
            let secret = secrets::put(tx, admin, update, &sealing, UnixMillis::now())?.id;
            let binding = secrets::Binding {
                repo,
                job: "build".into(),
                step: String::new(),
                name: "REGISTRY".into(),
                secret,
                override_tenant: false,
            };
            secrets::bind(tx, admin, &binding, UnixMillis::now())
        })
        .unwrap();
    // The same text from the caller gets nothing of it.
    let sent = json!({"pipeline": text, "source": {"repo": remote("widget"), "sha": COMMIT}});
    let (status, refused) = d.call(&who, "POST", &runs, sent);
    assert_eq!((status, reason(&refused)), (403, "pipeline_sent_along"));
    let (status, run) = d.call(&who, "POST", &runs, json!({}));
    assert_eq!(status, 201, "{run}");
    let id = run["id"].as_str().unwrap();
    let (_, body) = d.get(&who, &format!("/api/v1/runs/{id}/sources"));
    assert_eq!(body["images"][0]["digest"], digest);
}
