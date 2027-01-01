//! `secret import-actions` with a gh of the test, which hands every call to a small GitHub here. What that one answers is
//! taken from the REST documentation (docs.github.com: Git database, Actions, Checks), the form from a recorded
//! `gh api -i`.
#![cfg(target_os = "linux")]

use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    process::{Command, Output, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use sentinel_auth::sealed::Key;
use sentinel_core::{
    RunnerPermissions, TenantId, UnixMillis, WritePermissions,
    auth::{Namespace, Permissions, Principal, Role},
};
use sentinel_github::fake::{FakeGithub, actions::Signer};
use sentinel_link::{controller::Controller, identity::Identity};
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind},
    forge_repos::{self, Seen},
    local_auth, registration,
    sources_forge::{self, Snapshot},
    tokens::{self, Grant},
};
use serde_json::{Value, json};

const CANARY: &str = "canary-5b0e7c93d1aa";
const MAIN: &str = "0123456789abcdef0123456789abcdef01234567";

/// How the runner of this GitHub behaves.
#[derive(Clone, Copy, PartialEq)]
enum Runner {
    Delivers,
    /// Runs on until it is cancelled.
    Hangs,
    /// Delivers and does not end, until it is cancelled.
    Lingers,
    /// The annotation of an account without a budget.
    NotPaid,
    /// While it runs, somebody else pushes to its branch.
    Joined,
}

struct Github {
    runner: Runner,
    scopes: &'static str,
    enabled: bool,
    /// The repository is a person's.
    personal: bool,
    protected: bool,
    /// Somebody has a branch of whatever name is asked for.
    taken: bool,
    /// Rules for new branches, and whether who asks may pass them by.
    rules: Value,
    bypass: &'static str,
    patterns: Value,
    /// Of the environment "production".
    policy: Value,
    branches: Value,
    custom: Value,
    workflow: &'static str,
    trees: BTreeMap<String, Value>,
    commits: BTreeMap<String, Value>,
    refs: BTreeMap<String, String>,
    runs: BTreeMap<u64, Run>,
    asked: Vec<String>,
    /// What the jobs brought, and what the controller said.
    brought: Vec<(Value, u16)>,
}

struct Run {
    git_ref: String,
    commit: String,
    workflow: String,
    state: &'static str,
}

struct World {
    dir: tempfile::TempDir,
    github: Arc<Mutex<Github>>,
    store: Arc<Store>,
    _keys: FakeGithub,
    _controller: Controller,
    server: Option<sentinel_api::Server>,
    base: String,
    token: String,
}

impl Drop for World {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown();
        }
    }
}

fn world(public_url: Option<&str>) -> World {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let logs = Arc::new(sentinel_store::logs::LogStore::open(dir.path().join("logs")).unwrap());
    let objects = Arc::new(sentinel_store::objects::Objects::open(dir.path()).unwrap());
    let path = dir.path().join("master.key");
    Key::create(&path).unwrap();
    let now = UnixMillis::now();
    let root =
        local_auth::bootstrap(&store, "root", "Root", b"correct horse battery", now).unwrap();
    store
        .writer()
        .write(move |tx| {
            let whole = Principal::new(root, Permissions::ALL, None, None);
            let tenant = TenantId::new();
            let name = Namespace::parse("acme").unwrap();
            auth::create_namespace(tx, whole, tenant, name, NamespaceKind::Organization, now)?;
            auth::set_membership(tx, whole, tenant, root, Role::TenantAdmin)?;
            let installation = sources_forge::refresh(
                tx,
                Snapshot {
                    app: sentinel_store::github_app::stand_in(tx)?,
                    external_id: 42,
                    account_id: 65,
                    login: "octo-org",
                    personal: false,
                    suspended: false,
                    permissions_valid: true,
                    runner: RunnerPermissions::NONE,
                    write: WritePermissions::NONE,
                    expected: 0,
                },
                now,
            )?;
            registration::bind_installation_trusted(tx, installation, tenant, now)?;
            let seen = Seen {
                id: 74,
                name: "app".into(),
                remote: "https://github.com/octo-org/octo-repo.git".into(),
                default_branch: Some("main".into()),
                archived: false,
            };
            let authority = Authority::credential(whole);
            forge_repos::add(tx, authority, tenant, installation, &[seen], now)?;
            Ok(())
        })
        .unwrap();
    let granted =
        tokens::provision(&store, Grant::new(root, "cli", Permissions::ALL), now).unwrap();
    let controller = Controller::start(
        Arc::clone(&store),
        Arc::clone(&logs),
        Arc::clone(&objects),
        Identity::generate("controller").unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let keys = FakeGithub::start("client-secret");
    let signer = Signer::new("one");
    keys.replay("/.well-known/jwks", &signer.keys().to_string());
    let server = sentinel_api::Server::start_with(
        sentinel_api::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            store: Arc::clone(&store),
            logs,
            objects,
            controller: controller.handle(),
            sessions: local_auth::Policy::default(),
            intake: None,
            public_url: public_url.map(str::to_owned),
            secret_key: Some(Arc::new(Key::load(&path).unwrap())),
            trusted_proxies: sentinel_api::TrustedProxy::loopback(),
        },
        sentinel_api::Options {
            actions_issuer: Some(keys.base()),
            ..sentinel_api::Options::default()
        },
    )
    .unwrap();
    let base = format!("http://{}", server.local_addr());
    let github = Arc::new(Mutex::new(Github {
        runner: Runner::Delivers,
        scopes: "gist, repo, workflow",
        enabled: true,
        personal: false,
        protected: false,
        taken: false,
        rules: json!([]),
        bypass: "never",
        patterns: json!([]),
        policy: Value::Null,
        branches: json!([]),
        custom: json!([]),
        workflow: "on: push\n",
        trees: BTreeMap::new(),
        commits: BTreeMap::new(),
        refs: BTreeMap::from([("refs/heads/main".into(), MAIN.into())]),
        runs: BTreeMap::new(),
        asked: Vec::new(),
        brought: Vec::new(),
    }));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let job = Job {
        signer,
        issuer: keys.base(),
        sentinel: base.clone(),
        store: Arc::clone(&store),
    };
    thread::spawn({
        let github = Arc::clone(&github);
        move || {
            for stream in listener.incoming() {
                serve(&github, &job, stream.unwrap());
            }
        }
    });
    let gh = dir.path().join("gh");
    std::fs::write(
        &gh,
        format!(
            r#"#!/bin/bash
echo "$*" >> {log}
[ "$1 $2 $3 $4 $5" = "api --hostname github.com -i -X" ] || exit 1
[ -n "$8" ] && set -- "$@" --data-binary @-
exec curl -si -X "$6" "${{@:10}}" "http://127.0.0.1:{port}/$7"
"#,
            log = dir.path().join("gh.log").display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&gh, PermissionsExt::from_mode(0o755)).unwrap();
    World {
        dir,
        github,
        store,
        _keys: keys,
        _controller: controller,
        server: Some(server),
        base,
        token: sentinel_auth::token::format(&granted.secret),
    }
}

/// A runner of GitHub, as far as Sentinel sees one.
struct Job {
    signer: Signer,
    issuer: String,
    sentinel: String,
    store: Arc<Store>,
}

impl Job {
    /// Sends what the workflow on `git_ref` names. `environment` comes from the workflow too.
    fn deliver(&self, run: &Run) -> (Value, u16) {
        let workflow = run.workflow.as_str();
        let (_, rest) = workflow.split_once("&audience=").unwrap();
        let (audience, _) = rest.split_once('"').unwrap();
        let of = match workflow.contains("    environment:\n      name: \"production\"\n") {
            true => "production",
            false => "repository",
        };
        let values: serde_json::Map<String, Value> = workflow
            .split("${{ secrets.")
            .skip(1)
            .map(|rest| rest.split_once(" }}").unwrap().0)
            .map(|name| (name.to_owned(), json!(format!("{CANARY} {of} {name}"))))
            .collect();
        let now = UnixMillis::now();
        let mut claims = self
            .signer
            .claims(&self.issuer, audience, &run.git_ref, now);
        claims["sha"] = json!(run.commit);
        claims["workflow_sha"] = json!(run.commit);
        let sent: String = values
            .iter()
            .map(|(name, value)| format!("{name}\0{}\0", value.as_str().unwrap()))
            .collect();
        let body = Value::Object(values);
        let status = ureq::post(format!("{}/api/v1/hooks/actions-secrets", self.sentinel))
            .config()
            .http_status_as_error(false)
            .build()
            .header(
                "authorization",
                format!("Bearer {}", self.signer.sign(&claims)),
            )
            .send(sent)
            .unwrap()
            .status()
            .as_u16();
        (body, status)
    }
}

fn serve(github: &Mutex<Github>, job: &Job, stream: TcpStream) {
    let mut reader = BufReader::new(stream);
    let mut first = String::new();
    reader.read_line(&mut first).unwrap();
    let mut length = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let line = line.trim_end().to_ascii_lowercase();
        if line.is_empty() {
            break;
        }
        if let Some(value) = line.strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let mut words = first.split(' ');
    let (method, path) = (words.next().unwrap(), words.next().unwrap());
    let mut github = github.lock().unwrap();
    github.asked.push(format!("{method} {path}"));
    let (status, answer) = github.answer(job, method, path, &body);
    let answer = match answer {
        Value::Null => String::new(),
        answer => answer.to_string(),
    };
    let mut stream = reader.into_inner();
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nX-Oauth-Scopes: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
        github.scopes,
        answer.len()
    );
}

impl Github {
    fn answer(&mut self, job: &Job, method: &str, path: &str, body: &Value) -> (u16, Value) {
        let missing = (404, json!({"message": "Not Found"}));
        let names = |names: &[&str]| {
            let rows: Vec<Value> = names.iter().map(|name| json!({"name": name})).collect();
            (200, json!({"total_count": rows.len(), "secrets": rows}))
        };
        if path == "/repositories/74" {
            let owner = match self.personal {
                true => "User",
                false => "Organization",
            };
            let body = json!({"id": 74, "full_name": "octo-org/octo-repo", "owner": {"type": owner}, "archived": false, "permissions": {"push": true}});
            return (200, body);
        }
        if path == "/graphql" {
            let query = body["query"].as_str().unwrap();
            assert!(query.starts_with("query("));
            if query.contains("branchProtectionRules") {
                let rules = json!({"nodes": self.patterns});
                return (
                    200,
                    json!({"data": {"repository": {"branchProtectionRules": rules}}}),
                );
            }
            let entries = json!([{"name": "ci.yml", "object": {"text": self.workflow}}]);
            return (
                200,
                json!({"data": {"repository": {"object": {"entries": entries}}}}),
            );
        }
        let path = path.strip_prefix("/repos/octo-org/octo-repo/").unwrap();
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let run = path
            .strip_prefix("actions/runs/")
            .and_then(|rest| rest.split('/').next()?.parse::<u64>().ok());
        match (method, path) {
            ("GET", "actions/permissions") => (200, json!({"enabled": self.enabled})),
            ("GET", "actions/secrets") => names(&["API_TOKEN", "DEPLOY_KEY"]),
            // Recorded on 2027-01-01.
            ("GET", "actions/organization-secrets") if self.personal => {
                (422, json!({"message": "Validation Failed"}))
            }
            ("GET", "actions/organization-secrets") => names(&["NPM_TOKEN"]),
            ("GET", "environments/production/secrets") => names(&["DEPLOY_KEY"]),
            ("GET", "environments/production") => {
                (200, json!({"deployment_branch_policy": self.policy}))
            }
            ("GET", "environments/production/deployment-branch-policies") => {
                (200, json!({"branch_policies": self.branches}))
            }
            ("GET", "environments/production/deployment_protection_rules") => {
                let rules = json!({"custom_deployment_protection_rules": self.custom});
                (200, rules)
            }
            ("GET", "branches") => (200, json!([{"name": "main", "protected": true}])),
            ("GET", "rulesets/42") => (
                200,
                json!({"id": 42, "name": "all branches", "current_user_can_bypass": self.bypass}),
            ),
            ("GET", _) if path.starts_with("rules/branches/sentinel-import-") => {
                (200, self.rules.clone())
            }
            ("GET", _) if path.starts_with("environments/") => missing,
            ("POST", "git/trees") => {
                assert!(body.get("base_tree").is_none());
                let sha = format!("{:040x}", 0x1000 + self.trees.len());
                self.trees.insert(sha.clone(), body["tree"].clone());
                (201, json!({"sha": sha}))
            }
            ("POST", "git/commits") => {
                assert_eq!(body["parents"], json!([]), "another workflow would run");
                let sha = format!("{:040x}", 0x2000 + self.commits.len());
                self.commits.insert(sha.clone(), body.clone());
                (201, json!({"sha": sha}))
            }
            ("POST", "git/refs") => {
                let name = body["ref"].as_str().unwrap().to_owned();
                let commit = body["sha"].as_str().unwrap().to_owned();
                // From now on others can read the branch, and only this commit may bring anything.
                let pinned: String = job
                    .store
                    .read(|c| {
                        let sql =
                            "SELECT commit_sha FROM actions_imports WHERE delivered_ms IS NULL";
                        Ok(c.query_row(sql, [], |r| r.get(0))?)
                    })
                    .unwrap();
                assert_eq!(pinned, commit);
                if self.taken {
                    self.refs.insert(name.clone(), commit.clone());
                }
                if self.refs.contains_key(&name) {
                    return (422, json!({"message": "Reference already exists"}));
                }
                let tree = self.commits[&commit]["tree"].as_str().unwrap();
                let files = self.trees[tree].as_array().unwrap();
                assert_eq!(files.len(), 1);
                assert_eq!(files[0]["path"], ".github/workflows/sentinel-import.yml");
                let text = files[0]["content"].as_str().unwrap().to_owned();
                let id = 9000 + self.commits.len() as u64;
                self.refs.insert(name.clone(), commit.clone());
                let run = Run {
                    git_ref: name,
                    commit,
                    workflow: text,
                    state: "queued",
                };
                self.runs.insert(id, run);
                (201, json!({}))
            }
            ("GET", "actions/runs") => {
                let found: Vec<Value> = self
                    .runs
                    .iter()
                    .filter(|(_, run)| {
                        let branch = run.git_ref.trim_prefix("refs/heads/");
                        query.contains(&format!("branch={branch}&head_sha={}&", run.commit))
                    })
                    .map(|(id, run)| json!({"id": id, "head_sha": run.commit}))
                    .collect();
                (200, json!({"workflow_runs": found}))
            }
            ("GET", _) if path.ends_with("/jobs") => (200, json!({"jobs": [{"id": 77}]})),
            ("GET", "check-runs/77/annotations") => {
                let message = "The job was not started because recent account payments have failed or your spending limit needs to be increased.";
                (
                    200,
                    json!([{"annotation_level": "failure", "message": message}]),
                )
            }
            ("POST", _) if path.ends_with("/cancel") => {
                let run = self.runs.get_mut(&run.unwrap()).unwrap();
                match run.state {
                    "queued" | "in_progress" => {
                        run.state = "cancelled";
                        (202, json!({}))
                    }
                    _ => (
                        409,
                        json!({"message": "Cannot cancel a workflow run that is completed."}),
                    ),
                }
            }
            ("GET", _) if let Some(id) = run => {
                let Some(run) = self.runs.get_mut(&id) else {
                    return missing;
                };
                let (next, answer) = match (run.state, self.runner) {
                    ("queued", _) => ("in_progress", json!({"status": "queued"})),
                    ("in_progress", Runner::Hangs) => {
                        ("in_progress", json!({"status": "in_progress"}))
                    }
                    ("in_progress", Runner::Delivers) => {
                        self.brought.push(job.deliver(run));
                        (
                            "success",
                            json!({"status": "completed", "conclusion": "success"}),
                        )
                    }
                    ("in_progress", Runner::Lingers) => {
                        if self.brought.is_empty() {
                            self.brought.push(job.deliver(run));
                        }
                        ("in_progress", json!({"status": "in_progress"}))
                    }
                    ("in_progress", Runner::Joined) => {
                        self.refs.insert(run.git_ref.clone(), MAIN.into());
                        (
                            "failure",
                            json!({"status": "completed", "conclusion": "failure"}),
                        )
                    }
                    ("in_progress", Runner::NotPaid) => (
                        "failure",
                        json!({"status": "completed", "conclusion": "failure"}),
                    ),
                    (ended, _) => (ended, json!({"status": "completed", "conclusion": ended})),
                };
                run.state = next;
                (200, answer)
            }
            ("DELETE", _) if let Some(id) = run => match self.runs.get(&id).map(|run| run.state) {
                Some("queued" | "in_progress") => {
                    (403, json!({"message": "Workflow run is in progress"}))
                }
                Some(_) => {
                    self.runs.remove(&id);
                    (204, Value::Null)
                }
                None => missing,
            },
            ("DELETE" | "GET", _) => {
                let name = path
                    .replace("git/refs/", "refs/")
                    .replace("git/ref/", "refs/");
                if !self.refs.contains_key(&name) {
                    return missing;
                }
                if method == "DELETE" && self.protected {
                    return (422, json!({"message": "Cannot delete this branch"}));
                }
                if method == "DELETE" {
                    self.refs.remove(&name);
                }
                match self.refs.get(&name) {
                    Some(sha) => (200, json!({"ref": name, "object": {"sha": sha}})),
                    None => (204, Value::Null),
                }
            }
            _ => panic!("{method} {path}"),
        }
    }
}

impl World {
    fn command(&self, args: &[&str]) -> Command {
        let path = std::env::var("PATH").unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_sentinel"));
        command
            .env("PATH", format!("{}:{path}", self.dir.path().display()))
            .env("SENTINEL_TOKEN", &self.token)
            .env("SENTINEL_SERVER", &self.base)
            .env_remove("SENTINEL_PROFILE")
            .env("SENTINEL_CONFIG_DIR", self.dir.path().join("no-profiles"))
            .args([
                "secret",
                "import-actions",
                "--tenant",
                "acme",
                "--repo",
                "app",
            ])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn import(&self, args: &[&str]) -> (i32, String, String) {
        said(&self.command(args).output().unwrap())
    }

    /// No branch but the repository's own, and that one where it was; no run of ours.
    fn clean(&self) {
        let github = self.github.lock().unwrap();
        let main = BTreeMap::from([("refs/heads/main".to_owned(), MAIN.to_owned())]);
        assert_eq!(github.refs, main);
        assert!(github.runs.is_empty());
    }

    /// Names with the job the value came from, as the store has them.
    fn stored(&self) -> Vec<String> {
        self.store
            .read(|c| {
                let mut read = c.prepare("SELECT name FROM secrets ORDER BY name")?;
                let rows = read.query_map([], |r| r.get(0))?;
                Ok(rows.collect::<Result<_, _>>()?)
            })
            .unwrap()
    }

    fn open_imports(&self) -> i64 {
        let sql =
            "SELECT count(*) FROM actions_imports WHERE delivered_ms IS NULL AND closed_ms IS NULL";
        self.store
            .read(|c| Ok(c.query_row(sql, [], |r| r.get(0))?))
            .unwrap()
    }
}

fn said(output: &Output) -> (i32, String, String) {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let (out, err) = (text(&output.stdout), text(&output.stderr));
    assert!(!out.contains(CANARY) && !err.contains(CANARY), "{out}{err}");
    (output.status.code().unwrap_or(-1), out, err)
}

#[test]
fn it_brings_the_secrets_and_leaves_nothing_at_github() {
    let w = world(Some("https://ci.example.com"));
    let (code, out, err) = w.import(&["--environment", "production"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out, "API_TOKEN stored\nNPM_TOKEN stored\nDEPLOY_KEY stored\n",
        "{err}"
    );
    assert_eq!(w.stored(), ["API_TOKEN", "DEPLOY_KEY", "NPM_TOKEN"]);
    w.clean();
    {
        let github = w.github.lock().unwrap();
        // The environment's own value, where the repository has one of that name too.
        let value = format!("{CANARY} production DEPLOY_KEY");
        assert_eq!(github.brought[1], (json!({"DEPLOY_KEY": value}), 200));
    }
    let log = std::fs::read_to_string(w.dir.path().join("gh.log")).unwrap();
    assert!(!log.contains(CANARY), "{log}");

    // Again, and now they are there.
    let (code, out, err) = w.import(&["--only", "API_TOKEN", "--output", "json"]);
    assert_eq!(code, 0, "{err}");
    let document: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(document["schema"], "sentinel.actions-import/1");
    assert_eq!(document["secrets"][0]["result"], "kept", "{out}");
    w.clean();
}

#[test]
fn a_repository_of_a_person_has_no_secrets_of_an_organization() {
    let w = world(Some("https://ci.example.com"));
    w.github.lock().unwrap().personal = true;
    let (code, out, err) = w.import(&[]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "API_TOKEN stored\nDEPLOY_KEY stored\n", "{err}");
    w.clean();
}

#[test]
fn an_interrupted_import_cleans_up() {
    let w = world(Some("https://ci.example.com"));
    w.github.lock().unwrap().runner = Runner::Hangs;
    let child = w.command(&[]).spawn().unwrap();
    let started = Instant::now();
    let running = || {
        let github = w.github.lock().unwrap();
        github.runs.values().any(|run| run.state == "in_progress")
    };
    while !running() {
        assert!(started.elapsed() < Duration::from_secs(60));
        thread::sleep(Duration::from_millis(50));
    }
    let signalled = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(signalled.success());
    let (code, out, err) = said(&child.wait_with_output().unwrap());
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert!(err.contains("interrupted"), "{err}");
    w.clean();
    assert_eq!(w.open_imports(), 0);
    assert!(w.stored().is_empty());
}

#[test]
fn an_import_interrupted_after_the_delivery_says_that_the_secrets_are_stored() {
    let w = world(Some("https://ci.example.com"));
    w.github.lock().unwrap().runner = Runner::Lingers;
    let child = w.command(&["--only", "API_TOKEN"]).spawn().unwrap();
    let started = Instant::now();
    while w.github.lock().unwrap().brought.is_empty() {
        assert!(started.elapsed() < Duration::from_secs(60));
        thread::sleep(Duration::from_millis(50));
    }
    let signalled = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(signalled.success());
    let (code, out, err) = said(&child.wait_with_output().unwrap());
    assert_eq!((code, out.as_str()), (1, "API_TOKEN stored\n"), "{err}");
    assert!(err.contains("The secrets had come before that"), "{err}");
    w.clean();
}

/// GitHub says in the same way that a name is taken, whoever has it.
#[test]
fn a_branch_that_the_import_did_not_make_stays() {
    let w = world(Some("https://ci.example.com"));
    w.github.lock().unwrap().taken = true;
    let (code, out, err) = w.import(&["--only", "API_TOKEN"]);
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert!(err.contains("Reference already exists"), "{err}");
    {
        let github = w.github.lock().unwrap();
        assert_eq!(github.refs.len(), 2);
        assert!(!github.asked.iter().any(|asked| asked.starts_with("DELETE")));
    }
    assert_eq!(w.open_imports(), 0);

    // Its own, to which somebody else has pushed since.
    let w = world(Some("https://ci.example.com"));
    w.github.lock().unwrap().runner = Runner::Joined;
    let (code, _, err) = w.import(&["--only", "API_TOKEN"]);
    assert_eq!(code, 8, "{err}");
    assert!(err.contains("somebody pushed another commit"), "{err}");
    let github = w.github.lock().unwrap();
    assert_eq!(github.refs.len(), 2);
    assert!(github.runs.is_empty());
}

#[test]
fn a_run_that_fails_says_why_and_is_removed() {
    let w = world(Some("https://ci.example.com"));
    w.github.lock().unwrap().runner = Runner::NotPaid;
    let (code, out, err) = w.import(&[]);
    assert_eq!((code, out.as_str()), (8, ""), "{err}");
    assert!(
        err.contains("spending limit needs to be increased"),
        "{err}"
    );
    assert!(err.contains("--runner LABEL"), "{err}");
    w.clean();
    assert_eq!(w.open_imports(), 0);
}

#[test]
fn what_cannot_be_removed_is_said_with_its_command() {
    let w = world(Some("https://ci.example.com"));
    w.github.lock().unwrap().protected = true;
    let (code, out, err) = w.import(&["--only", "API_TOKEN"]);
    assert_eq!((code, out.as_str()), (1, "API_TOKEN stored\n"), "{err}");
    assert!(
        err.contains("gh api -X DELETE repos/octo-org/octo-repo/git/refs/heads/sentinel-import-"),
        "{err}"
    );
}

#[test]
fn nothing_is_pushed_when_it_could_not_work() {
    let refused = |w: &World, args: &[&str], why: &str| {
        let (code, out, err) = w.import(args);
        assert!(code != 0 && out.is_empty(), "{code} {out}");
        assert!(err.contains(why), "{err}");
        let github = w.github.lock().unwrap();
        let wrote = |asked: &&String| !asked.starts_with("GET ") && *asked != "POST /graphql";
        assert_eq!(github.asked.iter().find(wrote), None);
        assert_eq!(w.open_imports(), 0);
    };
    let change = |w: &World, f: fn(&mut Github)| f(&mut w.github.lock().unwrap());

    let w = world(Some("https://ci.example.com"));
    change(&w, |g| g.scopes = "gist, repo");
    refused(&w, &[], "gh auth refresh -h github.com -s workflow");
    change(&w, |g| g.scopes = "repo, workflow");
    change(&w, |g| g.enabled = false);
    refused(&w, &[], "Actions are off for the repository");
    change(&w, |g| g.enabled = true);
    change(&w, |g| g.workflow = "on:\n  delete:\n");
    refused(&w, &[], "ci.yml");
    change(&w, |g| g.workflow = "on: push\n");
    refused(&w, &["--only", "GONE"], "has no secret GONE");

    change(&w, |g| {
        g.rules = json!([{"type": "deletion", "ruleset_id": 42}])
    });
    refused(&w, &[], "The ruleset all branches");
    // What lets workflows start at the end is no reason to leave the branch there.
    refused(&w, &["--allow-delete-workflows"], "lets nobody remove");
    change(&w, |g| {
        g.rules = json!([{"type": "creation", "ruleset_id": 42}])
    });
    refused(&w, &[], "lets nobody make");
    change(&w, |g| g.rules = json!([]));
    change(&w, |g| {
        g.patterns = json!([{"pattern": "*", "allowsDeletions": false}])
    });
    refused(&w, &[], "The branch protection rule *");
    change(&w, |g| g.patterns = json!([]));

    let production = ["--environment", "production"];
    change(
        &w,
        |g| g.policy = json!({"protected_branches": false, "custom_branch_policies": true}),
    );
    change(
        &w,
        |g| g.branches = json!([{"name": "main", "type": "branch"}, {"name": "*", "type": "tag"}]),
    );
    refused(&w, &production, "Add the pattern sentinel-import-*");
    change(
        &w,
        |g| g.policy = json!({"protected_branches": true, "custom_branch_policies": false}),
    );
    refused(&w, &production, "takes only protected branches");
    change(&w, |g| g.policy = Value::Null);
    change(&w, |g| {
        g.custom = json!([{"enabled": true, "app": {"slug": "gatekeeper"}}])
    });
    refused(&w, &production, "a protection rule of the app gatekeeper");
    refused(
        &w,
        &["--environment", "staging"],
        "environments/staging/secrets",
    );

    // Nothing of it stands in the way of one that fits.
    change(&w, |g| {
        g.custom = json!([{"enabled": false, "app": {"slug": "gatekeeper"}}]);
        g.policy = json!({"protected_branches": false, "custom_branch_policies": true});
        g.branches = json!([{"name": "sentinel-import-*", "type": "branch"}]);
        g.rules = json!([{"type": "deletion", "ruleset_id": 42}, {"type": "update"}]);
        g.bypass = "always";
        g.patterns = json!([{"pattern": "main", "allowsDeletions": false}]);
    });
    let (code, _, err) = w.import(&production);
    assert_eq!(code, 0, "{err}");
    w.clean();

    for address in [None, Some("https://10.0.0.5")] {
        let w = world(address);
        refused(&w, &[], "secret import --env-file");
        assert!(w.github.lock().unwrap().asked.is_empty());
    }
    let w = world(Some("https://ci.example.com"));
    std::fs::write(w.dir.path().join("gh"), "#!/bin/bash\necho 'To get started with GitHub CLI, please run:  gh auth login' >&2\nexit 4\n").unwrap();
    refused(&w, &[], "gh auth login -s workflow");
}
