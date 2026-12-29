//! The first hour with Sentinel in a browser: an empty controller, and GitHub in between as its documentation describes
//! it. Needs what web_browser.rs needs, and openssl: run with --ignored. `web/test/first-hour.ts` walks it and says
//! here, a line at a time, what happens on GitHub meanwhile.

#[path = "support/web_fixture.rs"]
mod fixture;
#[path = "support/github_app.rs"]
mod github_app;

use std::{
    collections::HashMap,
    io::{BufRead as _, BufReader, Write as _},
    net::TcpListener,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

use sentinel_core::UnixMillis;
use sentinel_git::{Error as GitError, FetchedFile, Overview, RefTip};
use sentinel_github::fake::FakeGithub;
use sentinel_intake::{Fetch, FileRequest, Lister, Resolver, resolve};
use sentinel_link::{controller::Controller, identity::Identity};
use sentinel_store::{Durability, Store, local_auth, logs::LogStore, objects::Objects, setup};
use serde_json::{Value, json};

const HOST: &str = "ci.example.test";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const PATH: &str = ".sentinel.yml";

/// The default branch of each repository, by its address.
#[derive(Default)]
struct Branches(Mutex<HashMap<String, HashMap<String, String>>>);

impl Branches {
    fn file(&self, remote: &str, path: &str) -> Option<Vec<u8>> {
        let found = self.0.lock().unwrap();
        Some(found.get(remote)?.get(path)?.clone().into_bytes())
    }
}

struct Git(Arc<Branches>);

impl Fetch for Git {
    fn file_at(&self, request: FileRequest<'_>) -> Result<FetchedFile, GitError> {
        let bytes = self.0.file(request.remote, request.path);
        Ok(FetchedFile {
            commit: request.sha.to_owned(),
            bytes: bytes.ok_or(GitError::Missing)?,
        })
    }

    fn merge_at(&self, _: resolve::MergeRequest<'_>) -> Result<FetchedFile, GitError> {
        Err(GitError::Merge)
    }

    fn is_ancestor(&self, _: resolve::AncestryRequest<'_>) -> Result<bool, GitError> {
        Ok(true)
    }

    fn overview(&self, request: FileRequest<'_>) -> Result<Option<Overview>, GitError> {
        let found = self.0.0.lock().unwrap();
        let Some(files) = found.get(request.remote) else {
            return Ok(None);
        };
        let mut root: Vec<String> = files
            .keys()
            .map(|path| path.split('/').next().unwrap().to_owned())
            .collect();
        root.sort_unstable();
        root.dedup();
        Ok(Some(Overview {
            branch: Some("main".into()),
            commit: COMMIT.into(),
            file: files
                .get(request.path)
                .map(|text| text.clone().into_bytes()),
            root,
        }))
    }
}

impl Lister for Git {
    fn refs(&self, _: &sentinel_intake::poll::ListRequest<'_>) -> Result<Vec<RefTip>, GitError> {
        Ok(Vec::new())
    }

    fn tip(
        &self,
        request: &sentinel_intake::poll::TipRequest<'_>,
    ) -> Result<sentinel_git::Asked, GitError> {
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

    fn head(&self, _: &sentinel_intake::poll::ListRequest<'_>) -> Result<Option<String>, GitError> {
        Ok(Some("main".into()))
    }
}

fn free_port() -> u16 {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap().port()
}

/// What happens on GitHub when the script says so.
struct Outside {
    github: FakeGithub,
    branches: Arc<Branches>,
    store: Arc<Store>,
    base: String,
    deliveries: u32,
}

impl Outside {
    fn does(&mut self, what: &Value) -> Value {
        let text = |name: &str| what[name].as_str().unwrap_or_default().to_owned();
        match what["do"].as_str().unwrap() {
            // The owner of the App's account chooses, on the installation's page, what the App may see.
            "repository" => {
                let (id, name) = (what["id"].as_u64().unwrap(), text("name"));
                let owner = text("owner");
                let remote = format!("https://github.com/{owner}/{name}.git");
                self.github.add_repository(
                    id,
                    &json!({
                        "id": id, "name": name, "full_name": format!("{owner}/{name}"),
                        "owner": {"id": 9000, "login": owner}, "clone_url": remote,
                        "default_branch": "main", "private": true, "fork": false, "archived": false,
                        "pushed_at": "2026-12-01T10:00:00Z",
                    })
                    .to_string(),
                );
                let files: HashMap<String, String> =
                    serde_json::from_value(what["files"].clone()).unwrap();
                let workflows: Vec<(&str, &str)> = files
                    .iter()
                    .filter_map(|(path, text)| {
                        Some((path.strip_prefix(".github/workflows/")?, text.as_str()))
                    })
                    .collect();
                self.github
                    .commit_workflows(&owner, &name, COMMIT, &workflows);
                self.github.push(&owner, &name, "main", COMMIT);
                self.branches.0.lock().unwrap().insert(remote, files);
                Value::Null
            }
            "commit" => {
                let remote = format!("https://github.com/{}.git", text("repository"));
                let mut branches = self.branches.0.lock().unwrap();
                let files = branches.get_mut(&remote).unwrap();
                files.insert(PATH.into(), text("text"));
                Value::Null
            }
            "push" => self.push(what["id"].as_u64().unwrap(), &text("name")),
            "requests" => json!(self.github.web_requests()),
            other => panic!("nobody knows {other}"),
        }
    }

    /// The delivery GitHub makes for a push, signed with the App's secret.
    fn push(&mut self, repository: u64, name: &str) -> Value {
        let app = self
            .store
            .read(sentinel_store::github_app::all)
            .unwrap()
            .remove(0);
        let installation: i64 = self
            .store
            .read(|c| {
                let id = "SELECT CAST(external_id AS INTEGER) FROM installations";
                Ok(c.query_row(id, [], |row| row.get(0))?)
            })
            .unwrap();
        let body = json!({
            "ref": "refs/heads/main", "before": "a".repeat(40), "after": COMMIT,
            "created": false, "deleted": false, "forced": false,
            "installation": {"id": installation},
            "repository": {"id": repository, "full_name": name},
        })
        .to_string();
        let key = aws_lc_rs::hmac::Key::new(
            aws_lc_rs::hmac::HMAC_SHA256,
            github_app::WEBHOOK_SECRET.as_bytes(),
        );
        let signature: String = aws_lc_rs::hmac::sign(&key, body.as_bytes())
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        self.deliveries += 1;
        let answer = ureq::post(format!("{}/api/v1/hooks/github/{}", self.base, app.id))
            .header("content-type", "application/json")
            .header("x-github-event", "push")
            .header("x-github-delivery", format!("gh-{}", self.deliveries))
            .header("x-hub-signature-256", format!("sha256={signature}"))
            .send(body.as_bytes());
        json!(
            answer
                .map(|answer| answer.status().as_u16())
                .map_err(|error| error.to_string())
        )
    }
}

#[test]
#[ignore = "needs Node, the built web interface, Chromium and openssl"]
fn somebody_who_never_saw_sentinel_gets_to_the_first_run() {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let logs = Arc::new(LogStore::open(dir.path().join("logs")).unwrap());
    let objects = Arc::new(Objects::open(dir.path()).unwrap());
    let key_path = dir.path().join("master.key");
    sentinel_auth::sealed::Key::create(&key_path).unwrap();
    let key = Arc::new(sentinel_auth::sealed::Key::load(&key_path).unwrap());
    let controller = Controller::start(
        Arc::clone(&store),
        Arc::clone(&logs),
        Arc::clone(&objects),
        Identity::generate("controller").unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let github = FakeGithub::start("unused-oauth-secret");
    github.set_blueprint(github_app::blueprint("acme-gh"));
    github.offer_installation("acme-gh", 9000, false);
    let branches = Arc::new(Branches::default());
    let apps = sentinel_github::apps::Apps::default();
    let resolver = Arc::new(
        Resolver::new(
            Arc::clone(&store),
            Some(Arc::clone(&key)),
            apps.clone(),
            Arc::new(Git(Arc::clone(&branches))),
            Arc::new(Git(Arc::clone(&branches))),
            dir.path().join("work"),
            sentinel_intake::resolve::Config::default(),
        )
        .unwrap(),
    );
    let lane = sentinel_intake::Lane::start(
        Arc::clone(&store),
        Some(Arc::clone(&resolver)),
        None,
        sentinel_intake::lane::Config::default(),
        |_| {},
    );
    // A browser is sent to these names and finds them on this machine; the script speaks TLS for them.
    let origin = format!("https://{HOST}");
    let server = sentinel_api::Server::start_with(
        sentinel_api::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            store: Arc::clone(&store),
            logs,
            objects,
            controller: controller.handle(),
            secret_key: Some(key),
            sessions: local_auth::Policy::default(),
            intake: Some(lane.waker()),
            public_url: Some(origin.clone()),
            trusted_proxies: sentinel_api::TrustedProxy::loopback(),
        },
        sentinel_api::Options {
            github_app: sentinel_api::GithubAppSetup {
                web_url: "https://github.com".into(),
                api_url: github.base(),
                apps,
                on_activate: None,
            },
            worker_setup: Some(fixture::worker_setup(
                dir.path(),
                Some(&origin),
                &controller,
            )),
            sources: Some(sentinel_api::Sources(resolver)),
            ..Default::default()
        },
    )
    .unwrap();
    let base = format!("http://{}", server.local_addr());
    let mut token = String::new();
    setup::issue(&store, UnixMillis::now())
        .unwrap()
        .unwrap()
        .expose(&mut token);

    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/test/first-hour.ts");
    let config = json!({
        "host": HOST, "api": base, "github": github.base(), "token": token,
        "port": free_port(), "dir": dir.path(),
    });
    let mut walk = Command::new(std::env::var("SENTINEL_NODE").unwrap_or_else(|_| "node".into()))
        .arg(script)
        .arg(config.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("run node");
    let mut outside = Outside {
        github,
        branches,
        store: Arc::clone(&store),
        base,
        deliveries: 0,
    };
    let mut answers = walk.stdin.take().unwrap();
    for line in BufReader::new(walk.stdout.take().unwrap()).lines() {
        let line = line.unwrap();
        match line.strip_prefix("> ") {
            Some(asked) => {
                let answer = outside.does(&serde_json::from_str(asked).unwrap());
                writeln!(answers, "{answer}").unwrap();
            }
            None => println!("{line}"),
        }
    }
    let status = walk.wait().unwrap();
    server.shutdown();
    drop(lane);
    assert!(status.success(), "first-hour.ts failed: {status}");
}
