//! The way of an owner on a deployment as it is in use, to the first green check on GitHub and the people who come in
//! after it. `web/test/first-green.ts` walks it with this binary, a browser and a worker, and says here, a line at a
//! time, what happens on GitHub meanwhile. Needs what docs/development.md says of `deployment.ts`, and openssl.
#![cfg(all(target_os = "linux", feature = "server"))]

use std::{
    io::{BufRead as _, BufReader, Write as _},
    path::Path,
    process::{Command, Stdio},
};

use sentinel_github::fake::{Account, FakeGithub};
use serde_json::{Value, json};

#[path = "../../sentinel-api/tests/support/github_app.rs"]
mod github_app;

fn on_github(github: &FakeGithub, what: &Value) -> Value {
    let text = |name: &str| what[name].as_str().unwrap_or_default();
    let place = || text("name").split_once('/').unwrap();
    match text("do") {
        "repository" => {
            let id = what["id"].as_u64().unwrap();
            let (owner, name) = place();
            let body = json!({
                "id": id, "name": name, "full_name": text("name"),
                "owner": {"id": 9000, "login": owner},
                "clone_url": format!("https://github.com/{owner}/{name}.git"),
                "default_branch": "main", "private": true, "fork": false, "archived": false,
                "pushed_at": "2026-12-01T10:00:00Z",
            });
            github.add_repository(id, &body.to_string());
            github.commit_workflows(owner, name, text("commit"), &[]);
            github.push(owner, name, "main", text("commit"));
            Value::Null
        }
        "push" => {
            let (owner, name) = place();
            github.commit_workflows(owner, name, text("commit"), &[]);
            github.push(owner, name, "main", text("commit"));
            Value::Null
        }
        // The fake numbers installations from here.
        "installation" => json!(9001),
        "as" => {
            let (id, login) = (what["id"].as_u64().unwrap(), text("login"));
            github.add_user(id, login);
            github.sign_in_as(Some(Account {
                id,
                login: login.into(),
                email: format!("{login}@example.invalid"),
            }));
            Value::Null
        }
        other => panic!("nobody knows {other}"),
    }
}

#[test]
#[ignore = "needs Node, the built web interface, Chromium, Podman, the step agent and openssl"]
fn an_owner_gets_to_the_first_green_check_and_lets_others_in() {
    let github = FakeGithub::start("unused-oauth-secret");
    github.set_blueprint(github_app::blueprint("acme-gh"));
    github.offer_installation("acme-gh", 9000, false);
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/test/first-green.ts");
    let config = json!({
        "binary": env!("CARGO_BIN_EXE_sentinel"), "github": github.base(),
        "webhook_secret": github_app::WEBHOOK_SECRET,
    });
    let mut walk = Command::new(std::env::var("SENTINEL_NODE").unwrap_or_else(|_| "node".into()))
        .arg(script)
        .arg(config.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("run node");
    let mut answers = walk.stdin.take().unwrap();
    for line in BufReader::new(walk.stdout.take().unwrap()).lines() {
        let line = line.unwrap();
        match line.strip_prefix("> ") {
            Some(asked) => {
                let answer = on_github(&github, &serde_json::from_str(asked).unwrap());
                writeln!(answers, "{answer}").unwrap();
            }
            None => println!("{line}"),
        }
    }
    let status = walk.wait().unwrap();
    assert!(status.success(), "first-green.ts failed: {status}");
}
