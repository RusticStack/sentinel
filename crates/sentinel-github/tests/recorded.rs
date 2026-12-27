//! What GitHub really answers, recorded from its API on 2026-12-25 with names replaced and long
//! lists shortened. The client reads those answers, and the fake's own have the same shape.
#![cfg(feature = "fake")]

mod support;

use std::collections::BTreeMap;

use sentinel_github::{
    fake::FakeGithub,
    workflows::{Access, BRANCH, Description},
};
use serde_json::Value;
use support::{INSTALLATION, REMOTE, app, install, now_ms};

const REPOSITORY: u64 = 197_814_629;
const ACCOUNT: u64 = 44_036_562;
const HEAD: &str = "f548e57e544e1ff5a4c46bf1e1b8685f8e4a348a";

fn recorded() -> BTreeMap<String, Value> {
    serde_json::from_str(include_str!("recorded/github.json")).unwrap()
}

#[test]
fn a_listed_repository_is_read_as_github_describes_one() {
    let github = FakeGithub::start("unused");
    install(&github, ACCOUNT, &[]);
    // GitHub documents the entries of this list as the repository object recorded here.
    let repository = &recorded()[&format!("/repositories/{REPOSITORY}")];
    github.replay(
        "/installation/repositories?per_page=100&page=1",
        &serde_json::json!({"total_count": 1, "repositories": [repository]}).to_string(),
    );
    let app = app(&github);
    let installed = app.installation(INSTALLATION, now_ms()).unwrap();
    let token = app.reconciliation_token(&installed, now_ms()).unwrap();
    let list = app.installation_repositories(&token).unwrap();
    assert!(!list.truncated);
    let [found] = &list.repos[..] else {
        panic!("{list:?}");
    };
    assert_eq!((found.id, found.owner), (REPOSITORY, ACCOUNT));
    assert_eq!(found.clone_url, REMOTE);
    assert_eq!(found.default_branch.as_deref(), Some("main"));
    assert!(!found.private && !found.archived && found.pushed_ms.is_some());
    assert!(found.full_name.ends_with(&format!("/{}", found.name)));
}

#[test]
fn the_client_reads_what_github_answers() {
    let github = FakeGithub::start("unused");
    install(&github, ACCOUNT, &[]);
    for (target, body) in recorded() {
        github.replay(&target, &body.to_string());
    }
    let app = app(&github);
    let repository = app
        .workflow_repository(
            INSTALLATION,
            ACCOUNT,
            REPOSITORY,
            REMOTE,
            now_ms(),
            Access::Read,
        )
        .unwrap();
    assert_eq!(repository.default_branch, "main");
    assert!(!repository.private);
    assert_eq!(app.default_head(&repository).unwrap(), HEAD);
    let snapshot = app.snapshot(&repository, HEAD).unwrap().unwrap();
    let files = app.workflow_files(&repository, &snapshot).unwrap();
    let paths: Vec<&str> = files.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            ".github/workflows/check-dist.yml",
            ".github/workflows/licensed.yml"
        ]
    );
    // The recorded content is base64 broken into lines of 60 characters.
    assert_eq!(files[0].text.as_ref().unwrap().len(), 1370);
    assert_eq!(
        files[1].text.as_deref().unwrap(),
        "name: Licensed

on:
  push: {branches: main}
  pull_request: {branches: main}

jobs:
  test:
    runs-on: ubuntu-latest
    name: Check licenses
    steps:
      - uses: actions/checkout@v7
      - run: npm ci
      - run: npm run licensed-check"
    );
}

/// Every key the fake states is one GitHub states, with a value of the same kind.
fn same_shape(fake: &Value, real: &Value, at: &str) {
    match (fake, real) {
        (Value::Object(fake), Value::Object(real)) => {
            for (key, value) in fake {
                let real = real
                    .get(key)
                    .unwrap_or_else(|| panic!("GitHub states no {at}.{key}"));
                same_shape(value, real, &format!("{at}.{key}"));
            }
        }
        (Value::Array(fake), Value::Array(real)) => {
            for value in fake {
                // A tree lists files and directories, which differ in their keys.
                let real = real
                    .iter()
                    .find(|real| real["type"] == value["type"])
                    .unwrap_or_else(|| panic!("GitHub lists nothing like {at}[]"));
                same_shape(value, real, &format!("{at}[]"));
            }
        }
        (Value::String(fake), Value::String(real)) if at.ends_with(".content") => {
            for text in [fake, real] {
                let lines: Vec<&str> = text.split_inclusive('\n').collect();
                let (last, full) = lines.split_last().unwrap();
                assert!(full.iter().all(|line| line.len() == 61) && last.ends_with('\n'));
            }
        }
        _ => assert_eq!(
            std::mem::discriminant(fake),
            std::mem::discriminant(real),
            "{at}"
        ),
    }
}

/// The recorded answers below one path of the repository.
fn like<'a>(recorded: &'a BTreeMap<String, Value>, kind: &str) -> Vec<&'a Value> {
    recorded
        .iter()
        .filter(|(target, _)| target.starts_with(&format!("/repos/account/widget/{kind}")))
        .map(|(_, body)| body)
        .collect()
}

#[test]
fn the_fake_answers_in_the_shapes_github_does() {
    let recorded = recorded();
    let github = FakeGithub::start("unused");
    install(
        &github,
        ACCOUNT,
        &[
            ("contents", "write"),
            ("pull_requests", "write"),
            ("workflows", "write"),
        ],
    );
    github.add_repository(REPOSITORY, &recorded["/repositories/197814629"].to_string());
    let text = format!("on: push\n# {}\n", "x".repeat(200));
    github.commit_workflows("account", "widget", HEAD, &[("ci.yml", &text)]);
    github.push("account", "widget", "main", HEAD);
    let app = app(&github);
    let repository = app
        .workflow_repository(
            INSTALLATION,
            ACCOUNT,
            REPOSITORY,
            REMOTE,
            now_ms(),
            Access::Write,
        )
        .unwrap();
    let snapshot = app.snapshot(&repository, HEAD).unwrap().unwrap();
    let files = app.workflow_files(&repository, &snapshot).unwrap();
    let about = Description {
        branch: sentinel_github::workflows::BRANCH,
        title: "t",
        body: "b",
    };
    app.propose(
        &repository,
        &snapshot,
        &[files[0].with("on: push\n")],
        about,
    )
    .unwrap();

    // The token the App minted, used to look at the same answers the client was given.
    let received = github.received();
    let authorization = received
        .iter()
        .flat_map(|request| request.lines())
        .rfind(|line| {
            line.to_ascii_lowercase()
                .starts_with("authorization: bearer ghs_")
        })
        .and_then(|line| line.split_once(": "))
        .unwrap()
        .1;
    let get = |target: &str| -> Value {
        let answer = ureq::get(format!("{}{target}", github.base()))
            .header("authorization", authorization)
            .call()
            .unwrap()
            .into_body()
            .read_to_string()
            .unwrap();
        serde_json::from_str(&answer).unwrap()
    };
    let base = "/repos/account/widget";
    let reference = get(&format!("{base}/git/ref/heads/main"));
    same_shape(&reference, like(&recorded, "git/ref/")[0], "ref");
    let commit = get(&format!("{base}/git/commits/{HEAD}"));
    same_shape(&commit, like(&recorded, "git/commits/")[0], "commit");
    let root = get(&format!(
        "{base}/git/trees/{}",
        commit["tree"]["sha"].as_str().unwrap()
    ));
    let tree = like(&recorded, "git/trees/")
        .into_iter()
        .find(|tree| {
            let entries = tree["tree"].as_array().unwrap();
            entries.iter().any(|entry| entry["type"] == "tree")
                && entries.iter().any(|entry| entry["type"] == "blob")
        })
        .unwrap();
    same_shape(&root, tree, "tree");
    let file = root["tree"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["type"] == "blob")
        .unwrap();
    let blob = get(&format!(
        "{base}/git/blobs/{}",
        file["sha"].as_str().unwrap()
    ));
    same_shape(&blob, like(&recorded, "git/blobs/")[0], "blob");
    let pulls = format!("/pulls?state=open&per_page=1&head=account:{BRANCH}");
    let open = get(&format!("{base}{pulls}"));
    assert_eq!(open.as_array().unwrap().len(), 1);
    same_shape(&open[0], &like(&recorded, "pulls")[0][0], "pull");
}
