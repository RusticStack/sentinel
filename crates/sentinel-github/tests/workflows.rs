//! Reading a repository's workflows and proposing a change of them, against `sentinel_github::fake`.
#![cfg(feature = "fake")]

mod support;

use std::assert_matches;

use sentinel_github::{
    Error,
    app::App,
    fake::FakeGithub,
    workflows::{
        Access, BRANCH, BRANCH_CHANGED, Description, File, MAX_FILE_BYTES, MAX_FILES, Pull,
        Repository, Snapshot,
    },
};
use support::{INSTALLATION, REMOTE, app, install, now_ms};

const ACCOUNT: u64 = 73;
const REPOSITORY: u64 = 9;
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const LATER: &str = "89abcdef0123456789abcdef0123456789abcdef";
const PATH: &str = ".github/workflows/ci.yml";
const WORKFLOW: &str = "name: café 🚀
on: [push, pull_request]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: cargo test
";
const WRITES: &[(&str, &str)] = &[
    ("contents", "write"),
    ("pull_requests", "write"),
    ("workflows", "write"),
];

struct Fixture {
    github: FakeGithub,
    app: App,
}

impl Fixture {
    fn on(branch: &str, granted: &[(&str, &str)]) -> Fixture {
        let github = FakeGithub::start("unused");
        install(&github, ACCOUNT, granted);
        github.add_repository(
            REPOSITORY,
            &serde_json::json!({
                "id": REPOSITORY,
                "owner": {"id": ACCOUNT, "login": "account"},
                "clone_url": REMOTE,
                "default_branch": branch,
                "private": true,
                "archived": false,
            })
            .to_string(),
        );
        github.commit_workflows("account", "widget", COMMIT, &[("ci.yml", WORKFLOW)]);
        github.push("account", "widget", branch, COMMIT);
        let app = app(&github);
        Fixture { github, app }
    }

    fn start() -> Fixture {
        Self::on("main", WRITES)
    }

    fn open(&self, access: Access) -> Result<Repository, Error> {
        self.app
            .workflow_repository(INSTALLATION, ACCOUNT, REPOSITORY, REMOTE, now_ms(), access)
    }

    fn at(&self, commit: &str) -> (Repository, Snapshot, Vec<File>) {
        let repository = self.open(Access::Write).unwrap();
        let snapshot = self.app.snapshot(&repository, commit).unwrap().unwrap();
        let files = self.app.workflow_files(&repository, &snapshot).unwrap();
        (repository, snapshot, files)
    }

    fn propose(&self, commit: &str, text: &str, body: &str) -> Result<Pull, Error> {
        let (repository, snapshot, files) = self.at(commit);
        let title = "Run jobs on Sentinel";
        self.app.propose(
            &repository,
            &snapshot,
            &[files[0].with(text)],
            Description {
                branch: BRANCH,
                title,
                body,
            },
        )
    }

    fn head(&self) -> Option<String> {
        self.github.branch("account", "widget", BRANCH)
    }

    fn file(&self, commit: &str) -> (String, String, String) {
        self.github
            .files(commit)
            .into_iter()
            .find(|(path, _, _)| path == PATH)
            .unwrap()
    }

    /// The writes made to the repository, as `METHOD /path`.
    fn writes(&self) -> Vec<String> {
        self.github
            .received()
            .iter()
            .filter_map(|request| request.split(" HTTP/").next())
            .filter(|line| !line.starts_with("GET ") && line.contains(" /repos/"))
            .map(str::to_owned)
            .collect()
    }
}

#[test]
fn workflows_are_read_as_text_with_a_token_that_can_only_read() {
    let fixture = Fixture::on("release/v1", &[]);
    let repository = fixture.open(Access::Read).unwrap();
    assert!(repository.private);
    let head = fixture.app.default_head(&repository).unwrap();
    assert_eq!(head, COMMIT);
    let snapshot = fixture.app.snapshot(&repository, &head).unwrap().unwrap();
    let files = fixture.app.workflow_files(&repository, &snapshot).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, PATH);
    assert_eq!(files[0].text.as_deref(), Ok(WORKFLOW));
    let asked = fixture
        .github
        .received()
        .into_iter()
        .find(|request| request.contains("/access_tokens "))
        .unwrap();
    assert!(
        asked.contains(r#""permissions":{"contents":"read"}"#),
        "{asked}"
    );
    // The write token needs what this installation never granted.
    assert!(fixture.open(Access::Write).is_err());
}

#[test]
fn a_file_that_cannot_be_read_says_why_beside_the_ones_that_can() {
    let fixture = Fixture::start();
    let large = vec![b'x'; MAX_FILE_BYTES as usize + 1];
    fixture.github.commit_files(
        "account",
        "widget",
        LATER,
        &[
            ("a space.yaml", "100755", b"on: push\n"),
            ("binary.yml", "100644", &[0xff, 0xfe]),
            ("large.yml", "100644", &large),
            ("linked.yml", "120000", b"../../ci.yml"),
            ("nested/ci.yml", "100644", b"on: push\n"),
            ("notes.md", "100644", b"# Notes\n"),
        ],
    );
    let (_, _, files) = fixture.at(LATER);
    let read: Vec<(&str, Result<&str, &str>)> = files
        .iter()
        .map(|file| {
            let name = file.path.rsplit('/').next().unwrap();
            (name, file.text.as_deref().map_err(|why| *why))
        })
        .collect();
    assert_eq!(
        read,
        [
            ("a space.yaml", Ok("on: push\n")),
            ("binary.yml", Err("the file is not UTF-8")),
            ("large.yml", Err("the file is larger than 256 KiB")),
            ("linked.yml", Err("a symbolic link is not read")),
        ]
    );
}

#[test]
fn a_repository_past_the_bounds_or_without_workflows_is_answered_for() {
    let fixture = Fixture::start();
    let names: Vec<String> = (0..=MAX_FILES).map(|n| format!("{n}.yml")).collect();
    let files: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "")).collect();
    fixture
        .github
        .commit_workflows("account", "widget", LATER, &files);
    let repository = fixture.open(Access::Read).unwrap();
    let snapshot = fixture.app.snapshot(&repository, LATER).unwrap().unwrap();
    assert_eq!(
        fixture.app.workflow_files(&repository, &snapshot),
        Err(Error::Response("workflow count"))
    );
    fixture
        .github
        .commit_workflows("account", "widget", LATER, &[]);
    let snapshot = fixture.app.snapshot(&repository, LATER).unwrap().unwrap();
    assert_eq!(snapshot.workflows, None);
    let none = fixture.app.workflow_files(&repository, &snapshot).unwrap();
    assert!(none.is_empty());
    let absent = "f".repeat(40);
    assert_eq!(fixture.app.snapshot(&repository, &absent), Ok(None));
    assert_eq!(
        fixture.app.snapshot(&repository, "main"),
        Err(Error::Config("commit"))
    );
}

#[test]
fn the_change_is_one_commit_on_its_own_branch_and_one_pull_request() {
    let fixture = Fixture::start();
    fixture.github.commit_files(
        "account",
        "widget",
        COMMIT,
        &[
            ("ci.yml", "100755", WORKFLOW.as_bytes()),
            ("other.yml", "100644", b"on: push\n"),
        ],
    );
    let changed = WORKFLOW.replace("ubuntu-latest", "sentinel-4vcpu-ubuntu-2404");
    let pull = fixture.propose(COMMIT, &changed, "Why").unwrap();
    assert!(pull.opened);
    assert_eq!(fixture.head().as_ref(), Some(&pull.head));
    // The file keeps its mode, and every other file is the one it was.
    let mut expected = fixture.github.files(COMMIT);
    for file in &mut expected {
        if file.0 == PATH {
            assert_eq!(file.1, "100755");
            file.2.clone_from(&changed);
        }
    }
    assert_eq!(fixture.github.files(&pull.head), expected);
    assert_eq!(fixture.github.commit_facts(&pull.head).0, [COMMIT]);
    // The default branch did not move.
    assert_eq!(
        fixture
            .github
            .branch("account", "widget", "main")
            .as_deref(),
        Some(COMMIT)
    );
    let pulls = fixture.github.pull_requests();
    assert_eq!(pulls.len(), 1);
    assert_eq!(
        (pulls[0].branch.as_str(), pulls[0].base.as_str()),
        (BRANCH, "main")
    );
    assert_eq!(pulls[0].body, "Why");
}

#[test]
fn a_second_run_updates_the_same_pull_request_and_an_equal_one_writes_no_commit() {
    let fixture = Fixture::start();
    let first = fixture.propose(COMMIT, "on: push\n", "One").unwrap();
    let same = fixture.propose(COMMIT, "on: push\n", "Two").unwrap();
    assert_eq!(
        (same.head.as_str(), same.opened),
        (first.head.as_str(), false)
    );
    assert_eq!(fixture.github.pull_requests()[0].body, "Two");

    // The default branch moved: the change is built on it again, from one parent.
    fixture.github.commit_workflows(
        "account",
        "widget",
        LATER,
        &[("ci.yml", WORKFLOW), ("new.yml", "on: push\n")],
    );
    fixture.github.push("account", "widget", "main", LATER);
    let moved = fixture
        .propose(LATER, "on: pull_request\n", "Three")
        .unwrap();
    assert_eq!((moved.number, moved.opened), (first.number, false));
    assert_ne!(moved.head, first.head);
    assert_eq!(fixture.github.commit_facts(&moved.head).0, [LATER]);
    assert_eq!(fixture.file(&moved.head).2, "on: pull_request\n");
    assert_eq!(fixture.github.pull_requests().len(), 1);

    // Once it is merged or closed, the next run opens another from the same branch.
    fixture.github.close_pull_request(first.number);
    let next = fixture.propose(LATER, "on: push\n", "Four").unwrap();
    assert!(next.opened);
    assert_ne!(next.number, first.number);
}

#[test]
fn a_commit_someone_else_put_on_the_branch_is_never_overwritten() {
    let fixture = Fixture::start();
    fixture.propose(COMMIT, "on: push\n", "One").unwrap();
    fixture
        .github
        .commit_workflows("account", "widget", LATER, &[("ci.yml", "on: []\n")]);
    fixture.github.push("account", "widget", BRANCH, LATER);
    assert_eq!(
        fixture.propose(COMMIT, "on: pull_request\n", "Two"),
        Err(Error::Refused(BRANCH_CHANGED))
    );
    assert_eq!(fixture.head().as_deref(), Some(LATER));
    assert_eq!(fixture.github.pull_requests()[0].body, "One");
}

#[test]
fn a_protected_branch_and_a_missing_permission_are_refusals_that_leave_no_pull_request() {
    let fixture = Fixture::start();
    fixture.github.protect(BRANCH);
    assert_eq!(
        fixture.propose(COMMIT, "on: push\n", "One"),
        Err(Error::Refused("the branch"))
    );
    assert!(fixture.head().is_none() && fixture.github.pull_requests().is_empty());

    let own = Fixture::on(BRANCH, WRITES);
    assert_matches!(
        own.propose(COMMIT, "on: push\n", "One"),
        Err(Error::Refused(_))
    );
    assert!(own.writes().is_empty());
}
