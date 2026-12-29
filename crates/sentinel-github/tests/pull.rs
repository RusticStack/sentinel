//! A pull request as GitHub documents it (REST API, "Get a pull request").
#![cfg(feature = "fake")]

mod support;

use std::assert_matches;

use sentinel_github::{Error, app::App, app::Pull, fake::FakeGithub};
use support::{INSTALLATION, REMOTE, app, install, now_ms};

const ACCOUNT: u64 = 7;
const REPOSITORY: u64 = 77;

fn github(granted: &[(&str, &str)]) -> FakeGithub {
    let github = FakeGithub::start("unused");
    install(&github, ACCOUNT, granted);
    github.add_repository(
        REPOSITORY,
        &serde_json::json!({
            "id": REPOSITORY, "owner": {"id": ACCOUNT}, "clone_url": REMOTE,
            "full_name": "account/widget",
        })
        .to_string(),
    );
    github
}

fn read(app: &App, number: u64) -> sentinel_github::Result<Pull> {
    app.pull(INSTALLATION, ACCOUNT, REPOSITORY, number, now_ms())
}

/// "If the value is `null`, then GitHub has started a background job to compute the mergeability. After giving the job time
/// to complete, resubmit the request."
#[test]
fn reading_a_pull_request_makes_its_test_merge_and_a_push_needs_another_one() {
    let github = github(&[]);
    let (first, second) = ("1".repeat(40), "2".repeat(40));
    github.push("account", "widget", "main", &"0".repeat(40));
    github.push("account", "widget", "feature", &first);
    let number = github.open_pull_request("account", "widget", "feature", "main");
    let app = app(&github);
    for head in [first, second] {
        github.push("account", "widget", "feature", &head);
        let pull = read(&app, number).unwrap();
        assert_eq!((pull.open, &pull.head, &*pull.base), (true, &head, "main"));
        assert_eq!(pull.mergeable, None);
        assert_eq!(read(&app, number).unwrap().mergeable, Some(true));
    }
    github.close_pull_request(number);
    assert!(!read(&app, number).unwrap().open);
    assert_matches!(read(&app, number + 1), Err(Error::Refused(_)));
}

#[test]
fn an_app_without_the_permission_asks_nothing() {
    let github = github(&[("pull_requests", "none")]);
    assert_matches!(read(&app(&github), 1), Err(Error::Refused(_)));
    assert!(github.live_tokens().is_empty());
}
