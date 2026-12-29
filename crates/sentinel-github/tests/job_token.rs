//! A job's token, as GitHub documents installation tokens (REST API, "Create an installation access token for an app" and
//! "Revoke an installation access token").

mod support;

use std::assert_matches;

use sentinel_github::{Error, fake::FakeGithub};
use support::{INSTALLATION, REMOTE, app, install, now_ms};

const ACCOUNT: u64 = 7;
const REPOSITORY: u64 = 77;

fn github(granted: &[(&str, &str)]) -> FakeGithub {
    let github = FakeGithub::start("unused");
    install(&github, ACCOUNT, granted);
    github.add_repository(
        REPOSITORY,
        &serde_json::json!({"id": REPOSITORY, "owner": {"id": ACCOUNT}, "clone_url": REMOTE})
            .to_string(),
    );
    github
}

/// "Use `repositories` or `repository_ids` to specify individual repositories that the installation access token can
/// access" and "Use `permissions` to specify the permissions": left out, a token has all of both.
#[test]
fn a_job_token_may_do_exactly_what_was_asked_and_ends_when_told() {
    let github = github(&[("contents", "write"), ("packages", "write")]);
    let app = app(&github);
    let token = app
        .job_token(
            INSTALLATION,
            ACCOUNT,
            REPOSITORY,
            REMOTE,
            now_ms(),
            &[("contents", "write"), ("packages", "read")],
        )
        .unwrap();
    // "The installation access token will expire after 1 hour." There is no way to ask for less.
    assert!(token.expires_ms <= now_ms() + 3_600_000);
    assert_eq!(
        github.live_tokens()[&token.secret],
        serde_json::json!({"contents": "write", "packages": "read", "metadata": "read"})
    );
    app.revoke(&token.secret).unwrap();
    assert!(github.live_tokens().is_empty());
    // "Once an installation token is revoked, the token is invalidated and cannot be used."
    app.revoke(&token.secret).unwrap();
}

/// "The installation access token cannot be granted permissions that the app was not granted."
#[test]
fn a_permission_the_app_lacks_is_refused_and_nothing_is_minted() {
    let github = github(&[]);
    let app = app(&github);
    let refused = app.job_token(
        INSTALLATION,
        ACCOUNT,
        REPOSITORY,
        REMOTE,
        now_ms(),
        &[("contents", "write")],
    );
    assert_matches!(refused, Err(Error::Refused(_)));
    assert!(github.live_tokens().is_empty());
}
