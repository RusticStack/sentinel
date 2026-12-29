//! Tokens end at GitHub once their attempt has ended. The fake answers as GitHub documents "Revoke an installation access
//! token": 204, and "Once an installation token is revoked, the token is invalidated and cannot be used."

use std::{
    process::Command,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use sentinel_auth::sealed::Key;
use sentinel_checks::JobTokens;
use sentinel_core::{
    AttemptId, TenantId, UnixMillis, UserId,
    auth::{Namespace, Permissions, Principal},
};
use sentinel_github::{app::App, apps::Apps, fake::FakeGithub};
use sentinel_protocol::secrets::SecretBytes;
use sentinel_store::{
    Durability, Store,
    auth::{self, NamespaceKind, provisioning},
    github_app, job_tokens,
};

const REMOTE: &str = "https://github.com/account/widget.git";

fn app(github: &FakeGithub) -> Arc<App> {
    let made = Command::new("openssl")
        .args(["genpkey", "-algorithm", "RSA"])
        .output()
        .expect("the openssl CLI must be installed to generate the test-only App key");
    assert!(made.status.success());
    let key = String::from_utf8(made.stdout).unwrap();
    let app = App::new(1, &key).unwrap();
    Arc::new(app.with_endpoint(&github.base()).unwrap())
}

#[test]
fn a_token_ends_at_github_when_nothing_holds_it_any_more() {
    let github = FakeGithub::start("unused");
    github.add_installation(
        41,
        &serde_json::json!({
            "id": 41, "app_id": 1, "suspended_at": null,
            "account": {"id": 7, "login": "account", "type": "Organization"},
            "permissions": {"checks": "write", "contents": "write", "metadata": "read", "pull_requests": "read"},
        })
        .to_string(),
    );
    github.add_repository(
        77,
        &serde_json::json!({"id": 77, "owner": {"id": 7}, "clone_url": REMOTE}).to_string(),
    );
    let app = app(&github);
    let now = UnixMillis::now();
    let mut token = app
        .job_token(41, 7, 77, REMOTE, now.0, &[("contents", "write")])
        .unwrap();
    let secret = std::mem::take(&mut token.secret);
    assert_eq!(github.live_tokens().len(), 1);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("master.key");
    Key::create(&path).unwrap();
    let key = Arc::new(Key::load(&path).unwrap());
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let (owner, tenant) = (UserId::new(), TenantId::new());
    store
        .writer()
        .write(move |tx| {
            provisioning::insert_human(tx, owner, "root", true, now)?;
            let name = Namespace::parse("acme").unwrap();
            let root = Principal::new(owner, Permissions::ALL, None, None);
            auth::create_namespace(tx, root, tenant, name, NamespaceKind::Organization, now)
        })
        .unwrap();
    // One token whose attempt is gone, one that has expired, and one of an App nobody knows any more.
    let known = github_app::stand_in_id();
    let expires = token.expires_ms;
    let record = |app, text: Vec<u8>, expires_ms| {
        let key = Arc::clone(&key);
        store
            .writer()
            .write(move |tx| {
                let secret = SecretBytes::new(text);
                let issued = job_tokens::Issued {
                    app,
                    secret,
                    expires_ms,
                };
                job_tokens::record(tx, &key, tenant, AttemptId::new(), &issued)
            })
            .unwrap();
    };
    record(
        sentinel_core::GithubAppId::new(),
        b"ghs_unknown".to_vec(),
        expires,
    );
    record(known, b"ghs_expired".to_vec(), now.0 - 1);

    let faults = Arc::new(Mutex::new(Vec::new()));
    let heard = Arc::clone(&faults);
    let lane = JobTokens::start(
        Arc::clone(&store),
        Apps::only(known, app),
        Arc::clone(&key),
        move |error| heard.lock().unwrap().push(error.to_string()),
    );
    // The commit alone wakes the lane.
    record(known, secret.into_bytes(), expires);
    let left = || -> i64 {
        store
            .read(|c| Ok(c.query_row("SELECT count(*) FROM job_tokens", [], |r| r.get(0))?))
            .unwrap()
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while left() != 1 || !github.live_tokens().is_empty() {
        assert!(Instant::now() < deadline, "{} left", left());
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(lane);
    assert!(faults.lock().unwrap().is_empty(), "{faults:?}");
}
