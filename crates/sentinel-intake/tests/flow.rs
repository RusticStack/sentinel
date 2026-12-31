use std::{
    assert_matches,
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

use sentinel_auth::sealed::Key;
use sentinel_core::{
    RepoId, RunId, TenantId, UnixMillis, UserId,
    auth::{Namespace, Permissions, Principal},
};
use sentinel_intake::{
    Batch, Github, Lane,
    ingest::{self, Error as IngestError},
    lane::Config,
};
use sentinel_pipeline::{PinnedSource, RunSpec};
use sentinel_protocol::source::{Binding, Credential};
use sentinel_store::{
    Durability, Store,
    auth::{self, NamespaceKind, provisioning},
    intake::{self, State},
    provenance::{self, Provenance},
    registration::{self, Authority},
    sources::{self, Update},
    sources_forge,
};

const REF: &str = "refs/heads/main";
const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const WEBHOOK_SECRET: &[u8] = b"a-webhook-secret-value";
const GITHUB_REPO_ID: i64 = 91;

struct Fixture {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    repo: RepoId,
    github_repo: RepoId,
    token: String,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("master.key");
    Key::create(&key_path).unwrap();
    let key = Key::load(&key_path).unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let root = Principal::new(UserId::new(), Permissions::ALL, None, None);
    let (tenant, repo, github_repo) = (TenantId::new(), RepoId::new(), RepoId::new());
    let now = UnixMillis::now();
    store
        .writer()
        .write(move |tx| {
            provisioning::insert_human(tx, root.user, "root", true, now)?;
            auth::create_namespace(
                tx,
                root,
                tenant,
                Namespace::parse("acme").unwrap(),
                NamespaceKind::Organization,
                now,
            )?;
            auth::create_repo(tx, root, tenant, repo, "app", now)?;
            auth::create_repo(tx, root, tenant, github_repo, "widget", now)?;
            let generic = Binding {
                remote: "https://git.example:8443/team/repo.git".into(),
                allowed_refs: vec![REF.into()],
                pipeline_path: ".sentinel.yml".into(),
                trust: String::new(),
            };
            sources::bind(
                tx,
                Authority::HostLocal,
                Some(root.user),
                Update {
                    repo,
                    expected: 0,
                    binding: &generic,
                    credential: &Credential::Https {
                        username: "deploy".into(),
                        secret: "deploy-token".into(),
                    },
                    forge: None,
                },
                &["https://git.example:8443".into()],
                &key,
                now,
            )?;
            sentinel_store::github_app::stand_in(tx)?;
            let installation = sources_forge::refresh(
                tx,
                sources_forge::Snapshot {
                    app: sentinel_store::github_app::stand_in_id(),
                    external_id: 42,
                    account_id: 73,
                    login: "account",
                    personal: false,
                    suspended: false,
                    permissions_valid: true,
                    runner: sentinel_core::RunnerPermissions::ALL,
                    write: sentinel_core::WritePermissions::ALL,
                    expected: 0,
                },
                now,
            )?;
            registration::bind_installation_trusted(tx, installation, tenant, now)?;
            let forge = Binding {
                remote: "https://github.com/account/widget.git".into(),
                allowed_refs: vec![REF.into()],
                pipeline_path: ".sentinel.yml".into(),
                trust: String::new(),
            };
            sources::bind(
                tx,
                Authority::HostLocal,
                Some(root.user),
                Update {
                    repo: github_repo,
                    expected: 0,
                    binding: &forge,
                    credential: &Credential::Public,
                    forge: Some((installation, GITHUB_REPO_ID as u64)),
                },
                &["https://github.com".into()],
                &key,
                now,
            )?;
            Ok(())
        })
        .unwrap();
    let token = {
        let secret = store
            .writer()
            .write(move |tx| intake::issue_token(tx, Authority::HostLocal, repo, now))
            .unwrap();
        intake::hook_token_text(&secret)
    };
    Fixture {
        _dir: dir,
        store,
        repo,
        github_repo,
        token,
    }
}

fn body(delivery: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "delivery_id": delivery,
        "ref": REF,
        "old_sha": SHA_A,
        "new_sha": SHA_B,
    }))
    .unwrap()
}

fn state(f: &Fixture, repo: RepoId) -> Vec<State> {
    f.store
        .read(move |c| {
            let tenant = sentinel_store::lookup::repo_tenant(c, repo)?;
            let deliveries = intake::list(c, tenant, repo, None, 100)?;
            Ok(deliveries.into_iter().map(|d| d.state).collect())
        })
        .unwrap()
}

fn signed_push(repository: i64, delivery: Option<&str>) -> (Vec<u8>, String, Option<String>) {
    let payload = serde_json::json!({
        "ref": REF,
        "before": SHA_A,
        "after": SHA_B,
        "created": false,
        "deleted": false,
        "forced": false,
        "installation": {"id": 42},
        "repository": {"id": repository, "full_name": "account/widget", "default_branch": "trunk"},
        "sender": {"login": "ada", "id": 4242},
        "head_commit": {
            "id": SHA_B,
            "message": "Fix the build\n\nIt was broken.",
            "author": {"name": "Ada L.", "username": "ada"},
        },
    });
    sign(payload, delivery)
}

fn signed_pr(action: &str, delivery: &str) -> (Vec<u8>, String) {
    let payload = serde_json::json!({
        "action": action,
        "number": 7,
        "installation": {"id": 42},
        "repository": {"id": GITHUB_REPO_ID, "full_name": "account/widget", "default_branch": "main"},
        "sender": {"login": "grace", "id": 4343},
        "pull_request": {
            "draft": false,
            "head": {"ref": "feature", "sha": "c".repeat(40), "repo": {"id": GITHUB_REPO_ID}},
            "base": {"ref": "main", "sha": "d".repeat(40)},
            "merge_commit_sha": "e".repeat(40),
            "title": "Make it faster",
            "user": {"login": "grace"},
        },
    });
    let (body, signature, _) = sign(payload, Some(delivery));
    (body, signature)
}

#[test]
fn a_delivery_keeps_what_its_event_says_of_the_change() {
    let f = fixture();
    let (push, push_signature, _) = signed_push(GITHUB_REPO_ID, None);
    let (pull, pull_signature) = signed_pr("opened", "about-2");
    for (event, id, body, signature, expected) in [
        (
            "push",
            "about-1",
            push,
            push_signature,
            ("Fix the build", "Ada L.", 4242, "trunk"),
        ),
        (
            "pull_request",
            "about-2",
            pull,
            pull_signature,
            ("Make it faster", "grace", 4343, "main"),
        ),
    ] {
        ingest::github(
            &f.store,
            (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
            event,
            Some(id),
            Some(&signature),
            &body,
            UnixMillis::now(),
        )
        .unwrap();
        let stored: (String, String, i64, String) = f
            .store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT d.subject, d.author, d.sender_id, r.default_branch
                     FROM webhook_deliveries d JOIN repos r ON r.id = d.repo_id WHERE d.external_id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )?)
            })
            .unwrap();
        assert_eq!(
            (&*stored.0, &*stored.1, stored.2, &*stored.3),
            expected,
            "{event}"
        );
    }
}

/// A push event has `repository.pushed_at` as a number of seconds, as in the recorded one of octokit/webhooks.
#[test]
fn a_push_that_comes_late_does_not_run_what_was_started_by_hand_meanwhile() {
    const MINUTE: i64 = 60_000;
    let f = fixture();
    let now = UnixMillis::now();
    let outcome = |id: &str, commit: char, pushed: i64, by_hand: Option<(i64, bool)>| {
        let (commit, repo) = (commit.to_string().repeat(40), f.github_repo);
        if let Some((ago, of_the_commit)) = by_hand {
            let sha = commit.clone();
            f.store
                .writer()
                .write(move |tx| {
                    let tenant = sentinel_store::lookup::repo_tenant(tx, repo)?;
                    let pipeline = sentinel_pipeline::compile_str(
                        "schema: 1\non: [push, manual]\njobs:\n  build:\n    image: IMAGE\n    steps: [{ id: s, run: 'true' }]\n"
                            .replace("IMAGE", &format!("a@sha256:{}", "0".repeat(64)))
                            .as_str(),
                    )
                    .unwrap();
                    let remote = "https://github.com/account/widget.git";
                    let source = PinnedSource::new(remote, &sha, Some(REF)).unwrap();
                    let spec = RunSpec::new(source, pipeline).unwrap();
                    let (run, at) = (RunId::new(), UnixMillis(now.0 - ago));
                    sentinel_store::runs::create_run(tx, tenant, repo, run, &spec, at)?;
                    let provenance = Provenance {
                        tenant,
                        repo,
                        trigger: "manual".into(),
                        delivery: None,
                        provider: None,
                        ref_name: Some(REF.into()),
                        old_sha: None,
                        new_sha: Some(sha.clone()),
                        head_sha: None,
                        base_sha: None,
                        merge_sha: None,
                        pipeline_sha: sha,
                        pipeline_path: of_the_commit.then(|| ".sentinel.yml".into()),
                        pipeline_digest: spec.pipeline.digest.to_le_bytes(),
                        pr_number: None,
                        group_ref: None,
                    };
                    provenance::insert(tx, &provenance, run, at)
                })
                .unwrap();
        }
        let (body, signature, _) = sign(
            serde_json::json!({
                "ref": REF,
                "before": SHA_A,
                "after": commit,
                "installation": {"id": 42},
                "repository": {"id": GITHUB_REPO_ID, "pushed_at": (now.0 - pushed) / 1000},
            }),
            None,
        );
        let accepted = ingest::github(
            &f.store,
            (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
            "push",
            Some(id),
            Some(&signature),
            &body,
            now,
        );
        let Ok(Github::Ingested(accepted)) = accepted else {
            panic!("{id}: {accepted:?}");
        };
        let delivery = f.store.read(move |c| intake::get(c, accepted.id)).unwrap();
        (delivery.state, delivery.reason)
    };
    let started = (State::Ignored, Some("duplicate".into()));
    let runs = (State::Pending, None);
    let hour = 60 * MINUTE;
    assert_eq!(
        outcome("late", '1', hour, Some((30 * MINUTE, true))),
        started
    );
    assert_eq!(outcome("nobody", '2', hour, None), runs);
    // By a script that pushes and starts its run at once.
    assert_eq!(outcome("in-time", '3', 3_000, Some((1_000, true))), runs);
    // Pushed again after it was started: that is another push.
    assert_eq!(outcome("again", '4', hour, Some((2 * hour, true))), runs);
    // Another pipeline than the one the commit has.
    assert_eq!(
        outcome("sent-along", '5', hour, Some((30 * MINUTE, false))),
        runs
    );
}

fn sign(payload: serde_json::Value, delivery: Option<&str>) -> (Vec<u8>, String, Option<String>) {
    let body = serde_json::to_vec(&payload).unwrap();
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, WEBHOOK_SECRET);
    let tag = aws_lc_rs::hmac::sign(&key, &body);
    let mut signature = String::from("sha256=");
    for byte in tag.as_ref() {
        signature.push_str(&format!("{byte:02x}"));
    }
    (body, signature, delivery.map(str::to_owned))
}

fn signed_merge_group(
    action: &str,
    delivery: &str,
    installation: u64,
    repository: i64,
) -> (Vec<u8>, String) {
    let payload = serde_json::json!({
        "action": action,
        "merge_group": {
            "head_ref": "refs/heads/gh-readonly-queue/main/pr-7-aaaaaaaa",
            "head_sha": "e".repeat(40),
            "base_ref": "refs/heads/main",
            "base_sha": "d".repeat(40),
            "head_commit": {"id": "e".repeat(40)},
        },
        "reason": if action == "destroyed" { Some("merged") } else { None },
        "installation": {"id": installation},
        "repository": {"id": repository, "full_name": "account/widget"},
    });
    let (body, signature, _) = sign(payload, Some(delivery));
    (body, signature)
}

fn with_merge_group(
    f: &Fixture,
    delivery: &str,
    body: &[u8],
    signature: &str,
) -> Result<Github, IngestError> {
    let event = "merge_group";
    ingest::github(
        &f.store,
        (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
        event,
        Some(delivery),
        Some(signature),
        body,
        UnixMillis::now(),
    )
}

#[test]
fn merge_group_deliveries_are_signed_deduplicated_and_keep_their_terms() {
    let f = fixture();
    let (body, signature) = signed_merge_group("checks_requested", "mg-1", 42, GITHUB_REPO_ID);
    let mut tampered = body.clone();
    tampered[12] ^= 1;
    assert_eq!(
        with_merge_group(&f, "mg-1", &tampered, &signature),
        Err(IngestError::Unauthenticated)
    );
    let accepted = with_merge_group(&f, "mg-1", &body, &signature).unwrap();
    let Github::Ingested(accepted) = accepted else {
        panic!("a signed merge group must be ingested");
    };
    assert!(!accepted.duplicate);
    assert_eq!(
        with_merge_group(&f, "mg-1", &body, &signature).unwrap(),
        Github::Ingested(sentinel_intake::Ingested {
            duplicate: true,
            ..accepted
        })
    );
    assert_eq!(state(&f, f.github_repo), vec![State::Pending]);

    let row = f.store.read(move |c| intake::get(c, accepted.id)).unwrap();
    assert_eq!(row.event, "merge_group");
    assert_eq!(row.ref_name.as_deref(), Some("refs/heads/main"));
    assert_eq!(row.old_sha.as_deref(), Some("d".repeat(40).as_str()));
    assert_eq!(row.new_sha.as_deref(), Some("e".repeat(40).as_str()));
    let terms = f
        .store
        .read(move |c| intake::merge_for(c, accepted.id))
        .unwrap()
        .unwrap();
    assert_eq!(terms.action, "checks_requested");
    assert_eq!(
        terms.head_ref,
        "refs/heads/gh-readonly-queue/main/pr-7-aaaaaaaa"
    );
    assert_eq!(terms.base_ref, "main");
    assert_eq!(terms.head_repo, GITHUB_REPO_ID as u64);
    assert_eq!(terms.reason, None);

    let (destroyed, signature) = signed_merge_group("destroyed", "mg-2", 42, GITHUB_REPO_ID);
    assert_matches!(
        with_merge_group(&f, "mg-2", &destroyed, &signature).unwrap(),
        Github::Ingested(_)
    );

    // A misplaced action and an unrelated ref shape are acknowledged, never stored.
    let (closed, signature) = signed_merge_group("reopened", "mg-3", 42, GITHUB_REPO_ID);
    assert_eq!(
        with_merge_group(&f, "mg-3", &closed, &signature).unwrap(),
        Github::Ignored("merge_group_action")
    );
    let (bad_ref, signature, _) = sign(
        serde_json::json!({
            "action": "checks_requested",
            "merge_group": {
                "head_ref": "refs/tags/not-a-queue-branch",
                "head_sha": "e".repeat(40),
                "base_ref": "refs/heads/main",
                "base_sha": "d".repeat(40),
            },
            "installation": {"id": 42},
            "repository": {"id": GITHUB_REPO_ID},
        }),
        Some("mg-4"),
    );
    assert_eq!(
        with_merge_group(&f, "mg-4", &bad_ref, &signature),
        Err(IngestError::InvalidRequest("payload ref"))
    );
    // An unbound repository, and one bound under another installation, are both
    // answered so the sender stops retrying and neither reaches a stored row.
    let (unbound, signature) = signed_merge_group("checks_requested", "mg-5", 42, 92);
    assert_eq!(
        with_merge_group(&f, "mg-5", &unbound, &signature).unwrap(),
        Github::Ignored("unbound_repository")
    );
    let (foreign, signature) = signed_merge_group("checks_requested", "mg-6", 43, GITHUB_REPO_ID);
    assert_eq!(
        with_merge_group(&f, "mg-6", &foreign, &signature).unwrap(),
        Github::Ignored("unbound_repository")
    );
    assert_eq!(
        state(&f, f.github_repo),
        vec![State::Pending, State::Pending],
        "only the two bound deliveries are stored"
    );
}

#[test]
fn the_generic_path_authenticates_scopes_and_deduplicates() {
    let f = fixture();
    let now = UnixMillis::now();
    let first = ingest::generic(&f.store, &f.token, f.repo, &body("hook-1"), now).unwrap();
    assert!(!first.duplicate);
    let again = ingest::generic(&f.store, &f.token, f.repo, &body("hook-1"), now).unwrap();
    assert!(again.duplicate && again.id == first.id);
    assert_eq!(state(&f, f.repo), vec![State::Pending]);

    assert_eq!(
        ingest::generic(&f.store, &f.token, f.repo, b"not json", now),
        Err(IngestError::InvalidRequest("body"))
    );
    assert_eq!(
        ingest::generic(
            &f.store,
            "sentinel_hook_not-a-secret",
            f.repo,
            &body("hook-2"),
            now
        ),
        Err(IngestError::Unauthenticated)
    );
    assert_eq!(
        ingest::generic(
            &f.store,
            "sentinel_hook_not-a-secret",
            f.repo,
            b"not json",
            now
        ),
        Err(IngestError::Unauthenticated)
    );
    let unknown = RepoId::new();
    assert_matches!(
        ingest::generic(&f.store, &f.token, unknown, &body("hook-3"), now),
        Err(IngestError::Unauthenticated)
    );
    assert_eq!(state(&f, f.repo).len(), 1);
}

#[test]
fn the_github_path_verifies_the_raw_body_and_maps_the_installation() {
    let f = fixture();
    let now = UnixMillis::now();
    let (body, signature, delivery) = signed_push(GITHUB_REPO_ID, Some("gh-1"));
    assert_eq!(
        ingest::github(
            &f.store,
            (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
            "ping",
            None,
            Some(&signature),
            &body,
            now
        )
        .unwrap(),
        Github::Pong
    );
    let mut tampered = body.clone();
    tampered[10] ^= 1;
    assert_eq!(
        ingest::github(
            &f.store,
            (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
            "push",
            delivery.as_deref(),
            Some(&signature),
            &tampered,
            now
        ),
        Err(IngestError::Unauthenticated)
    );
    assert_eq!(
        ingest::github(
            &f.store,
            (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
            "push",
            None,
            None,
            &body,
            now
        ),
        Err(IngestError::Unauthenticated)
    );
    assert_eq!(
        ingest::github(
            &f.store,
            (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
            "push",
            None,
            Some(&signature),
            &body,
            now
        ),
        Err(IngestError::InvalidRequest("delivery header"))
    );
    let (other_body, other_signature, other_delivery) = signed_push(92, Some("gh-2"));
    assert_eq!(
        ingest::github(
            &f.store,
            (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
            "push",
            other_delivery.as_deref(),
            Some(&other_signature),
            &other_body,
            now
        )
        .unwrap(),
        Github::Ignored("unbound_repository")
    );
    assert_eq!(
        ingest::github(
            &f.store,
            (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
            "workflow_run",
            Some("gh-3"),
            Some(&signature),
            &body,
            now
        )
        .unwrap(),
        Github::Ignored("unsupported_event")
    );
    let pr = signed_pr("opened", "gh-4");
    assert_matches!(
        ingest::github(
            &f.store,
            (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
            "pull_request",
            Some("gh-4"),
            Some(&pr.1),
            &pr.0,
            now
        )
        .unwrap(),
        Github::Ingested(_)
    );
    let labeled = signed_pr("labeled", "gh-5");
    assert_eq!(
        ingest::github(
            &f.store,
            (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
            "pull_request",
            Some("gh-5"),
            Some(&labeled.1),
            &labeled.0,
            now
        )
        .unwrap(),
        Github::Ignored("pr_action")
    );
    // octokit/webhooks, pull_request/edited.schema.json: `changes` holds `title`, `body` or `base`, the last with the
    // `ref` and the `sha` it had `from`.
    let edited = |delivery: &str, changes: serde_json::Value| {
        let (body, _) = signed_pr("edited", delivery);
        let mut payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
        payload["changes"] = changes;
        let (body, signature, _) = sign(payload, Some(delivery));
        ingest::github(
            &f.store,
            (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
            "pull_request",
            Some(delivery),
            Some(&signature),
            &body,
            now,
        )
        .unwrap()
    };
    assert_eq!(
        edited("gh-6", serde_json::json!({"title": {"from": "Before"}})),
        Github::Ignored("pr_action")
    );
    let retargeted = edited(
        "gh-7",
        serde_json::json!({"base": {"ref": {"from": "old"}, "sha": {"from": "a".repeat(40)}}}),
    );
    assert!(
        matches!(retargeted, Github::Ingested(_)),
        "another base branch is another merge: {retargeted:?}"
    );
    let delivery_id = f
        .store
        .read(|c| {
            Ok(c.query_row(
                "SELECT id FROM webhook_deliveries WHERE external_id = 'gh-4'",
                [],
                |r| r.get::<_, [u8; 16]>(0),
            )?)
        })
        .map(|bytes| sentinel_core::DeliveryId::from_bytes(bytes).unwrap())
        .unwrap();
    let (body_closed, _) = signed_pr("closed", "gh-8");
    let mut payload: serde_json::Value = serde_json::from_slice(&body_closed).unwrap();
    payload["pull_request"]["updated_at"] = "2026-01-02T03:04:05Z".into();
    let closed = sign(payload, Some("gh-8"));
    let Github::Ingested(closed) = ingest::github(
        &f.store,
        (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
        "pull_request",
        Some("gh-8"),
        Some(&closed.1),
        &closed.0,
        now,
    )
    .unwrap() else {
        panic!("the end of a pull request is an event");
    };
    let happened: Option<i64> = f
        .store
        .read(move |c| {
            Ok(c.query_row(
                "SELECT updated_ms FROM pr_deliveries WHERE delivery_id = ?1",
                [closed.id.as_bytes()],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(happened, Some(1767323045000));
    let row = f.store.read(move |c| intake::get(c, closed.id)).unwrap();
    assert_eq!(row.state, State::Ignored, "nothing is left to resolve");
    assert_eq!(row.reason.as_deref(), Some("pr_closed"));
    let row = f.store.read(move |c| intake::get(c, delivery_id)).unwrap();
    assert_eq!(row.event, "pull_request");
    assert_eq!(row.ref_name.as_deref(), Some("refs/heads/main"));
    assert_eq!(row.new_sha.as_deref(), Some("e".repeat(40).as_str()));
    let terms = f
        .store
        .read(move |c| intake::pr_for(c, delivery_id))
        .unwrap()
        .unwrap();
    assert_eq!(terms.number, 7);
    assert_eq!(terms.head_repo, GITHUB_REPO_ID as u64);
    assert_eq!(terms.base_ref, "main");
    assert_eq!(terms.merge_sha.as_deref(), Some("e".repeat(40).as_str()));
    let accepted = ingest::github(
        &f.store,
        (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
        "push",
        delivery.as_deref(),
        Some(&signature),
        &body,
        now,
    )
    .unwrap();
    let Github::Ingested(accepted) = accepted else {
        panic!("bound push must be ingested");
    };
    assert!(!accepted.duplicate);
    let again = ingest::github(
        &f.store,
        (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
        "push",
        delivery.as_deref(),
        Some(&signature),
        &body,
        now,
    )
    .unwrap();
    assert_eq!(
        again,
        Github::Ingested(sentinel_intake::Ingested {
            duplicate: true,
            ..accepted
        })
    );
    // Those of one millisecond come in any order.
    let all = state(&f, f.github_repo);
    let pending = all.iter().filter(|state| **state == State::Pending);
    assert_eq!((pending.count(), all.len()), (3, 4), "{all:?}");
    assert_eq!(
        ingest::github(
            &f.store,
            (
                sentinel_store::github_app::stand_in_id(),
                b"another-webhook-secret"
            ),
            "push",
            delivery.as_deref(),
            Some(&signature),
            &body,
            now
        ),
        Err(IngestError::Unauthenticated)
    );
    let suspend = serde_json::json!({
        "action": "suspend",
        "installation": {"id": 42},
    });
    let (suspend_body, suspend_sig, _) = sign(suspend, Some("gh-6"));
    let suspended = ingest::github(
        &f.store,
        (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
        "installation",
        Some("gh-6"),
        Some(&suspend_sig),
        &suspend_body,
        now,
    )
    .unwrap();
    assert_eq!(
        suspended,
        Github::Controlled {
            outcome: "installation_disabled".into(),
            duplicate: false,
        }
    );
    let replay = ingest::github(
        &f.store,
        (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
        "installation",
        Some("gh-6"),
        Some(&suspend_sig),
        &suspend_body,
        now,
    )
    .unwrap();
    assert_eq!(
        replay,
        Github::Controlled {
            outcome: "installation_disabled".into(),
            duplicate: true,
        }
    );
    let deleted = serde_json::json!({
        "action": "deleted",
        "installation": {"id": 42},
    });
    let (deleted_body, deleted_sig, _) = sign(deleted, Some("gh-6"));
    assert_eq!(
        ingest::github(
            &f.store,
            (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
            "installation",
            Some("gh-6"),
            Some(&deleted_sig),
            &deleted_body,
            now
        ),
        Err(IngestError::Conflict)
    );
}

#[test]
fn the_lane_resolves_on_a_wake_and_on_its_tick() {
    let f = fixture();
    let (tx, rx) = mpsc::channel::<Batch>();
    let lane = Lane::start(
        Arc::clone(&f.store),
        None,
        None,
        Config {
            idle: Duration::from_millis(25),
            ..Config::default()
        },
        move |batch| {
            let _ = tx.send(batch.clone());
        },
    );

    let now = UnixMillis::now();
    let woken = ingest::generic(&f.store, &f.token, f.repo, &body("wake-1"), now).unwrap();
    lane.waker().wake();
    let batch = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("wake resolved");
    assert!(batch.settled.iter().any(|s| s.id == woken.id));
    let ticked = ingest::generic(&f.store, &f.token, f.repo, &body("tick-1"), now).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_ticked = false;
    while Instant::now() < deadline && !saw_ticked {
        if let Ok(batch) = rx.recv_timeout(Duration::from_millis(250)) {
            saw_ticked |= batch.settled.iter().any(|s| s.id == ticked.id);
        }
    }
    assert!(saw_ticked, "the idle tick resolves without a wake");
    assert_eq!(
        state(&f, f.repo),
        vec![State::Ready, State::Ready],
        "both deliveries settled ready"
    );

    drop(lane);
    ingest::generic(&f.store, &f.token, f.repo, &body("after-stop"), now).unwrap();
    thread::sleep(Duration::from_millis(50));
    assert!(
        state(&f, f.repo).contains(&State::Pending),
        "nothing resolves after the lane stopped"
    );
}

#[test]
fn a_push_to_the_default_branch_and_an_open_pull_request_are_followed() {
    let f = fixture();
    let send = |event: &str, id: &str, payload: serde_json::Value| {
        let (body, signature, _) = sign(payload, None);
        ingest::github(
            &f.store,
            (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
            event,
            Some(id),
            Some(&signature),
            &body,
            UnixMillis::now(),
        )
        .unwrap();
    };
    let followed = || -> Vec<(i64, String, String)> {
        f.store
            .read(|c| {
                let mut stmt = c.prepare(
                    "SELECT pull, head_sha, subject FROM github_commits ORDER BY pull, head_sha",
                )?;
                Ok(stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<Result<_, _>>()?)
            })
            .unwrap()
    };
    let push: serde_json::Value =
        serde_json::from_slice(&signed_push(GITHUB_REPO_ID, None).0).unwrap();
    send("push", "follow-1", push.clone());
    assert_eq!(followed(), [], "another branch");
    let mut to_default = push;
    to_default["repository"]["default_branch"] = REF.strip_prefix("refs/heads/").unwrap().into();
    send("push", "follow-2", to_default);
    let pull = |action: &str| -> serde_json::Value {
        serde_json::from_slice(&signed_pr(action, "x").0).unwrap()
    };
    send("pull_request", "follow-3", pull("opened"));
    let pushed = (0, SHA_B.to_owned(), "Fix the build".to_owned());
    let opened = (7, "c".repeat(40), "Make it faster".to_owned());
    assert_eq!(followed(), [pushed.clone(), opened]);
    // GitHub's schema of the event allows null for the repository of the head: a fork can be gone by then.
    let mut closed = pull("closed");
    closed["pull_request"]["head"]["repo"] = serde_json::Value::Null;
    closed["pull_request"]["updated_at"] = "2099-01-01T00:00:00Z".into();
    send("pull_request", "follow-4", closed);
    assert_eq!(followed(), std::slice::from_ref(&pushed));
    let mut late = pull("synchronize");
    late["pull_request"]["updated_at"] = "2099-01-01T00:00:00Z".into();
    send("pull_request", "follow-5", late);
    assert_eq!(followed(), [pushed], "it was closed in the same second");
}

/// The event is a recorded one (see `sentinel-github/tests/recorded.rs`), about this fixture's repository.
#[test]
fn a_signed_check_of_another_app_is_kept_and_starts_nothing() {
    let f = fixture();
    let recorded: serde_json::Value = serde_json::from_str(include_str!(
        "../../sentinel-github/tests/recorded/check_runs.json"
    ))
    .unwrap();
    let send = |installation: u64, repository: i64, app: Option<i64>| {
        let mut event = recorded["delivery"].clone();
        event["check_run"] = recorded["actions"].clone();
        event["installation"] = serde_json::json!({"id": installation});
        event["repository"]["id"] = repository.into();
        if let Some(app) = app {
            event["check_run"]["app"]["id"] = app.into();
        }
        let (body, signature, _) = sign(event, None);
        ingest::github(
            &f.store,
            (sentinel_store::github_app::stand_in_id(), WEBHOOK_SECRET),
            "check_run",
            Some("check-1"),
            Some(&signature),
            &body,
            UnixMillis::now(),
        )
        .unwrap()
    };
    let rows = || {
        f.store
            .read(|c| {
                Ok(c.query_row("SELECT COUNT(*) FROM github_checks", [], |r| {
                    r.get::<_, i64>(0)
                })?)
            })
            .unwrap()
    };
    let own: i64 = f
        .store
        .read(|c| Ok(c.query_row("SELECT app_id FROM github_apps", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(
        send(42, GITHUB_REPO_ID, Some(own)),
        Github::Ignored("check_run")
    );
    assert_eq!(send(43, GITHUB_REPO_ID, None), Github::Ignored("check_run"));
    assert_eq!(
        send(42, GITHUB_REPO_ID + 1, None),
        Github::Ignored("check_run")
    );
    assert_eq!(rows(), 0);
    assert_matches!(send(42, GITHUB_REPO_ID, None), Github::Controlled { .. });
    assert_eq!(
        send(42, GITHUB_REPO_ID, None),
        Github::Ignored("check_run"),
        "the same again"
    );
    assert_eq!(rows(), 1);
    assert_eq!(state(&f, f.github_repo), vec![]);
}
