use rusqlite::Connection;
use sentinel_auth::sealed::Key;
use sentinel_core::{
    DeliveryId, RepoId, RunId, TenantId, UnixMillis, UserId,
    auth::{Namespace, Permissions, Principal},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::source::{Binding, Credential};
use sentinel_store::{
    Error,
    auth::{self, NamespaceKind, provisioning},
    intake::{self, Accepted, NewDelivery, Resolution, State},
    provenance,
    registration::{self, Authority},
    runs,
    sources::{self, Update},
    sources_forge,
};

const NOW: UnixMillis = UnixMillis(1_000);
const REF: &str = "refs/heads/main";
const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SHA_ZERO: &str = "0000000000000000000000000000000000000000";

struct Fixture {
    conn: Connection,
    key: Key,
    _dir: tempfile::TempDir,
    alice: Principal,
    tenant: TenantId,
    repo: RepoId,
    other: RepoId,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    Key::create(&path).unwrap();
    let key = Key::load(&path).unwrap();
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    sentinel_store::migrate(&mut conn).unwrap();
    let alice = Principal::new(UserId::new(), Permissions::ALL, None, None);
    let (tenant, repo, other) = (TenantId::new(), RepoId::new(), RepoId::new());
    let tx = conn.transaction().unwrap();
    provisioning::insert_human(&tx, alice.user, "alice", true, NOW).unwrap();
    auth::create_namespace(
        &tx,
        alice,
        tenant,
        Namespace::parse("alice").unwrap(),
        NamespaceKind::Personal(alice.user),
        NOW,
    )
    .unwrap();
    auth::create_repo(&tx, alice, tenant, repo, "app", NOW).unwrap();
    auth::create_repo(&tx, alice, tenant, other, "other", NOW).unwrap();
    tx.commit().unwrap();
    let mut f = Fixture {
        conn,
        key,
        _dir: dir,
        alice,
        tenant,
        repo,
        other,
    };
    bind(&mut f, 0);
    f
}

fn binding(remote: &str) -> Binding {
    Binding {
        remote: remote.into(),
        allowed_refs: vec![REF.into(), "refs/tags/v*".into()],
        pipeline_path: ".sentinel.yml".into(),
        trust: String::new(),
    }
}

fn bind(f: &mut Fixture, expected: u64) -> u64 {
    let tx = f.conn.transaction().unwrap();
    let version = sources::bind(
        &tx,
        Authority::HostLocal,
        Some(f.alice.user),
        Update {
            repo: f.repo,
            expected,
            binding: &binding("https://git.example:8443/team/repo.git"),
            credential: &Credential::Https {
                username: "deploy".into(),
                secret: "deploy-token".into(),
            },
            forge: None,
        },
        &["https://git.example:8443".into()],
        &f.key,
        NOW,
    )
    .unwrap();
    tx.commit().unwrap();
    version
}

fn accept_with(
    f: &mut Fixture,
    external_id: &str,
    ref_name: &str,
    old: &str,
    new: &str,
) -> Result<Accepted, Error> {
    let tx = f.conn.transaction().unwrap();
    match intake::accept(
        &tx,
        f.repo,
        &NewDelivery {
            authentication: sentinel_store::intake::Authentication::HookToken,
            provider: "generic",
            external_id,
            event: "ref_update",
            ref_name,
            old_sha: old,
            new_sha: new,
        },
        None,
        NOW,
    ) {
        Ok(accepted) => {
            tx.commit().unwrap();
            Ok(accepted)
        }
        Err(error) => {
            tx.rollback().unwrap();
            Err(error)
        }
    }
}

fn accept(f: &mut Fixture, external_id: &str, ref_name: &str, old: &str, new: &str) -> Accepted {
    accept_with(f, external_id, ref_name, old, new).unwrap()
}

fn accept_err(f: &mut Fixture, external_id: &str, ref_name: &str, new: &str) -> Error {
    accept_with(f, external_id, ref_name, SHA_A, new).unwrap_err()
}

fn fetch(f: &Fixture, id: DeliveryId) -> intake::Delivery {
    intake::get(&f.conn, id).unwrap()
}

fn count(f: &Fixture) -> i64 {
    f.conn
        .query_row("SELECT count(*) FROM webhook_deliveries", [], |r| r.get(0))
        .unwrap()
}

const QUEUE_A: &str = "refs/heads/gh-readonly-queue/main/pr-7-aaaaaaaa";
const QUEUE_B: &str = "refs/heads/gh-readonly-queue/main/pr-8-bbbbbbbb";

fn accept_merge(
    f: &mut Fixture,
    external_id: &str,
    action: &str,
    queue: &str,
    head: &str,
    base: &str,
) -> Result<Accepted, Error> {
    let tx = f.conn.transaction().unwrap();
    let terms = intake::MergeTerms {
        action,
        head_ref: queue,
        head_sha: head,
        base_ref: "main",
        base_sha: base,
        head_repo: 91,
        reason: (action == "destroyed").then_some("merged"),
    };
    let outcome = intake::accept_merge_group(
        &tx,
        f.repo,
        &NewDelivery {
            authentication: sentinel_store::intake::Authentication::SignedWebhook,
            provider: "github",
            external_id,
            event: "merge_group",
            ref_name: REF,
            old_sha: base,
            new_sha: head,
        },
        &terms,
        NOW,
    );
    match outcome {
        Ok(accepted) => {
            tx.commit().unwrap();
            Ok(accepted)
        }
        Err(error) => {
            tx.rollback().unwrap();
            Err(error)
        }
    }
}

#[test]
fn merge_group_terms_are_bounded_immutable_and_follow_their_delivery() {
    let mut f = fixture();
    let accepted = accept_merge(&mut f, "mg-1", "checks_requested", QUEUE_A, SHA_A, SHA_B)
        .unwrap()
        .id();
    let row = fetch(&f, accepted);
    assert_eq!(row.event, "merge_group");
    assert_eq!(row.provider, "github");
    assert_eq!(row.ref_name.as_deref(), Some(REF));
    assert_eq!(row.new_sha.as_deref(), Some(SHA_A));
    let terms = intake::merge_for(&f.conn, accepted).unwrap().unwrap();
    assert_eq!(terms.action, "checks_requested");
    assert_eq!(terms.head_ref, QUEUE_A);
    assert_eq!(terms.head_repo, 91);
    assert_eq!(terms.reason, None);

    // A redelivery of the same delivery ID is an acknowledgement, and the same ID
    // with other terms is a conflict, exactly as for every other delivery.
    assert_eq!(
        accept_merge(&mut f, "mg-1", "checks_requested", QUEUE_A, SHA_A, SHA_B).unwrap(),
        Accepted::Duplicate(accepted)
    );
    // The same delivery ID naming other commits is a conflict, as for any delivery.
    assert!(matches!(
        accept_merge(
            &mut f,
            "mg-1",
            "checks_requested",
            QUEUE_A,
            SHA_A,
            &"c".repeat(40)
        ),
        Err(Error::Conflict)
    ));
    // Terms are validated before anything is written.
    for (action, queue, head) in [
        ("", QUEUE_A, SHA_A),
        ("checks_requested", "main", SHA_A),
        ("checks_requested", QUEUE_A, "not a sha"),
    ] {
        assert!(
            matches!(
                accept_merge(&mut f, "mg-bad", action, queue, head, SHA_B),
                Err(Error::InvalidInput(_))
            ),
            "{action} {queue} {head}"
        );
    }
    assert_eq!(count(&f), 1);

    // The terms are written once and leave with their delivery.
    assert!(
        f.conn
            .execute(
                "UPDATE merge_deliveries SET head_sha = ?1 WHERE delivery_id = ?2",
                rusqlite::params![SHA_B, accepted.as_bytes()],
            )
            .is_err()
    );
    let tx = f.conn.transaction().unwrap();
    tx.execute(
        "DELETE FROM webhook_deliveries WHERE id = ?1",
        [accepted.as_bytes()],
    )
    .unwrap();
    tx.commit().unwrap();
    assert!(
        intake::merge_for(&f.conn, accepted).unwrap().is_none(),
        "the terms left with the delivery"
    );
}

#[test]
fn a_groups_open_deliveries_see_each_other_as_duplicates_and_their_run() {
    let mut f = fixture();
    let first = accept_merge(&mut f, "mg-a", "checks_requested", QUEUE_A, SHA_A, SHA_B)
        .unwrap()
        .id();
    let second = accept_merge(&mut f, "mg-b", "checks_requested", QUEUE_A, SHA_A, SHA_B)
        .unwrap()
        .id();
    let other = accept_merge(&mut f, "mg-c", "checks_requested", QUEUE_B, SHA_A, SHA_B)
        .unwrap()
        .id();
    let state = |f: &Fixture, id: DeliveryId| {
        let row = fetch(f, id);
        intake::merge_group_state(&f.conn, &row, QUEUE_A, SHA_A).unwrap()
    };
    // Two deliveries of one group accepted in the same millisecond are ordered by
    // id, so exactly one stands for the group and the other is its duplicate,
    // whichever reaches the lane first.
    let (waiting, duplicate) = if state(&f, first).earlier_open {
        (second, first)
    } else {
        (first, second)
    };
    assert!(!state(&f, waiting).earlier_open);
    assert!(state(&f, duplicate).earlier_open);
    assert_eq!(state(&f, first).run, None);
    assert!(!state(&f, first).gone);
    let other_row = fetch(&f, other);
    let other_state = intake::merge_group_state(&f.conn, &other_row, QUEUE_B, SHA_A).unwrap();
    assert!(!other_state.earlier_open, "another group is another stream");

    // A destroyed group with no run leaves the group gone, which settles a
    // delivery of it that arrives afterwards.
    let destroyed = accept_merge(&mut f, "mg-d", "destroyed", QUEUE_A, SHA_A, SHA_B)
        .unwrap()
        .id();
    let row = fetch(&f, destroyed);
    let tx = f.conn.unchecked_transaction().unwrap();
    let reason = intake::destroy_merge_group(&tx, &row, QUEUE_A, SHA_A, NOW).unwrap();
    tx.commit().unwrap();
    assert_eq!(reason, "merge_group_merged");
    assert!(state(&f, waiting).gone);
    assert_eq!(fetch(&f, waiting).state, State::Ignored);
    assert_eq!(fetch(&f, duplicate).state, State::Ignored);
    assert_eq!(
        fetch(&f, other).state,
        State::Pending,
        "nothing else closed"
    );
}

#[test]
fn acceptance_is_deduplicated_and_redelivery_is_an_acknowledgement() {
    let mut f = fixture();
    let Accepted::Fresh(id) = accept(&mut f, "push-1", REF, SHA_A, SHA_B) else {
        panic!("first acceptance must be fresh");
    };
    assert_eq!(fetch(&f, id).state, State::Pending);
    assert_eq!(
        accept(&mut f, "push-1", REF, SHA_A, SHA_B),
        Accepted::Duplicate(id)
    );
    assert_eq!(count(&f), 1);
    assert_eq!(fetch(&f, id).state, State::Pending);
    assert!(matches!(
        accept_err(&mut f, "push-1", "refs/heads/other", SHA_B),
        Error::Conflict
    ));
    let Accepted::Fresh(second) = accept(&mut f, "push-2", REF, SHA_B, SHA_A) else {
        panic!("distinct delivery must be fresh");
    };
    assert_ne!(second, id);

    let tx = f.conn.transaction().unwrap();
    intake::issue_token(&tx, Authority::HostLocal, f.repo, NOW).unwrap();
    sources::revoke(
        &tx,
        Authority::HostLocal,
        Some(f.alice.user),
        f.repo,
        1,
        NOW,
    )
    .unwrap();
    tx.commit().unwrap();
    assert!(intake::token_issued(&f.conn, f.repo).unwrap().is_none());
    assert!(matches!(
        accept_err(&mut f, "push-3", REF, SHA_B),
        Error::Forbidden
    ));
}

#[test]
fn malformed_terms_are_refused_before_anything_is_stored() {
    let mut f = fixture();
    let uppercase = SHA_A.to_uppercase();
    for (id, ref_name, new) in [
        ("", REF, SHA_A),
        ("has space", REF, SHA_A),
        ("ok", "not-a-ref", SHA_A),
        ("ok", REF, "zzzz"),
        ("ok", REF, uppercase.as_str()),
    ] {
        let error = accept_err(&mut f, id, ref_name, new);
        assert!(
            matches!(error, Error::InvalidInput(_)),
            "{id:?} {ref_name:?} {new:?}: {error:?}"
        );
    }
    assert_eq!(count(&f), 0);
}

#[test]
fn the_admission_bound_refuses_new_events_but_still_acknowledges_duplicates() {
    let mut f = fixture();
    let tx = f.conn.transaction().unwrap();
    for index in 0..intake::MAX_PENDING_PER_REPO {
        tx.execute(
            "INSERT INTO webhook_deliveries(id, tenant_id, repo_id, provider, external_id,
                event, ref_name, old_sha, new_sha, state, received_ms)
             VALUES (?1, ?2, ?3, 'generic', ?4, 'ref_update', ?5, ?6, ?7, 0, ?8)",
            rusqlite::params![
                DeliveryId::new().as_bytes(),
                f.tenant.as_bytes(),
                f.repo.as_bytes(),
                format!("filler-{index}"),
                REF,
                SHA_A,
                SHA_B,
                NOW.0
            ],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    assert!(matches!(
        accept_err(&mut f, "one-too-many", REF, SHA_B),
        Error::Overloaded
    ));
    let existing: DeliveryId = f
        .conn
        .query_row(
            "SELECT id FROM webhook_deliveries WHERE external_id = 'filler-0'",
            [],
            |r| r.get::<_, [u8; 16]>(0),
        )
        .map(|bytes| DeliveryId::from_bytes(bytes).unwrap())
        .unwrap();
    assert_eq!(
        accept(&mut f, "filler-0", REF, SHA_A, SHA_B),
        Accepted::Duplicate(existing)
    );
}

#[test]
fn hook_secrets_are_digest_only_rotatable_and_revocable() {
    let mut f = fixture();
    let tx = f.conn.transaction().unwrap();
    let first = intake::issue_token(&tx, Authority::credential(f.alice), f.repo, NOW).unwrap();
    tx.commit().unwrap();
    assert_eq!(
        intake::authenticate(&f.conn, &first).unwrap(),
        Some((f.tenant, f.repo))
    );
    assert_eq!(intake::token_issued(&f.conn, f.repo).unwrap(), Some(NOW));
    let stored: Vec<u8> = f
        .conn
        .query_row("SELECT token_digest FROM source_intake_tokens", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(stored.len(), 32);
    let mut text = String::new();
    first.expose(&mut text);
    assert_ne!(stored, text.as_bytes());
    assert_eq!(
        intake::authenticate(&f.conn, &sentinel_auth::secret::Secret::generate()).unwrap(),
        None
    );

    let tx = f.conn.transaction().unwrap();
    let second = intake::issue_token(&tx, Authority::HostLocal, f.repo, NOW).unwrap();
    tx.commit().unwrap();
    assert_eq!(intake::authenticate(&f.conn, &first).unwrap(), None);
    assert_eq!(
        intake::authenticate(&f.conn, &second).unwrap(),
        Some((f.tenant, f.repo))
    );

    let tx = f.conn.transaction().unwrap();
    intake::revoke_token(&tx, Authority::HostLocal, f.repo, NOW).unwrap();
    tx.commit().unwrap();
    assert_eq!(intake::authenticate(&f.conn, &second).unwrap(), None);
    assert!(intake::token_issued(&f.conn, f.repo).unwrap().is_none());
    let tx = f.conn.transaction().unwrap();
    assert!(matches!(
        intake::revoke_token(&tx, Authority::HostLocal, f.repo, NOW),
        Err(Error::NotFound)
    ));
    tx.rollback().unwrap();

    let (action, actor): (String, Option<[u8; 16]>) = f
        .conn
        .query_row(
            "SELECT action, actor FROM source_audit WHERE action = 'hook-token' ORDER BY seq LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(action, "hook-token");
    assert_eq!(actor, Some(*f.alice.user.as_bytes()));

    let tx = f.conn.transaction().unwrap();
    let third = intake::issue_token(&tx, Authority::HostLocal, f.repo, NOW).unwrap();
    tx.commit().unwrap();
    f.conn
        .execute(
            "UPDATE tenants SET active = 0 WHERE id = ?1",
            [f.tenant.as_bytes()],
        )
        .unwrap();
    assert_eq!(intake::authenticate(&f.conn, &third).unwrap(), None);
}

#[test]
fn github_targets_resolve_only_through_a_bound_installation() {
    let mut f = fixture();
    let snapshot = |expected, suspended| sources_forge::Snapshot {
        app: sentinel_store::github_app::stand_in_id(),
        external_id: 42,
        account_id: 73,
        login: "account",
        personal: false,
        suspended,
        permissions_valid: true,
        runner: sentinel_core::RunnerPermissions::ALL,
        write: sentinel_core::WritePermissions::ALL,
        expected,
    };
    let tx = f.conn.transaction().unwrap();
    sentinel_store::github_app::stand_in(&tx).unwrap();
    let installation = sources_forge::refresh(&tx, snapshot(0, false), NOW).unwrap();
    tx.commit().unwrap();
    assert!(matches!(
        intake::github_target(&f.conn, sentinel_store::github_app::stand_in_id(), "42", 91),
        Err(Error::NotFound)
    ));
    let tx = f.conn.transaction().unwrap();
    registration::bind_installation_trusted(&tx, installation, f.tenant, NOW).unwrap();
    let forge = binding("https://github.com/account/repo.git");
    sources::bind(
        &tx,
        Authority::HostLocal,
        Some(f.alice.user),
        Update {
            repo: f.repo,
            expected: 1,
            binding: &forge,
            credential: &Credential::Public,
            forge: Some((installation, 91)),
        },
        &["https://github.com".into()],
        &f.key,
        NOW,
    )
    .unwrap();
    tx.commit().unwrap();
    assert_eq!(
        intake::github_target(&f.conn, sentinel_store::github_app::stand_in_id(), "42", 91)
            .unwrap(),
        (f.tenant, f.repo)
    );
    assert!(matches!(
        intake::github_target(&f.conn, sentinel_store::github_app::stand_in_id(), "42", 92),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        intake::github_target(&f.conn, sentinel_store::github_app::stand_in_id(), "43", 91),
        Err(Error::NotFound)
    ));
    let tx = f.conn.transaction().unwrap();
    sentinel_store::github_app::stand_in(&tx).unwrap();
    sources_forge::refresh(&tx, snapshot(1, true), NOW).unwrap();
    tx.commit().unwrap();
    assert!(matches!(
        intake::github_target(&f.conn, sentinel_store::github_app::stand_in_id(), "42", 91),
        Err(Error::NotFound)
    ));
    let tx = f.conn.transaction().unwrap();
    sentinel_store::github_app::stand_in(&tx).unwrap();
    sources_forge::refresh(&tx, snapshot(2, false), NOW).unwrap();
    sources::revoke(
        &tx,
        Authority::HostLocal,
        Some(f.alice.user),
        f.repo,
        2,
        NOW,
    )
    .unwrap();
    tx.commit().unwrap();
    assert!(matches!(
        intake::github_target(&f.conn, sentinel_store::github_app::stand_in_id(), "42", 91),
        Err(Error::NotFound)
    ));
    let tx = f.conn.transaction().unwrap();
    sentinel_store::github_app::stand_in(&tx).unwrap();
    sources_forge::refresh(&tx, snapshot(3, false), NOW).unwrap();
    sources::bind(
        &tx,
        Authority::HostLocal,
        Some(f.alice.user),
        Update {
            repo: f.repo,
            expected: 3,
            binding: &forge,
            credential: &Credential::Public,
            forge: Some((installation, 91)),
        },
        &["https://github.com".into()],
        &f.key,
        NOW,
    )
    .unwrap();
    tx.commit().unwrap();
    f.conn
        .execute(
            "UPDATE tenants SET active = 0 WHERE id = ?1",
            [f.tenant.as_bytes()],
        )
        .unwrap();
    assert!(matches!(
        intake::github_target(&f.conn, sentinel_store::github_app::stand_in_id(), "42", 91),
        Err(Error::NotFound)
    ));
}

#[test]
fn resolution_settles_every_case_with_an_explicit_reason() {
    let mut f = fixture();
    let _ = accept(&mut f, "suspended-1", REF, SHA_A, SHA_B);
    let _ = accept(&mut f, "suspended-2", REF, SHA_B, SHA_ZERO);
    let _ = accept(&mut f, "suspended-3", "refs/heads/other", SHA_A, SHA_B);

    f.conn
        .execute(
            "UPDATE tenants SET active = 0 WHERE id = ?1",
            [f.tenant.as_bytes()],
        )
        .unwrap();
    let tx = f.conn.transaction().unwrap();
    let settled = intake::resolve_due(&tx, NOW, 10).unwrap();
    tx.commit().unwrap();
    assert_eq!(settled.len(), 3);
    assert!(
        settled
            .iter()
            .all(|(_, r)| *r == Resolution::Failed("tenant_suspended")),
        "{settled:?}"
    );
    f.conn
        .execute(
            "UPDATE tenants SET active = 1 WHERE id = ?1",
            [f.tenant.as_bytes()],
        )
        .unwrap();

    let ready = accept(&mut f, "ready", REF, SHA_A, SHA_B).id();
    let deleted = accept(&mut f, "deleted", REF, SHA_B, SHA_ZERO).id();
    let elsewhere = accept(&mut f, "elsewhere", "refs/heads/other", SHA_B, SHA_ZERO).id();
    let other = accept(&mut f, "other", "refs/heads/other", SHA_A, SHA_B).id();
    let tx = f.conn.transaction().unwrap();
    let settled = intake::resolve_due(&tx, NOW, 10).unwrap();
    tx.commit().unwrap();
    let reason = |id: DeliveryId| {
        settled
            .iter()
            .find(|(delivery, _)| *delivery == id)
            .map(|(_, r)| *r)
            .unwrap()
    };
    assert_eq!(reason(ready), Resolution::Ready);
    assert_eq!(
        reason(deleted),
        Resolution::Ready,
        "the default branch says"
    );
    assert_eq!(reason(elsewhere), Resolution::Ignored("ref_deleted"));
    assert_eq!(reason(other), Resolution::Failed("ref_not_allowed"));
    assert_eq!(fetch(&f, ready).state, State::Ready);
    assert_eq!(fetch(&f, ready).settled, Some(NOW));
    assert_eq!(fetch(&f, ready).reason, None);
    assert_eq!(fetch(&f, elsewhere).state, State::Ignored);
    assert_eq!(fetch(&f, other).reason.as_deref(), Some("ref_not_allowed"));

    let tx = f.conn.transaction().unwrap();
    intake::settle(&tx, ready, Resolution::Ignored("dispatch_skipped"), NOW).unwrap();
    tx.commit().unwrap();
    let tx = f.conn.transaction().unwrap();
    assert!(matches!(
        intake::settle(&tx, ready, Resolution::Ready, NOW),
        Err(Error::Conflict)
    ));
    tx.rollback().unwrap();

    let revoked = accept(&mut f, "revoked", REF, SHA_A, SHA_B).id();
    let tx = f.conn.transaction().unwrap();
    sources::revoke(
        &tx,
        Authority::HostLocal,
        Some(f.alice.user),
        f.repo,
        1,
        NOW,
    )
    .unwrap();
    tx.commit().unwrap();
    let tx = f.conn.transaction().unwrap();
    let settled = intake::resolve_due(&tx, NOW, 10).unwrap();
    tx.commit().unwrap();
    assert_eq!(
        settled
            .iter()
            .find(|(id, _)| *id == revoked)
            .map(|(_, r)| *r),
        Some(Resolution::Failed("binding_revoked"))
    );
}

#[test]
fn retries_back_off_doubling_and_stop_at_the_attempt_budget() {
    let mut f = fixture();
    let accepted = accept(&mut f, "retry", REF, SHA_A, SHA_B).id();
    let tx = f.conn.transaction().unwrap();
    intake::retry(
        &tx,
        accepted,
        NOW,
        Resolution::Failed("resolution_attempts"),
    )
    .unwrap();
    tx.commit().unwrap();
    assert_eq!(fetch(&f, accepted).attempts, 1);
    assert!(
        intake::due(&f.conn, State::Pending, NOW, 10)
            .unwrap()
            .is_empty()
    );
    let later = UnixMillis(NOW.0 + intake::backoff_ms(1));
    assert_eq!(
        intake::due(&f.conn, State::Pending, later, 10)
            .unwrap()
            .len(),
        1
    );

    for attempt in 2..intake::MAX_ATTEMPTS {
        let tx = f.conn.transaction().unwrap();
        intake::retry(
            &tx,
            accepted,
            NOW,
            Resolution::Failed("resolution_attempts"),
        )
        .unwrap();
        tx.commit().unwrap();
        assert_eq!(fetch(&f, accepted).attempts, attempt);
    }
    let tx = f.conn.transaction().unwrap();
    intake::retry(
        &tx,
        accepted,
        NOW,
        Resolution::Failed("resolution_attempts"),
    )
    .unwrap();
    tx.commit().unwrap();
    let delivery = fetch(&f, accepted);
    assert_eq!(delivery.state, State::Failed);
    assert_eq!(delivery.reason.as_deref(), Some("resolution_attempts"));
    assert_eq!(delivery.settled, Some(NOW));
    let tx = f.conn.transaction().unwrap();
    assert!(matches!(
        intake::retry(
            &tx,
            accepted,
            NOW,
            Resolution::Failed("resolution_attempts")
        ),
        Err(Error::Conflict)
    ));
    tx.rollback().unwrap();
    assert_eq!(intake::backoff_ms(1), 2_000);
    assert_eq!(intake::backoff_ms(20), 5 * 60 * 1000);
}

#[test]
fn retention_purges_settled_rows_only_and_terms_cannot_be_rewritten() {
    let mut f = fixture();
    let settled = accept(&mut f, "settled", REF, SHA_A, SHA_B).id();
    let pending = accept(&mut f, "pending", REF, SHA_A, SHA_B).id();
    let ready = accept(&mut f, "ready", REF, SHA_A, SHA_B).id();
    let tx = f.conn.transaction().unwrap();
    intake::settle(&tx, settled, Resolution::Ignored("expired"), NOW).unwrap();
    intake::settle(&tx, ready, Resolution::Ready, NOW).unwrap();
    tx.commit().unwrap();
    let tx = f.conn.transaction().unwrap();
    assert_eq!(
        intake::purge_settled(&tx, UnixMillis(NOW.0 - 1), 10).unwrap(),
        0
    );
    tx.rollback().unwrap();
    let tx = f.conn.transaction().unwrap();
    assert_eq!(
        intake::purge_settled(&tx, UnixMillis(NOW.0 + 1), 10).unwrap(),
        1
    );
    tx.commit().unwrap();
    assert!(matches!(
        intake::get(&f.conn, settled),
        Err(Error::NotFound)
    ));
    assert_eq!(fetch(&f, pending).state, State::Pending);
    assert_eq!(fetch(&f, ready).state, State::Ready);
    for sql in [
        "UPDATE webhook_deliveries SET ref_name = 'refs/heads/rewritten'",
        "UPDATE webhook_deliveries SET external_id = 'rewritten'",
        "UPDATE webhook_deliveries SET received_ms = received_ms + 1",
    ] {
        assert!(
            f.conn.execute(sql, []).is_err(),
            "raw SQL rewrote delivery terms: {sql}"
        );
    }
}

const SHA_C: &str = "cccccccccccccccccccccccccccccccccccccccc";
const GITHUB_REPO_ID: u64 = 91;
const IMAGE: &str = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";

fn spec(pinned: bool) -> RunSpec {
    let image = if pinned {
        IMAGE
    } else {
        "docker.io/library/busybox:latest"
    };
    let yaml = format!(
        "schema: 1\non: [push, tag, pull_request, manual]\njobs:\n  build:\n    image: {image}\n    steps: [{{ id: s, run: 'true' }}]\n"
    );
    RunSpec::new(
        PinnedSource::new("https://git.example:8443/team/repo.git", SHA_B, Some(REF)).unwrap(),
        compile_str(&yaml).unwrap(),
    )
    .unwrap()
}

fn dispatch_ready(
    f: &mut Fixture,
    id: &str,
    old: &str,
    new: &str,
    pipeline_sha: &str,
    at: UnixMillis,
) -> DeliveryId {
    let accepted = accept(f, id, REF, old, new).id();
    let tx = f.conn.transaction().unwrap();
    intake::resolve_due(&tx, at, 10).unwrap();
    tx.commit().unwrap();
    let delivery = fetch(f, accepted);
    assert_eq!(delivery.state, State::Ready, "{delivery:?}");
    let run_spec = spec(true);
    let images = runs::pinned_images(&run_spec).unwrap();
    let provenance = provenance::Provenance {
        tenant: f.tenant,
        repo: f.repo,
        trigger: "push".into(),
        delivery: Some(accepted),
        provider: Some("generic".into()),
        ref_name: Some(REF.into()),
        old_sha: Some(old.into()),
        new_sha: Some(new.into()),
        head_sha: None,
        base_sha: None,
        merge_sha: None,
        pipeline_sha: pipeline_sha.into(),
        pipeline_path: Some(".sentinel.yml".into()),
        pipeline_digest: run_spec.pipeline.digest.to_le_bytes(),
        pr_number: None,
        group_ref: None,
    };
    let tx = f.conn.transaction().unwrap();
    intake::dispatch(&tx, &delivery, &run_spec, &images, &provenance, at).unwrap();
    tx.commit().unwrap();
    accepted
}

fn accept_pr(f: &mut Fixture, id: &str, terms: &intake::PrTerms<'_>) -> Result<Accepted, Error> {
    let tx = f.conn.transaction().unwrap();
    let base_ref = format!("refs/heads/{}", terms.base_ref);
    let outcome = intake::accept(
        &tx,
        f.repo,
        &NewDelivery {
            authentication: sentinel_store::intake::Authentication::SignedWebhook,
            provider: "github",
            external_id: id,
            event: "pull_request",
            ref_name: &base_ref,
            old_sha: terms.base_sha,
            new_sha: terms.merge_sha.unwrap_or(terms.head_sha),
        },
        Some(terms),
        NOW,
    );
    match outcome {
        Ok(accepted) => {
            tx.commit().unwrap();
            Ok(accepted)
        }
        Err(error) => {
            tx.rollback().unwrap();
            Err(error)
        }
    }
}

fn pr_terms<'a>(head_repo: u64, merge: Option<&'a str>) -> intake::PrTerms<'a> {
    intake::PrTerms {
        number: 7,
        action: "opened",
        draft: false,
        head_ref: "feature",
        head_sha: SHA_A,
        head_repo,
        base_ref: "main",
        base_sha: SHA_B,
        merge_sha: merge,
    }
}

#[test]
fn a_ready_delivery_dispatches_one_immutable_run_with_its_provenance() {
    let mut f = fixture();
    let accepted = accept(&mut f, "run-1", REF, SHA_A, SHA_B).id();
    let tx = f.conn.transaction().unwrap();
    intake::resolve_due(&tx, NOW, 10).unwrap();
    tx.commit().unwrap();
    let delivery = fetch(&f, accepted);
    assert_eq!(delivery.state, State::Ready);

    let run_spec = spec(true);
    let images = runs::pinned_images(&run_spec).unwrap();
    let provenance = provenance::Provenance {
        tenant: f.tenant,
        repo: f.repo,
        trigger: "push".into(),
        delivery: Some(accepted),
        provider: Some("generic".into()),
        ref_name: Some(REF.into()),
        old_sha: Some(SHA_A.into()),
        new_sha: Some(SHA_B.into()),
        head_sha: None,
        base_sha: None,
        merge_sha: None,
        pipeline_sha: SHA_B.into(),
        pipeline_path: Some(".sentinel.yml".into()),
        pipeline_digest: run_spec.pipeline.digest.to_le_bytes(),
        pr_number: None,
        group_ref: None,
    };
    let tx = f.conn.transaction().unwrap();
    let run = intake::dispatch(&tx, &delivery, &run_spec, &images, &provenance, NOW).unwrap();
    tx.commit().unwrap();

    let delivery = fetch(&f, accepted);
    assert_eq!(delivery.state, State::Dispatched);
    assert_eq!(delivery.run, Some(run));
    let stored = runs::get_run_spec(&f.conn, f.tenant, run).unwrap();
    assert_eq!(stored.source.sha, SHA_B);
    assert_eq!(stored.pipeline.digest, run_spec.pipeline.digest);
    let job: [u8; 16] = f
        .conn
        .query_row(
            "SELECT id FROM jobs WHERE run_id = ?1",
            [run.as_bytes()],
            |r| r.get(0),
        )
        .unwrap();
    let job = sentinel_core::JobId::from_bytes(job).unwrap();
    let resolved = runs::resolved_image(&f.conn, f.tenant, job).unwrap();
    assert_eq!(resolved.platform, "linux/amd64");
    assert!(resolved.digest.starts_with("sha256:"));
    let recorded = provenance::of_run(&f.conn, run).unwrap().unwrap();
    assert_eq!(recorded.trigger, "push");
    assert_eq!(recorded.delivery, Some(accepted));
    assert_eq!(recorded.new_sha.as_deref(), Some(SHA_B));
    assert_eq!(recorded.pipeline_sha, SHA_B);
    assert_eq!(recorded.pipeline_path.as_deref(), Some(".sentinel.yml"));
    assert_eq!(recorded.tenant, f.tenant);
    for sql in [
        "UPDATE run_provenance SET trigger = 'tag'",
        "DELETE FROM run_provenance",
    ] {
        assert!(
            f.conn.execute(sql, []).is_err(),
            "raw SQL rewrote provenance: {sql}"
        );
    }
    let foreign = RunId::new();
    f.conn
        .execute(
            "INSERT INTO runs(id, tenant_id, repo_id, source_sha, created_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                foreign.as_bytes(),
                f.tenant.as_bytes(),
                f.other.as_bytes(),
                SHA_B,
                NOW.0
            ],
        )
        .unwrap();
    assert!(
        f.conn
            .execute(
                "INSERT INTO run_provenance(run_id, tenant_id, repo_id, trigger, pipeline_sha,
                    pipeline_digest, created_ms)
                 VALUES (?1, ?2, ?3, 'push', ?4, ?5, ?6)",
                rusqlite::params![
                    foreign.as_bytes(),
                    f.tenant.as_bytes(),
                    f.repo.as_bytes(),
                    SHA_B,
                    vec![0u8; 16],
                    NOW.0
                ],
            )
            .is_err(),
        "provenance must name the run's own repository"
    );
    assert!(
        f.conn
            .execute(
                "UPDATE webhook_deliveries SET run_id = ?2 WHERE id = ?1",
                rusqlite::params![accepted.as_bytes(), foreign.as_bytes()],
            )
            .is_err(),
        "a delivery's run binding is part of its terms"
    );
    let facts = provenance::event_facts(&f.conn, run).unwrap();
    assert_eq!(facts.name, "push");
    assert_eq!(facts.ref_name, REF);
    assert_eq!(facts.key, "main");
    assert_eq!(facts.branch.as_deref(), Some("main"));
    assert_eq!(facts.previous_sha.as_deref(), Some(SHA_A));
    assert!(facts.base_ref.is_none() && facts.pr_number.is_none() && facts.actor.is_none());
    let orphan = RunId::new();
    f.conn
        .execute(
            "INSERT INTO runs(id, tenant_id, repo_id, source_sha, created_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![orphan.as_bytes(), f.tenant.as_bytes(), f.repo.as_bytes(), SHA_B, NOW.0],
        )
        .unwrap();
    let facts = provenance::event_facts(&f.conn, orphan).unwrap();
    assert_eq!(facts.name, "manual");
    assert_eq!(facts.key, "manual");

    let tx = f.conn.transaction().unwrap();
    assert!(matches!(
        intake::dispatch(&tx, &delivery, &run_spec, &images, &provenance, NOW),
        Err(Error::Conflict)
    ));
    tx.rollback().unwrap();
    let tx = f.conn.transaction().unwrap();
    assert_eq!(
        intake::purge_settled(&tx, UnixMillis(NOW.0 + 1), 10).unwrap(),
        0
    );
    tx.rollback().unwrap();
    let runs: i64 = f
        .conn
        .query_row("SELECT count(*) FROM runs", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        runs, 3,
        "the dispatched run, the manual-mode orphan and the ownership fixture"
    );
}

#[test]
fn the_duplicate_and_reordered_policy_compares_within_one_stream() {
    let mut f = fixture();
    let first = dispatch_ready(&mut f, "a", SHA_A, SHA_B, SHA_B, NOW);
    let second = dispatch_ready(&mut f, "b", SHA_B, SHA_C, SHA_C, UnixMillis(NOW.0 + 10));
    assert_eq!(
        intake::last_dispatched(&f.conn, f.tenant, f.repo, REF, false)
            .unwrap()
            .unwrap()
            .id,
        second
    );
    assert_ne!(first, second);
    let pr = accept_pr(&mut f, "pr-1", &pr_terms(GITHUB_REPO_ID, Some(SHA_A))).unwrap();
    assert_eq!(
        intake::last_dispatched(&f.conn, f.tenant, f.repo, REF, true)
            .unwrap()
            .map(|d| d.id),
        None
    );
    let tx = f.conn.transaction().unwrap();
    intake::settle(&tx, pr.id(), Resolution::Ready, NOW).unwrap();
    tx.commit().unwrap();
    let run_spec = spec(true);
    let images = runs::pinned_images(&run_spec).unwrap();
    let delivery = fetch(&f, pr.id());
    let provenance = provenance::Provenance {
        tenant: f.tenant,
        repo: f.repo,
        trigger: "pull_request".into(),
        delivery: Some(pr.id()),
        provider: Some("github".into()),
        ref_name: Some(REF.into()),
        old_sha: Some(SHA_B.into()),
        new_sha: Some(SHA_A.into()),
        head_sha: Some(SHA_A.into()),
        base_sha: Some(SHA_B.into()),
        merge_sha: Some(SHA_A.into()),
        pipeline_sha: SHA_A.into(),
        pipeline_path: Some(".sentinel.yml".into()),
        pipeline_digest: run_spec.pipeline.digest.to_le_bytes(),
        pr_number: Some(7),
        group_ref: None,
    };
    let tx = f.conn.transaction().unwrap();
    intake::dispatch(&tx, &delivery, &run_spec, &images, &provenance, NOW).unwrap();
    tx.commit().unwrap();
    assert_eq!(
        intake::last_dispatched(&f.conn, f.tenant, f.repo, REF, true)
            .unwrap()
            .unwrap()
            .id,
        pr.id()
    );
    assert_eq!(
        intake::last_dispatched(&f.conn, f.tenant, f.repo, REF, false)
            .unwrap()
            .unwrap()
            .id,
        second
    );
    let run = fetch(&f, pr.id()).run.unwrap();
    let facts = provenance::event_facts(&f.conn, run).unwrap();
    assert_eq!(facts.name, "pull_request");
    assert_eq!(facts.ref_name, "refs/pull/7/merge");
    assert_eq!(facts.base_ref.as_deref(), Some("main"));
    assert_eq!(facts.pr_number, Some(7));
    assert_eq!(facts.key, "pr-7");
    assert!(facts.head_ref.is_some() && facts.base_sha.is_some());
    assert!(
        facts.branch.is_none(),
        "the base branch is not what is built"
    );
    let recorded = provenance::of_run(&f.conn, run).unwrap().unwrap();
    assert_eq!(recorded.head_sha.as_deref(), Some(SHA_A));
    assert_eq!(recorded.base_sha.as_deref(), Some(SHA_B));
    assert_eq!(recorded.merge_sha.as_deref(), Some(SHA_A));
    assert_eq!(recorded.pr_number, Some(7));
}

#[test]
fn pull_request_terms_are_stored_and_bounded() {
    let mut f = fixture();
    let accepted = accept_pr(&mut f, "pr-1", &pr_terms(999, Some(SHA_C))).unwrap();
    let pr = intake::pr_for(&f.conn, accepted.id()).unwrap().unwrap();
    assert_eq!(pr.number, 7);
    assert_eq!(pr.action, "opened");
    assert!(!pr.draft);
    assert_eq!(pr.head_ref, "feature");
    assert_eq!(pr.head_sha, SHA_A);
    assert_eq!(pr.head_repo, 999);
    assert_eq!(pr.base_ref, "main");
    assert_eq!(pr.merge_sha.as_deref(), Some(SHA_C));
    let delivery = fetch(&f, accepted.id());
    assert_eq!(delivery.event, "pull_request");
    assert_eq!(delivery.ref_name.as_deref(), Some(REF));
    assert_eq!(delivery.new_sha.as_deref(), Some(SHA_C));
    assert!(
        intake::pr_for(&f.conn, DeliveryId::new())
            .unwrap()
            .is_none()
    );

    let mut cases = 0;
    let mut check = |terms: &intake::PrTerms<'_>| {
        cases += 1;
        let outcome = accept_pr(&mut f, "bad", terms);
        assert!(
            matches!(outcome, Err(Error::InvalidInput(_))),
            "{terms:?} -> {outcome:?}"
        );
    };
    check(&intake::PrTerms {
        number: 0,
        ..pr_terms(999, Some(SHA_C))
    });
    check(&intake::PrTerms {
        action: "",
        ..pr_terms(999, Some(SHA_C))
    });
    check(&intake::PrTerms {
        head_ref: "a b",
        ..pr_terms(999, Some(SHA_C))
    });
    check(&intake::PrTerms {
        base_ref: "with..dots",
        ..pr_terms(999, Some(SHA_C))
    });
    check(&intake::PrTerms {
        head_sha: "nope",
        ..pr_terms(999, Some(SHA_C))
    });
    check(&intake::PrTerms {
        head_repo: 0,
        ..pr_terms(999, Some(SHA_C))
    });
    check(&intake::PrTerms {
        merge_sha: Some("zz"),
        ..pr_terms(999, Some(SHA_C))
    });
    assert_eq!(cases, 7);
    assert_eq!(count(&f), 1, "only the first delivery exists");
    for sql in [
        "UPDATE pr_deliveries SET head_repo_id = 1",
        "UPDATE pr_deliveries SET merge_sha = NULL",
    ] {
        assert!(
            f.conn.execute(sql, []).is_err(),
            "raw SQL rewrote pull request terms: {sql}"
        );
    }
    let detached = DeliveryId::new();
    assert!(
        f.conn
            .execute(
                "INSERT INTO pr_deliveries(delivery_id, tenant_id, repo_id, number, action, draft,
                    head_ref, head_sha, head_repo_id, base_ref, base_sha, merge_sha)
                 VALUES (?1, ?2, ?3, 1, 'opened', 0, 'feature', ?4, 1, 'main', ?5, NULL)",
                rusqlite::params![
                    detached.as_bytes(),
                    f.tenant.as_bytes(),
                    f.repo.as_bytes(),
                    SHA_A,
                    SHA_B
                ],
            )
            .is_err(),
        "pull request terms must belong to a stored delivery"
    );
}

#[test]
fn the_due_queries_are_index_searches_without_a_sort() {
    let mut f = fixture();
    for n in 0..20 {
        let accepted = accept(&mut f, &format!("push-{n}"), REF, SHA_A, SHA_B);
        if n % 2 == 0 {
            let tx = f.conn.transaction().unwrap();
            intake::settle(&tx, accepted.id(), Resolution::Ignored("duplicate"), NOW).unwrap();
            tx.commit().unwrap();
        }
    }
    let plan = |sql: &str| -> String {
        let mut stmt = f
            .conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap();
        let rows: Vec<String> = stmt
            .query_map(rusqlite::params![0_i64, NOW.0, 64_i64], |r| {
                r.get::<_, String>(3)
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        rows.join("\n")
    };
    for sql in [
        "SELECT id FROM webhook_deliveries
         WHERE state IN (0, 1) AND state = ?1
           AND (next_attempt_ms IS NULL OR next_attempt_ms <= ?2)
         ORDER BY received_ms, id LIMIT ?3",
        "SELECT EXISTS(SELECT 1 FROM webhook_deliveries
           WHERE state IN (0, 1) AND state = ?1
             AND (next_attempt_ms IS NULL OR next_attempt_ms <= ?2)) WHERE ?3 = ?3",
    ] {
        let plan = plan(sql);
        assert!(!plan.contains("SCAN webhook_deliveries"), "{plan}");
        assert!(!plan.contains("TEMP B-TREE"), "{plan}");
        assert!(plan.contains("deliveries_open"), "{plan}");
    }
    let pending = intake::due(&f.conn, State::Pending, NOW, 64).unwrap();
    assert_eq!(pending.len(), 10);
    assert!(pending.windows(2).all(|w| w[0].received <= w[1].received));
    assert!(intake::any_due(&f.conn, State::Pending, NOW).unwrap());
    assert!(!intake::any_due(&f.conn, State::Ready, NOW).unwrap());
    assert!(
        intake::due(&f.conn, State::Ignored, NOW, 64)
            .unwrap()
            .is_empty()
    );
}

// A store fault is retried under the attempt budget, never settled as tenant_suspended.
#[test]
fn a_store_fault_during_validation_retries_instead_of_suspending() {
    let mut f = fixture();
    let faulty = accept(&mut f, "push-1", REF, SHA_A, SHA_B).id();
    let mut bad = *f.tenant.as_bytes();
    bad[6] &= 0x0f; // version nibble 0: not an id this build issues
    f.conn
        .execute_batch("PRAGMA foreign_keys=OFF; DROP TRIGGER repo_owner_update;")
        .unwrap();
    f.conn
        .execute(
            "UPDATE tenants SET id = ?1 WHERE id = ?2",
            rusqlite::params![bad, f.tenant.as_bytes()],
        )
        .unwrap();
    f.conn
        .execute(
            "UPDATE repos SET tenant_id = ?1 WHERE tenant_id = ?2",
            rusqlite::params![bad, f.tenant.as_bytes()],
        )
        .unwrap();
    f.conn.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    let tx = f.conn.transaction().unwrap();
    let settled = intake::resolve_due(&tx, NOW, 64).unwrap();
    tx.commit().unwrap();
    assert!(settled.is_empty(), "{settled:?}");
    let row = fetch(&f, faulty);
    assert_eq!(row.state, State::Pending, "{row:?}");
    assert_eq!(row.attempts, 1, "{row:?}");
    assert!(row.reason.is_none(), "{row:?}");
}

// A constraint failure undoes only that delivery's writes, so one bad row cannot wedge the whole pass.
#[test]
fn a_constraint_failure_in_one_delivery_does_not_abort_the_batch() {
    let mut f = fixture();
    let poison = accept(&mut f, "poison", REF, SHA_A, SHA_B).id();
    let healthy = accept(&mut f, "healthy", "refs/heads/other", SHA_A, SHA_B).id();
    f.conn
        .execute_batch(
            "CREATE TRIGGER poison_settle BEFORE UPDATE ON webhook_deliveries
             WHEN NEW.state != OLD.state AND OLD.external_id = 'poison'
             BEGIN SELECT RAISE(ABORT, 'poison'); END;",
        )
        .unwrap();
    let tx = f.conn.transaction().unwrap();
    let settled = intake::resolve_due(&tx, NOW, 10).unwrap();
    tx.commit().unwrap();
    assert!(
        settled.iter().any(|(id, _)| *id == healthy),
        "the healthy delivery settles: {settled:?}"
    );
    assert!(settled.iter().all(|(id, _)| *id != poison), "{settled:?}");
    assert_ne!(fetch(&f, healthy).state, State::Pending);
    let row = fetch(&f, poison);
    assert_eq!(row.state, State::Pending, "{row:?}");
    assert_eq!(row.attempts, 1, "the row is on its own retry schedule");
}

#[test]
fn the_controller_records_event_fact_provenance_in_the_transaction_that_creates_the_run() {
    let mut f = fixture();
    let accepted = accept(&mut f, "atomic", REF, SHA_B, SHA_C).id();
    let tx = f.conn.transaction().unwrap();
    intake::resolve_due(&tx, NOW, 10).unwrap();
    tx.commit().unwrap();
    let delivery = fetch(&f, accepted);
    let run_spec = spec(true);
    let images = runs::pinned_images(&run_spec).unwrap();
    let provenance = provenance::Provenance {
        tenant: f.tenant,
        repo: f.repo,
        trigger: "push".into(),
        delivery: Some(accepted),
        provider: Some("generic".into()),
        ref_name: Some(REF.into()),
        old_sha: Some(SHA_B.into()),
        new_sha: Some(SHA_C.into()),
        head_sha: None,
        base_sha: None,
        merge_sha: None,
        pipeline_sha: SHA_C.into(),
        pipeline_path: Some(".sentinel.yml".into()),
        pipeline_digest: run_spec.pipeline.digest.to_le_bytes(),
        pr_number: None,
        group_ref: None,
    };
    let count = |f: &Fixture| -> (i64, i64) {
        (
            f.conn
                .query_row("SELECT count(*) FROM runs", [], |r| r.get(0))
                .unwrap(),
            f.conn
                .query_row("SELECT count(*) FROM run_provenance", [], |r| r.get(0))
                .unwrap(),
        )
    };
    let before = count(&f);
    let tx = f.conn.transaction().unwrap();
    intake::dispatch(&tx, &delivery, &run_spec, &images, &provenance, NOW).unwrap();
    tx.rollback().unwrap();
    assert_eq!(count(&f), before, "a rolled-back dispatch leaves neither");

    let tx = f.conn.transaction().unwrap();
    intake::dispatch(&tx, &delivery, &run_spec, &images, &provenance, NOW).unwrap();
    tx.commit().unwrap();
    assert_eq!(count(&f), (before.0 + 1, before.1 + 1));
    let run = fetch(&f, accepted).run.unwrap();
    let facts = provenance::event_facts(&f.conn, run).unwrap();
    assert_eq!((facts.name.as_str(), facts.key.as_str()), ("push", "main"));
    assert_eq!(facts.ref_name, REF);
}

#[test]
fn a_damaged_delivery_is_passed_over_and_does_not_use_up_the_batch() {
    let mut f = fixture();
    let damaged = accept(&mut f, "damaged", REF, SHA_A, SHA_B).id();
    let healthy = accept(&mut f, "healthy", REF, SHA_B, SHA_C).id();
    f.conn
        .execute_batch("PRAGMA ignore_check_constraints=ON; DROP TRIGGER delivery_terms_immutable;")
        .unwrap();
    f.conn
        .execute(
            "UPDATE webhook_deliveries SET attempts = -1, received_ms = received_ms - 1 WHERE id = ?1",
            [damaged.as_bytes()],
        )
        .unwrap();
    let before = sentinel_store::skipped::total();
    let tx = f.conn.transaction().unwrap();
    let settled = intake::resolve_due(&tx, NOW, 1).unwrap();
    tx.commit().unwrap();
    assert_eq!(settled, [(healthy, Resolution::Ready)]);
    let due = intake::due(&f.conn, State::Ready, NOW, 8).unwrap();
    assert_eq!(due.iter().map(|d| d.id).collect::<Vec<_>>(), [healthy]);
    assert!(sentinel_store::skipped::total() > before);
}

#[test]
fn a_delivery_that_can_neither_settle_nor_retry_does_not_abort_the_batch() {
    let mut f = fixture();
    let stuck = accept(&mut f, "stuck", REF, SHA_A, SHA_B).id();
    let healthy = accept(&mut f, "healthy", REF, SHA_B, SHA_C).id();
    f.conn
        .execute_batch(
            "CREATE TRIGGER stuck_row BEFORE UPDATE ON webhook_deliveries
             WHEN OLD.external_id = 'stuck'
             BEGIN SELECT RAISE(ABORT, 'stuck'); END;",
        )
        .unwrap();
    let tx = f.conn.transaction().unwrap();
    let settled = intake::resolve_due(&tx, NOW, 10).unwrap();
    tx.commit().unwrap();
    assert_eq!(settled, [(healthy, Resolution::Ready)]);
    assert_eq!(fetch(&f, stuck).state, State::Pending);
}
