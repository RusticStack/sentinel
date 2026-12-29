//! What the runner label pull request may be written with: the installation's last snapshot decides,
//! so a permission withdrawn on GitHub, or the App removed, stops the next write.

use std::assert_matches;

use rusqlite::Connection;
use sentinel_auth::sealed::Key;
use sentinel_core::{
    InstallationId, RepoId, RunnerPermissions, TenantId, UnixMillis, UserId, WritePermissions,
    auth::{Namespace, Permissions, Principal},
};
use sentinel_protocol::source::{Binding, Credential};
use sentinel_store::{
    Error,
    auth::{self, NamespaceKind, provisioning},
    github_events,
    registration::Authority,
    sources::{self, Update},
    sources_forge,
    workflows::{self, Change, Step},
};

const NOW: UnixMillis = UnixMillis(1_000);
const REF: &str = "refs/heads/main";
const ACCOUNT: u64 = 73;
const EXTERNAL: u64 = 42;

struct Fixture {
    conn: Connection,
    key: Key,
    _dir: tempfile::TempDir,
    owner: Principal,
    tenant: TenantId,
    repo: RepoId,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    Key::create(&path).unwrap();
    let key = Key::load(&path).unwrap();
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    sentinel_store::migrate(&mut conn).unwrap();
    let owner = Principal::new(UserId::new(), Permissions::ALL, None, None);
    let (tenant, repo) = (TenantId::new(), RepoId::new());
    let tx = conn.transaction().unwrap();
    provisioning::insert_human(&tx, owner.user, "owner", true, NOW).unwrap();
    auth::create_namespace(
        &tx,
        owner,
        tenant,
        Namespace::parse("acme").unwrap(),
        NamespaceKind::Organization,
        NOW,
    )
    .unwrap();
    auth::create_repo(&tx, owner, tenant, repo, "app", NOW).unwrap();
    tx.commit().unwrap();
    Fixture {
        conn,
        key,
        _dir: dir,
        owner,
        tenant,
        repo,
    }
}

fn snapshot(expected: u64, write: WritePermissions) -> sources_forge::Snapshot<'static> {
    sources_forge::Snapshot {
        app: sentinel_store::github_app::stand_in_id(),
        external_id: EXTERNAL,
        account_id: ACCOUNT,
        login: "account",
        personal: false,
        suspended: false,
        permissions_valid: true,
        runner: RunnerPermissions::NONE,
        write,
        expected,
    }
}

/// Binds the repository through an installation that grants these.
fn bind(f: &mut Fixture, write: WritePermissions) {
    let tx = f.conn.transaction().unwrap();
    sentinel_store::github_app::stand_in(&tx).unwrap();
    let id = sources_forge::refresh(&tx, snapshot(0, write), NOW).unwrap();
    sentinel_store::registration::bind_installation_trusted(&tx, id, f.tenant, NOW).unwrap();
    let binding = Binding {
        remote: "https://github.com/account/app.git".into(),
        allowed_refs: vec![REF.into()],
        pipeline_path: ".sentinel.yml".into(),
        trust: String::new(),
    };
    sources::bind(
        &tx,
        Authority::HostLocal,
        Some(f.owner.user),
        Update {
            repo: f.repo,
            expected: 0,
            binding: &binding,
            credential: &Credential::Public,
            forge: Some((id, 9)),
        },
        &["https://github.com".into()],
        &f.key,
        NOW,
    )
    .unwrap();
    tx.commit().unwrap();
}

/// The installation webhook's own path: the delivery queues a refresh, and the lane applies the
/// snapshot GitHub reports through `github_events::apply_installation`.
fn reported(f: &mut Fixture, write: WritePermissions) {
    let tx = f.conn.transaction().unwrap();
    let id: [u8; 16] = tx
        .query_row(
            "SELECT id FROM installations WHERE external_id = ?1",
            [EXTERNAL.to_string()],
            |r| r.get(0),
        )
        .unwrap();
    github_events::schedule(&tx, InstallationId::from_bytes(id).unwrap(), NOW).unwrap();
    tx.commit().unwrap();
    let work = github_events::due(&f.conn, NOW).unwrap().unwrap();
    let expected = github_events::install_target(&f.conn, &work.id)
        .unwrap()
        .unwrap()
        .expected;
    let tx = f.conn.transaction().unwrap();
    github_events::apply_installation(&tx, &work, snapshot(expected, write), &[], false, NOW)
        .unwrap();
    tx.commit().unwrap();
}
fn missing(f: &Fixture) -> Result<&'static [&'static str], Error> {
    workflows::missing(&f.conn, f.tenant, f.repo)
}

#[test]
fn a_permission_withdrawn_on_github_is_missing_at_the_next_look() {
    let mut f = fixture();
    assert_matches!(missing(&f), Err(Error::NotFound));
    bind(&mut f, WritePermissions::NONE);
    assert_eq!(
        missing(&f).unwrap(),
        ["contents", "pull_requests", "workflows"]
    );
    reported(&mut f, WritePermissions::ALL);
    assert!(missing(&f).unwrap().is_empty());
    reported(&mut f, WritePermissions::grants(true, true, false));
    assert_eq!(missing(&f).unwrap(), ["workflows"]);
    // Another tenant learns nothing about the repository.
    assert_matches!(
        workflows::missing(&f.conn, TenantId::new(), f.repo),
        Err(Error::NotFound)
    );
}

#[test]
fn removing_the_app_leaves_nothing_to_write_through() {
    let mut f = fixture();
    bind(&mut f, WritePermissions::ALL);
    let id: [u8; 16] = f
        .conn
        .query_row("SELECT id FROM installations", [], |r| r.get(0))
        .unwrap();
    let work = github_events::Refresh {
        id,
        seq: 0,
        attempts: 0,
    };
    let tx = f.conn.transaction().unwrap();
    github_events::installation_gone(&tx, &work, NOW).unwrap();
    tx.commit().unwrap();
    assert_matches!(missing(&f), Err(Error::NotFound));
}

#[test]
fn every_step_is_its_own_row_with_the_person_who_asked() {
    let mut f = fixture();
    let steps = [
        (
            Change::RunnerLabels,
            Step::Requested,
            "runner_labels_requested",
        ),
        (Change::RunnerLabels, Step::Opened, "runner_labels_opened"),
        (
            Change::FirstPipeline,
            Step::Updated,
            "first_pipeline_updated",
        ),
        (
            Change::FirstPipeline,
            Step::Refused,
            "first_pipeline_refused",
        ),
        (Change::RunnerLabels, Step::Failed, "runner_labels_failed"),
    ];
    let tx = f.conn.transaction().unwrap();
    for (change, step, _) in steps {
        workflows::record(&tx, f.tenant, f.repo, f.owner.user, change, step, NOW).unwrap();
    }
    tx.commit().unwrap();
    let rows: Vec<(String, Vec<u8>)> = f
        .conn
        .prepare("SELECT action, actor FROM source_audit WHERE repo_id = ?1 ORDER BY seq")
        .unwrap()
        .query_map([f.repo.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rows.len(), steps.len());
    for ((action, actor), (_, _, written)) in rows.iter().zip(steps) {
        assert_eq!(action, written);
        assert_eq!(actor, f.owner.user.as_bytes());
    }
}
