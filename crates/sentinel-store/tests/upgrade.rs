use rusqlite::{Connection, params};
use sentinel_core::{
    GrantId, RepoId, RunId, TenantId, UnixMillis, UserId,
    auth::{Permissions as P, Principal, Role},
};
use sentinel_store::{
    Durability, Error, Store, ai,
    auth::{self, Authority, provisioning},
    jobs, schema, upgrade, workers,
};

const NOW: UnixMillis = UnixMillis(1_000_000_000);

fn database_at(path: &std::path::Path, version: u32) -> Connection {
    let mut conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "PRAGMA foreign_keys=ON; CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_ms INTEGER NOT NULL);",
    )
    .unwrap();
    for &(v, sql) in &schema::MIGRATIONS[..version as usize] {
        let tx = conn.transaction().unwrap();
        tx.execute_batch(sql).unwrap();
        if v >= schema::READABLE_BY_SINCE {
            tx.execute(
                "INSERT INTO schema_migrations VALUES (?1, 1, ?2)",
                params![v, schema::readable_by(v)],
            )
            .unwrap();
        } else {
            tx.execute("INSERT INTO schema_migrations VALUES (?1, 1)", [v])
                .unwrap();
        }
        tx.commit().unwrap();
    }
    conn
}

fn version(path: &std::path::Path) -> u32 {
    Connection::open(path)
        .unwrap()
        .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
            r.get(0)
        })
        .unwrap()
}

#[test]
fn an_upgrade_keeps_a_copy_of_the_database_from_before_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let from = schema::LATEST - 3;
    let conn = database_at(&path, from);
    drop(conn);
    let before = upgrade::inspect(&path).unwrap();
    assert_eq!(before.database, from);
    assert_eq!(before.pending, vec![from + 1, from + 2, from + 3]);
    assert_eq!(before.integrity, "ok");
    assert!(before.openable());

    let (store, snapshot) = upgrade::open_upgrading(&path, Durability::Full).unwrap();
    let snapshot = snapshot.expect("a pending migration takes a copy");
    assert_eq!(snapshot, upgrade::snapshot_path(&path, from));
    assert_eq!(
        version(&snapshot),
        from,
        "the copy is the database from before"
    );
    drop(store);
    assert_eq!(version(&path), schema::LATEST);
    // From schema 48 on each migration records who can still read it.
    let readable: Vec<(u32, u32)> = Connection::open(&path)
        .unwrap()
        .prepare("SELECT version, readable_by FROM schema_migrations WHERE version >= 44 ORDER BY version")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(readable.contains(&(45, 44)), "{readable:?}");
    assert!(readable.contains(&(46, 46)), "{readable:?}");
    assert!(readable.contains(&(48, 47)), "{readable:?}");
    assert!(readable.contains(&(49, 48)), "{readable:?}");
    assert!(readable.contains(&(50, 50)), "{readable:?}");
    assert!(readable.contains(&(52, 51)), "{readable:?}");
    assert!(readable.contains(&(53, 51)), "{readable:?}");
    assert!(readable.contains(&(57, 56)), "{readable:?}");
    assert!(readable.contains(&(67, 66)), "{readable:?}");
    assert!(readable.contains(&(68, 68)), "{readable:?}");
    assert!(readable.contains(&(69, 69)), "{readable:?}");
    let (_, again) = upgrade::open_upgrading(&path, Durability::Full).unwrap();
    assert!(again.is_none());
    let other = dir.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    let path = other.join("metadata.sqlite");
    drop(database_at(&path, from));
    std::fs::write(upgrade::snapshot_path(&path, 1), b"old").unwrap();
    std::fs::write(upgrade::snapshot_path(&path, 2), b"old").unwrap();
    drop(upgrade::open_upgrading(&path, Durability::Full).unwrap());
    let kept: Vec<u32> = upgrade::snapshots(&path)
        .into_iter()
        .map(|(v, _)| v)
        .collect();
    assert_eq!(kept, vec![2, from]);
}

#[test]
fn a_database_another_process_owns_is_neither_copied_nor_pruned() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let from = schema::LATEST - 1;
    drop(database_at(&path, from));
    let kept: Vec<_> = [from - 2, from - 1, from]
        .into_iter()
        .map(|v| upgrade::snapshot_path(&path, v))
        .collect();
    for copy in &kept {
        std::fs::write(copy, b"an earlier copy").unwrap();
    }
    let owner = std::fs::File::create(dir.path().join("metadata.sqlite.lock")).unwrap();
    owner.try_lock().unwrap();

    assert!(matches!(
        upgrade::open_upgrading(&path, Durability::Full),
        Err(Error::AlreadyOwned)
    ));
    for copy in &kept {
        assert_eq!(std::fs::read(copy).unwrap(), b"an earlier copy");
    }
    assert_eq!(version(&path), from);
}

#[test]
fn a_copy_that_fails_leaves_the_earlier_copy_of_the_same_schema() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let from = schema::LATEST - 1;
    let conn = database_at(&path, from);
    // An index over a function only this connection knows: the copy cannot be written, as on a full disk.
    conn.create_scalar_function(
        "only_here",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        |_| Ok(1),
    )
    .unwrap();
    conn.execute_batch(
        "CREATE TABLE uncopyable(a INTEGER); INSERT INTO uncopyable VALUES (1);
         CREATE INDEX uncopyable_by_a ON uncopyable(only_here(a));",
    )
    .unwrap();
    drop(conn);
    let earlier = upgrade::snapshot_path(&path, from);
    std::fs::write(&earlier, b"an earlier copy").unwrap();

    assert!(upgrade::open_upgrading(&path, Durability::Full).is_err());
    assert_eq!(std::fs::read(&earlier).unwrap(), b"an earlier copy");
}

#[test]
fn session_grant_provenance_migration_preserves_legacy_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let mut conn = database_at(&path, 54);
    let user = UserId::new();
    let grant = GrantId::new();
    let tx = conn.transaction().unwrap();
    provisioning::insert_human(&tx, user, "Root", true, NOW).unwrap();
    tx.execute(
        "INSERT INTO oauth_grants(id, user_id, client_id, kind, scopes, audience, created_ms, expires_ms)
         VALUES (?1, ?2, 'sentinel-cli', 1, 1, 1, ?3, ?4)",
        params![grant.as_bytes(), user.as_bytes(), NOW.0, NOW.0 + 1_000],
    )
    .unwrap();
    tx.commit().unwrap();
    drop(conn);

    let (store, _) = upgrade::open_upgrading(&path, Durability::Full).unwrap();
    let provenance = store
        .read(|c| {
            c.query_row(
                "SELECT created_session FROM oauth_grants WHERE id = ?1",
                [grant.as_bytes()],
                |row| row.get::<_, Option<[u8; 16]>>(0),
            )
            .map_err(Error::from)
        })
        .unwrap();
    assert_eq!(provenance, None);
}

#[test]
fn the_upgrade_erases_the_values_of_secrets_revoked_before_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let conn = database_at(&path, 91);
    let (tenant, secret) = (TenantId::new(), [0x01_u8; 16]);
    conn.execute(
        "INSERT INTO tenants(id, slug, created_ms) VALUES(?1, 'acme', 1)",
        [tenant.as_bytes()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO secrets(id, tenant_id, name, current_version, created_ms, updated_ms)
         VALUES(?1, ?2, 'TOKEN', 2, 1, 1)",
        params![secret, tenant.as_bytes()],
    )
    .unwrap();
    let sealed = |fill: u8| {
        let mut bytes = vec![fill; 9_000];
        bytes[0] = 2;
        bytes
    };
    for (version, fill) in [(1, 0xa7), (2, 0xb8)] {
        conn.execute(
            "INSERT INTO secret_versions(secret_id, version, sealed, revoked, created_ms)
             VALUES(?1, ?2, ?3, ?2 = 1, 1)",
            params![secret, version, sealed(fill)],
        )
        .unwrap();
    }
    drop(conn);
    let (store, _) = upgrade::open_upgrading(&path, Durability::Full).unwrap();
    drop(store);
    let conn = Connection::open(&path).unwrap();
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    let kept: Vec<u8> = conn
        .query_row(
            "SELECT sealed FROM secret_versions WHERE version = 2",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(kept, sealed(0xb8), "a live value is untouched");
    let bytes = std::fs::read(&path).unwrap();
    assert!(!bytes.windows(64).any(|w| w == [0xa7; 64]));
}

#[test]
fn a_grant_from_before_refresh_families_joins_one_when_it_rotates() {
    use sentinel_auth::secret::Secret;
    use sentinel_store::oauth::{self, RefreshError};

    const DAY: i64 = 24 * 60 * 60 * 1000;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let mut conn = database_at(&path, 91);
    let (user, grant, held) = (UserId::new(), GrantId::new(), Secret::generate());
    let tx = conn.transaction().unwrap();
    provisioning::insert_human(&tx, user, "Root", true, NOW).unwrap();
    tx.execute(
        "INSERT INTO oauth_grants(id, user_id, client_id, kind, scopes, audience, created_ms, expires_ms)
         VALUES (?1, ?2, 'sentinel-cli', 1, 1, 1, ?3, ?4)",
        params![grant.as_bytes(), user.as_bytes(), NOW.0, NOW.0 + 80 * DAY],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO oauth_refresh_tokens(token_digest, grant_id, generation, created_ms, idle_expires_ms)
         VALUES (?1, ?2, 1, ?3, ?4)",
        params![held.digest().0, grant.as_bytes(), NOW.0, NOW.0 + 30 * DAY],
    )
    .unwrap();
    tx.commit().unwrap();
    drop(conn);

    let (store, _) = upgrade::open_upgrading(&path, Durability::Full).unwrap();
    let refresh =
        |token: &Secret, now| oauth::refresh(&store, "sentinel-cli", token, None, None, now);
    let next = refresh(&held, NOW).unwrap();
    refresh(&next.refresh, UnixMillis(NOW.0 + DAY)).unwrap();
    let later = UnixMillis(NOW.0 + 3 * DAY);
    oauth::purge_expired(&store, later, 100).unwrap();
    assert!(matches!(refresh(&held, later), Err(RefreshError::Replay)));
}

/// Part 22 Y01: the migration adds a policy nobody has set, so an upgraded deployment is
/// exactly as off as a fresh one, and a tenant administrator cannot switch it on by themselves.
#[test]
fn an_upgraded_deployment_has_ai_off_and_no_tenant_opted_in() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let mut conn = database_at(&path, schema::LATEST - 1);
    let (tenant, admin) = (TenantId::new(), UserId::new());
    let tx = conn.transaction().unwrap();
    jobs::insert_tenant(&tx, tenant, "acme", NOW).unwrap();
    provisioning::insert_human(&tx, admin, "Ada", true, NOW).unwrap();
    auth::set_membership(
        &tx,
        Principal::new(admin, P::ALL, None, None),
        tenant,
        admin,
        Role::TenantAdmin,
    )
    .unwrap();
    tx.commit().unwrap();
    drop(conn);

    let (store, _) = upgrade::open_upgrading(&path, Durability::Full).unwrap();
    assert_eq!(
        store.read(ai::deployment).unwrap(),
        ai::Deployment::default(),
        "an upgrade allowed AI"
    );
    let rows: i64 = store
        .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM tenant_ai", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(rows, 0, "the upgrade opted a tenant in");
    assert_eq!(store.read(|c| ai::tenant(c, tenant)).unwrap(), None);
    for provider in ai::Provider::ALL {
        assert_eq!(
            store.read(|c| ai::admit(c, tenant, provider)).unwrap(),
            None,
            "{}",
            provider.as_str()
        );
    }
    let authority = Authority::Credential {
        principal: Principal::new(admin, P::REPOSITORY.union(P::TENANT_ADMIN), None, None),
        stepped_up: true,
    };
    let refused = store.writer().write(move |tx| {
        ai::set_tenant(
            tx,
            authority,
            tenant,
            ai::Tenant {
                enabled: true,
                data_policy: ai::DataPolicy::ProviderTerms,
                budgets: sentinel_store::ai::Budgets::default(),
                auto_analysis: false,
            },
            NOW,
        )
    });
    assert!(
        matches!(refused, Err(Error::Forbidden)),
        "a tenant enabled AI on a deployment that never allowed it: {refused:?}"
    );
}

#[test]
fn a_failed_migration_stays_at_its_last_good_version_and_names_the_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let mut conn = database_at(&path, 3);
    let (a, b, repo, run) = (
        TenantId::new(),
        TenantId::new(),
        RepoId::new(),
        RunId::new(),
    );
    let tx = conn.transaction().unwrap();
    jobs::insert_tenant(&tx, a, "legacy", NOW).unwrap();
    jobs::insert_tenant(&tx, b, "other", NOW).unwrap();
    jobs::insert_repo(&tx, a, repo, "app", NOW).unwrap();
    jobs::insert_run(&tx, a, repo, run, "sha", NOW).unwrap();
    tx.execute(
        "UPDATE runs SET tenant_id=?1 WHERE id=?2",
        params![b.as_bytes(), run.as_bytes()],
    )
    .unwrap();
    tx.commit().unwrap();
    drop(conn);
    match upgrade::open_upgrading(&path, Durability::Full) {
        Err(Error::MigrationFailed {
            from,
            reached,
            snapshot,
            ..
        }) => {
            assert_eq!((from, reached), (3, 3));
            let snapshot = std::path::PathBuf::from(snapshot.expect("a copy was taken"));
            assert_eq!(version(&snapshot), 3);
            let message = Error::MigrationFailed {
                from,
                reached,
                snapshot: Some(snapshot.display().to_string()),
                cause: "x".into(),
            }
            .to_string();
            assert!(
                message.contains("roll back") && message.contains("previous release"),
                "{message}"
            );
        }
        Err(other) => panic!("expected MigrationFailed, got {other:?}"),
        Ok(_) => panic!("the migration should have failed"),
    }
    assert_eq!(version(&path), 3, "left at the last version that committed");
}

#[test]
fn an_older_build_runs_on_a_newer_database_only_when_every_unknown_migration_allows_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    drop(Store::open(&path, Durability::Full).unwrap());
    let future = schema::LATEST + 1;
    Connection::open(&path)
        .unwrap()
        .execute(
            "INSERT INTO schema_migrations VALUES (?1, 1, ?2)",
            params![future, schema::LATEST],
        )
        .unwrap();
    let seen = upgrade::inspect(&path).unwrap();
    assert!(seen.newer && seen.openable(), "{seen:?}");
    assert_eq!(seen.needs, Some(schema::LATEST));
    let (store, snapshot) = upgrade::open_upgrading(&path, Durability::Full).unwrap();
    assert!(snapshot.is_none(), "nothing migrates backwards");
    drop(store);
    assert_eq!(version(&path), future, "left as the newer release made it");
    Connection::open(&path)
        .unwrap()
        .execute(
            "INSERT INTO schema_migrations VALUES (?1, 1, ?1)",
            [future + 1],
        )
        .unwrap();
    let refused = match Store::open(&path, Durability::Full) {
        Err(error) => error,
        Ok(_) => panic!("a database that needs a newer schema is refused"),
    };
    let Error::SchemaNewer {
        database,
        binary,
        needs,
    } = &refused
    else {
        panic!("expected a schema refusal, got {refused:?}");
    };
    assert_eq!(
        (*database, *binary, *needs),
        (future + 1, schema::LATEST, future + 1),
        "the refusal names the schema, the binary and what the database needs"
    );
    let message = refused.to_string();
    assert!(
        message.contains(&format!("at schema {}", future + 1))
            && message.contains(&format!("reads {}", schema::LATEST))
            && message.contains("restore the copy"),
        "{message}"
    );
    let report = upgrade::preflight(dir.path()).unwrap();
    assert!(!report.inspection.openable());
    assert_eq!(report.blocking.len(), 1, "{:?}", report.blocking);
}

#[test]
fn the_preflight_reports_skew_room_and_the_key_without_changing_anything() {
    let dir = tempfile::tempdir().unwrap();
    let fresh = upgrade::preflight(dir.path()).unwrap();
    assert!(fresh.inspection.fresh && fresh.blocking.is_empty());
    let path = dir.path().join("metadata.sqlite");
    drop(database_at(&path, schema::LATEST - 1));
    let before = std::fs::read(&path).unwrap();
    let report = upgrade::preflight(dir.path()).unwrap();
    assert_eq!(report.inspection.pending, vec![schema::LATEST]);
    assert!(!report.sealed_values && !report.key_present);
    assert!(report.blocking.is_empty(), "{:?}", report.blocking);
    assert_eq!(report.needed_bytes, report.inspection.bytes * 2);
    assert_eq!(std::fs::read(&path).unwrap(), before, "nothing written");
    assert_eq!(version(&path), schema::LATEST - 1);
}

/// A populated database at schema 72: a tenant, its sealed secret, an OAuth client with every child
/// row, and two enrolled workers, one of them at a protocol this build does not serve. The copy is
/// what the operator inspects before the upgrade and rolls back to after it.
fn populated_at_72(path: &std::path::Path) -> [u8; 32] {
    let (tenant, user, access) = (TenantId::new(), UserId::new(), [0x0b_u8; 32]);
    drop(database_at(path, 72));
    let mut conn = Connection::open(path).unwrap();
    conn.execute(
        "INSERT INTO tenants(id, slug, created_ms) VALUES(?1, 'acme', 1)",
        [tenant.as_bytes().as_slice()],
    )
    .unwrap();
    let secret = [0x01_u8; 16];
    conn.execute(
        "INSERT INTO secrets(id, tenant_id, name, current_version, created_ms, updated_ms)
         VALUES(?1, ?2, 'TOKEN', 1, 1, 1)",
        params![secret.as_slice(), tenant.as_bytes().as_slice()],
    )
    .unwrap();
    let mut sealed = vec![0x02_u8; 64];
    sealed[0] = 0x02;
    conn.execute(
        "INSERT INTO secret_versions(secret_id, version, sealed, created_ms)
         VALUES(?1, 1, ?2, 1)",
        params![secret.as_slice(), sealed],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO oauth_clients(client_id, name, first_party, loopback, redirect_path,
             device, max_scopes, created_ms)
         VALUES('legacy-cli', 'Legacy', 0, 1, '/cb', 1, 1023, 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO oauth_client_redirects(client_id, uri)
         VALUES('legacy-cli', 'https://legacy.example/cb')",
        [],
    )
    .unwrap();
    let tx = conn.transaction().unwrap();
    provisioning::insert_human(&tx, user, "Root", true, NOW).unwrap();
    tx.commit().unwrap();
    conn.execute(
        "INSERT INTO oauth_grants(id, user_id, client_id, kind, scopes, audience, created_ms,
             expires_ms, resource)
         VALUES(?1, ?2, 'legacy-cli', 1, 1023, 1, 1, 2, 1)",
        params![[0x0c_u8; 16].as_slice(), user.as_bytes().as_slice()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO oauth_access_tokens(token_digest, grant_id, generation, scopes,
             created_ms, expires_ms)
         VALUES(?1, ?2, 1, 1023, 1, 2)",
        params![access.as_slice(), [0x0c_u8; 16].as_slice()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO pools(id, name, kind, created_ms) VALUES(?1, 'builders', 1, 1)",
        [[0x0f_u8; 16].as_slice()],
    )
    .unwrap();
    for (name, protocol, software, fingerprint) in [
        ("old", 13, Some("sentinel-worker 0.1.0"), 0x21_u8),
        // One protocol above this build's ceiling: what a release newer than this one announces.
        (
            "next",
            sentinel_protocol::negotiate::SUPPORTED_MAX.0 + 1,
            None,
            0x22_u8,
        ),
    ] {
        conn.execute(
            "INSERT INTO workers(id, pool_id, fingerprint, name, arch, capabilities, protocol,
                 enrolled_ms, software)
             VALUES(?1, ?2, ?3, ?4, 'x86_64', 15, ?5, 1, ?6)",
            params![
                [fingerprint; 16].as_slice(),
                [0x0f_u8; 16].as_slice(),
                [fingerprint; 32].as_slice(),
                name,
                protocol,
                software
            ],
        )
        .unwrap();
    }
    let _ = tenant;
    access
}

#[test]
fn the_preflight_on_a_populated_database_names_the_copy_and_the_rows_it_rewrites() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let access = populated_at_72(&path);
    let before = std::fs::read(&path).unwrap();
    let stored = {
        let conn = Connection::open(&path).unwrap();
        let rows = |table: &str| -> u64 {
            conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap() as u64
        };
        [
            "oauth_clients",
            "oauth_client_redirects",
            "oauth_grants",
            "oauth_access_tokens",
        ]
        .map(|table| (table, rows(table)))
    };

    let report = upgrade::preflight(dir.path()).unwrap();
    assert_eq!(
        report.inspection.pending,
        vec![
            73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93
        ]
    );
    assert!(report.inspection.openable() && report.inspection.integrity == "ok");
    assert_eq!(
        report.copy.as_deref(),
        Some(upgrade::snapshot_path(&path, 72).as_path()),
        "the copy the upgrade writes is the rollback point, named before it exists"
    );
    assert_eq!(report.needed_bytes, report.inspection.bytes * 2);

    // What the upgrade does to the rows already stored: migration 73 rebuilds every OAuth table, migration
    // 81 rebuilds the policy table with the one check relaxed (this database holds no policy row), and
    // migrations 74 to 90 add runner-mode, guided-migration, fork-policy, AI-request, AI-budget,
    // per-test-outcome, storage-default, schedule, failure-analysis, log-search, named-pipeline,
    // declared-output, source-manifest, external-resource, fresh-run and runner-cache shape without
    // visiting a row.
    assert_eq!(
        report
            .steps
            .iter()
            .map(|step| step.version)
            .collect::<Vec<_>>(),
        vec![
            73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93
        ]
    );
    let rewrites = |step: usize| -> Vec<(String, u64)> {
        report.steps[step]
            .rewrites
            .iter()
            .map(|rewrite| (rewrite.table.clone(), rewrite.rows))
            .collect()
    };
    let (oauth, runner, migration, fork) = (rewrites(0), rewrites(1), rewrites(2), rewrites(3));
    let switch = rewrites(4);
    let requests = rewrites(5);
    let budgets = rewrites(6);
    for (table, rows) in stored {
        assert!(rows > 0, "{table} is populated");
        assert!(
            oauth.contains(&(table.to_owned(), rows)),
            "migration 73 rewrites {table}'s {rows} rows: {oauth:?}"
        );
    }
    assert!(
        runner.is_empty(),
        "migration 74 only adds shape: {runner:?}"
    );
    assert!(
        migration.is_empty(),
        "migration 75 only adds shape: {migration:?}"
    );
    assert!(fork.is_empty(), "migration 76 only adds shape: {fork:?}");
    assert!(
        switch.is_empty(),
        "migration 77 only adds shape: {switch:?}"
    );
    assert!(
        requests.is_empty(),
        "migration 78 only adds shape: {requests:?}"
    );
    assert!(
        budgets.is_empty(),
        "migration 79 only adds shape: {budgets:?}"
    );
    assert_eq!(
        rewrites(8),
        vec![("storage_policies".to_owned(), 0)],
        "migration 81 rebuilds the policy table this database leaves empty"
    );
    assert!(
        rewrites(10).is_empty(),
        "migration 83 only adds shape: {:?}",
        rewrites(10)
    );

    // Every enrolled worker is listed with what it announces, and the one this build cannot serve is
    // marked rather than silently dropped.
    let workers: Vec<(&str, u16, Option<&str>, bool)> = report
        .workers
        .iter()
        .map(|w| {
            (
                w.name.as_str(),
                w.protocol,
                w.software.as_deref(),
                w.refused,
            )
        })
        .collect();
    assert_eq!(
        workers,
        vec![
            (
                "next",
                sentinel_protocol::negotiate::SUPPORTED_MAX.0 + 1,
                None,
                true
            ),
            ("old", 13, Some("sentinel-worker 0.1.0"), false)
        ]
    );

    // A populated database with sealed values needs its key before it needs anything else.
    assert!(report.sealed_values && !report.key_present);
    assert_eq!(report.blocking.len(), 1, "{:?}", report.blocking);
    assert!(
        report.blocking[0].contains("master.key"),
        "{:?}",
        report.blocking
    );
    let key = dir.path().join(sentinel_store::MASTER_KEY_FILE);
    std::fs::write(&key, [0x33_u8; 32]).unwrap();
    let report = upgrade::preflight(dir.path()).unwrap();
    assert!(
        report.key_present && report.blocking.is_empty(),
        "{:?}",
        report.blocking
    );
    assert_eq!(std::fs::read(&path).unwrap(), before, "nothing written");
    assert_eq!(version(&path), 72);

    // The upgrade takes the copy the preflight named, and everything it rewrote arrives intact.
    let (store, copy) = upgrade::open_upgrading(&path, Durability::Full).unwrap();
    assert_eq!(copy, Some(upgrade::snapshot_path(&path, 72)));
    assert_eq!(version(&path), schema::LATEST);
    let survivors: (i64, Vec<u8>, i64) = store
        .read(|c| {
            Ok((
                c.query_row("SELECT count(*) FROM oauth_clients", [], |r| r.get(0))?,
                c.query_row("SELECT token_digest FROM oauth_access_tokens", [], |r| {
                    r.get(0)
                })?,
                c.query_row("SELECT scopes FROM oauth_grants", [], |r| r.get(0))?,
            ))
        })
        .unwrap();
    assert_eq!(survivors, (2, access.to_vec(), 1023));
    drop(store);
    let copy = upgrade::snapshot_path(&path, 72);
    assert_eq!(version(&copy), 72);
    let copied: i64 = Connection::open(&copy)
        .unwrap()
        .query_row("SELECT count(*) FROM oauth_access_tokens", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        copied, 1,
        "the copy is the database as it was before the upgrade"
    );
}

#[test]
fn the_copy_restores_the_database_the_matrix_says_no_release_can_read_after_the_upgrade() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let tenant = TenantId::new();
    {
        let conn = database_at(&path, 70);
        conn.execute(
            "INSERT INTO tenants(id, slug, created_ms) VALUES(?1, 'acme', 1)",
            [tenant.as_bytes().as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO oauth_clients(client_id, name, first_party, loopback, redirect_path,
                 device, max_scopes, created_ms)
             VALUES('legacy-cli', 'Legacy', 0, 1, '/cb', 1, 1023, 1)",
            [],
        )
        .unwrap();
    }
    let report = upgrade::preflight(dir.path()).unwrap();
    assert_eq!(
        report.inspection.pending,
        vec![
            71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92,
            93
        ]
    );
    assert_eq!(
        report.copy.as_deref(),
        Some(upgrade::snapshot_path(&path, 70).as_path())
    );
    assert_eq!(
        report.steps.iter().map(|s| s.version).collect::<Vec<_>>(),
        vec![
            71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92,
            93
        ]
    );
    assert!(report.blocking.is_empty(), "{:?}", report.blocking);

    let (store, copy) = upgrade::open_upgrading(&path, Durability::Full).unwrap();
    let copy = copy.expect("a pending migration takes the copy");
    // What was written after the upgrade is what a restore loses.
    store
        .writer()
        .write(move |tx| jobs::insert_tenant(tx, TenantId::new(), "after", NOW))
        .unwrap();
    drop(store);
    assert_eq!(version(&path), schema::LATEST);

    // The matrix: no release older than the one the newest migration declares runs on the result, because
    // every migration after 70 but 77, 80, 82, 83 and 86 is readable by nothing below itself, and
    // migrations 84, 85, 87 and 88 are not readable either — an older controller would serve a log-search
    // row as a failure analysis of its attempt, name a check after the job alone on a named pipeline's
    // run, refuse to decode a run spec that declares a checkout history, or place a job whose external
    // resource another job holds — so the copy (or a backup) is the only rollback for anything older.
    // Migration 86 only adds one nullable column, so release 85 runs on it, and migration 89 adds one
    // column with a default, so release 88 runs on a database at schema 89.
    let needs = |db: &std::path::Path, release: u32| -> u32 {
        Connection::open(db)
            .unwrap()
            .query_row(
                "SELECT COALESCE(MAX(readable_by), 0) FROM schema_migrations
                 WHERE version > ?1 AND version <= ?2",
                params![release, schema::LATEST],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(
        schema::readable_by(77),
        76,
        "migration 77 is readable by the release before it"
    );
    assert_eq!(
        schema::readable_by(81),
        81,
        "migration 81 rebuilds the policy table and changes one of its checks, so no release below \
         it runs on the result"
    );
    assert_eq!(
        schema::readable_by(83),
        82,
        "migration 83 only adds a column, a switch and two indexes no earlier statement names or \
         writes"
    );
    assert_eq!(
        schema::readable_by(84),
        84,
        "migration 84 adds a request's kind and question, and a controller below it would answer a \
         question as a failure analysis"
    );
    assert_eq!(
        schema::readable_by(85),
        85,
        "migration 85 rebuilds the provenance table so one delivery may produce every run it \
         matched, and a release below it names a check after the job alone"
    );
    assert_eq!(
        schema::readable_by(86),
        85,
        "migration 86 adds one nullable column no earlier statement reads or writes, so the release \
         before it runs on the result"
    );
    assert_eq!(
        schema::readable_by(87),
        87,
        "migration 87 adds the source manifest, and a controller below it cannot decode the run spec \
         format that carries an additional checkout, so it could neither serve such a run nor resolve \
         its recorded revisions"
    );
    assert_eq!(
        schema::readable_by(88),
        88,
        "migration 88 adds the external-resource tables and names a failure class a release below it \
         cannot decode, so two jobs it ran could hold one staging database at once and a job that \
         waited out its bound would be stored with a reason it cannot read"
    );
    assert_eq!(
        schema::readable_by(89),
        88,
        "migration 89 adds one column with a default, so the release before it runs on the result and \
         only loses the ability to serve a job that opted into reuse and to ask for a fresh run"
    );
    assert_eq!(
        schema::readable_by(90),
        89,
        "migration 90 adds one table no older statement names, so the release before it runs on the \
         result and only charges no runner-mode cache"
    );
    assert_eq!(
        schema::readable_by(92),
        92,
        "migration 92 refuses a revocation that keeps the secret's value, which is what every older \
         release writes"
    );
    assert_eq!(
        schema::readable_by(93),
        92,
        "migration 93 adds columns no older statement names and triggers that keep the run state for one"
    );
    for release in [69, 91] {
        assert!(
            needs(&path, release) > release,
            "release {release} cannot run on the upgraded database"
        );
    }
    // Restoring the copy is that rollback path, and release 69 runs on it as the matrix says.
    std::fs::copy(&copy, &path).unwrap();
    for suffix in ["-wal", "-shm"] {
        let mut stale = path.clone().into_os_string();
        stale.push(suffix);
        let stale = std::path::PathBuf::from(stale);
        if stale.exists() {
            std::fs::remove_file(stale).unwrap();
        }
    }
    assert_eq!(version(&path), 70, "the copy is the old schema");
    let restored = Connection::open(&path).unwrap();
    let slugs: Vec<String> = restored
        .prepare("SELECT slug FROM tenants ORDER BY slug")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(slugs, ["acme"], "the restore drops what the upgrade wrote");
    assert_eq!(
        needs(&path, 69),
        69,
        "migration 70 is readable by 69, so release 69 runs on the restored copy"
    );
    let clients: Vec<String> = restored
        .prepare("SELECT client_id FROM oauth_clients ORDER BY client_id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(clients, ["legacy-cli", "sentinel-cli"]);
    drop(restored);
    // A second preflight over the restored copy reports the same upgrade, not a migration half done.
    let again = upgrade::preflight(dir.path()).unwrap();
    assert_eq!(
        again.inspection.pending,
        vec![
            71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92,
            93
        ]
    );
    assert_eq!(
        again.steps.iter().map(|s| s.version).collect::<Vec<_>>(),
        vec![
            71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92,
            93
        ]
    );
}

#[test]
fn a_worker_software_label_is_printable_and_bounded() {
    assert_eq!(
        workers::software_label("sentinel-worker 0.1.0").as_deref(),
        Some("sentinel-worker 0.1.0")
    );
    assert_eq!(
        workers::software_label("a\u{0}b\nc\u{1b}[31m").as_deref(),
        Some("abc[31m")
    );
    assert_eq!(workers::software_label("\u{7}\t").as_deref(), None);
    assert_eq!(
        workers::software_label(&"x".repeat(500)).map(|s| s.len()),
        Some(128)
    );
}

#[test]
fn the_offline_diagnostic_bundle_counts_without_naming() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let store = Store::open(&path, Durability::Full).unwrap();
    let (tenant, repo, run) = (TenantId::new(), RepoId::new(), RunId::new());
    store
        .writer()
        .write(move |tx| {
            jobs::insert_tenant(tx, tenant, "secret-tenant", NOW)?;
            jobs::insert_repo(tx, tenant, repo, "secret-repo", NOW)?;
            jobs::insert_run(tx, tenant, repo, run, "sha", NOW)?;
            Ok(())
        })
        .unwrap();
    drop(store);
    let before = std::fs::read(&path).unwrap();
    let bundle = sentinel_store::bundle::collect_offline(dir.path(), NOW.0, true).unwrap();
    assert_eq!(bundle["format"], sentinel_store::bundle::FORMAT);
    assert_eq!(bundle["integrity"], "ok");
    assert_eq!(bundle["schema"], schema::LATEST);
    assert_eq!(bundle["counts"]["tenants"], 1);
    assert_eq!(bundle["counts"]["repos"], 1);
    assert_eq!(bundle["counts"]["runs"], 1);
    for (name, n) in bundle["counts"].as_object().unwrap() {
        if let Some(n) = n.as_i64() {
            assert!(n >= 0, "{name} = {n}");
        }
    }
    assert_eq!(bundle["runtime"]["offline"], true);
    let flat = bundle.to_string();
    assert!(
        !flat.contains("secret-tenant") && !flat.contains("secret-repo"),
        "{flat}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), before, "read-only");
}

#[test]
fn a_process_killed_mid_migration_leaves_the_last_committed_version() {
    const CHILD: &str = "SENTINEL_R07_MIGRATION_CHILD";
    if let Ok(path) = std::env::var(CHILD) {
        let mut conn = Connection::open(&path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        let (v, sql) = schema::MIGRATIONS[schema::LATEST as usize - 1];
        let tx = conn.transaction().unwrap();
        tx.execute_batch(sql).unwrap();
        tx.execute(
            "INSERT INTO schema_migrations VALUES (?1, 1, ?2)",
            params![v, schema::readable_by(v)],
        )
        .unwrap();
        std::process::abort();
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let from = schema::LATEST - 1;
    let mut conn = database_at(&path, from);
    conn.pragma_update(None, "journal_mode", "WAL").unwrap();
    let tx = conn.transaction().unwrap();
    jobs::insert_tenant(&tx, TenantId::new(), "kept", NOW).unwrap();
    tx.commit().unwrap();
    drop(conn);

    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "a_process_killed_mid_migration_leaves_the_last_committed_version",
            "--nocapture",
        ])
        .env(CHILD, &path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success(), "the child died mid-migration");

    let after = upgrade::inspect(&path).unwrap();
    assert_eq!(after.database, from, "nothing of the migration committed");
    assert_eq!(after.integrity, "ok");
    assert_eq!(after.pending, vec![schema::LATEST]);
    let snapshot = upgrade::snapshot_path(&path, from);
    let mut partial = snapshot.clone().into_os_string();
    partial.push(".partial");
    std::fs::write(&partial, b"SQLite format 3\0cut short").unwrap();
    assert!(
        upgrade::snapshots(&path).is_empty(),
        "a partial copy is not a snapshot"
    );

    let (store, taken) = upgrade::open_upgrading(&path, Durability::Full).unwrap();
    assert_eq!(taken.as_deref(), Some(snapshot.as_path()));
    assert!(!std::path::Path::new(&partial).exists());
    assert_eq!(version(&snapshot), from);
    let tenants: i64 = store
        .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM tenants", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(tenants, 1, "the committed row survived");
    drop(store);
    assert_eq!(version(&path), schema::LATEST);
}

/// Releases an operator may be upgrading from: every schema named as a `READABLE_BY` target (the
/// oldest release that may keep running on a later database) and the two releases before the
/// current schema.
fn upgrade_sources() -> Vec<u32> {
    let mut sources: Vec<u32> = schema::READABLE_BY.iter().map(|&(_, by)| by).collect();
    sources.extend([schema::LATEST - 2, schema::LATEST - 1]);
    sources.sort_unstable();
    sources.dedup();
    sources
}

#[test]
fn every_readable_by_release_upgrades_and_runs_on_the_databases_the_matrix_expects() {
    // docs/upgrades.md (tests/compat_doc.rs compares it with the code): a database at schema N
    // runs on release R only when no migration in (R, N] declares a readable_by above R. Rows
    // are R, columns are N = 53, 55, 58, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
    // 80, 81, 82, 83, 84, 85, 86, 87, 88 and LATEST.
    let readable = |db: &Connection, release: u32, newest: u32| -> bool {
        let needs: u32 = db
            .query_row(
                "SELECT COALESCE(MAX(readable_by), 0) FROM schema_migrations WHERE version > ?1 AND version <= ?2",
                [release, newest],
                |r| r.get(0),
            )
            .unwrap();
        needs <= release
    };
    assert_eq!(
        schema::LATEST,
        93,
        "extend the matrix in docs/upgrades.md for the new migration"
    );
    let sources = upgrade_sources();
    assert_eq!(
        sources,
        vec![
            44, 47, 48, 51, 56, 57, 63, 64, 66, 69, 76, 79, 81, 82, 85, 88, 89, 90, 91, 92
        ]
    );
    for from in sources {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("metadata.sqlite");
        drop(database_at(&path, from));
        let (store, snapshot) = upgrade::open_upgrading(&path, Durability::Full).unwrap();
        let snapshot = snapshot.expect("a pending migration takes a copy");
        assert_eq!(
            version(&snapshot),
            from,
            "the copy is release {from}'s database"
        );
        drop(store);
        assert_eq!(version(&path), schema::LATEST, "from {from}");
        let db = Connection::open(&path).unwrap();
        let ok: Vec<bool> = [53, 55, 58, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75]
            .iter()
            .map(|&newest| from >= newest || readable(&db, from, newest))
            .collect();
        // Schema 75 is readable by nothing below itself (fork provenance is what placement reads),
        // and every release here is below it.
        // The columns are fixed up to 75, and the newest migration is checked from the schema itself,
        // so this table does not have to grow a column every time one is added: nothing below LATEST
        // may run on a database at LATEST.
        // Migration 77 only adds a tenant switch no older statement reads, so it is declared
        // readable by the release before it, and migration 80 only adds two tables no older
        // statement reads or writes, so it is too, as is migration 82 (the schedules and their
        // occurrences) and migration 83 (a request's origin, the tenant's automatic-analysis
        // switch and two indexes: an older statement names its own columns, so it writes the
        // defaults and reads past the new ones), and 86 (one nullable column holding a job's
        // declared outputs, which no older statement names); migrations 78 (the AI request rows and
        // the delegations they name), 79 (the budget ledger and reservations), 81 (the rebuilt
        // policy table with its unlimited quota), 84 (a request's kind and question, which decide
        // what its answer has to be built from), 85 (the rebuilt provenance table and the
        // pipeline a run belongs to, which decide a check's name) and 88 (the external-resource
        // tables a release below it never takes a hold in, and the failure class it cannot decode)
        // are readable by nothing older, and 89 adds one column with a default that no older
        // statement reads or writes, so it is readable by the release before it. So the release
        // before the newest reads a database at LATEST exactly when LATEST declares it readable.
        assert_eq!(
            readable(&db, from, schema::LATEST),
            schema::readable_by(schema::LATEST) <= from,
            "release {from} on a database at {}",
            schema::LATEST
        );
        // 44, 47 and 48 cannot run on schema 53 (migrations 46, 49 and 50 need 46, 48 and 50); 51 can
        // (52 and 53 are readable by 51) but not on 55 (54 needs 54); 56 and 57 are the targets of
        // migrations 57 and 58, so 57 runs on a database at 58 and 56 does not (58 needs 57); nothing
        // runs on 64 or 65 below migration 63's own schema (59 to 63 are readable by nothing older);
        // 63 runs on 64 (readable by 63) but not on 65 (readable by 64), and 64 runs on both, being
        // where the storage-class migration says an older binary is safe. Migration 66 is readable by
        // nothing older — an older controller settles a merge-group delivery it re-reads as
        // failed:unsupported_event — so 63, 64 and 65 all stop at 65. Migration 67 (the AI policy)
        // is readable by 66, so 66 runs on a database at 67 while 65 does not. Migration 68
        // (artifact classes) is readable by nothing older, so 67 stops at 67, and migration 69
        // (runner mode) is readable by nothing either: an older controller re-reads a queued
        // workflow_job delivery as failed:unsupported_event and completes a check runner mode never
        // publishes, and it knows neither the tenant's switch nor the installation's permissions.
        // Migration 70 (the storage thresholds) is readable by 69: no schema-69 statement reads or
        // writes the new columns, its `storage_defaults` insert takes their defaults and a tenant
        // policy it writes leaves them NULL, which inherits; while an older controller runs on the
        // result it enforces the bare quota instead of the tenant's narrowed hard threshold.
        // Migration 72 (run-level and runner-mode artifacts) rebuilds the artifact table with a
        // nullable job and attempt and two origins an older controller cannot explain, so 70 and 71
        // stop at 70. Migration 73 (the OAuth scope bound) changes a constraint and rewrites the
        // CLI's seeded cap, so 72 stops at 72. Migration 74 (runner-mode leases) is readable by
        // nothing older either: a schema-73 controller records demand it can never place and can
        // neither deliver a JIT configuration nor de-register the runners this one registered.
        // Migration 75 (the migration switch and the write permissions of each installation
        // snapshot) is readable by nothing older either: a schema-74 controller records no
        // snapshot's migration permissions, so the bits the new write gate reads go stale where a
        // permission is withdrawn on GitHub, and it holds no switch to turn off.
        let expected = match from {
            44 | 47 | 48 => [
                false, false, false, false, false, false, false, false, false, false, false, false,
                false, false, false,
            ],
            51 => [
                true, false, false, false, false, false, false, false, false, false, false, false,
                false, false, false,
            ],
            56 => [
                true, true, false, false, false, false, false, false, false, false, false, false,
                false, false, false,
            ],
            57 => [
                true, true, true, false, false, false, false, false, false, false, false, false,
                false, false, false,
            ],
            63 => [
                true, true, true, true, false, false, false, false, false, false, false, false,
                false, false, false,
            ],
            64 | 65 => [
                true, true, true, true, true, false, false, false, false, false, false, false,
                false, false, false,
            ],
            66 | 67 => [
                true, true, true, true, true, true, true, false, false, false, false, false, false,
                false, false,
            ],
            68 => [
                true, true, true, true, true, true, true, true, false, false, false, false, false,
                false, false,
            ],
            69 | 70 => [
                true, true, true, true, true, true, true, true, true, true, false, false, false,
                false, false,
            ],
            71 => [
                true, true, true, true, true, true, true, true, true, true, true, false, false,
                false, false,
            ],
            73 => [
                true, true, true, true, true, true, true, true, true, true, true, true, true,
                false, false,
            ],
            // The newest releases in the list run on every column they are listed against.
            75..=92 => [
                true, true, true, true, true, true, true, true, true, true, true, true, true, true,
                true,
            ],
            _ => unreachable!(),
        };
        assert_eq!(
            ok,
            expected,
            "release {from} on the schemas the matrix lists below {LATEST}",
            LATEST = schema::LATEST
        );
    }
}

/// Every object SQLite holds, so two databases can be compared as schemas rather than by whatever a test
/// happened to look for. `schema_migrations` is skipped: whatever opens the database first (the store, or a
/// fixture with its own literal) writes its text, so it is not the migrations' to compare.
fn schema_sql(db: &Connection) -> Vec<(String, String, String)> {
    let mut stmt = db
        .prepare(
            "SELECT type, name, COALESCE(sql, '') FROM sqlite_master
             WHERE name != 'schema_migrations' ORDER BY type, name",
        )
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
}

fn schema_objects(db: &Connection) -> Vec<(String, String)> {
    let mut stmt = db
        .prepare(
            "SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
        )
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
}

/// Migration 68 gives every artifact a class, a charge weight and a pin column; the upgraded
/// database has to equal a fresh one, and an artifact stored before it keeps its deadline.
#[test]
fn a_database_upgraded_from_066_equals_a_fresh_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let (tenant, repo, run, job, attempt, artifact) = (
        TenantId::new(),
        RepoId::new(),
        RunId::new(),
        sentinel_core::JobId::new(),
        sentinel_core::AttemptId::new(),
        sentinel_core::ArtifactId::new(),
    );
    {
        let conn = database_at(&path, 66);
        let (t, r, ru, j, a, ar) = (
            tenant.as_bytes().as_slice(),
            repo.as_bytes().as_slice(),
            run.as_bytes().as_slice(),
            job.as_bytes().as_slice(),
            attempt.as_bytes().as_slice(),
            artifact.as_bytes().as_slice(),
        );
        let worker = [0x11u8; 16];
        let sha = "0".repeat(40);
        conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
        conn.execute(
            "INSERT INTO tenants(id, slug, created_ms) VALUES(?1, 'acme', 1)",
            [t],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO repos(id, tenant_id, name, created_ms) VALUES(?1, ?2, 'app', 1)",
            params![r, t],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO runs(id, tenant_id, repo_id, source_sha, created_ms)
             VALUES(?1, ?2, ?3, ?4, 1)",
            params![ru, t, r, sha],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO jobs(id, tenant_id, run_id, name, state_code, priority, created_seq)
             VALUES(?1, ?2, ?3, 'build', 5, 0, 0)",
            params![j, t, ru],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO attempts(id, tenant_id, job_id, fence, worker_id, lease_until_ms)
             VALUES(?1, ?2, ?3, 1, ?4, 1)",
            params![a, t, j, worker.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO artifacts(id, tenant_id, run_id, job_id, attempt_id, name, state_code,
                 manifest_version, entries, bytes, retain_until_ms, created_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, 'out', 1, NULL, 0, 0, 5000000000, 1)",
            params![ar, t, ru, j, a],
        )
        .unwrap();
        assert_eq!(version(&path), 66);
    }
    let (store, copy) = upgrade::open_upgrading(&path, Durability::Full).unwrap();
    assert!(copy.is_some(), "a pending migration takes a copy first");
    let (class, charged, pinned, retain): (String, i64, Option<i64>, i64) = store
        .read(|c| {
            Ok(c.query_row(
                "SELECT class, charged_bytes, pinned_ms, retain_until_ms FROM artifacts",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?)
        })
        .unwrap();
    assert_eq!(class, "standard", "an artifact stored before the migration");
    assert_eq!(
        charged, 0,
        "the charge is its bytes times the default class's weight"
    );
    assert_eq!(pinned, None);
    assert_eq!(retain, 5_000_000_000, "an upgrade re-stamps nothing");
    let classes: Vec<(String, i64, i64)> = store
        .read(|c| {
            let mut stmt =
                c.prepare("SELECT name, max_age_ms, weight FROM artifact_classes ORDER BY name")?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<_, _>>()?;
            Ok(rows)
        })
        .unwrap();
    assert_eq!(
        classes,
        [
            ("debug".to_owned(), 7 * 86_400_000, 1),
            ("evidence".to_owned(), 90 * 86_400_000, 1),
            ("release".to_owned(), 90 * 86_400_000, 2),
            ("standard".to_owned(), 30 * 86_400_000, 1),
        ]
    );
    let upgraded = store.read(|c| Ok(schema_objects(c))).unwrap();
    drop(store);
    let fresh = tempfile::tempdir().unwrap();
    let fresh_store = Store::open(fresh.path().join("metadata.sqlite"), Durability::Full).unwrap();
    assert_eq!(version(&path), schema::LATEST);
    assert_eq!(
        upgraded,
        fresh_store.read(|c| Ok(schema_objects(c))).unwrap(),
        "the upgraded database has the schema a fresh one has"
    );
}

#[test]
fn a_database_upgraded_from_066_has_the_thresholds_a_fresh_one_has() {
    let dir = tempfile::tempdir().unwrap();
    let upgraded = dir.path().join("upgraded.sqlite");
    let tenant = TenantId::new();
    let id = tenant.as_bytes().to_vec();
    let seed = database_at(&upgraded, 66);
    seed.execute(
        "INSERT INTO tenants(id, slug, created_ms) VALUES (?1, 'acme', 1)",
        params![id.as_slice()],
    )
    .unwrap();
    seed.execute(
        "INSERT INTO tenant_usage(tenant_id, bytes) VALUES (?1, 500)",
        params![id.as_slice()],
    )
    .unwrap();
    seed.execute(
        "INSERT INTO storage_policies(tenant_id, repo_id, quota_bytes, updated_ms)
         VALUES (?1, X'', 1000, 1)",
        params![id.as_slice()],
    )
    .unwrap();
    drop(seed);

    let (store, copy) = upgrade::open_upgrading(&upgraded, Durability::Full).unwrap();
    assert!(copy.is_some(), "a pending migration takes a copy first");
    // The row the tenant already had keeps its quota and inherits both thresholds; the deployment's
    // defaults are the ones the migration wrote.
    let (d, policy, effective) = store
        .read(|c| {
            let d = sentinel_store::retention::installed(c)?;
            Ok((
                d,
                sentinel_store::retention::policy(c, tenant, None)?,
                sentinel_store::retention::effective(c, &d, tenant, None)?,
            ))
        })
        .unwrap();
    assert_eq!((d.soft_percent, d.hard_percent), (80, 100));
    assert_eq!(policy.quota_bytes, Some(1000));
    assert_eq!((policy.soft_percent, policy.hard_percent), (None, None));
    assert_eq!((effective.soft_percent, effective.hard_percent), (80, 100));
    let standing = store
        .read(|c| sentinel_store::retention::standing(c, &d, tenant))
        .unwrap();
    assert_eq!(standing.used, 500);
    assert_eq!((standing.soft_bytes, standing.hard_bytes), (800, 1000));
    let upgraded_schema = store.read(|c| Ok(schema_sql(c))).unwrap();
    drop(store);

    let fresh = dir.path().join("fresh.sqlite");
    drop(Store::open(&fresh, Durability::Full).unwrap());
    let fresh_schema = schema_sql(&Connection::open(&fresh).unwrap());
    let differing: Vec<_> = upgraded_schema
        .iter()
        .filter_map(|row| {
            let fresh = fresh_schema
                .iter()
                .find(|f| (f.0.as_str(), f.1.as_str()) == (row.0.as_str(), row.1.as_str()));
            match fresh {
                Some(fresh) if fresh.2 == row.2 => None,
                other => Some((row.clone(), other.cloned())),
            }
        })
        .collect();
    assert!(
        differing.is_empty(),
        "an upgraded database has the schema a fresh one has: {differing:?}"
    );
    assert_eq!(upgraded_schema.len(), fresh_schema.len());
}

/// Migration 72 rebuilds `artifacts` with a nullable job and attempt and two more origins; the
/// upgraded database has to equal a fresh one and an artifact stored before it keeps its identity,
/// its refusal reason and its class.
#[test]
fn a_database_upgraded_from_071_keeps_its_artifacts_and_equals_a_fresh_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let (tenant, repo, run, job, attempt, captured, refused) = (
        TenantId::new(),
        RepoId::new(),
        RunId::new(),
        sentinel_core::JobId::new(),
        sentinel_core::AttemptId::new(),
        sentinel_core::ArtifactId::new(),
        sentinel_core::ArtifactId::new(),
    );
    {
        let conn = database_at(&path, 71);
        let (t, r, ru, j, a, c, f) = (
            tenant.as_bytes().as_slice(),
            repo.as_bytes().as_slice(),
            run.as_bytes().as_slice(),
            job.as_bytes().as_slice(),
            attempt.as_bytes().as_slice(),
            captured.as_bytes().as_slice(),
            refused.as_bytes().as_slice(),
        );
        let worker = [0x11u8; 16];
        let sha = "0".repeat(40);
        conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
        conn.execute(
            "INSERT INTO tenants(id, slug, created_ms) VALUES(?1, 'acme', 1)",
            [t],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO repos(id, tenant_id, name, created_ms) VALUES(?1, ?2, 'app', 1)",
            params![r, t],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO runs(id, tenant_id, repo_id, source_sha, created_ms)
             VALUES(?1, ?2, ?3, ?4, 1)",
            params![ru, t, r, sha],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO jobs(id, tenant_id, run_id, name, state_code, priority, created_seq)
             VALUES(?1, ?2, ?3, 'build', 5, 0, 0)",
            params![j, t, ru],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO attempts(id, tenant_id, job_id, fence, worker_id, lease_until_ms)
             VALUES(?1, ?2, ?3, 1, ?4, 1)",
            params![a, t, j, worker.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO artifacts(id, tenant_id, run_id, job_id, attempt_id, name, state_code,
                 manifest_version, entries, bytes, retain_until_ms, created_ms, class,
                 charged_bytes)
             VALUES(?1, ?2, ?3, ?4, ?5, 'out', 0, 1, 2, 40, 5000000000, 1, 'evidence', 40)",
            params![c, t, ru, j, a],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO artifacts(id, tenant_id, run_id, job_id, attempt_id, name, state_code,
                 manifest_version, entries, bytes, retain_until_ms, created_ms, failure)
             VALUES(?1, ?2, ?3, ?4, ?5, 'logs', 2, NULL, 0, 0, 5000000000, 1, 'quota_exceeded')",
            params![f, t, ru, j, a],
        )
        .unwrap();
        assert_eq!(version(&path), 71);
    }
    let (store, copy) = upgrade::open_upgrading(&path, Durability::Full).unwrap();
    assert!(copy.is_some(), "a pending migration takes a copy first");
    type Stored = (String, i64, String, Option<Vec<u8>>, Option<String>, i64);
    let rows: Vec<Stored> = store
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT name, origin_code, class, job_id, failure, charged_bytes
                 FROM artifacts ORDER BY name",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                })?
                .collect::<Result<_, _>>()?;
            Ok(rows)
        })
        .unwrap();
    assert_eq!(
        rows.len(),
        2,
        "both artifacts survive the rebuild: {rows:?}"
    );
    assert_eq!(rows[0].0, "logs");
    assert_eq!(
        rows[0].1, 0,
        "an artifact stored before the migration is a job's"
    );
    assert!(
        rows[0].3.is_some(),
        "the refused row still names its job and attempt"
    );
    assert_eq!(rows[0].4.as_deref(), Some("quota_exceeded"));
    assert_eq!(rows[1].0, "out");
    assert_eq!(rows[1].2, "evidence", "its class is unchanged");
    assert_eq!(rows[1].5, 40, "and so is its charge");
    assert!(rows[1].3.is_some(), "and it still names its job");
    let upgraded = store.read(|c| Ok(schema_sql(c))).unwrap();
    drop(store);
    assert_eq!(version(&path), schema::LATEST);
    let fresh = tempfile::tempdir().unwrap();
    let fresh_store = Store::open(fresh.path().join("metadata.sqlite"), Durability::Full).unwrap();
    assert_eq!(
        upgraded,
        fresh_store.read(|c| Ok(schema_sql(c))).unwrap(),
        "the upgraded database has the schema a fresh one has, triggers and indexes included"
    );
}

/// Migration 73 widens every stored OAuth scope column and repoints the rebuilt children at the
/// rebuilt parents; every row of every OAuth table has to survive with its digest, index and
/// trigger, and the database has to equal a fresh one.
#[test]
fn a_database_upgraded_from_072_keeps_its_oauth_rows_and_equals_a_fresh_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let (user, grant, code, device, refresh, access) = (
        UserId::new(),
        GrantId::new(),
        [0x02u8; 32],
        [0x03u8; 32],
        [0x04u8; 32],
        [0x05u8; 32],
    );
    {
        let mut conn = database_at(&path, 72);
        conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
        let tx = conn.transaction().unwrap();
        provisioning::insert_human(&tx, user, "Root", true, NOW).unwrap();
        tx.commit().unwrap();
        conn.execute(
            "INSERT INTO oauth_clients(client_id, name, first_party, loopback, redirect_path,
                 device, max_scopes, created_ms)
             VALUES('legacy-cli', 'Legacy', 0, 1, '/cb', 1, 1023, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO oauth_client_redirects(client_id, uri)
             VALUES('legacy-cli', 'https://legacy.example/cb')",
            [],
        )
        .unwrap();
        let challenge = "a".repeat(43);
        conn.execute(
            "INSERT INTO oauth_grants(id, user_id, client_id, kind, scopes, audience, created_ms,
                 expires_ms, resource)
             VALUES(?1, ?2, 'legacy-cli', 1, 1023, 1, 1, 2, 1)",
            params![grant.as_bytes().as_slice(), user.as_bytes().as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO oauth_codes(code_digest, client_id, redirect_uri, code_challenge, user_id,
                 scopes, audience, created_ms, expires_ms, resource)
             VALUES(?1, 'legacy-cli', 'https://legacy.example/cb', ?2, ?3, 1023, 1, 1, 2, 1)",
            params![code.as_slice(), challenge, user.as_bytes().as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO oauth_device_codes(device_digest, user_code, client_id, scopes, audience,
                 created_ms, expires_ms, resource)
             VALUES(?1, 'BCDFGHJK', 'legacy-cli', 1023, 1, 1, 2, 1)",
            [device.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO oauth_refresh_tokens(token_digest, grant_id, generation, created_ms,
                 idle_expires_ms)
             VALUES(?1, ?2, 1, 1, 2)",
            params![refresh.as_slice(), grant.as_bytes().as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO oauth_access_tokens(token_digest, grant_id, generation, scopes,
                 created_ms, expires_ms)
             VALUES(?1, ?2, 1, 1023, 1, 2)",
            params![access.as_slice(), grant.as_bytes().as_slice()],
        )
        .unwrap();
        assert_eq!(version(&path), 72);
    }
    let (store, copy) = upgrade::open_upgrading(&path, Durability::Full).unwrap();
    assert!(copy.is_some(), "a pending migration takes a copy first");
    type Oauth = (Vec<(String, i64)>, i64, Vec<u8>, Vec<u8>, i64);
    let (caps, grants, kept_refresh, kept_access, redirects): Oauth = store
        .read(|c| {
            let mut caps =
                c.prepare("SELECT client_id, max_scopes FROM oauth_clients ORDER BY 1")?;
            let caps = caps
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            let grants: i64 = c.query_row("SELECT scopes FROM oauth_grants", [], |r| r.get(0))?;
            let refresh: Vec<u8> =
                c.query_row("SELECT token_digest FROM oauth_refresh_tokens", [], |r| {
                    r.get(0)
                })?;
            let access: Vec<u8> =
                c.query_row("SELECT token_digest FROM oauth_access_tokens", [], |r| {
                    r.get(0)
                })?;
            let redirects: i64 =
                c.query_row("SELECT count(*) FROM oauth_client_redirects", [], |r| {
                    r.get(0)
                })?;
            Ok((caps, grants, refresh, access, redirects))
        })
        .unwrap();
    assert_eq!(
        caps,
        vec![
            ("legacy-cli".to_owned(), 1023),
            ("sentinel-cli".to_owned(), 2047)
        ],
        "a stored client cap is copied as it is; the CLI seed is every scope"
    );
    assert_eq!(grants, 1023, "the grant keeps the scopes it was issued");
    assert_eq!(
        kept_refresh,
        refresh.to_vec(),
        "refresh digests are unchanged"
    );
    assert_eq!(kept_access, access.to_vec(), "access digests are unchanged");
    assert_eq!(redirects, 1, "the client's redirect survives the rebuild");
    let codes: (i64, i64) = store
        .read(|c| {
            Ok((
                c.query_row("SELECT scopes FROM oauth_codes", [], |r| r.get(0))?,
                c.query_row("SELECT scopes FROM oauth_device_codes", [], |r| r.get(0))?,
            ))
        })
        .unwrap();
    assert_eq!(codes, (1023, 1023), "codes and device requests keep theirs");
    let upgraded = store.read(|c| Ok(schema_sql(c))).unwrap();
    drop(store);
    assert_eq!(version(&path), schema::LATEST);
    let fresh = tempfile::tempdir().unwrap();
    let fresh_store = Store::open(fresh.path().join("metadata.sqlite"), Durability::Full).unwrap();
    assert_eq!(
        upgraded,
        fresh_store.read(|c| Ok(schema_sql(c))).unwrap(),
        "the upgraded database has the schema a fresh one has, triggers and indexes included"
    );
}

/// A populated database at the schema before the default limit: two organization tenants and a personal
/// namespace whose stored usage is far above any default the upgrade can size, one tenant with a limit of
/// its own above it, one well under it, and the deployment row stating no per-tenant limit, which is what
/// every release before the upgrade wrote for an unconfigured deployment.
fn populated_at_80(path: &std::path::Path) -> [TenantId; 4] {
    let (root, owner) = (UserId::new(), UserId::new());
    let tenants = [
        TenantId::new(),
        TenantId::new(),
        TenantId::new(),
        TenantId::new(),
    ];
    let [heavy, small, larger, alice] = tenants;
    drop(database_at(path, 80));
    let mut conn = Connection::open(path).unwrap();
    let tx = conn.transaction().unwrap();
    provisioning::insert_human(&tx, root, "Root", true, NOW).unwrap();
    provisioning::insert_human(&tx, owner, "Owner", false, NOW).unwrap();
    tx.commit().unwrap();
    const GIB: i64 = 1 << 30;
    for (tenant, slug, kind, used) in [
        (heavy, "acme", 0, 900 * GIB),
        (small, "small", 0, 1 << 20),
        (larger, "big", 0, 1 << 20),
        (alice, "alice", 1, 12 * GIB),
    ] {
        conn.execute(
            "INSERT INTO tenants(id, slug, created_ms, kind, owner_user_id) VALUES(?1, ?2, 1, ?3, ?4)",
            params![
                tenant.as_bytes().as_slice(),
                slug,
                kind,
                (kind == 1).then(|| owner.as_bytes().to_vec())
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO tenant_usage(tenant_id, bytes) VALUES(?1, ?2)",
            params![tenant.as_bytes().as_slice(), used],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO storage_policies(tenant_id, quota_bytes, updated_ms) VALUES(?1, ?2, 1)",
        params![larger.as_bytes().as_slice(), 1_024 * GIB],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO storage_defaults(id, quota_bytes, tenant_quota_bytes, log_retention_ms,
             artifact_retention_ms, run_artifact_bytes, soft_percent, hard_percent, installed_ms)
         VALUES(1, 0, 0, 1209600000, 7776000000, 17179869184, 80, 100, 1)",
        [],
    )
    .unwrap();
    tenants
}

#[test]
fn the_upgrade_reports_the_tenants_the_new_default_caps_and_keeps_the_precedence() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let [heavy, small, larger, alice] = populated_at_80(&path);
    let before = std::fs::read(&path).unwrap();

    // The policy table cannot hold a tenant's explicit unlimited before the upgrade, which is why the
    // migration rebuilds it: 0 is refused by the check the older releases shipped.
    assert!(
        Connection::open(&path)
            .unwrap()
            .execute(
                "INSERT INTO storage_policies(tenant_id, quota_bytes, updated_ms) VALUES(?1, 0, 1)",
                [small.as_bytes().as_slice()],
            )
            .is_err(),
        "an explicit unlimited is not storable before the upgrade"
    );

    // What the operator reads before upgrading: the defaults the upgrade will apply, sized from this data
    // file system, and the tenants whose usage or stated limit is above them, heaviest first.
    let report = upgrade::preflight(dir.path()).unwrap();
    assert_eq!(
        report.inspection.pending,
        vec![
            81,
            82,
            83,
            84,
            85,
            86,
            87,
            88,
            89,
            90,
            91,
            92,
            schema::LATEST
        ]
    );
    assert_eq!(
        report.steps[0].rewrites,
        vec![upgrade::Rewrite {
            table: "storage_policies".into(),
            rows: 1
        }],
        "the upgrade carries the one policy row over"
    );
    // An organization tenant answers to the deployment default, a personal namespace to its own.
    assert!(
        report.tenant_defaults.0 > report.tenant_defaults.1,
        "a personal namespace is bounded lower: {:?}",
        report.tenant_defaults
    );
    let listed: Vec<(&str, bool, u64, Option<u64>)> = report
        .capped
        .iter()
        .map(|t| (t.slug.as_str(), t.personal, t.used_bytes, t.quota_bytes))
        .collect();
    assert_eq!(
        listed,
        vec![
            ("acme", false, 900 << 30, None),
            ("alice", true, 12 << 30, None),
            ("big", false, 1 << 20, Some(1_024 << 30)),
        ],
        "the tenant under the default is not listed"
    );
    assert_eq!(report.capped_total, 3);
    assert_eq!(report.capped[0].default_bytes, report.tenant_defaults.0);
    assert_eq!(report.capped[1].default_bytes, report.tenant_defaults.1);
    assert_eq!(report.capped[2].default_bytes, report.tenant_defaults.0);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "the preflight writes nothing"
    );

    // The upgrade, and the start that follows it, which is what writes the defaults the controller runs
    // with: here the reference host's sized pair, so the precedence can be read as exact numbers.
    let (store, copy) = upgrade::open_upgrading(&path, Durability::Full).unwrap();
    assert_eq!(
        copy.as_deref(),
        Some(upgrade::snapshot_path(&path, 80).as_path())
    );
    let deployment = sentinel_store::retention::Deployment {
        tenant_quota_bytes: 50 << 30,
        personal_quota_bytes: 10 << 30,
        ..Default::default()
    };
    store
        .writer()
        .write(move |tx| sentinel_store::retention::install(tx, &deployment))
        .unwrap();
    let installed = store.read(sentinel_store::retention::installed).unwrap();
    assert_eq!(
        (installed.tenant_quota_bytes, installed.personal_quota_bytes),
        (50 << 30, 10 << 30)
    );
    // Precedence is deployment, then tenant, then repository, unchanged: a tenant that states no quota
    // inherits the default for its kind, and one with its own keeps it whatever the default is.
    let effective = |tenant| {
        store
            .read(|c| sentinel_store::retention::effective(c, &deployment, tenant, None))
            .unwrap()
            .tenant_quota_bytes
    };
    assert_eq!(effective(heavy), 50 << 30);
    assert_eq!(effective(small), 50 << 30);
    assert_eq!(effective(alice), 10 << 30);
    assert_eq!(effective(larger), 1_024 << 30);
    let policy = store
        .read(|c| sentinel_store::retention::policy(c, larger, None))
        .unwrap();
    assert_eq!(
        policy.quota_bytes,
        Some(1_024 << 30),
        "its row carried over"
    );

    // A tenant that was past its limit before the upgrade is still past it after: 900 GiB against the new
    // default is at its hard threshold, and logs it keeps do not move it off it.
    let standing = store
        .read(|c| sentinel_store::retention::standing(c, &deployment, heavy))
        .unwrap();
    assert_eq!(standing.state, sentinel_store::retention::State::Hard);
    assert_eq!(standing.hard_bytes, 50 << 30);
    assert!(matches!(
        store.read(|c| sentinel_store::retention::check_tenant(
            c,
            &deployment,
            heavy,
            900 << 30,
            1
        )),
        Err(Error::QuotaExceeded)
    ));
    assert_eq!(
        store
            .read(|c| sentinel_store::retention::standing(c, &deployment, small))
            .unwrap()
            .state,
        sentinel_store::retention::State::Ok
    );

    // The explicit unlimited the migration made storable, set by a platform administrator and read back.
    let tenant = small;
    store
        .writer()
        .write(move |tx| {
            sentinel_store::retention::set(
                tx,
                &Authority::HostLocal,
                &deployment,
                tenant,
                None,
                sentinel_store::retention::Policy {
                    quota_bytes: Some(0),
                    ..Default::default()
                },
                NOW,
            )
            .map(|_| ())
        })
        .unwrap();
    let unlimited = store
        .read(|c| sentinel_store::retention::effective(c, &deployment, small, None))
        .unwrap();
    assert_eq!(unlimited.tenant_quota_bytes, 0);
    drop(store);
    assert_eq!(version(&path), schema::LATEST);
}
