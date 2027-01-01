//! Upgrades of a database that holds something: nothing it held may change or go missing.

use std::{collections::BTreeMap, path::PathBuf};

use rusqlite::Connection;
use sentinel_auth::{sealed::Key, secret::Secret};
use sentinel_core::{
    PoolId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions, Principal},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::{
    negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion},
    source::{Binding, Credential},
};

use super::open_with;
use crate::{
    Durability, Error, Store,
    auth::{self, NamespaceKind, provisioning},
    cleanup::Kind,
    dispatch::{self, Capacity},
    intake::{self, NewDelivery},
    registration::Authority,
    runs, schema,
    shorter::{self, Level},
    sources::{self, Update},
    tenancy,
    workers::{self, Presentation},
};

const NOW: UnixMillis = UnixMillis(1_800_000_000_000);
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const PIPELINE: &str = "schema: 1
on: [push]
jobs:
  build: {image: 'alpine:3', steps: [{id: s, run: 'true'}]}
  test: {image: 'alpine:3', needs: [build], steps: [{id: s, run: 'true'}]}
";

/// A job that waits for an answer once `build` has passed.
const ASKS: &str = "  ship: {image: 'alpine:3', needs: [build], approval: {ask: 'Go on?'}, steps: [{id: s, run: 'true'}]}
";

/// What an installation holds soon after its first push: an account, a repository with a sealed credential, a delivery,
/// a run with one job on a worker and two that wait for it, of which one will ask somebody.
fn fill(store: &Store, dir: &std::path::Path) {
    let key = dir.join("key");
    Key::create(&key).unwrap();
    let key = Key::load(&key).unwrap();
    let (root, tenant, repo) = (UserId::new(), TenantId::new(), RepoId::new());
    let (pool, worker) = (PoolId::new(), WorkerId::new());
    let spec = RunSpec::new(
        PinnedSource::new(
            "https://git.example:8443/team/app.git",
            SHA,
            Some("refs/heads/main"),
        )
        .unwrap(),
        compile_str(&format!("{PIPELINE}{ASKS}")).unwrap(),
    )
    .unwrap();
    let windows = "AAAAA-BBBBB-CCCCC-DDDDD-EEE12";
    let windows = crate::windows_key::Sealed::new(&key, "ServerStandard", windows).unwrap();
    store
        .writer()
        .write(move |tx| {
            let owner = Principal::new(root, Permissions::ALL, None, None);
            provisioning::insert_human(tx, root, "owner", true, NOW)?;
            let slug = Namespace::parse("team").unwrap();
            auth::create_namespace(tx, owner, tenant, slug, NamespaceKind::Personal(root), NOW)?;
            auth::create_repo(tx, owner, tenant, repo, "app", NOW)?;
            let binding = Binding {
                remote: "https://git.example:8443/team/app.git".into(),
                allowed_refs: vec!["refs/heads/*".into()],
                pipeline_path: ".sentinel.yml".into(),
                trust: String::new(),
            };
            let credential = Credential::Https {
                username: "deploy".into(),
                secret: "deploy-token".into(),
            };
            let update = Update {
                repo,
                expected: 0,
                binding: &binding,
                credential: &credential,
                forge: None,
            };
            let origins = ["https://git.example:8443".into()];
            sources::bind(
                tx,
                Authority::HostLocal,
                Some(root),
                update,
                &origins,
                &key,
                NOW,
            )?;
            let delivery = NewDelivery {
                authentication: intake::Authentication::HookToken,
                provider: "generic",
                external_id: "1",
                event: "ref_update",
                ref_name: "refs/heads/main",
                old_sha: "0000000000000000000000000000000000000000",
                new_sha: SHA,
            };
            intake::accept(tx, repo, &delivery, None, NOW)?;
            crate::forge_repos::set_default_branch(tx, repo, Some("main"))?;
            crate::windows_key::set(
                tx,
                crate::registration::Authority::HostLocal,
                Some(root),
                &windows,
                NOW,
            )?;
            let pushed = crate::overview::Pushed {
                tenant,
                repo,
                ref_name: "refs/heads/main".into(),
                received: NOW,
                pipelines: vec![None, Some("docs".into())],
            };
            pushed.keep(tx)?;
            let followed = crate::on_github::At {
                pull: 0,
                closed: false,
                head: SHA,
                ref_name: "refs/heads/main",
                subject: Some("Build it"),
                author: Some("owner"),
                at: NOW,
            };
            crate::on_github::follow(tx, repo, &followed)?;
            for job in runs::create_run(tx, tenant, repo, RunId::new(), &spec, NOW)? {
                let digest = format!("sha256:{}", "a".repeat(64));
                runs::resolve_image(tx, tenant, job, &digest, "linux/amd64")?;
            }
            let local = auth::Authority::HostLocal;
            let kind = tenancy::PoolKind::Dedicated(tenant);
            tenancy::create_pool(tx, local, pool, "own", kind, NOW)?;
            tenancy::bound_repository(tx, local, repo, Some(50), NOW)?;
            let issued = workers::issue_enrollment(tx, local, pool, 60_000, NOW)?;
            let mut token = String::new();
            issued.secret.expose(&mut token);
            let presentation = Presentation {
                worker,
                fingerprint: Secret::generate().digest(),
                name: "worker",
                negotiated: Negotiated {
                    protocol: ProtocolVersion(1),
                    capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                    arch: Arch::X86_64,
                },
            };
            workers::enroll(tx, &Secret::parse(&token).unwrap(), presentation, NOW)?;
            let capacity = Capacity {
                cpu_millis: 1 << 20,
                memory_bytes: 1 << 40,
                disk_bytes: 1 << 40,
            };
            dispatch::report_capacity(tx, worker, capacity)?;
            dispatch::place(tx, worker, pool, dispatch::DEFAULT_LEASE_MS, NOW)?.unwrap();
            let image = sentinel_protocol::windows::Image {
                name: "server".into(),
                id: format!("sha256:{}", "b".repeat(64)),
                licence: sentinel_protocol::windows::Licence::Trial { ends_ms: NOW.0 },
                refusal: None,
                activating: false,
                failed: None,
            };
            crate::windows_images::said(tx, worker, &image, NOW)?;
            crate::windows_images::ask(tx, local, Some(root), worker, false, NOW)?;
            let level = Level::Repo(tenant, repo);
            shorter::wait(tx, &local, level, Kind::Logs, Some(86_400_000), NOW)?;
            let release = crate::updates::Found {
                date: "2027-01-31".into(),
                version: "1.1.0".parse().unwrap(),
                notes: "Faster.".into(),
                published_ms: Some(NOW.0),
                page: Some("https://git.example/releases/1.1.0".into()),
            };
            let installed = "1.0.0".parse().unwrap();
            let newest = crate::updates::Look::Newest(Some(release), Some("\"tag\"".into()));
            crate::updates::looked(tx, newest, NOW)?;
            tx.execute(
                "INSERT INTO worker_updates(worker_id, version, state, since_ms, drained, detail) VALUES (?1, '1.0.0', 2, 1, 0, 'no')",
                [worker.as_bytes()],
            )?;
            let who = crate::updates::Wants::Somebody(local);
            crate::updates::ask(tx, who, &"1.1.0".parse().unwrap(), &installed, NOW)?;
            fill_imports(tx, owner, tenant, &key)
        })
        .unwrap();
}

/// A repository of a GitHub App, with an import from GitHub Actions that brought a secret and one that is open.
fn fill_imports(
    tx: &rusqlite::Transaction<'_>,
    owner: Principal,
    tenant: TenantId,
    key: &Key,
) -> crate::Result<()> {
    use crate::{actions_imports as imports, forge_repos, github_app, sources_forge};
    use sentinel_core::{RunnerPermissions, WritePermissions};
    let installation = sources_forge::refresh(
        tx,
        sources_forge::Snapshot {
            app: github_app::stand_in(tx)?,
            external_id: 42,
            account_id: 73,
            login: "acme-inc",
            personal: false,
            suspended: false,
            permissions_valid: true,
            runner: RunnerPermissions::NONE,
            write: WritePermissions::grants(true, true, false),
            expected: 0,
        },
        NOW,
    )?;
    crate::registration::bind_installation_trusted(tx, installation, tenant, NOW)?;
    let site = forge_repos::Seen {
        id: 74,
        name: "site".into(),
        remote: "https://github.com/acme-inc/site.git".into(),
        default_branch: Some("main".into()),
        archived: false,
    };
    let authority = Authority::credential(owner);
    let added = forge_repos::add(tx, authority, tenant, installation, &[site], NOW)?;
    let opening = imports::Opening {
        names: vec!["DEPLOY_KEY".into()],
        environment: Some("production".into()),
        runner: None,
        replace: false,
        bind: true,
    };
    let (repo, actor) = (added[0].repo, crate::operations::Actor::Session(owner.user));
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let open = || {
        let import = imports::open(tx, owner, actor, repo, &opening, NOW)?.unwrap();
        imports::pin(tx, owner, repo, import.id, commit, NOW)
    };
    let import = open()?;
    let claims = imports::Claims {
        audience: &import.audience,
        git_ref: &format!("refs/heads/{}", import.branch),
        commit,
        workflow_commit: commit,
        repository: 74,
        owner: 73,
        run: 9_001,
        attempt: 1,
    };
    imports::deliver(tx, &claims, &[("DEPLOY_KEY", b"a made-up key")], key, NOW)?.unwrap();
    open().map(drop)
}

/// Each table with its columns.
type Shape = BTreeMap<String, Vec<String>>;

fn shape(conn: &Connection) -> Shape {
    let mut stmt = conn
        .prepare(
            r"SELECT t.name, c.name FROM sqlite_schema t, pragma_table_info(t.name) c
             WHERE t.type = 'table' AND t.name NOT LIKE 'sqlite\_%' ESCAPE '\' ORDER BY t.name, c.cid",
        )
        .unwrap();
    let mut shape = Shape::new();
    let mut rows = stmt.query([]).unwrap();
    while let Some(row) = rows.next().unwrap() {
        let columns = shape.entry(row.get(0).unwrap()).or_default();
        columns.push(row.get(1).unwrap());
    }
    shape
}

/// Every row as the statement that writes it.
fn rows(conn: &Connection, shape: &Shape) -> Vec<String> {
    let mut all = Vec::new();
    for (table, columns) in shape {
        let quoted: Vec<String> = columns.iter().map(|c| format!("quote({c})")).collect();
        let sql = format!(
            "SELECT 'INSERT INTO {table}({}) VALUES(' || {} || ');' FROM {table} ORDER BY 1",
            columns.join(","),
            quoted.join(" || ',' || ")
        );
        let mut stmt = conn.prepare(&sql).unwrap();
        let found = stmt.query_map([], |r| r.get(0)).unwrap();
        all.extend(found.map(|row| row.unwrap()));
    }
    all
}

fn assert_sound(conn: &Connection) {
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    let orphans: i64 = conn
        .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(orphans, 0);
}

fn path(dir: &tempfile::TempDir) -> PathBuf {
    dir.path().join(crate::METADATA_FILE)
}

/// Adds a column, and changes a table others refer to the way SQLite has for what `ALTER TABLE` cannot do.
const REBUILDS: &str = "
ALTER TABLE jobs ADD COLUMN later TEXT;
PRAGMA legacy_alter_table = ON;
CREATE TABLE tenants_new AS SELECT * FROM tenants;
CREATE TABLE marks(tenant_id BLOB NOT NULL REFERENCES tenants(id) ON DELETE CASCADE) STRICT;
INSERT INTO marks SELECT id FROM tenants;
DROP TABLE tenants;
";

/// `REBUILDS` with the definition of `tenants`, its indexes and its triggers taken from the schema.
fn rebuilding(conn: &Connection) -> String {
    let mut stmt = conn
        .prepare("SELECT sql FROM sqlite_schema WHERE tbl_name = 'tenants' AND sql IS NOT NULL ORDER BY type != 'table'")
        .unwrap();
    let definitions: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|sql| sql.unwrap())
        .collect();
    format!(
        "{REBUILDS}{};INSERT INTO tenants SELECT * FROM tenants_new;{};DROP TABLE tenants_new;PRAGMA legacy_alter_table = OFF;",
        definitions[0],
        definitions[1..].join(";")
    )
}

#[test]
fn an_upgrade_keeps_every_row_even_of_a_table_it_rebuilds() {
    let dir = tempfile::tempdir().unwrap();
    let path = path(&dir);
    let (store, _) = open_with(&path, Durability::Normal, schema::MIGRATIONS).unwrap();
    fill(&store, dir.path());
    drop(store);
    let conn = Connection::open(&path).unwrap();
    let shape = shape(&conn);
    let before = rows(&conn, &shape);
    for table in [
        "users",
        "tenants",
        "source_bindings",
        "webhook_deliveries",
        "run_specs",
        "jobs",
        "attempts",
        "approvals",
        "retention_changes",
        "github_commits",
        "windows_key",
        "actions_imports",
        "secret_versions",
        "updates",
        "worker_updates",
    ] {
        let filled = before
            .iter()
            .any(|row| row.starts_with(&format!("INSERT INTO {table}(")));
        assert!(filled, "{table} is empty");
    }
    let rebuilds = rebuilding(&conn);
    drop(conn);

    let mut migrations = schema::MIGRATIONS.to_vec();
    migrations.push(&rebuilds);
    let (store, copy) = open_with(&path, Durability::Normal, &migrations).unwrap();
    let enforced = store
        .writer()
        .write(|tx| Ok(tx.query_row("PRAGMA foreign_keys", [], |r| r.get::<_, bool>(0))?))
        .unwrap();
    assert!(enforced);
    drop(store);
    let conn = Connection::open(&path).unwrap();
    assert_eq!(rows(&conn, &shape), before);
    let marks: i64 = conn
        .query_row("SELECT count(*) FROM marks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(marks, 1);
    assert_sound(&conn);
    assert_eq!(
        rows(&Connection::open(copy.unwrap()).unwrap(), &shape),
        before
    );
}

#[test]
fn a_migration_that_leaves_a_row_without_what_it_refers_to_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = path(&dir);
    let (store, _) = open_with(&path, Durability::Normal, schema::MIGRATIONS).unwrap();
    fill(&store, dir.path());
    drop(store);
    let conn = Connection::open(&path).unwrap();
    let shape = shape(&conn);
    let before = rows(&conn, &shape);
    drop(conn);
    let mut migrations = schema::MIGRATIONS.to_vec();
    migrations.push("DELETE FROM run_specs; DROP TRIGGER IF EXISTS none; DELETE FROM users;");
    assert!(matches!(
        open_with(&path, Durability::Normal, &migrations),
        Err(Error::MigrationFailed { .. })
    ));
    assert_eq!(rows(&Connection::open(&path).unwrap(), &shape), before);
}

/// The rows of a filled database of schema `version`. Only the release that had it can fill one.
fn saved(version: usize) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("tests/filled/{version:03}.sql"))
}

#[test]
fn every_frozen_schema_upgrades_with_rows_in_it() {
    for version in 1..=schema::tests::FROZEN.len() {
        let saved = std::fs::read_to_string(saved(version)).unwrap_or_else(|_| {
            panic!(
                "schema {version} is frozen without a filled database: run write_a_filled_database"
            )
        });
        let dir = tempfile::tempdir().unwrap();
        let path = path(&dir);
        drop(open_with(&path, Durability::Normal, &schema::MIGRATIONS[..version]).unwrap());
        load(&Connection::open(&path).unwrap(), &saved);
        drop(open_with(&path, Durability::Normal, schema::MIGRATIONS).unwrap());
        assert_sound(&Connection::open(&path).unwrap());
    }
}

#[test]
fn an_upgrade_follows_the_commits_that_kept_deliveries_tell_of() {
    let at = schema::MIGRATIONS
        .iter()
        .position(|sql| sql.contains("CREATE TABLE github_commits"))
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = path(&dir);
    drop(open_with(&path, Durability::Normal, &schema::MIGRATIONS[..at]).unwrap());
    let conn = Connection::open(&path).unwrap();
    load(&conn, &std::fs::read_to_string(saved(at)).unwrap());
    let deliver = |n: u8, event: &str, ref_name: &str, sha: &str| {
        conn.execute(
            "INSERT INTO webhook_deliveries(id, tenant_id, repo_id, provider, external_id, event, ref_name, old_sha,
                new_sha, state, received_ms, authentication, subject)
             SELECT ?1, tenant_id, id, 'github', ?2, ?3, ?4, ?5, ?5, 0, ?2, 2, 'Sign' FROM repos",
            rusqlite::params![[n; 16], n, event, ref_name, sha],
        )
        .unwrap();
    };
    for n in 1..=25u8 {
        deliver(n, "push", "refs/heads/main", &format!("{n:040x}"));
    }
    deliver(30, "push", "refs/heads/spike", &"a".repeat(40));
    deliver(31, "push", "refs/heads/main", &"0".repeat(40));
    for (n, number, action, head) in [
        (40, 7, "opened", "b"),
        (41, 7, "synchronize", "c"),
        (42, 8, "opened", "d"),
        (43, 8, "closed", "d"),
    ] {
        deliver(n, "pull_request", "refs/heads/main", &"e".repeat(40));
        conn.execute(
            "INSERT INTO pr_deliveries(delivery_id, tenant_id, repo_id, number, action, head_ref, head_sha,
                head_repo_id, base_ref, base_sha)
             SELECT ?1, tenant_id, id, ?2, ?3, 'topic', ?4, 1, 'main', ?5 FROM repos",
            rusqlite::params![[n; 16], number, action, head.repeat(40), "f".repeat(40)],
        )
        .unwrap();
    }
    drop(conn);
    drop(open_with(&path, Durability::Normal, schema::MIGRATIONS).unwrap());
    let conn = Connection::open(&path).unwrap();
    assert_sound(&conn);
    let followed: Vec<(i64, String)> = conn
        .prepare("SELECT pull, head_sha FROM github_commits ORDER BY pull, at_ms")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let pushes = (6..=25).map(|n| (0, format!("{n:040x}")));
    let expected: Vec<(i64, String)> = pushes.chain([(7, "c".repeat(40))]).collect();
    assert_eq!(followed, expected);
}

/// The bytes of the first schema's database are those of the build before approvals.
#[test]
fn a_job_that_asks_has_a_spec_that_older_workers_read() {
    let conn = Connection::open_in_memory().unwrap();
    crate::register_functions(&conn).unwrap();
    conn.execute_batch(schema::MIGRATIONS[0]).unwrap();
    load(&conn, &std::fs::read_to_string(saved(1)).unwrap());
    let stored: Vec<u8> = conn
        .query_row("SELECT spec FROM run_specs", [], |r| r.get(0))
        .unwrap();
    let kept = RunSpec::decode(&stored).unwrap();
    assert!(kept.pipeline.jobs.iter().all(|j| j.spec.approval.is_none()));
    let asks = PIPELINE.replace(
        "needs: [build],",
        "needs: [build], approval: {ask: 'Go on?'},",
    );
    let mut asking = RunSpec::new(kept.source.clone(), compile_str(&asks).unwrap()).unwrap();
    assert!(asking.pipeline.jobs[1].spec.approval.is_some());
    // The digest tells the two pipelines apart, and is the same number of the same width to a worker.
    assert_ne!(asking.pipeline.digest, kept.pipeline.digest);
    asking.pipeline.digest = kept.pipeline.digest;
    assert_eq!(asking.encode().unwrap(), stored);
}

/// Puts saved rows in the place of those the migrations wrote. They were accepted once: no trigger looks at them again.
fn load(conn: &Connection, saved: &str) {
    crate::register_functions(conn).unwrap();
    let mut stmt = conn
        .prepare("SELECT name, sql FROM sqlite_schema WHERE type = 'trigger'")
        .unwrap();
    let triggers: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(|row| row.unwrap())
        .collect();
    drop(stmt);
    let mut sql = String::from("PRAGMA foreign_keys = OFF; BEGIN;");
    for (name, _) in &triggers {
        sql += &format!("DROP TRIGGER {name};");
    }
    for table in shape(conn).keys() {
        sql += &format!("DELETE FROM {table};");
    }
    sql += saved;
    for (_, create) in &triggers {
        sql += &format!("{create};");
    }
    conn.execute_batch(&(sql + "COMMIT;")).unwrap();
}

#[test]
fn a_saved_database_is_the_one_that_was_filled() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = open_with(&path(&dir), Durability::Normal, schema::MIGRATIONS).unwrap();
    fill(&store, dir.path());
    drop(store);
    let conn = Connection::open(path(&dir)).unwrap();
    let shape = shape(&conn);
    let filled = rows(&conn, &shape);
    let other = tempfile::tempdir().unwrap();
    drop(open_with(&path(&other), Durability::Normal, schema::MIGRATIONS).unwrap());
    let conn = Connection::open(path(&other)).unwrap();
    load(&conn, &filled.join("\n"));
    assert_eq!(rows(&conn, &shape), filled);
    drop(conn);
    // Nothing of the schema was lost on the way, or it would be refused.
    drop(super::open_upgrading(&path(&other), Durability::Normal).unwrap());
}

#[test]
#[ignore = "writes tests/filled for the newest schema: run it once when that schema is frozen"]
fn write_a_filled_database() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = open_with(&path(&dir), Durability::Normal, schema::MIGRATIONS).unwrap();
    fill(&store, dir.path());
    drop(store);
    let conn = Connection::open(path(&dir)).unwrap();
    let saved = saved(schema::MIGRATIONS.len());
    assert!(!saved.exists(), "{} stays as it is", saved.display());
    std::fs::create_dir_all(saved.parent().unwrap()).unwrap();
    std::fs::write(&saved, rows(&conn, &shape(&conn)).join("\n") + "\n").unwrap();
}
