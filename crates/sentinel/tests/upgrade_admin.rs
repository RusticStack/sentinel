//! `sentinel admin upgrade check`: what starting this release on a data directory would do, read
//! without migrating it ([upgrades](../../../docs/upgrades.md)).

#![cfg(all(target_os = "linux", feature = "server"))]

use std::{path::Path, process::Command};

use sentinel_store::{Connection, Durability, Store, schema};

fn check(data: &Path) -> (std::process::Output, serde_json::Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .args(["admin", "upgrade", "check", "--data-dir"])
        .arg(data)
        .output()
        .unwrap();
    let report = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&output.stdout)));
    (output, report)
}

/// A database at the schema before this build's, with a worker that enrolled from a newer release.
fn populate(path: &Path) {
    drop(Store::open(path, Durability::Normal).unwrap());
    // By the mark in it a database is known as Sentinel's.
    let mark: i32 = Connection::open(path)
        .unwrap()
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .unwrap();
    std::fs::remove_file(path).unwrap();
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(&format!(
        "PRAGMA journal_mode = WAL; PRAGMA application_id = {mark};"
    ))
    .unwrap();
    for sql in &schema::MIGRATIONS[..schema::LATEST as usize - 1] {
        conn.execute_batch(sql).unwrap();
    }
    conn.execute(
        "INSERT INTO pools(id, name, kind, created_ms) VALUES(?1, 'builders', 1, 1)",
        [[2_u8; 16].as_slice()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO workers(id, pool_id, fingerprint, name, arch, capabilities, protocol,
             enrolled_ms, software)
         VALUES(?1, ?2, ?3, 'future', 'x86_64', 15, ?4, 1, 'sentinel-worker 9.9.9')",
        (
            [3_u8; 16].as_slice(),
            [2_u8; 16].as_slice(),
            [4_u8; 32].as_slice(),
            i64::from(sentinel_protocol::negotiate::SUPPORTED_MAX.0) + 1,
        ),
    )
    .unwrap();
}

/// Says the database is at another schema, as a release with fewer or more migrations would have left it.
fn restate(path: &Path, version: u32) {
    let conn = Connection::open(path).unwrap();
    conn.pragma_update(None, "user_version", version).unwrap();
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
}

#[test]
fn the_check_reports_the_upgrade_without_migrating_and_exits_two_when_it_blocks() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let path = data.join(sentinel_store::METADATA_FILE);

    let (output, fresh) = check(&data);
    assert_eq!(output.status.code(), Some(0), "{fresh}");
    assert_eq!(fresh["fresh"], true);
    assert_eq!(
        fresh["pending_migrations"].as_array().unwrap().len(),
        schema::MIGRATIONS.len()
    );
    assert!(fresh["copy"].is_null(), "{fresh}");

    populate(&path);
    restate(&path, schema::LATEST - 1);
    let before = std::fs::read(&path).unwrap();
    let (output, report) = check(&data);
    assert_eq!(output.status.code(), Some(0), "{report}");
    assert_eq!(report["fresh"], false);
    assert_eq!(report["schema"]["database"], schema::LATEST - 1);
    assert_eq!(report["schema"]["binary"], schema::LATEST);
    assert_eq!(
        report["pending_migrations"],
        serde_json::json!([schema::LATEST])
    );
    assert_eq!(report["integrity"], "ok");
    let copy = sentinel_store::upgrade::snapshot_path(&path, schema::LATEST - 1);
    assert_eq!(report["copy"].as_str(), copy.to_str(), "the way back");
    assert_eq!(report["blocking"], serde_json::json!([]));
    let workers = report["workers"].as_array().unwrap();
    assert_eq!(workers.len(), 1, "{report}");
    assert_eq!(workers[0]["name"], "future");
    assert_eq!(workers[0]["software"], "sentinel-worker 9.9.9");
    assert_eq!(workers[0]["refused_after_upgrade"], true);
    assert_eq!(std::fs::read(&path).unwrap(), before);

    restate(&path, schema::LATEST + 1);
    let (output, report) = check(&data);
    assert_eq!(output.status.code(), Some(2), "{report}");
    assert_eq!(report["newer_database"], true);
    assert!(report["copy"].is_null(), "{report}");
    let blocking = report["blocking"].as_array().unwrap();
    assert_eq!(blocking.len(), 1, "{report}");
    assert!(
        blocking[0].as_str().unwrap().contains("restore the copy"),
        "{report}"
    );
}
