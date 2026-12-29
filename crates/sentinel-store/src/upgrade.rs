//! All migrations of an upgrade run in one transaction, so a failure leaves the database as it was.

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};

use crate::{Durability, Error, Result, Store, schema};

pub const SNAPSHOTS_KEPT: usize = 2;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inspection {
    pub fresh: bool,
    pub database: u32,
    pub binary: u32,
    pub integrity: String,
    pub bytes: u64,
}

impl Inspection {
    /// The schema numbers an upgrade would pass through.
    pub fn pending(&self) -> std::ops::RangeInclusive<u32> {
        self.database + 1..=self.binary
    }

    pub fn newer(&self) -> bool {
        self.database > self.binary
    }

    /// Whether opening migrates a database that already holds something, which is what a copy is kept for.
    fn upgrades(&self) -> bool {
        !self.fresh && self.database < self.binary
    }
}

fn size(path: &Path) -> u64 {
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    [path.to_path_buf(), PathBuf::from(wal)]
        .iter()
        .filter_map(|p| std::fs::metadata(p).ok())
        .map(|m| m.len())
        .sum()
}

pub fn inspect(path: &Path) -> Result<Inspection> {
    inspect_as(path, schema::LATEST)
}

fn inspect_as(path: &Path, binary: u32) -> Result<Inspection> {
    if !path.exists() {
        return Ok(Inspection {
            fresh: true,
            binary,
            integrity: "ok".into(),
            ..Inspection::default()
        });
    }
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    Ok(Inspection {
        fresh: false,
        database: schema::version(&conn)?,
        binary,
        integrity: conn.query_row("PRAGMA quick_check", [], |r| r.get(0))?,
        bytes: size(path),
    })
}

/// Whether another build gave its schema the number this database has.
fn differs(path: &Path, inspection: &Inspection, migrations: &[&str]) -> Result<bool> {
    if inspection.database == 0 || inspection.newer() {
        return Ok(false);
    }
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    Ok(!schema::is_ours(&conn, inspection.database, migrations)?)
}

pub fn snapshot_path(database: &Path, version: u32) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(format!(".v{version:03}"));
    PathBuf::from(name)
}

pub fn snapshots(database: &Path) -> Vec<(u32, PathBuf)> {
    let (Some(dir), Some(name)) = (database.parent(), database.file_name()) else {
        return Vec::new();
    };
    let prefix = format!("{}.v", name.to_string_lossy());
    let mut found: Vec<(u32, PathBuf)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            let v = n.strip_prefix(&prefix)?.parse().ok()?;
            Some((v, e.path()))
        })
        .collect();
    found.sort();
    found
}

/// Opens the database, migrating it if this build is newer, after keeping a copy of what it was. A database another process
/// owns is refused before anything is read or written.
pub fn open_upgrading(path: &Path, durability: Durability) -> Result<(Store, Option<PathBuf>)> {
    open_with(path, durability, schema::MIGRATIONS)
}

fn open_with(
    path: &Path,
    durability: Durability,
    migrations: &[&str],
) -> Result<(Store, Option<PathBuf>)> {
    let owner = Store::own(path)?;
    let inspection = inspect_as(path, migrations.len() as u32)?;
    if differs(path, &inspection, migrations)? {
        return Err(Error::SchemaDiffers {
            database: inspection.database,
        });
    }
    let mut snapshot = None;
    if inspection.upgrades() {
        let dest = snapshot_path(path, inspection.database);
        // Renamed into place only once durable: a copy cut short by a crash or full disk is never mistaken for complete,
        // and an earlier copy of the same schema stays until the new one replaces it.
        let mut partial = dest.clone().into_os_string();
        partial.push(".partial");
        let partial = PathBuf::from(partial);
        if partial.exists() {
            std::fs::remove_file(&partial)?;
        }
        let partial_str = partial
            .to_str()
            .ok_or(Error::InvalidInput("database path must be UTF-8"))?
            .to_owned();
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        conn.execute("VACUUM INTO ?1", [partial_str])?;
        drop(conn);
        std::fs::File::open(&partial)?.sync_all()?;
        std::fs::rename(&partial, &dest)?;
        if let Some(dir) = dest.parent()
            && let Ok(dir) = std::fs::File::open(dir)
        {
            // A directory handle syncs on Unix; elsewhere it is best effort.
            let _ = dir.sync_all();
        }
        let all = snapshots(path);
        for (_, old) in all.iter().take(all.len().saturating_sub(SNAPSHOTS_KEPT)) {
            let _ = std::fs::remove_file(old);
        }
        snapshot = Some(dest);
    }
    let store = Store::open_owned(path, durability, None, owner, migrations)?;
    Ok((store, snapshot))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerVersion {
    pub name: String,
    pub protocol: u16,
    pub software: Option<String>,
    pub last_seen_ms: Option<i64>,
    pub refused: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preflight {
    pub inspection: Inspection,
    pub free_bytes: Option<u64>,
    pub needed_bytes: u64,
    pub sealed_values: bool,
    pub key_present: bool,
    pub workers: Vec<WorkerVersion>,
    pub blocking: Vec<String>,
    /// Where the upgrade will keep its copy of the database before it migrates: the way back. Absent when it has nothing
    /// to migrate.
    pub copy: Option<PathBuf>,
}

pub fn preflight(data_dir: &Path) -> Result<Preflight> {
    use sentinel_protocol::negotiate::{SUPPORTED_MAX, SUPPORTED_MIN};
    let path = data_dir.join(crate::METADATA_FILE);
    let inspection = inspect(&path)?;
    let free_bytes = crate::space::free_bytes(data_dir).ok();
    let needed_bytes = inspection.bytes.saturating_mul(2);
    let mut sealed_values = false;
    let mut workers = Vec::new();
    if !inspection.fresh {
        let conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        sealed_values = crate::reseal::sealed_rows_exist(&conn).unwrap_or(false);
        let mut stmt = conn.prepare(
            "SELECT name, protocol, software, last_seen_ms FROM workers WHERE revoked_ms IS NULL ORDER BY name",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<i64>>(3)?,
            ))
        })?;
        for row in rows {
            let (name, protocol, software, last_seen_ms) = row?;
            let protocol = u16::try_from(protocol).unwrap_or(0);
            workers.push(WorkerVersion {
                name,
                protocol,
                software,
                last_seen_ms,
                refused: !(SUPPORTED_MIN.0..=SUPPORTED_MAX.0).contains(&protocol),
            });
        }
    }
    let copy = inspection
        .upgrades()
        .then(|| snapshot_path(&path, inspection.database));
    let key_present = data_dir.join(crate::MASTER_KEY_FILE).is_file();
    let mut blocking = Vec::new();
    if inspection.newer() {
        blocking.push(
            Error::SchemaNewer {
                database: inspection.database,
                binary: inspection.binary,
            }
            .to_string(),
        );
    }
    if differs(&path, &inspection, schema::MIGRATIONS)? {
        blocking.push(
            Error::SchemaDiffers {
                database: inspection.database,
            }
            .to_string(),
        );
    }
    if inspection.integrity != "ok" {
        blocking.push(format!(
            "the database fails its integrity check: {}",
            inspection.integrity
        ));
    }
    if inspection.upgrades() && free_bytes.is_some_and(|free| free < needed_bytes) {
        blocking.push(format!(
            "{needed_bytes} bytes free are needed for the pre-migration copy and the migration; {} are",
            free_bytes.unwrap_or(0)
        ));
    }
    if sealed_values && !key_present {
        blocking
            .push("sealed values exist but master.key is missing from the data directory".into());
    }
    Ok(Preflight {
        inspection,
        free_bytes,
        needed_bytes,
        sealed_values,
        key_present,
        workers,
        blocking,
        copy,
    })
}

#[cfg(test)]
mod filled;

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    /// Opening a store reads its settings and watches its tables, so every invented schema begins with the real one.
    const FIRST: &str = concat!(
        include_str!("migrations/001_baseline.sql"),
        "CREATE TABLE kept(id INTEGER PRIMARY KEY) STRICT;"
    );
    const SECOND: &str = "ALTER TABLE kept ADD COLUMN note TEXT;";

    /// A data directory a release with `migrations` ran on, holding one row.
    fn ran(dir: &Path, migrations: &[&str]) -> PathBuf {
        let path = dir.join(crate::METADATA_FILE);
        let (store, snapshot) = open_with(&path, Durability::Normal, migrations).unwrap();
        assert_eq!(snapshot, None, "nothing is copied for a new database");
        store
            .writer()
            .write(|tx| Ok(tx.execute("INSERT INTO kept(id) VALUES (7)", [])?))
            .unwrap();
        path
    }

    fn rows(path: &Path) -> i64 {
        Connection::open(path)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM kept WHERE id = 7", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn an_upgrade_keeps_a_copy_of_the_database_from_before_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = ran(dir.path(), &[FIRST]);
        let (store, snapshot) = open_with(&path, Durability::Normal, &[FIRST, SECOND]).unwrap();
        drop(store);
        let copy = snapshot.expect("an upgrade keeps a copy");
        assert_eq!(copy, snapshot_path(&path, 1));
        assert_eq!(inspect_as(&path, 2).unwrap().database, 2);
        assert_eq!((rows(&path), rows(&copy)), (1, 1));

        // The way back: the copy in the database's place, and the release that made it.
        assert_eq!(inspect_as(&copy, 1).unwrap().database, 1);
        std::fs::copy(&copy, &path).unwrap();
        let (_, again) = open_with(&path, Durability::Normal, &[FIRST]).unwrap();
        assert_eq!(again, None);

        // Opening without a pending migration copies nothing.
        assert_eq!(snapshots(&path).len(), 1);
    }

    #[test]
    fn only_the_newest_copies_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let mut release = vec![FIRST];
        let path = ran(dir.path(), &release);
        for _ in 0..SNAPSHOTS_KEPT + 1 {
            release.push("CREATE TABLE IF NOT EXISTS later(id INTEGER) STRICT;");
            open_with(&path, Durability::Normal, &release).unwrap();
        }
        let kept: Vec<u32> = snapshots(&path).into_iter().map(|(v, _)| v).collect();
        assert_eq!(kept, [2, 3]);
    }

    #[test]
    fn a_database_another_process_owns_is_neither_copied_nor_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let path = ran(dir.path(), &[FIRST]);
        let owner = Store::own(&path).unwrap();
        let refused = open_with(&path, Durability::Normal, &[FIRST, SECOND]);
        assert_matches!(refused.err(), Some(Error::AlreadyOwned));
        drop(owner);
        assert!(snapshots(&path).is_empty());
        assert_eq!(inspect_as(&path, 2).unwrap().database, 1);
    }

    #[test]
    fn a_copy_that_fails_migrates_nothing_and_leaves_the_earlier_copy() {
        let dir = tempfile::tempdir().unwrap();
        let path = ran(dir.path(), &[FIRST]);
        let earlier = snapshot_path(&path, 1);
        std::fs::write(&earlier, b"earlier").unwrap();
        // A directory where the unfinished copy goes: it can neither be removed as a file nor written.
        let mut partial = earlier.clone().into_os_string();
        partial.push(".partial");
        std::fs::create_dir(&partial).unwrap();
        assert!(open_with(&path, Durability::Normal, &[FIRST, SECOND]).is_err());
        assert_eq!(std::fs::read(&earlier).unwrap(), b"earlier");
        assert_eq!(inspect_as(&path, 2).unwrap().database, 1);
    }

    #[test]
    fn an_upgrade_that_fails_at_a_later_migration_leaves_the_database_to_the_previous_release() {
        let dir = tempfile::tempdir().unwrap();
        let path = ran(dir.path(), &[FIRST]);
        let broken = "CREATE TABLE half(id INTEGER) STRICT; INSERT INTO missing VALUES (1);";
        // systemd starts a service that failed again.
        for _ in 0..2 {
            let failed = open_with(&path, Durability::Normal, &[FIRST, SECOND, broken]).err();
            assert_matches!(
                failed,
                Some(Error::MigrationFailed {
                    from: 1,
                    migration: 3,
                    ..
                })
            );
            let kept: Vec<u32> = snapshots(&path).into_iter().map(|(v, _)| v).collect();
            assert_eq!(kept, [1]);
        }
        open_with(&path, Durability::Normal, &[FIRST]).unwrap();
        assert_eq!(rows(&path), 1);
        // The fixed release carries on from there.
        open_with(&path, Durability::Normal, &[FIRST, SECOND, SECOND_FIXED]).unwrap();
        assert_eq!(inspect_as(&path, 3).unwrap().database, 3);
    }

    const SECOND_FIXED: &str = "CREATE TABLE half(id INTEGER) STRICT;";

    #[test]
    fn a_database_a_newer_release_migrated_is_refused_and_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = ran(dir.path(), &[FIRST, SECOND]);
        let before = std::fs::read(&path).unwrap();
        assert_matches!(
            open_with(&path, Durability::Normal, &[FIRST]).err(),
            Some(Error::SchemaNewer {
                database: 2,
                binary: 1
            })
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(snapshots(&path).is_empty());
    }

    #[test]
    fn a_database_of_a_build_with_another_baseline_is_refused_and_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = ran(dir.path(), &[FIRST]);
        let edited = format!("{FIRST} CREATE TABLE added(id INTEGER) STRICT;");
        let before = std::fs::read(&path).unwrap();
        for release in [&[&*edited] as &[&str], &[&*edited, SECOND]] {
            assert_matches!(
                open_with(&path, Durability::Normal, release).err(),
                Some(Error::SchemaDiffers { database: 1 })
            );
        }
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(snapshots(&path).is_empty());
        open_with(&path, Durability::Normal, &[FIRST, SECOND]).unwrap();
        assert_eq!(rows(&path), 1);

        // The check before an upgrade says it too.
        let real = tempfile::tempdir().unwrap();
        let path = real.path().join(crate::METADATA_FILE);
        open_upgrading(&path, Durability::Normal).unwrap();
        assert_eq!(preflight(real.path()).unwrap().blocking, [""; 0]);
        Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE added(id INTEGER) STRICT;")
            .unwrap();
        let started = std::time::Instant::now();
        let report = preflight(real.path()).unwrap();
        println!("preflight {:?}", started.elapsed());
        assert!(report.blocking[0].contains("development build"));
    }

    #[test]
    fn a_database_no_release_made_is_refused_and_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(crate::METADATA_FILE);
        Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY);")
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        let Err(refused) = open_upgrading(&path, Durability::Normal) else {
            panic!("a foreign database must be refused");
        };
        assert_matches!(refused, Error::SchemaForeign);
        assert!(refused.to_string().contains("empty data directory"));
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn the_preflight_reports_room_workers_and_the_key_without_changing_anything() {
        let dir = tempfile::tempdir().unwrap();
        let fresh = preflight(dir.path()).unwrap();
        assert!(fresh.inspection.fresh && fresh.blocking.is_empty());
        assert_eq!(fresh.inspection.pending(), 1..=schema::LATEST);
        assert_eq!(fresh.copy, None);

        let path = dir.path().join(crate::METADATA_FILE);
        drop(open_upgrading(&path, Durability::Normal).unwrap());
        let before = std::fs::read(&path).unwrap();
        let report = preflight(dir.path()).unwrap();
        assert!(report.inspection.pending().is_empty());
        assert_eq!(report.inspection.integrity, "ok");
        assert_eq!((report.copy, report.sealed_values), (None, false));
        assert!(report.blocking.is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}
