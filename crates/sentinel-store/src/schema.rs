//! The schema of the metadata database and its forward migrations.
//!
//! A database carries its schema number in `PRAGMA user_version` and Sentinel's mark in `PRAGMA application_id`. Both
//! are part of the database, so a copy keeps them, and both change in the transaction that changes the schema.

use rusqlite::Connection;

use crate::{Error, Result};

/// Entry `n` brings a database from schema `n` to schema `n + 1`, in one transaction. A change
/// is appended here: databases have been made with what is there, so no entry ever changes.
pub const MIGRATIONS: &[&str] = &[
    include_str!("migrations/001_baseline.sql"),
    include_str!("migrations/002_approvals.sql"),
    include_str!("migrations/003_pushed_pipelines.sql"),
    include_str!("migrations/004_check_pulls.sql"),
    include_str!("migrations/005_storage_cleanups.sql"),
    include_str!("migrations/006_disk_forecast.sql"),
    include_str!("migrations/007_retention_changes.sql"),
    include_str!("migrations/008_github_commits.sql"),
    include_str!("migrations/009_held_indexes.sql"),
    include_str!("migrations/010_repository_bound.sql"),
    include_str!("migrations/011_windows_key.sql"),
    include_str!("migrations/012_windows_images.sql"),
    include_str!("migrations/013_actions_imports.sql"),
    include_str!("migrations/014_updates.sql"),
];

pub const LATEST: u32 = MIGRATIONS.len() as u32;

/// "SNTL": tells a database of ours from any other file, and from what development builds wrote before the baseline.
pub const APPLICATION_ID: i32 = 0x534E_544C;

/// The schema number of a database, 0 for one that holds nothing yet.
pub fn version(conn: &Connection) -> Result<u32> {
    let mark: i32 = conn.query_row("PRAGMA application_id", [], |r| r.get(0))?;
    if mark == APPLICATION_ID {
        return Ok(conn.query_row("PRAGMA user_version", [], |r| r.get(0))?);
    }
    let holds_something: bool =
        conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema)", [], |r| {
            r.get(0)
        })?;
    if holds_something {
        return Err(Error::SchemaForeign);
    }
    Ok(0)
}

/// Whether a database at schema `version` holds what these migrations make of an empty one. A database of a
/// development build may carry the number of a migration that changed afterwards, and a build that trusts the number would
/// fail in the middle of its work.
pub(crate) fn is_ours(conn: &Connection, version: u32, migrations: &[&str]) -> Result<bool> {
    let ours = Connection::open_in_memory()?;
    crate::register_functions(&ours)?;
    for sql in migrations.iter().take(version as usize) {
        ours.execute_batch(sql)?;
    }
    Ok(objects(conn)? == objects(&ours)?)
}

/// Every table, index, trigger and view, without what SQLite keeps for itself.
fn objects(conn: &Connection) -> Result<Vec<(String, String)>> {
    let mut stmt = conn.prepare(
        "SELECT name, COALESCE(sql, '') FROM sqlite_schema WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The BLAKE3 hash of each entry of [`MIGRATIONS`]. Databases somewhere were made with them, so none of them changes
    /// again. To freeze a new one, add what the test prints and run the ignored test `write_a_filled_database`, which keeps
    /// a filled database of it.
    pub(crate) const FROZEN: &[&str] = &[
        "1d13af1f5c88d2164365f1e349e2a021395536852b5c7d294b68fd1133973b76",
        "f1d9fd5547683418ea98379de360bce45ff65bc025228ef2c6684f84804b5d3f",
        "b714d60bd2c3bfc7c049f0a846745e2a7ba679192d83eb2698f5fdeed3902585",
        "b2dd18244b354c7986748646b5cfc817d42ceda15fcbcd5d52f2d76804c74993",
        "f9a6b83403b6959085170ca20c20dda7fe6dc84b1118a27ecc95d733889ca84f",
        "69f65394a6fc7c9957cb0a2a08b1b8199948b0332ad4958d8abe5e6967ca677d",
        "f9f704edf77e55fb335efea87f8f8c4538e99c758a36f1945156a8a41378c0ca",
        "83dfe4fd1a2569a8de8fd3c4c99302a1956274cc541f350278fc790202f19931",
        "e44d4b6054080c33b38969d6d0a3193c5ff15e93c4173667bf6c8656e1c202d6",
        "36bdb2d070e9dbe7ca42dce714fd6da0c44c868a9ce512de8345b566a3145d92",
        "14db240b0d700489e4a68bb27549de357d49dd616bd53a6904085a257577932b",
        "4151a3f9057ff6c3e254a060f8f0b018eb0c984d52bbf5216db16d61d184bef6",
        "77a0208c6dd3fc8b16c2735d6b713967d383cd570031421c18bc180d2fed7f11",
        "5e6c109ae42faa8567bcd61fbc48a4f13887638b02e6728e050fd17bb3437e31",
    ];

    fn hashes(migrations: &[&str]) -> Vec<String> {
        let hash = |sql: &&str| blake3::hash(sql.as_bytes()).to_hex().to_string();
        migrations.iter().map(hash).collect()
    }

    /// What is wrong with `migrations` where `frozen` holds.
    fn unfrozen(migrations: &[&str], frozen: &[&str]) -> Option<String> {
        let now = hashes(migrations);
        if now == frozen {
            return None;
        }
        let edited = now.iter().zip(frozen).position(|(now, then)| now != then);
        Some(match edited {
            Some(at) => format!(
                "migration {} is not what installed databases were made with: take the change back and append a migration",
                at + 1
            ),
            None => format!("FROZEN has to name every migration: {now:?}"),
        })
    }

    #[test]
    fn no_migration_that_made_a_database_changes() {
        if let Some(wrong) = unfrozen(MIGRATIONS, FROZEN) {
            panic!("{wrong}");
        }
        println!("{:?}", hashes(MIGRATIONS));
    }

    #[test]
    fn a_changed_a_missing_and_an_unlisted_migration_are_noticed() {
        let release = ["CREATE TABLE a(id INTEGER);", "CREATE TABLE b(id INTEGER);"];
        let known = hashes(&release);
        let frozen: Vec<&str> = known.iter().map(String::as_str).collect();
        assert_eq!(unfrozen(&release, &frozen), None);
        let edited = [release[0], "CREATE TABLE b(id INTEGER, more TEXT);"];
        assert!(unfrozen(&edited, &frozen).unwrap().contains("migration 2"));
        assert!(unfrozen(&release[..1], &frozen).is_some());
        assert!(
            unfrozen(&release, &frozen[..1])
                .unwrap()
                .contains(&known[1])
        );
    }
}
