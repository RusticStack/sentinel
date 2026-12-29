//! The schema of the metadata database and its forward migrations.
//!
//! A database carries its schema number in `PRAGMA user_version` and Sentinel's mark in `PRAGMA application_id`. Both
//! are part of the database, so a copy keeps them, and both change in the transaction that changes the schema.

use rusqlite::Connection;

use crate::{Error, Result};

/// Entry `n` brings a database from schema `n` to schema `n + 1`, in one transaction. Until the first release or the
/// first installation whose data has to stay, a schema change edits the baseline, and databases of the one before are
/// refused; from then on it is appended here and no entry ever changes.
pub const MIGRATIONS: &[&str] = &[include_str!("migrations/001_baseline.sql")];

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

/// Whether a database at schema `version` holds what these migrations make of an empty one. Before the first release the
/// baseline changes without a new number, and a build that trusts the number would fail in the middle of its work.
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
