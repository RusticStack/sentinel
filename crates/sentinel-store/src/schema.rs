//! The schema of the metadata database and its forward migrations.
//!
//! A database carries its schema number in `PRAGMA user_version` and Sentinel's mark in `PRAGMA application_id`. Both
//! are part of the database, so a copy keeps them, and both change in the transaction that changes the schema.

use rusqlite::Connection;

use crate::{Error, Result};

/// Entry `n` brings a database from schema `n` to schema `n + 1`, in one transaction. Until the first release, a schema
/// change edits the baseline; from then on it is appended here and no released entry ever changes.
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
