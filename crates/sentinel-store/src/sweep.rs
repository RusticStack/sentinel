//! Periodic passes over many rows, where one bad row must not cost the others their turn.
//!
//! A pass that failed as a whole would meet the same row first on its next round and never serve the rows behind it. Each row
//! is therefore handled on its own: a row that cannot be handled is undone, counted and reported, and the pass goes on. A
//! fault of the database itself is not a row's: it ends the pass, because SQLite may already have rolled the transaction back.

use rusqlite::{Rows, Transaction};

use crate::{Error, Result, skipped};

/// What a pass did. `error` is the first failure, so a caller can report one reason beside the count.
#[derive(Debug, Default)]
pub struct Swept {
    pub done: usize,
    pub failed: usize,
    pub error: Option<Error>,
}

impl Swept {
    fn fail(&mut self, error: Error) {
        self.failed += 1;
        self.error.get_or_insert(error);
    }

    pub(crate) fn merge(&mut self, other: Swept) {
        self.done += other.done;
        self.failed += other.failed;
        if self.error.is_none() {
            self.error = other.error;
        }
    }

    /// Counts one row's own result, for a pass that chooses its rows as it goes.
    pub(crate) fn count<T>(&mut self, outcome: Result<T>) -> Option<T> {
        match outcome {
            Ok(value) => {
                self.done += 1;
                Some(value)
            }
            Err(e) => {
                self.fail(e);
                None
            }
        }
    }
}

/// Whether the error names the database rather than the row being handled.
fn is_database_fault(error: &Error) -> bool {
    use rusqlite::ErrorCode::{ConstraintViolation, TooBig, TypeMismatch};
    matches!(error, Error::Sqlite(rusqlite::Error::SqliteFailure(failure, _))
        if !matches!(failure.code, ConstraintViolation | TypeMismatch | TooBig))
}

/// Runs `f` in a savepoint. The inner result is the row's own: an error there has been undone and the transaction is usable.
/// The outer error is the database's, and the transaction must be abandoned.
pub(crate) fn isolated<T>(
    tx: &Transaction<'_>,
    f: impl FnOnce() -> Result<T>,
) -> Result<Result<T>> {
    tx.prepare_cached("SAVEPOINT sweep_row")?.execute([])?;
    let outcome = f();
    match &outcome {
        Ok(_) => {}
        Err(e) if is_database_fault(e) => return outcome.map(Ok),
        Err(_) => {
            tx.prepare_cached("ROLLBACK TO sweep_row")?.execute([])?;
        }
    }
    tx.prepare_cached("RELEASE sweep_row")?.execute([])?;
    Ok(outcome)
}

/// Handles every row on its own. `f` answers whether it changed anything, so a row another writer settled first is neither
/// done nor failed.
pub(crate) fn each<R>(
    tx: &Transaction<'_>,
    rows: impl IntoIterator<Item = R>,
    mut f: impl FnMut(R) -> Result<bool>,
) -> Result<Swept> {
    let mut swept = Swept::default();
    for row in rows {
        match isolated(tx, || f(row))? {
            Ok(changed) => swept.done += usize::from(changed),
            Err(e) => swept.fail(e),
        }
    }
    Ok(swept)
}

/// Decodes up to `limit` rows of `table`. A row whose content does not decode is counted in [`skipped`] and does not use up
/// the limit, so damaged rows at the head of a queue cannot starve it. The query's first column is the row's key.
pub(crate) fn decoded<T>(
    rows: Rows<'_>,
    limit: usize,
    table: &'static str,
    mut decode: impl FnMut(&rusqlite::Row<'_>) -> Result<T>,
) -> Result<Vec<T>> {
    decoded_where(rows, limit, table, |row| decode(row).map(Some))
}

/// [`decoded`] for the rows `decode` accepts: one it answers `None` for is passed over and does not use up the limit either.
pub(crate) fn decoded_where<T>(
    mut rows: Rows<'_>,
    limit: usize,
    table: &'static str,
    mut decode: impl FnMut(&rusqlite::Row<'_>) -> Result<Option<T>>,
) -> Result<Vec<T>> {
    let mut out = Vec::new();
    while out.len() < limit
        && let Some(row) = rows.next()?
    {
        match decode(row) {
            Ok(value) => out.extend(value),
            Err(e) if e.is_row_specific() => skipped::note_blob(
                table,
                row.get_ref(0)?
                    .as_bytes_or_null()
                    .ok()
                    .flatten()
                    .unwrap_or_default(),
            ),
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_damaged_and_a_refused_row_leave_the_place_to_the_rows_behind_them() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE q(k BLOB, v); INSERT INTO q VALUES (x'01', 'text'), (x'02', 2), (x'03', 3), (x'04', 4)",
        )
        .unwrap();
        let mut stmt = conn.prepare("SELECT k, v FROM q ORDER BY k").unwrap();
        let before = skipped::total();
        let taken = decoded_where(stmt.query([]).unwrap(), 1, "q", |row| {
            let value: i64 = row.get(1)?;
            Ok((value != 2).then_some(value))
        })
        .unwrap();
        assert_eq!(taken, [3]);
        assert!(skipped::total() > before);
    }
}
