//! Decide and mutate in one write transaction: the single writer serialises duplicate
//! requests, so the second one sees the first one's record and cannot execute twice.
use rusqlite::{OptionalExtension, Transaction, params};
use sentinel_core::{RunId, TenantId, UnixMillis};
use sentinel_protocol::idempotency::{Decision, Fingerprint, IdempotencyKey, Stored, decide};

use crate::{Error, Result};

#[derive(Clone, Copy, Debug)]
pub struct Scope<'a> {
    pub tenant: TenantId,
    pub principal: &'a str,
    pub route: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recall {
    New,
    Replay(RunId),
    Mismatch,
}

/// What the key was used for before, if it was. A `New` key is spent by [`record`] in the same transaction.
pub fn recall(
    tx: &Transaction<'_>,
    scope: Scope<'_>,
    key: IdempotencyKey,
    fingerprint: Fingerprint,
    now: UnixMillis,
) -> Result<Recall> {
    let stored: Option<([u8; 16], i64, [u8; 16])> = tx
        .prepare_cached(
            "SELECT fingerprint, created_ms, run_id FROM idempotency_keys
             WHERE tenant_id = ?1 AND principal = ?2 AND route = ?3 AND key = ?4",
        )?
        .query_row(
            params![
                scope.tenant.as_bytes(),
                scope.principal,
                scope.route,
                key.as_str()
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((bytes, created, run)) = stored else {
        return Ok(Recall::New);
    };
    let record = Stored {
        fingerprint: Fingerprint(u128::from_le_bytes(bytes)),
        stored_at_ms: created,
    };
    Ok(match decide(Some(record), fingerprint, now.0) {
        Decision::Execute => Recall::New,
        Decision::Mismatch => Recall::Mismatch,
        Decision::Replay => {
            Recall::Replay(RunId::from_bytes(run).map_err(|_| Error::Corrupt("run_id"))?)
        }
    })
}

/// Names the run a key created. It shares the transaction of the mutation, so both commit or neither does.
pub fn record(
    tx: &Transaction<'_>,
    scope: Scope<'_>,
    key: IdempotencyKey,
    fingerprint: Fingerprint,
    run: RunId,
    now: UnixMillis,
) -> Result<()> {
    // Only a key past its lifetime is taken over: `recall` answers every other one.
    tx.prepare_cached(
        "INSERT INTO idempotency_keys(tenant_id, principal, route, key, fingerprint, created_ms, run_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(tenant_id, principal, route, key) DO UPDATE SET
           fingerprint = excluded.fingerprint, created_ms = excluded.created_ms, run_id = excluded.run_id",
    )?
    .execute(params![
        scope.tenant.as_bytes(),
        scope.principal,
        scope.route,
        key.as_str(),
        fingerprint.0.to_le_bytes(),
        now.0,
        run.as_bytes()
    ])?;
    Ok(())
}

// Materialized, here and in every purge of a table with a composite key: SQLite otherwise reads the whole table and
// tests each row against the list.
pub(crate) const PURGE_SQL: &str = "WITH due AS MATERIALIZED (
        SELECT tenant_id, principal, route, key FROM idempotency_keys
        WHERE created_ms < ?1 ORDER BY created_ms LIMIT ?2)
    DELETE FROM idempotency_keys WHERE (tenant_id, principal, route, key) IN (SELECT * FROM due)";

pub fn purge_expired(store: &crate::Store, now: UnixMillis, limit: u32) -> Result<usize> {
    let cutoff = now.0 - sentinel_protocol::idempotency::IDEMPOTENCY_TTL_MS;
    store.writer().write(move |tx| {
        Ok(tx
            .prepare_cached(PURGE_SQL)?
            .execute(params![cutoff, limit])?)
    })
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    #[test]
    fn a_purge_reads_what_it_removes_and_not_its_table() {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrate(&mut conn).unwrap();
        for sql in [
            super::PURGE_SQL,
            crate::secrets::PURGE_IDEMPOTENCY_SQL,
            crate::schedule::PURGE_SETTLED_SQL,
            crate::outcomes::EVICT_SQL,
            crate::outcomes::EXPIRE_SQL,
            crate::github_members::UNPARK_SQL,
        ] {
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let mut rows = stmt.raw_query();
            let mut plan = Vec::new();
            while let Some(row) = rows.next().unwrap() {
                plan.push(row.get::<_, String>(3).unwrap());
            }
            for step in &plan {
                assert!(
                    step.starts_with("SEARCH ") || !step.contains("SCAN ") || step == "SCAN due",
                    "{sql}\n{plan:?}"
                );
                assert!(!step.contains("TEMP B-TREE"), "{sql}\n{plan:?}");
            }
        }
    }
}
