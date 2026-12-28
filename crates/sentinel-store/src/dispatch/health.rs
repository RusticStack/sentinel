//! Whether a worker loses jobs that others run.
//!
//! That a job was lost says little about its worker: the image may not exist, or the network of everybody may be down.
//! It becomes a fault of the worker once the same job starts its steps on another one. [`FAULTS`] of those without a job
//! of its own that started in between, and the worker is held off: it gets nothing for a while, then one job at a time
//! until the steps of one start.
//!
//! An organization can bring such a fault about, with a registry of its own that answers one worker and not the other.
//! On a worker that is not its own it therefore counts only once until another organization has met one there too.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{AttemptId, JobId, TenantId, UnixMillis, WorkerId};

use crate::Result;

/// How many jobs in a row a worker loses to others before it is held off.
pub const FAULTS: i64 = 3;

/// How long a worker is held off at first; each further fault doubles it, up to [`MAX_HOLD_MS`].
pub const HOLD_MS: i64 = 60_000;
pub const MAX_HOLD_MS: i64 = 600_000;

/// Whether the worker gets no job now. After its time is over it gets one, and the next only when that has ended.
pub(super) fn refuses(
    conn: &Connection,
    worker: WorkerId,
    held_off: Option<UnixMillis>,
    now: UnixMillis,
) -> Result<bool> {
    let Some(until) = held_off else {
        return Ok(false);
    };
    if now < until {
        return Ok(true);
    }
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM attempts WHERE worker_id = ?1 AND freed_ms IS NULL)",
        )?
        .query_row([worker.as_bytes()], |r| r.get(0))?)
}

/// A job that is going to run again was lost. A worker already held off waits again before it gets the next one;
/// otherwise it would go through the queue while the first still looks for another worker.
pub(super) fn lost(tx: &Transaction<'_>, attempt: AttemptId, now: UnixMillis) -> Result<()> {
    tx.prepare_cached(
        "UPDATE workers SET held_off_until_ms = MAX(held_off_until_ms, ?2)
         WHERE id = (SELECT worker_id FROM attempts WHERE id = ?1) AND held_off_until_ms IS NOT NULL",
    )?
    .execute(params![attempt.as_bytes(), now.0.saturating_add(HOLD_MS)])?;
    Ok(())
}

/// The steps of a job started: its worker is sound, and those that lost the job before have a fault.
pub(super) fn started(
    tx: &Transaction<'_>,
    tenant: TenantId,
    job: JobId,
    attempt: AttemptId,
    now: UnixMillis,
) -> Result<()> {
    let (worker, reruns): ([u8; 16], i64) = tx
        .prepare_cached(
            "SELECT a.worker_id, j.lost_reruns FROM attempts a JOIN jobs j ON j.id = a.job_id
             WHERE a.id = ?1",
        )?
        .query_row([attempt.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))?;
    tx.prepare_cached(
        "UPDATE workers SET faults = 0, fault_ms = NULL, fault_tenant = NULL, held_off_until_ms = NULL
         WHERE id = ?1 AND faults > 0",
    )?
    .execute([worker])?;
    if reruns == 0 {
        return Ok(());
    }
    let losers: Vec<([u8; 16], i64, i64)> = tx
        .prepare_cached(
            "SELECT worker_id, MIN(offered_ms), MAX(released_ms)
             FROM (SELECT worker_id, offered_ms, released_ms FROM attempts
                   WHERE job_id = ?1 AND failure_class IS NOT NULL ORDER BY fence DESC LIMIT ?2)
             WHERE worker_id <> ?3 GROUP BY worker_id",
        )?
        .query_map(params![job.as_bytes(), reruns, worker], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<std::result::Result<_, _>>()?;
    for (loser, offered, released) in losers {
        // What was lost together, in one restart say, is one fault.
        let faults: Option<i64> = tx
            .prepare_cached(
                "UPDATE workers SET faults = faults + 1, fault_ms = ?3, fault_tenant = ?4
                 WHERE id = ?1 AND revoked_ms IS NULL AND (fault_ms IS NULL OR fault_ms <= ?2)
                   AND (fault_tenant IS NOT ?4
                        OR EXISTS(SELECT 1 FROM pools p
                                  WHERE p.id = workers.pool_id AND p.owner_tenant_id = ?4))
                 RETURNING faults",
            )?
            .query_row(params![loser, offered, released, tenant.as_bytes()], |r| {
                r.get(0)
            })
            .optional()?;
        if let Some(more) = faults.map(|faults| faults - FAULTS)
            && more >= 0
        {
            let hold = HOLD_MS.saturating_mul(1 << more.min(16)).min(MAX_HOLD_MS);
            tx.prepare_cached("UPDATE workers SET held_off_until_ms = ?2 WHERE id = ?1")?
                .execute(params![loser, now.0.saturating_add(hold)])?;
        }
    }
    Ok(())
}
