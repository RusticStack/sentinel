//! What ends a job without a word from its worker: a cancel, a lease that ran out, a revoked worker, a wait too long.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{
    Actor, AttemptId, Event, Fence, JobId, JobState, RunId, TenantId, UnixMillis, WorkerId,
};

use super::{
    EXECUTION_GRACE_MS, QUEUE_TIMEOUT_MS, SWEEP_BATCH,
    attempts::{finish, free, lapse, log_ended, unacknowledged},
    leases::Leases,
    release::release_dependents,
};
use crate::{
    Error, Result, jobs,
    logs::LogStore,
    runs,
    sweep::{self, Swept},
};

/// A change shows a revocation by any process, the host-local admin command included.
pub fn revocations(conn: &Connection) -> Result<(i64, i64)> {
    Ok(conn
        .prepare_cached(
            "SELECT COALESCE(MAX(revoked_ms), 0), COUNT(*) FROM workers
             WHERE revoked_ms IS NOT NULL",
        )?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?)
}

fn worker_live(conn: &Connection, worker: WorkerId) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM workers WHERE id = ?1 AND revoked_ms IS NULL)",
        )?
        .query_row([worker.as_bytes()], |r| r.get(0))?)
}

pub fn revoked_among(conn: &Connection, workers: &[WorkerId]) -> Result<Vec<WorkerId>> {
    let mut out = Vec::new();
    for worker in workers {
        if !worker_live(conn, *worker)? {
            out.push(*worker);
        }
    }
    Ok(out)
}

pub fn reconcile_revoked(
    tx: &Transaction<'_>,
    now: UnixMillis,
    logs: Option<&LogStore>,
) -> Result<Swept> {
    let held: Vec<([u8; 16], bool)> = tx
        .prepare_cached(
            "SELECT a.id, a.acked_ms IS NOT NULL FROM workers w
             JOIN attempts a ON a.worker_id = w.id AND a.freed_ms IS NULL
             WHERE w.revoked_ms IS NOT NULL
             LIMIT ?1",
        )?
        .query_map([SWEEP_BATCH as i64], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?;
    sweep::each(tx, held, |(attempt, acked)| {
        let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Corrupt("attempt_id"))?;
        if free(tx, attempt, now)? {
            return Ok(true);
        }
        if acked {
            finish(tx, attempt, Actor::Reconciler, Event::Reconciled, now, logs)?;
        } else {
            lapse(tx, attempt, now)?;
        }
        Ok(true)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cancelled {
    Terminal,
    Requested,
    AlreadyTerminal,
}

/// A started job stays its worker's until that reports. A cancelled job cannot be rerun; only a re-request on GitHub
/// clears the flag.
pub fn cancel(
    tx: &Transaction<'_>,
    tenant: TenantId,
    job: JobId,
    now: UnixMillis,
) -> Result<Cancelled> {
    let outcome = cancel_one(tx, tenant, job, now)?;
    if outcome == Cancelled::Terminal {
        let run = run_of(tx, tenant, job)?;
        release_dependents(tx, tenant, run, now)?;
    }
    Ok(outcome)
}

fn cancel_one(
    tx: &Transaction<'_>,
    tenant: TenantId,
    job: JobId,
    now: UnixMillis,
) -> Result<Cancelled> {
    let row = jobs::get_job(tx, tenant, job)?;
    if row.state.is_terminal() {
        return Ok(Cancelled::AlreadyTerminal);
    }
    let unstarted = jobs::request_cancel(tx, tenant, job)?;
    if unstarted {
        jobs::transition(
            tx,
            tenant,
            job,
            Actor::Controller,
            Event::CancelBeforeStart,
            now,
        )?;
        Ok(Cancelled::Terminal)
    } else {
        Ok(Cancelled::Requested)
    }
}

pub fn cancel_run(
    tx: &Transaction<'_>,
    tenant: TenantId,
    run: RunId,
    now: UnixMillis,
) -> Result<usize> {
    let mut count = 0;
    tx.prepare_cached("UPDATE runs SET cancel_requested = 1 WHERE id = ?1 AND tenant_id = ?2")?
        .execute(params![run.as_bytes(), tenant.as_bytes()])?;
    for (job, state) in runs::run_jobs(tx, tenant, run)? {
        if !state.is_terminal() && cancel_one(tx, tenant, job, now)? != Cancelled::AlreadyTerminal {
            count += 1;
        }
    }
    release_dependents(tx, tenant, run, now)?;
    Ok(count)
}

/// Asked on every heartbeat until the worker reports, so a push or an answer that got lost changes nothing.
pub fn cancel_requested(
    conn: &Connection,
    worker: WorkerId,
    held: &[AttemptId],
) -> Result<Vec<AttemptId>> {
    let mut stmt = conn.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM attempts a JOIN jobs j ON j.id = a.job_id
         WHERE a.id = ?1 AND a.worker_id = ?2 AND a.released_ms IS NULL AND j.cancel_requested = 1)",
    )?;
    let mut out = Vec::new();
    for attempt in held {
        let wanted: bool =
            stmt.query_row(params![attempt.as_bytes(), worker.as_bytes()], |r| r.get(0))?;
        if wanted {
            out.push(*attempt);
        }
    }
    Ok(out)
}

/// Every attempt `worker` still holds whose job has cancellation desired, for a pushed cancel; reads the
/// partial `attempts_held_by_worker` index, so the cost is the worker's live attempts, not the table.
pub fn cancel_pending(conn: &Connection, worker: WorkerId) -> Result<Vec<AttemptId>> {
    let mut stmt = conn.prepare_cached(
        "SELECT a.id FROM attempts a JOIN jobs j ON j.id = a.job_id
         WHERE a.worker_id = ?1 AND a.freed_ms IS NULL AND a.released_ms IS NULL
           AND j.cancel_requested = 1",
    )?;
    let rows = stmt.query_map(params![worker.as_bytes()], |r| r.get::<_, [u8; 16]>(0))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(AttemptId::from_bytes(row?).map_err(|_| Error::Corrupt("attempt_id"))?);
    }
    Ok(out)
}

pub fn expired(conn: &Connection, leases: &Leases, now: UnixMillis) -> Result<Vec<AttemptId>> {
    Ok(expired_scoped(conn, leases, now)?
        .into_iter()
        .map(|(attempt, _, _)| attempt)
        .collect())
}

/// The attempts whose lease is over, and those that outlived the time limit of their job by more than the grace.
pub fn expired_scoped(
    conn: &Connection,
    leases: &Leases,
    now: UnixMillis,
) -> Result<Vec<(AttemptId, RunId, JobId)>> {
    leases.tidy(now);
    let mut stmt = conn.prepare_cached(
        "SELECT a.id, j.run_id, j.id, a.worker_id, a.lease_until_ms,
                a.acked_ms + j.timeout_ms + ?2 < ?1
         FROM attempts a JOIN jobs j ON j.id = a.job_id
         WHERE a.freed_ms IS NULL AND a.acked_ms IS NOT NULL
         ORDER BY a.lease_until_ms",
    )?;
    let rows = stmt.query(params![now.0, EXECUTION_GRACE_MS])?;
    sweep::decoded_where(rows, SWEEP_BATCH, "attempts", |r| {
        let attempt = AttemptId::from_bytes(r.get(0)?).map_err(|_| Error::Corrupt("attempt_id"))?;
        let worker = WorkerId::from_bytes(r.get(3)?).map_err(|_| Error::Corrupt("worker_id"))?;
        if !r.get::<_, bool>(5)? && !leases.looks_over(worker, attempt, r.get(4)?, now) {
            return Ok(None);
        }
        Ok(Some((
            attempt,
            RunId::from_bytes(r.get(1)?).map_err(|_| Error::Corrupt("run_id"))?,
            JobId::from_bytes(r.get(2)?).map_err(|_| Error::Corrupt("job_id"))?,
        )))
    })
}

/// Ends the attempt. What it already did is unknown, so its job ends with it, unless the pipeline calls its steps
/// `repeatable`: then it may run again.
///
/// The lease is judged again here, for good, in the same transaction as the transition: a renewal since the sweep
/// looked wins, and one after this finds the lease over.
pub fn expire(
    tx: &Transaction<'_>,
    leases: &Leases,
    attempt: AttemptId,
    now: UnixMillis,
    logs: Option<&LogStore>,
) -> Result<JobState> {
    if !lease_over(tx, leases, attempt, now)? {
        return Err(Error::Conflict);
    }
    finish(
        tx,
        attempt,
        Actor::Controller,
        Event::LeaseExpired,
        now,
        logs,
    )
}

fn lease_over(
    tx: &Transaction<'_>,
    leases: &Leases,
    attempt: AttemptId,
    now: UnixMillis,
) -> Result<bool> {
    let held: Option<([u8; 16], i64, bool)> = tx
        .prepare_cached(
            "SELECT a.worker_id, a.lease_until_ms, a.acked_ms + j.timeout_ms + ?3 < ?2
             FROM attempts a JOIN jobs j ON j.id = a.job_id
             WHERE a.id = ?1 AND a.freed_ms IS NULL AND a.acked_ms IS NOT NULL",
        )?
        .query_row(
            params![attempt.as_bytes(), now.0, EXECUTION_GRACE_MS],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((worker, stored, overrun)) = held else {
        return Ok(false);
    };
    let worker = WorkerId::from_bytes(worker).map_err(|_| Error::Corrupt("worker_id"))?;
    Ok(leases.over(worker, attempt, stored, now) || overrun)
}

pub fn expire_batch(
    tx: &Transaction<'_>,
    leases: &Leases,
    due: &[(AttemptId, bool)],
    now: UnixMillis,
) -> Result<Swept> {
    sweep::each(tx, due, |&(attempt, ended)| {
        // `due` was read before this transaction: an attempt renewed or finished since is no longer this pass's.
        if !lease_over(tx, leases, attempt, now)? {
            return Ok(false);
        }
        if free(tx, attempt, now)? {
            return Ok(true);
        }
        finish(
            tx,
            attempt,
            Actor::Controller,
            Event::LeaseExpired,
            now,
            None,
        )?;
        if ended {
            log_ended(tx, attempt)?;
        }
        Ok(true)
    })
}

pub fn lapse_due(
    tx: &Transaction<'_>,
    now: UnixMillis,
    deferred: impl Fn(AttemptId) -> bool,
) -> Result<Swept> {
    let due = unacknowledged(tx, now)?;
    sweep::each(tx, due.into_iter().filter(|a| !deferred(*a)), |attempt| {
        lapse(tx, attempt, now).map(|()| true)
    })
}

/// A restarted worker gives up what its previous process held. An acknowledged attempt may have run, so its job ends
/// as in [`expire`]. Any other goes back to the queue.
pub fn abandon(
    tx: &Transaction<'_>,
    worker: WorkerId,
    attempt: AttemptId,
    fence: Fence,
    now: UnixMillis,
    logs: Option<&LogStore>,
) -> Result<JobState> {
    let held: bool = tx
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM attempts WHERE id = ?1 AND worker_id = ?2 AND fence = ?3
                           AND freed_ms IS NULL)",
        )?
        .query_row(
            params![attempt.as_bytes(), worker.as_bytes(), fence.0 as i64],
            |r| r.get(0),
        )?;
    if !held {
        return Err(Error::NotFound);
    }
    if free(tx, attempt, now)? {
        let (tenant, job) = job_of(tx, attempt)?;
        return Ok(jobs::get_job(tx, tenant, job)?.state);
    }
    let acked: bool = tx
        .prepare_cached("SELECT acked_ms IS NOT NULL FROM attempts WHERE id = ?1")?
        .query_row([attempt.as_bytes()], |r| r.get(0))?;
    if !acked {
        let (tenant, job) = job_of(tx, attempt)?;
        lapse(tx, attempt, now)?;
        return Ok(jobs::get_job(tx, tenant, job)?.state);
    }
    finish(tx, attempt, Actor::Reconciler, Event::Reconciled, now, logs)
}

fn job_of(conn: &Connection, attempt: AttemptId) -> Result<(TenantId, JobId)> {
    let (tenant, job) = conn
        .prepare_cached("SELECT tenant_id, job_id FROM attempts WHERE id = ?1")?
        .query_row([attempt.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok((
        TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?,
        JobId::from_bytes(job).map_err(|_| Error::Corrupt("job_id"))?,
    ))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reconciled {
    pub expired: usize,
    pub lapsed: usize,
    pub orphaned: usize,
    /// Attempts left held because settling them failed, and the kind of the first failure; the running
    /// controller's own passes meet them again.
    pub failed: usize,
    pub error: Option<&'static str>,
}

/// Settles what time alone decided while no controller ran. It has to run before any worker can connect. An attempt
/// whose lease still holds is left alone: its worker may come back and go on. In a controller that is every one that did
/// not outlive its job's time limit ([`Leases::suspend`]).
pub fn reconcile_startup(
    tx: &Transaction<'_>,
    leases: &Leases,
    now: UnixMillis,
    logs: Option<&LogStore>,
) -> Result<Reconciled> {
    let mut total = sweep::each(tx, expired(tx, leases, now)?, |attempt| {
        expire(tx, leases, attempt, now, logs).map(|_| true)
    })?;
    let expired = total.done;
    total.merge(lapse_due(tx, now, |_| false)?);
    let lapsed = total.done - expired;
    total.merge(reconcile_revoked(tx, now, logs)?);
    Ok(Reconciled {
        expired,
        lapsed,
        orphaned: total.done - expired - lapsed,
        failed: total.failed,
        error: total.error.as_ref().map(Error::kind),
    })
}

pub(super) const QUEUED_TOO_LONG_SQL: &str =
    "SELECT tenant_id, id FROM jobs WHERE state_code = 1 AND queued_ms <= ?1
     ORDER BY queued_ms LIMIT ?2";

/// Whether [`sweep_queue_timeouts`] would find anything, so that a pass over nothing does not write.
pub fn any_queued_too_long(conn: &Connection, now: UnixMillis) -> Result<bool> {
    let cutoff = now.0.saturating_sub(QUEUE_TIMEOUT_MS);
    Ok(conn
        .prepare_cached(QUEUED_TOO_LONG_SQL)?
        .exists([cutoff, 1])?)
}

pub fn sweep_queue_timeouts(tx: &Transaction<'_>, now: UnixMillis) -> Result<Swept> {
    let cutoff = now.0.saturating_sub(QUEUE_TIMEOUT_MS);
    let rows: Vec<([u8; 16], [u8; 16])> = tx
        .prepare_cached(QUEUED_TOO_LONG_SQL)?
        .query_map([cutoff, SWEEP_BATCH as i64], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?;
    sweep::each(tx, rows, |(tenant, job)| {
        let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?;
        let job = JobId::from_bytes(job).map_err(|_| Error::Corrupt("job_id"))?;
        jobs::transition(
            tx,
            tenant,
            job,
            Actor::Controller,
            Event::QueueTimedOut,
            now,
        )?;
        release_after(tx, tenant, job, now)?;
        Ok(true)
    })
}

/// Releases a job's run once the job itself has ended, for the sweeps that end a waiting job directly.
pub fn release_after(
    tx: &Transaction<'_>,
    tenant: TenantId,
    job: JobId,
    now: UnixMillis,
) -> Result<()> {
    let run = run_of(tx, tenant, job)?;
    release_dependents(tx, tenant, run, now).map(|_| ())
}

pub(crate) fn run_of(conn: &Connection, tenant: TenantId, job: JobId) -> Result<RunId> {
    let run: [u8; 16] = conn
        .prepare_cached("SELECT run_id FROM jobs WHERE id = ?1 AND tenant_id = ?2")?
        .query_row(params![job.as_bytes(), tenant.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::NotFound)?;
    RunId::from_bytes(run).map_err(|_| Error::Corrupt("run_id"))
}
