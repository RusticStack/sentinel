//! An attempt from its offer to its result, as its worker reports it.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{
    Actor, AttemptId, Event, FailureClass, Fence, JobId, JobState, RunId, TenantId, UnixMillis,
    WorkerId,
};
use sentinel_pipeline::schema::ArtifactWhen;
use sentinel_protocol::summary::{AttemptSummary, MAX_SUMMARY_BYTES, Settlement};

use super::{
    EXECUTION_GRACE_MS, OFFER_ACK_MS, SWEEP_BATCH,
    endings::{release_after, run_of},
    health,
    leases::{note_end, note_held},
    release::{release_dependents, release_dependents_with},
};
use crate::{
    Error, Result, artifacts,
    codec::{decode_state, encode_failure, encode_state},
    jobs,
    logs::LogStore,
    runs, sweep,
};

/// Codes are ordered: the attempt_update trigger refuses any regression.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogState {
    Pending = 0,
    Incomplete = 1,
    Complete = 2,
}

impl LogState {
    fn code(self) -> i64 {
        self as i64
    }
    pub fn from_code(code: i64) -> Result<LogState> {
        match code {
            0 => Ok(LogState::Pending),
            1 => Ok(LogState::Incomplete),
            2 => Ok(LogState::Complete),
            _ => Err(Error::Corrupt("log_state")),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            LogState::Pending => "pending",
            LogState::Incomplete => "incomplete",
            LogState::Complete => "complete",
        }
    }
}

pub fn acknowledge(
    tx: &Transaction<'_>,
    worker: WorkerId,
    attempt: AttemptId,
    fence: Fence,
    now: UnixMillis,
) -> Result<UnixMillis> {
    let taken = tx.prepare_cached(
        "UPDATE attempts SET acked_ms = ?4
         WHERE id = ?1 AND worker_id = ?2 AND fence = ?3 AND acked_ms IS NULL AND released_ms IS NULL
           AND EXISTS(SELECT 1 FROM workers w WHERE w.id = ?2 AND w.revoked_ms IS NULL)",
    )?
    .execute(params![
        attempt.as_bytes(),
        worker.as_bytes(),
        fence.0 as i64,
        now.0
    ])?;
    if taken == 1 {
        note_held(tx, worker, attempt, now)?;
    }
    let held: Option<(bool, i64)> = tx
        .prepare_cached(
            "SELECT released_ms IS NULL, lease_until_ms FROM attempts
             WHERE id = ?1 AND worker_id = ?2 AND fence = ?3
               AND EXISTS(SELECT 1 FROM workers w WHERE w.id = ?2 AND w.revoked_ms IS NULL)",
        )?
        .query_row(
            params![attempt.as_bytes(), worker.as_bytes(), fence.0 as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match held {
        Some((true, until)) => Ok(UnixMillis(until)),
        Some((false, _)) => Err(Error::Conflict),
        None => Err(Error::NotFound),
    }
}

pub fn lapse(tx: &Transaction<'_>, attempt: AttemptId, now: UnixMillis) -> Result<()> {
    let row: Option<([u8; 16], [u8; 16], i64)> = tx
        .prepare_cached(
            "SELECT tenant_id, job_id, fence FROM attempts
             WHERE id = ?1 AND acked_ms IS NULL AND released_ms IS NULL",
        )?
        .query_row([attempt.as_bytes()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    let Some((tenant, job, fence)) = row else {
        return Err(Error::NotFound);
    };
    let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?;
    let job = JobId::from_bytes(job).map_err(|_| Error::Corrupt("job_id"))?;
    give_back(tx, attempt, tenant, job, Fence(fence as u64), now).map(|_| ())
}

fn give_back(
    tx: &Transaction<'_>,
    attempt: AttemptId,
    tenant: TenantId,
    job: JobId,
    fence: Fence,
    now: UnixMillis,
) -> Result<JobState> {
    let current = jobs::get_job(tx, tenant, job)?;
    let preparing = current.state == JobState::Preparing;
    if current.fence != fence || !(preparing || current.state == JobState::Leased) {
        return Err(Error::Conflict);
    }
    let mut next = jobs::transition(tx, tenant, job, Actor::Controller, Event::OfferLapsed, now)?;
    tx.prepare_cached(
        "UPDATE jobs SET leased_ms = NULL, preparing_ms = NULL WHERE id = ?1 AND tenant_id = ?2",
    )?
    .execute(params![job.as_bytes(), tenant.as_bytes()])?;
    // What preparing it said is there, and no end of that log will come.
    let log = preparing.then_some(LogState::Incomplete);
    let given_back = End {
        log,
        ..End::default()
    };
    end(tx, attempt, now, given_back)?;
    // Placement passes a cancelled job over, so in the queue it would wait until the queue timeout.
    if current.cancel_requested {
        next = jobs::transition(
            tx,
            tenant,
            job,
            Actor::Controller,
            Event::CancelBeforeStart,
            now,
        )?;
        let run = run_of(tx, tenant, job)?;
        release_dependents(tx, tenant, run, now)?;
    } else if current.approval == Some(crate::approvals::Standing::Approved)
        && crate::approvals::withdraw_outdated(tx, tenant, job)?
    {
        crate::checks::record_job(tx, tenant, job, now)?;
        // What it waits for may have ended meanwhile, and then it asks at once.
        release_after(tx, tenant, job, now)?;
        next = jobs::get_job(tx, tenant, job)?.state;
    }
    Ok(next)
}

/// The worker does not take the attempt, or gives it back before its first step. Nothing was lost, so it counts neither as
/// a rerun of the job nor against the worker, and the job may start elsewhere at once. After the first step it is refused.
pub fn decline(
    tx: &Transaction<'_>,
    worker: WorkerId,
    attempt: AttemptId,
    fence: Fence,
    now: UnixMillis,
) -> Result<JobState> {
    let row: Option<([u8; 16], [u8; 16])> = tx
        .prepare_cached(
            "SELECT a.tenant_id, a.job_id FROM attempts a JOIN workers w ON w.id = a.worker_id
             WHERE a.id = ?1 AND a.worker_id = ?2 AND a.fence = ?3 AND a.released_ms IS NULL
               AND w.revoked_ms IS NULL",
        )?
        .query_row(
            params![attempt.as_bytes(), worker.as_bytes(), fence.0 as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((tenant, job)) = row else {
        return Err(Error::NotFound);
    };
    let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?;
    let job = JobId::from_bytes(job).map_err(|_| Error::Corrupt("job_id"))?;
    give_back(tx, attempt, tenant, job, fence, now)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecGate {
    Ready,
    Unacknowledged,
    Canceled(Fence),
    NotHeld,
}

pub fn spec_gate(conn: &Connection, worker: WorkerId, attempt: AttemptId) -> Result<SpecGate> {
    let row: Option<(bool, i64, bool, i64)> = conn
        .prepare_cached(
            "SELECT a.acked_ms IS NOT NULL, a.fence, j.cancel_requested, j.state_code
             FROM attempts a JOIN jobs j ON j.id = a.job_id JOIN workers w ON w.id = a.worker_id
             WHERE a.id = ?1 AND a.worker_id = ?2 AND a.released_ms IS NULL
               AND w.revoked_ms IS NULL",
        )?
        .query_row(params![attempt.as_bytes(), worker.as_bytes()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .optional()?;
    Ok(match row {
        None => SpecGate::NotHeld,
        Some((false, _, _, _)) => SpecGate::Unacknowledged,
        Some((true, fence, true, state))
            if decode_state(state).ok_or(Error::Corrupt("state_code"))? == JobState::Leased =>
        {
            SpecGate::Canceled(Fence(fence as u64))
        }
        Some(_) => SpecGate::Ready,
    })
}

/// Whether the worker had the attempt under this fence, and it has ended.
pub fn over(conn: &Connection, worker: WorkerId, attempt: AttemptId, fence: Fence) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM attempts
                 WHERE id = ?1 AND worker_id = ?2 AND fence = ?3 AND released_ms IS NOT NULL)",
        )?
        .query_row(
            params![attempt.as_bytes(), worker.as_bytes(), fence.0 as i64],
            |r| r.get(0),
        )?)
}

pub fn unacknowledged(conn: &Connection, now: UnixMillis) -> Result<Vec<AttemptId>> {
    let before = UnixMillis(now.0.saturating_sub(OFFER_ACK_MS));
    let mut stmt = conn.prepare_cached(
        "SELECT id FROM attempts WHERE acked_ms IS NULL AND released_ms IS NULL
         AND offered_ms <= ?1 ORDER BY offered_ms",
    )?;
    let rows = stmt.query([before.0])?;
    sweep::decoded(rows, SWEEP_BATCH, "attempts", |r| {
        AttemptId::from_bytes(r.get(0)?).map_err(|_| Error::Corrupt("attempt_id"))
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    pub attempt: AttemptId,
    pub tenant: TenantId,
    pub job: JobId,
    pub fence: Fence,
    pub acknowledged: bool,
}

pub fn latest_attempt(
    conn: &Connection,
    tenant: TenantId,
    job: JobId,
) -> Result<Option<AttemptId>> {
    conn.prepare_cached(
        "SELECT id FROM attempts WHERE job_id = ?1 AND tenant_id = ?2 ORDER BY fence DESC LIMIT 1",
    )?
    .query_row(params![job.as_bytes(), tenant.as_bytes()], |r| {
        r.get::<_, [u8; 16]>(0)
    })
    .optional()?
    .map(|b| AttemptId::from_bytes(b).map_err(|_| Error::Corrupt("attempt_id")))
    .transpose()
}

pub fn held_by(conn: &Connection, worker: WorkerId) -> Result<Vec<Held>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, tenant_id, job_id, fence, acked_ms IS NOT NULL
         FROM attempts WHERE worker_id = ?1 AND freed_ms IS NULL AND released_ms IS NULL
         ORDER BY offered_ms, id",
    )?;
    let rows = stmt.query_map([worker.as_bytes()], |r| {
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            r.get::<_, [u8; 16]>(1)?,
            r.get::<_, [u8; 16]>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, bool>(4)?,
        ))
    })?;
    rows.map(|row| {
        let (attempt, tenant, job, fence, acknowledged) = row?;
        Ok(Held {
            attempt: AttemptId::from_bytes(attempt).map_err(|_| Error::Corrupt("attempt_id"))?,
            tenant: TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?,
            job: JobId::from_bytes(job).map_err(|_| Error::Corrupt("job_id"))?,
            fence: Fence(fence as u64),
            acknowledged,
        })
    })
    .collect()
}

/// Judged by the stored run spec, never by what the worker says it published.
fn due_coverage(
    tx: &Transaction<'_>,
    spec: &sentinel_pipeline::RunSpec,
    spec_index: u32,
    attempt: AttemptId,
    passed: bool,
) -> Result<(Vec<sentinel_pipeline::schema::Artifact>, bool)> {
    let job = spec
        .pipeline
        .jobs
        .get(spec_index as usize)
        .ok_or(Error::Corrupt("spec_index"))?;
    let settled = artifacts::for_attempt(tx, attempt)?;
    let mut missing = Vec::new();
    let mut required_lost = false;
    for decl in &job.spec.artifacts {
        // A step-triggered artifact published while the attempt ran, or its step never reached its end. Required
        // coverage is still judged here, by the same rule `success` uses: a passing attempt must have published it.
        let due = match decl.when {
            ArtifactWhen::Success => passed,
            ArtifactWhen::Failure => !passed,
            ArtifactWhen::Always => true,
            ArtifactWhen::Step(_) => passed,
        };
        if !due {
            continue;
        }
        match settled.iter().find(|(n, _)| *n == decl.name) {
            None => {
                missing.push(decl.clone());
                required_lost |= decl.required;
            }
            Some((_, state)) if decl.required && *state != artifacts::State::Captured => {
                required_lost = true;
            }
            _ => {}
        }
    }
    Ok((missing, required_lost))
}

/// Ends or advances an attempt with everything that follows from it. `logs` is asked under the writer transaction and
/// can wait for a log's flush there: on a path that runs often, ask before the transaction and pass `None`.
pub fn finish(
    tx: &Transaction<'_>,
    attempt: AttemptId,
    actor: Actor,
    event: Event,
    now: UnixMillis,
    logs: Option<&LogStore>,
) -> Result<JobState> {
    advance(tx, attempt, actor, event, now, logs, Reserved::Free, false)
}

/// How often a job lost to an infrastructure fault runs again by itself before it ends `infra_failed`.
pub const MAX_LOST_RERUNS: i64 = 2;

/// How long a lost job rests before the first rerun; the second waits four times as long. A registry or a network that
/// is away for a moment is asked again when it may be back.
pub const LOST_PAUSE_MS: i64 = 3_000;

/// How much longer the worker that lost it has to leave a job to others. A broken worker would otherwise be the first
/// with room for it.
pub const LOST_ELSEWHERE_MS: i64 = 10_000;

/// When a job that was lost `reruns` times and queued at `queued` may start again, on any worker but the one that lost
/// it last. `candidates_sql` says the same.
pub(super) fn rests_until(queued: i64, reruns: i64) -> i64 {
    queued.saturating_add(LOST_PAUSE_MS * reruns * reruns)
}

/// Whether an attempt that ends like this is followed by another one without anybody asking.
///
/// Nobody may have asked for a cancel, and one of two things has to hold:
///
/// - No step ran, which only the worker knows: it reports `Preparation` as the whole end of an attempt
///   ([`Reserved::Free`]) from before the first step. Nothing of the job had a say in that.
/// - The controller itself found the worker gone, and the pipeline calls the steps `repeatable`. How far a silent worker
///   came is unknown, because the word that the steps started may be what was lost.
///
/// - The worker reports that the virtual machine around the steps was ended from outside ([`AttemptSummary::machine_lost`]),
///   and the pipeline calls the steps `repeatable`.
///
/// Another fault that a worker reports once steps ran does not count, whatever its class: a step can write what makes its exit
/// look like one of the runtime (`Runtime`), leave out an artifact (`Publication`) and spoil the next step
/// (`Preparation`). Nor does an attempt that outlived the job's time limit, which a job can bring about too.
fn runs_again(
    tx: &Transaction<'_>,
    job: JobId,
    attempt: AttemptId,
    event: Event,
    machine: Reserved,
    machine_lost: bool,
    now: UnixMillis,
) -> Result<Option<FailureClass>> {
    let Some(class) = jobs::failure_of(event)
        .filter(|class| class.outcome() == sentinel_core::Outcome::InfraFailed)
    else {
        return Ok(None);
    };
    let untouched = class == FailureClass::Preparation && machine == Reserved::Free;
    let gone = match event {
        Event::LeaseExpired | Event::WorkerLost | Event::Reconciled => true,
        Event::Failed(FailureClass::Runtime) => machine_lost,
        _ => false,
    };
    if !untouched && !gone {
        return Ok(None);
    }
    let again: bool = tx
        .prepare_cached(
            "SELECT j.cancel_requested = 0 AND j.lost_reruns < ?3
                    AND CASE WHEN ?4 THEN j.state_code IN (?5, ?6)
                             ELSE j.repeatable = 1 AND a.acked_ms + j.timeout_ms + ?8 >= ?7 END
             FROM jobs j JOIN attempts a ON a.id = ?2 WHERE j.id = ?1",
        )?
        .query_row(
            params![
                job.as_bytes(),
                attempt.as_bytes(),
                MAX_LOST_RERUNS,
                untouched,
                encode_state(JobState::Leased),
                encode_state(JobState::Preparing),
                now.0,
                EXECUTION_GRACE_MS,
            ],
            |r| r.get(0),
        )?;
    Ok(again.then_some(class))
}

/// Whether a worker that reports the end of an attempt is also done with it.
///
/// An attempt ends in two steps, so that nobody waits for a verdict while the worker puts away what the job left:
///
/// ```text
///            Verdict                        Settled
///   held ------------------> settling ------------------> free
///    |   released_ms = now       |      freed_ms = now     ^
///    |                           |                         |
///    |                           +-- not named in a beat --+
///    |                           +-- lease ran out --------+
///    |                           +-- abandoned, revoked ---+
///    +-- Report, lease ran out, abandoned, revoked: both --+
/// ```
///
/// - **held**: the job runs. The attempt's fence is what lets its worker write to it.
/// - **settling**: the job has its outcome, which is final: everything that could still change it (log, required
///   artifacts, a lost lease, a cancel) was decided in the transaction that set `released_ms`. The jobs that need this
///   one may start, its locks and its concurrency group are open, and nothing more is accepted from the worker for it
///   except `Settled`. No process of the job runs any more; the worker made sure before it sent the verdict. Its cores
///   can be given away: the cleanup takes only what running jobs leave of them.
/// - **free**: its memory and its disk can be given away too. Until then no sum of either leaves it out.
///
/// A worker keeps naming an attempt in its heartbeats until it is done with it, so a `Settled` that is lost costs one
/// beat, and a worker that dies in between costs what its lease has left. Neither touches the outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reserved {
    Free,
    Settling,
    /// As `Free`, by the controller's own decision, which the next attempt would meet again.
    Refused,
}

/// What an attempt takes with it when it ends.
#[derive(Default)]
struct End {
    /// The worker still has to put away what the job left: only the job has ended.
    settling: bool,
    failure: Option<i64>,
    /// Whether the whole log is there, where the end decides it.
    log: Option<LogState>,
    summary: Option<Vec<u8>>,
}

/// The one place that ends an attempt, or frees one that ended before. `false` when it was free already.
///
/// The row and what [`super::Leases`] knows of it change together here, so no other statement may set `released_ms` or
/// `freed_ms`; a test reads the sources for one that does.
fn end(tx: &Transaction<'_>, attempt: AttemptId, now: UnixMillis, end: End) -> Result<bool> {
    let worker: Option<[u8; 16]> = tx
        .prepare_cached(
            "UPDATE attempts SET released_ms = COALESCE(released_ms, ?2),
                 freed_ms = CASE WHEN ?3 THEN NULL ELSE ?2 END,
                 failure_class = COALESCE(failure_class, ?4),
                 log_state = CASE WHEN log_state = 0 THEN COALESCE(?5, 0) ELSE log_state END,
                 summary = COALESCE(?6, summary)
             WHERE id = ?1 AND freed_ms IS NULL
             RETURNING worker_id",
        )?
        .query_row(
            params![
                attempt.as_bytes(),
                now.0,
                end.settling,
                end.failure,
                end.log.map(LogState::code),
                end.summary,
            ],
            |r| r.get(0),
        )
        .optional()?;
    let Some(worker) = worker else {
        return Ok(false);
    };
    let worker = WorkerId::from_bytes(worker).map_err(|_| Error::Corrupt("worker_id"))?;
    note_end(tx, worker, attempt, !end.settling)?;
    Ok(true)
}

/// Gives back what an attempt whose job has ended still reserves; `false` when there is none.
pub(super) fn free(tx: &Transaction<'_>, attempt: AttemptId, now: UnixMillis) -> Result<bool> {
    let ended: bool = tx
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM attempts
                           WHERE id = ?1 AND released_ms IS NOT NULL AND freed_ms IS NULL)",
        )?
        .query_row([attempt.as_bytes()], |r| r.get(0))?;
    Ok(ended && end(tx, attempt, now, End::default())?)
}

#[allow(clippy::too_many_arguments)]
fn advance(
    tx: &Transaction<'_>,
    attempt: AttemptId,
    actor: Actor,
    event: Event,
    now: UnixMillis,
    logs: Option<&LogStore>,
    machine: Reserved,
    machine_lost: bool,
) -> Result<JobState> {
    let row = tx
        .prepare_cached(
            "SELECT a.tenant_id, a.job_id, j.run_id, j.spec_index
             FROM attempts a JOIN jobs j ON j.id = a.job_id
             WHERE a.id = ?1 AND a.released_ms IS NULL",
        )?
        .query_row([attempt.as_bytes()], |r| {
            Ok((
                r.get::<_, [u8; 16]>(0)?,
                r.get::<_, [u8; 16]>(1)?,
                r.get::<_, [u8; 16]>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })
        .optional()?;
    let Some((tenant, job, run, index)) = row else {
        return Err(Error::NotFound);
    };
    let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?;
    let job = JobId::from_bytes(job).map_err(|_| Error::Corrupt("job_id"))?;
    let run = RunId::from_bytes(run).map_err(|_| Error::Corrupt("run_id"))?;
    let index = u32::try_from(index).map_err(|_| Error::Corrupt("spec_index"))?;
    let finishing = matches!(
        event,
        Event::Passed
            | Event::AllowedFailure
            | Event::Failed(_)
            | Event::LeaseExpired
            | Event::WorkerLost
            | Event::Reconciled
    );
    let mut missing = Vec::new();
    let mut event = event;
    let mut spec = None;
    if finishing {
        let completed = matches!(event, Event::Passed | Event::AllowedFailure);
        let decoded = runs::get_run_spec(tx, tenant, run)?;
        let lost;
        (missing, lost) = due_coverage(tx, &decoded, index, attempt, completed)?;
        spec = Some(decoded);
        if completed && lost {
            event = Event::Failed(FailureClass::Publication);
        }
    }
    let again = runs_again(tx, job, attempt, event, machine, machine_lost, now)?;
    let next = if let Some(class) = again {
        // The times are the lost attempt's; the job waits from now.
        tx.prepare_cached(
            "UPDATE jobs SET queued_ms = NULL, leased_ms = NULL, preparing_ms = NULL, running_ms = NULL,
                 finalizing_ms = NULL, lost_reruns = lost_reruns + 1,
                 lost_worker = (SELECT worker_id FROM attempts WHERE id = ?2)
             WHERE id = ?1",
        )?
        .execute(params![job.as_bytes(), attempt.as_bytes()])?;
        health::lost(tx, attempt, now)?;
        jobs::transition(tx, tenant, job, actor, Event::Requeued(class), now)?
    } else {
        jobs::transition(tx, tenant, job, actor, event, now)?
    };
    if event == Event::StepsStarted {
        health::started(tx, tenant, job, attempt, now)?;
    }
    if !finishing {
        return Ok(next);
    }
    let ended = logs.is_some_and(|l| l.has_end(run, job, attempt));
    let log = if ended {
        LogState::Complete
    } else {
        LogState::Incomplete
    };
    let end_of_job = End {
        settling: machine == Reserved::Settling,
        failure: jobs::failure_of(event).map(encode_failure),
        log: Some(log),
        summary: None,
    };
    end(tx, attempt, now, end_of_job)?;
    for decl in &missing {
        artifacts::record(
            tx,
            tenant,
            run,
            job,
            attempt,
            &decl.name,
            artifacts::State::Failed,
            None,
            0,
            0,
            UnixMillis(
                now.0
                    .saturating_add(decl.retain_secs.saturating_mul(1000) as i64),
            ),
            now,
        )?;
    }
    if next.is_terminal() {
        release_dependents_with(tx, tenant, run, now, &mut spec)?;
    }
    Ok(next)
}

pub fn log_ended(tx: &Transaction<'_>, attempt: AttemptId) -> Result<()> {
    tx.prepare_cached("UPDATE attempts SET log_state = ?2 WHERE id = ?1 AND log_state <> ?2")?
        .execute(params![attempt.as_bytes(), LogState::Complete.code()])?;
    Ok(())
}

/// A phase of the job, or its end when the worker has nothing left of it.
#[allow(clippy::too_many_arguments)]
pub fn report(
    tx: &Transaction<'_>,
    worker: WorkerId,
    attempt: AttemptId,
    fence: Fence,
    event: Event,
    summary: Option<&[u8]>,
    now: UnixMillis,
    logs: Option<&LogStore>,
) -> Result<JobState> {
    let machine = Reserved::Free;
    judged(
        tx, worker, attempt, fence, event, summary, now, logs, machine,
    )
}

/// The end of a job the controller will not give what it needs to start. It does not run again by itself.
pub fn refuse(
    tx: &Transaction<'_>,
    worker: WorkerId,
    attempt: AttemptId,
    fence: Fence,
    class: FailureClass,
    summary: &[u8],
    now: UnixMillis,
) -> Result<JobState> {
    let (event, machine) = (Event::Failed(class), Reserved::Refused);
    let summary = Some(summary);
    judged(
        tx, worker, attempt, fence, event, summary, now, None, machine,
    )
}

/// The end of the job, from a worker that still has to put away what it left: [`settled`] follows.
pub fn verdict(
    tx: &Transaction<'_>,
    worker: WorkerId,
    attempt: AttemptId,
    fence: Fence,
    event: Event,
    summary: Option<&[u8]>,
    now: UnixMillis,
) -> Result<JobState> {
    let machine = Reserved::Settling;
    judged(
        tx, worker, attempt, fence, event, summary, now, None, machine,
    )
}

/// The worker is done with an attempt whose verdict is in: what it reserved is free, and `settlement` completes the
/// summary. Returns whether the attempt still held anything.
pub fn settled(
    tx: &Transaction<'_>,
    worker: WorkerId,
    attempt: AttemptId,
    fence: Fence,
    settlement: Option<&[u8]>,
    now: UnixMillis,
) -> Result<bool> {
    let summary: Option<Option<Vec<u8>>> = tx
        .prepare_cached(
            "SELECT a.summary FROM attempts a JOIN workers w ON w.id = a.worker_id
             WHERE a.id = ?1 AND a.worker_id = ?2 AND a.fence = ?3
               AND a.released_ms IS NOT NULL AND a.freed_ms IS NULL AND w.revoked_ms IS NULL",
        )?
        .query_row(
            params![attempt.as_bytes(), worker.as_bytes(), fence.0 as i64],
            |r| r.get(0),
        )
        .optional()?;
    let Some(summary) = summary else {
        return Ok(false);
    };
    // What a worker cannot say in a form that decodes is left out; it never keeps the machine.
    let completed = summary
        .as_deref()
        .zip(settlement)
        .and_then(|(summary, settlement)| {
            let mut summary = AttemptSummary::decode(summary).ok()?;
            summary.settle(Settlement::decode(settlement).ok()?);
            summary.encode().ok()
        });
    let summary = completed;
    end(
        tx,
        attempt,
        now,
        End {
            summary,
            ..End::default()
        },
    )
}

/// The attempts whose verdict `worker` sent and which it has not said it is done with.
pub fn settling(conn: &Connection, worker: WorkerId) -> Result<Vec<AttemptId>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id FROM attempts WHERE worker_id = ?1 AND freed_ms IS NULL AND released_ms IS NOT NULL",
    )?;
    let rows = stmt.query_map([worker.as_bytes()], |r| r.get::<_, [u8; 16]>(0))?;
    rows.map(|id| AttemptId::from_bytes(id?).map_err(|_| Error::Corrupt("attempt_id")))
        .collect()
}

/// Frees what the worker stopped naming without saying so: its word was lost, or the worker was restarted.
pub fn free_unnamed(tx: &Transaction<'_>, unnamed: &[AttemptId], now: UnixMillis) -> Result<usize> {
    let mut freed = 0;
    for attempt in unnamed {
        freed += usize::from(free(tx, *attempt, now)?);
    }
    Ok(freed)
}

#[allow(clippy::too_many_arguments)]
fn judged(
    tx: &Transaction<'_>,
    worker: WorkerId,
    attempt: AttemptId,
    fence: Fence,
    event: Event,
    summary: Option<&[u8]>,
    now: UnixMillis,
    logs: Option<&LogStore>,
    machine: Reserved,
) -> Result<JobState> {
    let cancel_requested: Option<bool> = tx
        .prepare_cached(
            "SELECT j.cancel_requested FROM attempts a JOIN jobs j ON j.id = a.job_id
                                        JOIN workers w ON w.id = a.worker_id
             WHERE a.id = ?1 AND a.worker_id = ?2 AND a.fence = ?3
               AND a.acked_ms IS NOT NULL AND a.released_ms IS NULL
               AND w.revoked_ms IS NULL",
        )?
        .query_row(
            params![attempt.as_bytes(), worker.as_bytes(), fence.0 as i64],
            |r| r.get(0),
        )
        .optional()?;
    let Some(cancel_requested) = cancel_requested else {
        return Err(Error::NotFound);
    };
    let event = match event {
        // The worker ended the attempt on its own: only a cancel that somebody asked for is recorded as one.
        Event::Failed(FailureClass::Canceled) if !cancel_requested => {
            Event::Failed(FailureClass::Runtime)
        }
        event => event,
    };
    // Dropped before the transition: an error after it would roll a finished job back and leave it to its lease.
    let summary = summary.filter(|s| s.len() <= MAX_SUMMARY_BYTES);
    let ends = matches!(
        event,
        Event::Passed | Event::AllowedFailure | Event::Failed(_)
    );
    let summary = summary.filter(|_| ends);
    // Before the transition, whose checks say what it holds.
    if let Some(summary) = summary {
        tx.prepare_cached("UPDATE attempts SET summary = ?2 WHERE id = ?1 AND summary IS NULL")?
            .execute(params![attempt.as_bytes(), summary])?;
    }
    let decoded = summary.and_then(|summary| AttemptSummary::decode(summary).ok());
    let lost = decoded.as_ref().is_some_and(|summary| summary.machine_lost);
    let actor = Actor::Worker(fence);
    let next = advance(tx, attempt, actor, event, now, logs, machine, lost)?;
    if summary.is_some() {
        // The job's declared outputs commit with the transition that ended it, under the same fence, so the jobs
        // that need it read exactly what this attempt wrote.
        if next.is_terminal()
            && let Some(decoded) = decoded
        {
            crate::outputs::record(tx, attempt, fence, &decoded.outputs)?;
        }
        // The attempt is over and its reports are what the flaky list is built from: queue it for the pass
        // that reads them, in this same transaction, so a restart between the report and the pass loses nothing.
        crate::outcomes::enqueue(tx, attempt)?;
    }
    Ok(next)
}

pub fn attempt_summary(
    conn: &Connection,
    tenant: TenantId,
    attempt: AttemptId,
) -> Result<Option<Vec<u8>>> {
    conn.prepare_cached("SELECT summary FROM attempts WHERE id = ?1 AND tenant_id = ?2")?
        .query_row(params![attempt.as_bytes(), tenant.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::NotFound)
}
