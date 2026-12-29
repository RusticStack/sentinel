use rusqlite::{Connection, OptionalExtension, params};
use sentinel_core::{
    AttemptId, AttemptTimestamps, FailureClass, JobId, JobState, Outcome, RepoId, RunId, RunState,
    TenantId, UnixMillis, UserId, WorkerId, aggregate,
};

use crate::{
    Error, Result,
    approvals::{self, Standing},
    codec::{decode_failure, decode_state},
    dispatch::LogState,
    on_github,
    provenance::RunActor,
    runs::SkipReason,
    sources::WebPage,
};

/// How many earlier attempts of a job are told, the newest of them.
pub const EARLIER_ATTEMPTS: usize = 20;

/// An attempt that ran and that another one, or a place in the queue, has followed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Earlier {
    pub attempt: AttemptId,
    /// Which of the job's attempts it was, from 1. An offer that no worker took is none.
    pub number: u64,
    /// How the job had ended with it, or for one that a fault ended and the job followed by itself, how it ended.
    pub state: JobState,
    pub failure_class: Option<FailureClass>,
    pub started: UnixMillis,
    pub finished: UnixMillis,
    /// Who ran the job again to get it; `None` for the first, and for one that a fault brought about.
    pub started_by: Option<RunActor>,
    /// Why it ended, as JSON (see [`crate::failures`]). Of the newest one alone, and only while the job runs again by
    /// itself because of it.
    pub failure: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobStatus {
    pub id: JobId,
    pub name: String,
    pub state: JobState,
    pub failure_class: Option<FailureClass>,
    /// Of a job that was skipped.
    pub skip_reason: Option<SkipReason>,
    pub cancel_requested: bool,
    pub timestamps: AttemptTimestamps,
    /// The one a worker holds or that ended the job; `None` while the job waits, also for another one.
    pub attempt: Option<AttemptId>,
    /// Which of the job's attempts `attempt` is, or the one it waits for will be, from 1.
    pub attempt_number: u64,
    /// Who ran the job again to get it; `None` when nobody did.
    pub started_by: Option<RunActor>,
    /// The attempts before it, newest first, at most [`EARLIER_ATTEMPTS`].
    pub earlier: Vec<Earlier>,
    pub log_state: Option<LogState>,
    pub fence: u64,
    /// What the job declared and re-exported, in declaration order; empty for a job that declared
    /// none, which is every job until it reports them. Plain text, public within the tenant.
    pub outputs: Vec<(String, String)>,
    /// The external resource the job waited out its bound for, on the job that failed for it.
    pub lock_wait: Option<String>,
    /// The worker of `attempt`.
    pub worker: Option<(WorkerId, String)>,
    /// How long the job usually takes from its worker to its end; see [`RunStatus::usual_ms`].
    pub usual_ms: Option<i64>,
    /// Why `attempt` failed, as JSON (see [`crate::failures`]).
    pub failure: Option<String>,
    /// The job failed and its log has not been read yet.
    pub failure_pending: bool,
    /// What somebody has to answer before the job starts.
    pub approval: Option<approvals::Question>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunStatus {
    pub id: RunId,
    /// The runs of a repository are counted from 1.
    pub number: i64,
    pub tenant: TenantId,
    pub tenant_slug: String,
    pub repo: RepoId,
    pub repo_name: String,
    /// Where the commit can be read by people, if the server is known.
    pub web_page: Option<WebPage>,
    pub sha: String,
    pub created: UnixMillis,
    /// When the run was last put to work: its creation, or its rerun once it had finished. Its length counts from here.
    pub queued: UnixMillis,
    /// When the first job got a worker and when the last one ended, since then.
    pub started: Option<UnixMillis>,
    pub finished: Option<UnixMillis>,
    /// How long the comparable runs before this one took: a median, or `None` with too few.
    pub usual_ms: Option<i64>,
    pub cancel_requested: bool,
    pub state: RunState,
    pub trigger: Option<String>,
    /// The branch or tag; a pull request's base branch.
    pub ref_name: Option<String>,
    /// A pull request's own branch.
    pub head_ref: Option<String>,
    pub pr_number: Option<u64>,
    /// The commit's subject line, or the pull request's title; `None` when no webhook said it.
    pub subject: Option<String>,
    pub author: Option<String>,
    /// The named pipeline the run belongs to; `None` is the document's unnamed one.
    pub pipeline: Option<String>,
    pub actor: Option<RunActor>,
    pub jobs: Vec<JobStatus>,
    /// What others say of its commit on GitHub. The state of the run does not depend on it.
    pub on_github: Vec<on_github::Check>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttemptJobStatus {
    pub current: bool,
    pub state: Option<JobState>,
    /// The attempt's own, whatever became of the job since.
    pub failure_class: Option<FailureClass>,
}

// Fence alone cannot prove ownership: only a lease advances it, so `leased_ms` must also match.
pub fn attempt_job_status(
    conn: &Connection,
    tenant: TenantId,
    attempt: AttemptId,
) -> Result<AttemptJobStatus> {
    let (attempt_fence, job_fence, state, failure, leased): (i64, i64, i64, Option<i64>, bool) =
        conn.prepare_cached(
            "SELECT a.fence, j.fence, j.state_code, a.failure_class, j.leased_ms IS NOT NULL
             FROM attempts a JOIN jobs j ON j.id = a.job_id
             WHERE a.id = ?1 AND a.tenant_id = ?2",
        )?
        .query_row(params![attempt.as_bytes(), tenant.as_bytes()], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .optional()?
        .ok_or(Error::NotFound)?;
    let current = attempt_fence == job_fence
        && leased
        && decode_state(state).ok_or(Error::Corrupt("state_code"))? != JobState::Queued;
    Ok(AttemptJobStatus {
        current,
        state: current
            .then(|| decode_state(state).ok_or(Error::Corrupt("state_code")))
            .transpose()?,
        failure_class: failure
            .map(|value| decode_failure(value).ok_or(Error::Corrupt("failure_class")))
            .transpose()?,
    })
}

type Named = (Option<[u8; 16]>, Option<String>);

fn person((user, display_name): Named) -> Result<Option<RunActor>> {
    user.map(|user| {
        Ok(RunActor {
            user: UserId::from_bytes(user).map_err(|_| Error::Corrupt("user_id"))?,
            display_name,
        })
    })
    .transpose()
}

const FAULT_SQL: &str = "SELECT body FROM attempt_failures
    WHERE run_id = ?1 AND attempt_id = ?2 AND tenant_id = ?3";

/// The attempts of a job before the one a worker holds or that ended it, and who asked for the one after them.
fn earlier_attempts(
    conn: &Connection,
    tenant: TenantId,
    job: [u8; 16],
) -> Result<(Vec<Earlier>, u64, Option<RunActor>)> {
    // An offer nobody took ran nothing. While no worker has the job, its newest attempt is an earlier one as well.
    let mut stmt = conn.prepare_cached(
        "SELECT a.id, a.fence, a.failure_class, a.acked_ms, a.released_ms, COUNT(*) OVER (),
                r.fence, r.user_id, u.display_name,
                (SELECT e.state_code FROM job_reruns e WHERE e.job_id = j.id AND e.fence = a.fence)
         FROM jobs j JOIN attempts a ON a.job_id = j.id
         LEFT JOIN job_reruns r ON r.job_id = j.id AND r.fence = (
            SELECT MAX(x.fence) FROM job_reruns x WHERE x.job_id = j.id AND x.fence < a.fence)
         LEFT JOIN memberships m ON m.tenant_id = r.tenant_id AND m.user_id = r.user_id
         LEFT JOIN users u ON u.id = m.user_id
         WHERE j.id = ?1 AND j.tenant_id = ?2 AND a.acked_ms IS NOT NULL AND a.released_ms IS NOT NULL
           AND (a.fence < j.fence OR j.leased_ms IS NULL)
         ORDER BY a.fence DESC LIMIT ?3",
    )?;
    let mut rows = stmt.query(params![job, tenant.as_bytes(), EARLIER_ATTEMPTS as i64 + 1])?;
    let mut earlier: Vec<Earlier> = Vec::new();
    let mut total = 0;
    // The fence of the rerun before the attempt that was read last: it is that attempt's when none ran between them.
    let mut asked: Option<i64> = None;
    let mut newest = None;
    while let Some(row) = rows.next()? {
        let fence: i64 = row.get(1)?;
        if let Some(after) = earlier.last_mut() {
            if asked.is_some_and(|asked| asked < fence) {
                after.started_by = None;
            }
        } else {
            total = row.get::<_, i64>(5)?.unsigned_abs();
            newest = Some(fence);
        }
        if earlier.len() == EARLIER_ATTEMPTS {
            break;
        }
        asked = row.get(6)?;
        let failure_class = row
            .get::<_, Option<i64>>(2)?
            .map(|class| decode_failure(class).ok_or(Error::Corrupt("failure_class")))
            .transpose()?;
        let state = match row.get::<_, Option<i64>>(9)? {
            Some(code) => decode_state(code).ok_or(Error::Corrupt("job_reruns.state_code"))?,
            // Nobody put the job back to work after it, so a fault did. It is never taken for a pass.
            None => JobState::Terminal(
                failure_class.map_or(Outcome::InfraFailed, FailureClass::outcome),
            ),
        };
        earlier.push(Earlier {
            state,
            attempt: AttemptId::from_bytes(row.get(0)?)
                .map_err(|_| Error::Corrupt("attempt_id"))?,
            number: total - earlier.len() as u64,
            failure_class,
            started: UnixMillis(row.get(3)?),
            finished: UnixMillis(row.get(4)?),
            started_by: person((row.get(7)?, row.get(8)?))?,
            failure: None,
        });
    }
    let last: Option<(i64, Named)> = conn
        .prepare_cached(
            "SELECT r.fence, r.user_id, u.display_name FROM job_reruns r
             LEFT JOIN memberships m ON m.tenant_id = r.tenant_id AND m.user_id = r.user_id
             LEFT JOIN users u ON u.id = m.user_id
             WHERE r.job_id = ?1 AND r.tenant_id = ?2 ORDER BY r.fence DESC LIMIT 1",
        )?
        .query_row(params![job, tenant.as_bytes()], |r| {
            Ok((r.get(0)?, (r.get(1)?, r.get(2)?)))
        })
        .optional()?;
    let started_by = match last {
        Some((fence, who)) if newest.is_none_or(|newest| newest <= fence) => person(who)?,
        _ => None,
    };
    Ok((earlier, total + 1, started_by))
}

pub fn run(conn: &Connection, tenant: TenantId, run: RunId) -> Result<RunStatus> {
    /// `(repository, source sha, created, cancel requested, pipeline, tenant slug, repository name, [started,
    /// finished, rerun, usual])`.
    type Head = (
        [u8; 16],
        String,
        i64,
        i64,
        Option<String>,
        String,
        String,
        [Option<i64>; 4],
        i64,
    );
    let head: Option<Head> = conn
        .prepare_cached(
            "SELECT r.repo_id, r.source_sha, r.created_ms, r.cancel_requested, r.pipeline, t.slug, p.name,
                    r.started_ms, r.finished_ms, r.rerun_ms, r.usual_ms, r.number
             FROM runs r JOIN tenants t ON t.id = r.tenant_id JOIN repos p ON p.id = r.repo_id
             WHERE r.id = ?1 AND r.tenant_id = ?2",
        )?
        .query_row(params![run.as_bytes(), tenant.as_bytes()], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                [r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?],
                r.get(11)?,
            ))
        })
        .optional()?;
    let Some((repo, sha, created, cancel, pipeline, tenant_slug, repo_name, times, number)) = head
    else {
        return Err(Error::NotFound);
    };
    let mut stmt = conn.prepare_cached(
        "SELECT j.id, j.name, j.state_code, j.failure_class, j.cancel_requested, j.fence,
                j.queued_ms, j.leased_ms, j.preparing_ms, j.running_ms, j.finalizing_ms, j.terminal_ms,
                a.id, a.log_state, j.outputs, j.lock_wait, a.worker_id, w.name, j.usual_ms,
                CASE WHEN j.state_code IN (18, 20, 21, 22) THEN
                    (SELECT f.body FROM attempt_failures f WHERE f.run_id = j.run_id AND f.attempt_id = a.id) END,
                j.state_code IN (18, 20, 21, 22)
                    AND EXISTS(SELECT 1 FROM test_outcome_queue q WHERE q.attempt_id = a.id),
                CASE j.state_code WHEN 17 THEN j.skip END,
                j.lost_reruns > 0 OR EXISTS(SELECT 1 FROM job_reruns r WHERE r.job_id = j.id),
                j.approval
         FROM jobs j
         LEFT JOIN attempts a ON j.leased_ms IS NOT NULL AND a.id = (
            SELECT a2.id FROM attempts a2 WHERE a2.job_id = j.id ORDER BY a2.fence DESC LIMIT 1)
         LEFT JOIN workers w ON w.id = a.worker_id
         WHERE j.run_id = ?1 AND j.tenant_id = ?2 ORDER BY j.spec_index",
    )?;
    let rows = stmt.query_map(params![run.as_bytes(), tenant.as_bytes()], |r| {
        let ms = |i: usize| -> rusqlite::Result<Option<UnixMillis>> {
            Ok(r.get::<_, Option<i64>>(i)?.map(UnixMillis))
        };
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, Option<i64>>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)?,
            AttemptTimestamps {
                queued: ms(6)?,
                leased: ms(7)?,
                preparing: ms(8)?,
                running: ms(9)?,
                finalizing: ms(10)?,
                terminal: ms(11)?,
            },
            r.get::<_, Option<[u8; 16]>>(12)?,
            r.get::<_, Option<i64>>(13)?,
            r.get::<_, Option<String>>(14)?,
            r.get::<_, Option<String>>(15)?,
            (
                r.get::<_, Option<[u8; 16]>>(16)?,
                r.get::<_, Option<String>>(17)?,
                r.get::<_, Option<i64>>(18)?,
                r.get::<_, Option<String>>(19)?,
                r.get::<_, bool>(20)?,
                r.get::<_, Option<i64>>(21)?,
                r.get::<_, bool>(22)?,
                r.get::<_, i64>(23)?,
            ),
        ))
    })?;
    let mut jobs = Vec::new();
    for row in rows {
        let (
            id,
            name,
            code,
            class,
            cancel,
            fence,
            timestamps,
            attempt,
            log_state,
            outputs,
            lock_wait,
            (worker, worker_name, usual_ms, failure, failure_pending, skip, repeated, approval),
        ) = row?;
        let state = decode_state(code).ok_or(Error::Corrupt("state_code"))?;
        let (mut earlier, attempt_number, started_by) = if repeated {
            earlier_attempts(conn, tenant, id)?
        } else {
            (Vec::new(), 1, None)
        };
        let id = JobId::from_bytes(id).map_err(|_| Error::Corrupt("job_id"))?;
        if !matches!(state, JobState::Terminal(_))
            && started_by.is_none()
            && let Some(last) = earlier.first_mut()
        {
            last.failure = conn
                .prepare_cached(FAULT_SQL)?
                .query_row(
                    params![run.as_bytes(), last.attempt.as_bytes(), tenant.as_bytes()],
                    |r| r.get(0),
                )
                .optional()?;
        }
        jobs.push(JobStatus {
            id,
            approval: Standing::decode(approval)?
                .map(|standing| approvals::question(conn, tenant, id, standing))
                .transpose()?,
            name,
            state,
            failure_class: match class {
                None => None,
                Some(c) => Some(decode_failure(c).ok_or(Error::Corrupt("failure_class"))?),
            },
            skip_reason: SkipReason::decode(skip)?,
            cancel_requested: cancel != 0,
            timestamps,
            attempt: attempt
                .map(|a| AttemptId::from_bytes(a).map_err(|_| Error::Corrupt("attempt_id")))
                .transpose()?,
            log_state: log_state.map(LogState::from_code).transpose()?,
            fence: fence as u64,
            outputs: outputs
                .map(|text| crate::outputs::decode(&text))
                .unwrap_or_default(),
            lock_wait,
            worker: worker
                .zip(worker_name)
                .map(|(id, name)| {
                    Ok::<_, Error>((
                        WorkerId::from_bytes(id).map_err(|_| Error::Corrupt("worker_id"))?,
                        name,
                    ))
                })
                .transpose()?,
            usual_ms,
            failure,
            failure_pending,
            attempt_number,
            started_by,
            earlier,
        });
    }
    let state = aggregate(jobs.iter().map(|j| j.state));
    let origin = crate::provenance::origin(conn, tenant, run)?.unwrap_or_default();
    let repo = RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?;
    Ok(RunStatus {
        number,
        id: run,
        tenant,
        tenant_slug,
        repo,
        repo_name,
        web_page: crate::sources::web_page(conn, repo)?,
        sha,
        created: UnixMillis(created),
        started: times[0].map(UnixMillis),
        finished: times[1].map(UnixMillis),
        queued: UnixMillis(times[2].unwrap_or(created)),
        usual_ms: times[3],
        cancel_requested: cancel != 0,
        state,
        trigger: origin.trigger,
        ref_name: origin.ref_name,
        head_ref: origin.head_ref,
        pr_number: origin.pr_number,
        subject: origin.subject,
        author: origin.author,
        pipeline,
        actor: origin.actor,
        jobs,
        on_github: on_github::of_run(conn, tenant, run)?,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunVersion {
    pub version: u64,
    pub finished: bool,
}

/// Jobs no worker holds yet, across every tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waiting {
    /// Ready for a worker.
    pub queued: i64,
    /// Waiting for the jobs they need.
    pub blocked: i64,
    /// When the longest-waiting queued job became ready, on the steady clock.
    pub oldest_queued_ms: Option<i64>,
}

/// Counted from the two indexes that hold waiting jobs only, so a scrape does not grow with the jobs that have ended.
const WAITING_SQL: &str = "SELECT
    (SELECT COUNT(*) FROM jobs INDEXED BY jobs_queued_since WHERE state_code = 1),
    (SELECT COUNT(*) FROM jobs INDEXED BY jobs_waiting WHERE state_code IN (0, 1)),
    (SELECT MIN(queued_ms) FROM jobs INDEXED BY jobs_queued_since WHERE state_code = 1)";

pub fn waiting(conn: &Connection) -> Result<Waiting> {
    Ok(conn.prepare_cached(WAITING_SQL)?.query_row([], |r| {
        let queued: i64 = r.get(0)?;
        Ok(Waiting {
            queued,
            blocked: r.get::<_, i64>(1)? - queued,
            oldest_queued_ms: r.get(2)?,
        })
    })?)
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

#[inline]
fn fnv(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

pub const VERSION_JOBS_SQL: &str = "SELECT j.id, j.state_code, j.fence, j.cancel_requested,
        (SELECT a.log_state FROM attempts a WHERE a.job_id = j.id
         ORDER BY a.fence DESC LIMIT 1),
        CASE WHEN j.state_code IN (18, 20, 21, 22) THEN EXISTS(
            SELECT 1 FROM attempts a JOIN attempt_failures f ON f.run_id = j.run_id AND f.attempt_id = a.id
            WHERE a.job_id = j.id AND a.fence = j.fence)
        WHEN j.lost_reruns > 0 THEN (
            SELECT COUNT(*) FROM attempts a JOIN attempt_failures f ON f.run_id = j.run_id AND f.attempt_id = a.id
            WHERE a.job_id = j.id) ELSE 0 END,
        j.approval
     FROM jobs j WHERE j.run_id = ?1 AND j.tenant_id = ?2 ORDER BY j.id";

pub fn run_version(conn: &Connection, tenant: TenantId, run: RunId) -> Result<RunVersion> {
    let cancel: i64 = conn
        .prepare_cached("SELECT cancel_requested FROM runs WHERE id = ?1 AND tenant_id = ?2")?
        .query_row(params![run.as_bytes(), tenant.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::NotFound)?;
    let mut hash = fnv(FNV_OFFSET, &cancel.to_le_bytes());
    let mut finished = true;
    let mut any = false;
    let mut stmt = conn.prepare_cached(VERSION_JOBS_SQL)?;
    let mut rows = stmt.query(params![run.as_bytes(), tenant.as_bytes()])?;
    while let Some(row) = rows.next()? {
        let id: [u8; 16] = row.get(0)?;
        let code: i64 = row.get(1)?;
        let fence: i64 = row.get(2)?;
        let job_cancel: i64 = row.get(3)?;
        let log_state: i64 = row.get::<_, Option<i64>>(4)?.unwrap_or(-1);
        let explained: i64 = row.get(5)?;
        let approval: i64 = row.get(6)?;
        hash = fnv(hash, &id);
        hash = fnv(hash, &code.to_le_bytes());
        hash = fnv(hash, &fence.to_le_bytes());
        hash = fnv(hash, &job_cancel.to_le_bytes());
        hash = fnv(hash, &log_state.to_le_bytes());
        hash = fnv(hash, &explained.to_le_bytes());
        hash = fnv(hash, &approval.to_le_bytes());
        any = true;
        finished &= matches!(
            decode_state(code).ok_or(Error::Corrupt("state_code"))?,
            JobState::Terminal(_)
        );
    }
    on_github::mark(conn, tenant, run, |bytes| hash = fnv(hash, bytes))?;
    Ok(RunVersion {
        version: hash,
        finished: finished && any,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_failures_of_a_run_are_found_by_their_key() {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrate(&mut conn).unwrap();
        for sql in [FAULT_SQL, VERSION_JOBS_SQL] {
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let unset = vec![rusqlite::types::Null; stmt.parameter_count()];
            let plan: Vec<String> = stmt
                .query_map(rusqlite::params_from_iter(unset), |r| r.get(3))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert!(!plan.iter().any(|step| step.contains("SCAN")), "{plan:?}");
            assert!(
                plan.iter()
                    .any(|step| step.contains("PRIMARY KEY (run_id=? AND attempt_id=?)")),
                "{plan:?}"
            );
        }
    }

    #[test]
    fn counting_waiting_jobs_reads_no_job_that_has_ended() {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrate(&mut conn).unwrap();
        let plan: Vec<String> = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {WAITING_SQL}"))
            .unwrap()
            .query_map([], |r| r.get(3))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        let reads: Vec<_> = plan.iter().filter(|p| p.contains(" jobs ")).collect();
        assert_eq!(reads.len(), 3, "{plan:?}");
        for read in reads {
            assert!(
                read.contains("INDEX jobs_queued_since") || read.contains("INDEX jobs_waiting"),
                "{plan:?}"
            );
        }
    }
}
