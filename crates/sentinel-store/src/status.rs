use rusqlite::{Connection, OptionalExtension, params};
use sentinel_core::{
    AttemptId, AttemptTimestamps, FailureClass, JobId, JobState, RepoId, RunId, RunState, TenantId,
    UnixMillis, aggregate,
};

use crate::{
    Error, Result,
    codec::{decode_failure, decode_state},
    dispatch::LogState,
    provenance::RunActor,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobStatus {
    pub id: JobId,
    pub name: String,
    pub state: JobState,
    pub failure_class: Option<FailureClass>,
    pub cancel_requested: bool,
    pub timestamps: AttemptTimestamps,
    pub attempt: Option<AttemptId>,
    pub log_state: Option<LogState>,
    pub fence: u64,
    /// What the job declared and re-exported, in declaration order; empty for a job that declared
    /// none, which is every job until it reports them. Plain text, public within the tenant.
    pub outputs: Vec<(String, String)>,
    /// The external resource the job waited out its bound for, on the job that failed for it.
    pub lock_wait: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunStatus {
    pub id: RunId,
    pub tenant: TenantId,
    pub repo: RepoId,
    pub sha: String,
    pub created: UnixMillis,
    pub cancel_requested: bool,
    pub state: RunState,
    pub trigger: Option<String>,
    /// The named pipeline the run belongs to; `None` is the document's unnamed one.
    pub pipeline: Option<String>,
    pub actor: Option<RunActor>,
    pub jobs: Vec<JobStatus>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttemptJobStatus {
    pub current: bool,
    pub state: Option<JobState>,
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
            "SELECT a.fence, j.fence, j.state_code, j.failure_class, j.leased_ms IS NOT NULL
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
        failure_class: if current {
            failure
                .map(|value| decode_failure(value).ok_or(Error::Corrupt("failure_class")))
                .transpose()?
        } else {
            None
        },
    })
}

pub fn run(conn: &Connection, tenant: TenantId, run: RunId) -> Result<RunStatus> {
    /// `(repository, source sha, created, cancel requested, pipeline)`.
    type Head = ([u8; 16], String, i64, i64, Option<String>);
    let head: Option<Head> = conn
        .prepare_cached(
            "SELECT repo_id, source_sha, created_ms, cancel_requested, pipeline FROM runs
             WHERE id = ?1 AND tenant_id = ?2",
        )?
        .query_row(params![run.as_bytes(), tenant.as_bytes()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .optional()?;
    let Some((repo, sha, created, cancel, pipeline)) = head else {
        return Err(Error::NotFound);
    };
    let mut stmt = conn.prepare_cached(
        "SELECT j.id, j.name, j.state_code, j.failure_class, j.cancel_requested, j.fence,
                j.queued_ms, j.leased_ms, j.preparing_ms, j.running_ms, j.finalizing_ms, j.terminal_ms,
                a.id, a.log_state, j.outputs, j.lock_wait
         FROM jobs j
         LEFT JOIN attempts a ON a.id = (
            SELECT a2.id FROM attempts a2 WHERE a2.job_id = j.id ORDER BY a2.fence DESC LIMIT 1)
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
        ) = row?;
        jobs.push(JobStatus {
            id: JobId::from_bytes(id).map_err(|_| Error::Corrupt("job_id"))?,
            name,
            state: decode_state(code).ok_or(Error::Corrupt("state_code"))?,
            failure_class: match class {
                None => None,
                Some(c) => Some(decode_failure(c).ok_or(Error::Corrupt("failure_class"))?),
            },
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
        });
    }
    let state = aggregate(jobs.iter().map(|j| j.state));
    let (trigger, actor) = match crate::provenance::origin(conn, tenant, run)? {
        Some(origin) => (Some(origin.trigger), origin.actor),
        None => (None, None),
    };
    Ok(RunStatus {
        id: run,
        tenant,
        repo: RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?,
        sha,
        created: UnixMillis(created),
        cancel_requested: cancel != 0,
        state,
        trigger,
        pipeline,
        actor,
        jobs,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunSummary {
    pub id: RunId,
    pub sha: String,
    pub created: UnixMillis,
    pub state: RunState,
    pub trigger: Option<String>,
    pub ref_name: Option<String>,
    pub pr_number: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunFilter<'a> {
    Ref(&'a str),
    Pr(u64),
    Sha(&'a str),
}

pub fn recent_runs(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    limit: u16,
) -> Result<Vec<RunSummary>> {
    runs_page(conn, tenant, repo, None, limit).map(|page| page.runs)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunPage {
    pub runs: Vec<RunSummary>,
    pub next: Option<RunId>,
}

// `before` must be a run of this repository: a foreign run's timestamp must not be revealed.
pub fn runs_page(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    before: Option<RunId>,
    limit: u16,
) -> Result<RunPage> {
    if !(1..=500).contains(&limit) {
        return Err(Error::InvalidInput("page size"));
    }
    let (cursor_ms, cursor_id): (i64, [u8; 16]) = match before {
        None => (i64::MAX, [0xff; 16]),
        Some(run) => {
            let created: i64 = conn
                .prepare_cached(
                    "SELECT created_ms FROM runs WHERE id = ?1 AND tenant_id = ?2 AND repo_id = ?3",
                )?
                .query_row(
                    params![run.as_bytes(), tenant.as_bytes(), repo.as_bytes()],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(Error::NotFound)?;
            (created, *run.as_bytes())
        }
    };
    let fetch = i64::from(limit) + 1;
    let mut stmt = conn.prepare_cached(PAGE_SQL)?;
    let rows = stmt.query_map(
        params![
            tenant.as_bytes(),
            repo.as_bytes(),
            cursor_ms,
            &cursor_id[..],
            fetch
        ],
        summary_row,
    )?;
    let mut out = Vec::with_capacity(usize::from(limit).min(64));
    for row in rows {
        out.push(row?);
    }
    let more = out.len() > usize::from(limit);
    out.truncate(usize::from(limit));
    let mut states: std::collections::HashMap<[u8; 16], Vec<JobState>> =
        std::collections::HashMap::with_capacity(out.len());
    if !out.is_empty() {
        let mut jobs = conn.prepare_cached(PAGE_JOBS_SQL)?;
        let rows = jobs.query_map(
            params![
                tenant.as_bytes(),
                repo.as_bytes(),
                cursor_ms,
                &cursor_id[..],
                i64::from(limit)
            ],
            |r| Ok((r.get::<_, [u8; 16]>(0)?, r.get::<_, i64>(1)?)),
        )?;
        for row in rows {
            let (run, code) = row?;
            states
                .entry(run)
                .or_default()
                .push(decode_state(code).ok_or(Error::Corrupt("state_code"))?);
        }
    }
    let runs = out
        .into_iter()
        .map(|row| {
            let state = aggregate(states.get(&row.id).into_iter().flatten().copied());
            row.into_summary(state)
        })
        .collect::<Result<Vec<_>>>()?;
    let next = if more {
        runs.last().map(|r| r.id)
    } else {
        None
    };
    Ok(RunPage { runs, next })
}

struct SummaryRow {
    id: [u8; 16],
    sha: String,
    created: i64,
    trigger: Option<String>,
    ref_name: Option<String>,
    pr_number: Option<i64>,
}

fn summary_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SummaryRow> {
    Ok(SummaryRow {
        id: r.get(0)?,
        sha: r.get(1)?,
        created: r.get(2)?,
        trigger: r.get(3)?,
        ref_name: r.get(4)?,
        pr_number: r.get(5)?,
    })
}

impl SummaryRow {
    fn into_summary(self, state: RunState) -> Result<RunSummary> {
        Ok(RunSummary {
            id: RunId::from_bytes(self.id).map_err(|_| Error::Corrupt("run_id"))?,
            sha: self.sha,
            created: UnixMillis(self.created),
            state,
            trigger: self.trigger,
            ref_name: self.ref_name,
            pr_number: self
                .pr_number
                .map(|n| u64::try_from(n).map_err(|_| Error::Corrupt("pr_number")))
                .transpose()?,
        })
    }
}

pub const PAGE_SQL: &str =
    "SELECT r.id, r.source_sha, r.created_ms, p.trigger, p.ref_name, p.pr_number
     FROM runs r LEFT JOIN run_provenance p ON p.run_id = r.id
     WHERE r.tenant_id = ?1 AND r.repo_id = ?2 AND (r.created_ms, r.id) < (?3, ?4)
     ORDER BY r.created_ms DESC, r.id DESC LIMIT ?5";

pub const REF_PAGE_SQL: &str =
    "SELECT p.run_id, r.source_sha, r.created_ms, p.trigger, p.ref_name, p.pr_number
     FROM run_provenance p JOIN runs r ON r.id = p.run_id
     WHERE p.tenant_id = ?1 AND p.repo_id = ?2 AND p.ref_name = ?3
       AND (p.created_ms, p.run_id) < (?4, ?5)
     ORDER BY p.created_ms DESC, p.run_id DESC LIMIT ?6";

pub const PR_PAGE_SQL: &str =
    "SELECT p.run_id, r.source_sha, r.created_ms, p.trigger, p.ref_name, p.pr_number
     FROM run_provenance p JOIN runs r ON r.id = p.run_id
     WHERE p.tenant_id = ?1 AND p.repo_id = ?2 AND p.pr_number = ?3
       AND (p.created_ms, p.run_id) < (?4, ?5)
     ORDER BY p.created_ms DESC, p.run_id DESC LIMIT ?6";

// The range [prefix, prefix + "g") works because hex digits sort below 'g'.
pub const SHA_PAGE_SQL: &str =
    "SELECT r.id, r.source_sha, r.created_ms, p.trigger, p.ref_name, p.pr_number
     FROM runs r INDEXED BY runs_by_sha LEFT JOIN run_provenance p ON p.run_id = r.id
     WHERE r.tenant_id = ?1 AND r.repo_id = ?2 AND r.source_sha >= ?3 AND r.source_sha < ?4
       AND (r.created_ms, r.id) < (?5, ?6)
     ORDER BY r.created_ms DESC, r.id DESC LIMIT ?7";

pub fn filtered_runs(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    filter: RunFilter<'_>,
    before: Option<RunId>,
    limit: u16,
) -> Result<RunPage> {
    if !(1..=500).contains(&limit) {
        return Err(Error::InvalidInput("page size"));
    }
    let by_provenance = !matches!(filter, RunFilter::Sha(_));
    let (cursor_ms, cursor_id): (i64, [u8; 16]) = match before {
        None => (i64::MAX, [0xff; 16]),
        Some(run) => {
            let sql = if by_provenance {
                "SELECT created_ms FROM run_provenance
                 WHERE run_id = ?1 AND tenant_id = ?2 AND repo_id = ?3"
            } else {
                "SELECT created_ms FROM runs WHERE id = ?1 AND tenant_id = ?2 AND repo_id = ?3"
            };
            let created: i64 = conn
                .prepare_cached(sql)?
                .query_row(
                    params![run.as_bytes(), tenant.as_bytes(), repo.as_bytes()],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(Error::NotFound)?;
            (created, *run.as_bytes())
        }
    };
    let fetch = i64::from(limit) + 1;
    let mut out: Vec<SummaryRow> = Vec::with_capacity(usize::from(limit).min(64));
    match filter {
        RunFilter::Ref(name) => {
            if name.is_empty() || name.len() > 1024 {
                return Err(Error::InvalidInput("ref"));
            }
            let mut stmt = conn.prepare_cached(REF_PAGE_SQL)?;
            let rows = stmt.query_map(
                params![
                    tenant.as_bytes(),
                    repo.as_bytes(),
                    name,
                    cursor_ms,
                    &cursor_id[..],
                    fetch
                ],
                summary_row,
            )?;
            for row in rows {
                out.push(row?);
            }
        }
        RunFilter::Pr(number) => {
            let number = i64::try_from(number)
                .ok()
                .filter(|n| *n > 0)
                .ok_or(Error::InvalidInput("pull request number"))?;
            let mut stmt = conn.prepare_cached(PR_PAGE_SQL)?;
            let rows = stmt.query_map(
                params![
                    tenant.as_bytes(),
                    repo.as_bytes(),
                    number,
                    cursor_ms,
                    &cursor_id[..],
                    fetch
                ],
                summary_row,
            )?;
            for row in rows {
                out.push(row?);
            }
        }
        RunFilter::Sha(prefix) => {
            if !(7..=64).contains(&prefix.len())
                || !prefix
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(Error::InvalidInput("commit prefix"));
            }
            let mut upper = String::with_capacity(prefix.len() + 1);
            upper.push_str(prefix);
            upper.push('g');
            let mut stmt = conn.prepare_cached(SHA_PAGE_SQL)?;
            let rows = stmt.query_map(
                params![
                    tenant.as_bytes(),
                    repo.as_bytes(),
                    prefix,
                    upper,
                    cursor_ms,
                    &cursor_id[..],
                    fetch
                ],
                summary_row,
            )?;
            for row in rows {
                out.push(row?);
            }
        }
    }
    let more = out.len() > usize::from(limit);
    out.truncate(usize::from(limit));
    let mut jobs = conn.prepare_cached("SELECT state_code FROM jobs WHERE run_id = ?1")?;
    let mut codes = Vec::new();
    let mut runs = Vec::with_capacity(out.len());
    for row in out {
        codes.clear();
        let mut rows = jobs.query([&row.id[..]])?;
        while let Some(job) = rows.next()? {
            codes.push(decode_state(job.get(0)?).ok_or(Error::Corrupt("state_code"))?);
        }
        let state = aggregate(codes.iter().copied());
        runs.push(row.into_summary(state)?);
    }
    let next = if more {
        runs.last().map(|r| r.id)
    } else {
        None
    };
    Ok(RunPage { runs, next })
}

pub const PAGE_JOBS_SQL: &str = "SELECT run_id, state_code FROM jobs WHERE run_id IN (
     SELECT id FROM runs
     WHERE tenant_id = ?1 AND repo_id = ?2 AND (created_ms, id) < (?3, ?4)
     ORDER BY created_ms DESC, id DESC LIMIT ?5)";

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
         ORDER BY a.fence DESC LIMIT 1)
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
        hash = fnv(hash, &id);
        hash = fnv(hash, &code.to_le_bytes());
        hash = fnv(hash, &fence.to_le_bytes());
        hash = fnv(hash, &job_cancel.to_le_bytes());
        hash = fnv(hash, &log_state.to_le_bytes());
        any = true;
        finished &= matches!(
            decode_state(code).ok_or(Error::Corrupt("state_code"))?,
            JobState::Terminal(_)
        );
    }
    Ok(RunVersion {
        version: hash,
        finished: finished && any,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
