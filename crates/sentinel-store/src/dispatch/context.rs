//! What an attempt may read of the run around it.

use rusqlite::{Connection, OptionalExtension, params};
use sentinel_core::{
    AttemptId, JobId, JobState, Outcome, RepoId, RunId, TenantId, UnixMillis, WorkerId,
};

use crate::{Error, Result, runs};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobContext {
    pub tenant: TenantId,
    pub run: RunId,
    pub repo: RepoId,
    pub repo_name: String,
    pub job: JobId,
    pub job_name: String,
    pub sha: String,
    pub event: sentinel_pipeline::EventValues,
    pub trust: sentinel_protocol::cache::Trust,
    pub cancelled: bool,
    pub needs: Vec<(String, Outcome)>,
    /// The declared outputs of the jobs in `needs`, by producing job and name.
    pub outputs: Vec<(String, String, String)>,
    /// The run asked for fresh execution of every reusable task.
    pub reuse_fresh: bool,
}

type ContextRow = (
    [u8; 16],
    [u8; 16],
    [u8; 16],
    String,
    [u8; 16],
    String,
    String,
    i64,
    i64,
    i64,
);

/// Nothing that could start work leaves before the acknowledgement is durable, so a lapsed offer never also runs.
pub fn job_context(conn: &Connection, worker: WorkerId, attempt: AttemptId) -> Result<JobContext> {
    let row: Option<ContextRow> = conn
        .prepare_cached(
            "SELECT j.tenant_id, j.run_id, r.repo_id, p.name, j.id, j.name, r.source_sha,
                    j.cancel_requested, j.spec_index, r.reuse_fresh
             FROM attempts a JOIN jobs j ON j.id = a.job_id JOIN runs r ON r.id = j.run_id
             JOIN repos p ON p.id = r.repo_id JOIN workers w ON w.id = a.worker_id
             WHERE a.id = ?1 AND a.worker_id = ?2 AND a.acked_ms IS NOT NULL
               AND a.released_ms IS NULL AND w.revoked_ms IS NULL",
        )?
        .query_row(params![attempt.as_bytes(), worker.as_bytes()], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
                r.get(9)?,
            ))
        })
        .optional()?;
    let Some((tenant, run, repo, repo_name, job, job_name, sha, cancel, index, reuse_fresh)) = row
    else {
        return Err(Error::NotFound);
    };
    let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?;
    let run = RunId::from_bytes(run).map_err(|_| Error::Corrupt("run_id"))?;
    let states = runs::run_jobs(conn, tenant, run)?;
    let spec = runs::get_run_spec(conn, tenant, run)?;
    let compiled = spec
        .pipeline
        .jobs
        .get(usize::try_from(index).map_err(|_| Error::Corrupt("spec_index"))?)
        .ok_or(Error::Corrupt("run_specs.spec"))?;
    let mut needs = Vec::with_capacity(compiled.needs.len());
    let mut outputs: Vec<(String, String, String)> = Vec::new();
    for need in &compiled.needs {
        let upstream = spec
            .pipeline
            .jobs
            .get(usize::from(*need))
            .ok_or(Error::Corrupt("run_specs.spec"))?;
        let state = states
            .get(usize::from(*need))
            .map(|(_, s)| *s)
            .ok_or(Error::Corrupt("run_specs.spec"))?;
        let JobState::Terminal(outcome) = state else {
            return Err(Error::Corrupt("dependency not terminal"));
        };
        needs.push((upstream.name.clone(), outcome));
        // A job that failed for good or was skipped has none to carry. One whose failure is allowed has those of the
        // steps that passed.
        if matches!(outcome, Outcome::Passed | Outcome::AllowedFailure)
            && !upstream.spec.outputs.is_empty()
        {
            let job: [u8; 16] = conn
                .prepare_cached("SELECT id FROM jobs WHERE run_id = ?1 AND name = ?2")?
                .query_row(params![run.as_bytes(), upstream.name.as_str()], |r| {
                    r.get(0)
                })
                .optional()?
                .ok_or(Error::Corrupt("run_specs.spec"))?;
            let job = JobId::from_bytes(job).map_err(|_| Error::Corrupt("job_id"))?;
            for (name, value) in crate::outputs::of_job(conn, tenant, job)? {
                outputs.push((upstream.name.clone(), name, value));
            }
        }
    }
    let event = crate::provenance::event_facts(conn, run)?;
    let repo = RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?;
    Ok(JobContext {
        tenant,
        run,
        repo,
        repo_name,
        job: JobId::from_bytes(job).map_err(|_| Error::Corrupt("job_id"))?,
        job_name,
        sha,
        trust: crate::provenance::cache_trust(conn, run, repo)?,
        event,
        cancelled: cancel != 0,
        needs,
        outputs,
        reuse_fresh: reuse_fresh != 0,
    })
}

/// One artifact a job this attempt needs published, resolved for the controller to stream: whose it is, and the
/// manifest the publication recorded. Every check is the publication's own: the attempt is held by this worker, the
/// producing job is one this job needs, the job declares the handoff, and the artifact is captured and unexpired.
pub struct HandoffSource {
    pub tenant: TenantId,
    pub manifest: String,
    pub version: u64,
}

pub fn handoff_source(
    conn: &Connection,
    worker: WorkerId,
    attempt: AttemptId,
    from: &str,
    artifact: &str,
    now: UnixMillis,
) -> Result<HandoffSource> {
    let row: Option<([u8; 16], [u8; 16], i64)> = conn
        .prepare_cached(
            "SELECT j.tenant_id, j.run_id, j.spec_index
             FROM attempts a JOIN jobs j ON j.id = a.job_id JOIN workers w ON w.id = a.worker_id
             WHERE a.id = ?1 AND a.worker_id = ?2 AND a.acked_ms IS NOT NULL
               AND a.released_ms IS NULL AND w.revoked_ms IS NULL",
        )?
        .query_row(params![attempt.as_bytes(), worker.as_bytes()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    let Some((tenant, run, index)) = row else {
        return Err(Error::NotFound);
    };
    let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?;
    let run = RunId::from_bytes(run).map_err(|_| Error::Corrupt("run_id"))?;
    let spec = runs::get_run_spec(conn, tenant, run)?;
    let compiled = spec
        .pipeline
        .jobs
        .get(usize::try_from(index).map_err(|_| Error::Corrupt("spec_index"))?)
        .ok_or(Error::Corrupt("run_specs.spec"))?;
    // The job must declare this handoff, and the producing job must be one it needs: a job cannot read an artifact
    // it never declared, whatever it names.
    let declared = compiled
        .spec
        .handoff
        .iter()
        .any(|h| h.from == from && h.artifact == artifact);
    if !declared {
        return Err(Error::Forbidden);
    }
    let published = crate::artifacts::captured(conn, tenant, run, from, artifact)?;
    if published.pinned_ms.is_none() && published.retain_until_ms <= now {
        return Err(Error::NotFound);
    }
    let version = published
        .manifest_version
        .ok_or_else(|| Error::Corrupt("artifact manifest"))?;
    Ok(HandoffSource {
        tenant,
        manifest: published.manifest(),
        version,
    })
}

pub fn is_held(conn: &Connection, worker: WorkerId, attempt: AttemptId) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM attempts a JOIN workers w ON w.id = a.worker_id
                           WHERE a.id = ?1 AND a.worker_id = ?2 AND a.released_ms IS NULL
                             AND w.revoked_ms IS NULL)",
        )?
        .query_row(params![attempt.as_bytes(), worker.as_bytes()], |r| r.get(0))?)
}

pub fn attempt_scope(
    conn: &Connection,
    worker: WorkerId,
    attempt: AttemptId,
) -> Result<(TenantId, RunId, JobId, u32)> {
    let Some((tenant, run, job, index)) = conn
        .prepare_cached(
            "SELECT j.tenant_id, j.run_id, j.id, j.spec_index
             FROM attempts a JOIN jobs j ON j.id = a.job_id JOIN workers w ON w.id = a.worker_id
             WHERE a.id = ?1 AND a.worker_id = ?2 AND a.released_ms IS NULL
               AND w.revoked_ms IS NULL",
        )?
        .query_row(params![attempt.as_bytes(), worker.as_bytes()], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })
        .optional()?
    else {
        return Err(Error::NotFound);
    };
    Ok((
        TenantId::from_bytes(
            <[u8; 16]>::try_from(tenant.as_slice()).map_err(|_| Error::Corrupt("tenant_id"))?,
        )
        .map_err(|_| Error::Corrupt("tenant_id"))?,
        RunId::from_bytes(
            <[u8; 16]>::try_from(run.as_slice()).map_err(|_| Error::Corrupt("run_id"))?,
        )
        .map_err(|_| Error::Corrupt("run_id"))?,
        JobId::from_bytes(
            <[u8; 16]>::try_from(job.as_slice()).map_err(|_| Error::Corrupt("job_id"))?,
        )
        .map_err(|_| Error::Corrupt("job_id"))?,
        u32::try_from(index).map_err(|_| Error::Corrupt("spec_index"))?,
    ))
}

pub fn cache_scope(
    conn: &Connection,
    worker: WorkerId,
    attempt: AttemptId,
    released_since: Option<UnixMillis>,
) -> Result<(TenantId, RepoId, sentinel_protocol::cache::Trust)> {
    let row: Option<([u8; 16], [u8; 16], [u8; 16])> = conn
        .prepare_cached(
            "SELECT j.tenant_id, j.run_id, r.repo_id
             FROM attempts a JOIN jobs j ON j.id = a.job_id JOIN runs r ON r.id = j.run_id
             JOIN workers w ON w.id = a.worker_id
             WHERE a.id = ?1 AND a.worker_id = ?2 AND w.revoked_ms IS NULL
               AND (a.freed_ms IS NULL OR (?3 IS NOT NULL AND a.freed_ms >= ?3))",
        )?
        .query_row(
            params![
                attempt.as_bytes(),
                worker.as_bytes(),
                released_since.map(|t| t.0)
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let (tenant, run, repo) = row.ok_or(Error::NotFound)?;
    let run = RunId::from_bytes(run).map_err(|_| Error::Corrupt("run_id"))?;
    let repo = RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?;
    Ok((
        TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?,
        repo,
        crate::provenance::cache_trust(conn, run, repo)?,
    ))
}

/// Whether a cache this worker stored can help another one: a machine that may get jobs of the organization and is of
/// the same architecture, for which the cache was made.
pub fn cache_has_other_takers(
    conn: &Connection,
    worker: WorkerId,
    tenant: TenantId,
) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM
                 (SELECT id FROM pools WHERE owner_tenant_id = ?2
                  UNION ALL SELECT pool_id FROM pool_grants WHERE tenant_id = ?2) p
             JOIN workers w ON w.pool_id = p.id
             WHERE w.id <> ?1 AND w.revoked_ms IS NULL AND w.uninstall_ms IS NULL
               AND w.arch = (SELECT arch FROM workers WHERE id = ?1))",
        )?
        .query_row(params![worker.as_bytes(), tenant.as_bytes()], |r| r.get(0))?)
}

/// Holds after the attempt was released, so that a late log end still completes the log. Artifacts are part of the
/// verdict and need [`is_held`].
pub fn attempt_log_scope(
    conn: &Connection,
    worker: WorkerId,
    attempt: AttemptId,
) -> Result<(RunId, JobId)> {
    let Some((run, job)) = conn
        .prepare_cached(
            "SELECT j.run_id, j.id FROM attempts a JOIN jobs j ON j.id = a.job_id
             JOIN workers w ON w.id = a.worker_id
             WHERE a.id = ?1 AND a.worker_id = ?2 AND w.revoked_ms IS NULL
               AND a.log_expired_ms IS NULL",
        )?
        .query_row(params![attempt.as_bytes(), worker.as_bytes()], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
        })
        .optional()?
    else {
        return Err(Error::NotFound);
    };
    Ok((
        RunId::from_bytes(
            <[u8; 16]>::try_from(run.as_slice()).map_err(|_| Error::Corrupt("run_id"))?,
        )
        .map_err(|_| Error::Corrupt("run_id"))?,
        JobId::from_bytes(
            <[u8; 16]>::try_from(job.as_slice()).map_err(|_| Error::Corrupt("job_id"))?,
        )
        .map_err(|_| Error::Corrupt("job_id"))?,
    ))
}

pub fn spec_bytes(conn: &Connection, worker: WorkerId, attempt: AttemptId) -> Result<Vec<u8>> {
    conn.prepare_cached(
        "SELECT s.spec FROM attempts a JOIN jobs j ON j.id = a.job_id
         JOIN run_specs s ON s.run_id = j.run_id JOIN workers w ON w.id = a.worker_id
         WHERE a.id = ?1 AND a.worker_id = ?2 AND a.acked_ms IS NOT NULL
           AND a.released_ms IS NULL AND w.revoked_ms IS NULL",
    )?
    .query_row(params![attempt.as_bytes(), worker.as_bytes()], |r| r.get(0))
    .optional()?
    .ok_or(Error::NotFound)
}
