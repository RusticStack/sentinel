use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{
    Actor, Event, JobControl, JobId, JobState, RepoId, RunId, TenantId, UnixMillis, UserId,
};
use sentinel_pipeline::{
    EventValues,
    expr::{Context, DependencySummary, HashFilesError, Lookup, Phase, Value},
    run::RunSpec,
};

use crate::{
    Error, Result, approvals,
    codec::{TERMINAL_BASE, decode_state, encode_state},
    dispatch, jobs, provenance,
};

pub const DEFAULT_PRIORITY: u8 = 5;

pub fn create_run(
    tx: &Transaction<'_>,
    tenant: TenantId,
    repo: RepoId,
    run: RunId,
    spec: &RunSpec,
    now: UnixMillis,
) -> Result<Vec<JobId>> {
    create_run_without(tx, tenant, repo, run, spec, &[], now)
}

/// A run whose change does not concern the jobs marked in `left_out`, by their place in the pipeline: they are skipped when
/// their turn comes.
pub fn create_run_without(
    tx: &Transaction<'_>,
    tenant: TenantId,
    repo: RepoId,
    run: RunId,
    spec: &RunSpec,
    left_out: &[bool],
    now: UnixMillis,
) -> Result<Vec<JobId>> {
    crate::sources::validate_source(tx, repo, &spec.source)?;
    jobs::insert_run(tx, tenant, repo, run, &spec.source.sha, now)?;
    // Only a named pipeline states one, so the insert for every other run is untouched.
    if let Some(name) = spec.pipeline.name.as_deref() {
        tx.prepare_cached("UPDATE runs SET pipeline = ?2 WHERE id = ?1")?
            .execute(params![run.as_bytes(), name])?;
    }
    let bytes = spec.encode().map_err(Error::Spec)?;
    tx.prepare_cached("INSERT INTO run_specs(run_id, tenant_id, spec) VALUES (?1, ?2, ?3)")?
        .execute(params![run.as_bytes(), tenant.as_bytes(), bytes])?;
    let mut ids = Vec::with_capacity(spec.pipeline.jobs.len());
    let group = create_group(tx, tenant, repo, run, spec)?;
    let mut mark_index = tx.prepare_cached(
        "UPDATE jobs SET spec_index = ?1, cpu_millis = ?3, memory_bytes = ?4, timeout_ms = ?5,
                disk_bytes = ?6, arch = ?7, labels = ?8, concurrency_group = ?9,
                runtime = ?10, locks = ?11, skip = ?12, repeatable = ?13, may_fail = ?14
         WHERE id = ?2",
    )?;
    let mut insert_lock = tx.prepare_cached(
        "INSERT INTO job_locks(tenant_id, job_id, name, wait_ms) VALUES (?1, ?2, ?3, ?4)",
    )?;
    for (index, job) in spec.pipeline.jobs.iter().enumerate() {
        let id = JobId::new();
        let left_out = left_out.get(index).copied().unwrap_or(false);
        jobs::insert_job(
            tx,
            tenant,
            run,
            id,
            &job.name,
            DEFAULT_PRIORITY,
            index as i64,
        )?;
        mark_index.execute(params![
            index as i64,
            id.as_bytes(),
            i64::from(job.spec.resources.cpu_millis),
            i64::try_from(job.spec.resources.memory_bytes)
                .map_err(|_| Error::InvalidInput("memory_bytes"))?,
            i64::try_from(job.spec.timeout_secs)
                .map_err(|_| Error::InvalidInput("timeout"))?
                .saturating_mul(1000),
            i64::try_from(job.spec.resources.disk_bytes)
                .map_err(|_| Error::InvalidInput("disk_bytes"))?,
            job_arch(job.spec.runs_on.arch),
            dispatch::encode_labels(&job.spec.runs_on.labels)?,
            group,
            dispatch::job_runtime(&job.spec),
            job.spec.locks.len() as i64,
            left_out.then_some(SkipReason::Paths.code()),
            job.spec.repeatable,
            job.spec.may_fail,
        ])?;
        // The resources outlive this transaction only as rows: the placement statement and the bound
        // sweep read them, never the spec.
        for lock in &job.spec.locks {
            insert_lock.execute(params![
                tenant.as_bytes(),
                id.as_bytes(),
                lock.name,
                i64::try_from(lock.wait_secs)
                    .map_err(|_| Error::InvalidInput("lock wait"))?
                    .saturating_mul(1000),
            ])?;
        }
        if let Some(image) = spec.images.get(index) {
            let name = image.repository();
            let name = dispatch::prefetch_name(&name).then_some(name);
            if image.digest.is_some() || name.is_some() {
                tx.prepare_cached(
                    "UPDATE jobs SET image_digest = COALESCE(?1, image_digest), image_name = ?2
                     WHERE id = ?3",
                )?
                .execute(params![image.digest, name, id.as_bytes()])?;
            }
        }
        if let Some(approval) = &job.spec.approval {
            approvals::declare(tx, tenant, id, approval)?;
        }
        // A job with an `if` starts blocked: its condition reads the run's event, recorded after this transaction.
        if job.needs.is_empty() && job.spec.condition.is_none() && !left_out {
            approvals::proceed(tx, tenant, id, now)?;
        }
        ids.push(id);
    }
    if let (Some(group), Some(concurrency)) = (group.as_deref(), spec.pipeline.concurrency.as_ref())
        && concurrency.cancel_in_progress
    {
        supersede(tx, tenant, repo, run, group, now)?;
    }
    Ok(ids)
}

/// Why a job was skipped. `Paths` is decided when the run is created and stays through a rerun of the jobs before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SkipReason {
    /// No file changed that its `paths`, or those of its pipeline, name.
    Paths = 1,
    /// Its own `if` was false.
    Condition = 2,
    /// A job it needs did not pass.
    Dependency = 3,
    /// The run was canceled before its turn.
    Canceled = 4,
}

impl SkipReason {
    pub const fn code(self) -> i64 {
        self as i64
    }

    pub(crate) fn decode(code: Option<i64>) -> Result<Option<Self>> {
        Ok(match code {
            None => None,
            Some(1) => Some(Self::Paths),
            Some(2) => Some(Self::Condition),
            Some(3) => Some(Self::Dependency),
            Some(4) => Some(Self::Canceled),
            Some(_) => return Err(Error::Corrupt("jobs.skip")),
        })
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Paths => "paths",
            Self::Condition => "condition",
            Self::Dependency => "dependency",
            Self::Canceled => "canceled",
        }
    }
}

pub(crate) fn set_skip(
    tx: &Transaction<'_>,
    tenant: TenantId,
    job: JobId,
    why: SkipReason,
) -> Result<()> {
    tx.prepare_cached("UPDATE jobs SET skip = ?1 WHERE id = ?2 AND tenant_id = ?3")?
        .execute(params![why.code(), job.as_bytes(), tenant.as_bytes()])?;
    Ok(())
}

/// The jobs of a run that its change does not concern.
pub(crate) fn left_out(conn: &Connection, tenant: TenantId, run: RunId) -> Result<Vec<JobId>> {
    conn.prepare_cached("SELECT id FROM jobs WHERE run_id = ?1 AND tenant_id = ?2 AND skip = 1")?
        .query_map(params![run.as_bytes(), tenant.as_bytes()], |r| {
            r.get::<_, [u8; 16]>(0)
        })?
        .map(|id| JobId::from_bytes(id?).map_err(|_| Error::Corrupt("job_id")))
        .collect()
}

/// The commit of the newest run of this pipeline for a push to `branch` in which nothing failed. Such a run left out only
/// jobs that nothing concerned since the one before it, so every job was fine at this commit or at one that is the same to
/// it. The run of another `file` had other jobs and says nothing about these. `None` when the last [`GOOD_WITHIN`]
/// pushes have none.
pub fn last_good_commit(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    branch: &str,
    pipeline: Option<&str>,
    file: &str,
) -> Result<Option<String>> {
    Ok(conn
        .prepare_cached(LAST_GOOD_SQL)?
        .query_row(
            params![
                tenant.as_bytes(),
                repo.as_bytes(),
                branch,
                pipeline,
                file,
                GOOD_WITHIN
            ],
            |r| r.get(0),
        )
        .optional()?)
}

const GOOD_WITHIN: i64 = 200;

// The states are passed and skipped. A run with an allowed failure is not among them: the job that failed would be left out
// of the next one, which would then look as if everything had passed.
const LAST_GOOD_SQL: &str = "SELECT source_sha FROM (
        SELECT r.source_sha, r.state, r.created_ms
        FROM run_provenance p INDEXED BY provenance_by_branch CROSS JOIN runs r ON r.id = p.run_id
        WHERE p.tenant_id = ?1 AND p.repo_id = ?2 AND p.ref_name = ?3
          AND p.trigger NOT IN ('pull_request', 'merge_group')
          AND p.trigger = 'push' AND r.pipeline IS ?4 AND p.pipeline_path = ?5
        ORDER BY p.created_ms DESC LIMIT ?6)
    WHERE state IN (16, 17) ORDER BY created_ms DESC LIMIT 1";

/// Spelled as `workers.arch` is, because placement compares the two as text.
fn job_arch(arch: Option<sentinel_pipeline::schema::Arch>) -> Option<&'static str> {
    match arch {
        Some(sentinel_pipeline::schema::Arch::Amd64) => Some("x86_64"),
        Some(sentinel_pipeline::schema::Arch::Arm64) => Some("aarch64"),
        None => None,
    }
}

const MAX_GROUP_BYTES: usize = 256;

struct RunContext<'a> {
    repo: RepoId,
    repo_name: String,
    run: RunId,
    sha: String,
    event: Option<EventValues>,
    inputs: &'a [(String, sentinel_pipeline::InputValue)],
}

impl Context for RunContext<'_> {
    fn phase(&self) -> Phase {
        Phase::Dispatch
    }

    fn lookup(&self, path: &[String]) -> Lookup {
        let key: Vec<&str> = path.iter().map(String::as_str).collect();
        match key.as_slice() {
            ["event", "sha"] => Lookup::Value(Value::Str(self.sha.clone())),
            ["event", field] => self
                .event
                .as_ref()
                .and_then(|event| event.lookup(field, &self.sha))
                .map_or(Lookup::Unresolved, Lookup::Value),
            ["repo", "id"] => Lookup::Value(Value::Str(self.repo.to_string())),
            ["repo", "name"] => Lookup::Value(Value::Str(self.repo_name.clone())),
            ["run", "id"] => Lookup::Value(Value::Str(self.run.to_string())),
            ["inputs", name] => match self.inputs.iter().find(|(n, _)| n == name) {
                Some((_, value)) => Lookup::Value(value.expr_value()),
                None => Lookup::Unresolved,
            },
            _ => Lookup::Unresolved,
        }
    }

    fn dependency_summary(&self) -> Option<DependencySummary> {
        None
    }

    fn cancelled(&self) -> Option<bool> {
        Some(false)
    }

    fn hash_files(&self, _patterns: &[&str]) -> std::result::Result<String, HashFilesError> {
        Err(HashFilesError::UnsupportedPlatform)
    }
}

fn render_group(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    run: RunId,
    spec: &RunSpec,
    event: Option<EventValues>,
) -> Result<Option<String>> {
    let Some(concurrency) = spec.pipeline.concurrency.as_ref() else {
        return Ok(None);
    };
    let repo_name: String = conn
        .prepare_cached("SELECT name FROM repos WHERE id = ?1 AND tenant_id = ?2")?
        .query_row(params![repo.as_bytes(), tenant.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::NotFound)?;
    let context = RunContext {
        repo,
        repo_name,
        run,
        sha: spec.source.sha.clone(),
        event,
        inputs: &spec.inputs,
    };
    // A template that does not evaluate leaves the run without a group: it neither waits for a run nor supersedes one.
    let Ok(rendered) = concurrency.group.render(&context, MAX_GROUP_BYTES) else {
        return Ok(None);
    };
    // Two pipelines of one repository never share a group, whatever their templates render to: the
    // name is part of the scope, as it is part of the check identity. An unnamed pipeline keeps the
    // group it always had, byte for byte.
    Ok(match spec.pipeline.name.as_deref() {
        None => Some(rendered),
        Some(name) => {
            let mut scoped = String::with_capacity(name.len() + rendered.len() + 2);
            scoped.push_str(name);
            scoped.push_str(": ");
            scoped.push_str(&rendered);
            Some(scoped)
        }
    })
}

/// A run created before its event is recorded has no `event.*` to render a group from. The group stays unset rather than
/// guessed until [`apply_concurrency`].
fn create_group(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    run: RunId,
    spec: &RunSpec,
) -> Result<Option<String>> {
    if spec.pipeline.concurrency.is_none() {
        return Ok(None);
    }
    match provenance::of_run(conn, run)? {
        Some(_) => {
            let event = provenance::event_facts(conn, run)?;
            render_group(conn, tenant, repo, run, spec, Some(event))
        }
        None => render_group(conn, tenant, repo, run, spec, None),
    }
}

pub fn apply_concurrency(
    tx: &Transaction<'_>,
    tenant: TenantId,
    run: RunId,
    now: UnixMillis,
) -> Result<()> {
    let spec = get_run_spec(tx, tenant, run)?;
    let Some(concurrency) = spec.pipeline.concurrency.as_ref() else {
        return Ok(());
    };
    let repo: [u8; 16] = tx
        .prepare_cached("SELECT repo_id FROM runs WHERE id = ?1 AND tenant_id = ?2")?
        .query_row(params![run.as_bytes(), tenant.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::NotFound)?;
    let repo = RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?;
    let event = provenance::event_facts(tx, run)?;
    let Some(group) = render_group(tx, tenant, repo, run, &spec, Some(event))? else {
        return Ok(());
    };
    tx.prepare_cached(
        "UPDATE jobs SET concurrency_group = ?1 WHERE run_id = ?2 AND tenant_id = ?3
           AND (concurrency_group IS NULL OR concurrency_group <> ?1)",
    )?
    .execute(params![group, run.as_bytes(), tenant.as_bytes()])?;
    if concurrency.cancel_in_progress {
        supersede(tx, tenant, repo, run, &group, now)?;
    }
    Ok(())
}

/// The unfinished older runs of one concurrency group. The index holds live jobs only, so the cost follows the work in
/// flight and never the repository's history.
const SUPERSEDED_SQL: &str =
    "SELECT DISTINCT r.id FROM jobs j INDEXED BY jobs_live_group JOIN runs r ON r.id = j.run_id
     WHERE j.tenant_id = ?1 AND j.repo_id = ?2 AND j.concurrency_group = ?4 AND j.state_code < 16
       AND r.id <> ?3 AND r.created_ms <= (SELECT created_ms FROM runs WHERE id = ?3)";
const _: () = assert!(
    TERMINAL_BASE == 16,
    "SUPERSEDED_SQL hardcodes the first terminal state, as the index it reads does"
);

// `<=`, not `<`: runs created in the same millisecond must still supersede one another.
fn supersede(
    tx: &Transaction<'_>,
    tenant: TenantId,
    repo: RepoId,
    run: RunId,
    group: &str,
    now: UnixMillis,
) -> Result<usize> {
    let live: Vec<[u8; 16]> = tx
        .prepare_cached(SUPERSEDED_SQL)?
        .query_map(
            params![tenant.as_bytes(), repo.as_bytes(), run.as_bytes(), group],
            |r| r.get::<_, [u8; 16]>(0),
        )?
        .collect::<std::result::Result<_, _>>()?;
    let mut cancelled = 0;
    for old in live {
        let old = RunId::from_bytes(old).map_err(|_| Error::Corrupt("run_id"))?;
        // One that a person canceled before stays theirs.
        tx.prepare_cached(
            "UPDATE runs SET replaced_by = ?3 WHERE id = ?1 AND tenant_id = ?2 AND cancel_requested = 0",
        )?
        .execute(params![old.as_bytes(), tenant.as_bytes(), run.as_bytes()])?;
        cancelled += dispatch::cancel_run(tx, tenant, old, now)?;
    }
    Ok(cancelled)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedImage {
    pub digest: String,
    pub platform: String,
}

pub fn resolve_image(
    tx: &Transaction<'_>,
    tenant: TenantId,
    job: JobId,
    digest: &str,
    platform: &str,
) -> Result<()> {
    sentinel_pipeline::run::ImageRef::parse(&format!("x@{digest}"))
        .map_err(|_| Error::InvalidInput("image digest"))?;
    if !(5..=64).contains(&platform.len())
        || !platform
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'/' || b == b'-')
        || !platform.contains('/')
    {
        return Err(Error::InvalidInput("image platform"));
    }
    let current: Option<(Option<String>, Option<String>)> = tx
        .prepare_cached(
            "SELECT image_digest, image_platform FROM jobs WHERE id = ?1 AND tenant_id = ?2",
        )?
        .query_row(params![job.as_bytes(), tenant.as_bytes()], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let Some((stored_digest, stored_platform)) = current else {
        return Err(Error::NotFound);
    };
    if stored_platform.is_some() || stored_digest.as_deref().is_some_and(|d| d != digest) {
        return Err(Error::Conflict);
    }
    tx.prepare_cached(
        "UPDATE jobs SET image_digest = ?3, image_platform = ?4 WHERE id = ?1 AND tenant_id = ?2",
    )?
    .execute(params![job.as_bytes(), tenant.as_bytes(), digest, platform])?;
    Ok(())
}

/// Each job's digest and platform, in job order. Every tag, a service's too, has to be resolved into the spec before.
pub fn pinned_images(spec: &RunSpec) -> Result<Vec<(String, String)>> {
    if !spec
        .services
        .iter()
        .flatten()
        .all(|image| image.is_pinned())
    {
        return Err(Error::Unresolved);
    }
    let mut out = Vec::with_capacity(spec.pipeline.jobs.len());
    for (job, image) in spec.pipeline.jobs.iter().zip(&spec.images) {
        let digest = image.digest.clone().ok_or(Error::Unresolved)?;
        let runs_on = &job.spec.runs_on;
        let os = runs_on
            .os
            .map_or("linux", sentinel_pipeline::schema::Os::as_str);
        let arch = match runs_on.arch {
            Some(sentinel_pipeline::schema::Arch::Arm64) => "arm64",
            _ => "amd64",
        };
        out.push((digest, format!("{os}/{arch}")));
    }
    Ok(out)
}

pub fn resolved_image(conn: &Connection, tenant: TenantId, job: JobId) -> Result<ResolvedImage> {
    let row: Option<(Option<String>, Option<String>)> = conn
        .prepare_cached(
            "SELECT image_digest, image_platform FROM jobs WHERE id = ?1 AND tenant_id = ?2",
        )?
        .query_row(params![job.as_bytes(), tenant.as_bytes()], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    match row {
        None => Err(Error::NotFound),
        Some((Some(digest), Some(platform))) => Ok(ResolvedImage { digest, platform }),
        Some(_) => Err(Error::Unresolved),
    }
}

/// What the image name of a job, or of one of its services, meant when its run was created.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobImage {
    pub job: String,
    /// Absent for the image of the job itself.
    pub service: Option<String>,
    /// As the pipeline names it.
    pub image: String,
    pub digest: Option<String>,
    pub platform: Option<String>,
}

pub fn images(conn: &Connection, tenant: TenantId, run: RunId) -> Result<Vec<JobImage>> {
    let spec = get_run_spec(conn, tenant, run)?;
    let mut stmt = conn.prepare_cached(
        "SELECT name, spec_index, image_digest, image_platform FROM jobs
         WHERE run_id = ?1 AND tenant_id = ?2 ORDER BY spec_index",
    )?;
    let mut rows = stmt.query(params![run.as_bytes(), tenant.as_bytes()])?;
    let mut images = Vec::with_capacity(spec.pipeline.jobs.len());
    while let Some(row) = rows.next()? {
        let index = usize::try_from(row.get::<_, i64>(1)?).unwrap_or(usize::MAX);
        let job = spec
            .pipeline
            .jobs
            .get(index)
            .ok_or(Error::Corrupt("job spec index"))?;
        let (name, platform): (String, Option<String>) = (row.get(0)?, row.get(3)?);
        images.push(JobImage {
            job: name.clone(),
            service: None,
            image: sentinel_pipeline::schema::shown_image(&job.spec.image).to_owned(),
            digest: row.get(2)?,
            platform: platform.clone(),
        });
        for (service, image) in job.spec.services.iter().zip(&spec.services[index]) {
            images.push(JobImage {
                job: name.clone(),
                service: Some(service.name.clone()),
                image: service.image.clone(),
                digest: image.digest.clone(),
                platform: platform.clone(),
            });
        }
    }
    Ok(images)
}

pub fn get_run_spec(conn: &Connection, tenant: TenantId, run: RunId) -> Result<RunSpec> {
    let bytes: Vec<u8> = conn
        .prepare_cached("SELECT spec FROM run_specs WHERE run_id = ?1 AND tenant_id = ?2")?
        .query_row(params![run.as_bytes(), tenant.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::NotFound)?;
    RunSpec::decode(&bytes).map_err(|_| Error::Corrupt("run_specs.spec"))
}

pub fn run_jobs(conn: &Connection, tenant: TenantId, run: RunId) -> Result<Vec<(JobId, JobState)>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, state_code FROM jobs WHERE run_id = ?1 AND tenant_id = ?2 ORDER BY spec_index",
    )?;
    let rows = stmt.query_map(params![run.as_bytes(), tenant.as_bytes()], |r| {
        Ok((r.get::<_, [u8; 16]>(0)?, r.get::<_, i64>(1)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (id, code) = row?;
        out.push((
            JobId::from_bytes(id).map_err(|_| Error::Corrupt("job_id"))?,
            decode_state(code).ok_or(Error::Corrupt("state_code"))?,
        ));
    }
    Ok(out)
}

// The fence is kept: the next lease advances it, so a late completion from the old attempt stays stale.
pub fn rerun_job(
    tx: &Transaction<'_>,
    tenant: TenantId,
    job: JobId,
    by: UserId,
    now: UnixMillis,
) -> Result<JobState> {
    let run = dispatch::run_of(tx, tenant, job)?;
    let states = run_jobs(tx, tenant, run)?;
    let index = states
        .iter()
        .position(|(id, _)| *id == job)
        .ok_or(Error::Corrupt("run jobs"))?;
    let mut again = rerun(tx, tenant, run, &states, &[index], by, now)?;
    Ok(again.pop().ok_or(Error::Corrupt("run jobs"))?.1)
}

/// Puts every job of a run that failed, timed out or was lost to its worker back to work, and what was skipped because of
/// them behind them. A job whose failure is allowed stays as it is: its run did not fail by it. A job whose
/// cancellation was asked for stays as it is. `Conflict` when that leaves no job.
pub fn rerun_failed(
    tx: &Transaction<'_>,
    tenant: TenantId,
    run: RunId,
    by: UserId,
    now: UnixMillis,
) -> Result<Vec<(JobId, JobState)>> {
    use sentinel_core::Outcome as O;
    let mut failed = Vec::new();
    for (index, (_, row)) in jobs::for_run(tx, tenant, run)?.iter().enumerate() {
        if matches!(
            row.state,
            JobState::Terminal(O::Failed | O::TimedOut | O::InfraFailed)
        ) && !row.cancel_requested
        {
            failed.push(index);
        }
    }
    if failed.is_empty() {
        return Err(Error::Conflict);
    }
    let states = run_jobs(tx, tenant, run)?;
    rerun(tx, tenant, run, &states, &failed, by, now)
}

/// Puts every job of a finished run back to work, whatever became of it; one that its condition skipped is decided again
/// when a job it needs is among them. `Conflict` while the run goes on, and for one that somebody canceled: a canceled job
/// does not run again, and without it this would be a part of the run.
pub fn rerun_all(
    tx: &Transaction<'_>,
    tenant: TenantId,
    run: RunId,
    by: UserId,
    now: UnixMillis,
) -> Result<Vec<(JobId, JobState)>> {
    let mut every = Vec::new();
    for (index, (_, row)) in jobs::for_run(tx, tenant, run)?.iter().enumerate() {
        match row.state {
            JobState::Terminal(_) if row.cancel_requested => return Err(Error::Conflict),
            JobState::Terminal(sentinel_core::Outcome::Skipped) => {}
            JobState::Terminal(_) => every.push(index),
            _ => return Err(Error::Conflict),
        }
    }
    if every.is_empty() {
        return Err(Error::Conflict);
    }
    let states = run_jobs(tx, tenant, run)?;
    rerun(tx, tenant, run, &states, &every, by, now)
}

/// Resets the `chosen` jobs, ascending indexes into `states`, and returns the state of each.
fn rerun(
    tx: &Transaction<'_>,
    tenant: TenantId,
    run: RunId,
    states: &[(JobId, JobState)],
    chosen: &[usize],
    by: UserId,
    now: UnixMillis,
) -> Result<Vec<(JobId, JobState)>> {
    begin_again(tx, tenant, run, now)?;
    let skipped = JobState::Terminal(sentinel_core::Outcome::Skipped);
    let first = *chosen.first().ok_or(Error::InvalidInput("jobs"))?;
    // Only a job behind another one needs the pipeline to say so.
    let moves = |state: JobState| {
        state == skipped
            || matches!(
                state,
                JobState::Blocked | JobState::Queued | JobState::Leased
            )
    };
    let spec = if chosen.len() > 1 || states[first + 1..].iter().any(|(_, s)| moves(*s)) {
        Some(get_run_spec(tx, tenant, run)?)
    } else {
        None
    };
    let mut revive = tx.prepare_cached(
        "UPDATE jobs SET state_code = ?1, failure_class = NULL, queued_ms = NULL,
            leased_ms = NULL, preparing_ms = NULL, running_ms = NULL, finalizing_ms = NULL,
            terminal_ms = NULL, skip = CASE skip WHEN 1 THEN 1 END,
            approval = MIN(approval, 1)
         WHERE id = ?2 AND tenant_id = ?3 AND state_code = ?4 AND cancel_requested = 0",
    )?;
    let mut again = vec![false; states.len()];
    let mut out = Vec::with_capacity(chosen.len());
    for (index, &(job, state)) in states.iter().enumerate().skip(first) {
        let behind = match &spec {
            None => false,
            Some(spec) => spec
                .pipeline
                .jobs
                .get(index)
                .ok_or(Error::Corrupt("run_specs.spec"))?
                .needs
                .iter()
                .any(|need| again.get(usize::from(*need)).copied().unwrap_or(false)),
        };
        if chosen.binary_search(&index).is_ok() {
            let row = jobs::get_job(tx, tenant, job)?;
            let mut control = JobControl {
                state: row.state,
                fence: row.fence,
                cancel_requested: row.cancel_requested,
                may_fail: row.may_fail,
            };
            let mut next = control.apply(Actor::Controller, Event::Rerun)?;
            if behind {
                next = JobState::Blocked;
            }
            let next = reset_terminal_job(tx, tenant, job, &row, next, now, Some(by))?;
            out.push((job, next));
        } else {
            if behind
                && matches!(state, JobState::Blocked | JobState::Queued)
                && approvals::withdraw_unused(tx, tenant, job)?
            {
                crate::checks::record_job(tx, tenant, job, now)?;
                continue;
            }
            if behind && state == JobState::Leased {
                approvals::outdate_offered(tx, tenant, job)?;
            }
            if state != skipped
                || !behind
                || revive.execute(params![
                    encode_state(JobState::Blocked),
                    job.as_bytes(),
                    tenant.as_bytes(),
                    encode_state(skipped),
                ])? != 1
            {
                continue;
            }
            put_back(tx, tenant, job, state, Some(by))?;
        }
        again[index] = true;
        crate::checks::record_job(tx, tenant, job, now)?;
    }
    tx.prepare_cached(
        "UPDATE runs SET cancel_requested = 0
         WHERE id = ?1 AND tenant_id = ?2 AND cancel_requested = 1",
    )?
    .execute(params![run.as_bytes(), tenant.as_bytes()])?;
    // A rerun exists to execute again: it never serves a result sealed by an earlier attempt of the same task.
    force_fresh(tx, tenant, run)?;
    Ok(out)
}

/// Before a job of a finished run is reset: the run's length counts from now on.
pub(crate) fn begin_again(
    tx: &Transaction<'_>,
    tenant: TenantId,
    run: RunId,
    now: UnixMillis,
) -> Result<()> {
    tx.prepare_cached(
        "UPDATE runs SET rerun_ms = ?3, replaced_by = NULL WHERE id = ?1 AND tenant_id = ?2 AND state >= ?4",
    )?
    .execute(params![
        run.as_bytes(),
        tenant.as_bytes(),
        now.0,
        TERMINAL_BASE
    ])?;
    Ok(())
}

/// Marks a run as asking for fresh execution of every task it carries. Idempotent, and scoped to the run:
/// no entry another run sealed is touched, and nothing is re-sealed by the forced run itself.
pub fn force_fresh(tx: &Transaction<'_>, tenant: TenantId, run: RunId) -> Result<()> {
    tx.prepare_cached("UPDATE runs SET reuse_fresh = 1 WHERE id = ?1 AND tenant_id = ?2")?
        .execute(params![run.as_bytes(), tenant.as_bytes()])?;
    Ok(())
}

/// Keeps how a job had ended that goes back to work, and who asked for it.
fn put_back(
    tx: &Transaction<'_>,
    tenant: TenantId,
    job: JobId,
    ended: JobState,
    by: Option<UserId>,
) -> Result<()> {
    // Called off before a worker took it, a rerun left the fence where it was, and its end is not the attempt's.
    tx.prepare_cached(
        "INSERT INTO job_reruns(job_id, fence, state_code, tenant_id, user_id)
         SELECT id, fence, ?3, tenant_id, ?4 FROM jobs WHERE id = ?1 AND tenant_id = ?2
         ON CONFLICT(job_id, fence) DO UPDATE SET user_id = excluded.user_id",
    )?
    .execute(params![
        job.as_bytes(),
        tenant.as_bytes(),
        encode_state(ended),
        by.map(|user| *user.as_bytes()),
    ])?;
    Ok(())
}

/// Reset one observed terminal job without rewriting its attempt history, and answers what it is now: one that would be
/// queued and has to be approved asks again. `by` is `None` for a request on GitHub, which
/// also clears a cancellation.
pub(crate) fn reset_terminal_job(
    tx: &Transaction<'_>,
    tenant: TenantId,
    job: JobId,
    observed: &jobs::JobRow,
    next: JobState,
    now: UnixMillis,
    by: Option<UserId>,
) -> Result<JobState> {
    let asks = next == JobState::Queued && observed.approval.is_some();
    let next = if asks { JobState::Blocked } else { next };
    if !matches!(observed.state, JobState::Terminal(_))
        || !matches!(next, JobState::Queued | JobState::Blocked)
    {
        return Err(Error::InvalidInput("terminal job reset"));
    }
    let changed = tx
        .prepare_cached(
            "UPDATE jobs SET state_code = ?1, failure_class = NULL, lock_wait = NULL,
                 outputs = NULL, queued_ms = ?2, leased_ms = NULL, preparing_ms = NULL,
                 running_ms = NULL, finalizing_ms = NULL, terminal_ms = NULL, cancel_requested = ?3,
                 skip = NULL, lost_reruns = 0, lost_worker = NULL,
                 approval = MIN(approval, 1)
             WHERE id = ?4 AND tenant_id = ?5 AND state_code = ?6 AND fence = ?7
               AND cancel_requested = ?8",
        )?
        .execute(params![
            encode_state(next),
            (next == JobState::Queued).then_some(now.0),
            by.is_some() && observed.cancel_requested,
            job.as_bytes(),
            tenant.as_bytes(),
            encode_state(observed.state),
            observed.fence.0 as i64,
            observed.cancel_requested,
        ])?;
    if changed != 1 {
        return Err(Error::Conflict);
    }
    put_back(tx, tenant, job, observed.state, by)?;
    if asks {
        return approvals::proceed(tx, tenant, job, now);
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use sentinel_core::Outcome;

    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn the_last_good_commit_is_found_through_the_branch_index() {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrate(&mut conn).unwrap();
        let id = [0u8; 16];
        let plan: Vec<String> = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {LAST_GOOD_SQL}"))
            .unwrap()
            .query_map(
                params![
                    id,
                    id,
                    "refs/heads/main",
                    None::<&str>,
                    "ci.yml",
                    GOOD_WITHIN
                ],
                |r| r.get(3),
            )
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            plan.iter().any(|step| step
                .contains("provenance_by_branch (tenant_id=? AND repo_id=? AND ref_name=?)")),
            "{plan:?}"
        );
        assert!(
            !plan
                .iter()
                .any(|step| step.starts_with("SCAN p") || step.starts_with("SCAN r")),
            "{plan:?}"
        );
    }

    fn terminal_job(cancel_requested: bool) -> (Connection, TenantId, JobId) {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON").unwrap();
        crate::migrate(&mut conn).unwrap();
        let (tenant, repo, run, job) = (TenantId::new(), RepoId::new(), RunId::new(), JobId::new());
        let tx = conn.transaction().unwrap();
        jobs::insert_tenant(&tx, tenant, "acme", UnixMillis(1)).unwrap();
        jobs::insert_repo(&tx, tenant, repo, "app", UnixMillis(1)).unwrap();
        jobs::insert_run(&tx, tenant, repo, run, SHA, UnixMillis(1)).unwrap();
        jobs::insert_job(&tx, tenant, run, job, "build", 5, 1).unwrap();
        tx.execute(
            "UPDATE jobs SET state_code=?1, fence=7, cancel_requested=?2 WHERE id=?3",
            params![
                encode_state(JobState::Terminal(Outcome::Canceled)),
                cancel_requested,
                job.as_bytes()
            ],
        )
        .unwrap();
        tx.commit().unwrap();
        (conn, tenant, job)
    }

    #[test]
    fn superseding_reads_live_work_and_never_the_history_of_the_repository() {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrate(&mut conn).unwrap();
        let mut stmt = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {SUPERSEDED_SQL}"))
            .unwrap();
        let unbound = vec![rusqlite::types::Value::Null; stmt.parameter_count()];
        let plan: Vec<String> = stmt
            .query_map(rusqlite::params_from_iter(unbound), |r| r.get(3))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert!(
            plan.iter().any(|p| p.contains("jobs_live_group")),
            "{plan:?}"
        );
        for history in ["runs_by_repo", "SCAN r", "SCAN j"] {
            assert!(plan.iter().all(|p| !p.contains(history)), "{plan:?}");
        }
    }

    #[test]
    fn a_terminal_reset_rejects_a_stale_fence_snapshot() {
        let (mut conn, tenant, job) = terminal_job(false);
        let observed = jobs::get_job(&conn, tenant, job).unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute("UPDATE jobs SET fence=8 WHERE id=?1", [job.as_bytes()])
            .unwrap();
        assert!(matches!(
            reset_terminal_job(
                &tx,
                tenant,
                job,
                &observed,
                JobState::Queued,
                UnixMillis(2),
                Some(UserId::new()),
            ),
            Err(Error::Conflict)
        ));
    }

    #[test]
    fn a_terminal_reset_rejects_a_stale_cancel_snapshot() {
        let (mut conn, tenant, job) = terminal_job(true);
        let observed = jobs::get_job(&conn, tenant, job).unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "UPDATE jobs SET cancel_requested=0 WHERE id=?1",
            [job.as_bytes()],
        )
        .unwrap();
        assert!(matches!(
            reset_terminal_job(
                &tx,
                tenant,
                job,
                &observed,
                JobState::Queued,
                UnixMillis(2),
                None,
            ),
            Err(Error::Conflict)
        ));
    }
}
