//! The link authenticates the worker before any of this runs; nothing here authorizes a client.
//!
//! The tenant that holds the least CPU goes first, then its repository that holds the least, so a long backlog takes
//! turns. The attempt row is the reservation: what a worker holds is the sum over its unreleased attempts.

use std::collections::{BTreeSet, HashMap};

use rusqlite::{Connection, OptionalExtension, Transaction, named_params, params};
use sentinel_core::{
    Actor, AttemptId, DependencyPolicy, Event, FailureClass, Fence, JobId, JobState, Outcome,
    PoolId, RepoId, RunId, TenantId, UnixMillis, WorkerId,
    auth::{Permissions, Principal},
    dependency_decision,
};
use sentinel_pipeline::{
    expr::{Context, DependencySummary, HashFilesError, Lookup, Phase, Value},
    schema::ArtifactWhen,
};
use sentinel_protocol::{
    limits::MAX_LIST_ITEMS,
    summary::{AttemptSummary, MAX_SUMMARY_BYTES, Settlement},
};

use crate::{
    Error, Result, artifacts,
    auth::repo_query,
    codec::{READY, TERMINAL_BASE, decode_failure, decode_state, encode_failure, encode_state},
    jobs,
    logs::LogStore,
    runs::{self, ResolvedImage, SkipReason},
    sweep::{self, Swept},
};

pub mod health;
mod waiting;

use waiting::Reachable;
pub use waiting::{Machine, Machines, NETWORK_LABEL, WaitReason, runtime_names};

/// Workers time their own lease from their heartbeat, never by comparing wall clocks.
pub const DEFAULT_LEASE_MS: i64 = sentinel_protocol::limits::LEASE_MS;
/// Without the acknowledgement no run spec was served, so nothing ran and the job can be queued again.
pub const OFFER_ACK_MS: i64 = 5_000;
pub const MAX_HELD_ATTEMPTS: usize = MAX_LIST_ITEMS;
/// Also ends a job no worker can run: a worker that fits may enroll later, so it is not refused when it is created.
pub const QUEUE_TIMEOUT_MS: i64 = 6 * 60 * 60 * 1000;
/// After the job's own timeout, for a worker that keeps renewing without enforcing it: a failure of the infrastructure.
/// The steps that run after a failure may take their own time beyond that timeout.
pub const EXECUTION_GRACE_MS: i64 =
    (10 * 60 + sentinel_pipeline::schema::AFTER_FAILURE_SECS as i64) * 1000;
pub(crate) const SWEEP_BATCH: usize = 256;

/// In thousandths of a core. A waiting job of at least this size reserves a path: a worker that could run it takes no
/// younger, smaller job that would leave too little room for it.
pub const LARGE_JOB_CPU: i64 = 8_000;
/// The part of a host's CPU kept free while a pull-request job waits that it could run.
pub const PR_RESERVE_DIVISOR: i64 = 4;
/// The longest a job waits for a worker that already has its image, so a warm cache never strands work.
pub const LOCALITY_WAIT_MS: i64 = 30_000;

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

/// Zero disk is a real limit: a worker with none free takes no job that asks for some.
/// `report_capacity` stores the reported size under the worker's approved ceilings (`workers::HostPolicy`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Capacity {
    pub cpu_millis: i64,
    pub memory_bytes: i64,
    pub disk_bytes: i64,
}

impl Capacity {
    /// No more than `limit` of anything; without a limit, as it is.
    pub fn within(self, limit: Option<Capacity>) -> Capacity {
        limit.map_or(self, |limit| Capacity {
            cpu_millis: self.cpu_millis.min(limit.cpu_millis),
            memory_bytes: self.memory_bytes.min(limit.memory_bytes),
            disk_bytes: self.disk_bytes.min(limit.disk_bytes),
        })
    }

    pub fn without(self, held: Capacity) -> Capacity {
        Capacity {
            cpu_millis: self.cpu_millis - held.cpu_millis,
            memory_bytes: self.memory_bytes - held.memory_bytes,
            disk_bytes: self.disk_bytes - held.disk_bytes,
        }
    }

    fn holds(self, pick: &Pick) -> bool {
        self.cpu_millis >= pick.cpu_millis
            && self.memory_bytes >= pick.memory_bytes
            && (pick.disk_bytes == 0 || self.disk_bytes >= pick.disk_bytes)
    }
}

/// The `share_*` columns of a grant.
pub(crate) fn share_of(
    cpu_millis: Option<i64>,
    memory_bytes: Option<i64>,
    disk_bytes: Option<i64>,
) -> Option<Capacity> {
    Some(Capacity {
        cpu_millis: cpu_millis?,
        memory_bytes: memory_bytes?,
        disk_bytes: disk_bytes?,
    })
}

pub fn report_capacity(tx: &Transaction<'_>, worker: WorkerId, capacity: Capacity) -> Result<()> {
    if capacity.cpu_millis < 0 || capacity.memory_bytes < 0 || capacity.disk_bytes < 0 {
        return Err(Error::InvalidInput("capacity"));
    }
    let changed = tx
        .prepare_cached(
            "UPDATE workers SET
                    reported_cpu_millis = ?2, reported_memory_bytes = ?3, reported_disk_bytes = ?4,
                    cpu_millis = MIN(?2, COALESCE(cpu_ceiling_millis, ?2)),
                    memory_bytes = MIN(?3, COALESCE(memory_ceiling_bytes, ?3)),
                    disk_bytes = CASE WHEN disk_ceiling_bytes IS NULL THEN ?4
                                      WHEN ?4 = 0 THEN disk_ceiling_bytes
                                      ELSE MIN(?4, disk_ceiling_bytes) END
             WHERE id = ?1 AND revoked_ms IS NULL",
        )?
        .execute(params![
            worker.as_bytes(),
            capacity.cpu_millis,
            capacity.memory_bytes,
            capacity.disk_bytes
        ])?;
    if changed == 0 {
        return Err(Error::NotFound);
    }
    Ok(())
}

/// Counted per machine: every identity on a host reports the whole host. A running job's bytes are missing from the
/// measured disk and in its reservation, so disk errs towards offering less. Negative when a report shrinks below it.
const FREE_CAPACITY_SQL: &str = "SELECT w.cpu_millis - COALESCE(s.cpu, 0) - COALESCE(l.cpu, 0),
            w.memory_bytes - COALESCE(s.memory, 0) - COALESCE(l.memory, 0),
            CASE WHEN w.disk_bytes = 0 THEN 0 ELSE w.disk_bytes - COALESCE(s.disk, 0) END
     FROM workers w,
          (SELECT SUM(a.cpu_millis) AS cpu, SUM(a.memory_bytes) AS memory,
                  SUM(a.disk_bytes) AS disk
           FROM workers me JOIN workers h
                ON ((me.host_id IS NOT NULL AND h.host_id = me.host_id)
                    OR (me.host_id IS NULL AND h.id = me.id))
           JOIN attempts a ON a.worker_id = h.id AND a.freed_ms IS NULL
           WHERE me.id = ?1) s,
          -- A runner lease holds its class's capacity on the same host, so a job is never placed
          -- into room a runner that is already being started has taken.
          (SELECT SUM(r.cpu_millis) AS cpu, SUM(r.memory_bytes) AS memory
           FROM workers me JOIN workers h
                ON ((me.host_id IS NOT NULL AND h.host_id = me.host_id)
                    OR (me.host_id IS NULL AND h.id = me.id))
           JOIN runner_leases r ON r.worker_id = h.id AND r.released_ms IS NULL
           WHERE me.id = ?1) l
     WHERE w.id = ?1 AND w.revoked_ms IS NULL";

pub fn free_capacity(conn: &Connection, worker: WorkerId) -> Result<Capacity> {
    conn.prepare_cached(FREE_CAPACITY_SQL)?
        .query_row([worker.as_bytes()], |r| {
            Ok(Capacity {
                cpu_millis: r.get(0)?,
                memory_bytes: r.get(1)?,
                disk_bytes: r.get(2)?,
            })
        })
        .optional()?
        .ok_or(Error::NotFound)
}

/// Counted per machine, as [`FREE_CAPACITY_SQL`] is: with a share on every identity of a host, one organization would hold
/// another's share too.
const HELD_BY_TENANT_SQL: &str = "WITH machine(id) AS (
         SELECT h.id FROM workers me JOIN workers h
              ON ((me.host_id IS NOT NULL AND h.host_id = me.host_id)
                  OR (me.host_id IS NULL AND h.id = me.id))
         WHERE me.id = ?1)
     SELECT COALESCE(SUM(cpu), 0), COALESCE(SUM(memory), 0), COALESCE(SUM(disk), 0) FROM (
         SELECT a.cpu_millis AS cpu, a.memory_bytes AS memory, a.disk_bytes AS disk
         FROM machine m CROSS JOIN attempts a INDEXED BY attempts_held_by_worker
              ON a.worker_id = m.id AND a.freed_ms IS NULL
         WHERE a.tenant_id = ?2
         UNION ALL
         SELECT r.cpu_millis, r.memory_bytes, 0
         FROM machine m CROSS JOIN runner_leases r INDEXED BY runner_leases_held
              ON r.worker_id = m.id AND r.released_ms IS NULL
         WHERE r.tenant_id = ?2)";

/// What the jobs and runners of one organization hold of the machine of a worker.
pub fn held_by_tenant(conn: &Connection, worker: WorkerId, tenant: TenantId) -> Result<Capacity> {
    Ok(conn.prepare_cached(HELD_BY_TENANT_SQL)?.query_row(
        params![worker.as_bytes(), tenant.as_bytes()],
        |r| {
            Ok(Capacity {
                cpu_millis: r.get(0)?,
                memory_bytes: r.get(1)?,
                disk_bytes: r.get(2)?,
            })
        },
    )?)
}

/// The room a share leaves the organization on a worker of this size with this much free. Nothing the others do changes
/// it as long as the shares of a pool fit its workers.
pub(crate) fn room_in_share(
    conn: &Connection,
    worker: WorkerId,
    tenant: TenantId,
    size: Capacity,
    free: Capacity,
    share: Capacity,
) -> Result<Capacity> {
    let held = held_by_tenant(conn, worker, tenant)?;
    Ok(free.within(Some(size.within(Some(share)).without(held))))
}

pub const MAX_LABELS: usize = 16;
pub const MAX_LABEL_BYTES: usize = 64;
/// The key only steers placement and prefetch; an image is pulled by its whole digest.
pub const IMAGE_KEY_BYTES: usize = 8;

pub fn encode_labels(labels: &[String]) -> Result<Vec<u8>> {
    if labels.len() > MAX_LABELS {
        return Err(Error::InvalidInput("labels"));
    }
    let mut sorted: Vec<&str> = labels.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut out = Vec::new();
    for label in sorted {
        if label.is_empty()
            || label.len() > MAX_LABEL_BYTES
            || label.chars().any(|c| c.is_control() || c == '\n')
        {
            return Err(Error::InvalidInput("label"));
        }
        if !out.is_empty() {
            out.push(b'\n');
        }
        out.extend_from_slice(label.as_bytes());
    }
    Ok(out)
}

pub fn labels_subset(job: &[u8], worker: &[u8]) -> bool {
    if job.is_empty() {
        return true;
    }
    let mut have = worker.split(|b| *b == b'\n').filter(|l| !l.is_empty());
    'wanted: for label in job.split(|b| *b == b'\n') {
        for held in have.by_ref() {
            match held.cmp(label) {
                std::cmp::Ordering::Less => {}
                std::cmp::Ordering::Equal => continue 'wanted,
                std::cmp::Ordering::Greater => return false,
            }
        }
        return false;
    }
    true
}

fn image_key(digest: &str) -> Option<[u8; IMAGE_KEY_BYTES]> {
    let hex = digest.strip_prefix("sha256:")?.as_bytes();
    let mut key = [0u8; IMAGE_KEY_BYTES];
    sentinel_core::hex::decode(hex.get(..IMAGE_KEY_BYTES * 2)?, &mut key)?;
    Some(key)
}

fn caches_image(avail_images: &[u8], key: &[u8; IMAGE_KEY_BYTES]) -> bool {
    avail_images.as_chunks::<IMAGE_KEY_BYTES>().0.contains(key)
}

/// The key identities are grouped by as one physical host: the machine identity a worker states, scoped by
/// the architecture it is built for. One machine cannot run two architectures' workers, so two identities that
/// state the same machine with different architectures are different machines (a cloned image, or a claim),
/// and neither is charged for the other's attempts.
pub fn scope_host(host: &[u8; 16], arch: &str) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new_derive_key("sentinel host key v1");
    hasher.update(host);
    hasher.update(arch.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    out
}

pub struct ReportedProfile<'a> {
    pub labels: &'a [String],
    pub host_id: Option<[u8; 16]>,
    pub avail_images: &'a [[u8; IMAGE_KEY_BYTES]],
    pub cache_bytes: Option<i64>,
    pub load_ns: Option<i64>,
}

/// A fact the worker does not state keeps its last value: absent is not zero.
pub fn report_profile(
    tx: &Transaction<'_>,
    worker: WorkerId,
    profile: &ReportedProfile<'_>,
) -> Result<()> {
    let labels = encode_labels(profile.labels)?;
    if let Some(cache_bytes) = profile.cache_bytes
        && cache_bytes < 0
    {
        return Err(Error::InvalidInput("cache_bytes"));
    }
    if let Some(load_ns) = profile.load_ns
        && load_ns < 0
    {
        return Err(Error::InvalidInput("load_ns"));
    }
    let mut images = Vec::with_capacity(profile.avail_images.len() * IMAGE_KEY_BYTES);
    for key in profile.avail_images {
        images.extend_from_slice(key);
    }
    let host = match profile.host_id {
        Some(host) => {
            let arch: Option<String> = tx
                .prepare_cached("SELECT arch FROM workers WHERE id = ?1 AND revoked_ms IS NULL")?
                .query_row([worker.as_bytes()], |r| r.get(0))
                .optional()?;
            Some(scope_host(&host, &arch.ok_or(Error::NotFound)?))
        }
        None => None,
    };
    let changed = tx
        .prepare_cached(
            "UPDATE workers SET labels = ?2, host_id = COALESCE(?3, host_id),
                    avail_images = ?4, cache_bytes = COALESCE(?5, cache_bytes),
                    load_ns = COALESCE(?6, load_ns)
             WHERE id = ?1 AND revoked_ms IS NULL",
        )?
        .execute(params![
            worker.as_bytes(),
            labels,
            host.as_ref().map(|h| h.as_slice()),
            images,
            profile.cache_bytes,
            profile.load_ns
        ])?;
    if changed == 0 {
        return Err(Error::NotFound);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub attempt: AttemptId,
    pub tenant: TenantId,
    pub run: RunId,
    pub job: JobId,
    pub fence: Fence,
    pub lease_until: UnixMillis,
    pub cpu_millis: i64,
    pub memory_bytes: i64,
    pub image: ResolvedImage,
    pub job_index: u32,
}

#[derive(Clone, Debug)]
struct Pick {
    tenant: TenantId,
    repo: Option<[u8; 16]>,
    job: JobId,
    run: RunId,
    cpu_millis: i64,
    memory_bytes: i64,
    disk_bytes: i64,
    image_digest: String,
    image_platform: String,
    spec_index: i64,
    arch: Option<String>,
    labels: Vec<u8>,
    pull_request: bool,
    /// The capability bits the job requires (`job_runtime`); 0 when it states no OS or isolation.
    runtime: i64,
    queued_ms: i64,
    priority: i64,
    created_seq: i64,
}

#[derive(Clone, Debug)]
struct WorkerFacts {
    pool: PoolId,
    arch: String,
    labels: Vec<u8>,
    draining: bool,
    held_off: Option<UnixMillis>,
    avail_images: Vec<u8>,
    cpu_millis: i64,
    memory_bytes: i64,
    disk_bytes: i64,
    /// The worker's `Capabilities::RUNTIME` bits; 0 when it states none, which means Linux containers.
    runtime: i64,
}

impl WorkerFacts {
    fn size(&self) -> Capacity {
        Capacity {
            cpu_millis: self.cpu_millis,
            memory_bytes: self.memory_bytes,
            disk_bytes: self.disk_bytes,
        }
    }
}

type WorkerFactsRow = (
    [u8; 16],
    String,
    Vec<u8>,
    bool,
    i64,
    Vec<u8>,
    i64,
    i64,
    i64,
    Option<i64>,
);

/// The capability bits a job requires of a worker: its OS (Linux unless stated) and, when stated, its isolation and a
/// Docker engine. 0 for a job that states neither, which any Linux worker may run on its default executor.
pub fn job_runtime(job: &sentinel_pipeline::schema::Job) -> i64 {
    use sentinel_pipeline::schema::{Isolation, Os};
    use sentinel_protocol::negotiate::Capabilities as C;
    let runs_on = &job.runs_on;
    if !runs_on.states_runtime() {
        return 0;
    }
    let os = match runs_on.os {
        Some(Os::Windows) => C::OS_WINDOWS,
        Some(Os::Linux) | None => C::OS_LINUX,
    };
    let isolation = match runs_on.isolation {
        Some(Isolation::Container) => C::ISOLATION_CONTAINER,
        Some(Isolation::Microvm) => C::ISOLATION_MICROVM,
        Some(Isolation::Native) => C::ISOLATION_NATIVE,
        None => C::NONE,
    };
    let engine = if job.docker { C::DOCKER } else { C::NONE };
    os.union(isolation).union(engine).0 as i64
}

fn worker_runtime(capabilities: i64) -> i64 {
    (capabilities as u64 & sentinel_protocol::negotiate::Capabilities::RUNTIME.0) as i64
}

/// Whether a worker with these runtime bits may run a job that requires `job` (the SQL in `eligible_sql`).
fn runtime_fits(job: i64, worker: i64) -> bool {
    if job == 0 {
        worker & sentinel_protocol::negotiate::Capabilities::OS_LINUX.0 as i64 != 0
    } else {
        worker & job == job
    }
}

fn worker_facts(conn: &Connection, worker: WorkerId) -> Result<Option<(WorkerId, WorkerFacts)>> {
    let row: Option<WorkerFactsRow> = conn
        .prepare_cached(
            "SELECT pool_id, arch, labels, drain_ms IS NOT NULL, disk_bytes, avail_images,
                    cpu_millis, memory_bytes, capabilities, held_off_until_ms
             FROM workers WHERE id = ?1 AND revoked_ms IS NULL",
        )?
        .query_row([worker.as_bytes()], |r| {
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
    let Some((
        pool,
        arch,
        labels,
        draining,
        disk_bytes,
        avail_images,
        cpu,
        memory,
        capabilities,
        held_off,
    )) = row
    else {
        return Ok(None);
    };
    Ok(Some((
        worker,
        WorkerFacts {
            pool: PoolId::from_bytes(pool).map_err(|_| Error::Corrupt("pool id"))?,
            arch,
            labels,
            draining,
            held_off: held_off.map(UnixMillis),
            avail_images,
            cpu_millis: cpu,
            memory_bytes: memory,
            disk_bytes,
            runtime: worker_runtime(capabilities),
        },
    )))
}

/// What a worker must have to run a job, labels included. Filtered after the page limit instead, a page of jobs it cannot
/// run would hide one it can.
macro_rules! eligible_sql {
    () => {
        "j.state_code = 1 AND j.cancel_requested = 0
           AND j.image_digest IS NOT NULL AND j.image_platform IS NOT NULL
           AND (j.arch IS NULL OR j.arch = :arch)
           AND j.cpu_millis <= :cpu AND j.memory_bytes <= :memory
           AND (j.disk_bytes = 0 OR j.disk_bytes <= :disk)
           AND (j.labels = X'' OR sentinel_labels_subset(j.labels, :labels))
           AND (CASE WHEN j.runtime = 0 THEN (:worker_runtime & 1024) <> 0
                ELSE (:worker_runtime & j.runtime) = j.runtime END)"
    };
}

const _: () = assert!(
    sentinel_protocol::negotiate::Capabilities::OS_LINUX.0 == 1024,
    "eligible_sql hardcodes OS_LINUX; runtime_fits is the same rule"
);

/// A group is free when no other run has a job on a worker and no older run has a live one. Runs are ordered by
/// `(created_ms, id)`, a total order, so two queued runs never wait for each other. What stands behind a question nobody
/// has answered holds nothing.
macro_rules! group_free_sql {
    () => {
        "(j.concurrency_group IS NULL OR NOT EXISTS (
             SELECT 1 FROM jobs o JOIN runs ro ON ro.id = o.run_id
             WHERE o.tenant_id = j.tenant_id AND o.repo_id = j.repo_id
               AND o.concurrency_group = j.concurrency_group
               AND o.run_id <> j.run_id AND o.state_code < 16
               AND (o.state_code <> 0 OR NOT EXISTS (
                    SELECT 1 FROM jobs w WHERE w.run_id = o.run_id AND w.approval = 2))
               AND (o.state_code >= 2
                    OR (ro.created_ms, ro.id)
                       < (SELECT r.created_ms, r.id FROM runs r WHERE r.id = j.run_id))))"
    };
}

/// A job that declares an external resource needs every one of them free, and a held row is free the
/// moment the attempt that took it lets its lease end (see `crate::locks`). The guard makes a job that
/// declares none cost one integer compare instead of a probe of two tables.
macro_rules! locks_free_sql {
    () => {
        "(j.locks = 0 OR NOT EXISTS (
             SELECT 1 FROM job_locks l
             JOIN resource_locks r ON r.tenant_id = l.tenant_id AND r.name = l.name
             JOIN attempts a ON a.id = r.attempt_id
             WHERE l.job_id = j.id AND r.job_id <> j.id
               AND a.released_ms IS NULL AND a.lease_until_ms >= :now))"
    };
}

macro_rules! pool_access_sql {
    () => {
        "JOIN tenants t ON t.id = j.tenant_id AND t.active = 1
         JOIN pools p ON p.id = :pool
         LEFT JOIN pool_grants g ON g.pool_id = p.id AND g.tenant_id = j.tenant_id"
    };
}

const _: () = assert!(
    TERMINAL_BASE == 16,
    "group_free_sql hardcodes TERMINAL_BASE"
);
const _: () = assert!(
    crate::codec::encode_state(JobState::Leased) == 2,
    "group_free_sql hardcodes the first worker-owned state"
);

const PAGE: usize = 16;
/// Only the locality hold passes over a row the statement admitted, so this bounds how far one stream is read past held
/// jobs.
const MAX_PAGES: usize = 8;

macro_rules! candidates_sql {
    ($from:literal, $only:literal) => {
        concat!(
            "SELECT j.id, j.run_id, j.cpu_millis, j.memory_bytes, j.disk_bytes, j.image_digest,
                    j.image_platform, j.spec_index, j.arch, j.labels, j.queued_ms,
                    j.pull_request, j.priority, j.created_seq, j.runtime
             FROM ",
            $from,
            "
             WHERE j.tenant_id = :tenant AND j.repo_id = :repo AND ",
            $only,
            eligible_sql!(),
            "
               AND (j.priority, j.queued_ms, j.created_seq)
                   > (:after_priority, :after_queued, :after_seq)
               AND NOT (j.cpu_millis < :large AND :cpu - j.cpu_millis < :large
                        AND j.queued_ms >= :large_since)
               AND NOT (j.pull_request = 0 AND :cpu - j.cpu_millis < :pr_reserve)
               AND (:exclusive = 0 OR j.cpu_millis > :far_cpu OR j.memory_bytes > :far_memory
                    OR j.disk_bytes > :far_disk)
               AND ",
            group_free_sql!(),
            "
               AND (j.lost_reruns = 0
                    OR j.queued_ms + :lost_pause * j.lost_reruns * j.lost_reruns
                       + CASE WHEN j.lost_worker IS :worker THEN :lost_elsewhere ELSE 0 END <= :now)
               AND ",
            locks_free_sql!(),
            "
             ORDER BY j.priority, j.queued_ms, j.created_seq
             LIMIT 16"
        )
    };
}

/// `INDEXED BY` makes a statement whose index stopped fitting fail to prepare instead of scanning the queue. A partial
/// index matches only literals, so its predicates are not parameters.
const CANDIDATES_SQL: &str = candidates_sql!("jobs j INDEXED BY jobs_ready_repo", "");

const PR_CANDIDATES_SQL: &str =
    candidates_sql!("jobs j INDEXED BY jobs_ready_pr", "j.pull_request = 1 AND ");

const _: () = assert!(PAGE == 16, "CANDIDATES_SQL hardcodes the page size");

const READY_TENANTS_SQL: &str =
    "SELECT t.id, g.share_cpu_millis, g.share_memory_bytes, g.share_disk_bytes
     FROM tenants t
     JOIN pools p ON p.id = ?1
     LEFT JOIN pool_grants g ON g.pool_id = p.id AND g.tenant_id = t.id
     WHERE t.active = 1 AND (p.owner_tenant_id = t.id OR g.tenant_id IS NOT NULL)
       AND EXISTS(
         SELECT 1 FROM jobs j
         WHERE j.tenant_id = t.id AND j.state_code = 1
           AND j.cancel_requested = 0 AND j.image_digest IS NOT NULL
         LIMIT 1)";

#[derive(Clone, Copy)]
struct ReadyTenant {
    id: TenantId,
    share: Option<Capacity>,
}

fn ready_tenants(conn: &Connection, pool: PoolId) -> Result<Vec<ReadyTenant>> {
    let mut stmt = conn.prepare_cached(READY_TENANTS_SQL)?;
    let mut rows = stmt.query([pool.as_bytes()])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        out.push(ReadyTenant {
            id: TenantId::from_bytes(r.get(0)?).map_err(|_| Error::Corrupt("tenant_id"))?,
            share: share_of(r.get(1)?, r.get(2)?, r.get(3)?),
        });
    }
    Ok(out)
}

const READY_REPOS_SQL: &str = "WITH RECURSIVE ready(repo) AS (
         SELECT (SELECT MIN(j.repo_id) FROM jobs j
                 WHERE j.tenant_id = ?1 AND j.state_code = 1)
         UNION ALL
         SELECT (SELECT MIN(j.repo_id) FROM jobs j
                 WHERE j.tenant_id = ?1 AND j.state_code = 1 AND j.repo_id > ready.repo)
         FROM ready WHERE ready.repo IS NOT NULL)
     SELECT ready.repo,
            (SELECT j.priority FROM jobs j
             WHERE j.tenant_id = ?1 AND j.repo_id = ready.repo AND j.state_code = 1
             ORDER BY j.priority, j.queued_ms, j.created_seq LIMIT 1),
            (SELECT j.queued_ms FROM jobs j
             WHERE j.tenant_id = ?1 AND j.repo_id = ready.repo AND j.state_code = 1
             ORDER BY j.priority, j.queued_ms, j.created_seq LIMIT 1)
     FROM ready WHERE ready.repo IS NOT NULL";

/// How many attempts take up a worker, those still putting their work away among them.
pub const HELD_COUNT_SQL: &str = "SELECT COUNT(*) FROM attempts WHERE freed_ms IS NULL";
const TENANT_HELD_SQL: &str = "SELECT COALESCE(SUM(cpu_millis), 0) FROM attempts
     WHERE tenant_id = ?1 AND freed_ms IS NULL";
const REPO_HELD_SQL: &str = "SELECT COALESCE(SUM(cpu_millis), 0) FROM attempts
     WHERE tenant_id = ?1 AND repo_id = ?2 AND freed_ms IS NULL";

#[derive(Clone, Debug)]
struct Stream {
    tenant: TenantId,
    repo: [u8; 16],
    key: (i64, i64, i64, i64),
}

fn streams(conn: &Connection, tenants: &[ReadyTenant]) -> Result<Vec<Stream>> {
    let mut repos_stmt = conn.prepare_cached(READY_REPOS_SQL)?;
    let mut out = Vec::new();
    for ReadyTenant { id: tenant, .. } in tenants {
        let tenant_held: i64 = if tenants.len() > 1 {
            conn.prepare_cached(TENANT_HELD_SQL)?
                .query_row([tenant.as_bytes()], |r| r.get(0))?
        } else {
            0
        };
        let first = out.len();
        let rows = repos_stmt.query_map([tenant.as_bytes()], |r| {
            Ok((
                r.get::<_, [u8; 16]>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, Option<i64>>(2)?,
            ))
        })?;
        for row in rows {
            let (repo, priority, queued) = row?;
            out.push(Stream {
                tenant: *tenant,
                repo,
                key: (
                    tenant_held,
                    0,
                    priority.unwrap_or(i64::MAX),
                    queued.unwrap_or(i64::MAX),
                ),
            });
        }
        if out.len() - first > 1 {
            let mut held = conn.prepare_cached(REPO_HELD_SQL)?;
            for stream in &mut out[first..] {
                stream.key.1 =
                    held.query_row(params![tenant.as_bytes(), stream.repo], |r| r.get(0))?;
            }
        }
    }
    out.sort_by(|a, b| {
        a.key
            .cmp(&b.key)
            .then_with(|| a.tenant.as_bytes().cmp(b.tenant.as_bytes()))
            .then_with(|| a.repo.cmp(&b.repo))
    });
    Ok(out)
}

#[derive(Clone, Copy, Debug, Default)]
struct Fairness {
    large: Option<(i64, i64)>,
    pr_reserve: i64,
}

const LARGE_WAITING_SQL: &str = concat!(
    "SELECT j.cpu_millis, j.queued_ms FROM jobs j INDEXED BY jobs_ready_large ",
    pool_access_sql!(),
    "
     WHERE j.cpu_millis >= 8000 AND ",
    eligible_sql!(),
    "
       AND (p.owner_tenant_id = j.tenant_id OR g.tenant_id IS NOT NULL)
       AND (:own IS NULL OR j.tenant_id = :own)
       AND ",
    group_free_sql!(),
    "
       AND ",
    locks_free_sql!(),
    "
     ORDER BY j.cpu_millis DESC LIMIT 1"
);

const _: () = assert!(
    LARGE_JOB_CPU == 8000,
    "LARGE_WAITING_SQL hardcodes the large-job threshold; the jobs_ready_large index does too"
);

const PR_WAITING_SQL: &str = concat!(
    "SELECT EXISTS(SELECT 1 FROM jobs j INDEXED BY jobs_ready_pr ",
    pool_access_sql!(),
    "
     WHERE j.pull_request = 1 AND ",
    eligible_sql!(),
    "
       AND (p.owner_tenant_id = j.tenant_id OR g.tenant_id IS NOT NULL)
       AND (:own IS NULL OR j.tenant_id = :own)
       AND ",
    group_free_sql!(),
    "
       AND ",
    locks_free_sql!(),
    ")"
);

/// Judged against the worker's size, not its free room: a path is reserved for a job that does not fit yet. One that
/// could not start in that room either, because its group or a resource it needs is taken, reserves nothing. Within a
/// share, which is `own` and its size, only the organization's own jobs make room for each other.
fn waiting_fairness(
    conn: &Connection,
    pool: PoolId,
    facts: &WorkerFacts,
    size: Capacity,
    own: Option<TenantId>,
    now: UnixMillis,
) -> Result<Fairness> {
    let bounds = named_params! {
        ":pool": pool.as_bytes(),
        ":arch": facts.arch,
        ":cpu": size.cpu_millis,
        ":memory": size.memory_bytes,
        ":disk": size.disk_bytes,
        ":labels": facts.labels,
        ":worker_runtime": facts.runtime,
        ":own": own.as_ref().map(TenantId::as_bytes),
        ":now": now.0,
    };
    let large: Option<(i64, i64)> = conn
        .prepare_cached(LARGE_WAITING_SQL)?
        .query_row(bounds, |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let pr: bool = conn
        .prepare_cached(PR_WAITING_SQL)?
        .query_row(bounds, |r| r.get(0))?;
    Ok(Fairness {
        large,
        pr_reserve: if pr {
            size.cpu_millis / PR_RESERVE_DIVISOR
        } else {
            0
        },
    })
}

/// The two holds of the candidate statement, for explaining a wait: both must say the same.
fn fairness_hold(fairness: &Fairness, pick: &Pick, free_cpu: i64) -> bool {
    let after = free_cpu.saturating_sub(pick.cpu_millis);
    if let Some((need, since)) = fairness.large
        && pick.cpu_millis < need
        && after < need
        && since <= pick.queued_ms
    {
        return true;
    }
    !pick.pull_request && after < fairness.pr_reserve
}

struct LocalityWorker {
    id: WorkerId,
    arch: String,
    labels: Vec<u8>,
    cpu_millis: i64,
    memory_bytes: i64,
    disk_bytes: i64,
    avail_images: Vec<u8>,
    /// An upper bound on completion, never the lease deadline: renewal would keep busy warm workers looking about to free.
    frees_by: Option<i64>,
}

fn locality_view(conn: &Connection, tenant: TenantId) -> Result<Vec<LocalityWorker>> {
    let mut stmt = conn.prepare_cached(
        "SELECT w.id, w.arch, w.labels, w.cpu_millis, w.memory_bytes, w.disk_bytes,
                w.avail_images,
                (SELECT MIN(a.offered_ms + j.timeout_ms) FROM attempts a
                 JOIN jobs j ON j.id = a.job_id
                 WHERE a.worker_id = w.id AND a.freed_ms IS NULL AND a.released_ms IS NULL)
         FROM workers w
         JOIN pools p ON p.id = w.pool_id
         JOIN tenants t ON t.id = ?1 AND t.active = 1
         LEFT JOIN pool_grants g ON g.pool_id = p.id AND g.tenant_id = t.id
         WHERE w.revoked_ms IS NULL AND w.drain_ms IS NULL AND w.held_off_until_ms IS NULL AND w.avail_images <> X''
           AND (p.owner_tenant_id = t.id OR g.tenant_id IS NOT NULL)",
    )?;
    let rows = stmt.query_map([tenant.as_bytes()], |r| {
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Vec<u8>>(2)?,
            (
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
            ),
            r.get::<_, Vec<u8>>(6)?,
            r.get::<_, Option<i64>>(7)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (id, arch, labels, (cpu_millis, memory_bytes, disk_bytes), avail_images, frees_by) =
            row?;
        out.push(LocalityWorker {
            id: WorkerId::from_bytes(id).map_err(|_| Error::Corrupt("worker id"))?,
            arch,
            labels,
            cpu_millis,
            memory_bytes,
            disk_bytes,
            avail_images,
            frees_by,
        });
    }
    Ok(out)
}

fn locality_hold(view: &[LocalityWorker], exclude: WorkerId, pick: &Pick, now: UnixMillis) -> bool {
    if now.0.saturating_sub(pick.queued_ms) >= LOCALITY_WAIT_MS {
        return false;
    }
    let Some(key) = image_key(&pick.image_digest) else {
        return false;
    };
    let bound = now.0.saturating_add(LOCALITY_WAIT_MS);
    view.iter().any(|worker| {
        worker.id != exclude
            && pick
                .arch
                .as_deref()
                .is_none_or(|arch| arch == worker.arch.as_str())
            && labels_subset(&pick.labels, &worker.labels)
            && worker.cpu_millis >= pick.cpu_millis
            && worker.memory_bytes >= pick.memory_bytes
            && worker.disk_bytes >= pick.disk_bytes
            && caches_image(&worker.avail_images, &key)
            && worker.frees_by.is_none_or(|until| until <= bound)
    })
}

pub const MAX_PREFETCH_HINTS: usize = 4;
pub const PREFETCH_FANOUT: usize = 2;
pub const PREFETCH_SCAN: usize = 256;

pub fn prefetch_name(name: &str) -> bool {
    (1..=255).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        && !name.starts_with(['/', '-', ':', '.'])
}

struct PrefetchJob {
    tenant: TenantId,
    reference: String,
    key: [u8; IMAGE_KEY_BYTES],
    arch: Option<String>,
    labels: Vec<u8>,
    cpu_millis: i64,
    memory_bytes: i64,
    disk_bytes: i64,
}

const PREFETCH_HEAD_SQL: &str = "SELECT j.tenant_id, j.image_name, j.image_digest, j.arch,
            j.labels, j.cpu_millis, j.memory_bytes, j.disk_bytes, j.priority, j.queued_ms,
            j.created_seq
     FROM (SELECT id FROM jobs INDEXED BY jobs_queued_since WHERE state_code = 1
           ORDER BY queued_ms LIMIT ?1) h
     JOIN jobs j ON j.id = h.id
     WHERE j.cancel_requested = 0 AND j.image_name IS NOT NULL
       AND j.image_digest IS NOT NULL AND j.image_platform IS NOT NULL";

fn prefetch_head(conn: &Connection) -> Result<Vec<PrefetchJob>> {
    let mut stmt = conn.prepare_cached(PREFETCH_HEAD_SQL)?;
    let rows = stmt.query_map([PREFETCH_SCAN as i64], |r| {
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Vec<u8>>(4)?,
            (
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
            ),
            (
                r.get::<_, i64>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, i64>(10)?,
            ),
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (tenant, name, digest, arch, labels, (cpu_millis, memory_bytes, disk_bytes), order) =
            row?;
        let Some(key) = image_key(&digest) else {
            continue;
        };
        if !prefetch_name(&name) {
            continue;
        }
        out.push((
            order,
            PrefetchJob {
                tenant: TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?,
                reference: format!("{name}@{digest}"),
                key,
                arch,
                labels,
                cpu_millis,
                memory_bytes,
                disk_bytes,
            },
        ));
    }
    out.sort_unstable_by_key(|(order, _)| *order);
    Ok(out.into_iter().map(|(_, job)| job).collect())
}

fn pool_admits(conn: &Connection, tenant: TenantId, pool: PoolId) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM tenants t
               JOIN pools p ON p.id = ?2
               LEFT JOIN pool_grants g ON g.pool_id = p.id AND g.tenant_id = t.id
               WHERE t.id = ?1 AND t.active = 1
                 AND (p.owner_tenant_id = t.id OR g.tenant_id IS NOT NULL))",
        )?
        .query_row(params![tenant.as_bytes(), pool.as_bytes()], |r| r.get(0))?)
}

pub fn prefetch_hints(
    conn: &Connection,
    workers: &[WorkerId],
) -> Result<Vec<(WorkerId, Vec<String>)>> {
    let mut out: Vec<(WorkerId, Vec<String>)> = workers.iter().map(|w| (*w, Vec::new())).collect();
    if workers.is_empty() || !any_ready(conn)? {
        return Ok(out);
    }
    let held = held_by_worker(conn)?;
    let mut eligible: Vec<(usize, WorkerFacts, i64)> = Vec::new();
    for (index, worker) in workers.iter().enumerate() {
        let Some((_, facts)) = worker_facts(conn, *worker)? else {
            continue;
        };
        let free = facts.cpu_millis - held.get(worker).copied().unwrap_or(0);
        if facts.draining || facts.held_off.is_some() || free <= 0 {
            continue;
        }
        eligible.push((index, facts, free));
    }
    if eligible.is_empty() {
        return Ok(out);
    }
    eligible.sort_by(|a, b| b.2.cmp(&a.2).then(workers[a.0].cmp(&workers[b.0])));
    let head = prefetch_head(conn)?;
    let mut access: HashMap<(TenantId, PoolId), bool> = HashMap::new();
    let mut hinted: HashMap<&str, usize> = HashMap::new();
    for job in &head {
        let count = hinted.entry(job.reference.as_str()).or_insert(0);
        for (index, facts, _) in &eligible {
            if *count >= PREFETCH_FANOUT {
                break;
            }
            let hints = &mut out[*index].1;
            if hints.len() >= MAX_PREFETCH_HINTS
                || hints.contains(&job.reference)
                || caches_image(&facts.avail_images, &job.key)
                || job.arch.as_deref().is_some_and(|arch| arch != facts.arch)
                || !labels_subset(&job.labels, &facts.labels)
                || job.cpu_millis > facts.cpu_millis
                || job.memory_bytes > facts.memory_bytes
                || job.disk_bytes > facts.disk_bytes
            {
                continue;
            }
            let admits = match access.get(&(job.tenant, facts.pool)) {
                Some(admits) => *admits,
                None => {
                    let admits = pool_admits(conn, job.tenant, facts.pool)?;
                    access.insert((job.tenant, facts.pool), admits);
                    admits
                }
            };
            if !admits {
                continue;
            }
            hints.push(job.reference.clone());
            *count += 1;
        }
    }
    Ok(out)
}

#[derive(Default)]
struct LocalityCache {
    any_images: Option<bool>,
    views: Vec<(TenantId, Vec<LocalityWorker>)>,
}

impl LocalityCache {
    fn holds(
        &mut self,
        conn: &Connection,
        worker: WorkerId,
        facts: &WorkerFacts,
        pick: &Pick,
        now: UnixMillis,
    ) -> Result<bool> {
        let cold = image_key(&pick.image_digest)
            .is_some_and(|key| !caches_image(&facts.avail_images, &key));
        if !cold {
            return Ok(false);
        }
        let any = match self.any_images {
            Some(any) => any,
            None => {
                let any: bool = conn
                    .prepare_cached(
                        "SELECT EXISTS(SELECT 1 FROM workers
                          WHERE revoked_ms IS NULL AND avail_images <> X'')",
                    )?
                    .query_row([], |r| r.get(0))?;
                self.any_images = Some(any);
                any
            }
        };
        if !any {
            return Ok(false);
        }
        let at = match self.views.iter().position(|(t, _)| *t == pick.tenant) {
            Some(at) => at,
            None => {
                self.views
                    .push((pick.tenant, locality_view(conn, pick.tenant)?));
                self.views.len() - 1
            }
        };
        Ok(locality_hold(&self.views[at].1, worker, pick, now))
    }
}

pub fn place(
    tx: &Transaction<'_>,
    worker: WorkerId,
    pool: PoolId,
    lease_ms: i64,
    now: UnixMillis,
) -> Result<Option<Offer>> {
    place_in_fleet(tx, worker, pool, None, lease_ms, now)
}

/// `elsewhere` is the most any other connected worker of the pool has of each resource. A job that exceeds it can run
/// only here and is offered first, but one that does not fit now is not waited for.
pub fn place_in_fleet(
    tx: &Transaction<'_>,
    worker: WorkerId,
    pool: PoolId,
    elsewhere: Option<Capacity>,
    lease_ms: i64,
    now: UnixMillis,
) -> Result<Option<Offer>> {
    let Some((_, facts)) = worker_facts(tx, worker)? else {
        return Ok(None);
    };
    if facts.pool != pool || facts.draining || health::refuses(tx, worker, facts.held_off, now)? {
        return Ok(None);
    }
    let free = free_capacity(tx, worker)?;
    if free.cpu_millis <= 0 || free.memory_bytes <= 0 || free.disk_bytes <= 0 {
        return Ok(None);
    }
    let tenants = ready_tenants(tx, pool)?;
    if tenants.is_empty() {
        return Ok(None);
    }
    let size = facts.size();
    if tenants.iter().any(|t| t.share.is_some()) {
        for tenant in &tenants {
            let Some(share) = tenant.share else {
                continue;
            };
            let room = room_in_share(tx, worker, tenant.id, size, free, share)?;
            if room.cpu_millis <= 0 || room.memory_bytes <= 0 || room.disk_bytes <= 0 {
                continue;
            }
            let own = size.within(Some(share));
            let mut placement = Placement {
                tx,
                worker,
                facts: &facts,
                free: room,
                fairness: waiting_fairness(tx, pool, &facts, own, Some(tenant.id), now)?,
                locality: None,
                now,
            };
            let streams = streams(tx, std::slice::from_ref(tenant))?;
            if let Some(offer) = placement.place_from_streams(&streams, None, lease_ms)? {
                return Ok(Some(offer));
            }
        }
        return Ok(None);
    }
    let fairness = waiting_fairness(tx, pool, &facts, size, None, now)?;
    let streams = streams(tx, &tenants)?;
    let exclusive = elsewhere.filter(|far| {
        free.cpu_millis > far.cpu_millis
            || free.memory_bytes > far.memory_bytes
            || free.disk_bytes > far.disk_bytes
    });
    let mut placement = Placement {
        tx,
        worker,
        facts: &facts,
        free,
        fairness,
        locality: Some(LocalityCache::default()),
        now,
    };
    if let Some(far) = exclusive
        && let Some(offer) = placement.place_from_streams(&streams, Some(far), lease_ms)?
    {
        return Ok(Some(offer));
    }
    placement.place_from_streams(&streams, None, lease_ms)
}

struct Placement<'a, 't> {
    tx: &'a Transaction<'t>,
    worker: WorkerId,
    facts: &'a WorkerFacts,
    free: Capacity,
    fairness: Fairness,
    /// `None` within a share: the machine that is about to be free is one others make free, so waiting for it would tell
    /// of them.
    locality: Option<LocalityCache>,
    now: UnixMillis,
}

impl Placement<'_, '_> {
    fn place_from_streams(
        &mut self,
        streams: &[Stream],
        far: Option<Capacity>,
        lease_ms: i64,
    ) -> Result<Option<Offer>> {
        for stream in streams {
            let mut after = (i64::MIN, i64::MIN, i64::MIN);
            for _ in 0..MAX_PAGES {
                let (found, full) = self.scan_page(stream, far, &mut after)?;
                let Some(pick) = found else {
                    if full {
                        continue;
                    }
                    break;
                };
                let job = pick.job;
                match self.lease(pick, lease_ms) {
                    Ok(offer) => return Ok(Some(offer)),
                    // A row this store itself wrote is either leaseable or damaged. Failing the pass on a
                    // damaged one would leave it at the head of every later query, stalling the queue behind
                    // it, so it is passed over, counted and named, and the scan resumes past it.
                    Err(e) if e.is_row_specific() => {
                        crate::skipped::note_blob("jobs", job.as_bytes())
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(None)
    }

    /// Rows are dropped before a pick is returned, so the lease's writes never run under a live read cursor.
    fn scan_page(
        &mut self,
        stream: &Stream,
        far: Option<Capacity>,
        after: &mut (i64, i64, i64),
    ) -> Result<(Option<Pick>, bool)> {
        let tx = self.tx;
        let (large, large_since) = self.fairness.large.unwrap_or((0, 0));
        let far = far.map(|far| (1i64, far));
        let (exclusive, far) = far.unwrap_or((0, Capacity::default()));
        let sql =
            if self.fairness.pr_reserve > 0 && self.free.cpu_millis <= self.fairness.pr_reserve {
                PR_CANDIDATES_SQL
            } else {
                CANDIDATES_SQL
            };
        let mut stmt = tx.prepare_cached(sql)?;
        let mut rows = stmt.query(named_params! {
            ":tenant": stream.tenant.as_bytes(),
            ":repo": stream.repo,
            ":arch": self.facts.arch,
            ":cpu": self.free.cpu_millis,
            ":memory": self.free.memory_bytes,
            ":disk": self.free.disk_bytes,
            ":labels": self.facts.labels,
            ":worker_runtime": self.facts.runtime,
            ":after_priority": after.0,
            ":after_queued": after.1,
            ":after_seq": after.2,
            ":large": large,
            ":large_since": large_since,
            ":pr_reserve": self.fairness.pr_reserve,
            ":exclusive": exclusive,
            ":far_cpu": far.cpu_millis,
            ":far_memory": far.memory_bytes,
            ":far_disk": far.disk_bytes,
            ":now": self.now.0,
            ":worker": self.worker.as_bytes(),
            ":lost_pause": LOST_PAUSE_MS,
            ":lost_elsewhere": LOST_ELSEWHERE_MS,
        })?;
        let mut seen = 0;
        while let Some(r) = rows.next()? {
            seen += 1;
            let order = (r.get::<_, i64>(12)?, r.get::<_, i64>(13)?);
            let pick = Pick {
                tenant: stream.tenant,
                repo: Some(stream.repo),
                job: JobId::from_bytes(r.get(0)?).map_err(|_| Error::Corrupt("job_id"))?,
                run: RunId::from_bytes(r.get(1)?).map_err(|_| Error::Corrupt("run_id"))?,
                cpu_millis: r.get(2)?,
                memory_bytes: r.get(3)?,
                disk_bytes: r.get(4)?,
                image_digest: r.get(5)?,
                image_platform: r.get(6)?,
                spec_index: r.get(7)?,
                arch: r.get(8)?,
                labels: r.get(9)?,
                queued_ms: r.get(10)?,
                pull_request: r.get(11)?,
                priority: order.0,
                created_seq: order.1,
                runtime: r.get(14)?,
            };
            *after = (pick.priority, pick.queued_ms, pick.created_seq);
            let held = match &mut self.locality {
                Some(locality) => locality.holds(tx, self.worker, self.facts, &pick, self.now)?,
                None => false,
            };
            if !held {
                return Ok((Some(pick), true));
            }
        }
        Ok((None, seen == PAGE))
    }

    fn lease(&self, pick: Pick, lease_ms: i64) -> Result<Offer> {
        let lease_until = UnixMillis(self.now.0.saturating_add(lease_ms));
        let (attempt, fence) = jobs::lease_reserved(
            self.tx,
            pick.tenant,
            pick.job,
            self.worker,
            &jobs::Reservation {
                cpu_millis: pick.cpu_millis,
                memory_bytes: pick.memory_bytes,
                disk_bytes: pick.disk_bytes,
                repo: pick.repo,
            },
            lease_until,
            self.now,
        )?;
        Ok(Offer {
            attempt,
            tenant: pick.tenant,
            run: pick.run,
            job: pick.job,
            fence,
            lease_until,
            cpu_millis: pick.cpu_millis,
            memory_bytes: pick.memory_bytes,
            image: ResolvedImage {
                digest: pick.image_digest,
                platform: pick.image_platform,
            },
            job_index: u32::try_from(pick.spec_index).map_err(|_| Error::Corrupt("spec_index"))?,
        })
    }
}

pub fn any_ready(conn: &Connection) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM jobs WHERE state_code = 1 AND cancel_requested = 0
                           AND image_digest IS NOT NULL)",
        )?
        .query_row([], |r| r.get(0))?)
}

const DISK_WANTED_SQL: &str =
    "SELECT disk_bytes FROM jobs WHERE state_code = 1 AND cancel_requested = 0
     AND image_digest IS NOT NULL AND disk_bytes > 0 ORDER BY queued_ms LIMIT 1024";

/// The disk that the jobs waiting longest for a worker need, each figure once.
pub fn disk_wanted(conn: &Connection) -> Result<BTreeSet<i64>> {
    Ok(conn
        .prepare_cached(DISK_WANTED_SQL)?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

const ANY_HELD_SQL: &str = "SELECT 1 FROM attempts WHERE freed_ms IS NULL LIMIT 1";
const ANY_QUEUED_SQL: &str = "SELECT 1 FROM jobs WHERE state_code = 1 LIMIT 1";

/// Whether a job is queued or a worker holds an attempt. Without either no time that passes changes a job, but for the
/// approvals that [`crate::approvals::next_due`] names.
pub fn any_in_motion(conn: &Connection) -> Result<bool> {
    Ok(conn.prepare_cached(ANY_HELD_SQL)?.exists([])?
        || conn.prepare_cached(ANY_QUEUED_SQL)?.exists([])?)
}

pub fn held_by_worker(conn: &Connection) -> Result<HashMap<WorkerId, i64>> {
    let mut stmt = conn.prepare_cached(
        "SELECT worker_id, SUM(cpu_millis) FROM attempts
         WHERE freed_ms IS NULL GROUP BY worker_id",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, [u8; 16]>(0)?, r.get::<_, i64>(1)?)))?;
    let mut out = HashMap::new();
    for row in rows {
        let (worker, held) = row?;
        out.insert(
            WorkerId::from_bytes(worker).map_err(|_| Error::Corrupt("worker id"))?,
            held,
        );
    }
    Ok(out)
}

/// What the controller offers one live worker (its effective size, the report under the approved
/// ceilings) and the operator priority approved for it: what a placement pass ranks by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Approved {
    pub size: Capacity,
    pub priority: i32,
}

/// The effective size and approved priority of every live worker, one read of a small table. The
/// placement pass ranks and groups by these, never by the size a worker claimed in its hello, so a
/// ceiling or a priority changed after the worker connected is used by the next pass.
pub fn approved_by_worker(conn: &Connection) -> Result<HashMap<WorkerId, Approved>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, cpu_millis, memory_bytes, disk_bytes, priority
         FROM workers WHERE revoked_ms IS NULL",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            Approved {
                size: Capacity {
                    cpu_millis: r.get(1)?,
                    memory_bytes: r.get(2)?,
                    disk_bytes: r.get(3)?,
                },
                priority: r.get(4)?,
            },
        ))
    })?;
    let mut out = HashMap::new();
    for row in rows {
        let (worker, approved) = row?;
        out.insert(
            WorkerId::from_bytes(worker).map_err(|_| Error::Corrupt("worker id"))?,
            approved,
        );
    }
    Ok(out)
}

/// What the attempts the worker's whole machine is not free of yet reserve (every identity that states the
/// same host, as `free_capacity` charges them). Disk is the sum of the reservations whatever the
/// worker measured; compare it with the effective size only when that is non-zero.
pub fn reserved_on_host(conn: &Connection, worker: WorkerId) -> Result<Capacity> {
    conn.prepare_cached(
        "SELECT COALESCE(SUM(a.cpu_millis), 0), COALESCE(SUM(a.memory_bytes), 0),
                COALESCE(SUM(a.disk_bytes), 0)
         FROM workers me JOIN workers h
              ON ((me.host_id IS NOT NULL AND h.host_id = me.host_id)
                  OR (me.host_id IS NULL AND h.id = me.id))
         JOIN attempts a ON a.worker_id = h.id AND a.freed_ms IS NULL
         WHERE me.id = ?1",
    )?
    .query_row([worker.as_bytes()], |r| {
        Ok(Capacity {
            cpu_millis: r.get(0)?,
            memory_bytes: r.get(1)?,
            disk_bytes: r.get(2)?,
        })
    })
    .map_err(Error::from)
}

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

pub fn acknowledge(
    tx: &Transaction<'_>,
    worker: WorkerId,
    attempt: AttemptId,
    fence: Fence,
    now: UnixMillis,
) -> Result<UnixMillis> {
    tx.prepare_cached(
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
    if current.fence != fence || current.state != JobState::Leased {
        return Err(Error::Conflict);
    }
    let mut next = jobs::transition(tx, tenant, job, Actor::Controller, Event::OfferLapsed, now)?;
    tx.prepare_cached("UPDATE jobs SET leased_ms = NULL WHERE id = ?1 AND tenant_id = ?2")?
        .execute(params![job.as_bytes(), tenant.as_bytes()])?;
    tx.prepare_cached("UPDATE attempts SET released_ms = ?2, freed_ms = ?2 WHERE id = ?1")?
        .execute(params![attempt.as_bytes(), now.0])?;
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
    pub lease_until: UnixMillis,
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
        "SELECT id, tenant_id, job_id, fence, acked_ms IS NOT NULL, lease_until_ms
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
            r.get::<_, i64>(5)?,
        ))
    })?;
    rows.map(|row| {
        let (attempt, tenant, job, fence, acknowledged, until) = row?;
        Ok(Held {
            attempt: AttemptId::from_bytes(attempt).map_err(|_| Error::Corrupt("attempt_id"))?,
            tenant: TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?,
            job: JobId::from_bytes(job).map_err(|_| Error::Corrupt("job_id"))?,
            fence: Fence(fence as u64),
            acknowledged,
            lease_until: UnixMillis(until),
        })
    })
    .collect()
}

/// Extends the lease of every attempt the worker names, and answers those it has nothing more to run for: it lost
/// them, or their verdict is in. A lease goes on until the machine is free of the attempt.
pub fn renew(
    tx: &Transaction<'_>,
    worker: WorkerId,
    held: &[AttemptId],
    lease_ms: i64,
    now: UnixMillis,
) -> Result<(UnixMillis, Vec<AttemptId>)> {
    if held.len() > MAX_HELD_ATTEMPTS {
        return Err(Error::InvalidInput("held attempts"));
    }
    let revoked: bool = tx
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM workers WHERE id = ?1 AND revoked_ms IS NOT NULL)",
        )?
        .query_row([worker.as_bytes()], |r| r.get(0))?;
    if revoked {
        return Err(Error::Forbidden);
    }
    let until = UnixMillis(now.0.saturating_add(lease_ms));
    let mut stmt = tx.prepare_cached(
        "UPDATE attempts SET lease_until_ms = MAX(lease_until_ms, ?3)
         WHERE id = ?1 AND worker_id = ?2 AND acked_ms IS NOT NULL AND freed_ms IS NULL
           AND lease_until_ms >= ?4
         RETURNING released_ms IS NULL",
    )?;
    let mut stop = Vec::new();
    for attempt in held {
        let running: Option<bool> = stmt
            .query_row(
                params![attempt.as_bytes(), worker.as_bytes(), until.0, now.0],
                |r| r.get(0),
            )
            .optional()?;
        if running != Some(true) {
            stop.push(*attempt);
        }
    }
    Ok((until, stop))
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
    advance(tx, attempt, actor, event, now, logs, Reserved::Free)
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
fn rests_until(queued: i64, reruns: i64) -> i64 {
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
/// A fault that a worker reports once steps ran does not count, whatever its class: a step can write what makes its exit
/// look like one of the runtime (`Runtime`), leave out an artifact (`Publication`) and spoil the next step
/// (`Preparation`). Nor does an attempt that outlived the job's time limit, which a job can bring about too.
fn runs_again(
    tx: &Transaction<'_>,
    job: JobId,
    attempt: AttemptId,
    event: Event,
    machine: Reserved,
    now: UnixMillis,
) -> Result<Option<FailureClass>> {
    let Some(class) = jobs::failure_of(event)
        .filter(|class| class.outcome() == sentinel_core::Outcome::InfraFailed)
    else {
        return Ok(None);
    };
    let untouched = class == FailureClass::Preparation && machine == Reserved::Free;
    let gone = matches!(
        event,
        Event::LeaseExpired | Event::WorkerLost | Event::Reconciled
    );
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
///   except `Settled`. No process of the job runs any more; the worker made sure before it sent the verdict.
/// - **free**: what the attempt reserved can be given away. Until then no capacity sum leaves it out, so the cleanup
///   never competes with a job placed on top of it.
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

/// Gives back what an attempt whose job has ended still reserves; `false` when there is none.
fn free(tx: &Transaction<'_>, attempt: AttemptId, now: UnixMillis) -> Result<bool> {
    Ok(tx
        .prepare_cached(
            "UPDATE attempts SET freed_ms = ?2
             WHERE id = ?1 AND released_ms IS NOT NULL AND freed_ms IS NULL",
        )?
        .execute(params![attempt.as_bytes(), now.0])?
        == 1)
}

fn advance(
    tx: &Transaction<'_>,
    attempt: AttemptId,
    actor: Actor,
    event: Event,
    now: UnixMillis,
    logs: Option<&LogStore>,
    machine: Reserved,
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
    let again = runs_again(tx, job, attempt, event, machine, now)?;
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
    tx.prepare_cached(
        "UPDATE attempts SET released_ms = ?2, freed_ms = CASE WHEN ?4 THEN ?2 END, failure_class = ?5,
             log_state = CASE WHEN log_state = 0 THEN ?3 ELSE log_state END
         WHERE id = ?1",
    )?
    .execute(params![
        attempt.as_bytes(),
        now.0,
        if ended {
            LogState::Complete
        } else {
            LogState::Incomplete
        }
        .code(),
        machine != Reserved::Settling,
        jobs::failure_of(event).map(encode_failure),
    ])?;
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

pub fn expired(conn: &Connection, now: UnixMillis) -> Result<Vec<AttemptId>> {
    Ok(expired_scoped(conn, now)?
        .into_iter()
        .map(|(attempt, _, _)| attempt)
        .collect())
}

pub fn expired_scoped(
    conn: &Connection,
    now: UnixMillis,
) -> Result<Vec<(AttemptId, RunId, JobId)>> {
    let decode = |r: &rusqlite::Row<'_>| -> Result<(AttemptId, RunId, JobId)> {
        Ok((
            AttemptId::from_bytes(r.get(0)?).map_err(|_| Error::Corrupt("attempt_id"))?,
            RunId::from_bytes(r.get(1)?).map_err(|_| Error::Corrupt("run_id"))?,
            JobId::from_bytes(r.get(2)?).map_err(|_| Error::Corrupt("job_id"))?,
        ))
    };
    let mut stmt = conn.prepare_cached(
        "SELECT a.id, j.run_id, j.id FROM attempts a JOIN jobs j ON j.id = a.job_id
         WHERE a.freed_ms IS NULL AND a.acked_ms IS NOT NULL AND a.lease_until_ms < ?1
         ORDER BY a.lease_until_ms",
    )?;
    let rows = stmt.query([now.0])?;
    let mut out = sweep::decoded(rows, SWEEP_BATCH, "attempts", decode)?;
    let mut overrun = conn.prepare_cached(
        "SELECT a.id, j.run_id, j.id FROM attempts a JOIN jobs j ON j.id = a.job_id
         WHERE a.freed_ms IS NULL AND a.acked_ms IS NOT NULL
           AND a.acked_ms + j.timeout_ms + ?2 < ?1",
    )?;
    let rows = overrun.query(params![now.0, EXECUTION_GRACE_MS])?;
    for row in sweep::decoded(rows, SWEEP_BATCH, "attempts", decode)? {
        if !out.iter().any(|(a, _, _)| *a == row.0) {
            out.push(row);
        }
    }
    Ok(out)
}

/// Ends the job; it is never queued again, because what the attempt already did is unknown.
///
/// The deadline is re-checked here, in the same transaction as the transition, so a renewal
/// that committed after the sweep read the lease as due wins.
pub fn expire(
    tx: &Transaction<'_>,
    attempt: AttemptId,
    now: UnixMillis,
    logs: Option<&LogStore>,
) -> Result<JobState> {
    if !lease_over(tx, attempt, now)? {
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

fn lease_over(conn: &Connection, attempt: AttemptId, now: UnixMillis) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM attempts a JOIN jobs j ON j.id = a.job_id
             WHERE a.id = ?1 AND a.freed_ms IS NULL AND a.acked_ms IS NOT NULL
               AND (a.lease_until_ms < ?2 OR a.acked_ms + j.timeout_ms + ?3 < ?2))",
        )?
        .query_row(
            params![attempt.as_bytes(), now.0, EXECUTION_GRACE_MS],
            |r| r.get(0),
        )?)
}

pub fn expire_batch(
    tx: &Transaction<'_>,
    due: &[(AttemptId, bool)],
    now: UnixMillis,
) -> Result<Swept> {
    sweep::each(tx, due, |&(attempt, ended)| {
        // `due` was read before this transaction: an attempt renewed or finished since is no longer this pass's.
        if !lease_over(tx, attempt, now)? {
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
/// and is not queued again.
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
/// whose lease still holds is left alone: its worker may come back and go on.
pub fn reconcile_startup(
    tx: &Transaction<'_>,
    now: UnixMillis,
    logs: Option<&LogStore>,
) -> Result<Reconciled> {
    let mut total = sweep::each(tx, expired(tx, now)?, |attempt| {
        expire(tx, attempt, now, logs).map(|_| true)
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

const QUEUED_TOO_LONG_SQL: &str =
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
    tx.prepare_cached(
        "UPDATE attempts SET freed_ms = ?2, summary = COALESCE(?3, summary) WHERE id = ?1",
    )?
    .execute(params![attempt.as_bytes(), now.0, completed])?;
    Ok(true)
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
    let next = advance(tx, attempt, Actor::Worker(fence), event, now, logs, machine)?;
    if let Some(summary) = summary {
        // The job's declared outputs commit with the transition that ended it, under the same fence, so the jobs
        // that need it read exactly what this attempt wrote.
        if next.is_terminal()
            && let Ok(decoded) = AttemptSummary::decode(summary)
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

pub fn release_dependents(
    tx: &Transaction<'_>,
    tenant: TenantId,
    run: RunId,
    now: UnixMillis,
) -> Result<usize> {
    release_dependents_with(tx, tenant, run, now, &mut None)
}

fn release_dependents_with(
    tx: &Transaction<'_>,
    tenant: TenantId,
    run: RunId,
    now: UnixMillis,
    cached: &mut Option<sentinel_pipeline::RunSpec>,
) -> Result<usize> {
    let mut states = runs::run_jobs(tx, tenant, run)?;
    if !states.iter().any(|(_, s)| *s == JobState::Blocked) {
        return Ok(0);
    }
    if cached.is_none() {
        *cached = Some(runs::get_run_spec(tx, tenant, run)?);
    }
    let spec = cached.as_ref().ok_or(Error::Corrupt("run_specs.spec"))?;
    let mut by_failure = failure_skips(&states, spec)?;
    // Asked only of a pipeline that filters: every other release goes without the query.
    let left_out = if spec.pipeline.filters_paths() {
        runs::left_out(tx, tenant, run)?
    } else {
        Vec::new()
    };
    let mut facts: Option<RunFacts> = None;
    let mut released = 0;
    for index in 0..states.len() {
        let (job, state) = states[index];
        if state != JobState::Blocked {
            continue;
        }
        let effective = |need: u16| effective_state(&states, &by_failure, usize::from(need));
        let Some(compiled) = spec.pipeline.jobs.get(index) else {
            return Err(Error::Corrupt("run_specs.spec"));
        };
        if compiled
            .needs
            .iter()
            .any(|need| usize::from(*need) >= index)
        {
            return Err(Error::Corrupt("run_specs.spec"));
        }
        let mut why = SkipReason::Condition;
        let event = match &compiled.spec.condition {
            // It waits for its turn like any other, or what needs it would start before what it needs.
            _ if left_out.contains(&job) => {
                if compiled
                    .needs
                    .iter()
                    .any(|need| !matches!(effective(*need), JobState::Terminal(_)))
                {
                    continue;
                }
                why = SkipReason::Paths;
                Event::Skip
            }
            None => {
                let mut decision = Some(true);
                for need in &compiled.needs {
                    match dependency_decision(DependencyPolicy::OnSuccess, effective(*need)) {
                        Some(true) => {}
                        Some(false) => {
                            decision = Some(false);
                            break;
                        }
                        None => {
                            decision = None;
                            break;
                        }
                    }
                }
                match decision {
                    Some(true) => Event::DependenciesSatisfied,
                    Some(false) => {
                        why = SkipReason::Dependency;
                        Event::Skip
                    }
                    None => continue,
                }
            }
            Some(condition) => {
                let mut summary = DependencySummary {
                    all_succeeded: true,
                    any_failed: false,
                };
                let mut results = Vec::with_capacity(compiled.needs.len());
                let mut waiting = false;
                for need in &compiled.needs {
                    let JobState::Terminal(counted) = effective(*need) else {
                        waiting = true;
                        break;
                    };
                    let need = usize::from(*need);
                    let JobState::Terminal(actual) = states[need].1 else {
                        return Err(Error::Corrupt("run_specs.spec"));
                    };
                    summary.all_succeeded &= counted.is_success();
                    summary.any_failed |= !counted.is_success();
                    results.push((spec.pipeline.jobs[need].name.as_str(), actual));
                }
                if waiting {
                    continue;
                }
                if facts.is_none() {
                    facts = Some(run_facts(tx, tenant, run)?);
                }
                let Some(facts) = facts.as_ref() else {
                    return Err(Error::Corrupt("run facts"));
                };
                if !condition.uses_status_function() && (!summary.all_succeeded || facts.cancelled)
                {
                    why = if summary.all_succeeded {
                        SkipReason::Canceled
                    } else {
                        SkipReason::Dependency
                    };
                    Event::Skip
                } else {
                    let context = ScheduleContext {
                        facts,
                        sha: &spec.source.sha,
                        run,
                        job,
                        job_name: &compiled.name,
                        inputs: &spec.inputs,
                        summary,
                        results,
                    };
                    match condition.eval(&context).map(|v| v.as_condition()) {
                        Ok(Some(true)) => Event::DependenciesSatisfied,
                        Ok(Some(false)) => Event::Skip,
                        Ok(None) | Err(_) => Event::ConditionFailed,
                    }
                }
            }
        };
        if event == Event::Skip {
            runs::set_skip(tx, tenant, job, why)?;
        }
        let next = if event == Event::DependenciesSatisfied {
            crate::approvals::proceed(tx, tenant, job, now)?
        } else {
            jobs::transition(tx, tenant, job, Actor::Controller, event, now)?
        };
        if next == JobState::Blocked {
            continue;
        }
        let ended_by_failure = next == JobState::Terminal(Outcome::Skipped)
            && compiled.needs.iter().any(|need| {
                matches!(
                    effective_state(&states, &by_failure, usize::from(*need)),
                    JobState::Terminal(o) if !o.is_success()
                )
            });
        states[index].1 = next;
        by_failure[index] = ended_by_failure;
        released += 1;
    }
    Ok(released)
}

fn effective_state(states: &[(JobId, JobState)], by_failure: &[bool], index: usize) -> JobState {
    if by_failure[index] {
        JobState::Terminal(Outcome::Failed)
    } else {
        states[index].1
    }
}

/// Jobs skipped because something before them failed count as failed for those behind them, so a skip never hides a
/// failure.
fn failure_skips(
    states: &[(JobId, JobState)],
    spec: &sentinel_pipeline::RunSpec,
) -> Result<Vec<bool>> {
    let mut blocked = vec![false; states.len()];
    for (index, (_, state)) in states.iter().enumerate() {
        if *state != JobState::Terminal(Outcome::Skipped) {
            continue;
        }
        let compiled = spec
            .pipeline
            .jobs
            .get(index)
            .ok_or(Error::Corrupt("run_specs.spec"))?;
        let mut by_failure = false;
        for need in &compiled.needs {
            let need = usize::from(*need);
            if need >= index {
                return Err(Error::Corrupt("run_specs.spec"));
            }
            by_failure |=
                blocked[need] || matches!(states[need].1, JobState::Terminal(o) if !o.is_success());
        }
        blocked[index] = by_failure;
    }
    Ok(blocked)
}

struct RunFacts {
    repo: RepoId,
    repo_name: String,
    cancelled: bool,
    event: sentinel_pipeline::EventValues,
}

fn run_facts(conn: &Connection, tenant: TenantId, run: RunId) -> Result<RunFacts> {
    let (repo, repo_name, cancelled): ([u8; 16], String, i64) = conn
        .prepare_cached(
            "SELECT r.repo_id, p.name, r.cancel_requested FROM runs r
             JOIN repos p ON p.id = r.repo_id AND p.tenant_id = r.tenant_id
             WHERE r.id = ?1 AND r.tenant_id = ?2",
        )?
        .query_row(params![run.as_bytes(), tenant.as_bytes()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?
        .ok_or(Error::NotFound)?;
    Ok(RunFacts {
        repo: RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?,
        repo_name,
        cancelled: cancelled != 0,
        event: crate::provenance::event_facts(conn, run)?,
    })
}

struct ScheduleContext<'a> {
    facts: &'a RunFacts,
    sha: &'a str,
    run: RunId,
    job: JobId,
    job_name: &'a str,
    /// The values this run was given, so a condition reads the same `inputs.<name>` a dispatch did.
    inputs: &'a [(String, sentinel_pipeline::InputValue)],
    summary: DependencySummary,
    results: Vec<(&'a str, Outcome)>,
}

impl Context for ScheduleContext<'_> {
    fn phase(&self) -> Phase {
        Phase::Schedule
    }

    fn lookup(&self, path: &[String]) -> Lookup {
        let key: Vec<&str> = path.iter().map(String::as_str).collect();
        Lookup::Value(match key.as_slice() {
            ["event", field] => match self.facts.event.lookup(field, self.sha) {
                Some(value) => value,
                None => return Lookup::Unresolved,
            },
            ["repo", "id"] => Value::Str(self.facts.repo.to_string()),
            ["repo", "name"] => Value::Str(self.facts.repo_name.clone()),
            ["run", "id"] => Value::Str(self.run.to_string()),
            ["job", "id"] => Value::Str(self.job.to_string()),
            ["job", "name"] => Value::Str(self.job_name.to_owned()),
            ["needs", name, "result"] => match self.results.iter().find(|(n, _)| n == name) {
                Some((_, outcome)) => Value::Str(outcome.as_str().to_owned()),
                None => return Lookup::Unresolved,
            },
            ["inputs", name] => match self.inputs.iter().find(|(n, _)| n == name) {
                Some((_, value)) => value.expr_value(),
                None => return Lookup::Unresolved,
            },
            _ => return Lookup::Unresolved,
        })
    }

    fn dependency_summary(&self) -> Option<DependencySummary> {
        Some(self.summary)
    }

    fn cancelled(&self) -> Option<bool> {
        Some(self.facts.cancelled)
    }

    fn hash_files(&self, _patterns: &[&str]) -> std::result::Result<String, HashFilesError> {
        Err(HashFilesError::UnsupportedPlatform)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedJob {
    pub job: JobId,
    pub name: String,
    pub run: RunId,
    pub repo: RepoId,
    pub age_ms: i64,
    pub reason: WaitReason,
    /// What ended its last attempt, of a job that runs again by itself.
    pub fault: Option<Fault>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fault {
    pub class: Option<FailureClass>,
    /// Why, as JSON (see [`crate::failures`]). It comes a moment after the end.
    pub failure: Option<String>,
}

const LAST_FAULT_SQL: &str = "SELECT a.failure_class, f.body FROM attempts a
    LEFT JOIN attempt_failures f ON f.run_id = ?1 AND f.attempt_id = a.id
    WHERE a.job_id = ?2 AND a.tenant_id = ?3 AND a.acked_ms IS NOT NULL AND a.released_ms IS NOT NULL
    ORDER BY a.fence DESC LIMIT 1";

fn last_fault(
    conn: &Connection,
    tenant: TenantId,
    run: RunId,
    job: JobId,
) -> Result<Option<Fault>> {
    let found: Option<(Option<i64>, Option<String>)> = conn
        .prepare_cached(LAST_FAULT_SQL)?
        .query_row(
            params![run.as_bytes(), job.as_bytes(), tenant.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    found
        .map(|(class, failure)| {
            let class = class
                .map(|class| decode_failure(class).ok_or(Error::Corrupt("failure_class")))
                .transpose()?;
            Ok(Fault { class, failure })
        })
        .transpose()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuePage {
    pub jobs: Vec<QueuedJob>,
    pub total: usize,
}

macro_rules! waiting_columns {
    () => {
        "SELECT j.id, j.run_id, j.repo_id, j.queued_ms, j.state_code, j.cpu_millis,
                j.memory_bytes, j.disk_bytes, j.cancel_requested, j.arch, j.labels,
                j.image_digest, j.image_platform IS NOT NULL,
                j.concurrency_group IS NOT NULL, j.pull_request, j.spec_index,
                j.runtime, j.locks, j.name, j.lost_reruns, j.lost_worker, j.approval = 2
         FROM jobs j "
    };
}

macro_rules! waiting_visibility {
    () => {
        concat!(
            "EXISTS (",
            repo_query!("1", "AND r.id = j.repo_id AND r.tenant_id = j.tenant_id"),
            ")"
        )
    };
}

const QUEUED_PAGE_SQL: &str = concat!(
    waiting_columns!(),
    "WHERE j.tenant_id = ?5 AND j.state_code IN (0, 1) AND j.queued_ms IS NOT NULL
     AND ",
    waiting_visibility!(),
    " ORDER BY j.queued_ms, j.created_seq LIMIT ?6"
);
const BLOCKED_PAGE_SQL: &str = concat!(
    waiting_columns!(),
    "WHERE j.tenant_id = ?5 AND j.state_code IN (0, 1) AND j.queued_ms IS NULL
     AND ",
    waiting_visibility!(),
    " ORDER BY j.queued_ms, j.created_seq LIMIT ?6"
);
const WAITING_COUNT_SQL: &str = concat!(
    "SELECT COUNT(*) FROM jobs j WHERE j.tenant_id = ?5 AND j.state_code IN (0, 1)
     AND ",
    waiting_visibility!()
);
const WAITING_ONE_SQL: &str = concat!(waiting_columns!(), "WHERE j.id = ?1 AND j.tenant_id = ?2");
const GROUP_HELD_SQL: &str = concat!(
    "SELECT NOT ",
    group_free_sql!(),
    " FROM jobs j WHERE j.id = ?1"
);

struct Waiting {
    job: JobId,
    name: String,
    run: RunId,
    repo: Option<[u8; 16]>,
    queued: Option<i64>,
    state: i64,
    cancel: bool,
    resolved: bool,
    grouped: bool,
    /// How many external resources the job declares; zero for the overwhelming majority.
    locks: i64,
    /// How often the job was lost since it was last put to work, and which worker lost it last.
    lost: i64,
    lost_worker: Option<[u8; 16]>,
    /// It asked, and nobody has answered.
    asks: bool,
    pick: Pick,
}

fn waiting_row(tenant: TenantId, r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<Waiting>> {
    let job: [u8; 16] = r.get(0)?;
    let run: [u8; 16] = r.get(1)?;
    let repo: Option<[u8; 16]> = r.get(2)?;
    let queued: Option<i64> = r.get(3)?;
    let digest: Option<String> = r.get(11)?;
    let pick = (
        r.get::<_, i64>(5)?,
        r.get::<_, i64>(6)?,
        r.get::<_, i64>(7)?,
        r.get::<_, Option<String>>(9)?,
        r.get::<_, Vec<u8>>(10)?,
        r.get::<_, bool>(14)?,
        r.get::<_, i64>(15)?,
        r.get::<_, i64>(16)?,
    );
    let (state, cancel, resolved, grouped) = (
        r.get::<_, i64>(4)?,
        r.get::<_, bool>(8)?,
        r.get::<_, bool>(12)?,
        r.get::<_, bool>(13)?,
    );
    let locks = r.get::<_, i64>(17)?;
    let name = r.get(18)?;
    let (lost, lost_worker, asks) = (r.get(19)?, r.get(20)?, r.get(21)?);
    Ok((|| {
        let job = JobId::from_bytes(job).map_err(|_| Error::Corrupt("job_id"))?;
        let run = RunId::from_bytes(run).map_err(|_| Error::Corrupt("run_id"))?;
        let (cpu_millis, memory_bytes, disk_bytes, arch, labels, pull_request, spec_index, runtime) =
            pick;
        Ok(Waiting {
            job,
            name,
            run,
            repo,
            queued,
            state,
            cancel,
            resolved: resolved && digest.is_some(),
            grouped,
            locks,
            lost,
            lost_worker,
            asks,
            pick: Pick {
                tenant,
                repo,
                job,
                run,
                cpu_millis,
                memory_bytes,
                disk_bytes,
                image_digest: digest.unwrap_or_default(),
                image_platform: String::new(),
                spec_index,
                arch,
                labels,
                pull_request,
                runtime,
                queued_ms: queued.unwrap_or(0),
                priority: 0,
                created_seq: 0,
            },
        })
    })())
}

/// Asks placement's own questions, so its answer changes with placement.
struct Explainer<'c> {
    conn: &'c Connection,
    tenant: TenantId,
    connected: &'c [WorkerId],
    now: UnixMillis,
    /// The reader administers the platform, and may know of every organization.
    platform: bool,
    workers: Option<Vec<Reachable>>,
    free: HashMap<WorkerId, Capacity>,
    fairness: HashMap<WorkerId, Fairness>,
    condition_only: HashMap<RunId, Vec<bool>>,
    locality: LocalityCache,
}

impl<'c> Explainer<'c> {
    fn new(
        conn: &'c Connection,
        tenant: TenantId,
        connected: &'c [WorkerId],
        platform: bool,
    ) -> Self {
        Explainer {
            conn,
            tenant,
            connected,
            // Leases and queue times are on the steady clock, and placement judges them on it.
            now: UnixMillis::steady(),
            platform,
            workers: None,
            free: HashMap::new(),
            fairness: HashMap::new(),
            condition_only: HashMap::new(),
            locality: LocalityCache::default(),
        }
    }

    fn explain(&mut self, w: &Waiting) -> Result<WaitReason> {
        match decode_state(w.state).ok_or(Error::Corrupt("state_code"))? {
            JobState::Blocked if w.asks => return Ok(WaitReason::Approval),
            JobState::Blocked => {
                let index =
                    usize::try_from(w.pick.spec_index).map_err(|_| Error::Corrupt("spec_index"))?;
                let conditions = match self.condition_only.get(&w.run) {
                    Some(conditions) => conditions,
                    None => {
                        let spec = runs::get_run_spec(self.conn, self.tenant, w.run)?;
                        self.condition_only.entry(w.run).or_insert_with(|| {
                            spec.pipeline
                                .jobs
                                .iter()
                                .map(|job| job.spec.condition.is_some() && job.needs.is_empty())
                                .collect()
                        })
                    }
                };
                return Ok(
                    if conditions
                        .get(index)
                        .copied()
                        .ok_or(Error::Corrupt("spec_index"))?
                    {
                        WaitReason::Policy("condition")
                    } else {
                        WaitReason::Dependency
                    },
                );
            }
            JobState::Queued => {}
            _ => return Err(Error::InvalidInput("job is not waiting")),
        }
        if w.cancel {
            return Ok(WaitReason::Policy("cancel requested"));
        }
        if !w.resolved {
            return Ok(WaitReason::Policy("image unresolved"));
        }
        if w.grouped {
            let held: bool = self
                .conn
                .prepare_cached(GROUP_HELD_SQL)?
                .query_row([w.job.as_bytes()], |r| r.get(0))?;
            if held {
                return Ok(WaitReason::ConcurrencyLimit);
            }
        }
        // A resource is held by a job of another run; the group above only orders runs of a repository.
        if w.locks > 0
            && let Some(resource) = self
                .conn
                .prepare_cached(crate::locks::WAITING_FOR_SQL)?
                .query_row(
                    params![self.tenant.as_bytes(), w.job.as_bytes(), self.now.0],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
        {
            return Ok(WaitReason::ResourceLock { resource });
        }
        let ready_at = rests_until(w.pick.queued_ms, w.lost);
        if w.lost > 0 && self.now.0 < ready_at {
            return Ok(WaitReason::RunsAgain);
        }
        let loser = w
            .lost_worker
            .filter(|_| self.now.0 < ready_at.saturating_add(LOST_ELSEWHERE_MS));
        let pick = &w.pick;
        let workers = match self.workers.take() {
            Some(workers) => workers,
            None => waiting::reachable(self.conn, self.tenant)?,
        };
        let reason = if self.platform {
            self.against(&workers, pick, loser)
        } else {
            self.among_own(&workers, pick, loser)
        };
        self.workers = Some(workers);
        reason
    }

    /// The same for a reader who must not learn that other organizations are there: machines and the organization's own
    /// jobs are named, everything else that holds a job up is one and the same answer.
    fn among_own(
        &mut self,
        workers: &[Reachable],
        pick: &Pick,
        loser: Option<[u8; 16]>,
    ) -> Result<WaitReason> {
        let fitting: Vec<&Reachable> = workers.iter().filter(|w| waiting::fits(pick, w)).collect();
        if fitting.is_empty() {
            let mut reason =
                waiting::misfit(self.conn, self.tenant, workers, pick, self.connected)?;
            // Measured on the machine, so it moves with whatever else runs there.
            if let WaitReason::DiskShort { closest, .. } = &mut reason {
                *closest = None;
            }
            return Ok(reason);
        }
        let (mut own, mut held_off, mut lost_here) = (false, false, false);
        for Reachable {
            id, facts, alone, ..
        } in &fitting
        {
            if facts.draining || !self.connected.contains(id) {
                continue;
            }
            // On a machine others use too, their jobs may have brought it about: then it is one that is not free.
            if *alone && health::refuses(self.conn, *id, facts.held_off, self.now)? {
                held_off = true;
                continue;
            }
            if loser == Some(*id.as_bytes()) {
                lost_here = true;
                continue;
            }
            let left = match self.free.get(id) {
                Some(left) => *left,
                None => {
                    let left = facts
                        .size()
                        .without(held_by_tenant(self.conn, *id, self.tenant)?);
                    self.free.insert(*id, left);
                    left
                }
            };
            if left.holds(pick) {
                return Ok(WaitReason::FreeWorker);
            }
            own = true;
        }
        Ok(if own {
            WaitReason::OwnJobs
        } else if lost_here {
            WaitReason::RunsAgain
        } else if held_off {
            held_off_ones(fitting.iter().filter(|w| w.alone))
        } else {
            unavailable(&fitting)
        })
    }

    /// `loser` is the worker that lost the job and has to leave it to others for now.
    fn against(
        &mut self,
        workers: &[Reachable],
        pick: &Pick,
        loser: Option<[u8; 16]>,
    ) -> Result<WaitReason> {
        let fitting: Vec<&Reachable> = workers.iter().filter(|w| waiting::fits(pick, w)).collect();
        if fitting.is_empty() {
            return waiting::misfit(self.conn, self.tenant, workers, pick, self.connected);
        }
        let (mut any_connected, mut held_fairness, mut held_locality) = (false, false, false);
        let (mut any_held_off, mut lost_here) = (false, false);
        for Reachable {
            id, facts, shared, ..
        } in &fitting
        {
            if facts.draining || !self.connected.contains(id) {
                continue;
            }
            if health::refuses(self.conn, *id, facts.held_off, self.now)? {
                any_held_off = true;
                continue;
            }
            if loser == Some(*id.as_bytes()) {
                lost_here = true;
                continue;
            }
            any_connected = true;
            let own = shared.then_some(self.tenant);
            let free = match self.free.get(id) {
                Some(free) => *free,
                None => {
                    let mut free = free_capacity(self.conn, *id)?;
                    if let Some(tenant) = own {
                        let size = facts.size();
                        free = room_in_share(self.conn, *id, tenant, size, free, size)?;
                    }
                    self.free.insert(*id, free);
                    free
                }
            };
            if !free.holds(pick) {
                continue;
            }
            let fairness = match self.fairness.get(id) {
                Some(fairness) => *fairness,
                None => {
                    let fairness = waiting_fairness(
                        self.conn,
                        facts.pool,
                        facts,
                        facts.size(),
                        own,
                        self.now,
                    )?;
                    self.fairness.insert(*id, fairness);
                    fairness
                }
            };
            if fairness_hold(&fairness, pick, free.cpu_millis) {
                held_fairness = true;
                continue;
            }
            if !shared && self.locality.holds(self.conn, *id, facts, pick, self.now)? {
                held_locality = true;
                continue;
            }
            return Ok(WaitReason::Ready);
        }
        Ok(if held_fairness {
            WaitReason::FairnessHold
        } else if held_locality {
            WaitReason::LocalityWait
        } else if any_connected {
            WaitReason::Capacity
        } else if lost_here {
            WaitReason::RunsAgain
        } else if any_held_off {
            held_off_ones(fitting.iter())
        } else {
            unavailable(&fitting)
        })
    }
}

fn held_off_ones<'a>(fitting: impl Iterator<Item = &'a &'a Reachable>) -> WaitReason {
    WaitReason::HeldOff(Machines::of(fitting.filter(|w| w.facts.held_off.is_some())))
}

/// Of workers none of which is connected and takes jobs.
fn unavailable(fitting: &[&Reachable]) -> WaitReason {
    if fitting.iter().any(|w| w.facts.draining) {
        WaitReason::Drain(Machines::of(fitting.iter().filter(|w| w.facts.draining)))
    } else {
        WaitReason::WorkerOffline(Machines::of(fitting.iter()))
    }
}

pub fn list_queue(
    conn: &Connection,
    principal: Principal,
    tenant: TenantId,
    connected: &[WorkerId],
    limit: usize,
) -> Result<QueuePage> {
    crate::auth::repo_scope(principal, Permissions::READ)?;
    let total: i64 = conn.prepare_cached(WAITING_COUNT_SQL)?.query_row(
        params![
            principal.user.as_bytes(),
            Permissions::READ.bits(),
            principal.tenant.as_ref().map(TenantId::as_bytes),
            principal.repo.as_ref().map(RepoId::as_bytes),
            tenant.as_bytes()
        ],
        |r| r.get(0),
    )?;
    let mut rows: Vec<Waiting> = Vec::with_capacity(limit.min(total.max(0) as usize));
    for sql in [QUEUED_PAGE_SQL, BLOCKED_PAGE_SQL] {
        let left = limit - rows.len();
        if left == 0 {
            break;
        }
        let mut stmt = conn.prepare_cached(sql)?;
        let page = stmt.query_map(
            params![
                principal.user.as_bytes(),
                Permissions::READ.bits(),
                principal.tenant.as_ref().map(TenantId::as_bytes),
                principal.repo.as_ref().map(RepoId::as_bytes),
                tenant.as_bytes(),
                left as i64
            ],
            |r| waiting_row(tenant, r),
        )?;
        for row in page {
            rows.push(row??);
        }
    }
    let platform = crate::auth::is_platform_admin(conn, principal)?;
    let mut explainer = Explainer::new(conn, tenant, connected, platform);
    let mut jobs = Vec::with_capacity(rows.len());
    for row in rows {
        jobs.push(QueuedJob {
            job: row.job,
            run: row.run,
            repo: RepoId::from_bytes(row.repo.ok_or(Error::Corrupt("jobs.repo_id"))?)
                .map_err(|_| Error::Corrupt("repo_id"))?,
            age_ms: row
                .queued
                .map_or(0, |queued| explainer.now.0.saturating_sub(queued).max(0)),
            reason: explainer.explain(&row)?,
            fault: if row.lost > 0 {
                last_fault(conn, tenant, row.run, row.job)?
            } else {
                None
            },
            name: row.name,
        });
    }
    Ok(QueuePage {
        jobs,
        total: usize::try_from(total).map_err(|_| Error::Corrupt("waiting count"))?,
    })
}

/// As a platform administrator reads it.
pub fn wait_reason(
    conn: &Connection,
    tenant: TenantId,
    job: JobId,
    connected: &[WorkerId],
) -> Result<WaitReason> {
    let row = conn
        .prepare_cached(WAITING_ONE_SQL)?
        .query_row(params![job.as_bytes(), tenant.as_bytes()], |r| {
            waiting_row(tenant, r)
        })
        .optional()?
        .ok_or(Error::NotFound)??;
    Explainer::new(conn, tenant, connected, true).explain(&row)
}

/// Why no worker in the job's reach can ever run it, for a job that waits; `None` when one can. It asks nothing of who is
/// connected or busy, so the answer holds until a worker or the job changes.
pub fn never_fits(
    conn: &Connection,
    tenant: TenantId,
    job: JobId,
) -> Result<Option<(String, WaitReason)>> {
    let Some(row) = conn
        .prepare_cached(WAITING_ONE_SQL)?
        .query_row(params![job.as_bytes(), tenant.as_bytes()], |r| {
            waiting_row(tenant, r)
        })
        .optional()?
    else {
        return Ok(None);
    };
    let row = row?;
    if row.state > READY || row.cancel || row.asks {
        return Ok(None);
    }
    let workers = waiting::reachable(conn, tenant)?;
    if workers.iter().any(|w| waiting::fits(&row.pick, w)) {
        return Ok(None);
    }
    let reason = waiting::misfit(conn, tenant, &workers, &row.pick, &[])?;
    Ok(Some((row.name, reason)))
}

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, StatementStatus};
    use sentinel_core::{
        UserId,
        auth::{Namespace, Permissions as P, Principal},
    };

    use super::*;
    use crate::{
        Durability, Store,
        auth::{self, Authority, NamespaceKind, provisioning},
        tenancy::{self, PoolKind},
    };

    const STATEMENTS: &[(&str, &str, &str)] = &[
        ("candidate page", CANDIDATES_SQL, "jobs_ready_repo"),
        (
            "candidate page group check",
            CANDIDATES_SQL,
            "jobs_live_group",
        ),
        (
            "pull-request candidate page",
            PR_CANDIDATES_SQL,
            "jobs_ready_pr",
        ),
        ("large-job probe", LARGE_WAITING_SQL, "jobs_ready_large"),
        ("pull-request probe", PR_WAITING_SQL, "jobs_ready_pr"),
        ("ready tenants", READY_TENANTS_SQL, "jobs_ready_repo"),
        ("ready repositories", READY_REPOS_SQL, "jobs_ready_repo"),
        ("held count", HELD_COUNT_SQL, "attempts_held_by_"),
        ("tenant held", TENANT_HELD_SQL, "attempts_held_by_repo"),
        ("repository held", REPO_HELD_SQL, "attempts_held_by_repo"),
        (
            "free capacity",
            FREE_CAPACITY_SQL,
            "attempts_held_by_worker",
        ),
        (
            "held within a share",
            HELD_BY_TENANT_SQL,
            "attempts_held_by_worker",
        ),
        ("queued page", QUEUED_PAGE_SQL, "jobs_waiting"),
        ("blocked page", BLOCKED_PAGE_SQL, "jobs_waiting"),
        ("waiting count", WAITING_COUNT_SQL, "jobs_waiting"),
        ("group held", GROUP_HELD_SQL, "jobs_live_group"),
        ("prefetch head", PREFETCH_HEAD_SQL, "jobs_queued_since"),
        ("last fault", LAST_FAULT_SQL, "(job_id=?"),
        ("queued too long", QUEUED_TOO_LONG_SQL, "jobs_queued_since"),
        ("disk wanted", DISK_WANTED_SQL, "jobs_queued_since"),
        ("any held", ANY_HELD_SQL, "attempts_held_by_"),
        ("any queued", ANY_QUEUED_SQL, "jobs_"),
    ];

    fn migrated() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrate(&mut conn).unwrap();
        crate::register_functions(&conn).unwrap();
        conn
    }

    fn explain(conn: &Connection, sql: &str) -> Vec<String> {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let values = vec![rusqlite::types::Value::Null; stmt.parameter_count()];
        stmt.query_map(rusqlite::params_from_iter(values), |r| r.get(3))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    }

    #[test]
    fn placement_statements_plan_their_indexes() {
        let conn = migrated();
        for (name, sql, index) in STATEMENTS {
            let plans = explain(&conn, sql);
            assert!(
                plans.iter().any(|p| p.contains(index)),
                "{name} does not use {index}: {plans:?}"
            );
            assert!(
                plans.iter().all(|p| !p.contains("TEMP B-TREE")),
                "{name} sorts: {plans:?}"
            );
            let scans_queue = |p: &String| {
                ["SCAN j", "SCAN jobs", "SCAN attempts", "SCAN o", "SCAN a"]
                    .iter()
                    .any(|table| p == table || p.starts_with(&format!("{table} ")))
                    && !p.contains(index)
            };
            assert!(
                !plans.iter().any(scans_queue),
                "{name} scans the queue: {plans:?}"
            );
        }
    }

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn seeded(runs: usize) -> (tempfile::TempDir, Store, TenantId, PoolId, WorkerId) {
        use sentinel_auth::secret::Secret;
        use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
        use sentinel_protocol::negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion};
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap();
        let (root, tenant, repo, pool, worker) = (
            UserId::new(),
            TenantId::new(),
            RepoId::new(),
            PoolId::new(),
            WorkerId::new(),
        );
        let mut yaml = String::from("schema: 1\non: [push]\njobs:\n");
        for i in 0..50 {
            yaml.push_str(&format!(
                "  j{i:03}:\n    image: alpine:3\n    resources: {{ cpu: \"0.25\", memory: 128MiB, disk: 1GiB }}\n    steps: [{{ id: s, run: 'true' }}]\n"
            ));
        }
        let spec = RunSpec::new(
            PinnedSource::new(
                "https://github.com/o/r.git",
                "0123456789abcdef0123456789abcdef01234567",
                Some("main"),
            )
            .unwrap(),
            compile_str(&yaml).unwrap(),
        )
        .unwrap();
        let now = UnixMillis(1_000);
        store
            .writer()
            .write(move |tx| {
                provisioning::insert_human(tx, root, "Root", true, now)?;
                auth::create_namespace(
                    tx,
                    Principal::new(root, P::ALL, None, None),
                    tenant,
                    Namespace::parse("acme").unwrap(),
                    NamespaceKind::Organization,
                    now,
                )?;
                auth::set_membership(
                    tx,
                    Principal::new(root, P::ALL, None, None),
                    tenant,
                    root,
                    sentinel_core::auth::Role::TenantAdmin,
                )?;
                jobs::insert_repo(tx, tenant, repo, "app", now)?;
                tenancy::create_pool(
                    tx,
                    Authority::HostLocal,
                    pool,
                    "farm",
                    PoolKind::Dedicated(tenant),
                    now,
                )?;
                let issued =
                    crate::workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, now)?;
                let mut text = String::new();
                issued.secret.expose(&mut text);
                crate::workers::enroll(
                    tx,
                    &Secret::parse(&text).unwrap(),
                    crate::workers::Presentation {
                        worker,
                        fingerprint: Secret::generate().digest(),
                        name: "w",
                        negotiated: Negotiated {
                            protocol: ProtocolVersion(1),
                            capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                            arch: Arch::X86_64,
                        },
                    },
                    now,
                )?;
                report_capacity(
                    tx,
                    worker,
                    Capacity {
                        cpu_millis: 8_000,
                        memory_bytes: 8 << 30,
                        disk_bytes: 64 << 30,
                    },
                )?;
                for _ in 0..runs {
                    let ids = runs::create_run(tx, tenant, repo, RunId::new(), &spec, now)?;
                    for job in ids {
                        runs::resolve_image(tx, tenant, job, DIGEST, "linux/amd64")?;
                    }
                }
                Ok(())
            })
            .unwrap();
        (dir, store, tenant, pool, worker)
    }

    #[test]
    fn placement_statements_never_scan_the_queue_at_runtime() {
        let (dir, store, tenant, pool, worker) = seeded(40);
        drop(store);
        let conn = Connection::open(dir.path().join("metadata.sqlite")).unwrap();
        crate::register_functions(&conn).unwrap();
        let repo: [u8; 16] = conn
            .query_row("SELECT id FROM repos LIMIT 1", [], |r| r.get(0))
            .unwrap();
        let job: [u8; 16] = conn
            .query_row("SELECT id FROM jobs LIMIT 1", [], |r| r.get(0))
            .unwrap();
        let user: [u8; 16] = conn
            .query_row("SELECT id FROM users LIMIT 1", [], |r| r.get(0))
            .unwrap();
        let bounds = named_params! {
            ":pool": pool.as_bytes(),
            ":arch": "x86_64",
            ":cpu": 8_000i64,
            ":memory": 8i64 << 30,
            ":disk": 64i64 << 30,
            ":labels": Vec::<u8>::new(),
            ":worker_runtime": 1024i64,
        };
        let page = named_params! {
            ":tenant": tenant.as_bytes(),
            ":repo": repo,
            ":arch": "x86_64",
            ":cpu": 8_000i64,
            ":memory": 8i64 << 30,
            ":disk": 64i64 << 30,
            ":labels": Vec::<u8>::new(),
            ":worker_runtime": 1024i64,
            ":after_priority": i64::MIN,
            ":after_queued": i64::MIN,
            ":after_seq": i64::MIN,
            ":large": 0i64,
            ":large_since": 0i64,
            ":pr_reserve": 0i64,
            ":exclusive": 0i64,
            ":far_cpu": 0i64,
            ":far_memory": 0i64,
            ":far_disk": 0i64,
        };
        let run = |name: &str, sql: &str, params: &[(&str, &dyn rusqlite::ToSql)]| {
            let mut stmt = conn.prepare(sql).unwrap();
            let mut rows = stmt.query(params).unwrap();
            let mut n = 0;
            while rows.next().unwrap().is_some() {
                n += 1;
            }
            drop(rows);
            let (scans, sorts) = (
                stmt.get_status(StatementStatus::FullscanStep),
                stmt.get_status(StatementStatus::Sort),
            );
            assert_eq!((scans, sorts), (0, 0), "{name} ({n} rows): scans/sorts");
            n
        };
        let t = tenant.as_bytes().to_vec();
        {
            let mut stmt = conn.prepare(PREFETCH_HEAD_SQL).unwrap();
            let rows = stmt
                .query_map([PREFETCH_SCAN as i64], |_| Ok(()))
                .unwrap()
                .count();
            assert_eq!(rows, PREFETCH_SCAN);
            let (steps, sorts) = (
                stmt.get_status(StatementStatus::FullscanStep),
                stmt.get_status(StatementStatus::Sort),
            );
            assert!(steps < PREFETCH_SCAN as i32, "prefetch head: {steps} steps");
            assert_eq!(sorts, 0, "prefetch head sorts");
        }
        assert_eq!(run("candidate page", CANDIDATES_SQL, page), PAGE);
        assert_eq!(run("pull-request page", PR_CANDIDATES_SQL, page), 0);
        assert_eq!(run("large-job probe", LARGE_WAITING_SQL, bounds), 0);
        assert_eq!(run("pull-request probe", PR_WAITING_SQL, bounds), 1);
        assert_eq!(
            run(
                "ready tenants",
                READY_TENANTS_SQL,
                &[("?1", &pool.as_bytes().to_vec())]
            ),
            1
        );
        assert_eq!(run("ready repositories", READY_REPOS_SQL, &[("?1", &t)]), 1);
        run("tenant held", TENANT_HELD_SQL, &[("?1", &t)]);
        run(
            "repository held",
            REPO_HELD_SQL,
            &[("?1", &t), ("?2", &repo.to_vec())],
        );
        run(
            "free capacity",
            FREE_CAPACITY_SQL,
            &[("?1", &worker.as_bytes().to_vec())],
        );
        let (user, read, no_repo, limit) = (
            user.to_vec(),
            P::READ.bits(),
            Option::<Vec<u8>>::None,
            100i64,
        );
        let queue_params: &[(&str, &dyn rusqlite::ToSql)] = &[
            ("?1", &user),
            ("?2", &read),
            ("?3", &t),
            ("?4", &no_repo),
            ("?5", &t),
            ("?6", &limit),
        ];
        assert_eq!(run("queued page", QUEUED_PAGE_SQL, queue_params), 100);
        run("blocked page", BLOCKED_PAGE_SQL, queue_params);
        run("waiting count", WAITING_COUNT_SQL, &queue_params[..5]);
        run("group held", GROUP_HELD_SQL, &[("?1", &job.to_vec())]);
    }

    #[test]
    fn labels_are_contained_by_one_merge_walk() {
        let enc = |labels: &[&str]| {
            encode_labels(&labels.iter().map(|l| (*l).to_owned()).collect::<Vec<_>>()).unwrap()
        };
        let worker = enc(&["gpu", "linux", "ssd"]);
        assert!(labels_subset(&enc(&[]), &worker));
        assert!(labels_subset(&enc(&[]), &enc(&[])));
        assert!(labels_subset(&enc(&["linux"]), &worker));
        assert!(labels_subset(&enc(&["ssd", "gpu"]), &worker));
        assert!(labels_subset(&worker, &worker));
        assert!(!labels_subset(&enc(&["arm"]), &worker));
        assert!(!labels_subset(&enc(&["zfs"]), &worker));
        assert!(!labels_subset(&enc(&["gpu", "tpu"]), &worker));
        assert!(!labels_subset(&enc(&["gpu"]), &enc(&[])));
        assert!(!labels_subset(&enc(&["gp"]), &worker));
        assert!(!labels_subset(&enc(&["gpus"]), &worker));
    }
}
