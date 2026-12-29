//! Which queued job a worker gets next.
//!
//! The tenant that holds the least CPU goes first, then its repository that holds the least, so a long backlog takes
//! turns.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, Transaction, named_params, params};
use sentinel_core::{
    AttemptId, Fence, JobId, JobState, PoolId, RunId, TenantId, UnixMillis, WorkerId,
};

use super::{
    attempts::{LOST_ELSEWHERE_MS, LOST_PAUSE_MS},
    capacity::{
        Capacity, Pick, WorkerFacts, caches_image, free_capacity, image_key, labels_subset,
        largest_job, largest_vm_job, room_in_share, share_of, worker_facts, worker_runtime,
    },
    health,
};
use crate::{Error, Result, codec::TERMINAL_BASE, jobs, runs::ResolvedImage};

/// In thousandths of a core. A waiting job of at least this size reserves a path: a worker that could run it takes no
/// younger, smaller job that would leave too little room for it.
pub const LARGE_JOB_CPU: i64 = 8_000;
/// The part of a host's CPU kept free while a pull-request job waits that it could run.
pub const PR_RESERVE_DIVISOR: i64 = 4;
/// The longest a job waits for a worker that already has its image, so a warm cache never strands work.
pub const LOCALITY_WAIT_MS: i64 = 30_000;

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

/// What a worker must have to run a job, labels included. Filtered after the page limit instead, a page of jobs it cannot
/// run would hide one it can.
macro_rules! eligible_sql {
    () => {
        "j.state_code = 1 AND j.cancel_requested = 0
           AND j.image_digest IS NOT NULL AND j.image_platform IS NOT NULL
           AND (j.arch IS NULL OR j.arch = :arch)
           AND j.cpu_millis <= :cpu
           AND j.memory_bytes <= CASE WHEN CASE WHEN j.runtime & 896 = 0 THEN :worker_runtime & 8192
                                                ELSE j.runtime & 256 END <> 0
                                      THEN :vm_memory ELSE :memory END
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
const _: () = {
    use sentinel_protocol::negotiate::Capabilities as C;
    assert!(
        C::ISOLATION_MICROVM.0 == 256
            && C::ISOLATION_CONTAINER.0 | C::ISOLATION_MICROVM.0 | C::ISOLATION_NATIVE.0 == 896
            && C::MICROVM_DEFAULT.0 == 8192,
        "eligible_sql hardcodes the isolations; capacity::in_microvm is the same rule"
    );
};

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

pub(super) use group_free_sql;

const _: () = assert!(
    TERMINAL_BASE == 16,
    "group_free_sql hardcodes TERMINAL_BASE"
);
const _: () = assert!(
    crate::codec::encode_state(JobState::Leased) == 2,
    "group_free_sql hardcodes the first worker-owned state"
);

pub(super) const PAGE: usize = 16;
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
pub(super) const CANDIDATES_SQL: &str = candidates_sql!("jobs j INDEXED BY jobs_ready_repo", "");

pub(super) const PR_CANDIDATES_SQL: &str =
    candidates_sql!("jobs j INDEXED BY jobs_ready_pr", "j.pull_request = 1 AND ");

const _: () = assert!(PAGE == 16, "CANDIDATES_SQL hardcodes the page size");

pub(super) const READY_TENANTS_SQL: &str =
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

pub(super) const READY_REPOS_SQL: &str = "WITH RECURSIVE ready(repo) AS (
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
pub(super) const TENANT_HELD_SQL: &str = "SELECT COALESCE(SUM(cpu_millis), 0) FROM attempts
     WHERE tenant_id = ?1 AND freed_ms IS NULL AND released_ms IS NULL";
pub(super) const REPO_HELD_SQL: &str = "SELECT COALESCE(SUM(cpu_millis), 0) FROM attempts
     WHERE tenant_id = ?1 AND repo_id = ?2 AND freed_ms IS NULL AND released_ms IS NULL";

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
pub(super) struct Fairness {
    large: Option<(i64, i64)>,
    pr_reserve: i64,
}

pub(super) const LARGE_WAITING_SQL: &str = concat!(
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

pub(super) const PR_WAITING_SQL: &str = concat!(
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
pub(super) fn waiting_fairness(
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
        ":vm_memory": largest_vm_job(size.memory_bytes),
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
pub(super) fn fairness_hold(fairness: &Fairness, pick: &Pick, free_cpu: i64) -> bool {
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
    runtime: i64,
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
                 WHERE a.worker_id = w.id AND a.freed_ms IS NULL AND a.released_ms IS NULL),
                w.capabilities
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
            worker_runtime(r.get(8)?),
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (
            id,
            arch,
            labels,
            (cpu_millis, memory_bytes, disk_bytes),
            avail_images,
            frees_by,
            runtime,
        ) = row?;
        out.push(LocalityWorker {
            id: WorkerId::from_bytes(id).map_err(|_| Error::Corrupt("worker id"))?,
            arch,
            labels,
            cpu_millis,
            memory_bytes,
            disk_bytes,
            runtime,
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
            && largest_job(worker.memory_bytes, pick.runtime, worker.runtime) >= pick.memory_bytes
            && worker.disk_bytes >= pick.disk_bytes
            && caches_image(&worker.avail_images, &key)
            && worker.frees_by.is_none_or(|until| until <= bound)
    })
}

#[derive(Default)]
pub(super) struct LocalityCache {
    any_images: Option<bool>,
    views: Vec<(TenantId, Vec<LocalityWorker>)>,
}

impl LocalityCache {
    pub(super) fn holds(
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
            ":vm_memory": largest_vm_job(self.free.memory_bytes),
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
                memory_bytes: self.facts.reserves(&pick),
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

pub(super) const DISK_WANTED_SQL: &str =
    "SELECT disk_bytes FROM jobs WHERE state_code = 1 AND cancel_requested = 0
     AND image_digest IS NOT NULL AND disk_bytes > 0 ORDER BY queued_ms LIMIT 1024";

/// The disk that the jobs waiting longest for a worker need, each figure once.
pub fn disk_wanted(conn: &Connection) -> Result<BTreeSet<i64>> {
    Ok(conn
        .prepare_cached(DISK_WANTED_SQL)?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

pub(super) const ANY_HELD_SQL: &str = "SELECT 1 FROM attempts WHERE freed_ms IS NULL LIMIT 1";
pub(super) const ANY_QUEUED_SQL: &str = "SELECT 1 FROM jobs WHERE state_code = 1 LIMIT 1";

/// Whether a job is queued or a worker holds an attempt. Without either no time that passes changes a job, but for the
/// approvals that [`crate::approvals::next_due`] names.
pub fn any_in_motion(conn: &Connection) -> Result<bool> {
    Ok(conn.prepare_cached(ANY_HELD_SQL)?.exists([])?
        || conn.prepare_cached(ANY_QUEUED_SQL)?.exists([])?)
}
