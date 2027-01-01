//! What a worker can take: its size, what it holds, the share of an organization, its labels and runtimes.

use std::collections::HashMap;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{JobId, PoolId, RunId, TenantId, UnixMillis, WorkerId};

use crate::{Error, Result};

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

    /// Whether `pick` fits into this room of a worker with these runtime bits.
    pub(super) fn holds(self, pick: &Pick, worker: i64) -> bool {
        self.cpu_millis >= pick.cpu_millis
            && largest_job(self.memory_bytes, pick.runtime, worker) >= pick.memory_bytes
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

/// An attempt whose verdict is in holds its memory and its disk until the worker has put away what the job left, but no
/// cores: that work leaves them to the jobs (`released_ms` is set, `freed_ms` is not).
///
/// Counted per machine: every identity on a host reports the whole host. A running job's bytes are missing from the
/// measured disk and in its reservation, so disk errs towards offering less. Negative when a report shrinks below it.
pub(super) const FREE_CAPACITY_SQL: &str =
    "SELECT w.cpu_millis - COALESCE(s.cpu, 0) - COALESCE(l.cpu, 0),
            w.memory_bytes - COALESCE(s.memory, 0) - COALESCE(l.memory, 0),
            CASE WHEN w.disk_bytes = 0 THEN 0 ELSE w.disk_bytes - COALESCE(s.disk, 0) END
     FROM workers w,
          (SELECT SUM(a.cpu_millis) FILTER (WHERE a.released_ms IS NULL) AS cpu,
                  SUM(a.memory_bytes) AS memory, SUM(a.disk_bytes) AS disk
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
pub(super) const HELD_BY_TENANT_SQL: &str = "WITH machine(id) AS (
         SELECT h.id FROM workers me JOIN workers h
              ON ((me.host_id IS NOT NULL AND h.host_id = me.host_id)
                  OR (me.host_id IS NULL AND h.id = me.id))
         WHERE me.id = ?1)
     SELECT COALESCE(SUM(cpu), 0), COALESCE(SUM(memory), 0), COALESCE(SUM(disk), 0) FROM (
         SELECT CASE WHEN a.released_ms IS NULL THEN a.cpu_millis ELSE 0 END AS cpu,
                a.memory_bytes AS memory, a.disk_bytes AS disk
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

pub(super) fn image_key(digest: &str) -> Option<[u8; IMAGE_KEY_BYTES]> {
    let hex = digest.strip_prefix("sha256:")?.as_bytes();
    let mut key = [0u8; IMAGE_KEY_BYTES];
    sentinel_core::hex::decode(hex.get(..IMAGE_KEY_BYTES * 2)?, &mut key)?;
    Some(key)
}

pub(super) fn caches_image(avail_images: &[u8], key: &[u8; IMAGE_KEY_BYTES]) -> bool {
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

#[derive(Clone, Debug)]
pub(super) struct Pick {
    pub(super) tenant: TenantId,
    pub(super) repo: Option<[u8; 16]>,
    pub(super) job: JobId,
    pub(super) run: RunId,
    pub(super) cpu_millis: i64,
    pub(super) memory_bytes: i64,
    pub(super) disk_bytes: i64,
    pub(super) image_digest: String,
    pub(super) image_platform: String,
    pub(super) spec_index: i64,
    pub(super) arch: Option<String>,
    pub(super) labels: Vec<u8>,
    pub(super) pull_request: bool,
    /// The capability bits the job requires (`job_runtime`); 0 when it states no OS or isolation.
    pub(super) runtime: i64,
    pub(super) queued_ms: i64,
    pub(super) priority: i64,
    pub(super) created_seq: i64,
}

#[derive(Clone, Debug)]
pub(super) struct WorkerFacts {
    pub(super) pool: PoolId,
    pub(super) arch: String,
    pub(super) labels: Vec<u8>,
    pub(super) draining: bool,
    pub(super) held_off: Option<UnixMillis>,
    pub(super) avail_images: Vec<u8>,
    pub(super) cpu_millis: i64,
    pub(super) memory_bytes: i64,
    pub(super) disk_bytes: i64,
    /// The worker's `Capabilities::RUNTIME` bits; 0 when it states none, which means Linux containers.
    pub(super) runtime: i64,
    /// Organizations share the pool.
    pub(super) pool_shared: bool,
    /// The pool's `hold_percent`.
    pub(super) pool_percent: i64,
}

impl WorkerFacts {
    /// What `pick` takes of the machine's memory.
    pub(super) fn reserves(&self, pick: &Pick) -> i64 {
        self.reserved(pick.memory_bytes, pick.runtime)
    }

    /// The same of a job that asks for `memory` bytes and requires `job`.
    pub(super) fn reserved(&self, memory: i64, job: i64) -> i64 {
        match u64::try_from(memory) {
            Ok(asked) if in_microvm(job, self.runtime) => {
                let counted = asked.saturating_add(system_bytes(job) as u64);
                i64::try_from(sentinel_protocol::microvm::reserved_bytes(counted))
                    .unwrap_or(i64::MAX)
            }
            _ => memory,
        }
    }

    pub(super) fn size(&self) -> Capacity {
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
    bool,
    i64,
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

pub(super) fn worker_runtime(capabilities: i64) -> i64 {
    (capabilities as u64 & sentinel_protocol::negotiate::Capabilities::RUNTIME.0) as i64
}

/// Whether a worker with these runtime bits may run a job that requires `job` (the SQL in `eligible_sql`).
pub(super) fn runtime_fits(job: i64, worker: i64) -> bool {
    if job == 0 {
        worker & sentinel_protocol::negotiate::Capabilities::OS_LINUX.0 as i64 != 0
    } else {
        worker & job == job
    }
}

/// Whether a worker with these runtime bits runs a job that requires `job` in a microVM (the SQL in `eligible_sql`).
fn in_microvm(job: i64, worker: i64) -> bool {
    use sentinel_protocol::negotiate::Capabilities as C;
    let any = C::ISOLATION_CONTAINER
        .union(C::ISOLATION_MICROVM)
        .union(C::ISOLATION_NATIVE);
    let (job, worker) = (C(job as u64), C(worker as u64));
    if job.intersection(any) == C::NONE {
        worker.contains(C::MICROVM_DEFAULT)
    } else {
        job.contains(C::ISOLATION_MICROVM)
    }
}

/// What a VM of a job that requires `job` is counted with beside what the job asked for (the SQL in `vm_job_sql`).
fn system_bytes(job: i64) -> i64 {
    use sentinel_protocol::{microvm, negotiate::Capabilities as C};
    match C(job as u64).contains(C::OS_WINDOWS) {
        true => microvm::WINDOWS as i64,
        false => 0,
    }
}

/// The most memory a job that requires `job` may ask for to fit into `room` bytes of such a worker.
pub(super) fn largest_job(room: i64, job: i64, worker: i64) -> i64 {
    if in_microvm(job, worker) {
        largest_vm_job(room) - system_bytes(job)
    } else {
        room
    }
}

/// The same of a job on Linux in a microVM.
pub(super) fn largest_vm_job(room: i64) -> i64 {
    u64::try_from(room).map_or(room, |room| {
        sentinel_protocol::microvm::largest_job(room) as i64
    })
}

pub(super) fn worker_facts(
    conn: &Connection,
    worker: WorkerId,
) -> Result<Option<(WorkerId, WorkerFacts)>> {
    let row: Option<WorkerFactsRow> = conn
        .prepare_cached(
            "SELECT w.pool_id, w.arch, w.labels, w.drain_ms IS NOT NULL, w.disk_bytes, w.avail_images,
                    w.cpu_millis, w.memory_bytes, w.capabilities, w.held_off_until_ms,
                    p.owner_tenant_id IS NULL, p.hold_percent
             FROM workers w JOIN pools p ON p.id = w.pool_id WHERE w.id = ?1 AND w.revoked_ms IS NULL",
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
                r.get(10)?,
                r.get(11)?,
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
        pool_shared,
        pool_percent,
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
            pool_shared,
            pool_percent,
        },
    )))
}

pub(super) const HELD_BY_WORKER_SQL: &str = "SELECT worker_id, SUM(cpu_millis) FROM attempts
     WHERE freed_ms IS NULL AND released_ms IS NULL GROUP BY worker_id";

pub fn held_by_worker(conn: &Connection) -> Result<HashMap<WorkerId, i64>> {
    let mut stmt = conn.prepare_cached(HELD_BY_WORKER_SQL)?;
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

/// What a job can ask of a worker beside room and architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Abilities<'a> {
    /// Its systems, its isolations and a Docker engine, as `Capabilities` has them.
    runtime: u64,
    /// As [`encode_labels`] writes them.
    labels: &'a [u8],
}

impl<'a> Abilities<'a> {
    pub fn new(capabilities: i64, labels: &'a [u8]) -> Abilities<'a> {
        use sentinel_protocol::negotiate::Capabilities as C;
        const ASKED: C = C::ISOLATION_CONTAINER
            .union(C::ISOLATION_MICROVM)
            .union(C::ISOLATION_NATIVE)
            .union(C::OS_LINUX)
            .union(C::OS_WINDOWS)
            .union(C::DOCKER);
        Abilities {
            runtime: C(capabilities as u64).intersection(ASKED).0,
            labels,
        }
    }

    /// Whether this worker can do everything the other can, and more. Labels count only between workers that are equal
    /// otherwise: a name that somebody gave the other one does not make up for a system it lacks. Nothing outdoes itself,
    /// and what outdoes another also outdoes what that one does.
    pub fn outdo(self, other: Abilities<'_>) -> bool {
        if self.runtime == other.runtime {
            self.labels != other.labels && labels_subset(other.labels, self.labels)
        } else {
            self.runtime & other.runtime == other.runtime
        }
    }

    /// Smaller than that of every worker that outdoes this one.
    pub fn count(self) -> (u32, usize) {
        (self.runtime.count_ones(), self.labels.len())
    }

    pub fn without_labels(self) -> Abilities<'static> {
        Abilities {
            runtime: self.runtime,
            labels: &[],
        }
    }
}

/// What the controller offers one live worker (its effective size, the report under the approved
/// ceilings), the operator priority approved for it and what it can do: what a placement pass ranks by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approved {
    pub size: Capacity,
    pub priority: i32,
    capabilities: i64,
    labels: Vec<u8>,
}

impl Approved {
    pub fn abilities(&self) -> Abilities<'_> {
        Abilities::new(self.capabilities, &self.labels)
    }
}

/// The effective size and approved priority of every live worker, one read of a small table. The
/// placement pass ranks and groups by these, never by the size a worker claimed in its hello, so a
/// ceiling or a priority changed after the worker connected is used by the next pass.
pub fn approved_by_worker(conn: &Connection) -> Result<HashMap<WorkerId, Approved>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, cpu_millis, memory_bytes, disk_bytes, priority, capabilities, labels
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
                capabilities: r.get(5)?,
                labels: r.get(6)?,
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

pub(super) const RESERVED_ON_HOST_SQL: &str =
    "SELECT COALESCE(SUM(a.cpu_millis) FILTER (WHERE a.released_ms IS NULL), 0),
                COALESCE(SUM(a.memory_bytes), 0),
                COALESCE(SUM(a.disk_bytes), 0)
         FROM workers me JOIN workers h
              ON ((me.host_id IS NOT NULL AND h.host_id = me.host_id)
                  OR (me.host_id IS NULL AND h.id = me.id))
         JOIN attempts a ON a.worker_id = h.id AND a.freed_ms IS NULL
         WHERE me.id = ?1";

/// What the attempts the worker's whole machine is not free of yet reserve (every identity that states the
/// same host, as `free_capacity` charges them). Disk is the sum of the reservations whatever the
/// worker measured; compare it with the effective size only when that is non-zero.
pub fn reserved_on_host(conn: &Connection, worker: WorkerId) -> Result<Capacity> {
    conn.prepare_cached(RESERVED_ON_HOST_SQL)?
        .query_row([worker.as_bytes()], |r| {
            Ok(Capacity {
                cpu_millis: r.get(0)?,
                memory_bytes: r.get(1)?,
                disk_bytes: r.get(2)?,
            })
        })
        .map_err(Error::from)
}
