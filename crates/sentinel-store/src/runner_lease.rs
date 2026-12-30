//! Runner-mode leases: a worker's capacity for one ephemeral GitHub runner, the registration made for it, and
//! the end of both.
//!
//! A lease is placed for one queued job no other lease is waiting for, but it is not promised to that job:
//! GitHub hands a queued job to whichever idle runner matches its labels, and the runner name a `workflow_job`
//! states is what binds the two ([`bind`]). A lease is **over** once it has a `reason`, and **released** once
//! its worker says nothing of the sandbox is left; its capacity is held until then.

use std::collections::HashMap;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{
    GithubAppId, InstallationId, RepoId, RunnerClass, RunnerLeaseId, TenantId, UnixMillis, WorkerId,
};
use sentinel_protocol::{microvm, negotiate::Capabilities};

use crate::{
    Error, Result,
    dispatch::{self, Capacity},
};

/// How long one runner may live from its offer: GitHub's default job timeout of six hours, and the time to boot,
/// register and be handed the job.
pub const LIFETIME_MS: i64 = (6 * 60 + 30) * 60_000;

/// The most unmet (repository, class) pairs one placement looks at.
const MAX_CANDIDATES: usize = 256;

/// Of the runners that need more than is free, how many one placement looks at more closely: the one of each organization
/// that waits longest, then the next of each. The oldest alone decides what jobs leave free, and the others stand for
/// organizations that do not wait for that one.
const MAX_WAITING: usize = 8;

/// Why a lease ended.
pub const IDLE: &str = "idle";
pub const JOB_COMPLETED: &str = "job_completed";
pub const CANCELLED: &str = "cancelled";
pub const LIFETIME: &str = "lifetime";
pub const LAPSED: &str = "lapsed";
pub const DECLINED: &str = "declined";
pub const SANDBOX_GONE: &str = "sandbox_gone";
pub const REVOKED: &str = "revoked";
pub const REGISTER_FAILED: &str = "register_failed";
pub const PUBLIC: &str = "repository_public";
pub const UNBOUND: &str = "repository_unbound";
pub const DISABLED: &str = "runner_mode_off";

/// What one class reserves of a worker: its vCPUs, and 2 GiB of memory for each.
const fn class_capacity(vcpus: u16) -> (i64, i64) {
    let cpu = vcpus as i64 * 1_000;
    (cpu, cpu * 2 * 1024 * 1024)
}

/// A lease just placed, as its offer states it. In a microVM the row holds more memory: what the VM takes beside the
/// runner's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placed {
    pub id: RunnerLeaseId,
    pub tenant: TenantId,
    pub repo: RepoId,
    pub class: RunnerClass,
    pub cpu_millis: i64,
    pub memory_bytes: i64,
}

/// Queued jobs no live lease is waiting for, the tenant with the fewest runners first and then the oldest job.
/// A runner that already took a job waits for no other, so it does not count against the queue.
const DEMAND_SQL: &str = "SELECT q.tenant_id, q.repo_id, q.class, g.share_cpu_millis,
            g.share_memory_bytes, g.share_disk_bytes, MIN(q.queued_ms)
     FROM runner_jobs q
     JOIN tenants t ON t.id = q.tenant_id AND t.active = 1 AND t.runner_mode = 1
     JOIN pools p ON p.id = ?1
     LEFT JOIN pool_grants g ON g.pool_id = p.id AND g.tenant_id = q.tenant_id
     WHERE q.state_code = 0 AND (p.owner_tenant_id = q.tenant_id OR g.tenant_id IS NOT NULL)
     GROUP BY q.tenant_id, q.repo_id, q.class
     HAVING COUNT(*) > (SELECT COUNT(*) FROM runner_leases l
                        WHERE l.tenant_id = q.tenant_id AND l.repo_id = q.repo_id
                          AND l.class = q.class AND l.released_ms IS NULL
                          AND l.reason IS NULL AND l.job_id IS NULL)
     ORDER BY (SELECT COUNT(*) FROM runner_leases l
               WHERE l.tenant_id = q.tenant_id AND l.released_ms IS NULL),
              MIN(q.queued_ms), q.tenant_id, q.repo_id, q.class
     LIMIT ?2";

/// When the job was queued that one more runner of a repository and class is for: the runners that wait take the ones
/// before it.
const NEXT_SQL: &str = "SELECT q.queued_ms FROM runner_jobs q
     WHERE q.tenant_id = ?1 AND q.repo_id = ?2 AND q.class = ?3 AND q.state_code = 0
     ORDER BY q.queued_ms, q.job_id
     LIMIT 1 OFFSET (SELECT COUNT(*) FROM runner_leases l
                     WHERE l.tenant_id = ?1 AND l.repo_id = ?2 AND l.class = ?3 AND l.released_ms IS NULL
                       AND l.reason IS NULL AND l.job_id IS NULL)";

/// Whether any job is queued at all: one probe of the partial index, so an idle deployment's pass writes nothing.
pub fn demand(conn: &Connection) -> Result<bool> {
    Ok(conn
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM runner_jobs WHERE state_code = 0)")?
        .query_row([], |r| r.get(0))?)
}

/// Lease `worker`'s capacity for the first unmet demand of a class it serves and has room for. `skip` names the
/// repositories whose registrations are failing.
pub fn place(
    tx: &Transaction<'_>,
    worker: WorkerId,
    skip: &[RepoId],
    now: UnixMillis,
) -> Result<Option<Placed>> {
    let facts: Option<([u8; 16], Vec<u8>, Capacity, i64)> = tx
        .prepare_cached(
            "SELECT pool_id, labels, cpu_millis, memory_bytes, disk_bytes, capabilities FROM workers
             WHERE id = ?1 AND revoked_ms IS NULL AND drain_ms IS NULL
               AND (held_off_until_ms IS NULL OR held_off_until_ms <= ?2)",
        )?
        .query_row(params![worker.as_bytes(), now.0], |r| {
            let size = Capacity {
                cpu_millis: r.get(2)?,
                memory_bytes: r.get(3)?,
                disk_bytes: r.get(4)?,
            };
            Ok((r.get(0)?, r.get(1)?, size, r.get(5)?))
        })
        .optional()?;
    let Some((pool, labels, size, capabilities)) = facts else {
        return Ok(None);
    };
    let in_microvm = Capabilities(capabilities as u64).contains(Capabilities::MICROVM_RUNNERS);
    let free = dispatch::free_capacity(tx, worker)?;
    let overdue = now.0.saturating_sub(dispatch::PATIENCE_MS);
    let judge = |runner: &dispatch::Runner, share, older: &mut dispatch::OlderJobs| {
        dispatch::judge_runner(tx, worker, share, runner, older, now)
    };
    let mut found = None;
    let mut without_room = Vec::new();
    let mut waiting = Vec::new();
    let mut older = dispatch::OlderJobs::default();
    {
        let mut stmt = tx.prepare_cached(DEMAND_SQL)?;
        let mut rows = stmt.query(params![pool, MAX_CANDIDATES as i64])?;
        while let Some(row) = rows.next()? {
            let label: String = row.get(2)?;
            let Some(class) = RunnerClass::parse(&label) else {
                continue;
            };
            let (cpu, memory) = class_capacity(class.vcpus);
            let reserved = if in_microvm {
                microvm::reserved_bytes(memory as u64) as i64
            } else {
                memory
            };
            if cpu > size.cpu_millis || reserved > size.memory_bytes {
                continue;
            }
            let oldest: i64 = row.get(6)?;
            let mut fits = cpu <= free.cpu_millis && reserved <= free.memory_bytes;
            if !fits && oldest > overdue {
                continue;
            }
            let tenant =
                TenantId::from_bytes(row.get(0)?).map_err(|_| Error::Corrupt("tenant_id"))?;
            let share = dispatch::share_of(row.get(3)?, row.get(4)?, row.get(5)?);
            let mut room = free;
            if let Some(share) = share {
                room = dispatch::room_in_share(tx, worker, tenant, size, free, share)?;
                fits &= cpu <= room.cpu_millis && reserved <= room.memory_bytes;
                if !fits && oldest > overdue {
                    continue;
                }
            }
            // What a machine can run is the machine's statement, never the controller's guess.
            let wanted = dispatch::encode_labels(std::slice::from_ref(&label))?;
            if !dispatch::labels_subset(&wanted, &labels) {
                continue;
            }
            let repo = RepoId::from_bytes(row.get(1)?).map_err(|_| Error::Corrupt("repo_id"))?;
            if skip.contains(&repo) {
                continue;
            }
            let need = Capacity {
                cpu_millis: cpu,
                memory_bytes: reserved,
                disk_bytes: 0,
            };
            let runner = dispatch::Runner {
                tenant,
                repo,
                need,
                queued_ms: tx
                    .prepare_cached(NEXT_SQL)?
                    .query_row(params![tenant.as_bytes(), repo.as_bytes(), label], |r| {
                        r.get(0)
                    })?,
                free: room,
            };
            if !fits {
                without_room.push((oldest, runner, share));
                continue;
            }
            let verdict = judge(&runner, share, &mut older)?;
            if verdict != dispatch::Verdict::Starts {
                waiting.extend(overdue_runner(&runner, verdict, overdue));
                continue;
            }
            let placed = Placed {
                id: RunnerLeaseId::new(),
                tenant,
                repo,
                class,
                cpu_millis: cpu,
                memory_bytes: memory,
            };
            found = Some((placed, reserved));
            break;
        }
    }
    let Some((placed, reserved)) = found else {
        without_room.sort_unstable_by_key(|(oldest, ..)| *oldest);
        // By turns, or an organization with many repositories would hide the runners of the others.
        let mut turns: HashMap<TenantId, i64> = HashMap::new();
        for (turn, runner, _) in &mut without_room {
            let taken = turns.entry(runner.tenant).or_default();
            *turn = *taken;
            *taken += 1;
        }
        without_room.sort_by_key(|(turn, ..)| *turn);
        for (_, runner, share) in without_room.iter().take(MAX_WAITING) {
            let verdict = judge(runner, *share, &mut older)?;
            waiting.extend(overdue_runner(runner, verdict, overdue));
        }
        dispatch::note_waiting(worker, waiting, now);
        return Ok(None);
    };
    tx.prepare_cached(
        "INSERT INTO runner_leases(id, tenant_id, repo_id, class, pool_id, worker_id,
            state_code, cpu_millis, memory_bytes, runner_name, offered_ms, ends_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8, ?9, ?10, ?11)",
    )?
    .execute(params![
        placed.id.as_bytes(),
        placed.tenant.as_bytes(),
        placed.repo.as_bytes(),
        placed.class.to_string(),
        pool,
        worker.as_bytes(),
        placed.cpu_millis,
        reserved,
        runner_name(placed.id),
        now.0,
        now.0 + LIFETIME_MS
    ])?;
    Ok(Some(placed))
}

/// What jobs that came later have to know of a runner that does not start now.
fn overdue_runner(
    runner: &dispatch::Runner,
    verdict: dispatch::Verdict,
    overdue: i64,
) -> Option<dispatch::Waiting> {
    (verdict != dispatch::Verdict::Never && runner.queued_ms <= overdue).then_some(
        dispatch::Waiting {
            tenant: runner.tenant,
            repo: runner.repo,
            need: runner.need,
            queued_ms: runner.queued_ms,
            admitted: verdict != dispatch::Verdict::OverBound,
        },
    )
}

/// The name GitHub registers the runner under and states in every `workflow_job` for it. The whole lease id, so
/// no two registrations ever share one.
pub fn runner_name(id: RunnerLeaseId) -> String {
    format!("sentinel-{}", sentinel_core::hex::encode(id.as_bytes()))
}

/// The worker took the offer. False when the lease is no longer an open offer of that worker.
pub fn accept(
    tx: &Transaction<'_>,
    worker: WorkerId,
    lease: RunnerLeaseId,
    now: UnixMillis,
) -> Result<bool> {
    Ok(tx
        .prepare_cached(
            "UPDATE runner_leases SET state_code = 1, accepted_ms = MAX(offered_ms, ?3)
             WHERE id = ?1 AND worker_id = ?2 AND state_code = 0",
        )?
        .execute(params![lease.as_bytes(), worker.as_bytes(), now.0])?
        == 1)
}

/// Nothing of the lease is on the worker: its capacity is free. `reason` is kept only when nothing ended the
/// lease before.
pub fn release(
    tx: &Transaction<'_>,
    worker: WorkerId,
    lease: RunnerLeaseId,
    reason: &str,
    now: UnixMillis,
) -> Result<bool> {
    Ok(tx
        .prepare_cached(
            "UPDATE runner_leases SET state_code = 2, released_ms = MAX(offered_ms, ?3),
                    reason = COALESCE(reason, ?4)
             WHERE id = ?1 AND worker_id = ?2 AND released_ms IS NULL",
        )?
        .execute(params![lease.as_bytes(), worker.as_bytes(), now.0, reason])?
        == 1)
}

/// Whether the lease is live and no job is known to have taken its runner.
pub fn waits(conn: &Connection, lease: RunnerLeaseId) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM runner_leases
                           WHERE id = ?1 AND reason IS NULL AND job_id IS NULL)",
        )?
        .query_row([lease.as_bytes()], |r| r.get(0))?)
}

/// Every lease of a worker that will not be heard from again.
pub fn release_worker(
    tx: &Transaction<'_>,
    worker: WorkerId,
    reason: &str,
    now: UnixMillis,
) -> Result<usize> {
    Ok(tx
        .prepare_cached(
            "UPDATE runner_leases SET state_code = 2, released_ms = MAX(offered_ms, ?2),
                reason = COALESCE(reason, ?3)
         WHERE worker_id = ?1 AND released_ms IS NULL",
        )?
        .execute(params![worker.as_bytes(), now.0, reason])?)
}

/// What a worker's statement of the leases it holds changes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Compared {
    /// Accepted here and not held there: over, and nothing is left of them.
    pub gone: Vec<RunnerLeaseId>,
    /// Held there and still only offered here: the answer was lost.
    pub taken: Vec<RunnerLeaseId>,
    /// Held there and over or unknown here.
    pub stop: Vec<RunnerLeaseId>,
}

pub fn compare(conn: &Connection, worker: WorkerId, held: &[RunnerLeaseId]) -> Result<Compared> {
    let mut out = Compared::default();
    let mut live = Vec::new();
    let mut stmt = conn.prepare_cached(
        "SELECT id, state_code, reason IS NOT NULL FROM runner_leases
         WHERE worker_id = ?1 AND released_ms IS NULL",
    )?;
    let mut rows = stmt.query([worker.as_bytes()])?;
    while let Some(row) = rows.next()? {
        let id = lease_id(row.get(0)?)?;
        let (offered, over) = (row.get::<_, i64>(1)? == 0, row.get::<_, bool>(2)?);
        match (held.contains(&id), offered) {
            (true, true) => {
                out.taken.push(id);
                live.push(id);
            }
            (true, false) if !over => live.push(id),
            (true, false) | (false, true) => {}
            (false, false) => out.gone.push(id),
        }
    }
    out.stop = held
        .iter()
        .filter(|id| !live.contains(id))
        .copied()
        .collect();
    Ok(out)
}

/// End a lease: its worker is told to stop it, and it is released when the worker says so. The first reason stands.
pub fn end(tx: &Transaction<'_>, lease: RunnerLeaseId, reason: &str) -> Result<bool> {
    Ok(tx
        .prepare_cached(
            "UPDATE runner_leases SET reason = ?2
             WHERE id = ?1 AND released_ms IS NULL AND reason IS NULL",
        )?
        .execute(params![lease.as_bytes(), reason])?
        == 1)
}

/// Whether [`sweep`] has anything to do.
pub fn sweep_due(conn: &Connection, now: UnixMillis) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM runner_leases WHERE released_ms IS NULL
                           AND ((state_code = 0 AND offered_ms <= ?1)
                                OR (reason IS NULL AND ends_ms <= ?2)))",
        )?
        .query_row(params![now.0 - dispatch::OFFER_ACK_MS, now.0], |r| r.get(0))?)
}

/// Release the offers nobody answered (nothing was started for them) and end the leases past their lifetime.
pub fn sweep(tx: &Transaction<'_>, now: UnixMillis) -> Result<usize> {
    let lapsed = tx
        .prepare_cached(
            "UPDATE runner_leases SET state_code = 2, released_ms = ?2, reason = ?3
         WHERE released_ms IS NULL AND state_code = 0 AND offered_ms <= ?1",
        )?
        .execute(params![now.0 - dispatch::OFFER_ACK_MS, now.0, LAPSED])?;
    let expired = tx
        .prepare_cached(
            "UPDATE runner_leases SET reason = ?2
         WHERE released_ms IS NULL AND reason IS NULL AND ends_ms <= ?1",
        )?
        .execute(params![now.0, LIFETIME])?;
    Ok(lapsed + expired)
}

/// The leases that are over and whose worker has not said they are gone.
pub fn ending(conn: &Connection) -> Result<Vec<(WorkerId, RunnerLeaseId)>> {
    let mut stmt = conn.prepare_cached(
        "SELECT worker_id, id FROM runner_leases
         WHERE released_ms IS NULL AND reason IS NOT NULL ORDER BY worker_id",
    )?;
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .map(|row| {
            let (worker, lease) = row?;
            Ok((
                WorkerId::from_bytes(worker).map_err(|_| Error::Corrupt("worker_id"))?,
                lease_id(lease)?,
            ))
        })
        .collect()
}

/// An accepted lease whose runner has no id yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registering {
    pub id: RunnerLeaseId,
    pub tenant: TenantId,
    pub repo: RepoId,
    pub worker: WorkerId,
    pub class: RunnerClass,
    pub offered: UnixMillis,
    /// GitHub was asked before and its answer never arrived here, so a runner of this name may exist.
    pub asked: bool,
}

pub fn registering(conn: &Connection, limit: u32) -> Result<Vec<Registering>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, tenant_id, repo_id, worker_id, class, offered_ms, asked_ms IS NOT NULL
         FROM runner_leases
         WHERE released_ms IS NULL AND state_code = 1 AND reason IS NULL AND runner_id IS NULL
         ORDER BY offered_ms LIMIT ?1",
    )?;
    let mut rows = stmt.query([limit])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(Registering {
            id: lease_id(row.get(0)?)?,
            tenant: TenantId::from_bytes(row.get(1)?).map_err(|_| Error::Corrupt("tenant_id"))?,
            repo: RepoId::from_bytes(row.get(2)?).map_err(|_| Error::Corrupt("repo_id"))?,
            worker: WorkerId::from_bytes(row.get(3)?).map_err(|_| Error::Corrupt("worker_id"))?,
            class: RunnerClass::parse(&row.get::<_, String>(4)?)
                .ok_or(Error::Corrupt("runner class"))?,
            offered: UnixMillis(row.get(5)?),
            asked: row.get(6)?,
        });
    }
    Ok(out)
}

/// GitHub is about to be asked for this lease's runner. Written first, so an answer that never arrives is
/// known to be missing.
pub fn asking(tx: &Transaction<'_>, lease: RunnerLeaseId, now: UnixMillis) -> Result<bool> {
    Ok(tx
        .prepare_cached(
            "UPDATE runner_leases SET asked_ms = MAX(offered_ms, ?2)
             WHERE id = ?1 AND released_ms IS NULL AND reason IS NULL AND asked_ms IS NULL",
        )?
        .execute(params![lease.as_bytes(), now.0])?
        == 1)
}

/// GitHub knows the lease's runner by this id. Recorded whatever became of the lease meanwhile, because the
/// registration has to be removed either way.
pub fn registered(tx: &Transaction<'_>, lease: RunnerLeaseId, runner: u64) -> Result<bool> {
    let runner = i64::try_from(runner)
        .ok()
        .filter(|id| *id > 0)
        .ok_or(Error::InvalidInput("runner id"))?;
    Ok(tx
        .prepare_cached(
            "UPDATE runner_leases SET runner_id = ?2 WHERE id = ?1 AND runner_id IS NULL",
        )?
        .execute(params![lease.as_bytes(), runner])?
        == 1)
}

/// A runner GitHub registered for a lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registered {
    pub lease: RunnerLeaseId,
    pub tenant: TenantId,
    pub repo: RepoId,
    pub runner: u64,
}

fn registrations(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> Result<Vec<Registered>> {
    let mut stmt = conn.prepare_cached(sql)?;
    let mut rows = stmt.query(params)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(Registered {
            lease: lease_id(row.get(0)?)?,
            tenant: TenantId::from_bytes(row.get(1)?).map_err(|_| Error::Corrupt("tenant_id"))?,
            repo: RepoId::from_bytes(row.get(2)?).map_err(|_| Error::Corrupt("repo_id"))?,
            runner: u64::try_from(row.get::<_, i64>(3)?)
                .map_err(|_| Error::Corrupt("runner id"))?,
        });
    }
    Ok(out)
}

/// Runners registered at least `idle_ms` ago that no job is known to have taken, oldest first.
pub fn idle(
    conn: &Connection,
    now: UnixMillis,
    idle_ms: i64,
    limit: u32,
) -> Result<Vec<Registered>> {
    registrations(
        conn,
        "SELECT id, tenant_id, repo_id, runner_id FROM runner_leases
         WHERE released_ms IS NULL AND job_id IS NULL AND reason IS NULL
           AND runner_id IS NOT NULL AND asked_ms <= ?1
         ORDER BY asked_ms LIMIT ?2",
        params![now.0 - idle_ms, limit],
    )
}

/// Registrations of leases that are over, oldest first.
pub fn to_unregister(conn: &Connection, limit: u32) -> Result<Vec<Registered>> {
    registrations(
        conn,
        "SELECT id, tenant_id, repo_id, runner_id FROM runner_leases
         WHERE runner_id IS NOT NULL AND deleted_ms IS NULL AND reason IS NOT NULL
         ORDER BY offered_ms LIMIT ?1",
        [limit],
    )
}

/// The runner is no longer registered at GitHub, whoever removed it.
pub fn unregistered(tx: &Transaction<'_>, lease: RunnerLeaseId, now: UnixMillis) -> Result<bool> {
    Ok(tx
        .prepare_cached(
            "UPDATE runner_leases SET deleted_ms = ?2 WHERE id = ?1 AND deleted_ms IS NULL",
        )?
        .execute(params![lease.as_bytes(), now.0])?
        == 1)
}

/// GitHub handed `job` to the runner of that name. Any lease of the tenant may be the one: an organization's
/// runner takes jobs of all its repositories, not only of the one it was placed for.
pub(crate) fn bind(tx: &Transaction<'_>, tenant: TenantId, runner: &str, job: i64) -> Result<()> {
    tx.prepare_cached(
        "UPDATE runner_leases SET job_id = ?3
         WHERE tenant_id = ?1 AND runner_name = ?2 AND released_ms IS NULL AND job_id IS NULL",
    )?
    .execute(params![tenant.as_bytes(), runner, job])?;
    Ok(())
}

/// The job is over, and with it the lease that took it.
pub(crate) fn complete(
    tx: &Transaction<'_>,
    tenant: TenantId,
    job: i64,
    cancelled: bool,
) -> Result<()> {
    tx.prepare_cached(
        "UPDATE runner_leases SET reason = ?3
         WHERE tenant_id = ?1 AND job_id = ?2 AND released_ms IS NULL AND reason IS NULL",
    )?
    .execute(params![
        tenant.as_bytes(),
        job,
        if cancelled { CANCELLED } else { JOB_COMPLETED }
    ])?;
    Ok(())
}

/// Runner mode serves the repository, or with none the whole tenant, no more: queued jobs are no demand and
/// waiting runners end. A runner that already took a job keeps it. True when anything changed.
pub fn withdraw(
    tx: &Transaction<'_>,
    tenant: TenantId,
    repo: Option<RepoId>,
    reason: &str,
) -> Result<bool> {
    let repo = repo.as_ref().map(RepoId::as_bytes);
    let jobs = tx
        .prepare_cached(
            "DELETE FROM runner_jobs
         WHERE tenant_id = ?1 AND (?2 IS NULL OR repo_id = ?2) AND state_code = 0",
        )?
        .execute(params![tenant.as_bytes(), repo])?;
    let leases = tx
        .prepare_cached(
            "UPDATE runner_leases SET reason = ?3
         WHERE tenant_id = ?1 AND (?2 IS NULL OR repo_id = ?2) AND released_ms IS NULL
           AND reason IS NULL AND job_id IS NULL",
        )?
        .execute(params![tenant.as_bytes(), repo, reason])?;
    Ok(jobs + leases > 0)
}

/// GitHub cancels a job that waited a day for a runner, and forgets an ephemeral runner it has not heard from for a
/// day: what this store still holds of either after that is news it never got.
pub fn forget_stale(tx: &Transaction<'_>, now: UnixMillis) -> Result<()> {
    const DAY_MS: i64 = 24 * 60 * 60 * 1_000;
    tx.prepare_cached("DELETE FROM runner_jobs WHERE state_code = 0 AND queued_ms <= ?1")?
        .execute([now.0 - DAY_MS])?;
    tx.prepare_cached(
        "UPDATE runner_leases SET deleted_ms = ?2
         WHERE runner_id IS NOT NULL AND deleted_ms IS NULL AND released_ms <= ?1",
    )?
    .execute([now.0 - 2 * DAY_MS, now.0])?;
    Ok(())
}

const LIVE_REPOS: &str = "FROM source_bindings b
     JOIN tenants t ON t.id = b.tenant_id AND t.active = 1 AND t.runner_mode = 1
     JOIN installations i ON i.id = b.installation_id AND i.suspended = 0
         AND i.permissions_valid = 1";

fn repos(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> Result<Vec<(TenantId, RepoId)>> {
    let mut stmt = conn.prepare_cached(sql)?;
    stmt.query_map(params, |r| Ok((r.get(0)?, r.get(1)?)))?
        .map(|row| {
            let (tenant, repo) = row?;
            Ok((
                TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?,
                RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?,
            ))
        })
        .collect()
}

/// Bound repositories of tenants with runner mode on, in a stable order starting after `after`, so successive
/// passes reach every one.
pub fn repositories(
    conn: &Connection,
    after: Option<(TenantId, RepoId)>,
    limit: u32,
) -> Result<Vec<(TenantId, RepoId)>> {
    let (tenant, repo) = after.map_or(([0; 16], [0; 16]), |(t, r)| (*t.as_bytes(), *r.as_bytes()));
    repos(
        conn,
        &format!(
            "SELECT b.tenant_id, b.repo_id {LIVE_REPOS}
             WHERE b.revoked = 0 AND (b.tenant_id, b.repo_id) > (?1, ?2)
             ORDER BY b.tenant_id, b.repo_id LIMIT ?3"
        ),
        params![tenant, repo, limit],
    )
}

/// The repositories whose jobs have been queued since before `before`, the oldest first.
pub fn waiting_repositories(
    conn: &Connection,
    before: UnixMillis,
    limit: u32,
) -> Result<Vec<(TenantId, RepoId)>> {
    repos(
        conn,
        "SELECT tenant_id, repo_id FROM runner_jobs WHERE state_code = 0
         GROUP BY tenant_id, repo_id HAVING MIN(queued_ms) <= ?1
         ORDER BY MIN(queued_ms) LIMIT ?2",
        params![before.0, limit],
    )
}

/// The GitHub jobs of a repository this store still waits to hear about: queued ones, and ones a live lease took.
pub fn unsettled(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    limit: u32,
) -> Result<Vec<u64>> {
    let mut stmt = conn.prepare_cached(
        "SELECT job_id FROM runner_jobs WHERE tenant_id = ?1 AND repo_id = ?2 AND state_code = 0
         UNION
         SELECT j.job_id FROM runner_leases l
         JOIN runner_jobs j ON j.tenant_id = l.tenant_id AND j.repo_id = ?2 AND j.job_id = l.job_id
         WHERE l.tenant_id = ?1 AND l.released_ms IS NULL AND l.reason IS NULL
         LIMIT ?3",
    )?;
    stmt.query_map(params![tenant.as_bytes(), repo.as_bytes(), limit], |r| {
        r.get::<_, i64>(0)
    })?
    .map(|job| u64::try_from(job?).map_err(|_| Error::Corrupt("runner job")))
    .collect()
}

/// What GitHub calls about one repository need: the remote its binding names, and the installation to act through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub app: GithubAppId,
    /// Our id of the installation, unique where GitHub's is so only within its App.
    pub id: InstallationId,
    pub remote: String,
    pub installation: u64,
    pub account: u64,
    pub login: String,
    pub personal: bool,
    /// GitHub's id of the repository.
    pub repository: u64,
}

/// `None` when the repository is bound through no live installation any more.
pub fn binding(conn: &Connection, tenant: TenantId, repo: RepoId) -> Result<Option<Binding>> {
    let mut found = bindings(conn, tenant, Some(repo))?;
    Ok(found.pop())
}

/// Every live GitHub binding of the tenant.
pub fn tenant_bindings(conn: &Connection, tenant: TenantId) -> Result<Vec<Binding>> {
    bindings(conn, tenant, None)
}

fn bindings(conn: &Connection, tenant: TenantId, repo: Option<RepoId>) -> Result<Vec<Binding>> {
    let mut stmt = conn.prepare_cached(
        "SELECT b.binding, i.external_id, i.account_id, b.forge_repo_id, i.account_login,
                i.account_personal, i.app_id, i.id
         FROM source_bindings b
         JOIN tenants t ON t.id = b.tenant_id AND t.active = 1
         JOIN installations i ON i.id = b.installation_id AND i.tenant_id = b.tenant_id
             AND i.suspended = 0 AND i.permissions_valid = 1
         WHERE b.tenant_id = ?1 AND (?2 IS NULL OR b.repo_id = ?2) AND b.revoked = 0",
    )?;
    let mut rows = stmt.query(params![
        tenant.as_bytes(),
        repo.as_ref().map(RepoId::as_bytes)
    ])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let binding: sentinel_protocol::source::Binding =
            serde_json::from_slice(&row.get::<_, Vec<u8>>(0)?)
                .map_err(|_| Error::Corrupt("source binding"))?;
        out.push(Binding {
            app: GithubAppId::from_bytes(row.get(6)?)
                .map_err(|_| Error::Corrupt("github_apps.id"))?,
            id: InstallationId::from_bytes(row.get(7)?)
                .map_err(|_| Error::Corrupt("installation id"))?,
            remote: binding.remote,
            installation: row
                .get::<_, String>(1)?
                .parse()
                .map_err(|_| Error::Corrupt("installation id"))?,
            account: u64::try_from(row.get::<_, i64>(2)?)
                .map_err(|_| Error::Corrupt("installation account"))?,
            repository: u64::try_from(row.get::<_, i64>(3)?)
                .map_err(|_| Error::Corrupt("repository id"))?,
            login: row.get(4)?,
            personal: row.get(5)?,
        });
    }
    Ok(out)
}

fn lease_id(bytes: [u8; 16]) -> Result<RunnerLeaseId> {
    RunnerLeaseId::from_bytes(bytes).map_err(|_| Error::Corrupt("runner lease id"))
}

/// One lease as it stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    pub id: RunnerLeaseId,
    pub worker: WorkerId,
    pub repo: RepoId,
    pub accepted: bool,
    pub runner: Option<u64>,
    pub job: Option<u64>,
    /// Why it is over, once it is.
    pub reason: Option<String>,
    /// Whether its capacity is free again.
    pub released: bool,
    /// Whether GitHub no longer has its registration.
    pub unregistered: bool,
}

/// The tenant's leases, oldest first.
pub fn list(conn: &Connection, tenant: TenantId) -> Result<Vec<Lease>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, worker_id, repo_id, accepted_ms IS NOT NULL, runner_id, job_id, reason,
                released_ms IS NOT NULL, deleted_ms IS NOT NULL
         FROM runner_leases WHERE tenant_id = ?1 ORDER BY offered_ms, id",
    )?;
    let mut rows = stmt.query([tenant.as_bytes()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(Lease {
            id: lease_id(row.get(0)?)?,
            worker: WorkerId::from_bytes(row.get(1)?).map_err(|_| Error::Corrupt("worker_id"))?,
            repo: RepoId::from_bytes(row.get(2)?).map_err(|_| Error::Corrupt("repo_id"))?,
            accepted: row.get(3)?,
            runner: row.get::<_, Option<i64>>(4)?.map(|id| id as u64),
            job: row.get::<_, Option<i64>>(5)?.map(|id| id as u64),
            reason: row.get(6)?,
            released: row.get(7)?,
            unregistered: row.get(8)?,
        });
    }
    Ok(out)
}
