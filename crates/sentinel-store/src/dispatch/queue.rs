//! The queue as people read it: what waits, and why.

use std::collections::HashMap;

use rusqlite::{Connection, OptionalExtension, params};
use sentinel_core::{
    FailureClass, JobId, JobState, RepoId, RunId, TenantId, UnixMillis, WorkerId,
    auth::{Permissions, Principal},
};

use super::{
    attempts::{LOST_ELSEWHERE_MS, rests_until},
    capacity::{Capacity, Pick, WorkerFacts, free_capacity, held_by_tenant, room_in_share},
    health,
    placing::{LocalityCache, Standing, bound_hold, fairness_hold, group_free_sql, standing},
    waiting::{self, Bound, First, Machines, Reachable, WaitReason},
};
use crate::{
    Error, Result,
    auth::repo_query,
    codec::{READY, decode_failure, decode_state},
    runs,
};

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

pub(super) const LAST_FAULT_SQL: &str = "SELECT a.failure_class, f.body FROM attempts a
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

pub(super) const QUEUED_PAGE_SQL: &str = concat!(
    waiting_columns!(),
    "WHERE j.tenant_id = ?5 AND j.state_code IN (0, 1) AND j.queued_ms IS NOT NULL
     AND ",
    waiting_visibility!(),
    " ORDER BY j.queued_ms, j.created_seq LIMIT ?6"
);
pub(super) const BLOCKED_PAGE_SQL: &str = concat!(
    waiting_columns!(),
    "WHERE j.tenant_id = ?5 AND j.state_code IN (0, 1) AND j.queued_ms IS NULL
     AND ",
    waiting_visibility!(),
    " ORDER BY j.queued_ms, j.created_seq LIMIT ?6"
);
pub(super) const WAITING_COUNT_SQL: &str = concat!(
    "SELECT COUNT(*) FROM jobs j WHERE j.tenant_id = ?5 AND j.state_code IN (0, 1)
     AND ",
    waiting_visibility!()
);
const WAITING_ONE_SQL: &str = concat!(waiting_columns!(), "WHERE j.id = ?1 AND j.tenant_id = ?2");
pub(super) const GROUP_HELD_SQL: &str = concat!(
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
    standing: HashMap<WorkerId, Standing>,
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
            standing: HashMap::new(),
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
        let (mut own, mut held_off, mut lost_here, mut first) = (false, false, false, None);
        let mut bound = None;
        for Reachable {
            id,
            facts,
            alone,
            shared,
            ..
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
            if let Some(hold) = self.bounded(*id, facts, (true, *shared), pick)? {
                bound = Some(hold);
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
            if left.holds(pick, facts.runtime) {
                // Judged by its own jobs alone, so it says nothing of the others.
                match self.goes_first(*id, facts, (true, *shared), pick, left)? {
                    Some(before) => {
                        first = Some(before);
                        continue;
                    }
                    None => return Ok(WaitReason::FreeWorker),
                }
            }
            own = true;
        }
        Ok(if let Some(first) = first {
            WaitReason::OwnFirst(first)
        } else if let Some(bound) = bound {
            WaitReason::Bound(bound)
        } else if own {
            WaitReason::OwnJobs
        } else if lost_here {
            WaitReason::RunsAgain
        } else if held_off {
            held_off_ones(fitting.iter().filter(|w| w.alone))
        } else {
            unavailable(&fitting)
        })
    }

    /// Whether it is judged by its organization's jobs alone, and whether that has a share of the worker.
    fn standing(
        &mut self,
        worker: WorkerId,
        facts: &WorkerFacts,
        (own, share): (bool, bool),
    ) -> Result<&Standing> {
        if !self.standing.contains_key(&worker) {
            let standing = standing(self.conn, worker, facts, self.tenant, own, share, self.now)?;
            self.standing.insert(worker, standing);
        }
        Ok(&self.standing[&worker])
    }

    fn bounded(
        &mut self,
        worker: WorkerId,
        facts: &WorkerFacts,
        judged: (bool, bool),
        pick: &Pick,
    ) -> Result<Option<Bound>> {
        Ok(bound_hold(
            self.standing(worker, facts, judged)?,
            facts,
            pick,
        ))
    }

    fn goes_first(
        &mut self,
        worker: WorkerId,
        facts: &WorkerFacts,
        judged: (bool, bool),
        pick: &Pick,
        free: Capacity,
    ) -> Result<Option<First>> {
        Ok(fairness_hold(
            self.standing(worker, facts, judged)?,
            facts,
            pick,
            free,
        ))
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
        let (mut any_connected, mut held_fairness, mut held_locality) = (false, None, false);
        let (mut any_held_off, mut lost_here, mut bound) = (false, false, None);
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
            if let Some(hold) = self.bounded(*id, facts, (*shared, *shared), pick)? {
                bound = Some(hold);
                continue;
            }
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
            if !free.holds(pick, facts.runtime) {
                continue;
            }
            if let Some(first) = self.goes_first(*id, facts, (*shared, *shared), pick, free)? {
                held_fairness = Some(first);
                continue;
            }
            if !shared && self.locality.holds(self.conn, *id, facts, pick, self.now)? {
                held_locality = true;
                continue;
            }
            return Ok(WaitReason::Ready);
        }
        Ok(if let Some(first) = held_fairness {
            WaitReason::FairnessHold(first)
        } else if held_locality {
            WaitReason::LocalityWait
        } else if let Some(bound) = bound {
            WaitReason::Bound(bound)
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
