//! Which queued job a worker gets next.
//!
//! The tenant that holds the least CPU goes first, then its repository that holds the least, so a long backlog takes
//! turns. Of those that hold the same it is the one that was served longest ago. Pull requests and large jobs are preferred
//! to what is waiting beside them for [`PATIENCE_MS`]. From then on a job's age decides within its turn, whatever its size:
//! see [`Turns`]. No turn takes more of a worker than the [bounds](super::bound) let it.

use std::{
    collections::{BTreeSet, HashMap},
    sync::{LazyLock, Mutex, MutexGuard, PoisonError},
};

use rusqlite::{Connection, OptionalExtension, Transaction, named_params, params};
use sentinel_core::{
    AttemptId, Fence, JobId, JobState, PoolId, RepoId, RunId, TenantId, UnixMillis, WorkerId,
};

use super::{
    attempts::{LOST_ELSEWHERE_MS, LOST_PAUSE_MS},
    bound::{ANYTHING, Bounds, Scope},
    capacity::{
        Abilities, Capacity, Pick, WorkerFacts, caches_image, free_capacity, image_key,
        labels_subset, largest_job, largest_vm_job, room_in_share, share_of, worker_facts,
        worker_runtime,
    },
    health,
    runners::OlderRunners,
    waiting::{Bound, First},
};
use crate::{Error, Result, codec::TERMINAL_BASE, jobs, runs::ResolvedImage};

/// In thousandths of a core. A waiting job of at least this size reserves a path at once: a worker that could run it takes
/// no younger, smaller job that would leave too little room for it.
pub const LARGE_JOB_CPU: i64 = 8_000;
/// The part of a host's CPU kept free while a pull-request job waits that it could run.
pub const PR_RESERVE_DIVISOR: i64 = 4;
/// How long a job gives way to pull requests and to large jobs, and is passed over by smaller ones that fit. Most jobs end
/// sooner, so a preference that lasts as long has found a free place by then. A person who waits for a push notices more.
pub const PATIENCE_MS: i64 = 3 * 60 * 1000;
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

/// Whether the worker runs the job in a microVM: `capacity::in_microvm` is the same rule.
macro_rules! in_microvm_sql {
    () => {
        "CASE WHEN j.runtime & 896 = 0 THEN :worker_runtime & 8192 ELSE j.runtime & 256 END <> 0"
    };
}

/// What a VM of the job is counted with beside what the job asked for: `capacity::system_bytes` is the same rule.
macro_rules! system_sql {
    () => {
        "(j.runtime & 2048 <> 0) * 872415232"
    };
}

/// What a worker must have to run a job, labels included. Filtered after the page limit instead, a page of jobs it cannot
/// run would hide one it can.
macro_rules! eligible_sql {
    () => {
        concat!(
            "j.state_code = 1 AND j.cancel_requested = 0
           AND j.image_digest IS NOT NULL AND j.image_platform IS NOT NULL
           AND (j.arch IS NULL OR j.arch = :arch)
           AND j.cpu_millis <= :cpu
           AND j.memory_bytes <= CASE WHEN ",
            in_microvm_sql!(),
            " THEN :vm_memory - ",
            system_sql!(),
            " ELSE :memory END
           AND (j.disk_bytes = 0 OR j.disk_bytes <= :disk)
           AND (j.labels = X'' OR sentinel_labels_subset(j.labels, :labels))
           AND (CASE WHEN j.runtime = 0 THEN (:worker_runtime & 1024) <> 0
                ELSE (:worker_runtime & j.runtime) = j.runtime END)"
        )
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
    assert!(
        C::OS_WINDOWS.0 == 2048 && sentinel_protocol::microvm::WINDOWS == 872_415_232,
        "system_sql hardcodes both; capacity::system_bytes is the same rule"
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
/// moment the attempt that took it ends (see `crate::locks`). The guard makes a job that
/// declares none cost one integer compare instead of a probe of two tables.
macro_rules! locks_free_sql {
    () => {
        "(j.locks = 0 OR NOT EXISTS (
             SELECT 1 FROM job_locks l
             JOIN resource_locks r ON r.tenant_id = l.tenant_id AND r.name = l.name
             JOIN attempts a ON a.id = r.attempt_id
             WHERE l.job_id = j.id AND r.job_id <> j.id
               AND a.released_ms IS NULL))"
    };
}

/// A job that was lost rests, and leaves the worker that lost it to others for a while longer.
macro_rules! rested_sql {
    () => {
        "(j.lost_reruns = 0
              OR j.queued_ms + :lost_pause * j.lost_reruns * j.lost_reruns
                 + CASE WHEN j.lost_worker IS :worker THEN :lost_elsewhere ELSE 0 END <= :now)"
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
               AND NOT (j.queued_ms >= :path_since AND j.cpu_millis < :path_below
                        AND (:cpu - j.cpu_millis < :path_cpu OR :disk - j.disk_bytes < :path_disk
                             OR j.memory_bytes > CASE WHEN ",
            in_microvm_sql!(),
            " THEN :path_vm_memory - ",
            system_sql!(),
            " ELSE :path_memory END))
               AND NOT (j.pull_request = 0 AND j.queued_ms > :overdue
                        AND :cpu - j.cpu_millis < :pr_reserve)
               AND j.cpu_millis <= :room_cpu
               AND NOT (j.queued_ms >= :own_since
                        AND (j.cpu_millis > :own_cpu OR j.memory_bytes > CASE WHEN ",
            in_microvm_sql!(),
            " THEN :own_vm_memory - ",
            system_sql!(),
            " ELSE :own_memory END))
               AND (:exclusive = 0 OR j.cpu_millis > :far_cpu OR j.memory_bytes > :far_memory
                    OR j.disk_bytes > :far_disk)
               AND ",
            group_free_sql!(),
            "
               AND ",
            rested_sql!(),
            "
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
         SELECT 1 FROM jobs j INDEXED BY jobs_ready_repo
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
             ORDER BY j.priority, j.queued_ms, j.created_seq LIMIT 1),
            (SELECT MIN(j.cpu_millis) FROM jobs j INDEXED BY jobs_ready_size
             WHERE j.tenant_id = ?1 AND j.repo_id = ready.repo AND j.state_code = 1)
     FROM ready WHERE ready.repo IS NOT NULL";

/// How many attempts take up a worker, those still putting their work away among them.
pub const HELD_COUNT_SQL: &str = "SELECT COUNT(*) FROM attempts WHERE freed_ms IS NULL";
/// An attempt that is not released is not freed either; a trigger sees to it.
pub(super) const TENANT_HELD_SQL: &str = "SELECT COALESCE(SUM(cpu_millis), 0) FROM attempts
     WHERE tenant_id = ?1 AND released_ms IS NULL";
pub(super) const REPO_HELD_SQL: &str = "SELECT COALESCE(SUM(cpu_millis), 0) FROM attempts
     WHERE tenant_id = ?1 AND repo_id = ?2 AND released_ms IS NULL";

/// When an organization, and a repository of it, last got a job offered, in turns and not in time. It only decides between
/// those that hold the same, so it is worth no write and no read of the database: after a restart their age decides until
/// each has had a turn.
#[derive(Default)]
struct Served {
    turn: u64,
    tenants: HashMap<TenantId, u64>,
    repos: HashMap<[u8; 16], u64>,
}

/// More than ever wait at once. Beyond it everybody is forgotten, which costs one round.
const MAX_SERVED: usize = 1 << 16;

static SERVED: LazyLock<Mutex<Served>> = LazyLock::new(Mutex::default);

impl Served {
    fn note(&mut self, tenant: TenantId, repo: Option<[u8; 16]>) {
        if self.repos.len() >= MAX_SERVED || self.tenants.len() >= MAX_SERVED {
            self.repos.clear();
            self.tenants.clear();
        }
        self.turn += 1;
        self.tenants.insert(tenant, self.turn);
        if let Some(repo) = repo {
            self.repos.insert(repo, self.turn);
        }
    }
}

fn served() -> MutexGuard<'static, Served> {
    SERVED.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone, Debug)]
struct Stream {
    tenant: TenantId,
    repo: [u8; 16],
    key: Order,
    /// The cores its smallest waiting job asks for, whether a worker could run that one or not.
    smallest: i64,
}

/// Who holds little comes first, and of equals who was served longest ago: with fewer free places than organizations
/// their age would let the oldest backlog go first each time.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Order {
    tenant_held: i64,
    tenant_served: Option<u64>,
    repo_held: i64,
    repo_served: Option<u64>,
    priority: i64,
    queued: i64,
}

fn streams(conn: &Connection, tenants: &[ReadyTenant]) -> Result<Vec<Stream>> {
    let mut repos_stmt = conn.prepare_cached(READY_REPOS_SQL)?;
    let mut out: Vec<Stream> = Vec::new();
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
                r.get::<_, Option<i64>>(3)?,
            ))
        })?;
        for row in rows {
            let (repo, priority, queued, smallest) = row?;
            out.push(Stream {
                tenant: *tenant,
                repo,
                key: Order {
                    tenant_held,
                    priority: priority.unwrap_or(i64::MAX),
                    queued: queued.unwrap_or(i64::MAX),
                    ..Order::default()
                },
                smallest: smallest.unwrap_or(0),
            });
        }
        if out.len() - first > 1 {
            let mut held = conn.prepare_cached(REPO_HELD_SQL)?;
            for stream in &mut out[first..] {
                stream.key.repo_held =
                    held.query_row(params![tenant.as_bytes(), stream.repo], |r| r.get(0))?;
            }
        }
    }
    if out.len() > 1 {
        let served = served();
        for stream in &mut out {
            stream.key.tenant_served = served.tenants.get(&stream.tenant).copied();
            stream.key.repo_served = served.repos.get(&stream.repo).copied();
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

/// Room kept for a waiting job, as much as it takes of the machine: no job that was queued at `since` or later and asks for less CPU than `below` may leave
/// less than `need`.
#[derive(Clone, Copy, Debug)]
pub(super) struct Path {
    /// Absent for a GitHub runner.
    pub(super) job: Option<JobId>,
    pub(super) need: Capacity,
    pub(super) since: i64,
    pub(super) below: i64,
    pub(super) first: First,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Fairness {
    large: Option<Path>,
    pr_reserve: i64,
    /// A job queued at this time or earlier has waited for [`PATIENCE_MS`].
    overdue: i64,
}

pub(super) const OVERDUE_SQL: &str = concat!(
    "SELECT j.id, j.cpu_millis, j.memory_bytes, j.disk_bytes, j.queued_ms, j.runtime
     FROM jobs j INDEXED BY jobs_ready_repo
     WHERE j.tenant_id = :tenant AND j.repo_id = :repo AND j.priority = :priority
       AND j.queued_ms <= :overdue AND ",
    eligible_sql!(),
    "
       AND ",
    group_free_sql!(),
    "
       AND ",
    rested_sql!(),
    "
       AND ",
    locks_free_sql!(),
    "
     ORDER BY j.queued_ms, j.created_seq LIMIT 1"
);

/// Whether room is kept for a job of this age. A worker with long jobs would stand idle for as long as they run, so the
/// path is kept for half of the time, in spells that double with the age: from 3 minutes to 4½, from 6 to 9, from 12 to 18.
/// One of them is longer than whatever is in the way.
fn keeps_path(age_ms: i64) -> bool {
    let halves = age_ms.max(0) / (PATIENCE_MS / 2);
    halves >= 2 && halves >> (halves.ilog2() - 1) == 2
}

/// The repositories with a waiting job in the order in which they are served, each with the path that jobs of it have to
/// leave. A repository's oldest overdue job keeps one from the jobs behind it: those of its own repository, and those of
/// repositories whose turn comes later. Whoever holds less goes before it all the same, so a long backlog has no more of
/// the workers than its turns. Of several such jobs the oldest alone decides whether room is kept now: if each had its own
/// spells, a few that came at different times would together keep a worker idle without a pause.
struct Turns<'a> {
    left: std::slice::Iter<'a, Stream>,
    /// The oldest such job that could start here but for the room.
    oldest: Option<Path>,
    /// The oldest of the organization whose turn it is: within its bound, too, that one alone decides.
    own: Option<(TenantId, Path)>,
    runners: OlderRunners,
}

/// What the bounds of a repository and of its organization leave its jobs.
#[derive(Clone, Copy, Debug)]
struct Within {
    repository: Scope,
    organization: Scope,
    /// The most that a job queued at `since` or later may ask for, so that an older one of the same repository or
    /// organization finds room within the bound: a stream of small jobs would keep a large one out for ever.
    since: i64,
    later: Capacity,
}

impl Within {
    fn admits(&self, need: Capacity) -> bool {
        self.repository.admits(need) && self.organization.admits(need)
    }

    fn keep(&mut self, scope: Scope, path: &Path) {
        self.since = self.since.min(path.since);
        self.later = self.later.within(Some(scope.left().without(path.need)));
    }
}

struct Turn<'a> {
    stream: &'a Stream,
    path: Option<Path>,
    /// A job of the repository waits for longer than [`PATIENCE_MS`] and could run here.
    overdue: Option<JobId>,
    /// The oldest such job of the repositories before it.
    others: Option<Path>,
    /// The oldest GitHub runner that it leaves room for.
    runner: Option<Path>,
    within: Within,
}

impl<'a> Turns<'a> {
    fn new(streams: &'a [Stream], runners: OlderRunners) -> Turns<'a> {
        Turns {
            left: streams.iter(),
            oldest: None,
            own: None,
            runners,
        }
    }

    fn next(
        &mut self,
        conn: &Connection,
        fairness: &Fairness,
        bounds: &mut Bounds<'_>,
    ) -> Result<Option<Turn<'a>>> {
        let Some(stream) = self.left.next() else {
            return Ok(None);
        };
        let mut within = Within {
            repository: bounds.repository(conn, stream.tenant, &stream.repo)?,
            organization: bounds.organization(conn, stream.tenant)?,
            since: i64::MAX,
            later: ANYTHING,
        };
        let now = bounds.now;
        let others = self.oldest;
        let mut own = None;
        if stream.key.queued <= fairness.overdue {
            own = overdue(conn, fairness, stream, bounds)?;
        }
        let runner = self.runners.within(stream.tenant, Some(&stream.repo));
        if let Some(path) = kept(oldest_of(own, runner), now) {
            within.keep(within.repository, &path);
        }
        if self.own.is_some_and(|(tenant, _)| tenant != stream.tenant) {
            self.own = None;
        }
        let of_organization = oldest_of(self.own.map(|(_, path)| path), own);
        self.own = of_organization.map(|path| (stream.tenant, path));
        let runner = self.runners.within(stream.tenant, None);
        if let Some(path) = kept(oldest_of(of_organization, runner), now) {
            within.keep(within.organization, &path);
        }
        // Others make no room for a job that its own repository or organization keeps out.
        self.oldest = oldest_of(others, own.filter(|path| within.admits(path.need)));
        let runner = self.runners.before(conn, stream.tenant)?;
        Ok(Some(Turn {
            stream,
            path: kept(oldest_of(self.oldest, runner), now),
            overdue: own.and_then(|path| path.job),
            others,
            runner,
            within,
        }))
    }
}

fn oldest_of(one: Option<Path>, other: Option<Path>) -> Option<Path> {
    [one, other]
        .into_iter()
        .flatten()
        .min_by_key(|path| path.since)
}

/// The path of an overdue job while room is kept for it.
fn kept(oldest: Option<Path>, now: UnixMillis) -> Option<Path> {
    oldest.filter(|path| keeps_path(now.0.saturating_sub(path.since - 1)))
}

fn overdue(
    conn: &Connection,
    fairness: &Fairness,
    stream: &Stream,
    bounds: &Bounds<'_>,
) -> Result<Option<Path>> {
    conn.prepare_cached(OVERDUE_SQL)?
        .query_row(
            named_params! {
                ":tenant": stream.tenant.as_bytes(),
                ":repo": stream.repo,
                ":priority": stream.key.priority,
                ":overdue": fairness.overdue,
                ":arch": bounds.facts.arch,
                ":cpu": bounds.size.cpu_millis,
                ":memory": bounds.size.memory_bytes,
                ":vm_memory": largest_vm_job(bounds.size.memory_bytes),
                ":disk": bounds.size.disk_bytes,
                ":labels": bounds.facts.labels,
                ":worker_runtime": bounds.facts.runtime,
                ":now": bounds.now.0,
                ":worker": bounds.worker.as_bytes(),
                ":lost_pause": LOST_PAUSE_MS,
                ":lost_elsewhere": LOST_ELSEWHERE_MS,
            },
            |r| {
                // Everything behind it, and never itself.
                path_row(r, bounds.facts, First::Older, |_, queued| {
                    (queued.saturating_add(1), i64::MAX)
                })
            },
        )
        .optional()?
        .transpose()
}

fn path_row(
    r: &rusqlite::Row<'_>,
    facts: &WorkerFacts,
    first: First,
    keeps_from: impl FnOnce(i64, i64) -> (i64, i64),
) -> rusqlite::Result<Result<Path>> {
    let need = Capacity {
        cpu_millis: r.get(1)?,
        memory_bytes: facts.reserved(r.get(2)?, r.get(5)?),
        disk_bytes: r.get(3)?,
    };
    let (since, below) = keeps_from(need.cpu_millis, r.get(4)?);
    Ok(JobId::from_bytes(r.get(0)?)
        .map(|job| Path {
            job: Some(job),
            need,
            since,
            below,
            first,
        })
        .map_err(|_| Error::Corrupt("job_id")))
}

pub(super) const LARGE_WAITING_SQL: &str = concat!(
    "SELECT j.id, j.cpu_millis, j.memory_bytes, j.disk_bytes, j.queued_ms, j.runtime,
            j.tenant_id, j.repo_id
     FROM jobs j INDEXED BY jobs_ready_large ",
    pool_access_sql!(),
    "
     WHERE j.cpu_millis >= 8000 AND j.queued_ms > :overdue AND ",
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
    "SELECT j.cpu_millis, j.memory_bytes, j.runtime, j.tenant_id, j.repo_id
     FROM jobs j INDEXED BY jobs_ready_pr ",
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
    " LIMIT 1"
);

/// The same of one repository, which a pull request that its bound keeps out must not hide.
pub(super) const REPO_PR_WAITING_SQL: &str = concat!(
    "SELECT j.cpu_millis, j.memory_bytes, j.runtime FROM jobs j INDEXED BY jobs_ready_pr
     WHERE j.pull_request = 1 AND j.tenant_id = :tenant AND j.repo_id = :repo AND ",
    eligible_sql!(),
    "
       AND ",
    group_free_sql!(),
    "
       AND ",
    locks_free_sql!(),
    " LIMIT 1"
);

/// What the pull request that was found takes of the machine.
fn pull_request_need(r: &rusqlite::Row<'_>, facts: &WorkerFacts) -> rusqlite::Result<Capacity> {
    Ok(Capacity {
        cpu_millis: r.get(0)?,
        memory_bytes: facts.reserved(r.get(1)?, r.get(2)?),
        disk_bytes: 0,
    })
}

/// Whether a pull request waits that the bounds let start here: for one that they keep out, others would leave cores that
/// nobody takes.
fn pull_request_waits(
    conn: &Connection,
    streams: &[Stream],
    bounds: &mut Bounds<'_>,
) -> Result<bool> {
    let size = bounds.size;
    let mut stmt = conn.prepare_cached(REPO_PR_WAITING_SQL)?;
    for stream in streams {
        let mut most = size;
        // The first may be too large for what the bound leaves, and another one not.
        for _ in 0..2 {
            let need = stmt
                .query_row(
                    named_params! {
                        ":tenant": stream.tenant.as_bytes(),
                        ":repo": stream.repo,
                        ":arch": bounds.facts.arch,
                        ":cpu": most.cpu_millis,
                        ":memory": most.memory_bytes,
                        ":vm_memory": largest_vm_job(most.memory_bytes),
                        ":disk": most.disk_bytes,
                        ":labels": bounds.facts.labels,
                        ":worker_runtime": bounds.facts.runtime,
                    },
                    |r| pull_request_need(r, bounds.facts),
                )
                .optional()?;
            let Some(need) = need else { break };
            let (repository, organization) = (
                bounds.repository(conn, stream.tenant, &stream.repo)?,
                bounds.organization(conn, stream.tenant)?,
            );
            if repository.admits(need) && organization.admits(need) {
                return Ok(true);
            }
            most = size
                .within(Some(repository.room()))
                .within(Some(organization.room()));
        }
    }
    Ok(false)
}

fn admitted(
    conn: &Connection,
    bounds: &mut Bounds<'_>,
    tenant: [u8; 16],
    repo: Option<[u8; 16]>,
    need: Capacity,
) -> Result<bool> {
    let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?;
    let repo = repo.ok_or(Error::Corrupt("jobs.repo_id"))?;
    Ok(bounds.repository(conn, tenant, &repo)?.admits(need)
        && bounds.organization(conn, tenant)?.admits(need))
}

/// Judged against the worker's size, not its free room: a path is reserved for a job that does not fit yet. One that
/// could not start in that room either, because its group or a resource it needs is taken, reserves nothing. Within a
/// share, which is `own` and its size, only the organization's own jobs make room for each other. A large job that has
/// waited for [`PATIENCE_MS`] keeps its path like any other, in its turn.
fn waiting_fairness(
    conn: &Connection,
    own: Option<TenantId>,
    streams: &[Stream],
    bounds: &mut Bounds<'_>,
) -> Result<Fairness> {
    let (facts, size, now) = (bounds.facts, bounds.size, bounds.now);
    let overdue = now.0.saturating_sub(PATIENCE_MS);
    let asked = named_params! {
        ":pool": facts.pool.as_bytes(),
        ":arch": facts.arch,
        ":cpu": size.cpu_millis,
        ":memory": size.memory_bytes,
        ":vm_memory": largest_vm_job(size.memory_bytes),
        ":disk": size.disk_bytes,
        ":labels": facts.labels,
        ":worker_runtime": facts.runtime,
        ":own": own.as_ref().map(TenantId::as_bytes),
        ":overdue": overdue,
    };
    let large = conn
        .prepare_cached(LARGE_WAITING_SQL)?
        .query_row(asked, |r| {
            let path = path_row(r, facts, First::Larger, |cpu, queued| (queued, cpu))?;
            Ok((path, r.get(6)?, r.get(7)?))
        })
        .optional()?;
    let large = match large {
        Some((path, tenant, repo)) => {
            let path = path?;
            admitted(conn, bounds, tenant, repo, path.need)?.then_some(path)
        }
        None => None,
    };
    // Only the probe for large jobs asks when they came, the last of these.
    let first = conn
        .prepare_cached(PR_WAITING_SQL)?
        .query_row(&asked[..asked.len() - 1], |r| {
            Ok((pull_request_need(r, facts)?, r.get(3)?, r.get(4)?))
        })
        .optional()?;
    let pr = match first {
        Some((need, tenant, repo)) => {
            admitted(conn, bounds, tenant, repo, need)?
                || pull_request_waits(conn, streams, bounds)?
        }
        None => false,
    };
    Ok(Fairness {
        large,
        pr_reserve: if pr {
            size.cpu_millis / PR_RESERVE_DIVISOR
        } else {
            0
        },
        overdue,
    })
}

/// A GitHub runner that is to start on a worker.
pub(crate) struct Runner {
    pub(crate) tenant: TenantId,
    pub(crate) repo: RepoId,
    pub(crate) need: Capacity,
    /// When the job at GitHub it is for was queued.
    pub(crate) queued_ms: i64,
    /// What is free for it, in its organization's share where it has one.
    pub(crate) free: Capacity,
}

/// The overdue jobs that room is kept for on one worker, for all runners that one pass looks at: with their shares by
/// organization, else together.
#[derive(Default)]
pub(crate) struct OlderJobs {
    of: Vec<(Option<TenantId>, Vec<Older>)>,
    /// What [`cores_held`] said. Each runner is compared with each job, so asking every time takes a fifth of a second
    /// where a few hundred of both wait.
    held: HashMap<TenantId, i64>,
}

struct Older {
    tenant: TenantId,
    repo: [u8; 16],
    path: Path,
    /// Its bounds would let it start now.
    admitted: bool,
}

pub(super) const RUNNERS_HELD_SQL: &str = "SELECT COALESCE(SUM(cpu_millis), 0) FROM runner_leases
     WHERE tenant_id = ?1 AND released_ms IS NULL";

/// All the cores an organization holds. Its place in the order of the jobs counts those of its jobs alone.
pub(super) fn cores_held(
    conn: &Connection,
    known: &mut HashMap<TenantId, i64>,
    tenant: TenantId,
) -> Result<i64> {
    if let Some(held) = known.get(&tenant) {
        return Ok(*held);
    }
    let mut held = 0i64;
    for sql in [TENANT_HELD_SQL, RUNNERS_HELD_SQL] {
        held += conn
            .prepare_cached(sql)?
            .query_row([tenant.as_bytes()], |r| r.get::<_, i64>(0))?;
    }
    known.insert(tenant, held);
    Ok(held)
}

fn older_jobs(
    conn: &Connection,
    own: Option<TenantId>,
    bounds: &mut Bounds<'_>,
) -> Result<Vec<Older>> {
    let fairness = Fairness {
        large: None,
        pr_reserve: 0,
        overdue: bounds.now.0.saturating_sub(PATIENCE_MS),
    };
    let mut tenants = ready_tenants(conn, bounds.facts.pool)?;
    if let Some(own) = own {
        tenants.retain(|t| t.id == own);
    }
    let mut out = Vec::new();
    for stream in streams(conn, &tenants)? {
        if stream.key.queued > fairness.overdue {
            continue;
        }
        let Some(path) = overdue(conn, &fairness, &stream, bounds)? else {
            continue;
        };
        out.push(Older {
            tenant: stream.tenant,
            repo: stream.repo,
            admitted: bounds
                .repository(conn, stream.tenant, &stream.repo)?
                .admits(path.need)
                && bounds.organization(conn, stream.tenant)?.admits(path.need),
            path,
        });
    }
    Ok(out)
}

impl OlderJobs {
    /// Whether a runner leaves the room that is kept for older jobs, by the rule jobs have: that of its repository and of
    /// its organization within their bounds, and on the machine that of its organization and of those that hold no more
    /// than it. Without this the runners of a busy organization would keep a large job out for ever.
    pub(super) fn left_room_by(
        &mut self,
        conn: &Connection,
        runner: &Runner,
        share: bool,
        bounds: &mut Bounds<'_>,
    ) -> Result<bool> {
        let own = share.then_some(runner.tenant);
        let at = match self.of.iter().position(|(of, _)| *of == own) {
            Some(at) => at,
            None => {
                self.of.push((own, older_jobs(conn, own, bounds)?));
                self.of.len() - 1
            }
        };
        let (mut repository, mut organization, mut machine) = (None, None, None);
        for job in &self.of[at].1 {
            if job.tenant == runner.tenant {
                organization = older(organization, job.path);
                if job.repo == *runner.repo.as_bytes() {
                    repository = Some(job.path);
                }
            } else if job.admitted
                && cores_held(conn, &mut self.held, job.tenant)?
                    > cores_held(conn, &mut self.held, runner.tenant)?
            {
                continue;
            }
            if job.admitted {
                machine = older(machine, job.path);
            }
        }
        let now = bounds.now;
        let fits = |oldest: Option<Path>, room: Capacity| {
            kept(oldest, now).is_none_or(|path| {
                runner.queued_ms < path.since || {
                    let left = room.without(path.need);
                    runner.need.within(Some(left)) == runner.need
                }
            })
        };
        let of_repository = bounds.repository(conn, runner.tenant, runner.repo.as_bytes())?;
        let of_organization = bounds.organization(conn, runner.tenant)?.left();
        Ok(fits(repository, of_repository.left())
            && fits(organization, of_organization)
            && fits(machine, runner.free))
    }
}

pub(super) fn older(one: Option<Path>, other: Path) -> Option<Path> {
    oldest_of(one, Some(other))
}

/// What an organization's jobs have to leave on a worker, for explaining a wait.
pub(super) struct Standing {
    fairness: Fairness,
    paths: Vec<([u8; 16], Option<Path>, Within)>,
}

/// With `own` as if the worker were the organization's alone; `share` when it is, up to the size in `facts`.
pub(super) fn standing(
    conn: &Connection,
    worker: WorkerId,
    facts: &WorkerFacts,
    tenant: TenantId,
    own: bool,
    share: bool,
    now: UnixMillis,
) -> Result<Standing> {
    let size = facts.size();
    let mut tenants = ready_tenants(conn, facts.pool)?;
    if own {
        tenants.retain(|t| t.id == tenant);
    }
    let own = own.then_some(tenant);
    let streams = streams(conn, &tenants)?;
    let mut bounds = Bounds::new(worker, facts, size, share, now);
    let fairness = waiting_fairness(conn, own, &streams, &mut bounds)?;
    let mut turns = Turns::new(&streams, OlderRunners::on(worker, own, now));
    let mut paths = Vec::new();
    while let Some(turn) = turns.next(conn, &fairness, &mut bounds)? {
        if turn.stream.tenant == tenant {
            paths.push((turn.stream.repo, turn.path, turn.within));
        }
    }
    Ok(Standing { fairness, paths })
}

/// The bound that keeps a job from a worker, for explaining a wait.
pub(super) fn bound_hold(standing: &Standing, facts: &WorkerFacts, pick: &Pick) -> Option<Bound> {
    let (.., within) = standing
        .paths
        .iter()
        .find(|(repo, ..)| Some(*repo) == pick.repo)?;
    let need = Capacity {
        cpu_millis: pick.cpu_millis,
        memory_bytes: facts.reserves(pick),
        disk_bytes: 0,
    };
    let (scope, organization) = if !within.repository.admits(need) {
        (within.repository, false)
    } else if !within.organization.admits(need) {
        (within.organization, true)
    } else {
        return None;
    };
    let left = scope.left();
    Some(if left.cpu_millis < need.cpu_millis {
        Bound::Cpu {
            organization,
            held: scope.held.cpu_millis,
            most: scope.bound.cpu_millis,
        }
    } else {
        Bound::Memory {
            organization,
            held: scope.held.memory_bytes,
            most: scope.bound.memory_bytes,
        }
    })
}

/// The holds of the candidate statement, for explaining a wait: both must say the same.
pub(super) fn fairness_hold(
    standing: &Standing,
    facts: &WorkerFacts,
    pick: &Pick,
    free: Capacity,
) -> Option<First> {
    let left = free.without(Capacity {
        cpu_millis: pick.cpu_millis,
        memory_bytes: facts.reserves(pick),
        disk_bytes: pick.disk_bytes,
    });
    let turn = standing
        .paths
        .iter()
        .find(|(repo, ..)| Some(*repo) == pick.repo);
    if let Some((.., within)) = turn
        && pick.queued_ms >= within.since
        && (pick.cpu_millis > within.later.cpu_millis
            || facts.reserves(pick) > within.later.memory_bytes)
    {
        return Some(First::Older);
    }
    let path = turn
        .and_then(|(_, path, _)| *path)
        .or(standing.fairness.large);
    if let Some(path) = path
        && pick.queued_ms >= path.since
        && pick.cpu_millis < path.below
        && left.within(Some(path.need)) != path.need
    {
        return Some(path.first);
    }
    (!pick.pull_request
        && pick.queued_ms > standing.fairness.overdue
        && left.cpu_millis < standing.fairness.pr_reserve)
        .then_some(First::PullRequest)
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

fn locality_hold(
    view: &[LocalityWorker],
    exclude: WorkerId,
    facts: &WorkerFacts,
    pick: &Pick,
    now: UnixMillis,
) -> bool {
    if now.0.saturating_sub(pick.queued_ms) >= LOCALITY_WAIT_MS {
        return false;
    }
    let Some(key) = image_key(&pick.image_digest) else {
        return false;
    };
    let bound = now.0.saturating_add(LOCALITY_WAIT_MS);
    let own = Abilities::new(facts.runtime, &facts.labels);
    view.iter().any(|worker| {
        worker.id != exclude
            // That one is kept for jobs only it can run.
            && !Abilities::new(worker.runtime, &worker.labels).outdo(own)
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
        Ok(locality_hold(&self.views[at].1, worker, facts, pick, now))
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
            let streams = streams(tx, std::slice::from_ref(tenant))?;
            let mut bounds = Bounds::new(worker, &facts, own, true, now);
            let fairness = waiting_fairness(tx, Some(tenant.id), &streams, &mut bounds)?;
            let mut placement = Placement {
                tx,
                worker,
                facts: &facts,
                free: room,
                fairness,
                bounds,
                locality: None,
                now,
            };
            if let Some(offer) = placement.place_from_streams(&streams, None, lease_ms)? {
                return Ok(Some(offer));
            }
        }
        return Ok(None);
    }
    let streams = streams(tx, &tenants)?;
    let mut bounds = Bounds::new(worker, &facts, size, false, now);
    let fairness = waiting_fairness(tx, None, &streams, &mut bounds)?;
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
        bounds,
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
    bounds: Bounds<'a>,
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
        // Without a view of the whole pool this is a share, and all streams are of its organization.
        let own = match self.locality {
            None => streams.first().map(|stream| stream.tenant),
            Some(_) => None,
        };
        let mut turns = Turns::new(streams, OlderRunners::on(self.worker, own, self.now));
        while let Some(mut turn) = turns.next(self.tx, &self.fairness, &mut self.bounds)? {
            // Of a long queue that has no room here every job would be read.
            let room = turn.within.repository.room().cpu_millis;
            let room = room.min(turn.within.organization.room().cpu_millis);
            if turn.stream.smallest > room.min(self.free.cpu_millis) {
                continue;
            }
            let mut after = (i64::MIN, i64::MIN, i64::MIN);
            for _ in 0..MAX_PAGES {
                let (found, full) = self.scan_page(&turn, far, &mut after)?;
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
                        crate::skipped::note_blob("jobs", job.as_bytes());
                        if turn.overdue == Some(job) {
                            turn.path = kept(oldest_of(turn.others, turn.runner), self.now);
                            turns.oldest = turn.others;
                            turn.within.since = i64::MAX;
                            turns.own = None;
                        }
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
        turn: &Turn<'_>,
        far: Option<Capacity>,
        after: &mut (i64, i64, i64),
    ) -> Result<(Option<Pick>, bool)> {
        let tx = self.tx;
        let stream = turn.stream;
        let path = turn.path.or(self.fairness.large);
        // Below nothing there is no job, so that is no path.
        let (since, below, need) = path.map_or((0, 0, Capacity::default()), |path| {
            (path.since, path.below, path.need)
        });
        let beside_path = self.free.memory_bytes.saturating_sub(need.memory_bytes);
        let within = &turn.within;
        let room = within
            .repository
            .room()
            .within(Some(within.organization.room()));
        let memory = self.free.memory_bytes.min(room.memory_bytes);
        let far = far.map(|far| (1i64, far));
        let (exclusive, far) = far.unwrap_or((0, Capacity::default()));
        let pull_requests_only = turn.overdue.is_none()
            && self.fairness.pr_reserve > 0
            && self.free.cpu_millis <= self.fairness.pr_reserve;
        let sql = if pull_requests_only {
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
            ":memory": memory,
            ":vm_memory": largest_vm_job(memory),
            ":disk": self.free.disk_bytes,
            ":labels": self.facts.labels,
            ":worker_runtime": self.facts.runtime,
            ":after_priority": after.0,
            ":after_queued": after.1,
            ":after_seq": after.2,
            ":path_since": since,
            ":path_below": below,
            ":path_cpu": need.cpu_millis,
            // The most a job may ask for that leaves the room.
            ":path_memory": beside_path,
            ":path_vm_memory": largest_vm_job(beside_path),
            ":path_disk": need.disk_bytes,
            ":overdue": self.fairness.overdue,
            ":pr_reserve": self.fairness.pr_reserve,
            ":room_cpu": room.cpu_millis,
            ":own_since": within.since,
            ":own_cpu": within.later.cpu_millis,
            ":own_memory": within.later.memory_bytes,
            ":own_vm_memory": largest_vm_job(within.later.memory_bytes),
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
        served().note(pick.tenant, pick.repo);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_kept_for_half_of_the_time_in_spells_that_double() {
        let minutes = |from: i64, to: i64| (from..to).map(|half| keeps_path(half * 30_000));
        assert!(minutes(0, 6).all(|kept| !kept));
        for (from, to, kept) in [
            (6, 9, true),
            (9, 12, false),
            (12, 18, true),
            (18, 24, false),
            (24, 36, true),
            (36, 48, false),
        ] {
            assert!(minutes(from, to).all(|k| k == kept), "{from}..{to}");
        }
        assert!(!keeps_path(-1));
    }
}
