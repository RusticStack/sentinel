//! What commits changed for the lists, counts and overviews of the interface, and who may be told.
//!
//! Triggers on the writer's own connection note it while a statement runs, so no write has to remember to: a changed
//! column is a change whoever wrote it. `RULES` is the whole list, and a test holds it against every table and column of
//! the schema. The notes of a transaction are kept for whoever listens once it has committed.

use std::{
    collections::{HashMap, HashSet},
    hash::{BuildHasher, Hash, RandomState},
    sync::{Arc, Mutex, MutexGuard},
};

use rusqlite::{Connection, functions::FunctionFlags, params};
use sentinel_core::{
    RepoId, TenantId, WorkerId,
    auth::{Permissions, Principal},
};

use crate::{
    Changes, Result,
    auth::{is_platform_admin, repo_query, repo_scope},
};

/// Kinds of change, as bits.
pub const RUNS: u8 = 1;
pub const QUEUE: u8 = 2;
pub const WORKERS: u8 = 4;
pub const REPOSITORIES: u8 = 8;
pub const ALL: u8 = RUNS | QUEUE | WORKERS | REPOSITORIES;

/// Who may learn of a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Those who may read this repository.
    Repo([u8; 16]),
    /// Those whose jobs this worker could run.
    Worker([u8; 16]),
    /// Platform administrators: a worker holds another amount, whoever's job it is, or placement stopped for everybody.
    Load,
    /// Nobody: what somebody may read, or whether a credential stands, has to be asked again.
    Access,
}

enum On {
    Insert,
    Delete,
    /// One of these columns has another value.
    Update(&'static [&'static str]),
}

struct Rule {
    table: &'static str,
    on: On,
    /// SQL: the scope's code, the kinds and the identifier. `{row}` is the row as it is now, or was.
    told: &'static str,
}

const REPO: i64 = 0;
const WORKER: i64 = 1;
const ACCESS: i64 = 2;
const LOAD: i64 = 3;

const RUN: &str = "0, 9, {row}.repo_id";
const JOB: &str = "0, CASE WHEN {row}.state_code < 2 THEN 3 ELSE 1 END,
    COALESCE({row}.repo_id, (SELECT repo_id FROM runs WHERE id = {row}.run_id))";
const JOB_STATE: &str = "0, CASE WHEN MIN(OLD.state_code, NEW.state_code) < 2 THEN 3 ELSE 1 END,
    COALESCE(NEW.repo_id, (SELECT repo_id FROM runs WHERE id = NEW.run_id))";
const JOB_WAITS: &str = "0, CASE WHEN NEW.state_code < 2 THEN 2 ELSE 0 END,
    COALESCE(NEW.repo_id, (SELECT repo_id FROM runs WHERE id = NEW.run_id))";
/// The worker's load is told by the repository whose job it is: that a worker everybody sees is busy with another
/// repository's job is not everybody's to know.
const HELD: &str =
    "0, 6, COALESCE({row}.repo_id, (SELECT repo_id FROM jobs WHERE id = {row}.job_id))";
const LEASED: &str = "0, 6, {row}.repo_id";
const FAILURE: &str = "0, 1, (SELECT repo_id FROM runs WHERE id = {row}.run_id)";
const REPOSITORY: &str = "0, 8, {row}.id";
const DAY: &str = "0, 8, {row}.repo_id";
/// One that became a run is told by the run.
const UNSTARTED: &str =
    "0, CASE WHEN {row}.state = 3 OR ({row}.state < 2 AND {row}.detail IS NOT NULL)
    THEN 8 ELSE 0 END, {row}.repo_id";
/// A commit without a run is on the page of its repository. One with a run tells whoever watches the run.
const FOLLOWED: &str =
    "0, CASE WHEN EXISTS(SELECT 1 FROM github_commits g WHERE g.repo_id = {row}.repo_id
        AND g.head_sha = {row}.head_sha) THEN 8 ELSE 0 END, {row}.repo_id";
const MACHINE: &str = "1, 6, {row}.id";
/// On a machine others use too, their jobs may have brought it about: then it is the platform administrators' to know.
const HELD_OFF: &str = "(SELECT CASE WHEN p.owner_tenant_id IS NOT NULL AND NOT EXISTS(
        SELECT 1 FROM pool_grants g WHERE g.pool_id = p.id AND g.tenant_id <> p.owner_tenant_id)
      THEN 1 ELSE 3 END FROM pools p WHERE p.id = {row}.pool_id), 6, {row}.id";
/// Its one kind is nobody's to see: it only makes the scope one that changed.
const ASK_AGAIN: &str = "2, 128, NULL";

/// Platform administrators alone hear of updates.
const UPDATES: &str = "3, 4, NULL";

const fn rule(table: &'static str, on: On, told: &'static str) -> Rule {
    Rule { table, on, told }
}

const RULES: &[Rule] = &[
    rule("runs", On::Insert, RUN),
    rule("runs", On::Delete, RUN),
    rule(
        "runs",
        On::Update(&[
            "state",
            "started_ms",
            "finished_ms",
            "cancel_requested",
            "rerun_ms",
            "usual_ms",
            "pipeline",
            "trigger",
        ]),
        RUN,
    ),
    rule("run_provenance", On::Insert, RUN),
    rule("jobs", On::Insert, JOB),
    rule("jobs", On::Delete, JOB),
    rule(
        "jobs",
        On::Update(&[
            "state_code",
            "queued_ms",
            "leased_ms",
            "running_ms",
            "terminal_ms",
            "failure_class",
            "skip",
            "usual_ms",
            "approval",
        ]),
        JOB_STATE,
    ),
    rule(
        "jobs",
        On::Update(&[
            "image_digest",
            "image_platform",
            "cancel_requested",
            "lock_wait",
        ]),
        JOB_WAITS,
    ),
    rule("attempts", On::Insert, HELD),
    rule("attempts", On::Delete, HELD),
    rule("attempts", On::Update(&["released_ms", "freed_ms"]), HELD),
    rule("runner_leases", On::Insert, LEASED),
    rule(
        "runner_leases",
        On::Update(&["state_code", "released_ms"]),
        LEASED,
    ),
    rule("attempt_failures", On::Insert, FAILURE),
    rule("attempt_failures", On::Delete, FAILURE),
    rule("attempt_failures", On::Update(&["body"]), FAILURE),
    rule("github_checks", On::Insert, FOLLOWED),
    rule(
        "github_checks",
        On::Update(&["check_id", "status", "conclusion"]),
        FOLLOWED,
    ),
    rule("repo_days", On::Insert, DAY),
    rule(
        "repo_days",
        On::Update(&["median_ms", "passed", "failed"]),
        DAY,
    ),
    // Whoever opened the import waits for it on a page of the repository.
    rule(
        "actions_imports",
        On::Update(&["delivered_ms", "closed_ms"]),
        DAY,
    ),
    rule(
        "repos",
        On::Update(&["name", "default_branch", "pushed_ref", "pushed_pipelines"]),
        REPOSITORY,
    ),
    rule(
        "workers",
        On::Update(&[
            "name",
            "arch",
            "capabilities",
            "protocol",
            "software",
            "cpu_millis",
            "memory_bytes",
            "labels",
            "host_id",
            "drain_ms",
            "uninstall_ms",
            "priority",
            "cpu_ceiling_millis",
            "memory_ceiling_bytes",
            "disk_ceiling_bytes",
            "exposed",
        ]),
        MACHINE,
    ),
    rule("workers", On::Update(&["held_off_until_ms"]), HELD_OFF),
    // A repository, pool or worker that came or went is seen by comparing what a reader may read before and after.
    rule("repos", On::Insert, ASK_AGAIN),
    rule("repos", On::Delete, ASK_AGAIN),
    rule("pools", On::Insert, ASK_AGAIN),
    rule("pools", On::Delete, ASK_AGAIN),
    rule("pool_grants", On::Insert, ASK_AGAIN),
    rule("pool_grants", On::Delete, ASK_AGAIN),
    rule("workers", On::Insert, ASK_AGAIN),
    rule("workers", On::Delete, ASK_AGAIN),
    rule("workers", On::Update(&["revoked_ms", "pool_id"]), ASK_AGAIN),
    rule(
        "webhook_deliveries",
        On::Update(&["state", "next_attempt_ms"]),
        UNSTARTED,
    ),
    rule("tenants", On::Update(&["active"]), ASK_AGAIN),
    rule("memberships", On::Insert, ASK_AGAIN),
    rule("memberships", On::Delete, ASK_AGAIN),
    rule("memberships", On::Update(&["role"]), ASK_AGAIN),
    rule("repo_grants", On::Insert, ASK_AGAIN),
    rule("repo_grants", On::Delete, ASK_AGAIN),
    rule("repo_grants", On::Update(&["permissions"]), ASK_AGAIN),
    rule("users", On::Update(&["active", "super_admin"]), ASK_AGAIN),
    rule("sessions", On::Delete, ASK_AGAIN),
    rule("sessions", On::Update(&["revoked_ms"]), ASK_AGAIN),
    rule("api_tokens", On::Delete, ASK_AGAIN),
    rule(
        "api_tokens",
        On::Update(&["revoked_ms", "permissions", "tenant_id", "repo_id"]),
        ASK_AGAIN,
    ),
    rule("oauth_grants", On::Delete, ASK_AGAIN),
    rule(
        "oauth_grants",
        On::Update(&["revoked_ms", "scopes", "tenant_id", "repo_id"]),
        ASK_AGAIN,
    ),
    rule("oauth_access_tokens", On::Delete, ASK_AGAIN),
    rule("updates", On::Insert, UPDATES),
    rule(
        "updates",
        On::Update(&[
            "found",
            "checked_ms",
            "check_error",
            "look",
            "version",
            "status",
            "workers_asked",
        ]),
        UPDATES,
    ),
    rule("worker_updates", On::Insert, UPDATES),
    rule("worker_updates", On::Delete, UPDATES),
    rule("worker_updates", On::Update(&["state", "detail"]), UPDATES),
];

fn trigger(index: usize, rule: &Rule) -> String {
    let (on, when, row) = match rule.on {
        On::Insert => ("INSERT".to_owned(), String::new(), "NEW"),
        On::Delete => ("DELETE".to_owned(), String::new(), "OLD"),
        On::Update(columns) => {
            let differs: Vec<String> = columns
                .iter()
                .map(|c| format!("NEW.{c} IS NOT OLD.{c}"))
                .collect();
            (
                format!("UPDATE OF {}", columns.join(", ")),
                format!("WHEN {}", differs.join(" OR ")),
                "NEW",
            )
        }
    };
    format!(
        "CREATE TEMP TRIGGER touched_{index} AFTER {on} ON main.{} {when} BEGIN SELECT sentinel_touched({}); END;",
        rule.table,
        rule.told.replace("{row}", row)
    )
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

/// What the transaction the writer runs has touched so far.
pub(crate) struct Noted(Arc<Mutex<HashMap<Scope, u8>>>);

impl Noted {
    pub(crate) fn install(conn: &Connection) -> Result<Noted> {
        let noted = Arc::new(Mutex::new(HashMap::new()));
        let notes = Arc::clone(&noted);
        conn.create_scalar_function(
            "sentinel_touched",
            3,
            FunctionFlags::SQLITE_UTF8,
            move |ctx| {
                let kinds = ctx.get::<u8>(1)?;
                let id = || ctx.get::<Option<[u8; 16]>>(2);
                let scope = match ctx.get::<i64>(0)? {
                    _ if kinds == 0 => None,
                    REPO => id()?.map(Scope::Repo),
                    WORKER => id()?.map(Scope::Worker),
                    ACCESS => Some(Scope::Access),
                    LOAD => Some(Scope::Load),
                    _ => None,
                };
                if let Some(scope) = scope {
                    let mut notes = lock(&notes);
                    *notes.entry(scope).or_insert(0) |= kinds;
                    if kinds & WORKERS != 0 && matches!(scope, Scope::Repo(_)) {
                        notes.insert(Scope::Load, WORKERS);
                    }
                }
                Ok(None::<i64>)
            },
        )?;
        // The tests of upgrades open databases of every earlier schema.
        let tables: HashSet<String> = conn
            .prepare("SELECT name FROM main.sqlite_schema WHERE type = 'table'")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let triggers: String = RULES
            .iter()
            .enumerate()
            .filter(|(_, rule)| tables.contains(rule.table))
            .map(|(index, rule)| trigger(index, rule))
            .collect();
        conn.execute_batch(&triggers)?;
        Ok(Noted(noted))
    }

    /// The transaction is over, and its changes stand if `committed`.
    pub(crate) fn settle(&self, committed: bool, touched: &Touched) {
        let mut notes = lock(&self.0);
        if committed && !notes.is_empty() {
            touched.record(notes.drain());
        } else {
            notes.clear();
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Mark {
    pub scope: Scope,
    pub kinds: u8,
    /// Its place in the order of all changes since the start.
    pub at: u64,
}

#[derive(Default)]
struct Marks {
    at: u64,
    /// One entry per scope that ever changed, so no more than there are repositories and workers: the kinds nobody
    /// took yet, and the place of the newest change.
    last: HashMap<Scope, (u8, u64)>,
    fresh: Vec<Scope>,
}

/// The committed changes, joined per scope until they are taken.
#[derive(Default)]
pub struct Touched {
    marks: Mutex<Marks>,
    changes: Changes,
    /// What positions are made with. They are gone with the process, and with them every position it gave out.
    keys: RandomState,
}

impl Touched {
    /// Told only of what is recorded here, so a heartbeat, a lease renewal or a log wakes nobody.
    pub fn changes(&self) -> &Changes {
        &self.changes
    }

    fn record(&self, notes: impl Iterator<Item = (Scope, u8)>) {
        let mut marks = lock(&self.marks);
        let Marks { at, last, fresh } = &mut *marks;
        *at += 1;
        for (scope, kinds) in notes {
            let seen = last.entry(scope).or_insert((0, 0));
            if seen.0 == 0 {
                fresh.push(scope);
            }
            *seen = (seen.0 | kinds, *at);
        }
        drop(marks);
        self.changes.committed();
    }

    /// A session of the worker began or ended, which no table says.
    pub fn worker(&self, worker: WorkerId) {
        self.record([(Scope::Worker(*worker.as_bytes()), WORKERS | QUEUE)].into_iter());
    }

    /// Placement stopped for want of room, or goes on.
    pub fn placement(&self) {
        self.record([(Scope::Load, QUEUE)].into_iter());
    }

    /// Whether anybody's access changed after that place.
    pub fn access_changed_since(&self, at: u64) -> bool {
        let marks = lock(&self.marks);
        marks
            .last
            .get(&Scope::Access)
            .is_some_and(|last| last.1 > at)
    }

    pub fn now(&self) -> u64 {
        lock(&self.marks).at
    }

    /// A name for a place in the order of changes, for a client to come back with. That order counts everybody's
    /// changes, so it is not shown as it is. `reader` is all that the client's principal may read: a position does not
    /// outlast a change of it.
    pub fn position(&self, at: u64, reader: Print) -> String {
        let (mut left, mut right) = ((at >> 32) as u32, at as u32);
        for round in 0..ROUNDS {
            (left, right) = (right, left ^ self.keys.hash_one((round, right)) as u32);
        }
        format!("{left:08x}{right:08x}{:016x}", reader.0)
    }

    /// Whether nothing within `reach` changed after that position.
    pub fn is_current(&self, position: &str, reach: &Reach, reader: Print) -> bool {
        let Some((place, print)) = position.split_at_checked(16) else {
            return false;
        };
        let hex = |text| u64::from_str_radix(text, 16).ok();
        let (Some(place), true) = (hex(place), hex(print) == Some(reader.0)) else {
            return false;
        };
        let (mut left, mut right) = ((place >> 32) as u32, place as u32);
        for round in (0..ROUNDS).rev() {
            (left, right) = (right ^ self.keys.hash_one((round, left)) as u32, left);
        }
        let at = u64::from(left) << 32 | u64::from(right);
        at <= self.now() && self.newest(reach) <= at
    }

    pub fn print(&self, reader: &Reach) -> Print {
        Print(self.keys.hash_one(reader))
    }

    /// Moves what changed since the last call to the end of `into`.
    pub fn take(&self, into: &mut Vec<Mark>) {
        let mut marks = lock(&self.marks);
        let Marks { last, fresh, .. } = &mut *marks;
        into.extend(fresh.drain(..).filter_map(|scope| {
            let (kinds, at) = last.get_mut(&scope)?;
            Some(Mark {
                scope,
                kinds: std::mem::take(kinds),
                at: *at,
            })
        }));
    }

    /// The place of the newest change a reader with this reach may know of; 0 without one.
    pub fn newest(&self, reach: &Reach) -> u64 {
        let marks = lock(&self.marks);
        let of = |scope: &Scope| marks.last.get(scope).map_or(0, |(_, at)| *at);
        if marks.last.len() <= reach.repos.len() + reach.fleet.len() {
            let seen = marks.last.iter().filter(|(scope, _)| reach.sees(scope));
            return seen.map(|(_, (_, at))| *at).max().unwrap_or(0);
        }
        let repos = reach.repos.iter().map(|id| of(&Scope::Repo(*id)));
        let fleet = reach.fleet.iter().map(|id| of(&Scope::Worker(*id)));
        let load = if reach.operator { of(&Scope::Load) } else { 0 };
        repos.chain(fleet).chain([load]).max().unwrap_or(0)
    }
}

const ROUNDS: u8 = 4;

/// Tells one [`Reach`] from another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Print(u64);

/// What one principal may read, as far as changes are told by it.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct Reach {
    repos: Vec<[u8; 16]>,
    /// The pools whose workers the principal sees, and those workers.
    fleet: Vec<[u8; 16]>,
    operator: bool,
}

const REPOS_SQL: &str = repo_query!("r.id", "ORDER BY r.id");

/// ?1 the user, ?2 and ?3 what narrows the principal, ?4 a platform administrator.
const FLEET_SQL: &str = "WITH home(id) AS MATERIALIZED (
        SELECT t.id FROM memberships m
        JOIN users u ON u.id = m.user_id AND u.active = 1
        JOIN tenants t ON t.id = m.tenant_id AND t.active = 1
        WHERE m.user_id = ?1 AND (u.kind = 0 OR u.service_tenant_id = t.id)
          AND (?2 IS NULL OR t.id = ?2)
          AND (?3 IS NULL OR EXISTS(SELECT 1 FROM repos r WHERE r.id = ?3 AND r.tenant_id = t.id))
     ), reach(id) AS MATERIALIZED (
        SELECT p.id FROM home h CROSS JOIN pools p ON p.kind = 0 AND p.owner_tenant_id = h.id
        UNION SELECT g.pool_id FROM home h CROSS JOIN pool_grants g ON g.tenant_id = h.id
        UNION SELECT id FROM pools WHERE ?4
     )
     SELECT id FROM reach
     UNION ALL
     SELECT w.id FROM reach r CROSS JOIN workers w ON w.pool_id = r.id WHERE w.revoked_ms IS NULL
     ORDER BY 1";

impl Reach {
    pub fn of(conn: &Connection, principal: Principal) -> Result<Reach> {
        let operator = is_platform_admin(conn, principal)?;
        let within = principal.tenant.as_ref().map(TenantId::as_bytes);
        let only = principal.repo.as_ref().map(RepoId::as_bytes);
        let user = principal.user.as_bytes();
        let mut repos = Vec::new();
        if repo_scope(principal, Permissions::READ).is_ok() {
            let mut stmt = conn.prepare_cached(REPOS_SQL)?;
            let read = Permissions::READ.bits();
            for id in stmt.query_map(params![user, read, within, only], |r| r.get(0))? {
                repos.push(id?);
            }
        }
        let mut stmt = conn.prepare_cached(FLEET_SQL)?;
        let fleet = stmt
            .query_map(params![user, within, only, operator], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Reach {
            repos,
            fleet,
            operator,
        })
    }

    pub fn sees(&self, scope: &Scope) -> bool {
        match scope {
            Scope::Repo(id) => self.repos.binary_search(id).is_ok(),
            Scope::Worker(id) => self.fleet.binary_search(id).is_ok(),
            Scope::Load => self.operator,
            Scope::Access => false,
        }
    }

    /// The kinds of change it is for a reader to have this reach instead of `before`.
    pub fn since(&self, before: &Reach) -> u8 {
        if self.repos != before.repos {
            ALL
        } else if self.fleet != before.fleet || self.operator != before.operator {
            WORKERS | QUEUE
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests;
