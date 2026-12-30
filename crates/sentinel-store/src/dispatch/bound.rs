//! What the jobs and GitHub runners of one repository may hold together of a worker, so that whoever comes next finds a
//! place.
//!
//! It holds while nobody waits, too: who comes in a minute is not known, and a running job is not stopped for them. A job
//! that is larger than the bound runs when its repository holds nothing on the machine.

use rusqlite::{Connection, params};
use sentinel_core::{TenantId, UnixMillis, WorkerId};

use super::{
    capacity::{Capacity, WorkerFacts, held_by_tenant, worker_facts},
    placing::{OlderJobs, Runner},
};
use crate::Result;

/// How long after its last run a repository counts as one that needs a place. Where there is no other, the bound would
/// only leave machines idle.
const LATELY_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// More than any machine has, and far from an overflow.
pub(super) const ANYTHING: Capacity = Capacity {
    cpu_millis: i64::MAX / 4,
    memory_bytes: i64::MAX / 4,
    disk_bytes: i64::MAX / 4,
};

/// What a repository, or an organization, may hold of a worker and holds. Disk has no bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Scope {
    pub(super) bound: Capacity,
    pub(super) held: Capacity,
}

impl Scope {
    const FREE: Scope = Scope {
        bound: ANYTHING,
        held: Capacity {
            cpu_millis: 0,
            memory_bytes: 0,
            disk_bytes: 0,
        },
    };

    fn new(size: Capacity, percent: i64, held: Capacity) -> Scope {
        if percent >= 100 {
            return Scope::FREE;
        }
        Scope {
            bound: Capacity {
                cpu_millis: size.cpu_millis.saturating_mul(percent) / 100,
                memory_bytes: (size.memory_bytes / 100).saturating_mul(percent),
                disk_bytes: ANYTHING.disk_bytes,
            },
            held: Capacity {
                disk_bytes: 0,
                ..held
            },
        }
    }

    /// What is left of the bound.
    pub(super) fn left(&self) -> Capacity {
        self.bound.without(self.held)
    }

    /// What one more job may ask for.
    pub(super) fn room(&self) -> Capacity {
        if self.held == Capacity::default() {
            ANYTHING
        } else {
            self.left()
        }
    }

    pub(super) fn admits(&self, need: Capacity) -> bool {
        need.within(Some(self.room())) == need
    }
}

/// The bounds of a worker, or of an organization's share of it.
pub(super) struct Bounds<'a> {
    pub(super) worker: WorkerId,
    pub(super) facts: &'a WorkerFacts,
    pub(super) size: Capacity,
    /// Nobody but the organization uses what is bounded, so its own repositories decide whether the bound is needed. In a
    /// pool others use too, a bound that comes and goes would tell of them.
    own: bool,
    organizations: Vec<(TenantId, Scope)>,
    pub(super) now: UnixMillis,
}

pub(super) const HELD_BY_REPO_SQL: &str = "WITH machine(id) AS (
         SELECT h.id FROM workers me JOIN workers h
              ON ((me.host_id IS NOT NULL AND h.host_id = me.host_id)
                  OR (me.host_id IS NULL AND h.id = me.id))
         WHERE me.id = ?1)
     SELECT (SELECT hold_percent FROM repos WHERE id = ?3),
            COALESCE(SUM(cpu), 0), COALESCE(SUM(memory), 0) FROM (
         SELECT a.cpu_millis AS cpu, a.memory_bytes AS memory
         FROM machine m CROSS JOIN attempts a INDEXED BY attempts_held_by_repo
              ON a.tenant_id = ?2 AND a.repo_id = ?3 AND a.worker_id = m.id AND a.released_ms IS NULL
         UNION ALL
         SELECT r.cpu_millis, r.memory_bytes
         FROM machine m CROSS JOIN runner_leases r INDEXED BY runner_leases_held
              ON r.worker_id = m.id AND r.released_ms IS NULL
         WHERE r.tenant_id = ?2 AND r.repo_id = ?3)";

/// GitHub numbers its jobs in the order it makes them, so a repository's last is its newest.
pub(super) const OTHERS_LATELY_SQL: &str = "SELECT EXISTS(
         SELECT 1 FROM repos r WHERE r.tenant_id = ?1 AND r.id <> ?2 AND (EXISTS(
             SELECT 1 FROM runs x WHERE x.tenant_id = ?1 AND x.repo_id = r.id AND x.created_ms >= ?3)
           OR (SELECT q.queued_ms FROM runner_jobs q WHERE q.tenant_id = ?1 AND q.repo_id = r.id
               ORDER BY q.job_id DESC LIMIT 1) >= ?3))";

/// Whether a GitHub runner can start on a worker, or in its organization's share of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Starts,
    /// It needs more than is free, or older jobs need what is.
    NoRoom,
    /// Its repository or its organization holds too much.
    OverBound,
    /// The worker is too small for it.
    Never,
}

pub(crate) fn judge_runner(
    conn: &Connection,
    worker: WorkerId,
    share: Option<Capacity>,
    runner: &Runner,
    older: &mut OlderJobs,
    now: UnixMillis,
) -> Result<Verdict> {
    let Some((_, facts)) = worker_facts(conn, worker)? else {
        return Ok(Verdict::Never);
    };
    let size = facts.size().within(share);
    let fits = |room: Capacity| runner.need.within(Some(room)) == runner.need;
    if !fits(size) {
        return Ok(Verdict::Never);
    }
    let mut bounds = Bounds::new(worker, &facts, size, share.is_some(), now);
    let admitted = bounds
        .repository(conn, runner.tenant, runner.repo.as_bytes())?
        .admits(runner.need)
        && bounds
            .organization(conn, runner.tenant)?
            .admits(runner.need);
    Ok(if !admitted {
        Verdict::OverBound
    } else if fits(runner.free) && older.left_room_by(conn, runner, share.is_some(), &mut bounds)? {
        Verdict::Starts
    } else {
        Verdict::NoRoom
    })
}

impl<'a> Bounds<'a> {
    pub(super) fn new(
        worker: WorkerId,
        facts: &'a WorkerFacts,
        size: Capacity,
        share: bool,
        now: UnixMillis,
    ) -> Bounds<'a> {
        Bounds {
            worker,
            facts,
            size,
            own: share || !facts.pool_shared,
            organizations: Vec::new(),
            now,
        }
    }

    pub(super) fn repository(
        &self,
        conn: &Connection,
        tenant: TenantId,
        repo: &[u8; 16],
    ) -> Result<Scope> {
        let (percent, held) = conn.prepare_cached(HELD_BY_REPO_SQL)?.query_row(
            params![self.worker.as_bytes(), tenant.as_bytes(), repo],
            |r| {
                Ok((
                    r.get::<_, Option<i64>>(0)?,
                    Capacity {
                        cpu_millis: r.get(1)?,
                        memory_bytes: r.get(2)?,
                        disk_bytes: 0,
                    },
                ))
            },
        )?;
        let scope = Scope::new(self.size, percent.unwrap_or(self.facts.pool_percent), held);
        if self.own && scope != Scope::FREE {
            let others: bool = conn.prepare_cached(OTHERS_LATELY_SQL)?.query_row(
                params![
                    tenant.as_bytes(),
                    repo,
                    self.now.0.saturating_sub(LATELY_MS)
                ],
                |r| r.get(0),
            )?;
            if !others {
                return Ok(Scope::FREE);
            }
        }
        Ok(scope)
    }

    /// Where organizations share without shares, one of them with several repositories could fill the machine all the same.
    pub(super) fn organization(&mut self, conn: &Connection, tenant: TenantId) -> Result<Scope> {
        if self.own || self.facts.pool_percent >= 100 {
            return Ok(Scope::FREE);
        }
        if let Some((_, scope)) = self.organizations.iter().find(|(id, _)| *id == tenant) {
            return Ok(*scope);
        }
        let held = held_by_tenant(conn, self.worker, tenant)?;
        let scope = Scope::new(self.size, self.facts.pool_percent, held);
        self.organizations.push((tenant, scope));
        Ok(scope)
    }
}
