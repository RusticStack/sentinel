//! Waiting for a worker that has the image.

use rusqlite::Connection;
use sentinel_core::{TenantId, UnixMillis, WorkerId};

use crate::{
    Error, Result,
    dispatch::capacity::{
        Abilities, Pick, WorkerFacts, caches_image, image_key, labels_subset, largest_job,
        worker_runtime,
    },
};

/// The longest a job waits for a worker that already has its image, so a warm cache never strands work.
pub const LOCALITY_WAIT_MS: i64 = 30_000;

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
pub(in crate::dispatch) struct LocalityCache {
    any_images: Option<bool>,
    views: Vec<(TenantId, Vec<LocalityWorker>)>,
}

impl LocalityCache {
    pub(in crate::dispatch) fn holds(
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
