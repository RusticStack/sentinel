//! Which images a worker should fetch before a job asks for them.

use std::collections::HashMap;

use rusqlite::{Connection, params};
use sentinel_core::{PoolId, TenantId, WorkerId};

use super::{
    capacity::{
        IMAGE_KEY_BYTES, WorkerFacts, caches_image, held_by_worker, image_key, labels_subset,
        worker_facts,
    },
    placing::any_ready,
};
use crate::{Error, Result};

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

pub(super) const PREFETCH_HEAD_SQL: &str =
    "SELECT j.tenant_id, j.image_name, j.image_digest, j.arch,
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
