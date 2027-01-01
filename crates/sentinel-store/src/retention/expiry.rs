//! When logs and the rows of aborted uploads go.

use std::collections::HashMap;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{AttemptId, JobId, RepoId, RunId, TenantId, UnixMillis};

use super::{DAY_MS, Deployment, effective};
use crate::{Error, Result, cleanup};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unstamped {
    pub attempt: AttemptId,
    pub run: RunId,
    pub job: JobId,
    pub tenant: TenantId,
    pub repo: Option<RepoId>,
    pub released_ms: i64,
}

fn id<T>(
    bytes: [u8; 16],
    f: fn([u8; 16]) -> std::result::Result<T, sentinel_core::InvalidId>,
    what: &'static str,
) -> Result<T> {
    f(bytes).map_err(|_| Error::Corrupt(what))
}

fn unstamped_row(
    attempt: [u8; 16],
    run: [u8; 16],
    job: [u8; 16],
    tenant: [u8; 16],
    repo: Option<[u8; 16]>,
    released_ms: i64,
) -> Result<Unstamped> {
    Ok(Unstamped {
        attempt: id(attempt, AttemptId::from_bytes, "attempt_id")?,
        run: id(run, RunId::from_bytes, "run_id")?,
        job: id(job, JobId::from_bytes, "job_id")?,
        tenant: id(tenant, TenantId::from_bytes, "tenant_id")?,
        repo: repo
            .map(|r| id(r, RepoId::from_bytes, "repo_id"))
            .transpose()?,
        released_ms,
    })
}

pub fn unstamped(conn: &Connection, limit: u32) -> Result<Vec<Unstamped>> {
    let mut stmt = conn.prepare_cached(
        "SELECT a.id, j.run_id, a.job_id, a.tenant_id, a.repo_id, a.released_ms
         FROM attempts a INDEXED BY attempts_log_unstamped
         JOIN jobs j ON j.id = a.job_id
         WHERE a.released_ms IS NOT NULL AND a.log_expires_ms IS NULL
         ORDER BY a.released_ms LIMIT ?1",
    )?;
    let rows = stmt.query_map([i64::from(limit)], |r| {
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            r.get::<_, [u8; 16]>(1)?,
            r.get::<_, [u8; 16]>(2)?,
            r.get::<_, [u8; 16]>(3)?,
            r.get::<_, Option<[u8; 16]>>(4)?,
            r.get::<_, i64>(5)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (attempt, run, job, tenant, repo, released_ms) = row?;
        // One damaged row must not stop the rows behind it: it is counted and named, and the batch goes on.
        match unstamped_row(attempt, run, job, tenant, repo, released_ms) {
            Ok(row) => out.push(row),
            Err(Error::Corrupt(_)) => crate::skipped::note_blob("attempts", &attempt),
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

pub fn stamp(tx: &Transaction<'_>, d: &Deployment, logs: &[(Unstamped, u64)]) -> Result<u32> {
    let mut retention: HashMap<(TenantId, Option<RepoId>), i64> = HashMap::new();
    let mut stamped = 0u32;
    for (row, bytes) in logs {
        let key = (row.tenant, row.repo);
        let ms = match retention.get(&key) {
            Some(ms) => *ms,
            None => {
                let ms = effective(tx, d, row.tenant, row.repo)?.log_retention_ms;
                retention.insert(key, ms);
                ms
            }
        };
        stamped += tx
            .prepare_cached(
                "UPDATE attempts SET log_bytes = ?2, log_expires_ms = ?3
                 WHERE id = ?1 AND log_expires_ms IS NULL",
            )?
            .execute(params![
                row.attempt.as_bytes().as_slice(),
                i64::try_from(*bytes).unwrap_or(i64::MAX),
                row.released_ms.saturating_add(ms),
            ])? as u32;
    }
    Ok(stamped)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expiring {
    pub attempt: AttemptId,
    pub run: RunId,
    pub job: JobId,
}

fn expiring_row(attempt: [u8; 16], run: [u8; 16], job: [u8; 16]) -> Result<Expiring> {
    Ok(Expiring {
        attempt: id(attempt, AttemptId::from_bytes, "attempt_id")?,
        run: id(run, RunId::from_bytes, "run_id")?,
        job: id(job, JobId::from_bytes, "job_id")?,
    })
}

pub fn expiring(conn: &Connection, now: UnixMillis, limit: u32) -> Result<Vec<Expiring>> {
    let mut stmt = conn.prepare_cached(
        "SELECT a.id, j.run_id, a.job_id
         FROM attempts a INDEXED BY attempts_log_expiry
         JOIN jobs j ON j.id = a.job_id
         WHERE a.log_expires_ms IS NOT NULL AND a.log_expired_ms IS NULL
           AND a.log_expires_ms <= ?1
         ORDER BY a.log_expires_ms LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![now.0, i64::from(limit)], |r| {
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            r.get::<_, [u8; 16]>(1)?,
            r.get::<_, [u8; 16]>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (attempt, run, job) = row?;
        match expiring_row(attempt, run, job) {
            Ok(row) => out.push(row),
            Err(Error::Corrupt(_)) => crate::skipped::note_blob("attempts", &attempt),
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

pub fn expire(tx: &Transaction<'_>, logs: &[Expiring], now: UnixMillis) -> Result<Vec<Expiring>> {
    let mut out = Vec::with_capacity(logs.len());
    for log in logs {
        let changed = tx
            .prepare_cached(
                "UPDATE attempts SET log_expired_ms = ?2, log_bytes = 0
                 WHERE id = ?1 AND log_expired_ms IS NULL
                   AND log_expires_ms IS NOT NULL AND log_expires_ms <= ?2",
            )?
            .execute(params![log.attempt.as_bytes().as_slice(), now.0])?;
        if changed == 1 {
            out.push(*log);
        }
    }
    Ok(out)
}

pub fn log_gone(conn: &Connection, attempt: AttemptId) -> Result<bool> {
    let expired: Option<bool> = conn
        .prepare_cached("SELECT log_expired_ms IS NOT NULL FROM attempts WHERE id = ?1")?
        .query_row([attempt.as_bytes().as_slice()], |r| r.get(0))
        .optional()?;
    Ok(expired.unwrap_or(true))
}

/// When a log was deleted, and who asked for it; nobody when its time was over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gone {
    pub at: UnixMillis,
    pub by: Option<cleanup::By>,
}

/// Whether more of an attempt's log can still come.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogStanding {
    /// When the attempt ended, on the steady clock. Its worker may still be sending what it holds.
    pub released: Option<UnixMillis>,
    pub expired: Option<Gone>,
}

pub fn log_standing(conn: &Connection, attempt: AttemptId) -> Result<LogStanding> {
    let (released, expired, cleanup): (Option<i64>, Option<i64>, Option<[u8; 16]>) = conn
        .prepare_cached(
            "SELECT released_ms, log_expired_ms, log_cleanup FROM attempts WHERE id = ?1",
        )?
        .query_row([attempt.as_bytes().as_slice()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?
        .ok_or(Error::NotFound)?;
    let by = match cleanup {
        Some(id) => cleanup::by(conn, &id)?,
        None => None,
    };
    Ok(LogStanding {
        released: released.map(UnixMillis),
        expired: expired.map(|at| Gone {
            at: UnixMillis(at),
            by,
        }),
    })
}

pub fn log_expired(conn: &Connection, attempt: AttemptId) -> Result<Option<Gone>> {
    match log_standing(conn, attempt) {
        Ok(standing) => Ok(standing.expired),
        Err(Error::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

pub const ABORTED_UPLOAD_KEEP_MS: i64 = 7 * DAY_MS;

/// Committed sessions stay: they authorize reads of the object they produced.
pub fn purge_aborted_uploads(tx: &Transaction<'_>, now: UnixMillis, limit: u32) -> Result<u32> {
    let ids: Vec<Vec<u8>> = tx
        .prepare_cached(
            "SELECT id FROM uploads INDEXED BY uploads_aborted
             WHERE state_code = 2 AND expires_ms < ?1 LIMIT ?2",
        )?
        .query_map(
            params![now.0 - ABORTED_UPLOAD_KEEP_MS, i64::from(limit)],
            |r| r.get(0),
        )?
        .collect::<std::result::Result<_, _>>()?;
    let mut purged = 0u32;
    for id in ids {
        purged += tx
            .prepare_cached("DELETE FROM uploads WHERE id = ?1 AND state_code = 2")?
            .execute([id])? as u32;
    }
    Ok(purged)
}
