//! Why an attempt failed, in the few words a listing shows. Written once, when the attempt's log has been read, and
//! gone with the log it was taken from.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{AttemptId, JobId, RunId, TenantId};

use crate::{Error, Result};

/// The table's own bound on one failure.
pub const MAX_BODY_BYTES: usize = 16 << 10;

pub fn record(
    tx: &Transaction<'_>,
    tenant: TenantId,
    run: RunId,
    attempt: AttemptId,
    body: &str,
) -> Result<()> {
    // The log may have been removed while it was read.
    tx.prepare_cached(
        "INSERT INTO attempt_failures(run_id, attempt_id, tenant_id, body)
         SELECT ?1, id, tenant_id, ?4 FROM attempts
         WHERE id = ?2 AND tenant_id = ?3 AND log_expired_ms IS NULL
         ON CONFLICT DO NOTHING",
    )?
    .execute(params![
        run.as_bytes(),
        attempt.as_bytes(),
        tenant.as_bytes(),
        body
    ])?;
    Ok(())
}

/// What [`record`] wrote of one attempt.
pub fn of_attempt(
    conn: &Connection,
    tenant: TenantId,
    run: RunId,
    attempt: AttemptId,
) -> Result<Option<String>> {
    Ok(conn
        .prepare_cached(OF_ATTEMPT_SQL)?
        .query_row(
            params![run.as_bytes(), attempt.as_bytes(), tenant.as_bytes()],
            |r| r.get(0),
        )
        .optional()?)
}

pub(crate) const OF_ATTEMPT_SQL: &str = "SELECT body FROM attempt_failures
    WHERE run_id = ?1 AND attempt_id = ?2 AND tenant_id = ?3";

/// A failed job of a run, with what is known of its newest attempt's failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailedJob {
    pub job: JobId,
    pub name: String,
    pub body: Option<String>,
    /// The pipeline allows this failure, so it is not why a run failed.
    pub allowed: bool,
}

pub const OF_RUN_SQL: &str = "SELECT j.id, j.name, f.body, j.state_code = 18
    FROM jobs j
    LEFT JOIN attempts a ON a.job_id = j.id AND a.fence = j.fence
    LEFT JOIN attempt_failures f ON f.run_id = j.run_id AND f.attempt_id = a.id
    WHERE j.run_id = ?1 AND j.tenant_id = ?2 AND j.state_code IN (18, 20, 21, 22)
    ORDER BY j.state_code = 18, j.spec_index";

/// The failed jobs of one run in the order of its pipeline, those that were allowed to fail last, by the run's own key.
pub fn of_run(conn: &Connection, tenant: TenantId, run: RunId) -> Result<Vec<FailedJob>> {
    let mut stmt = conn.prepare_cached(OF_RUN_SQL)?;
    let rows = stmt.query_map(params![run.as_bytes(), tenant.as_bytes()], |r| {
        Ok((r.get::<_, [u8; 16]>(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
    })?;
    rows.map(|row| {
        let (job, name, body, allowed) = row?;
        Ok(FailedJob {
            job: JobId::from_bytes(job).map_err(|_| Error::Corrupt("job_id"))?,
            name,
            body,
            allowed,
        })
    })
    .collect()
}
