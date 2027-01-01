//! Logs are never refused for quota, since refusing one would hide a failure.
//! Expiry deletes a log's files only after its row commits, so a crash leaves files the directory sweep reclaims.

mod classes;
mod expiry;
mod pins;
mod policy;
mod quota;
mod reapply;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::UnixMillis;

use crate::{Error, Result};

pub use classes::{
    CLASS_NAME_MAX, CLASS_WEIGHT_MAX, Class, Classes, artifact_classes, classes, install_classes,
    unknown_class,
};
pub use expiry::{
    ABORTED_UPLOAD_KEEP_MS, Expiring, Gone, LogStanding, Unstamped, expire, expiring, log_expired,
    log_gone, log_standing, purge_aborted_uploads, stamp, unstamped,
};
pub use pins::{pin, unpin};
pub use policy::{
    Effective, MAX_RETENTION_MS, MIN_RETENTION_MS, Policy, effective, policy, set, set_with,
};
pub(crate) use policy::{times, write_policy};
pub(crate) use quota::thresholds;
pub use quota::{
    DEFAULT_HARD_PERCENT, DEFAULT_PERSONAL_QUOTA_BYTES, DEFAULT_SOFT_PERCENT,
    DEFAULT_TENANT_QUOTA_BYTES, MIN_PERSONAL_QUOTA_BYTES, MIN_TENANT_QUOTA_BYTES, RepoStorage,
    RepoUsage, Standing, State, Usage, check_repo, check_run_repo, check_tenant, default_quota,
    deployment_usage, limit_bytes, repo_ids, repo_usage, repos, sized_quota, standing, state,
    states, tenant_usage,
};
pub(crate) use reapply::reapply_all;
pub use reapply::{
    ClassReapply, REAPPLY_BATCH, Reapply, class_reapply_sql, class_reapply_step,
    finish_class_reapply, finish_reapply, reapply_sql, reapply_step,
};

const DAY_MS: i64 = 24 * 3_600_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deployment {
    pub quota_bytes: u64,
    /// The default an organization's tenant inherits when it states no quota of its own; 0 is an explicit
    /// unlimited, which only a platform administrator can state.
    pub tenant_quota_bytes: u64,
    /// The same for a personal namespace, whose owner is one person and whose evidence is one person's.
    pub personal_quota_bytes: u64,
    pub log_retention_ms: i64,
    pub artifact_retention_ms: i64,
    pub run_artifact_bytes: u64,
    pub soft_percent: u8,
    pub hard_percent: u8,
}

impl Default for Deployment {
    fn default() -> Self {
        Deployment {
            quota_bytes: 0,
            tenant_quota_bytes: DEFAULT_TENANT_QUOTA_BYTES,
            personal_quota_bytes: DEFAULT_PERSONAL_QUOTA_BYTES,
            log_retention_ms: 14 * DAY_MS,
            artifact_retention_ms: 90 * DAY_MS,
            run_artifact_bytes: sentinel_protocol::limits::MAX_RUN_ARTIFACT_BYTES,
            soft_percent: DEFAULT_SOFT_PERCENT,
            hard_percent: DEFAULT_HARD_PERCENT,
        }
    }
}

pub fn install(tx: &Transaction<'_>, d: &Deployment) -> Result<()> {
    let fits = |v: u64| i64::try_from(v).map_err(|_| Error::InvalidInput("storage limit"));
    if d.log_retention_ms <= 0 || d.artifact_retention_ms <= 0 || d.run_artifact_bytes == 0 {
        return Err(Error::InvalidInput("storage limit"));
    }
    tx.prepare_cached(
        "INSERT INTO storage_defaults(id, quota_bytes, tenant_quota_bytes, personal_quota_bytes,
             log_retention_ms, artifact_retention_ms, run_artifact_bytes, soft_percent, hard_percent,
             installed_ms)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(id) DO UPDATE SET quota_bytes = excluded.quota_bytes,
             tenant_quota_bytes = excluded.tenant_quota_bytes,
             personal_quota_bytes = excluded.personal_quota_bytes,
             log_retention_ms = excluded.log_retention_ms,
             artifact_retention_ms = excluded.artifact_retention_ms,
             run_artifact_bytes = excluded.run_artifact_bytes,
             soft_percent = excluded.soft_percent,
             hard_percent = excluded.hard_percent,
             installed_ms = excluded.installed_ms",
    )?
    .execute(params![
        fits(d.quota_bytes)?,
        fits(d.tenant_quota_bytes)?,
        fits(d.personal_quota_bytes)?,
        d.log_retention_ms,
        d.artifact_retention_ms,
        fits(d.run_artifact_bytes)?,
        i64::from(d.soft_percent),
        i64::from(d.hard_percent),
        UnixMillis::now().0,
    ])?;
    Ok(())
}

pub fn installed(conn: &Connection) -> Result<Deployment> {
    Ok(conn
        .prepare_cached(
            "SELECT quota_bytes, tenant_quota_bytes, personal_quota_bytes, log_retention_ms,
                    artifact_retention_ms, run_artifact_bytes, soft_percent, hard_percent
             FROM storage_defaults WHERE id = 1",
        )?
        .query_row([], |r| {
            Ok(Deployment {
                quota_bytes: r.get::<_, i64>(0)?.max(0) as u64,
                tenant_quota_bytes: r.get::<_, i64>(1)?.max(0) as u64,
                personal_quota_bytes: r.get::<_, i64>(2)?.max(0) as u64,
                log_retention_ms: r.get(3)?,
                artifact_retention_ms: r.get(4)?,
                run_artifact_bytes: r.get::<_, i64>(5)?.max(1) as u64,
                soft_percent: r.get::<_, i64>(6)?.clamp(1, 100) as u8,
                hard_percent: r.get::<_, i64>(7)?.clamp(1, 100) as u8,
            })
        })
        .optional()?
        .unwrap_or_default())
}
