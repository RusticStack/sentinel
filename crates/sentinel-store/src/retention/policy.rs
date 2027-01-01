use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{RepoId, TenantId, UnixMillis};

use super::{DAY_MS, Deployment, REAPPLY_BATCH, Reapply, default_quota, reapply_step, thresholds};
use crate::{
    Error, Result,
    auth::Authority,
    shorter::{self, Shorten},
};

pub const MIN_RETENTION_MS: i64 = 3_600_000;
pub const MAX_RETENTION_MS: i64 = 366 * DAY_MS;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    pub quota_bytes: Option<u64>,
    pub log_retention_ms: Option<i64>,
    pub artifact_retention_ms: Option<i64>,
    /// The tenant's thresholds; a repository row never carries them, because a threshold is the tenant's.
    pub soft_percent: Option<u8>,
    pub hard_percent: Option<u8>,
}

impl Policy {
    fn is_empty(&self) -> bool {
        *self == Policy::default()
    }
    /// Whether a quota of 0 may be written on this row: an explicit unlimited is a tenant's, and only a
    /// platform administrator reaches a tenant row, so it is refused on a repository's, which a tenant
    /// administrator sets and which narrows its tenant's quota rather than lifting it.
    fn validate(&self, unlimited: bool) -> Result<()> {
        match self.quota_bytes {
            Some(0) if !unlimited => return Err(Error::InvalidInput("quota")),
            Some(q) if q > i64::MAX as u64 => return Err(Error::InvalidInput("quota")),
            _ => {}
        }
        let percent = |p: Option<u8>| p.is_none_or(|v| (1..=100).contains(&v));
        if !percent(self.soft_percent) || !percent(self.hard_percent) {
            return Err(Error::InvalidInput("threshold"));
        }
        if matches!((self.soft_percent, self.hard_percent), (Some(soft), Some(hard)) if hard < soft)
        {
            return Err(Error::InvalidInput("threshold"));
        }
        for ms in [self.log_retention_ms, self.artifact_retention_ms]
            .into_iter()
            .flatten()
        {
            if !(MIN_RETENTION_MS..=MAX_RETENTION_MS).contains(&ms) {
                return Err(Error::InvalidInput("retention"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Effective {
    pub tenant_quota_bytes: u64,
    pub repo_quota_bytes: u64,
    pub log_retention_ms: i64,
    pub artifact_retention_ms: i64,
    pub soft_percent: u8,
    pub hard_percent: u8,
}

fn blob_repo(repo: Option<RepoId>) -> Vec<u8> {
    repo.map_or_default(|r| r.as_bytes().to_vec())
}

pub fn policy(conn: &Connection, tenant: TenantId, repo: Option<RepoId>) -> Result<Policy> {
    Ok(conn
        .prepare_cached(
            "SELECT quota_bytes, log_retention_ms, artifact_retention_ms, soft_percent, hard_percent
             FROM storage_policies WHERE tenant_id = ?1 AND repo_id = ?2",
        )?
        .query_row(
            params![tenant.as_bytes().as_slice(), blob_repo(repo)],
            |r| {
                Ok(Policy {
                    quota_bytes: r.get::<_, Option<i64>>(0)?.map(|q| q as u64),
                    log_retention_ms: r.get(1)?,
                    artifact_retention_ms: r.get(2)?,
                    soft_percent: r.get::<_, Option<i64>>(3)?.map(|p| p as u8),
                    hard_percent: r.get::<_, Option<i64>>(4)?.map(|p| p as u8),
                })
            },
        )
        .optional()?
        .unwrap_or_default())
}

/// A tenant's own policy row and whether its namespace is personal, in one keyed statement: the default a
/// tenant that states no quota inherits is the personal one or the deployment's per-tenant one.
fn tenant_policy(conn: &Connection, tenant: TenantId) -> Result<(Policy, bool)> {
    Ok(conn
        .prepare_cached(
            "SELECT p.quota_bytes, p.log_retention_ms, p.artifact_retention_ms, p.soft_percent,
                    p.hard_percent, t.kind = 1
             FROM (SELECT ?1 AS id) one
             LEFT JOIN tenants t ON t.id = one.id
             LEFT JOIN storage_policies p ON p.tenant_id = one.id AND p.repo_id = X''",
        )?
        .query_row([tenant.as_bytes().as_slice()], |r| {
            Ok((
                Policy {
                    quota_bytes: r.get::<_, Option<i64>>(0)?.map(|q| q as u64),
                    log_retention_ms: r.get(1)?,
                    artifact_retention_ms: r.get(2)?,
                    soft_percent: r.get::<_, Option<i64>>(3)?.map(|p| p as u8),
                    hard_percent: r.get::<_, Option<i64>>(4)?.map(|p| p as u8),
                },
                r.get::<_, Option<bool>>(5)?.unwrap_or(false),
            ))
        })?)
}

pub fn effective(
    conn: &Connection,
    d: &Deployment,
    tenant: TenantId,
    repo: Option<RepoId>,
) -> Result<Effective> {
    let (own, personal) = tenant_policy(conn, tenant)?;
    let tenant_logs = own.log_retention_ms.unwrap_or(d.log_retention_ms);
    let tenant_artifacts = own.artifact_retention_ms.unwrap_or(d.artifact_retention_ms);
    let (soft_percent, hard_percent) = thresholds(d, own.soft_percent, own.hard_percent);
    let mut out = Effective {
        tenant_quota_bytes: own
            .quota_bytes
            .unwrap_or_else(|| default_quota(d, personal)),
        repo_quota_bytes: 0,
        log_retention_ms: tenant_logs,
        artifact_retention_ms: tenant_artifacts,
        soft_percent,
        hard_percent,
    };
    if repo.is_some() {
        let narrow = policy(conn, tenant, repo)?;
        out.repo_quota_bytes = narrow.quota_bytes.unwrap_or(0);
        out.log_retention_ms = narrow
            .log_retention_ms
            .map_or(tenant_logs, |ms| ms.min(tenant_logs));
        out.artifact_retention_ms = narrow
            .artifact_retention_ms
            .map_or(tenant_artifacts, |ms| ms.min(tenant_artifacts));
    }
    Ok(out)
}

/// How long logs and artifacts are kept with `policy` for this organization or repository.
pub(crate) fn times(
    conn: &Connection,
    d: &Deployment,
    tenant: TenantId,
    repo: Option<RepoId>,
    policy: &Policy,
) -> Result<(i64, i64)> {
    let (logs, artifacts) = (policy.log_retention_ms, policy.artifact_retention_ms);
    if repo.is_none() {
        return Ok((
            logs.unwrap_or(d.log_retention_ms),
            artifacts.unwrap_or(d.artifact_retention_ms),
        ));
    }
    let above = effective(conn, d, tenant, None)?;
    let narrowed = |own: Option<i64>, above: i64| own.map_or(above, |own| own.min(above));
    Ok((
        narrowed(logs, above.log_retention_ms),
        narrowed(artifacts, above.artifact_retention_ms),
    ))
}

/// Replaces a policy at once, also where that shortens a time.
pub fn set(
    tx: &Transaction<'_>,
    authority: &Authority,
    d: &Deployment,
    tenant: TenantId,
    repo: Option<RepoId>,
    policy: Policy,
    now: UnixMillis,
) -> Result<Reapply> {
    set_with(tx, authority, d, (tenant, repo), policy, Shorten::Now, now)
}

pub fn set_with(
    tx: &Transaction<'_>,
    authority: &Authority,
    d: &Deployment,
    (tenant, repo): (TenantId, Option<RepoId>),
    policy: Policy,
    how: Shorten,
    now: UnixMillis,
) -> Result<Reapply> {
    // Who may write first, then what: a tenant administrator who states unlimited on a repository row is
    // refused as unauthorized (a tenant row is refused for them too), and the value is judged for the
    // writer who is allowed to state it.
    match (repo, authority) {
        (None, _) => authority.require_platform(tx)?,
        (Some(_), Authority::HostLocal) => {}
        (
            Some(_),
            Authority::Credential { principal, .. } | Authority::Session { principal, .. },
        ) => crate::auth::require_tenant_admin(tx, *principal, tenant)?,
    }
    policy.validate(repo.is_none())?;
    let tenant_known: bool = tx
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM tenants WHERE id = ?1)")?
        .query_row([tenant.as_bytes().as_slice()], |r| r.get(0))?;
    if !tenant_known {
        return Err(Error::NotFound);
    }
    if let Some(repo) = repo {
        let owned: bool = tx
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM repos WHERE id = ?1 AND tenant_id = ?2)")?
            .query_row(
                params![repo.as_bytes().as_slice(), tenant.as_bytes().as_slice()],
                |r| r.get(0),
            )?;
        if !owned {
            return Err(Error::NotFound);
        }
        let limit = effective(tx, d, tenant, None)?;
        if policy
            .log_retention_ms
            .is_some_and(|ms| ms > limit.log_retention_ms)
            || policy
                .artifact_retention_ms
                .is_some_and(|ms| ms > limit.artifact_retention_ms)
        {
            return Err(Error::InvalidInput("retention above the tenant's"));
        }
        if limit.tenant_quota_bytes > 0
            && policy
                .quota_bytes
                .is_some_and(|q| q > limit.tenant_quota_bytes)
        {
            return Err(Error::InvalidInput("quota above the tenant's"));
        }
        if policy.soft_percent.is_some() || policy.hard_percent.is_some() {
            return Err(Error::InvalidInput("a threshold is the tenant's"));
        }
    } else if policy.soft_percent.is_some_and(|p| p > d.soft_percent)
        || policy.hard_percent.is_some_and(|p| p > d.hard_percent)
    {
        return Err(Error::InvalidInput("threshold above the deployment's"));
    }
    let policy = shorter::split(tx, authority, d, (tenant, repo), policy, how, now)?;
    write_policy(tx, tenant, repo, &policy, now)?;
    reapply_step(tx, d, tenant, repo, Reapply::default(), REAPPLY_BATCH)
}

pub(crate) fn write_policy(
    tx: &Transaction<'_>,
    tenant: TenantId,
    repo: Option<RepoId>,
    policy: &Policy,
    now: UnixMillis,
) -> Result<()> {
    if policy.is_empty() {
        tx.prepare_cached("DELETE FROM storage_policies WHERE tenant_id = ?1 AND repo_id = ?2")?
            .execute(params![tenant.as_bytes().as_slice(), blob_repo(repo)])?;
    } else {
        tx.prepare_cached(
            "INSERT INTO storage_policies(tenant_id, repo_id, quota_bytes, log_retention_ms,
                 artifact_retention_ms, soft_percent, hard_percent, updated_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(tenant_id, repo_id) DO UPDATE SET
                 quota_bytes = excluded.quota_bytes,
                 log_retention_ms = excluded.log_retention_ms,
                 artifact_retention_ms = excluded.artifact_retention_ms,
                 soft_percent = excluded.soft_percent,
                 hard_percent = excluded.hard_percent,
                 updated_ms = excluded.updated_ms",
        )?
        .execute(params![
            tenant.as_bytes().as_slice(),
            blob_repo(repo),
            policy.quota_bytes.map(|q| q as i64),
            policy.log_retention_ms,
            policy.artifact_retention_ms,
            policy.soft_percent.map(i64::from),
            policy.hard_percent.map(i64::from),
            now.0,
        ])?;
    }
    Ok(())
}
