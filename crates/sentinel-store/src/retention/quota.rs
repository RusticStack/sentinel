use rusqlite::{Connection, OptionalExtension, params};
use sentinel_core::{RepoId, RunId, TenantId};

use super::{Deployment, Policy, effective};
use crate::{Error, Result};

/// Below this share of its quota a tenant is warned and nothing is refused; at the hard one the caches go first
/// and an artifact that would pass it is refused. Both are percentages of the effective quota, so one policy
/// serves every quota size.
pub const DEFAULT_SOFT_PERCENT: u8 = 80;
pub const DEFAULT_HARD_PERCENT: u8 = 100;

/// The bounds of [`sized_quota`]: a small disk still gets a workable limit, and a large one still bounds a single
/// tenant.
pub const DEFAULT_TENANT_QUOTA_BYTES: u64 = 50 << 30;
pub const MIN_TENANT_QUOTA_BYTES: u64 = 8 << 30;
pub const DEFAULT_PERSONAL_QUOTA_BYTES: u64 = 10 << 30;
pub const MIN_PERSONAL_QUOTA_BYTES: u64 = 2 << 30;

/// The quotas a data file system of `total` bytes gives a tenant and a personal namespace that state none. One
/// function so the controller, the upgrade preflight and the tests agree on the arithmetic the page states.
pub const fn sized_quota(total: u64) -> (u64, u64) {
    let tenant = total / 20;
    let tenant = if tenant < MIN_TENANT_QUOTA_BYTES {
        MIN_TENANT_QUOTA_BYTES
    } else if tenant > DEFAULT_TENANT_QUOTA_BYTES {
        DEFAULT_TENANT_QUOTA_BYTES
    } else {
        tenant
    };
    let personal = total / 100;
    let personal = if personal < MIN_PERSONAL_QUOTA_BYTES {
        MIN_PERSONAL_QUOTA_BYTES
    } else if personal > DEFAULT_PERSONAL_QUOTA_BYTES {
        DEFAULT_PERSONAL_QUOTA_BYTES
    } else {
        personal
    };
    (tenant, personal)
}

/// The deployment's default quota for one tenant, by what kind of namespace it is: a personal namespace
/// answers to `personal_quota_bytes`, every other to `tenant_quota_bytes`. A tenant's own quota wins over
/// either, and a repository's narrows it.
pub const fn default_quota(d: &Deployment, personal: bool) -> u64 {
    if personal {
        d.personal_quota_bytes
    } else {
        d.tenant_quota_bytes
    }
}

/// A tenant's position against its own thresholds. `Soft` refuses nothing: it is what the API and the
/// `sentinel_storage_tenants` metric report so an operator sees a tenant filling up before it is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Ok,
    Soft,
    Hard,
}

impl State {
    pub const fn as_str(self) -> &'static str {
        match self {
            State::Ok => "ok",
            State::Soft => "soft",
            State::Hard => "hard",
        }
    }
}

/// The first byte count at or above which `percent` of `quota` is reached, rounded up so that the number a
/// report shows and the comparison `check_tenant` makes are the same boundary. An unlimited tenant (quota 0)
/// has no threshold and answers 0.
pub fn limit_bytes(quota: u64, percent: u8) -> u64 {
    if quota == 0 {
        return 0;
    }
    let scaled = u128::from(quota) * u128::from(percent);
    u64::try_from(scaled.div_ceil(100)).unwrap_or(u64::MAX)
}

pub fn state(used: u64, quota: u64, soft_percent: u8, hard_percent: u8) -> State {
    if quota == 0 {
        return State::Ok;
    }
    if used >= limit_bytes(quota, hard_percent) {
        State::Hard
    } else if used >= limit_bytes(quota, soft_percent) {
        State::Soft
    } else {
        State::Ok
    }
}

/// A tenant's own thresholds narrowed to the deployment's, soft never above hard: a tenant may tighten what
/// the deployment allows and never widen it, and lowering a deployment threshold tightens every tenant with it.
pub(crate) const fn thresholds(d: &Deployment, soft: Option<u8>, hard: Option<u8>) -> (u8, u8) {
    let hard = match hard {
        Some(own) if own < d.hard_percent => own,
        _ => d.hard_percent,
    };
    let soft = match soft {
        Some(own) if own < d.soft_percent => own,
        _ => d.soft_percent,
    };
    (if soft < hard { soft } else { hard }, hard)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub object_bytes: u64,
    pub log_bytes: u64,
}

impl Usage {
    /// What the controller stores for the tenant: its objects and its logs.
    pub fn total(&self) -> u64 {
        self.object_bytes.saturating_add(self.log_bytes)
    }
}

pub fn tenant_usage(conn: &Connection, tenant: TenantId) -> Result<Usage> {
    Ok(conn
        .prepare_cached("SELECT bytes, log_bytes FROM tenant_usage WHERE tenant_id = ?1")?
        .query_row([tenant.as_bytes().as_slice()], |r| {
            Ok(Usage {
                object_bytes: r.get::<_, i64>(0)?.max(0) as u64,
                log_bytes: r.get::<_, i64>(1)?.max(0) as u64,
            })
        })
        .optional()?
        .unwrap_or_default())
}

pub fn deployment_usage(conn: &Connection) -> Result<u64> {
    let total: i64 = conn
        .prepare_cached("SELECT COALESCE(SUM(bytes + log_bytes), 0) FROM tenant_usage")?
        .query_row([], |r| r.get(0))?;
    Ok(total.max(0) as u64)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RepoUsage {
    pub artifact_bytes: u64,
    pub log_bytes: u64,
}

impl RepoUsage {
    pub fn total(&self) -> u64 {
        self.artifact_bytes.saturating_add(self.log_bytes)
    }
}

pub fn repo_usage(conn: &Connection, tenant: TenantId, repo: RepoId) -> Result<RepoUsage> {
    Ok(conn
        .prepare_cached(
            "SELECT artifact_bytes, log_bytes FROM repo_usage
             WHERE tenant_id = ?1 AND repo_id = ?2",
        )?
        .query_row(
            params![tenant.as_bytes().as_slice(), repo.as_bytes().as_slice()],
            |r| {
                Ok(RepoUsage {
                    artifact_bytes: r.get::<_, i64>(0)?.max(0) as u64,
                    log_bytes: r.get::<_, i64>(1)?.max(0) as u64,
                })
            },
        )
        .optional()?
        .unwrap_or_default())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoStorage {
    pub repo: RepoId,
    pub name: String,
    pub usage: RepoUsage,
    pub policy: Policy,
}

/// The tenant's repository ids alone, for a pass that acts on the tenant's share of a shared store (the
/// remote cache's eviction at the hard threshold).
pub fn repo_ids(conn: &Connection, tenant: TenantId) -> Result<Vec<RepoId>> {
    let mut stmt = conn.prepare_cached("SELECT id FROM repos WHERE tenant_id = ?1")?;
    let rows = stmt.query_map([tenant.as_bytes().as_slice()], |r| r.get::<_, [u8; 16]>(0))?;
    rows.map(|row| RepoId::from_bytes(row?).map_err(|_| Error::Corrupt("repo_id")))
        .collect()
}

pub fn repos(conn: &Connection, tenant: TenantId) -> Result<Vec<RepoStorage>> {
    let mut stmt = conn.prepare_cached(
        "SELECT r.id, r.name, COALESCE(u.artifact_bytes, 0), COALESCE(u.log_bytes, 0),
                p.quota_bytes, p.log_retention_ms, p.artifact_retention_ms, p.soft_percent,
                p.hard_percent
         FROM repos r
         LEFT JOIN repo_usage u ON u.tenant_id = r.tenant_id AND u.repo_id = r.id
         LEFT JOIN storage_policies p ON p.tenant_id = r.tenant_id AND p.repo_id = r.id
         WHERE r.tenant_id = ?1 ORDER BY r.name",
    )?;
    let rows = stmt.query_map([tenant.as_bytes().as_slice()], |r| {
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<i64>>(5)?,
            r.get::<_, Option<i64>>(6)?,
            r.get::<_, Option<i64>>(7)?,
            r.get::<_, Option<i64>>(8)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (id, name, artifacts, logs, quota, log_ms, art_ms, soft, hard) = row?;
        out.push(RepoStorage {
            repo: RepoId::from_bytes(id).map_err(|_| Error::Corrupt("repo_id"))?,
            name,
            usage: RepoUsage {
                artifact_bytes: artifacts.max(0) as u64,
                log_bytes: logs.max(0) as u64,
            },
            policy: Policy {
                quota_bytes: quota.map(|q| q as u64),
                log_retention_ms: log_ms,
                artifact_retention_ms: art_ms,
                soft_percent: soft.map(|p| p as u8),
                hard_percent: hard.map(|p| p as u8),
            },
        });
    }
    Ok(out)
}

pub fn check_tenant(
    conn: &Connection,
    d: &Deployment,
    tenant: TenantId,
    owed: u64,
    extra: u64,
) -> Result<()> {
    let e = effective(conn, d, tenant, None)?;
    let limit = limit_bytes(e.tenant_quota_bytes, e.hard_percent);
    if limit > 0 && owed.saturating_add(extra) > limit {
        return Err(Error::QuotaExceeded);
    }
    if d.quota_bytes > 0 && deployment_usage(conn)?.saturating_add(extra) > d.quota_bytes {
        return Err(Error::QuotaExceeded);
    }
    Ok(())
}

/// A tenant's counted bytes against its own thresholds, in one keyed read: what a refusal names and what the
/// storage page and the metric report. The bytes counted are the quota's (`artifacts + uploads + logs`), the same
/// numbers `check_tenant` enforces, so a report and a refusal can never disagree about where the line is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Standing {
    pub used: u64,
    pub quota_bytes: u64,
    pub soft_bytes: u64,
    pub hard_bytes: u64,
    pub soft_percent: u8,
    pub hard_percent: u8,
    pub state: State,
}

const STANDING: &str = "SELECT COALESCE(u.bytes, 0) + COALESCE(u.log_bytes, 0),
        p.quota_bytes, p.soft_percent, p.hard_percent, t.kind = 1
    FROM (SELECT ?1 AS id) one
    LEFT JOIN tenants t ON t.id = one.id
    LEFT JOIN tenant_usage u ON u.tenant_id = one.id
    LEFT JOIN storage_policies p ON p.tenant_id = one.id AND p.repo_id = X''";

pub fn standing(conn: &Connection, d: &Deployment, tenant: TenantId) -> Result<Standing> {
    let (used, quota, soft, hard, personal) =
        conn.prepare_cached(STANDING)?
            .query_row([tenant.as_bytes().as_slice()], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<bool>>(4)?.unwrap_or(false),
                ))
            })?;
    let (soft_percent, hard_percent) = thresholds(
        d,
        soft.map(|p| p.clamp(1, 100) as u8),
        hard.map(|p| p.clamp(1, 100) as u8),
    );
    let quota_bytes = quota.map_or_else(|| default_quota(d, personal), |q| q.max(0) as u64);
    Ok(Standing {
        used: used.max(0) as u64,
        quota_bytes,
        soft_bytes: limit_bytes(quota_bytes, soft_percent),
        hard_bytes: limit_bytes(quota_bytes, hard_percent),
        soft_percent,
        hard_percent,
        state: state(used.max(0) as u64, quota_bytes, soft_percent, hard_percent),
    })
}

const STATES: &str = "SELECT COALESCE(u.bytes, 0) + COALESCE(u.log_bytes, 0),
        p.quota_bytes, p.soft_percent, p.hard_percent, t.kind = 1
    FROM tenants t
    LEFT JOIN tenant_usage u ON u.tenant_id = t.id
    LEFT JOIN storage_policies p ON p.tenant_id = t.id AND p.repo_id = X''";

/// How many tenants stand in each state, `[ok, soft, hard]`, for the metric that names no tenant. Every tenant
/// is one keyed row here: a tenant with no usage row is `ok`, and one with no policy row inherits the
/// deployment's thresholds.
pub fn states(conn: &Connection, d: &Deployment) -> Result<[u64; 3]> {
    let mut stmt = conn.prepare_cached(STATES)?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, Option<i64>>(1)?,
            r.get::<_, Option<i64>>(2)?,
            r.get::<_, Option<i64>>(3)?,
            r.get::<_, Option<bool>>(4)?.unwrap_or(false),
        ))
    })?;
    let mut out = [0u64; 3];
    for row in rows {
        let (used, quota, soft, hard, personal) = row?;
        let (soft_percent, hard_percent) = thresholds(
            d,
            soft.map(|p| p.clamp(1, 100) as u8),
            hard.map(|p| p.clamp(1, 100) as u8),
        );
        let quota_bytes = quota.map_or_else(|| default_quota(d, personal), |q| q.max(0) as u64);
        out[state(used.max(0) as u64, quota_bytes, soft_percent, hard_percent) as usize] += 1;
    }
    Ok(out)
}

pub fn check_repo(
    conn: &Connection,
    d: &Deployment,
    tenant: TenantId,
    repo: RepoId,
    extra: u64,
) -> Result<()> {
    let quota = effective(conn, d, tenant, Some(repo))?.repo_quota_bytes;
    if quota > 0
        && repo_usage(conn, tenant, repo)?
            .total()
            .saturating_add(extra)
            > quota
    {
        return Err(Error::QuotaExceeded);
    }
    Ok(())
}

pub fn check_run_repo(
    conn: &Connection,
    d: &Deployment,
    tenant: TenantId,
    run: RunId,
    extra: u64,
) -> Result<()> {
    let repo: Option<[u8; 16]> = conn
        .prepare_cached("SELECT repo_id FROM runs WHERE id = ?1 AND tenant_id = ?2")?
        .query_row(
            params![run.as_bytes().as_slice(), tenant.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    match repo.map(RepoId::from_bytes) {
        Some(Ok(repo)) => check_repo(conn, d, tenant, repo, extra),
        Some(Err(_)) => Err(Error::Corrupt("repo_id")),
        None => Ok(()),
    }
}
