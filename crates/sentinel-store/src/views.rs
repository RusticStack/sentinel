//! Every function checks its own authority first, so a route cannot forget to; a tenant the caller may not see is NotFound.

use rusqlite::{Connection, OptionalExtension, params};
use sentinel_core::{
    AttemptId, JobId, JobState, PoolId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Permissions, Principal, Role},
};

use crate::{
    Error, Result,
    auth::{self, Authority, repo_query},
    codec::decode_state,
    dispatch::{self, Capacity},
    local_auth::{self, AuditRecord},
    operations,
    tenancy::PoolKind,
};

pub const MAX_PAGE: u16 = 100;

fn page(limit: u16) -> Result<i64> {
    if !(1..=MAX_PAGE).contains(&limit) {
        return Err(Error::InvalidInput("page size"));
    }
    Ok(i64::from(limit))
}

fn user_id(bytes: [u8; 16]) -> Result<UserId> {
    UserId::from_bytes(bytes).map_err(|_| Error::Corrupt("user_id"))
}

fn role(code: u8) -> Result<Role> {
    Ok(match code {
        1 => Role::Reader,
        2 => Role::Operator,
        3 => Role::TenantAdmin,
        _ => return Err(Error::Corrupt("memberships.role")),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub user: UserId,
    pub display_name: String,
    pub username: Option<String>,
    pub service: bool,
    pub role: Role,
    pub active: bool,
    pub synced: Option<UnixMillis>,
    /// The last day (UTC, `2026-12-27`) they looked at this organization in a browser; `None` when they never did.
    pub last_here: Option<String>,
    /// Whether signing in asks for a second factor of Sentinel's own; `None` for a service account, which never signs in.
    pub second_factor: Option<bool>,
}

pub fn members(
    conn: &Connection,
    principal: Principal,
    tenant: TenantId,
    after: Option<UserId>,
    limit: u16,
) -> Result<Vec<Member>> {
    auth::require_tenant_admin(conn, principal, tenant)?;
    let limit = page(limit)?;
    let mut stmt = conn.prepare_cached(
        "SELECT m.user_id, u.display_name, c.username, u.kind, m.role, u.active, m.synced_ms,
                date(m.last_here_day * 86400, 'unixepoch'),
                EXISTS(SELECT 1 FROM mfa_totp f WHERE f.user_id = u.id AND f.confirmed_ms IS NOT NULL)
         FROM memberships m JOIN users u ON u.id = m.user_id
         LEFT JOIN local_credentials c ON c.user_id = m.user_id
         WHERE m.tenant_id = ?1 AND m.user_id > ?2
         ORDER BY m.user_id LIMIT ?3",
    )?;
    let after = after.map_or([0u8; 16], |u| *u.as_bytes());
    let rows = stmt.query_map(params![tenant.as_bytes(), &after[..], limit], |r| {
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, u8>(4)?,
            r.get::<_, bool>(5)?,
            r.get::<_, Option<i64>>(6)?,
            r.get::<_, Option<String>>(7)?,
            r.get::<_, bool>(8)?,
        ))
    })?;
    rows.map(|row| {
        let (user, display_name, username, kind, code, active, synced, last_here, factor) = row?;
        Ok(Member {
            user: user_id(user)?,
            display_name,
            username,
            service: kind == 1,
            role: role(code)?,
            active,
            synced: synced.map(UnixMillis),
            last_here,
            second_factor: (kind == 0).then_some(factor),
        })
    })
    .collect()
}

/// What a member may do with a repository. An administrator needs no grant, and a reader starts no runs even with one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Access {
    /// What was given; nothing for an administrator who was given nothing.
    pub granted: Permissions,
    /// What that comes to with the member's role, by the rule of `repo_query`.
    pub may: Permissions,
    /// Whether the grant follows GitHub.
    pub synced: bool,
}

impl Access {
    fn new(role: Role, active: bool, granted: Option<u8>, synced: bool) -> Result<Access> {
        let grant =
            |bits| Permissions::from_bits(bits).ok_or(Error::Corrupt("repo_grants.permissions"));
        let bits = granted.unwrap_or(0);
        Ok(Access {
            granted: grant(bits)?,
            may: match role {
                _ if !active => Permissions::NONE,
                Role::TenantAdmin => Permissions::REPOSITORY,
                Role::Operator => grant(bits)?,
                Role::Reader => grant(bits & !Permissions::RUN.union(Permissions::PUBLISH).bits())?,
            },
            synced,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoMember {
    pub user: UserId,
    pub display_name: String,
    pub username: Option<String>,
    pub service: bool,
    pub role: Role,
    pub active: bool,
    pub access: Access,
}

/// Everybody who may use a repository: its organization's administrators and the members with a grant.
pub fn repo_members(
    conn: &Connection,
    principal: Principal,
    tenant: TenantId,
    repo: RepoId,
    after: Option<UserId>,
    limit: u16,
) -> Result<Vec<RepoMember>> {
    auth::require_tenant_admin(conn, principal, tenant)?;
    let limit = page(limit)?;
    let mut stmt = conn.prepare_cached(
        "SELECT m.user_id, u.display_name, c.username, u.kind, m.role, u.active, g.permissions,
                g.synced_ms IS NOT NULL
         FROM memberships m JOIN users u ON u.id = m.user_id
         LEFT JOIN local_credentials c ON c.user_id = m.user_id
         LEFT JOIN repo_grants g ON g.tenant_id = m.tenant_id AND g.user_id = m.user_id AND g.repo_id = ?2
         WHERE m.tenant_id = ?1 AND m.user_id > ?3 AND (m.role = 3 OR g.permissions IS NOT NULL)
         ORDER BY m.user_id LIMIT ?4",
    )?;
    let after = after.map_or([0u8; 16], |u| *u.as_bytes());
    let mut rows = stmt.query(params![
        tenant.as_bytes(),
        repo.as_bytes(),
        &after[..],
        limit
    ])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let (role, active) = (role(r.get(4)?)?, r.get(5)?);
        out.push(RepoMember {
            user: user_id(r.get(0)?)?,
            display_name: r.get(1)?,
            username: r.get(2)?,
            service: r.get::<_, i64>(3)? == 1,
            role,
            active,
            access: Access::new(role, active, r.get(6)?, r.get(7)?)?,
        });
    }
    Ok(out)
}

/// The repositories a member may use, by name, for an administrator and for the member.
pub fn member_repos(
    conn: &Connection,
    principal: Principal,
    tenant: TenantId,
    user: UserId,
    after: Option<&str>,
    limit: u16,
) -> Result<(Role, Vec<(String, Access)>)> {
    if principal.user == user {
        auth::require_tenant_member(conn, principal, tenant, false)?;
    } else {
        auth::require_tenant_admin(conn, principal, tenant)?;
    }
    let limit = page(limit)?;
    let (code, active) = conn
        .prepare_cached(
            "SELECT m.role, u.active FROM memberships m JOIN users u ON u.id = m.user_id
             WHERE m.tenant_id = ?1 AND m.user_id = ?2",
        )?
        .query_row(params![tenant.as_bytes(), user.as_bytes()], |r| {
            Ok((r.get::<_, u8>(0)?, r.get::<_, bool>(1)?))
        })
        .optional()?
        .ok_or(Error::NotFound)?;
    let role = role(code)?;
    let mut stmt = conn.prepare_cached(
        "SELECT r.name, g.permissions, g.synced_ms IS NOT NULL FROM repos r
         LEFT JOIN repo_grants g ON g.tenant_id = r.tenant_id AND g.user_id = ?2 AND g.repo_id = r.id
         WHERE r.tenant_id = ?1 AND r.name > ?3 AND (?4 OR g.permissions IS NOT NULL)
         ORDER BY r.name LIMIT ?5",
    )?;
    let mut rows = stmt.query(params![
        tenant.as_bytes(),
        user.as_bytes(),
        after.unwrap_or(""),
        role == Role::TenantAdmin,
        limit
    ])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        out.push((r.get(0)?, Access::new(role, active, r.get(1)?, r.get(2)?)?));
    }
    Ok((role, out))
}

pub fn user_by_username(conn: &Connection, username: &str) -> Result<Option<UserId>> {
    conn.prepare_cached("SELECT user_id FROM local_credentials WHERE username = ?1")?
        .query_row([username], |r| r.get::<_, [u8; 16]>(0))
        .optional()?
        .map(user_id)
        .transpose()
}

pub fn resolve_user(conn: &Connection, text: &str) -> Result<UserId> {
    if let Ok(user) = text.parse::<UserId>() {
        return Ok(user);
    }
    user_by_username(conn, text)?.ok_or(Error::NotFound)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantRow {
    pub id: TenantId,
    pub slug: String,
    pub personal: bool,
    pub active: bool,
    pub created: UnixMillis,
    pub members: u64,
    pub usage_bytes: u64,
    pub quota_bytes: Option<u64>,
    pub log_retention_ms: Option<i64>,
    pub artifact_retention_ms: Option<i64>,
}

pub fn tenants(
    conn: &Connection,
    authority: Authority,
    after: Option<&str>,
    limit: u16,
) -> Result<Vec<TenantRow>> {
    authority.require_platform(conn)?;
    let limit = page(limit)?;
    let mut stmt = conn.prepare_cached(
        "SELECT t.id, t.slug, t.kind, t.active, t.created_ms,
            (SELECT COUNT(*) FROM memberships m WHERE m.tenant_id = t.id),
            COALESCE((SELECT bytes + log_bytes FROM tenant_usage u WHERE u.tenant_id = t.id), 0),
            p.quota_bytes, p.log_retention_ms, p.artifact_retention_ms
         FROM tenants t
         LEFT JOIN storage_policies p ON p.tenant_id = t.id AND p.repo_id = X''
         WHERE t.slug > ?1 ORDER BY t.slug LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![after.unwrap_or(""), limit], |r| {
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, bool>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)?,
            r.get::<_, i64>(6)?,
            r.get::<_, Option<i64>>(7)?,
            r.get::<_, Option<i64>>(8)?,
            r.get::<_, Option<i64>>(9)?,
        ))
    })?;
    rows.map(|row| {
        let (id, slug, kind, active, created, members, usage, quota, logs, artifacts) = row?;
        Ok(TenantRow {
            id: TenantId::from_bytes(id).map_err(|_| Error::Corrupt("tenant_id"))?,
            slug,
            personal: kind == 1,
            active,
            created: UnixMillis(created),
            members: u64::try_from(members).unwrap_or(0),
            usage_bytes: u64::try_from(usage).unwrap_or(0),
            quota_bytes: quota.and_then(|q| u64::try_from(q).ok()),
            log_retention_ms: logs,
            artifact_retention_ms: artifacts,
        })
    })
    .collect()
}

pub fn tenant_for_platform(
    conn: &Connection,
    authority: Authority,
    slug: &str,
) -> Result<TenantId> {
    authority.require_platform(conn)?;
    crate::lookup::tenant_by_slug_any(conn, slug)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolGrant {
    pub tenant: String,
    pub share: Option<Capacity>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolRow {
    pub id: PoolId,
    pub name: String,
    pub kind: PoolKind,
    pub owner: Option<String>,
    pub grants: Vec<PoolGrant>,
    pub workers: u64,
    pub hold_percent: i64,
}

pub fn pools(conn: &Connection, authority: Authority) -> Result<Vec<PoolRow>> {
    authority.require_platform(conn)?;
    let mut stmt = conn.prepare_cached(
        "SELECT p.id, p.name, p.kind, o.slug,
            (SELECT COUNT(*) FROM workers w WHERE w.pool_id = p.id AND w.revoked_ms IS NULL),
            p.hold_percent
         FROM pools p LEFT JOIN tenants o ON o.id = p.owner_tenant_id
         ORDER BY p.name",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)?,
        ))
    })?;
    let mut grants = conn.prepare_cached(
        "SELECT t.slug, g.share_cpu_millis, g.share_memory_bytes, g.share_disk_bytes
         FROM pool_grants g JOIN tenants t ON t.id = g.tenant_id
         WHERE g.pool_id = ?1 ORDER BY t.slug",
    )?;
    let mut out = Vec::new();
    for row in rows {
        let (id, name, kind, owner, workers, hold_percent) = row?;
        let id = PoolId::from_bytes(id).map_err(|_| Error::Corrupt("pool_id"))?;
        let kind = match (kind, &owner) {
            (1, _) => PoolKind::Shared,
            (0, Some(_)) => {
                let owner: [u8; 16] = conn
                    .prepare_cached("SELECT owner_tenant_id FROM pools WHERE id = ?1")?
                    .query_row([id.as_bytes()], |r| r.get(0))?;
                PoolKind::Dedicated(
                    TenantId::from_bytes(owner).map_err(|_| Error::Corrupt("owner_tenant_id"))?,
                )
            }
            _ => return Err(Error::Corrupt("pools.kind")),
        };
        let granted = grants
            .query_map([id.as_bytes()], |r| {
                Ok(PoolGrant {
                    tenant: r.get(0)?,
                    share: dispatch::share_of(r.get(1)?, r.get(2)?, r.get(3)?),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        out.push(PoolRow {
            id,
            name,
            kind,
            owner,
            grants: granted,
            workers: u64::try_from(workers).unwrap_or(0),
            hold_percent,
        });
    }
    Ok(out)
}

pub fn audit(
    conn: &Connection,
    authority: Authority,
    before: Option<i64>,
    limit: u16,
) -> Result<Vec<AuditRecord>> {
    authority.require_platform(conn)?;
    local_auth::audit_page(conn, before, limit)
}

pub fn operations(
    conn: &Connection,
    principal: Principal,
    tenant: TenantId,
    before: Option<i64>,
    limit: u16,
) -> Result<Vec<(i64, operations::Record)>> {
    auth::require_tenant_admin(conn, principal, tenant)?;
    operations::page(conn, tenant, before, u32::from(limit.clamp(1, MAX_PAGE)))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoSync {
    pub repo: RepoId,
    pub name: String,
    pub pending: u64,
    pub oldest_pending_ms: Option<i64>,
    pub refused: u64,
    pub last_refused_ms: Option<i64>,
    pub last_published_ms: Option<i64>,
    pub open_deliveries: u64,
    pub oldest_delivery_ms: Option<i64>,
}

pub fn sync(
    conn: &Connection,
    principal: Principal,
    tenant: TenantId,
    since: UnixMillis,
    after: Option<RepoId>,
    limit: u16,
) -> Result<Vec<RepoSync>> {
    let repos = auth::list_repos(conn, principal, tenant, after, limit)?;
    let mut pending = conn.prepare_cached(
        "SELECT COUNT(*), MIN(updated_ms) FROM check_publications
         WHERE tenant_id = ?1 AND repo_id = ?2 AND state = 0",
    )?;
    let mut refused = conn.prepare_cached(
        "SELECT COUNT(*), MAX(settled_ms) FROM check_publications
         WHERE tenant_id = ?1 AND repo_id = ?2 AND state = 2 AND settled_ms >= ?3",
    )?;
    let mut published = conn.prepare_cached(
        "SELECT MAX(settled_ms) FROM check_publications
         WHERE tenant_id = ?1 AND repo_id = ?2 AND state = 1",
    )?;
    let mut deliveries = conn.prepare_cached(
        "SELECT COUNT(*), MIN(received_ms) FROM webhook_deliveries
         WHERE repo_id = ?1 AND state IN (0, 1)",
    )?;
    let mut out = Vec::with_capacity(repos.len());
    for repo in repos {
        let key = params![tenant.as_bytes(), repo.id.as_bytes()];
        let (pending_n, oldest): (i64, Option<i64>) =
            pending.query_row(key, |r| Ok((r.get(0)?, r.get(1)?)))?;
        let (refused_n, last_refused): (i64, Option<i64>) = refused.query_row(
            params![tenant.as_bytes(), repo.id.as_bytes(), since.0],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let last_published: Option<i64> = published.query_row(key, |r| r.get(0))?;
        let (open, oldest_delivery): (i64, Option<i64>) =
            deliveries.query_row([repo.id.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))?;
        out.push(RepoSync {
            repo: repo.id,
            name: repo.name,
            pending: u64::try_from(pending_n).unwrap_or(0),
            oldest_pending_ms: oldest,
            refused: u64::try_from(refused_n).unwrap_or(0),
            last_refused_ms: last_refused,
            last_published_ms: last_published,
            open_deliveries: u64::try_from(open).unwrap_or(0),
            oldest_delivery_ms: oldest_delivery,
        });
    }
    Ok(out)
}

/// A result that GitHub did not take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub repo: RepoId,
    pub repo_name: String,
    /// `None` for a push that never became a run.
    pub run: Option<RunId>,
    /// `None` for the check of the whole run.
    pub job: Option<JobId>,
    pub check: String,
    /// Partly GitHub's words, bounded when they were stored.
    pub reason: String,
    pub at_ms: i64,
}

pub const MAX_REFUSALS: usize = 10;

const REFUSALS_SQL: &str = "SELECT run_id, scope, name, reason, settled_ms FROM check_publications
     WHERE tenant_id = ?1 AND repo_id = ?2 AND state = 2 AND settled_ms >= ?3
     ORDER BY settled_ms DESC LIMIT ?4";

/// The newest refusals of the repositories that [`sync`] answered for the same reader and time.
pub fn refusals(
    conn: &Connection,
    tenant: TenantId,
    since: UnixMillis,
    repos: &[RepoSync],
) -> Result<Vec<Refusal>> {
    let mut stmt = conn.prepare_cached(REFUSALS_SQL)?;
    let mut out = Vec::new();
    for repo in repos.iter().filter(|repo| repo.refused > 0) {
        let mut rows = stmt.query(params![
            tenant.as_bytes(),
            repo.repo.as_bytes(),
            since.0,
            MAX_REFUSALS as i64
        ])?;
        while let Some(row) = rows.next()? {
            out.push(Refusal {
                repo: repo.repo,
                repo_name: repo.name.clone(),
                run: row
                    .get::<_, Option<[u8; 16]>>(0)?
                    .map(RunId::from_bytes)
                    .transpose()
                    .map_err(|_| Error::Corrupt("run_id"))?,
                job: row.get::<_, String>(1)?.parse().ok(),
                check: row.get(2)?,
                reason: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
                at_ms: row.get(4)?,
            });
        }
        out.sort_by_key(|refusal| std::cmp::Reverse(refusal.at_ms));
        out.truncate(MAX_REFUSALS);
    }
    Ok(out)
}

/// An attempt that held a worker's capacity, of a repository the reader may read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerJob {
    pub attempt: AttemptId,
    pub job: JobId,
    pub name: String,
    pub run: RunId,
    pub tenant: String,
    pub repository: String,
    /// The job's, or `None` when a later attempt of the job has begun: the state is then not this attempt's.
    pub state: Option<JobState>,
    pub cpu_millis: i64,
    pub memory_bytes: i64,
    pub from: UnixMillis,
    pub to: Option<UnixMillis>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerJobs {
    pub name: String,
    /// Oldest first.
    pub jobs: Vec<WorkerJob>,
    /// There were more; these are the newest.
    pub truncated: bool,
    /// What the worker holds now for repositories the reader may not read: how many attempts, how much CPU.
    pub others: (i64, i64),
}

/// ?1 to ?4 the reader, ?5 the worker, ?6 the start, ?7 the rows, newest end first. Held attempts and released ones have
/// an index each, and the second is read only until there are rows enough.
macro_rules! worker_jobs {
    ($index:literal, $released:literal) => {
        concat!(
            "WITH visible(repo_id, slug, name) AS MATERIALIZED (",
            repo_query!("r.id, t.slug, r.name", ""),
            ")
             SELECT a.id, a.job_id, j.name, j.run_id, v.slug, v.name,
                    CASE WHEN a.fence = j.fence AND j.leased_ms IS NOT NULL THEN j.state_code END,
                    a.cpu_millis, a.memory_bytes, a.offered_ms, a.released_ms
             FROM attempts a INDEXED BY ",
            $index,
            " CROSS JOIN visible v ON v.repo_id = a.repo_id
             CROSS JOIN jobs j ON j.id = a.job_id
             WHERE a.worker_id = ?5 AND ",
            $released,
            " LIMIT ?7"
        )
    };
}
pub(crate) const WORKER_HOLDS_SQL: &str = worker_jobs!(
    "attempts_held_by_worker",
    "a.freed_ms IS NULL AND a.released_ms IS NULL AND ?6 IS NOT NULL"
);
pub(crate) const WORKER_RAN_SQL: &str = worker_jobs!(
    "attempts_released_by_worker",
    "a.released_ms >= ?6 ORDER BY a.released_ms DESC"
);
pub(crate) const WORKER_OTHERS_SQL: &str = concat!(
    "WITH visible(repo_id) AS MATERIALIZED (",
    repo_query!("r.id", ""),
    ")
     SELECT COUNT(*), COALESCE(SUM(a.cpu_millis), 0) FROM attempts a INDEXED BY attempts_held_by_worker
     WHERE a.worker_id = ?5 AND a.freed_ms IS NULL AND a.released_ms IS NULL AND a.repo_id NOT IN (SELECT repo_id FROM visible)
       AND (?6 OR EXISTS(SELECT 1 FROM memberships m JOIN users u ON u.id = m.user_id AND u.active = 1
                         WHERE m.tenant_id = a.tenant_id AND m.user_id = ?1
                           AND (?3 IS NULL OR m.tenant_id = ?3)))"
);

/// What a worker ran since `since`. The worker is one of a pool some organization of the reader may use, or the reader
/// administers the platform; any other is `NotFound`.
pub fn worker_jobs(
    conn: &Connection,
    principal: Principal,
    worker: WorkerId,
    since: UnixMillis,
    limit: u16,
) -> Result<WorkerJobs> {
    crate::auth::repo_scope(principal, Permissions::READ)?;
    let tenant = principal.tenant.as_ref().map(TenantId::as_bytes);
    let repo = principal.repo.as_ref().map(RepoId::as_bytes);
    let platform = auth::is_platform_admin(conn, principal)?;
    let name = conn
        .prepare_cached(
            "SELECT w.name FROM workers w JOIN pools p ON p.id = w.pool_id
             WHERE w.id = ?2 AND w.revoked_ms IS NULL AND (?5 OR EXISTS(
                SELECT 1 FROM memberships m
                JOIN users u ON u.id = m.user_id AND u.active = 1
                JOIN tenants t ON t.id = m.tenant_id AND t.active = 1
                LEFT JOIN pool_grants g ON g.pool_id = p.id AND g.tenant_id = t.id
                WHERE m.user_id = ?1 AND (?3 IS NULL OR t.id = ?3)
                  AND (?4 IS NULL OR EXISTS(SELECT 1 FROM repos r WHERE r.id = ?4 AND r.tenant_id = t.id))
                  AND (p.owner_tenant_id = t.id OR g.tenant_id IS NOT NULL)))",
        )?
        .query_row(
            params![
                principal.user.as_bytes(),
                worker.as_bytes(),
                tenant,
                repo,
                platform
            ],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    let reader = (principal.user, Permissions::READ.bits());
    let mut jobs = Vec::new();
    let mut truncated = false;
    for sql in [WORKER_HOLDS_SQL, WORKER_RAN_SQL] {
        let mut stmt = conn.prepare_cached(sql)?;
        let mut rows = stmt.query(params![
            reader.0.as_bytes(),
            reader.1,
            tenant,
            repo,
            worker.as_bytes(),
            since.0,
            i64::from(limit) + 1 - jobs.len() as i64
        ])?;
        while let Some(r) = rows.next()? {
            if jobs.len() == usize::from(limit) {
                truncated = true;
                break;
            }
            jobs.push(WorkerJob {
                attempt: AttemptId::from_bytes(r.get(0)?)
                    .map_err(|_| Error::Corrupt("attempt_id"))?,
                job: JobId::from_bytes(r.get(1)?).map_err(|_| Error::Corrupt("job_id"))?,
                name: r.get(2)?,
                run: RunId::from_bytes(r.get(3)?).map_err(|_| Error::Corrupt("run_id"))?,
                tenant: r.get(4)?,
                repository: r.get(5)?,
                state: r
                    .get::<_, Option<i64>>(6)?
                    .map(|code| decode_state(code).ok_or(Error::Corrupt("state_code")))
                    .transpose()?,
                cpu_millis: r.get(7)?,
                memory_bytes: r.get(8)?,
                from: UnixMillis(r.get(9)?),
                to: r.get::<_, Option<i64>>(10)?.map(UnixMillis),
            });
        }
    }
    jobs.sort_unstable_by_key(|job| (job.from, job.attempt));
    let others = conn.prepare_cached(WORKER_OTHERS_SQL)?.query_row(
        params![
            reader.0.as_bytes(),
            reader.1,
            tenant,
            repo,
            worker.as_bytes(),
            platform
        ],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(WorkerJobs {
        name,
        jobs,
        truncated,
        others,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerLoad {
    pub capacity: Capacity,
    pub free: Capacity,
    pub held_attempts: u64,
    pub held: Capacity,
    pub labels: Vec<String>,
    pub draining_since: Option<i64>,
    /// Until when it gets no job because it lost several in a row; past it, it gets one at a time until one starts.
    pub held_off_until: Option<i64>,
    pub cache_bytes: Option<u64>,
    pub host_workers: Option<u64>,
}

/// With `member`, what the organization may know of the worker: its own share of it, its own jobs and nothing that moves
/// with anybody else's. Without, the whole machine, for platform administrators.
pub fn worker_load(
    conn: &Connection,
    worker: WorkerId,
    member: Option<(TenantId, Option<Capacity>)>,
) -> Result<WorkerLoad> {
    let row = conn
        .prepare_cached(
            "SELECT cpu_millis, memory_bytes, disk_bytes, labels, drain_ms, cache_bytes,
                CASE WHEN host_id IS NULL THEN NULL
                     ELSE (SELECT COUNT(*) FROM workers h
                           WHERE h.host_id = w.host_id AND h.revoked_ms IS NULL) END,
                CASE WHEN ?2 IS NULL OR EXISTS(
                         SELECT 1 FROM pools p WHERE p.id = w.pool_id AND p.owner_tenant_id = ?2
                            AND NOT EXISTS(SELECT 1 FROM pool_grants o
                                           WHERE o.pool_id = p.id AND o.tenant_id <> ?2))
                     THEN held_off_until_ms END
             FROM workers w WHERE id = ?1 AND revoked_ms IS NULL",
        )?
        .query_row(
            params![
                worker.as_bytes(),
                member.as_ref().map(|(t, _)| t.as_bytes())
            ],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            },
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    let (count, cpu, memory, disk): (i64, i64, i64, i64) = conn
        .prepare_cached(
            "SELECT COUNT(*), COALESCE(SUM(cpu_millis) FILTER (WHERE released_ms IS NULL), 0),
                COALESCE(SUM(memory_bytes), 0),
                COALESCE(SUM(disk_bytes), 0)
             FROM attempts WHERE worker_id = ?1 AND freed_ms IS NULL
               AND (?2 IS NULL OR tenant_id = ?2)",
        )?
        .query_row(
            params![
                worker.as_bytes(),
                member.as_ref().map(|(t, _)| t.as_bytes())
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
    let labels = row
        .3
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .collect();
    let size = Capacity {
        cpu_millis: row.0,
        memory_bytes: row.1,
        disk_bytes: row.2,
    };
    let (capacity, free) = match member {
        None => (size, dispatch::free_capacity(conn, worker)?),
        Some((tenant, share)) => {
            let mut own = size.within(share);
            if share.is_none() {
                // Measured, so it moves with what others keep there.
                own.disk_bytes = 0;
            }
            let held = dispatch::held_by_tenant(conn, worker, tenant)?;
            let mut free = own.without(held);
            free.disk_bytes = free.disk_bytes.max(0);
            (own, free)
        }
    };
    Ok(WorkerLoad {
        capacity,
        free,
        held_attempts: u64::try_from(count).unwrap_or(0),
        held: Capacity {
            cpu_millis: cpu,
            memory_bytes: memory,
            disk_bytes: disk,
        },
        labels,
        draining_since: row.4,
        held_off_until: row.7,
        // 0 is the column's "never reported", not an empty cache.
        cache_bytes: u64::try_from(row.5)
            .ok()
            .filter(|b| *b > 0 && member.is_none()),
        host_workers: row
            .6
            .and_then(|n| u64::try_from(n).ok())
            .filter(|_| member.is_none()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_newest_refusals_are_read_from_their_index_in_order() {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrate(&mut conn).unwrap();
        let mut stmt = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {REFUSALS_SQL}"))
            .unwrap();
        let values = vec![rusqlite::types::Value::Null; stmt.parameter_count()];
        let plan: Vec<String> = stmt
            .query_map(rusqlite::params_from_iter(values), |r| r.get(3))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(plan.len(), 1, "{plan:?}");
        assert!(plan[0].contains("check_publications_refused"), "{plan:?}");
    }
}
