//! Suspension stops work but never deletes retained evidence: runs, logs and artifacts stay.

use std::collections::HashSet;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{
    Actor, Event as JobEvent, JobId, PoolId, RepoId, TenantId, UnixMillis, UserId, auth::Namespace,
};

use crate::{
    Error, Result,
    auth::Authority,
    codec::TERMINAL_BASE,
    dispatch::{Capacity, share_of},
    local_auth::{About, Event, audit_about},
};

fn slug(conn: &Connection, tenant: TenantId) -> Result<String> {
    conn.prepare_cached("SELECT slug FROM tenants WHERE id = ?1")?
        .query_row([tenant.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::NotFound)
}

pub fn epoch(conn: &Connection, tenant: TenantId) -> Result<i64> {
    conn.prepare_cached("SELECT authz_epoch FROM tenants WHERE id = ?1")?
        .query_row([tenant.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::NotFound)
}

/// Belongs in every transaction that changes who may act in the tenant: a stream authorizes once and looks again only
/// when this number moves.
pub(crate) fn bump_epoch(tx: &Transaction<'_>, tenant: TenantId) -> Result<()> {
    let changed = tx.execute(
        "UPDATE tenants SET authz_epoch = authz_epoch + 1 WHERE id = ?1",
        [tenant.as_bytes()],
    )?;
    if changed == 0 {
        return Err(Error::NotFound);
    }
    Ok(())
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Suspension {
    pub tokens_revoked: usize,
    pub invitations_revoked: usize,
    pub jobs_canceled: usize,
    pub jobs_cancel_requested: usize,
}

// Sessions survive suspension (people can belong to other tenants), but every predicate joins `tenants.active`.
pub fn suspend(
    tx: &Transaction<'_>,
    authority: Authority,
    tenant: TenantId,
    now: UnixMillis,
) -> Result<Suspension> {
    authority.require_privileged(tx)?;
    let changed = tx.execute(
        "UPDATE tenants SET active = 0 WHERE id = ?1 AND active = 1",
        [tenant.as_bytes()],
    )?;
    if changed == 0 {
        return Err(Error::NotFound);
    }
    bump_epoch(tx, tenant)?;
    let mut done = Suspension {
        tokens_revoked: tx.execute(
            "UPDATE api_tokens SET revoked_ms = ?2 WHERE tenant_id = ?1 AND revoked_ms IS NULL",
            params![tenant.as_bytes(), now.0],
        )?,
        invitations_revoked: tx.execute(
            "UPDATE invitations SET revoked_ms = ?2 WHERE tenant_id = ?1
             AND revoked_ms IS NULL AND redeemed_ms IS NULL",
            params![tenant.as_bytes(), now.0],
        )?,
        ..Suspension::default()
    };
    done.tokens_revoked += crate::oauth::revoke_for_tenant(tx, tenant, now)?;

    let live: Vec<([u8; 16], i64)> = tx
        .prepare_cached("SELECT id, state_code FROM jobs WHERE tenant_id = ?1 AND state_code < ?2")?
        .query_map(params![tenant.as_bytes(), TERMINAL_BASE], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?
        .collect::<std::result::Result<_, _>>()?;
    tx.execute(
        "UPDATE runs SET cancel_requested = 1 WHERE tenant_id = ?1 AND id IN (
            SELECT run_id FROM jobs WHERE tenant_id = ?1 AND state_code < ?2)",
        params![tenant.as_bytes(), TERMINAL_BASE],
    )?;
    tx.execute(
        "UPDATE jobs SET cancel_requested = 1 WHERE tenant_id = ?1 AND state_code < ?2",
        params![tenant.as_bytes(), TERMINAL_BASE],
    )?;
    for (id, state_code) in live {
        let job = JobId::from_bytes(id).map_err(|_| Error::Corrupt("job_id"))?;
        if state_code <= crate::codec::READY {
            crate::jobs::transition(
                tx,
                tenant,
                job,
                Actor::Controller,
                JobEvent::CancelBeforeStart,
                now,
            )?;
            done.jobs_canceled += 1;
        } else {
            // A worker holds it: only that worker's report may end it.
            done.jobs_cancel_requested += 1;
        }
    }
    let detail = format!(
        "tokens={} invitations={} canceled={} requested={}",
        done.tokens_revoked,
        done.invitations_revoked,
        done.jobs_canceled,
        done.jobs_cancel_requested
    );
    audit_about(
        tx,
        Event::TenantSuspended,
        authority.actor(),
        About::Tenant(tenant),
        authority.host_local(),
        Some(&detail),
    )?;
    Ok(done)
}

pub fn reactivate(
    tx: &Transaction<'_>,
    authority: Authority,
    tenant: TenantId,
    now: UnixMillis,
) -> Result<()> {
    let _ = now;
    authority.require_privileged(tx)?;
    let changed = tx.execute(
        "UPDATE tenants SET active = 1 WHERE id = ?1 AND active = 0",
        [tenant.as_bytes()],
    )?;
    if changed == 0 {
        return Err(Error::NotFound);
    }
    bump_epoch(tx, tenant)?;
    audit_about(
        tx,
        Event::TenantReactivated,
        authority.actor(),
        About::Tenant(tenant),
        authority.host_local(),
        None,
    )
}

pub fn create_organization(
    tx: &Transaction<'_>,
    authority: Authority,
    tenant: TenantId,
    slug: Namespace<'_>,
    now: UnixMillis,
) -> Result<()> {
    authority.require_platform(tx)?;
    crate::auth::insert_namespace(
        tx,
        tenant,
        slug,
        crate::auth::NamespaceKind::Organization,
        now,
    )?;
    audit_about(
        tx,
        Event::NamespaceCreated,
        authority.actor(),
        About::Tenant(tenant),
        authority.host_local(),
        Some(slug.as_str()),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolKind {
    Dedicated(TenantId),
    Shared,
}

pub fn create_pool(
    tx: &Transaction<'_>,
    authority: Authority,
    pool: PoolId,
    name: &str,
    kind: PoolKind,
    now: UnixMillis,
) -> Result<()> {
    authority.require_platform(tx)?;
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(Error::InvalidInput("pool name"));
    }
    let (code, owner) = match kind {
        PoolKind::Dedicated(tenant) => (0, Some(tenant)),
        PoolKind::Shared => (1, None),
    };
    tx.execute(
        "INSERT INTO pools(id, name, kind, owner_tenant_id, created_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            pool.as_bytes(),
            name,
            code,
            owner.as_ref().map(TenantId::as_bytes),
            now.0
        ],
    )?;
    audit_about(
        tx,
        Event::PoolCreated,
        authority.actor(),
        About::Pool(pool),
        authority.host_local(),
        Some(name),
    )
}

/// `InvalidInput` of a grant that would leave a pool partly shared out.
pub const SHARE_FOR_ALL: &str = "share: every organization of a pool has one, or none has";
/// `InvalidInput` of a grant with which the shares no longer fit the pool's smallest worker.
pub const SHARES_TOO_LARGE: &str = "share: together they are larger than the smallest worker";

pub fn grant_pool(
    tx: &Transaction<'_>,
    authority: Authority,
    pool: PoolId,
    tenant: TenantId,
    now: UnixMillis,
) -> Result<()> {
    grant_pool_share(tx, authority, pool, tenant, None, now)
}

/// Opens a shared pool to an organization, with a share of every worker in it or without. A grant that is there is
/// replaced.
pub fn grant_pool_share(
    tx: &Transaction<'_>,
    authority: Authority,
    pool: PoolId,
    tenant: TenantId,
    share: Option<Capacity>,
    now: UnixMillis,
) -> Result<()> {
    authority.require_platform(tx)?;
    let (others, sharing, cpu, memory, disk): (i64, i64, i64, i64, i64) = tx.query_row(
        "SELECT COUNT(*), COUNT(share_cpu_millis), COALESCE(SUM(share_cpu_millis), 0),
                COALESCE(SUM(share_memory_bytes), 0), COALESCE(SUM(share_disk_bytes), 0)
         FROM pool_grants WHERE pool_id = ?1 AND tenant_id <> ?2",
        params![pool.as_bytes(), tenant.as_bytes()],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )?;
    // Somebody without a share would fill the room of those who have one.
    if others > 0 && (sharing > 0) != share.is_some() {
        return Err(Error::InvalidInput(SHARE_FOR_ALL));
    }
    if let Some(share) = share {
        if share.cpu_millis <= 0 || share.memory_bytes <= 0 || share.disk_bytes <= 0 {
            return Err(Error::InvalidInput("share"));
        }
        require_room(
            tx,
            pool,
            Capacity {
                cpu_millis: cpu.saturating_add(share.cpu_millis),
                memory_bytes: memory.saturating_add(share.memory_bytes),
                disk_bytes: disk.saturating_add(share.disk_bytes),
            },
        )?;
    }
    put_grant(tx, authority, pool, tenant, share, now)
}

fn put_grant(
    tx: &Transaction<'_>,
    authority: Authority,
    pool: PoolId,
    tenant: TenantId,
    share: Option<Capacity>,
    now: UnixMillis,
) -> Result<()> {
    tx.execute(
        "DELETE FROM pool_grants WHERE pool_id = ?1 AND tenant_id = ?2",
        params![pool.as_bytes(), tenant.as_bytes()],
    )?;
    tx.execute(
        "INSERT INTO pool_grants(pool_id, tenant_id, granted_by, granted_ms, share_cpu_millis,
            share_memory_bytes, share_disk_bytes)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            pool.as_bytes(),
            tenant.as_bytes(),
            authority.actor().as_ref().map(UserId::as_bytes),
            now.0,
            share.map(|s| s.cpu_millis),
            share.map(|s| s.memory_bytes),
            share.map(|s| s.disk_bytes)
        ],
    )?;
    bump_epoch(tx, tenant)?;
    let slug = slug(tx, tenant)?;
    audit_about(
        tx,
        Event::PoolGranted,
        authority.actor(),
        About::Pool(pool),
        authority.host_local(),
        Some(&slug),
    )
}

/// Refuses shares that are together larger than the smallest worker of the pool. A disk of 0 has not been measured.
fn require_room(tx: &Transaction<'_>, pool: PoolId, together: Capacity) -> Result<()> {
    let fits: bool = tx.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM workers
           WHERE pool_id = ?1 AND revoked_ms IS NULL AND cpu_millis > 0
             AND (cpu_millis < ?2 OR memory_bytes < ?3 OR (disk_bytes > 0 AND disk_bytes < ?4)))",
        params![
            pool.as_bytes(),
            together.cpu_millis,
            together.memory_bytes,
            together.disk_bytes
        ],
        |r| r.get(0),
    )?;
    if fits {
        Ok(())
    } else {
        Err(Error::InvalidInput(SHARES_TOO_LARGE))
    }
}

/// Gives every organization of a shared pool its share at once, or with none takes all of them away. One by one would
/// close the pool to the others on the way.
pub fn share_pool_out(
    tx: &Transaction<'_>,
    authority: Authority,
    pool: PoolId,
    shares: &[(TenantId, Capacity)],
    now: UnixMillis,
) -> Result<()> {
    authority.require_platform(tx)?;
    let granted = tx
        .prepare("SELECT tenant_id FROM pool_grants WHERE pool_id = ?1")?
        .query_map([pool.as_bytes()], |r| r.get::<_, [u8; 16]>(0))?
        .collect::<rusqlite::Result<HashSet<_>>>()?;
    if granted.is_empty() {
        return Err(Error::NotFound);
    }
    let named: HashSet<[u8; 16]> = shares
        .iter()
        .map(|(tenant, _)| *tenant.as_bytes())
        .collect();
    if !shares.is_empty() && (named != granted || named.len() != shares.len()) {
        return Err(Error::InvalidInput(SHARE_FOR_ALL));
    }
    let mut together = Capacity {
        cpu_millis: 0,
        memory_bytes: 0,
        disk_bytes: 0,
    };
    for (_, share) in shares {
        if share.cpu_millis <= 0 || share.memory_bytes <= 0 || share.disk_bytes <= 0 {
            return Err(Error::InvalidInput("share"));
        }
        together.cpu_millis = together.cpu_millis.saturating_add(share.cpu_millis);
        together.memory_bytes = together.memory_bytes.saturating_add(share.memory_bytes);
        together.disk_bytes = together.disk_bytes.saturating_add(share.disk_bytes);
    }
    require_room(tx, pool, together)?;
    for tenant in granted {
        let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant id"))?;
        let share = shares.iter().find(|(of, _)| *of == tenant).map(|(_, s)| s);
        put_grant(tx, authority, pool, tenant, share.copied(), now)?;
    }
    Ok(())
}

pub fn revoke_pool_grant(
    tx: &Transaction<'_>,
    authority: Authority,
    pool: PoolId,
    tenant: TenantId,
    now: UnixMillis,
) -> Result<()> {
    let _ = now;
    authority.require_platform(tx)?;
    let removed = tx.execute(
        "DELETE FROM pool_grants WHERE pool_id = ?1 AND tenant_id = ?2",
        params![pool.as_bytes(), tenant.as_bytes()],
    )?;
    if removed == 0 {
        return Err(Error::NotFound);
    }
    bump_epoch(tx, tenant)?;
    let slug = slug(tx, tenant)?;
    audit_about(
        tx,
        Event::PoolGrantRevoked,
        authority.actor(),
        About::Pool(pool),
        authority.host_local(),
        Some(&slug),
    )
}

// Checked per placement and never cached, so a revoked grant stops placement at once.
pub fn require_pool_access(conn: &Connection, tenant: TenantId, pool: PoolId) -> Result<()> {
    let allowed: bool = conn
        .prepare_cached(
            "SELECT EXISTS(
                SELECT 1 FROM pools p JOIN tenants t ON t.id = ?2
                LEFT JOIN pool_grants g ON g.pool_id = p.id AND g.tenant_id = t.id
                WHERE p.id = ?1 AND t.active = 1
                AND (p.owner_tenant_id = t.id OR g.tenant_id IS NOT NULL))",
        )?
        .query_row(params![pool.as_bytes(), tenant.as_bytes()], |r| r.get(0))?;
    if allowed {
        Ok(())
    } else {
        Err(Error::Forbidden)
    }
}

/// Whether the caller belongs to another organization with a share of the pool, and may read for it: only then may an answer
/// say that a machine is shared, because only then does its reader know.
pub fn has_another_share(
    conn: &Connection,
    principal: sentinel_core::auth::Principal,
    pool: PoolId,
    tenant: TenantId,
) -> Result<bool> {
    if principal.tenant.is_some() {
        return Ok(false);
    }
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM pool_grants g
             JOIN memberships m ON m.tenant_id = g.tenant_id AND m.user_id = ?1
             JOIN tenants t ON t.id = g.tenant_id AND t.active = 1
             WHERE g.pool_id = ?2 AND g.tenant_id <> ?3 AND g.share_cpu_millis IS NOT NULL)",
        )?
        .query_row(
            params![
                principal.user.as_bytes(),
                pool.as_bytes(),
                tenant.as_bytes()
            ],
            |r| r.get(0),
        )?)
}

/// How much of each worker of the pool the jobs of one repository may hold together, in percent; 100 is no bound. Where
/// organizations share the pool without shares it bounds each of them too.
pub fn bound_pool(
    tx: &Transaction<'_>,
    authority: Authority,
    pool: PoolId,
    percent: i64,
) -> Result<()> {
    authority.require_platform(tx)?;
    if !(1..=100).contains(&percent) {
        return Err(Error::InvalidInput(BOUND_PERCENT));
    }
    let changed = tx.execute(
        "UPDATE pools SET hold_percent = ?2 WHERE id = ?1",
        params![pool.as_bytes(), percent],
    )?;
    if changed == 0 {
        return Err(Error::NotFound);
    }
    audit_about(
        tx,
        Event::PoolBounded,
        authority.actor(),
        About::Pool(pool),
        authority.host_local(),
        Some(&percent.to_string()),
    )
}

pub const BOUND_PERCENT: &str = "percent: from 1 to 100";

/// A repository's own value instead of its pools'; `None` goes back to theirs. It cannot take anything from another
/// organization: those are kept apart by the pool's.
pub fn bound_repository(
    tx: &Transaction<'_>,
    authority: Authority,
    repo: RepoId,
    percent: Option<i64>,
    now: UnixMillis,
) -> Result<()> {
    let tenant = crate::sources::administered(tx, authority, repo)?;
    if percent.is_some_and(|percent| !(1..=100).contains(&percent)) {
        return Err(Error::InvalidInput(BOUND_PERCENT));
    }
    let changed = tx.execute(
        "UPDATE repos SET hold_percent = ?2 WHERE id = ?1 AND hold_percent IS NOT ?2",
        params![repo.as_bytes(), percent],
    )?;
    if changed != 0 {
        tx.execute(
            "INSERT INTO source_audit(tenant_id, repo_id, version, actor, action, at_ms)
             VALUES (?1, ?2, COALESCE((SELECT version FROM source_bindings WHERE repo_id = ?2), 0), ?3, 'bound', ?4)",
            params![
                tenant.as_bytes(),
                repo.as_bytes(),
                authority.actor().map(|user| *user.as_bytes()),
                now.0
            ],
        )?;
    }
    Ok(())
}

pub fn repository_bound(conn: &Connection, repo: RepoId) -> Result<Option<i64>> {
    conn.prepare_cached("SELECT hold_percent FROM repos WHERE id = ?1")?
        .query_row([repo.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::NotFound)
}

#[derive(Debug, PartialEq, Eq)]
pub struct PoolRecord {
    pub id: PoolId,
    pub name: String,
    pub kind: PoolKind,
    /// What of each worker is this organization's alone.
    pub share: Option<Capacity>,
    pub hold_percent: i64,
}

pub fn pools_for_tenant(
    conn: &Connection,
    authority: Authority,
    tenant: TenantId,
) -> Result<Vec<PoolRecord>> {
    if authority.require_platform(conn).is_err() {
        let principal = authority.principal().ok_or(Error::NotFound)?;
        crate::auth::get_namespace_by_id(conn, principal, tenant).map_err(|_| Error::NotFound)?;
    }
    let mut stmt = conn.prepare_cached(
        "SELECT p.id, p.name, p.kind, p.owner_tenant_id, g.share_cpu_millis,
                g.share_memory_bytes, g.share_disk_bytes, p.hold_percent FROM pools p
         LEFT JOIN pool_grants g ON g.pool_id = p.id AND g.tenant_id = ?1
         WHERE p.owner_tenant_id = ?1 OR g.tenant_id IS NOT NULL
         ORDER BY p.name",
    )?;
    let rows = stmt.query_map([tenant.as_bytes()], |r| {
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, Option<[u8; 16]>>(3)?,
            share_of(r.get(4)?, r.get(5)?, r.get(6)?),
            r.get(7)?,
        ))
    })?;
    rows.map(|row| {
        let row = row?;
        Ok(PoolRecord {
            share: row.4,
            hold_percent: row.5,
            id: PoolId::from_bytes(row.0).map_err(|_| Error::Corrupt("pool id"))?,
            name: row.1,
            kind: match (row.2, row.3) {
                (0, Some(owner)) => PoolKind::Dedicated(
                    TenantId::from_bytes(owner).map_err(|_| Error::Corrupt("tenant_id"))?,
                ),
                (1, None) => PoolKind::Shared,
                _ => return Err(Error::Corrupt("pools.kind")),
            },
        })
    })
    .collect()
}
