//! Which repositories may use a secret of their organization, and which jobs wait for an approval.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{RepoId, SecretId, TenantId, UnixMillis, auth::Principal};

use super::{
    Audit, Guard, Metadata, Scope, audit, lookup, name_valid, scope_owner, tenant_secret_admin,
};
use crate::{Error, Result, auth};

pub fn allow_repo(
    tx: &Transaction<'_>,
    principal: Principal,
    tenant: TenantId,
    name: &str,
    repo: RepoId,
    allow: bool,
    now: UnixMillis,
) -> Result<()> {
    tenant_secret_admin(tx, principal, tenant)?;
    if !name_valid(name) {
        return Err(Error::InvalidInput("secret name"));
    }
    let meta = lookup(tx, tenant, None, name)?;
    let owner: [u8; 16] = tx
        .prepare_cached("SELECT tenant_id FROM repos WHERE id=?1")?
        .query_row([repo.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::NotFound)?;
    let owner = TenantId::from_bytes(owner).map_err(|_| Error::Corrupt("repo owner"))?;
    if owner != tenant {
        return Err(Error::NotFound);
    }
    if meta.all_repos {
        // There is no list to change, and taking one repository off would silently make one.
        return Err(Error::Conflict);
    }
    let changed = if allow {
        if !meta.active {
            return Err(Error::NotFound);
        }
        tx.prepare_cached(
            "INSERT INTO secret_repo_allow(secret_id,tenant_id,repo_id,granted_ms)
             VALUES(?1,?2,?3,?4) ON CONFLICT(secret_id,repo_id) DO NOTHING",
        )?
        .execute(params![
            meta.id.as_bytes(),
            tenant.as_bytes(),
            repo.as_bytes(),
            now.0
        ])?
    } else {
        let removed = tx
            .prepare_cached("DELETE FROM secret_repo_allow WHERE secret_id=?1 AND repo_id=?2")?
            .execute(params![meta.id.as_bytes(), repo.as_bytes()])?;
        tx.prepare_cached("DELETE FROM secret_bindings WHERE secret_id=?1 AND repo_id=?2")?
            .execute(params![meta.id.as_bytes(), repo.as_bytes()])?;
        removed
    };
    if changed == 0 {
        return Ok(());
    }
    audit(
        tx,
        &meta,
        Audit {
            repo: Some(repo),
            actor: Some(principal.user),
            attempt: None,
            action: if allow { "allow" } else { "deny" },
            result: "ok",
        },
        now,
    )
}

/// Gives a secret of the organization to every repository, those added later too, or back to chosen ones. `keep` starts the
/// list with every repository there is, so that no job loses it; without it nobody may use the secret until chosen.
pub fn allow_all(
    tx: &Transaction<'_>,
    principal: Principal,
    tenant: TenantId,
    name: &str,
    all: bool,
    keep: bool,
    now: UnixMillis,
) -> Result<Metadata> {
    tenant_secret_admin(tx, principal, tenant)?;
    if !name_valid(name) {
        return Err(Error::InvalidInput("secret name"));
    }
    let mut meta = lookup(tx, tenant, None, name)?;
    if !meta.active {
        return Err(Error::NotFound);
    }
    if meta.all_repos == all {
        return Ok(meta);
    }
    let id = meta.id.as_bytes();
    if all {
        for sql in [
            "DELETE FROM secret_bindings WHERE secret_id=?1",
            "DELETE FROM secret_repo_allow WHERE secret_id=?1",
        ] {
            tx.prepare_cached(sql)?.execute([id])?;
        }
    }
    tx.prepare_cached("UPDATE secrets SET all_repos=?2 WHERE id=?1")?
        .execute(params![id, all])?;
    if !all && keep {
        // A repository with a secret of this name of its own was not given this one, and would not know which is meant.
        tx.prepare_cached(
            "INSERT INTO secret_repo_allow(secret_id,tenant_id,repo_id,granted_ms)
             SELECT ?1,r.tenant_id,r.id,?4 FROM repos r WHERE r.tenant_id=?2 AND NOT EXISTS(
                 SELECT 1 FROM secrets o WHERE o.scope_repo_id=r.id AND o.name=?3 AND o.active=1)",
        )?
        .execute(params![id, tenant.as_bytes(), name, now.0])?;
        tx.prepare_cached(
            "INSERT INTO secret_bindings(tenant_id,repo_id,job,step,name,secret_id,override_tenant,created_ms)
             SELECT tenant_id,repo_id,'','',?2,?1,0,?3 FROM secret_repo_allow WHERE secret_id=?1
             ON CONFLICT DO NOTHING",
        )?
        .execute(params![id, name, now.0])?;
    }
    meta.all_repos = all;
    audit(
        tx,
        &meta,
        Audit {
            repo: None,
            actor: Some(principal.user),
            attempt: None,
            action: if all { "allow-all" } else { "allow-chosen" },
            result: "ok",
        },
        now,
    )?;
    Ok(meta)
}

/// Says who must have approved a job before it gets the secret. Whoever may write the secret can ask for more; only an
/// administrator of the organization can ask for less, with a fresh proof of who they are.
pub fn require_approval(
    tx: &Transaction<'_>,
    authority: &auth::Authority,
    scope: Scope,
    name: &str,
    guard: Guard,
    now: UnixMillis,
) -> Result<Metadata> {
    let principal = authority.principal().ok_or(Error::Forbidden)?;
    let (tenant, repo) = scope_owner(tx, principal, scope, true)?;
    if !name_valid(name) {
        return Err(Error::InvalidInput("secret name"));
    }
    let mut meta = lookup(tx, tenant, repo, name)?;
    if !meta.active {
        return Err(Error::NotFound);
    }
    if guard == meta.guard {
        return Ok(meta);
    }
    if guard < meta.guard {
        tenant_secret_admin(tx, principal, tenant).map_err(|e| match e {
            Error::NotFound => Error::Forbidden,
            e => e,
        })?;
        authority.require_fresh(tx)?;
    }
    tx.prepare_cached("UPDATE secrets SET approval=?2 WHERE id=?1")?
        .execute(params![meta.id.as_bytes(), guard as u8])?;
    meta.guard = guard;
    audit(
        tx,
        &meta,
        Audit {
            repo,
            actor: Some(principal.user),
            attempt: None,
            action: match guard {
                Guard::None => "approval-none",
                Guard::Admins => "approval-admins",
                Guard::NotAuthor => "approval-not-author",
            },
            result: "ok",
        },
        now,
    )?;
    Ok(meta)
}

pub fn list_allowed(
    conn: &Connection,
    principal: Principal,
    tenant: TenantId,
    name: &str,
    after: Option<RepoId>,
    limit: u16,
) -> Result<Vec<(RepoId, String)>> {
    scope_owner(conn, principal, Scope::Tenant(tenant), false)?;
    if !name_valid(name) || !(1..=100).contains(&limit) {
        return Err(Error::InvalidInput("secret allowlist page"));
    }
    let meta = lookup(conn, tenant, None, name)?;
    let after = after.map_or([0u8; 16], |repo| *repo.as_bytes());
    let mut stmt = conn.prepare_cached(
        "SELECT a.repo_id,r.name FROM secret_repo_allow a JOIN repos r ON r.id=a.repo_id
         WHERE a.secret_id=?1 AND a.repo_id>?2 ORDER BY a.repo_id LIMIT ?3",
    )?;
    stmt.query_map(params![meta.id.as_bytes(), after, limit], |r| {
        Ok((r.get::<_, [u8; 16]>(0)?, r.get::<_, String>(1)?))
    })?
    .map(|row| {
        let (id, name) = row?;
        Ok((
            RepoId::from_bytes(id).map_err(|_| Error::Corrupt("repo id"))?,
            name,
        ))
    })
    .collect()
}

/// The names of the organization's secrets that every job of this repository gets without a binding, for whoever may see
/// its bindings.
pub fn given_to_all(conn: &Connection, principal: Principal, repo: RepoId) -> Result<Vec<String>> {
    scope_owner(conn, principal, Scope::Repo(repo), false)?;
    let mut stmt = conn.prepare_cached(
        "SELECT s.name FROM repos r JOIN secrets s ON s.tenant_id=r.tenant_id AND s.scope_repo_id IS NULL
         WHERE r.id=?1 AND s.active=1 AND s.all_repos=1 AND NOT EXISTS(
             SELECT 1 FROM secrets o WHERE o.scope_repo_id=r.id AND o.name=s.name AND o.active=1)
         ORDER BY s.name LIMIT 1000",
    )?;
    Ok(stmt
        .query_map([repo.as_bytes()], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

pub(super) fn allowed_in(conn: &Connection, secret: SecretId, repo: RepoId) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM secret_repo_allow WHERE secret_id=?1 AND repo_id=?2)",
        )?
        .query_row(params![secret.as_bytes(), repo.as_bytes()], |r| r.get(0))?)
}

/// Whether the organization gives this repository a secret of that name, by its list or as one for all.
pub(crate) fn given_by_tenant(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    name: &str,
) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM secrets s WHERE s.tenant_id=?1 AND s.scope_repo_id IS NULL AND s.name=?3
                 AND s.active=1 AND (s.all_repos=1 OR EXISTS(
                     SELECT 1 FROM secret_repo_allow a WHERE a.secret_id=s.id AND a.repo_id=?2)))",
        )?
        .query_row(
            params![tenant.as_bytes(), repo.as_bytes(), name],
            |r| r.get(0),
        )?)
}

pub(crate) fn tenant_name_exists(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    name: &str,
) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM secrets s JOIN secret_repo_allow a ON a.secret_id=s.id AND a.repo_id=?2
             WHERE s.tenant_id=?1 AND s.scope_repo_id IS NULL AND s.name=?3 AND s.active=1)",
        )?
        .query_row(
            params![tenant.as_bytes(), repo.as_bytes(), name],
            |r| r.get(0),
        )?)
}
