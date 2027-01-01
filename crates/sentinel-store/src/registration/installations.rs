//! Which organization an installation of the GitHub App belongs to.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{GithubAppId, InstallationId, TenantId, UnixMillis, UserId, auth::Principal};

use super::{InstallationBinding, policy};
use crate::{
    Error, Result,
    local_auth::{About, Event, audit, audit_about},
};

pub fn record_installation(
    tx: &Transaction<'_>,
    app: GithubAppId,
    external_id: &str,
    account_login: &str,
    now: UnixMillis,
) -> Result<InstallationId> {
    if external_id.is_empty() || external_id.len() > 64 {
        return Err(Error::InvalidInput("installation identity"));
    }
    if account_login.is_empty() || account_login.len() > 128 {
        return Err(Error::InvalidInput("installation account"));
    }
    let id = InstallationId::new();
    tx.execute(
        "INSERT INTO installations(id, app_id, external_id, account_login, first_seen_ms)
         VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(app_id, external_id) DO NOTHING",
        params![
            id.as_bytes(),
            app.as_bytes(),
            external_id,
            account_login,
            now.0
        ],
    )?;
    let stored: [u8; 16] = tx
        .prepare_cached("SELECT id FROM installations WHERE app_id = ?1 AND external_id = ?2")?
        .query_row(params![app.as_bytes(), external_id], |r| r.get(0))?;
    InstallationId::from_bytes(stored).map_err(|_| Error::Corrupt("installation id"))
}

/// The organization whose own App the installation is of; `None` for the shared App. `Forbidden` for any other
/// organization than that one.
fn app_owner(
    tx: &Transaction<'_>,
    installation: InstallationId,
    tenant: TenantId,
) -> Result<Option<TenantId>> {
    let owner: Option<Option<[u8; 16]>> = tx
        .prepare_cached(
            "SELECT a.tenant_id FROM installations i JOIN github_apps a ON a.id = i.app_id
             WHERE i.id = ?1 AND a.removed_ms IS NULL",
        )?
        .query_row([installation.as_bytes()], |r| r.get(0))
        .optional()?;
    match owner {
        None => Err(Error::Conflict),
        Some(Some(owner)) if owner != *tenant.as_bytes() => Err(Error::Forbidden),
        Some(owner) => Ok(owner.map(|_| tenant)),
    }
}

/// Who may connect a GitHub account through the shared App is the platform's decision; an organization's own App is its
/// administrators' business.
pub fn bind_installation(
    tx: &Transaction<'_>,
    principal: Principal,
    installation: InstallationId,
    tenant: TenantId,
    now: UnixMillis,
) -> Result<()> {
    let own = app_owner(tx, installation, tenant)?.is_some();
    if crate::auth::require_platform_admin(tx, principal).is_err() {
        if !own && policy(tx)?.installation_binding != InstallationBinding::TenantAdmins {
            return Err(Error::Forbidden);
        }
        crate::auth::require_tenant_admin(tx, principal, tenant)?;
    }
    let bound = tx.execute(
        "UPDATE installations SET tenant_id = ?2, bound_by = ?3, bound_ms = ?4
         WHERE id = ?1 AND tenant_id IS NULL",
        params![
            installation.as_bytes(),
            tenant.as_bytes(),
            principal.user.as_bytes(),
            now.0
        ],
    )?;
    if bound == 0 {
        return Err(Error::Conflict);
    }
    audit_about(
        tx,
        Event::InstallationBound,
        Some(principal.user),
        About::Tenant(tenant),
        false,
        None,
    )
}

/// Host-local: returns the installation to known but unbound, so another tenant can bind it.
pub fn unbind_installation_trusted(
    tx: &Transaction<'_>,
    installation: InstallationId,
    now: UnixMillis,
) -> Result<()> {
    release_installation(tx, installation, None, now)?;
    audit(tx, Event::InstallationUnbound, None, None, true, None)
}

pub(crate) fn release_installation(
    tx: &Transaction<'_>,
    installation: InstallationId,
    actor: Option<UserId>,
    now: UnixMillis,
) -> Result<()> {
    let tenant: Option<[u8; 16]> = tx
        .prepare_cached("SELECT tenant_id FROM installations WHERE id = ?1")?
        .query_row([installation.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::NotFound)?;
    let tenant = TenantId::from_bytes(tenant.ok_or(Error::NotFound)?)
        .map_err(|_| Error::Corrupt("tenant_id"))?;
    crate::forge_repos::lose_where(tx, installation.as_bytes(), None, now)?;
    tx.execute(
        "UPDATE installations SET tenant_id = NULL, bound_by = NULL, bound_ms = NULL, follow = 0 WHERE id = ?1",
        [installation.as_bytes()],
    )?;
    crate::github_members::installation_released(tx, tenant, actor, now)
}

#[derive(Debug, PartialEq, Eq)]
pub struct InstallationRecord {
    pub id: InstallationId,
    pub app: GithubAppId,
    pub external_id: String,
    pub account_login: String,
    pub tenant: Option<TenantId>,
}

pub fn bind_installation_trusted(
    tx: &Transaction<'_>,
    installation: InstallationId,
    tenant: TenantId,
    now: UnixMillis,
) -> Result<()> {
    let known: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM installations i JOIN tenants t ON t.id = ?2 AND t.active = 1 WHERE i.id = ?1)",
        params![installation.as_bytes(), tenant.as_bytes()],
        |r| r.get(0),
    )?;
    if !known {
        return Err(Error::NotFound);
    }
    app_owner(tx, installation, tenant)?;
    let bound = tx.execute(
        "UPDATE installations SET tenant_id = ?2, bound_by = NULL, bound_ms = ?3
         WHERE id = ?1 AND tenant_id IS NULL",
        params![installation.as_bytes(), tenant.as_bytes(), now.0],
    )?;
    if bound == 0 {
        return Err(Error::Conflict);
    }
    audit_about(
        tx,
        Event::InstallationBound,
        None,
        About::Tenant(tenant),
        true,
        None,
    )
}

pub fn installation_tenant(
    conn: &Connection,
    app: GithubAppId,
    external_id: &str,
) -> Result<Option<TenantId>> {
    let bytes: Option<[u8; 16]> = conn
        .prepare_cached(
            "SELECT tenant_id FROM installations
             WHERE app_id = ?1 AND external_id = ?2 AND suspended = 0",
        )?
        .query_row(params![app.as_bytes(), external_id], |r| r.get(0))
        .optional()?
        .ok_or(Error::NotFound)?;
    match bytes {
        Some(bytes) => Ok(Some(
            TenantId::from_bytes(bytes).map_err(|_| Error::Corrupt("tenant_id"))?,
        )),
        None => Ok(None),
    }
}

pub fn installations(
    conn: &Connection,
    principal: Principal,
    limit: u16,
) -> Result<Vec<InstallationRecord>> {
    if !(1..=100).contains(&limit) {
        return Err(Error::InvalidInput("page size"));
    }
    crate::auth::require_platform_admin(conn, principal)?;
    let mut stmt = conn.prepare_cached(
        "SELECT id, app_id, external_id, account_login, tenant_id FROM installations
         ORDER BY first_seen_ms, id LIMIT ?1",
    )?;
    let rows = stmt.query_map([limit], |r| {
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            r.get::<_, [u8; 16]>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, Option<[u8; 16]>>(4)?,
        ))
    })?;
    rows.map(|row| {
        let row = row?;
        Ok(InstallationRecord {
            id: InstallationId::from_bytes(row.0).map_err(|_| Error::Corrupt("installation id"))?,
            app: GithubAppId::from_bytes(row.1).map_err(|_| Error::Corrupt("github_apps.id"))?,
            external_id: row.2,
            account_login: row.3,
            tenant: match row.4 {
                Some(b) => Some(TenantId::from_bytes(b).map_err(|_| Error::Corrupt("tenant_id"))?),
                None => None,
            },
        })
    })
    .collect()
}
