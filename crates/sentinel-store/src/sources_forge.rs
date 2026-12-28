use crate::{Error, Result};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{
    GithubAppId, InstallationId, RepoId, RunnerPermissions, TenantId, UnixMillis, WritePermissions,
};

pub struct Snapshot<'a> {
    /// The App GitHub reported it to.
    pub app: GithubAppId,
    pub external_id: u64,
    pub account_id: u64,
    pub login: &'a str,
    pub personal: bool,
    pub suspended: bool,
    pub permissions_valid: bool,
    /// What runner mode needs, as this snapshot states it; a withdrawn permission is
    /// gone from here at the next refresh, which is what refuses a queued job at once.
    pub runner: RunnerPermissions,
    /// What the runner label pull request is written with, withdrawn the same way.
    pub write: WritePermissions,
    pub expected: u64,
}

struct Row {
    account: Option<i64>,
    personal: Option<i64>,
    login: String,
    suspended: i64,
    permissions_valid: i64,
    runner: i64,
    write: i64,
}

pub fn refresh(tx: &Transaction<'_>, s: Snapshot<'_>, now: UnixMillis) -> Result<InstallationId> {
    if s.external_id == 0
        || s.account_id == 0
        || s.account_id > i64::MAX as u64
        || s.expected >= i64::MAX as u64
    {
        return Err(Error::InvalidInput("installation snapshot"));
    }
    let id = crate::registration::record_installation(
        tx,
        s.app,
        &s.external_id.to_string(),
        s.login,
        now,
    )?;
    let old = tx.prepare_cached("SELECT account_id,account_personal,account_login,suspended,permissions_valid,runner_permissions,write_permissions FROM installations WHERE id=?1")?.query_row(
            [id.as_bytes()],
            |r| {
                Ok(Row {
                    account: r.get(0)?,
                    personal: r.get(1)?,
                    login: r.get(2)?,
                    suspended: r.get(3)?,
                    permissions_valid: r.get(4)?,
                    runner: r.get(5)?,
                    write: r.get(6)?,
                })
            },
        )
        .optional()?;
    let old_account = old.as_ref().and_then(|row| row.account);
    if old_account.is_some_and(|old| old != s.account_id as i64) {
        // A transfer never silently reauthorizes old source bindings.
        tx.prepare_cached("UPDATE source_bindings SET revoked=1,lost=0,version=version+1 WHERE installation_id=?1 AND (revoked=0 OR lost=1)")?.execute([id.as_bytes()])?;
    }
    // A no-op refresh must not bump the version, or every in-flight grant re-check would fail.
    if old.is_some_and(|row| {
        row.account == Some(s.account_id as i64)
            && row.personal == Some(i64::from(s.personal))
            && row.login == s.login
            && row.suspended == i64::from(s.suspended)
            && row.permissions_valid == i64::from(s.permissions_valid)
            && row.runner == i64::from(s.runner.bits())
            && row.write == i64::from(s.write.bits())
    }) {
        return Ok(id);
    }
    if tx.prepare_cached("UPDATE installations SET account_id=?2,account_personal=?3,account_login=?4,suspended=?5,permissions_valid=?6,runner_permissions=?8,write_permissions=?9,lifecycle_version=lifecycle_version+1 WHERE id=?1 AND lifecycle_version=?7")?.execute(params![id.as_bytes(),s.account_id as i64,s.personal,s.login,s.suspended,s.permissions_valid,s.expected as i64,i64::from(s.runner.bits()),i64::from(s.write.bits())])? != 1 { return Err(Error::Conflict); }
    Ok(id)
}

// Removal disables issuance at once; only a fresh API snapshot may re-enable it.
pub fn remove(tx: &Transaction<'_>, id: InstallationId) -> Result<()> {
    if tx.prepare_cached("UPDATE installations SET suspended=1,permissions_valid=0,runner_permissions=0,write_permissions=0,lifecycle_version=lifecycle_version+1 WHERE id=?1")?.execute([id.as_bytes()])? != 1 { return Err(Error::NotFound); }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub app: GithubAppId,
    /// Our id of the installation, unique where GitHub's is so only within its App.
    pub id: InstallationId,
    pub installation: u64,
    pub account: u64,
    pub repo: u64,
    pub lifecycle_version: i64,
}

pub fn grant(conn: &Connection, tenant: TenantId, repo: RepoId) -> Result<Grant> {
    type Row = ([u8; 16], [u8; 16], String, i64, i64, i64);
    let (app, id, installation, account, repo, version): Row = conn
        .prepare_cached(
            "SELECT i.app_id, i.id, i.external_id, i.account_id, b.forge_repo_id, i.lifecycle_version
             FROM source_bindings b
             JOIN installations i ON i.id = b.installation_id AND i.tenant_id = b.tenant_id
             JOIN tenants t ON t.id = b.tenant_id AND t.active = 1
             WHERE b.repo_id = ?1 AND b.tenant_id = ?2 AND b.revoked = 0 AND i.suspended = 0
               AND i.permissions_valid = 1",
        )?
        .query_row(params![repo.as_bytes(), tenant.as_bytes()], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })
        .optional()?
        .ok_or(Error::NotFound)?;
    Ok(Grant {
        app: GithubAppId::from_bytes(app).map_err(|_| Error::Corrupt("github_apps.id"))?,
        id: InstallationId::from_bytes(id).map_err(|_| Error::Corrupt("installation id"))?,
        installation: installation
            .parse()
            .map_err(|_| Error::Corrupt("installation id"))?,
        account: account as u64,
        repo: repo as u64,
        lifecycle_version: version,
    })
}

/// Whether the tenant has any installation it can act through: what a switch needs before it can
/// ask what that installation grants.
pub fn live_installation(conn: &Connection, tenant: TenantId) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM installations WHERE tenant_id = ?1 AND suspended = 0)",
        )?
        .query_row([tenant.as_bytes()], |r| r.get(0))?)
}
