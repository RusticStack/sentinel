use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{
    RepoId, SecretId, TenantId, UnixMillis, UserId,
    auth::{Permissions, Principal},
};

use super::{
    Audit, Scope, allowed::allowed_in, audit, decode, lookup, metadata_row, name_valid,
    scope_owner, selector_valid, tenant_name_exists, tenant_name_exists_repo,
};
use crate::{Error, Result, auth};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub repo: RepoId,
    pub job: String,
    pub step: String,
    pub name: String,
    pub secret: SecretId,
    pub override_tenant: bool,
}

pub fn bind(
    tx: &Transaction<'_>,
    principal: Principal,
    binding: &Binding,
    now: UnixMillis,
) -> Result<()> {
    let tenant = auth::require_repo(tx, principal, binding.repo, Permissions::WRITE_SECRETS)?;
    bind_owned(tx, principal.user, tenant, binding, now)
}

#[allow(clippy::too_many_arguments)]
pub fn bind_named(
    tx: &Transaction<'_>,
    principal: Principal,
    repo: RepoId,
    job: &str,
    step: &str,
    name: &str,
    from_tenant: bool,
    override_tenant: bool,
    now: UnixMillis,
) -> Result<Binding> {
    let tenant = auth::require_repo(tx, principal, repo, Permissions::WRITE_SECRETS)?;
    if !name_valid(name) {
        return Err(Error::InvalidInput("secret binding"));
    }
    let source = lookup(tx, tenant, (!from_tenant).then_some(repo), name)?;
    let binding = Binding {
        repo,
        job: job.to_owned(),
        step: step.to_owned(),
        name: name.to_owned(),
        secret: source.id,
        override_tenant,
    };
    bind_owned(tx, principal.user, tenant, &binding, now)?;
    Ok(binding)
}

pub(crate) fn bind_owned(
    tx: &Transaction<'_>,
    actor: UserId,
    tenant: TenantId,
    binding: &Binding,
    now: UnixMillis,
) -> Result<()> {
    if !name_valid(&binding.name)
        || !selector_valid(&binding.job)
        || !selector_valid(&binding.step)
        || (binding.job.is_empty() && !binding.step.is_empty())
    {
        return Err(Error::InvalidInput("secret binding"));
    }
    let row = tx
        .prepare_cached(
            "SELECT id,tenant_id,scope_repo_id,name,current_version,active,created_ms,updated_ms,all_repos,approval
             FROM secrets WHERE id=?1",
        )?
        .query_row([binding.secret.as_bytes()], metadata_row)
        .optional()?
        .ok_or(Error::NotFound)?;
    let meta = decode(row)?;
    if meta.tenant != tenant
        || !meta.active
        || meta.name != binding.name
        || meta.repo.is_some_and(|r| r != binding.repo)
    {
        return Err(Error::NotFound);
    }
    if meta.repo.is_none() {
        if meta.all_repos {
            // Every job that names it gets it already, and a binding to one job would look as if the others did not.
            return Err(Error::Conflict);
        }
        if !allowed_in(tx, meta.id, binding.repo)? || binding.override_tenant {
            return Err(Error::NotFound);
        }
        if tenant_name_exists_repo(tx, binding.repo, &binding.name)? {
            return Err(Error::Conflict);
        }
    } else if !binding.override_tenant
        && tenant_name_exists(tx, tenant, binding.repo, &binding.name)?
    {
        return Err(Error::Conflict);
    }
    tx.prepare_cached(
        "DELETE FROM secret_bindings WHERE repo_id=?1 AND job=?2 AND step=?3 AND name=?4",
    )?
    .execute(params![
        binding.repo.as_bytes(),
        binding.job,
        binding.step,
        binding.name
    ])?;
    tx.prepare_cached(
        "INSERT INTO secret_bindings(tenant_id,repo_id,job,step,name,secret_id,override_tenant,created_ms)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
    )?
    .execute(params![
        tenant.as_bytes(),
        binding.repo.as_bytes(),
        binding.job,
        binding.step,
        binding.name,
        meta.id.as_bytes(),
        binding.override_tenant,
        now.0
    ])?;
    audit(
        tx,
        &meta,
        Audit {
            repo: Some(binding.repo),
            actor: Some(actor),
            attempt: None,
            action: "bind",
            result: "ok",
        },
        now,
    )
}

pub fn unbind(
    tx: &Transaction<'_>,
    principal: Principal,
    repo: RepoId,
    job: &str,
    step: &str,
    name: &str,
    now: UnixMillis,
) -> Result<()> {
    auth::require_repo(tx, principal, repo, Permissions::WRITE_SECRETS)?;
    if !name_valid(name) || !selector_valid(job) || !selector_valid(step) {
        return Err(Error::InvalidInput("secret binding"));
    }
    let Some(secret) = tx
        .prepare_cached(
            "SELECT secret_id FROM secret_bindings WHERE repo_id=?1 AND job=?2 AND step=?3 AND name=?4",
        )?
        .query_row(params![repo.as_bytes(), job, step, name], |r| {
            r.get::<_, [u8; 16]>(0)
        })
        .optional()?
    else {
        return Ok(());
    };
    let secret = SecretId::from_bytes(secret).map_err(|_| Error::Corrupt("secret id"))?;
    let meta = decode(
        tx.prepare_cached(
            "SELECT id,tenant_id,scope_repo_id,name,current_version,active,created_ms,updated_ms,all_repos,approval
             FROM secrets WHERE id=?1",
        )?
        .query_row([secret.as_bytes()], metadata_row)?,
    )?;
    tx.prepare_cached(
        "DELETE FROM secret_bindings WHERE repo_id=?1 AND job=?2 AND step=?3 AND name=?4",
    )?
    .execute(params![repo.as_bytes(), job, step, name])?;
    audit(
        tx,
        &meta,
        Audit {
            repo: Some(repo),
            actor: Some(principal.user),
            attempt: None,
            action: "unbind",
            result: "ok",
        },
        now,
    )
}

pub fn list_bindings(
    conn: &Connection,
    principal: Principal,
    repo: RepoId,
    after: Option<(&str, &str, &str)>,
    limit: u16,
) -> Result<Vec<Binding>> {
    scope_owner(conn, principal, Scope::Repo(repo), false)?;
    if !(1..=100).contains(&limit)
        || after.is_some_and(|(j, s, n)| !selector_valid(j) || !selector_valid(s) || !name_valid(n))
    {
        return Err(Error::InvalidInput("binding page"));
    }
    let (job, step, name) = after.unwrap_or(("", "", ""));
    let mut stmt=conn.prepare_cached("SELECT job,step,name,secret_id,override_tenant FROM secret_bindings WHERE repo_id=?1 AND (job,step,name)>(?2,?3,?4) ORDER BY job,step,name LIMIT ?5")?;
    stmt.query_map(params![repo.as_bytes(), job, step, name, limit], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, [u8; 16]>(3)?,
            r.get::<_, bool>(4)?,
        ))
    })?
    .map(|r| {
        let (job, step, name, id, override_tenant) = r?;
        Ok(Binding {
            repo,
            job,
            step,
            name,
            secret: SecretId::from_bytes(id).map_err(|_| Error::Corrupt("secret id"))?,
            override_tenant,
        })
    })
    .collect()
}
