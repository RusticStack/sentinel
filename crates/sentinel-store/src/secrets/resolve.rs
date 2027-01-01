//! Which secret, and which version of it, a job gets under a name.

use rusqlite::{Connection, OptionalExtension, params};
use sentinel_core::{RepoId, SecretId, TenantId};

use super::{
    Guard, Scope, allowed::allowed_in, name_valid, selector_valid, tenant_name_exists,
    tenant_name_exists_repo,
};
use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub secret: SecretId,
    pub version: u64,
    pub scope: Scope,
    pub name: String,
    pub guard: Guard,
}

pub(super) struct Refused {
    pub(super) secret: Option<SecretId>,
    pub(super) version: u64,
    pub(super) denied: bool,
}

impl Refused {
    pub(super) fn error(&self) -> Error {
        if self.denied {
            Error::Conflict
        } else {
            Error::NotFound
        }
    }
}

pub fn resolve(
    conn: &Connection,
    repo: RepoId,
    job: &str,
    step: &str,
    name: &str,
) -> Result<Resolved> {
    resolve_detail(conn, repo, job, step, name)?.map_err(|refused| refused.error())
}

type BindingRow = (
    [u8; 16],
    [u8; 16],
    Option<[u8; 16]>,
    i64,
    bool,
    bool,
    bool,
    u8,
);

pub(super) fn resolve_detail(
    conn: &Connection,
    repo: RepoId,
    job: &str,
    step: &str,
    name: &str,
) -> Result<std::result::Result<Resolved, Refused>> {
    // A job of a matrix is called `build (17)`, and a binding names what the pipeline declares.
    let job = job.split_once(" (").map_or(job, |(declared, _)| declared);
    if !name_valid(name) || !selector_valid(job) || !selector_valid(step) || job.is_empty() {
        return Err(Error::InvalidInput("secret selector"));
    }
    let row: Option<BindingRow> = conn
        .prepare_cached(
            "SELECT s.id,s.tenant_id,s.scope_repo_id,s.current_version,s.active,b.override_tenant,
                    EXISTS(SELECT 1 FROM secret_versions v WHERE v.secret_id=s.id
                           AND v.version=s.current_version AND v.revoked=0),s.approval
             FROM secret_bindings b JOIN secrets s ON s.id=b.secret_id
             JOIN repos r ON r.id=b.repo_id AND r.tenant_id=b.tenant_id
             JOIN tenants t ON t.id=r.tenant_id AND t.active=1
             WHERE b.repo_id=?1 AND b.name=?2 AND (b.job=?3 OR b.job='') AND (b.step=?4 OR b.step='')
             ORDER BY (b.job=?3) DESC,(b.step=?4 AND b.step!='') DESC LIMIT 1",
        )?
        .query_row(params![repo.as_bytes(), name, job, step], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        })
        .optional()?;
    let Some(row) = row else {
        if let Some(reached) = for_all(conn, repo, name)? {
            return Ok(reached);
        }
        return Ok(Err(Refused {
            secret: None,
            version: 0,
            denied: false,
        }));
    };
    let id = SecretId::from_bytes(row.0).map_err(|_| Error::Corrupt("secret id"))?;
    let tenant = TenantId::from_bytes(row.1).map_err(|_| Error::Corrupt("secret tenant"))?;
    let version = row.3 as u64;
    let refused = |denied| {
        Ok(Err(Refused {
            secret: Some(id),
            version,
            denied,
        }))
    };
    let scope = if let Some(bytes) = row.2 {
        Scope::Repo(RepoId::from_bytes(bytes).map_err(|_| Error::Corrupt("secret repo"))?)
    } else {
        Scope::Tenant(tenant)
    };
    if !row.4 {
        // What is bound is deleted: the job is as good as unbound.
        return Ok(for_all(conn, repo, name)?.unwrap_or(Err(Refused {
            secret: Some(id),
            version,
            denied: false,
        })));
    }
    match scope {
        Scope::Tenant(_) => {
            if !allowed_in(conn, id, repo)? || tenant_name_exists_repo(conn, repo, name)? {
                return refused(true);
            }
        }
        Scope::Repo(_) => {
            if !row.5 && tenant_name_exists(conn, tenant, repo, name)? {
                return refused(true);
            }
        }
    }
    if !row.6 {
        return refused(false);
    }
    Ok(Ok(Resolved {
        secret: id,
        version,
        scope,
        name: name.to_owned(),
        guard: Guard::decode(row.7)?,
    }))
}

/// What a job that names it gets without a binding: the organization's secret for all repositories, unless the repository
/// has one of that name of its own.
pub(super) fn for_all(
    conn: &Connection,
    repo: RepoId,
    name: &str,
) -> Result<Option<std::result::Result<Resolved, Refused>>> {
    type Row = ([u8; 16], [u8; 16], i64, bool, u8);
    let row: Option<Row> = conn
        .prepare_cached(
            "SELECT s.id,s.tenant_id,s.current_version,
                    EXISTS(SELECT 1 FROM secret_versions v WHERE v.secret_id=s.id
                           AND v.version=s.current_version AND v.revoked=0),s.approval
             FROM repos r JOIN tenants t ON t.id=r.tenant_id AND t.active=1
             JOIN secrets s ON s.tenant_id=r.tenant_id AND s.scope_repo_id IS NULL AND s.name=?2
             WHERE r.id=?1 AND s.active=1 AND s.all_repos=1 AND NOT EXISTS(
                 SELECT 1 FROM secrets o WHERE o.scope_repo_id=r.id AND o.name=?2 AND o.active=1)",
        )?
        .query_row(params![repo.as_bytes(), name], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .optional()?;
    let Some((id, tenant, version, usable, guard)) = row else {
        return Ok(None);
    };
    let secret = SecretId::from_bytes(id).map_err(|_| Error::Corrupt("secret id"))?;
    let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("secret tenant"))?;
    let version = version as u64;
    Ok(Some(if usable {
        Ok(Resolved {
            secret,
            version,
            scope: Scope::Tenant(tenant),
            name: name.to_owned(),
            guard: Guard::decode(guard)?,
        })
    } else {
        Err(Refused {
            secret: Some(secret),
            version,
            denied: false,
        })
    }))
}

pub(super) fn declared_targets(
    compiled: &sentinel_pipeline::CompiledJob,
) -> impl Iterator<Item = (&str, &str)> {
    compiled
        .spec
        .registry_auth
        .iter()
        .map(|name| ("", name.as_str()))
        .chain(compiled.spec.steps.iter().flat_map(|step| {
            step.secrets
                .iter()
                .chain(step.secret_files.iter().map(|file| &file.name))
                .map(|name| (step.id.as_str(), name.as_str()))
        }))
}

/// The secrets the job names that go only to an approved one, each once, with the strictest rule it meets.
pub(crate) fn guarded(
    conn: &Connection,
    repo: RepoId,
    compiled: &sentinel_pipeline::CompiledJob,
) -> Result<Vec<(String, Guard)>> {
    let mut found: Vec<(String, Guard)> = Vec::new();
    for (step, name) in declared_targets(compiled) {
        let Ok(resolved) = resolve_detail(conn, repo, &compiled.name, step, name)? else {
            continue;
        };
        if resolved.guard == Guard::None {
            continue;
        }
        match found.iter_mut().find(|(known, _)| known == name) {
            Some((_, guard)) => *guard = resolved.guard.max(*guard),
            None => found.push((name.to_owned(), resolved.guard)),
        }
    }
    Ok(found)
}
