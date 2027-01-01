mod allowed;
mod bindings;
mod delivery;
mod idempotency;
mod resolve;
mod values;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_auth::sealed::{Key, secret_context};
use sentinel_core::{
    ActionsImportId, AttemptId, RepoId, SecretId, TenantId, UnixMillis, UserId,
    auth::{Permissions, Principal},
};

use crate::{Error, Result, auth};

pub use allowed::{allow_all, allow_repo, given_to_all, list_allowed, require_approval};
pub(crate) use allowed::{given_by_tenant, tenant_name_exists};
pub(crate) use bindings::bind_owned;
pub use bindings::{Binding, bind, bind_named, list_bindings, unbind};
pub use delivery::{
    Login, PreparedDelivery, Refusal, audit_use, deliver, guarded_login, prepare_delivery,
    refuse_delivery, registry_auth,
};
#[cfg(test)]
pub(crate) use idempotency::PURGE_IDEMPOTENCY_SQL;
pub use idempotency::{Idempotency, idempotency_replay, idempotency_save, purge_idempotency};
pub(crate) use resolve::guarded;
pub use resolve::{Resolved, resolve};
pub use values::{Values, attempt_values};

pub const MAX_VALUE: usize = 65_536;

type MetadataRow = (
    [u8; 16],
    [u8; 16],
    Option<[u8; 16]>,
    String,
    i64,
    bool,
    i64,
    i64,
    bool,
    u8,
);

/// Who must have let a job go on before it gets a secret. What a job asks stands in the pipeline, which whoever pushes
/// writes, so what is enough stands with the secret.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Guard {
    #[default]
    None = 0,
    Admins = 1,
    /// An administrator who is known not to have caused the run.
    NotAuthor = 2,
}

impl Guard {
    pub const ALL: [Self; 3] = [Self::None, Self::Admins, Self::NotAuthor];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Admins => "admins",
            Self::NotAuthor => "not_author",
        }
    }

    fn decode(code: u8) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|guard| *guard as u8 == code)
            .ok_or(Error::Corrupt("secrets.approval"))
    }
}

pub struct Update<'a> {
    pub scope: Scope,
    pub name: &'a str,
    pub expected: u64,
    pub value: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Tenant(TenantId),
    Repo(RepoId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub id: SecretId,
    pub tenant: TenantId,
    pub repo: Option<RepoId>,
    pub name: String,
    pub version: u64,
    pub active: bool,
    pub created_ms: i64,
    pub updated_ms: i64,
    /// One of an organization that every job of every repository gets when it names it, also of repositories added later.
    pub all_repos: bool,
    pub guard: Guard,
}

pub(crate) fn name_valid(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=64).contains(&bytes.len())
        && !bytes[0].is_ascii_digit()
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

fn selector_valid(value: &str) -> bool {
    value.is_empty() || sentinel_pipeline::schema::valid_id(value)
}

fn tenant_secret_admin(conn: &Connection, principal: Principal, tenant: TenantId) -> Result<()> {
    if !principal.permissions.contains(Permissions::TENANT_ADMIN)
        || principal.repo.is_some()
        || principal.tenant.is_some_and(|id| id != tenant)
    {
        return Err(Error::NotFound);
    }
    let allowed: bool = conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM memberships m JOIN users u ON u.id=m.user_id
             JOIN tenants t ON t.id=m.tenant_id WHERE m.tenant_id=?1 AND m.user_id=?2
             AND m.role=3 AND u.kind=0 AND u.active=1 AND t.active=1)",
        )?
        .query_row(params![tenant.as_bytes(), principal.user.as_bytes()], |r| {
            r.get(0)
        })?;
    if allowed {
        Ok(())
    } else {
        Err(Error::NotFound)
    }
}

fn scope_owner(
    conn: &Connection,
    principal: Principal,
    scope: Scope,
    write: bool,
) -> Result<(TenantId, Option<RepoId>)> {
    match scope {
        Scope::Repo(repo) => {
            let tenant = if write {
                auth::require_repo(conn, principal, repo, Permissions::WRITE_SECRETS)?
            } else {
                auth::require_repo(conn, principal, repo, Permissions::READ).or_else(|e| {
                    if matches!(e, Error::NotFound) {
                        auth::require_repo(conn, principal, repo, Permissions::WRITE_SECRETS)
                    } else {
                        Err(e)
                    }
                })?
            };
            Ok((tenant, Some(repo)))
        }
        Scope::Tenant(tenant) => {
            if write {
                tenant_secret_admin(conn, principal, tenant)?;
            } else {
                auth::require_tenant_member(conn, principal, tenant, false).or_else(|e| {
                    if matches!(e, Error::NotFound) {
                        tenant_secret_admin(conn, principal, tenant)
                    } else {
                        Err(e)
                    }
                })?;
            }
            Ok((tenant, None))
        }
    }
}

// Authority is rechecked on every replay: a retry must not keep access after a grant is removed.
pub fn authorize(conn: &Connection, principal: Principal, scope: Scope, write: bool) -> Result<()> {
    scope_owner(conn, principal, scope, write).map(|_| ())
}

fn metadata_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MetadataRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
    ))
}
fn decode(row: MetadataRow) -> Result<Metadata> {
    Ok(Metadata {
        id: SecretId::from_bytes(row.0).map_err(|_| Error::Corrupt("secret id"))?,
        tenant: TenantId::from_bytes(row.1).map_err(|_| Error::Corrupt("secret tenant"))?,
        repo: row
            .2
            .map(RepoId::from_bytes)
            .transpose()
            .map_err(|_| Error::Corrupt("secret repo"))?,
        name: row.3,
        version: u64::try_from(row.4).map_err(|_| Error::Corrupt("secret version"))?,
        active: row.5,
        created_ms: row.6,
        updated_ms: row.7,
        all_repos: row.8,
        guard: Guard::decode(row.9)?,
    })
}

struct Audit<'a> {
    repo: Option<RepoId>,
    actor: Option<UserId>,
    attempt: Option<AttemptId>,
    action: &'a str,
    result: &'a str,
}
fn audit(tx: &Transaction<'_>, meta: &Metadata, event: Audit<'_>, now: UnixMillis) -> Result<()> {
    tx.prepare_cached(
        "INSERT INTO secret_audit(tenant_id,repo_id,secret_id,version,actor,attempt_id,action,result,at_ms)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
    )?
    .execute(params![
        meta.tenant.as_bytes(),
        event.repo.as_ref().map(RepoId::as_bytes),
        meta.id.as_bytes(),
        meta.version as i64,
        event.actor.as_ref().map(UserId::as_bytes),
        event.attempt.as_ref().map(AttemptId::as_bytes),
        event.action,
        event.result,
        now.0
    ])?;
    Ok(())
}

pub fn put(
    tx: &Transaction<'_>,
    principal: Principal,
    update: Update<'_>,
    key: &Key,
    now: UnixMillis,
) -> Result<Metadata> {
    let owner = scope_owner(tx, principal, update.scope, true)?;
    put_owned(tx, principal.user, owner, &update, None, key, now)
}

pub fn put_all<'a>(
    tx: &Transaction<'_>,
    principal: Principal,
    scope: Scope,
    entries: impl IntoIterator<Item = (&'a str, u64, &'a [u8])>,
    key: &Key,
    now: UnixMillis,
) -> Result<Vec<Metadata>> {
    let owner = scope_owner(tx, principal, scope, true)?;
    let entries = entries.into_iter();
    let mut out = Vec::with_capacity(entries.size_hint().0);
    for (name, expected, value) in entries {
        out.push(put_owned(
            tx,
            principal.user,
            owner,
            &Update {
                scope,
                name,
                expected,
                value,
            },
            None,
            key,
            now,
        )?);
    }
    Ok(out)
}

/// What a destroyed value is overwritten with; the schema's triggers hold every revoked version to it.
const DESTROYED: [u8; 46] = {
    let mut marker = [0; 46];
    marker[0] = 1;
    marker
};

/// Revokes one version of a secret, or all of them, and overwrites the ciphertext, freed pages included.
/// The write-ahead log keeps the old pages until its next checkpoint, and backups keep what they hold.
fn destroy(tx: &Transaction<'_>, secret: SecretId, version: Option<u64>) -> Result<usize> {
    tx.execute_batch("PRAGMA secure_delete = ON")?;
    let destroyed = tx
        .prepare_cached(
            "UPDATE secret_versions SET revoked=1,sealed=?3
             WHERE secret_id=?1 AND (?2 IS NULL OR version=?2) AND revoked=0",
        )
        .and_then(|mut statement| {
            statement.execute(params![
                secret.as_bytes(),
                version.map(|v| v as i64),
                DESTROYED
            ])
        });
    tx.execute_batch("PRAGMA secure_delete = OFF")?;
    Ok(destroyed?)
}

/// `import`: the import from GitHub Actions that brought the value.
pub(crate) fn put_owned(
    tx: &Transaction<'_>,
    actor: UserId,
    (tenant, repo): (TenantId, Option<RepoId>),
    update: &Update<'_>,
    import: Option<ActionsImportId>,
    key: &Key,
    now: UnixMillis,
) -> Result<Metadata> {
    let Update {
        name,
        expected,
        value,
        ..
    } = *update;
    if !name_valid(name)
        || !(sentinel_protocol::redact::MIN_SECRET_BYTES..=MAX_VALUE).contains(&value.len())
        || expected >= i64::MAX as u64
    {
        return Err(Error::InvalidInput("secret name, value or version"));
    }
    let current = match lookup(tx, tenant, repo, name) {
        Ok(meta) => Some(meta),
        Err(Error::NotFound) => None,
        Err(e) => return Err(e),
    };
    // A deleted name is free again, but its versions go on counting: the version is sealed into the value.
    let (id, created_ms, version) = match &current {
        None if expected == 0 => (SecretId::new(), now.0, 1),
        Some(meta) if meta.active && meta.version == expected => {
            (meta.id, meta.created_ms, expected + 1)
        }
        Some(meta) if !meta.active && expected == 0 => (meta.id, meta.created_ms, meta.version + 1),
        _ => return Err(Error::Conflict),
    };
    let context = secret_context(
        tenant.as_bytes(),
        repo.as_ref().map(RepoId::as_bytes),
        name,
        version,
    );
    let sealed = key.seal(&context, value);
    match &current {
        None => {
            tx.prepare_cached(
                "INSERT INTO secrets(id,tenant_id,scope_repo_id,name,current_version,created_ms,updated_ms)
                 VALUES(?1,?2,?3,?4,?5,?6,?6)",
            )?
            .execute(params![
                id.as_bytes(),
                tenant.as_bytes(),
                repo.as_ref().map(RepoId::as_bytes),
                name,
                version as i64,
                now.0
            ])?;
        }
        Some(meta) => {
            if !meta.active {
                // Who could use the deleted secret says nothing about who may use this one.
                for sql in [
                    "DELETE FROM secret_bindings WHERE secret_id=?1",
                    "DELETE FROM secret_repo_allow WHERE secret_id=?1",
                ] {
                    tx.prepare_cached(sql)?.execute([id.as_bytes()])?;
                }
            }
            tx.prepare_cached(
                "UPDATE secrets SET current_version=?2,updated_ms=?3,all_repos=all_repos AND active,
                    approval=approval*active,active=1
                 WHERE id=?1",
            )?
            .execute(params![id.as_bytes(), version as i64, now.0])?;
        }
    }
    tx.prepare_cached(
        "INSERT INTO secret_versions(secret_id,version,sealed,created_ms,import_id) VALUES(?1,?2,?3,?4,?5)",
    )?
    .execute(params![
        id.as_bytes(),
        version as i64,
        sealed,
        now.0,
        import.as_ref().map(ActionsImportId::as_bytes)
    ])?;
    let meta = Metadata {
        id,
        tenant,
        repo,
        name: name.to_owned(),
        version,
        active: true,
        created_ms,
        updated_ms: now.0,
        all_repos: current
            .as_ref()
            .is_some_and(|meta| meta.active && meta.all_repos),
        guard: current
            .as_ref()
            .filter(|meta| meta.active)
            .map_or_default(|meta| meta.guard),
    };
    audit(
        tx,
        &meta,
        Audit {
            repo,
            actor: Some(actor),
            attempt: None,
            action: if expected == 0 { "create" } else { "rotate" },
            result: "ok",
        },
        now,
    )?;
    Ok(meta)
}

pub fn describe(
    conn: &Connection,
    principal: Principal,
    scope: Scope,
    name: &str,
) -> Result<Metadata> {
    let (tenant, repo) = scope_owner(conn, principal, scope, false)?;
    if !name_valid(name) {
        return Err(Error::InvalidInput("secret name"));
    }
    lookup(conn, tenant, repo, name)
}

/// What the audit says of a secret, for a list of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recorded {
    /// The display name of who set the current version.
    pub updated_by: Option<String>,
    /// When a job was last given any version of it.
    pub last_used_ms: Option<i64>,
    /// GitHub's number of the run that brought the current version, for an imported one.
    pub actions_run: Option<u64>,
}

const SET_BY_SQL: &str = "SELECT u.display_name FROM secret_audit a JOIN users u ON u.id = a.actor
     WHERE a.secret_id = ?1 AND a.version = ?2 AND a.action IN ('create', 'rotate')";
const BROUGHT_BY_SQL: &str = "SELECT i.forge_run_id FROM secret_versions v
     JOIN actions_imports i ON i.id = v.import_id WHERE v.secret_id = ?1 AND v.version = ?2";
const LAST_USED_SQL: &str = "SELECT MAX(at_ms) FROM secret_audit
     WHERE secret_id = ?1 AND action = 'use' AND result = 'ok'";

/// Whoever holds the metadata was allowed to read it, and learns only a time about jobs of other repositories.
pub fn recorded(conn: &Connection, meta: &Metadata) -> Result<Recorded> {
    Ok(Recorded {
        updated_by: conn
            .prepare_cached(SET_BY_SQL)?
            .query_row(params![meta.id.as_bytes(), meta.version as i64], |r| {
                r.get(0)
            })
            .optional()?,
        last_used_ms: conn
            .prepare_cached(LAST_USED_SQL)?
            .query_row([meta.id.as_bytes()], |r| r.get(0))?,
        actions_run: conn
            .prepare_cached(BROUGHT_BY_SQL)?
            .query_row(params![meta.id.as_bytes(), meta.version as i64], |r| {
                Ok(r.get::<_, i64>(0)?.cast_unsigned())
            })
            .optional()?,
    })
}

pub(crate) fn lookup(
    conn: &Connection,
    tenant: TenantId,
    repo: Option<RepoId>,
    name: &str,
) -> Result<Metadata> {
    let row = match repo {
        None => conn
            .prepare_cached(
                "SELECT id,tenant_id,scope_repo_id,name,current_version,active,created_ms,updated_ms,all_repos,approval
                 FROM secrets WHERE tenant_id=?1 AND scope_repo_id IS NULL AND name=?2",
            )?
            .query_row(params![tenant.as_bytes(), name], metadata_row)
            .optional()?,
        Some(repo) => conn
            .prepare_cached(
                "SELECT id,tenant_id,scope_repo_id,name,current_version,active,created_ms,updated_ms,all_repos,approval
                 FROM secrets WHERE scope_repo_id=?1 AND name=?2 AND tenant_id=?3",
            )?
            .query_row(
                params![repo.as_bytes(), name, tenant.as_bytes()],
                metadata_row,
            )
            .optional()?,
    };
    decode(row.ok_or(Error::NotFound)?)
}

pub fn list(
    conn: &Connection,
    principal: Principal,
    scope: Scope,
    after: &str,
    limit: u16,
) -> Result<Vec<Metadata>> {
    let (tenant, repo) = scope_owner(conn, principal, scope, false)?;
    if !(1..=100).contains(&limit) || after.len() > 64 {
        return Err(Error::InvalidInput("secret page"));
    }
    let mut stmt = match repo {
        None => conn.prepare_cached(
            "SELECT id,tenant_id,scope_repo_id,name,current_version,active,created_ms,updated_ms,all_repos,approval
             FROM secrets WHERE tenant_id=?1 AND scope_repo_id IS NULL AND name>?2
             ORDER BY name LIMIT ?3",
        )?,
        Some(_) => conn.prepare_cached(
            "SELECT id,tenant_id,scope_repo_id,name,current_version,active,created_ms,updated_ms,all_repos,approval
             FROM secrets WHERE scope_repo_id=?1 AND name>?2 ORDER BY name LIMIT ?3",
        )?,
    };
    let owner: &[u8; 16] = match &repo {
        None => tenant.as_bytes(),
        Some(repo) => repo.as_bytes(),
    };
    stmt.query_map(params![owner, after, limit], metadata_row)?
        .map(|r| decode(r?))
        .collect()
}

pub fn delete(
    tx: &Transaction<'_>,
    principal: Principal,
    scope: Scope,
    name: &str,
    expected: u64,
    now: UnixMillis,
) -> Result<Metadata> {
    let (tenant, repo) = scope_owner(tx, principal, scope, true)?;
    let mut meta = lookup(tx, tenant, repo, name)?;
    if !meta.active || meta.version != expected {
        return Err(Error::Conflict);
    }
    tx.prepare_cached(
        "UPDATE secrets SET active=0,updated_ms=?2 WHERE id=?1 AND current_version=?3 AND active=1",
    )?
    .execute(params![meta.id.as_bytes(), now.0, expected as i64])?;
    destroy(tx, meta.id, None)?;
    audit(
        tx,
        &meta,
        Audit {
            repo,
            actor: Some(principal.user),
            attempt: None,
            action: "delete",
            result: "ok",
        },
        now,
    )?;
    meta.active = false;
    meta.updated_ms = now.0;
    Ok(meta)
}

pub fn revoke_version(
    tx: &Transaction<'_>,
    principal: Principal,
    scope: Scope,
    name: &str,
    version: u64,
    now: UnixMillis,
) -> Result<()> {
    let (tenant, repo) = scope_owner(tx, principal, scope, true)?;
    if !name_valid(name) || version == 0 || version > i64::MAX as u64 {
        return Err(Error::InvalidInput("secret name or version"));
    }
    let mut meta = lookup(tx, tenant, repo, name)?;
    if !meta.active || version > meta.version {
        return Err(Error::NotFound);
    }
    if destroy(tx, meta.id, Some(version))? != 1 {
        return Ok(());
    }
    meta.version = version;
    audit(
        tx,
        &meta,
        Audit {
            repo,
            actor: Some(principal.user),
            attempt: None,
            action: "revoke",
            result: "ok",
        },
        now,
    )
}

fn tenant_name_exists_repo(conn: &Connection, repo: RepoId, name: &str) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM secrets WHERE scope_repo_id=?1 AND name=?2 AND active=1)",
        )?
        .query_row(params![repo.as_bytes(), name], |r| r.get(0))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_of_growing_tables_use_their_index() {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrate(&mut conn).unwrap();
        for (sql, index) in [
            (SET_BY_SQL, "secret_audit_set"),
            (LAST_USED_SQL, "secret_audit_used"),
            (BROUGHT_BY_SQL, "PRIMARY KEY (secret_id=? AND version=?)"),
        ] {
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let values = vec![rusqlite::types::Value::Null; stmt.parameter_count()];
            let plan: Vec<String> = stmt
                .query_map(rusqlite::params_from_iter(values), |r| r.get(3))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert!(plan.iter().any(|p| p.contains(index)), "{plan:?}");
            assert!(
                plan.iter()
                    .all(|p| !p.starts_with("SCAN ") && !p.contains("TEMP B-TREE")),
                "{plan:?}"
            );
        }
    }
}
