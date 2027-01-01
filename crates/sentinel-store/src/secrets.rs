use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_auth::sealed::{Key, secret_context};
use sentinel_core::{
    ActionsImportId, AttemptId, FailureClass, Fence, RepoId, SecretId, TenantId, UnixMillis,
    UserId, WorkerId,
    auth::{Permissions, Principal},
};
use sentinel_protocol::idempotency::{Fingerprint, IDEMPOTENCY_TTL_MS, IdempotencyKey};

use crate::{Error, Result, Store, approvals, auth, dispatch, job_tokens::Issued};

pub const MAX_VALUE: usize = 65_536;

#[derive(Clone, Copy)]
pub struct Idempotency<'a> {
    pub tenant: TenantId,
    pub principal: &'a str,
    pub route: &'a str,
    pub key: IdempotencyKey,
    // Keyed MAC, never an unkeyed digest: this row is stored beside the ciphertext.
    pub fingerprint: Fingerprint,
}

pub fn idempotency_replay(
    tx: &Transaction<'_>,
    idempotency: Idempotency<'_>,
    now: UnixMillis,
) -> Result<Option<Vec<u8>>> {
    let stored: Option<(Vec<u8>, i64, Vec<u8>)> = tx
        .prepare_cached(
            "SELECT fingerprint,created_ms,response_json FROM secret_idempotency
             WHERE tenant_id=?1 AND principal=?2 AND route=?3 AND key=?4",
        )?
        .query_row(
            params![
                idempotency.tenant.as_bytes(),
                idempotency.principal,
                idempotency.route,
                idempotency.key.as_str()
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((bytes, created, response)) = stored else {
        return Ok(None);
    };
    if created < now.0.saturating_sub(IDEMPOTENCY_TTL_MS) {
        tx.prepare_cached("DELETE FROM secret_idempotency WHERE tenant_id=?1 AND principal=?2 AND route=?3 AND key=?4")?.execute(
            params![
                idempotency.tenant.as_bytes(),
                idempotency.principal,
                idempotency.route,
                idempotency.key.as_str()
            ],
        )?;
        return Ok(None);
    }
    let stored: [u8; 16] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::Corrupt("secret_idempotency.fingerprint"))?;
    if stored != idempotency.fingerprint.0.to_le_bytes() {
        return Err(Error::IdempotencyMismatch);
    }
    Ok(Some(response))
}

pub fn idempotency_save(
    tx: &Transaction<'_>,
    idempotency: Idempotency<'_>,
    response: &[u8],
    now: UnixMillis,
) -> Result<()> {
    if !(2..=65_536).contains(&response.len()) {
        return Err(Error::InvalidInput("secret response"));
    }
    tx.prepare_cached(
        "INSERT INTO secret_idempotency(tenant_id,principal,route,key,fingerprint,created_ms,response_json)
         VALUES(?1,?2,?3,?4,?5,?6,?7)
         ON CONFLICT(tenant_id,principal,route,key) DO UPDATE SET
           fingerprint=excluded.fingerprint,created_ms=excluded.created_ms,response_json=excluded.response_json",
    )?
    .execute(params![
        idempotency.tenant.as_bytes(),
        idempotency.principal,
        idempotency.route,
        idempotency.key.as_str(),
        idempotency.fingerprint.0.to_le_bytes(),
        now.0,
        response
    ])?;
    Ok(())
}

pub(crate) const PURGE_IDEMPOTENCY_SQL: &str = "WITH due AS MATERIALIZED (
        SELECT tenant_id, principal, route, key FROM secret_idempotency
        WHERE created_ms < ?1 ORDER BY created_ms LIMIT ?2)
    DELETE FROM secret_idempotency WHERE (tenant_id, principal, route, key) IN (SELECT * FROM due)";

pub fn purge_idempotency(store: &crate::Store, now: UnixMillis, limit: u32) -> Result<usize> {
    let cutoff = now.0 - IDEMPOTENCY_TTL_MS;
    store.writer().write(move |tx| {
        Ok(tx
            .prepare_cached(PURGE_IDEMPOTENCY_SQL)?
            .execute(params![cutoff, limit])?)
    })
}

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub repo: RepoId,
    pub job: String,
    pub step: String,
    pub name: String,
    pub secret: SecretId,
    pub override_tenant: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub secret: SecretId,
    pub version: u64,
    pub scope: Scope,
    pub name: String,
    pub guard: Guard,
}

pub struct PreparedDelivery {
    pub fence: Fence,
    pub encoded: sentinel_protocol::secrets::SecretBytes,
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

fn allowed_in(conn: &Connection, secret: SecretId, repo: RepoId) -> Result<bool> {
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

fn tenant_name_exists_repo(conn: &Connection, repo: RepoId, name: &str) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM secrets WHERE scope_repo_id=?1 AND name=?2 AND active=1)",
        )?
        .query_row(params![repo.as_bytes(), name], |r| r.get(0))?)
}

struct Refused {
    secret: Option<SecretId>,
    version: u64,
    denied: bool,
}

impl Refused {
    fn error(&self) -> Error {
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

fn resolve_detail(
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
fn for_all(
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

pub fn audit_use(
    tx: &Transaction<'_>,
    attempt: AttemptId,
    step: &str,
    resolved: &Resolved,
    now: UnixMillis,
) -> Result<()> {
    let (tenant, repo, job): ([u8; 16], [u8; 16], String) = tx
        .prepare_cached(
            "SELECT a.tenant_id,r.repo_id,j.name FROM attempts a
             JOIN jobs j ON j.id=a.job_id AND j.tenant_id=a.tenant_id
             JOIN runs r ON r.id=j.run_id AND r.tenant_id=j.tenant_id WHERE a.id=?1",
        )?
        .query_row([attempt.as_bytes()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?
        .ok_or(Error::NotFound)?;
    let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("attempt tenant"))?;
    let repo = RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("attempt repo"))?;
    if resolve(tx, repo, &job, step, &resolved.name)? != *resolved {
        return Err(Error::Conflict);
    }
    record_use(tx, tenant, repo, Some(attempt), step, resolved, now)
}

fn record_use(
    tx: &Transaction<'_>,
    tenant: TenantId,
    repo: RepoId,
    attempt: Option<AttemptId>,
    step: &str,
    resolved: &Resolved,
    now: UnixMillis,
) -> Result<()> {
    tx.prepare_cached(
        "INSERT INTO secret_audit(tenant_id,repo_id,secret_id,version,actor,attempt_id,step,action,result,at_ms)
         VALUES(?1,?2,?3,?4,NULL,?5,?6,'use','ok',?7)",
    )?
    .execute(params![
        tenant.as_bytes(),
        repo.as_bytes(),
        resolved.secret.as_bytes(),
        resolved.version as i64,
        attempt.map(|attempt| *attempt.as_bytes()),
        step,
        now.0
    ])?;
    Ok(())
}

struct AuditedRefusal {
    tenant: TenantId,
    repo: RepoId,
    step: String,
    name: String,
    refused: Refused,
}

// The writer transaction serializes this check with revocation, rebinding, rotation and the use audit.
pub fn prepare_delivery(
    tx: &Transaction<'_>,
    key: &Key,
    worker: WorkerId,
    attempt: AttemptId,
    now: UnixMillis,
) -> Result<PreparedDelivery> {
    prepare_recorded(tx, key, worker, attempt, None, now)?
}

pub fn deliver(
    store: &Store,
    key: Arc<Key>,
    worker: WorkerId,
    attempt: AttemptId,
    token: Option<Issued>,
    now: UnixMillis,
) -> Result<PreparedDelivery> {
    store
        .writer()
        .write(move |tx| prepare_recorded(tx, &key, worker, attempt, token.as_ref(), now))?
}

fn prepare_recorded(
    tx: &Transaction<'_>,
    key: &Key,
    worker: WorkerId,
    attempt: AttemptId,
    token: Option<&Issued>,
    now: UnixMillis,
) -> Result<Result<PreparedDelivery>> {
    tx.execute_batch("SAVEPOINT secret_delivery")?;
    let mut refusal = None;
    match prepare(tx, key, worker, attempt, token, now, &mut refusal) {
        Ok(prepared) => {
            tx.execute_batch("RELEASE secret_delivery")?;
            Ok(Ok(prepared))
        }
        Err(error) => {
            tx.execute_batch("ROLLBACK TO secret_delivery; RELEASE secret_delivery")?;
            if let Some(refusal) = refusal {
                tx.prepare_cached(
                    "INSERT INTO secret_audit(tenant_id,repo_id,secret_id,name,version,actor,attempt_id,step,action,result,at_ms)
                     VALUES(?1,?2,?3,?4,?5,NULL,?6,?7,'use',?8,?9)",
                )?
                .execute(params![
                    refusal.tenant.as_bytes(),
                    refusal.repo.as_bytes(),
                    refusal.refused.secret.as_ref().map(SecretId::as_bytes),
                    refusal.name,
                    refusal.refused.version as i64,
                    attempt.as_bytes(),
                    refusal.step,
                    if refusal.refused.denied {
                        "denied"
                    } else {
                        "missing"
                    },
                    now.0
                ])?;
            }
            Ok(Err(error))
        }
    }
}

fn encoded(
    bundle: &sentinel_protocol::secrets::DeliveryBundle,
) -> Result<sentinel_protocol::secrets::SecretBytes> {
    bundle
        .encode()
        .ok_or(Error::InvalidInput("secret delivery size"))
}

fn prepare(
    tx: &Transaction<'_>,
    key: &Key,
    worker: WorkerId,
    attempt: AttemptId,
    token: Option<&Issued>,
    now: UnixMillis,
    refusal: &mut Option<AuditedRefusal>,
) -> Result<PreparedDelivery> {
    use sentinel_protocol::secrets::{
        DeliveryBundle, DeliveryTarget, DeliveryValue, TOKEN_NAME, TargetKind,
    };

    if dispatch::spec_gate(tx, worker, attempt)? != dispatch::SpecGate::Ready {
        return Err(Error::NotFound);
    }
    let (tenant, run, job, job_index) = dispatch::attempt_scope(tx, worker, attempt)?;
    let fence: i64 = tx
        .prepare_cached(
            "SELECT a.fence FROM attempts a JOIN workers w ON w.id=a.worker_id
             WHERE a.id=?1 AND a.worker_id=?2 AND a.acked_ms IS NOT NULL
               AND a.released_ms IS NULL AND w.revoked_ms IS NULL",
        )?
        .query_row(params![attempt.as_bytes(), worker.as_bytes()], |row| {
            row.get(0)
        })
        .optional()?
        .ok_or(Error::NotFound)?;
    let (repo, job_name): ([u8; 16], String) = tx
        .prepare_cached(
            "SELECT r.repo_id,j.name FROM jobs j JOIN runs r ON r.id=j.run_id
             WHERE j.id=?1 AND j.tenant_id=?2 AND r.tenant_id=?2 AND r.id=?3",
        )?
        .query_row(
            params![job.as_bytes(), tenant.as_bytes(), run.as_bytes()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    let repo = RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("attempt repo"))?;
    let bytes = dispatch::spec_bytes(tx, worker, attempt)?;
    let spec =
        sentinel_pipeline::RunSpec::decode(&bytes).map_err(|_| Error::Corrupt("run spec"))?;
    let compiled = spec
        .pipeline
        .jobs
        .get(job_index as usize)
        .filter(|compiled| compiled.name == job_name)
        .ok_or(Error::Corrupt("job spec index"))?;
    if !compiled.spec.requires_secret_delivery() {
        return Ok(PreparedDelivery {
            fence: Fence(fence as u64),
            encoded: encoded(&DeliveryBundle::empty())?,
        });
    }
    // Bindings match any job and step, so nothing else keeps a pipeline of the caller's from the repository's secrets.
    if let Some((step, name)) = declared_targets(compiled).next()
        && !crate::provenance::basis(tx, run)?.word.of_repository()
    {
        *refusal = Some(AuditedRefusal {
            tenant,
            repo,
            step: step.to_owned(),
            name: name.to_owned(),
            refused: Refused {
                secret: None,
                version: 0,
                denied: true,
            },
        });
        return Err(Error::Forbidden);
    }
    let permissions = &compiled.spec.permissions;
    if permissions.is_empty() != token.is_none()
        || (token.is_some() && crate::job_tokens::withheld(tx, run, repo, permissions)?.is_some())
    {
        return Err(Error::Forbidden);
    }
    let mut resolve_target = |step: &str, name: &str| -> Result<Resolved> {
        let found = match resolve_detail(tx, repo, &job_name, step, name)? {
            Ok(resolved) if approvals::withholds(tx, tenant, job, resolved.guard)?.is_some() => {
                Err(Refused {
                    secret: Some(resolved.secret),
                    version: resolved.version,
                    denied: true,
                })
            }
            found => found,
        };
        match found {
            Ok(resolved) => Ok(resolved),
            Err(refused) => {
                let error = refused.error();
                *refusal = Some(AuditedRefusal {
                    tenant,
                    repo,
                    step: step.to_owned(),
                    name: name.to_owned(),
                    refused,
                });
                Err(error)
            }
        }
    };

    let mut bundle = DeliveryBundle {
        values: Vec::with_capacity(compiled.spec.secrets.len().min(16)),
        targets: Vec::new(),
    };
    let mut value_indices: std::collections::HashMap<(SecretId, u64), u16> =
        std::collections::HashMap::with_capacity(compiled.spec.secrets.len().min(16));
    if let Some(name) = &compiled.spec.registry_auth {
        let resolved = resolve_target("", name)?;
        let identity = (resolved.secret, resolved.version);
        let value_index = match value_indices.get(&identity) {
            Some(index) => *index,
            None => {
                if bundle.values.len() >= sentinel_protocol::secrets::MAX_DELIVERY_VALUES {
                    return Err(Error::InvalidInput("secret delivery values"));
                }
                let value = open_value(tx, key, &resolved)?;
                let index = u16::try_from(bundle.values.len())
                    .map_err(|_| Error::InvalidInput("secret delivery values"))?;
                bundle.values.push(DeliveryValue::new(value));
                if !bundle.within_wire_limit() {
                    return Err(Error::InvalidInput("secret delivery size"));
                }
                value_indices.insert(identity, index);
                index
            }
        };
        record_use(tx, tenant, repo, Some(attempt), "", &resolved, now)?;
        bundle.targets.push(DeliveryTarget {
            step: 0,
            name: name.clone(),
            value: value_index,
            target: TargetKind::RegistryAuth,
        });
        if !bundle.within_wire_limit() {
            return Err(Error::InvalidInput("secret delivery size"));
        }
    }
    for (step_index, step) in compiled.spec.steps.iter().enumerate() {
        let mut step_values: Vec<(String, u16)> = Vec::new();
        let mut target = |name: &str, kind: TargetKind| -> Result<()> {
            let cached = step_values.iter().find(|(existing, _)| existing == name);
            let value_index = if let Some((_, index)) = cached {
                *index
            } else {
                let resolved = resolve_target(&step.id, name)?;
                let identity = (resolved.secret, resolved.version);
                let value_index = match value_indices.get(&identity) {
                    Some(index) => *index,
                    None => {
                        if bundle.values.len() >= sentinel_protocol::secrets::MAX_DELIVERY_VALUES {
                            return Err(Error::InvalidInput("secret delivery values"));
                        }
                        let value = open_value(tx, key, &resolved)?;
                        let index = u16::try_from(bundle.values.len())
                            .map_err(|_| Error::InvalidInput("secret delivery values"))?;
                        bundle.values.push(DeliveryValue::new(value));
                        if !bundle.within_wire_limit() {
                            return Err(Error::InvalidInput("secret delivery size"));
                        }
                        value_indices.insert(identity, index);
                        index
                    }
                };
                record_use(tx, tenant, repo, Some(attempt), &step.id, &resolved, now)?;
                step_values.push((name.to_owned(), value_index));
                value_index
            };
            if bundle.targets.len() >= sentinel_protocol::secrets::MAX_DELIVERY_TARGETS {
                return Err(Error::InvalidInput("secret delivery targets"));
            }
            bundle.targets.push(DeliveryTarget {
                step: step_index as u16,
                name: name.to_owned(),
                value: value_index,
                target: kind,
            });
            if !bundle.within_wire_limit() {
                return Err(Error::InvalidInput("secret delivery size"));
            }
            Ok(())
        };
        for name in &step.secrets {
            target(name, TargetKind::Environment)?;
        }
        for file in &step.secret_files {
            target(
                &file.name,
                TargetKind::File {
                    path: file.path.clone(),
                },
            )?;
        }
    }
    if let Some(token) = token {
        let value = u16::try_from(bundle.values.len())
            .map_err(|_| Error::InvalidInput("secret delivery values"))?;
        bundle
            .values
            .push(DeliveryValue::new(token.secret.as_slice().to_vec()));
        bundle.targets.push(DeliveryTarget {
            step: 0,
            name: TOKEN_NAME.to_owned(),
            value,
            target: TargetKind::Token,
        });
        crate::job_tokens::record(tx, key, tenant, attempt, token)?;
    }
    if !bundle.valid() {
        return Err(Error::Corrupt("secret delivery bundle"));
    }
    Ok(PreparedDelivery {
        fence: Fence(fence as u64),
        encoded: encoded(&bundle)?,
    })
}

/// What a job's `registry_auth` holds before the job exists.
pub enum Login {
    /// No binding gives the job that secret.
    Missing,
    /// Only an approved job gets it, and nobody can have approved this one yet.
    Guarded,
    Given(Vec<u8>),
}

/// Why no registry is asked about the image of a job whose login is [`Login::Guarded`].
pub fn guarded_login(job: &str, name: &str) -> String {
    format!(
        "jobs.{job}.registry_auth: {name} is given only to a job that was approved, and the image is looked up before that, when the run is made; name it by its digest"
    )
}

/// The registry credential the job names, for asking the registry which image its tag means before the job exists. The
/// caller has proved that the event may use secrets.
pub fn registry_auth(
    tx: &Transaction<'_>,
    key: &Key,
    repo: RepoId,
    job: &str,
    name: &str,
    now: UnixMillis,
) -> Result<Login> {
    let Ok(resolved) = resolve_detail(tx, repo, job, "", name)? else {
        return Ok(Login::Missing);
    };
    if resolved.guard != Guard::None {
        return Ok(Login::Guarded);
    }
    let value = open_value(tx, key, &resolved)?;
    let tenant = crate::sources::repo_tenant(tx, repo)?;
    record_use(tx, tenant, repo, None, "", &resolved, now)?;
    Ok(Login::Given(value))
}

fn declared_targets(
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub fence: Fence,
    pub class: FailureClass,
    pub detail: String,
}

/// What keeps the attempt from its secrets and its token, in words for the job's author. `seen` is what the caller met
/// outside the store, told when nothing here is at fault.
pub fn refuse_delivery(
    tx: &Transaction<'_>,
    worker: WorkerId,
    attempt: AttemptId,
    seen: Option<String>,
) -> Result<Option<Refusal>> {
    if dispatch::spec_gate(tx, worker, attempt)? != dispatch::SpecGate::Ready {
        return Ok(None);
    }
    let (tenant, run, job, job_index) = dispatch::attempt_scope(tx, worker, attempt)?;
    let Some(fence) = tx
        .prepare_cached(
            "SELECT a.fence FROM attempts a JOIN workers w ON w.id=a.worker_id
             WHERE a.id=?1 AND a.worker_id=?2 AND a.acked_ms IS NOT NULL
               AND a.released_ms IS NULL AND w.revoked_ms IS NULL",
        )?
        .query_row(params![attempt.as_bytes(), worker.as_bytes()], |row| {
            row.get::<_, i64>(0)
        })
        .optional()?
    else {
        return Ok(None);
    };
    let (repo, job_name): ([u8; 16], String) = tx
        .prepare_cached(
            "SELECT r.repo_id,j.name FROM jobs j JOIN runs r ON r.id=j.run_id
         WHERE j.id=?1 AND j.tenant_id=?2 AND r.tenant_id=?2 AND r.id=?3",
        )?
        .query_row(
            params![job.as_bytes(), tenant.as_bytes(), run.as_bytes()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
    let repo = RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("attempt repo"))?;
    let bytes = dispatch::spec_bytes(tx, worker, attempt)?;
    let spec =
        sentinel_pipeline::RunSpec::decode(&bytes).map_err(|_| Error::Corrupt("run spec"))?;
    let Some(compiled) = spec
        .pipeline
        .jobs
        .get(job_index as usize)
        .filter(|compiled| compiled.name == job_name)
    else {
        return Err(Error::Corrupt("job spec index"));
    };
    if let Some((_, name)) = declared_targets(compiled).next()
        && !crate::provenance::basis(tx, run)?.word.of_repository()
    {
        return Ok(Some(Refusal {
            fence: Fence(fence as u64),
            class: FailureClass::Preparation,
            detail: format!("secret {name}: {}", crate::job_tokens::SENT_ALONG),
        }));
    }
    for (step, name) in declared_targets(compiled) {
        let reason = match resolve(tx, repo, &job_name, step, name) {
            Ok(resolved) => match approvals::withholds(tx, tenant, job, resolved.guard)? {
                None => continue,
                // The pipeline's own fault, and not the machine's.
                Some(why) => {
                    return Ok(Some(Refusal {
                        fence: Fence(fence as u64),
                        class: FailureClass::CommandFailed,
                        detail: format!("secret {name}: {why}"),
                    }));
                }
            },
            Err(Error::NotFound) => None,
            Err(Error::Conflict) => Some(
                "the repository and the organization both have it, and its binding does not say which",
            ),
            Err(e) => return Err(e),
        };
        let bound: Option<(bool, bool)> = tx
            .prepare_cached(
                "SELECT s.active,
                        EXISTS(SELECT 1 FROM secret_versions v WHERE v.secret_id=s.id
                               AND v.version=s.current_version AND v.revoked=0)
                 FROM secret_bindings b JOIN secrets s ON s.id=b.secret_id
                 WHERE b.repo_id=?1 AND b.name=?2 AND (b.job=?3 OR b.job='')
                   AND (b.step=?4 OR b.step='')
                 ORDER BY (b.job=?3) DESC,(b.step=?4 AND b.step!='') DESC LIMIT 1",
            )?
            .query_row(params![repo.as_bytes(), name, job_name, step], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        let reason = match (reason, bound) {
            (Some(reason), _) => reason,
            (None, Some((false, _))) => "deleted",
            (None, Some((true, false))) => "revoked",
            (None, _) if for_all(tx, repo, name)?.is_some() => "revoked",
            (None, _) => "not set for this job",
        };
        return Ok(Some(Refusal {
            fence: Fence(fence as u64),
            class: FailureClass::Preparation,
            detail: format!("secret {name}: {reason}"),
        }));
    }
    let permissions = &compiled.spec.permissions;
    let detail = if permissions.is_empty() {
        seen
    } else {
        crate::job_tokens::withheld(tx, run, repo, permissions)?.or(seen)
    };
    Ok(detail.map(|detail| Refusal {
        fence: Fence(fence as u64),
        class: FailureClass::Preparation,
        detail,
    }))
}

/// The values an attempt was registered, for the evidence bundle's second redaction pass.
///
/// The first pass ran in the worker before any byte reached the spool, so this is not what keeps a value out of a stored
/// log: it restores the same guarantee over what the bundle assembles, where a value the attempt
/// used can still meet text from a later request. The set is what the attempt's delivery recorded
/// using, which is the only record of which versions that attempt actually held: a version rotated
/// since is still that attempt's evidence and is read, and one revoked since no longer exists to read.
pub struct Values(Vec<Vec<u8>>);

impl Values {
    /// No key in this deployment: nothing was sealed, so there is nothing to scan for.
    pub fn empty() -> Self {
        Self(Vec::new())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.0.iter().map(Vec::as_slice)
    }
}

impl std::fmt::Debug for Values {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Values({} bytes-hidden)", self.0.len())
    }
}

impl Drop for Values {
    fn drop(&mut self) {
        for value in &mut self.0 {
            value.fill(0);
        }
        core::hint::black_box(&mut self.0);
    }
}

/// One statement for the versions, then one unseal each, bounded by the delivery's own value count
/// (`MAX_DELIVERY_VALUES`): an attempt cannot have held more than that.
pub fn attempt_values(conn: &Connection, key: &Key, attempt: AttemptId) -> Result<Values> {
    let mut statement = conn.prepare_cached(
        "SELECT s.tenant_id,s.scope_repo_id,s.name,v.version,v.sealed
         FROM secret_audit a
         JOIN secrets s ON s.id=a.secret_id
         JOIN secret_versions v ON v.secret_id=a.secret_id AND v.version=a.version AND v.revoked=0
         WHERE a.attempt_id=?1 AND a.action='use' AND a.result='ok'
         GROUP BY a.secret_id,a.version
         ORDER BY a.secret_id,a.version
         LIMIT ?2",
    )?;
    let mut rows = statement.query(params![
        attempt.as_bytes(),
        sentinel_protocol::secrets::MAX_DELIVERY_VALUES as i64
    ])?;
    let mut values = Values(Vec::new());
    while let Some(row) = rows.next()? {
        let tenant: [u8; 16] = row.get(0)?;
        let repo: Option<[u8; 16]> = row.get(1)?;
        let name: String = row.get(2)?;
        let version: i64 = row.get(3)?;
        let sealed: Vec<u8> = row.get(4)?;
        let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("secret tenant"))?;
        let context = secret_context(tenant.as_bytes(), repo.as_ref(), &name, version as u64);
        let mut value = key
            .open(&context, &sealed)
            .map_err(|_| Error::Corrupt("sealed secret"))?;
        if !(1..=MAX_VALUE).contains(&value.len()) {
            value.fill(0);
            core::hint::black_box(&mut value);
            return Err(Error::Corrupt("secret value length"));
        }
        values.0.push(value);
    }
    Ok(values)
}

type StoredSecretVersion = ([u8; 16], Option<[u8; 16]>, String, i64, bool, Vec<u8>, bool);

fn open_value(conn: &Connection, key: &Key, resolved: &Resolved) -> Result<Vec<u8>> {
    let row: Option<StoredSecretVersion> = conn
        .prepare_cached(
            "SELECT s.tenant_id,s.scope_repo_id,s.name,s.current_version,s.active,
                    v.sealed,v.revoked
             FROM secrets s JOIN secret_versions v ON v.secret_id=s.id
             WHERE s.id=?1 AND v.version=?2",
        )?
        .query_row(
            params![resolved.secret.as_bytes(), resolved.version as i64],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )
        .optional()?;
    let Some((tenant, repo, name, current, active, sealed, revoked)) = row else {
        return Err(Error::NotFound);
    };
    let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("secret tenant"))?;
    let scope = match repo {
        Some(repo) => {
            Scope::Repo(RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("secret repo"))?)
        }
        None => Scope::Tenant(tenant),
    };
    if !active
        || revoked
        || current != resolved.version as i64
        || name != resolved.name
        || scope != resolved.scope
    {
        return Err(Error::NotFound);
    }
    let scope_repo = match resolved.scope {
        Scope::Tenant(_) => None,
        Scope::Repo(repo) => Some(*repo.as_bytes()),
    };
    let context = secret_context(
        tenant.as_bytes(),
        scope_repo.as_ref(),
        &name,
        resolved.version,
    );
    let mut plaintext = key
        .open(&context, &sealed)
        .map_err(|_| Error::Corrupt("sealed secret"))?;
    if !(1..=MAX_VALUE).contains(&plaintext.len()) {
        plaintext.fill(0);
        core::hint::black_box(&mut plaintext);
        return Err(Error::Corrupt("secret value length"));
    }
    Ok(plaintext)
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
