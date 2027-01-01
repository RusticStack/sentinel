//! The repositories of a tenant's GitHub installations: added by a person, or by the installation's own rule that all of
//! them are, and kept in step with what GitHub lists. GitHub's numeric id is a repository's identity; its name is not.

use std::collections::{HashMap, HashSet};

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{
    GithubAppId, InstallationId, RepoId, TenantId, UnixMillis, UserId, WritePermissions,
};
use sentinel_protocol::source::Binding;

use crate::{Error, Result, auth::Authority, github_events, local_auth};

/// Where a repository's pipeline is unless someone says otherwise.
pub const PIPELINE_PATH: &str = ".sentinel.yml";

/// Former remotes kept per repository.
const MAX_FORMER: usize = 8;

/// Changes one pass writes; the writer is not held for an installation of thousands.
pub const MAX_CHANGES: usize = 200;

/// A repository as GitHub lists it for an installation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub id: u64,
    pub name: String,
    pub remote: String,
    pub default_branch: Option<String>,
    pub archived: bool,
}

/// What a tenant already holds of one GitHub repository.
#[derive(Clone, Debug)]
pub struct Held {
    pub repo: RepoId,
    pub name: String,
    installation: [u8; 16],
    remote: String,
    version: i64,
    pub revoked: bool,
    /// GitHub withdrew the access; a person did not remove it.
    pub lost: bool,
}

pub const HELD_SQL: &str =
    "SELECT b.forge_repo_id, b.repo_id, r.name, b.installation_id, b.binding, b.version, b.revoked, b.lost
     FROM source_bindings b JOIN repos r ON r.id = b.repo_id
     WHERE b.tenant_id = ?1 AND b.forge_repo_id IS NOT NULL
     ORDER BY b.revoked, b.lost DESC, b.updated_ms DESC";

/// Every GitHub repository the tenant has or had, by GitHub's id. Of several rows for one, the live one counts, then the
/// one GitHub took away.
pub fn held(conn: &Connection, tenant: TenantId) -> Result<HashMap<u64, Held>> {
    let mut stmt = conn.prepare_cached(HELD_SQL)?;
    let mut rows = stmt.query([tenant.as_bytes()])?;
    let mut held = HashMap::new();
    while let Some(row) = rows.next()? {
        let forge =
            u64::try_from(row.get::<_, i64>(0)?).map_err(|_| Error::Corrupt("forge repo"))?;
        if held.contains_key(&forge) {
            continue;
        }
        // A row that cannot be read is left as it is; the tenant's others are not held up by it.
        let Some(binding) = row.get_ref(4)?.as_blob().ok().and_then(|b| decode(b).ok()) else {
            continue;
        };
        held.insert(
            forge,
            Held {
                repo: RepoId::from_bytes(row.get(1)?).map_err(|_| Error::Corrupt("repo_id"))?,
                name: row.get(2)?,
                installation: row.get(3)?,
                remote: binding.remote,
                version: row.get(5)?,
                revoked: row.get(6)?,
                lost: row.get(7)?,
            },
        );
    }
    Ok(held)
}

fn decode(binding: &[u8]) -> Result<Binding> {
    serde_json::from_slice(binding).map_err(|_| Error::Corrupt("source binding"))
}

/// One difference between what GitHub lists and what the tenant holds, true for the version it was read at.
#[derive(Clone, Debug)]
pub enum Change {
    Add(Seen),
    Restore {
        repo: RepoId,
        version: i64,
        seen: Seen,
    },
    Rename {
        repo: RepoId,
        version: i64,
        seen: Seen,
    },
    Lose {
        repo: RepoId,
        version: i64,
    },
}

/// The changes that bring a tenant's repositories in step with `seen`. `complete` says that `seen` is every repository of
/// the installation: only then does a missing one prove anything.
pub fn plan(
    conn: &Connection,
    installation: &[u8; 16],
    seen: &[Seen],
    complete: bool,
) -> Result<Vec<Change>> {
    let owner: Option<(Option<[u8; 16]>, bool)> = conn
        .prepare_cached("SELECT tenant_id, follow FROM installations WHERE id = ?1")?
        .query_row([installation], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let Some((Some(tenant), follow)) = owner else {
        return Ok(Vec::new());
    };
    let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?;
    let held = held(conn, tenant)?;
    let mut changes = Vec::new();
    let mut present = HashSet::with_capacity(seen.len());
    for found in seen.iter().filter(|found| !found.archived) {
        present.insert(found.id);
        let change = match held.get(&found.id) {
            Some(known) if !known.revoked => {
                if known.installation != *installation || known.remote == found.remote {
                    continue;
                }
                Change::Rename {
                    repo: known.repo,
                    version: known.version,
                    seen: found.clone(),
                }
            }
            Some(known) if known.lost => Change::Restore {
                repo: known.repo,
                version: known.version,
                seen: found.clone(),
            },
            Some(_) => continue,
            None if follow => Change::Add(found.clone()),
            None => continue,
        };
        changes.push(change);
    }
    let archived: HashSet<u64> = seen.iter().filter(|s| s.archived).map(|s| s.id).collect();
    for (id, known) in &held {
        let gone = archived.contains(id) || complete && !present.contains(id);
        if gone && !known.revoked && known.installation == *installation {
            changes.push(Change::Lose {
                repo: known.repo,
                version: known.version,
            });
        }
    }
    Ok(changes)
}

/// Writes the changes; one whose repository moved on since it was read is left for the next pass.
pub(crate) fn apply(
    tx: &Transaction<'_>,
    installation: &[u8; 16],
    changes: &[Change],
    now: UnixMillis,
) -> Result<()> {
    let owner: Option<[u8; 16]> = tx
        .prepare_cached("SELECT tenant_id FROM installations WHERE id = ?1")?
        .query_row([installation], |r| r.get(0))
        .optional()?
        .flatten();
    let Some(tenant) = owner else {
        return Ok(());
    };
    let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?;
    let mut added = false;
    for change in changes {
        let applied = match change {
            // A person may have added it between the read and this write.
            Change::Add(seen) if known(tx, tenant, seen.id)?.is_some() => Ok(false),
            Change::Add(seen) => create(tx, tenant, installation, seen, None, now).map(|_| true),
            Change::Restore {
                repo,
                version,
                seen,
            } => rebind(tx, tenant, *repo, *version, installation, seen, None, now),
            Change::Rename {
                repo,
                version,
                seen,
            } => rebind(tx, tenant, *repo, *version, installation, seen, None, now).map(|_| false),
            Change::Lose { repo, version } => lose(tx, *repo, *version, now).map(|()| false),
        };
        match applied {
            Ok(new) => added |= new,
            // Refused before anything was written: GitHub's name for it is not usable here.
            Err(Error::InvalidInput(_) | Error::Conflict) => {}
            Err(error) => return Err(error),
        }
    }
    if added {
        members_follow(tx, tenant, now)?;
    }
    Ok(())
}

/// GitHub no longer gives access to these: nothing of them runs until it does again.
pub(crate) fn lose_where(
    tx: &Transaction<'_>,
    installation: &[u8; 16],
    forge_repo: Option<u64>,
    now: UnixMillis,
) -> Result<()> {
    let forge = forge_repo
        .map(i64::try_from)
        .transpose()
        .map_err(|_| Error::InvalidInput("repository"))?;
    let live: Vec<([u8; 16], i64)> = tx
        .prepare_cached(
            "SELECT repo_id, version FROM source_bindings
             WHERE installation_id = ?1 AND revoked = 0 AND (?2 IS NULL OR forge_repo_id = ?2)",
        )?
        .query_map(params![installation, forge], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (repo, version) in live {
        let repo = RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?;
        lose(tx, repo, version, now)?;
    }
    Ok(())
}

fn lose(tx: &Transaction<'_>, repo: RepoId, version: i64, now: UnixMillis) -> Result<()> {
    let lost = tx
        .prepare_cached(
            "UPDATE source_bindings SET revoked = 1, lost = 1, version = version + 1, updated_ms = ?3
             WHERE repo_id = ?1 AND version = ?2 AND revoked = 0",
        )?
        .execute(params![repo.as_bytes(), version, now.0])?;
    if lost == 1 {
        audit(tx, repo, version + 1, None, "lost", now)?;
    }
    Ok(())
}

fn known(
    tx: &Transaction<'_>,
    tenant: TenantId,
    forge: u64,
) -> Result<Option<(RepoId, i64, bool)>> {
    let row: Option<([u8; 16], i64, bool)> = tx
        .prepare_cached(
            "SELECT repo_id, version, revoked FROM source_bindings
             WHERE tenant_id = ?1 AND forge_repo_id = ?2
             ORDER BY revoked, lost DESC, updated_ms DESC LIMIT 1",
        )?
        .query_row(params![tenant.as_bytes(), forge as i64], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    row.map(|(repo, version, revoked)| {
        let repo = RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?;
        Ok((repo, version, revoked))
    })
    .transpose()
}

/// Points a repository at what GitHub says it is now. Its runs, secrets and settings stay; the remote it had is kept, so
/// that a run recorded under it can run again. Returns whether the repository still was at `version`.
#[allow(clippy::too_many_arguments)]
fn rebind(
    tx: &Transaction<'_>,
    tenant: TenantId,
    repo: RepoId,
    version: i64,
    installation: &[u8; 16],
    seen: &Seen,
    actor: Option<UserId>,
    now: UnixMillis,
) -> Result<bool> {
    let row: Option<(Vec<u8>, String)> = tx
        .prepare_cached(
            "SELECT binding, former FROM source_bindings
             WHERE repo_id = ?1 AND tenant_id = ?2 AND version = ?3",
        )?
        .query_row(params![repo.as_bytes(), tenant.as_bytes(), version], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let Some((binding, former)) = row else {
        return Ok(false);
    };
    let mut binding = decode(&binding)?;
    let mut former: Vec<String> =
        serde_json::from_str(&former).map_err(|_| Error::Corrupt("former remotes"))?;
    let old = std::mem::replace(&mut binding.remote, seen.remote.clone());
    if !binding.validate() || !binding.remote.starts_with("https://github.com/") {
        return Err(Error::InvalidInput("source binding"));
    }
    if old != binding.remote {
        // A person who named it otherwise keeps that name, and so does one whose new name is taken.
        tx.prepare_cached("UPDATE OR IGNORE repos SET name = ?2 WHERE id = ?1 AND name = ?3")?
            .execute(params![repo.as_bytes(), seen.name, repository_name(&old)])?;
        former.retain(|remote| *remote != old && *remote != binding.remote);
        former.insert(0, old);
        former.truncate(MAX_FORMER);
    }
    tx.prepare_cached(
        "UPDATE source_bindings SET binding = ?3, former = ?4, installation_id = ?5, credential = x'',
             version = version + 1, revoked = 0, lost = 0, updated_ms = ?6
         WHERE repo_id = ?1 AND version = ?2",
    )?
    .execute(params![
        repo.as_bytes(),
        version,
        encode(&binding)?,
        serde_json::to_string(&former).map_err(|_| Error::InvalidInput("former remotes"))?,
        installation,
        now.0,
    ])?;
    name_branch(tx, repo, seen)?;
    audit(tx, repo, version + 1, actor, "follow", now)?;
    Ok(true)
}

fn repository_name(remote: &str) -> Option<&str> {
    let name = remote.rsplit('/').next()?;
    Some(name.strip_suffix(".git").unwrap_or(name)).filter(|name| !name.is_empty())
}

fn encode(binding: &Binding) -> Result<Vec<u8>> {
    serde_json::to_vec(binding).map_err(|_| Error::InvalidInput("source binding"))
}

/// A new repository of the tenant, named as on GitHub, or with a number after it when that name is taken.
fn create(
    tx: &Transaction<'_>,
    tenant: TenantId,
    installation: &[u8; 16],
    seen: &Seen,
    actor: Option<UserId>,
    now: UnixMillis,
) -> Result<RepoId> {
    let binding = Binding {
        remote: seen.remote.clone(),
        allowed_refs: vec!["refs/heads/*".into(), "refs/tags/*".into()],
        pipeline_path: PIPELINE_PATH.into(),
        trust: String::new(),
    };
    if !binding.validate() || !binding.remote.starts_with("https://github.com/") {
        return Err(Error::InvalidInput("source binding"));
    }
    let name = free_name(tx, tenant, &seen.name)?;
    let repo = RepoId::new();
    crate::jobs::insert_repo(tx, tenant, repo, &name, now)?;
    tx.prepare_cached(
        "INSERT INTO source_bindings(repo_id, tenant_id, version, binding, credential, installation_id, forge_repo_id, updated_ms)
         VALUES (?1, ?2, 1, ?3, x'', ?4, ?5, ?6)",
    )?
    .execute(params![
        repo.as_bytes(),
        tenant.as_bytes(),
        encode(&binding)?,
        installation,
        i64::try_from(seen.id).map_err(|_| Error::InvalidInput("repository"))?,
        now.0,
    ])?;
    name_branch(tx, repo, seen)?;
    audit(tx, repo, 1, actor, "bind", now)?;
    Ok(repo)
}

pub fn default_branch(conn: &Connection, repo: RepoId) -> Result<Option<String>> {
    Ok(conn
        .prepare_cached("SELECT default_branch FROM repos WHERE id = ?1")?
        .query_row([repo.as_bytes()], |r| r.get(0))
        .optional()?
        .flatten())
}

/// Longest name of a default branch that is kept, as its column checks.
pub const MAX_BRANCH: usize = 512;

/// `None`: nobody knows it.
pub fn set_default_branch(tx: &Transaction<'_>, repo: RepoId, branch: Option<&str>) -> Result<()> {
    tx.prepare_cached(
        "UPDATE repos SET default_branch = ?2 WHERE id = ?1 AND default_branch IS NOT ?2",
    )?
    .execute(params![repo.as_bytes(), branch])?;
    Ok(())
}

/// Webhooks keep the default branch up to date; until the first one it is what the list said.
fn name_branch(tx: &Transaction<'_>, repo: RepoId, seen: &Seen) -> Result<()> {
    let branch = seen.default_branch.as_deref();
    if let Some(branch) = branch.filter(|branch| (1..=MAX_BRANCH).contains(&branch.len())) {
        set_default_branch(tx, repo, Some(branch))?;
    }
    Ok(())
}

fn free_name(tx: &Transaction<'_>, tenant: TenantId, name: &str) -> Result<String> {
    let mut taken =
        tx.prepare_cached("SELECT EXISTS(SELECT 1 FROM repos WHERE tenant_id = ?1 AND name = ?2)")?;
    for n in 1..100 {
        let candidate = if n == 1 {
            name.to_owned()
        } else {
            format!("{name}-{n}")
        };
        if !taken.query_row(params![tenant.as_bytes(), candidate], |r| {
            r.get::<_, bool>(0)
        })? {
            return Ok(candidate);
        }
    }
    Err(Error::Conflict)
}

/// People whose access comes from GitHub get theirs to a repository that was just added without waiting for their next check.
fn members_follow(tx: &Transaction<'_>, tenant: TenantId, now: UnixMillis) -> Result<()> {
    let backed: bool = tx
        .prepare_cached("SELECT membership_source = 1 FROM tenants WHERE id = ?1")?
        .query_row([tenant.as_bytes()], |r| r.get(0))?;
    if backed {
        crate::github_members::hint(tx, tenant, None, now)?;
    }
    Ok(())
}

fn audit(
    tx: &Transaction<'_>,
    repo: RepoId,
    version: i64,
    actor: Option<UserId>,
    action: &str,
    now: UnixMillis,
) -> Result<()> {
    tx.prepare_cached(
        "INSERT INTO source_audit(tenant_id, repo_id, version, actor, action, at_ms)
         SELECT tenant_id, id, ?2, ?3, ?4, ?5 FROM repos WHERE id = ?1",
    )?
    .execute(params![
        repo.as_bytes(),
        version,
        actor.map(|user| *user.as_bytes()),
        action,
        now.0
    ])?;
    Ok(())
}

/// What became of one repository a person asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Added {
    pub id: u64,
    pub repo: RepoId,
    pub name: String,
    /// It was the tenant's already, and still is.
    pub already: bool,
}

/// Adds the repositories a tenant administrator chose. One that was the tenant's before comes back as the repository it
/// was, with its runs.
pub fn add(
    tx: &Transaction<'_>,
    authority: Authority,
    tenant: TenantId,
    installation: InstallationId,
    seen: &[Seen],
    now: UnixMillis,
) -> Result<Vec<Added>> {
    let principal = authority.principal().ok_or(Error::Forbidden)?;
    crate::auth::require_tenant_admin(tx, principal, tenant)?;
    live(tx, tenant, installation)?;
    let mut added = Vec::with_capacity(seen.len());
    for seen in seen {
        let (repo, already) = match known(tx, tenant, seen.id)? {
            Some((repo, _, false)) => (repo, true),
            Some((repo, version, true)) => {
                rebind(
                    tx,
                    tenant,
                    repo,
                    version,
                    installation.as_bytes(),
                    seen,
                    Some(principal.user),
                    now,
                )?;
                (repo, false)
            }
            None => (
                create(
                    tx,
                    tenant,
                    installation.as_bytes(),
                    seen,
                    Some(principal.user),
                    now,
                )?,
                false,
            ),
        };
        let name = tx
            .prepare_cached("SELECT name FROM repos WHERE id = ?1")?
            .query_row([repo.as_bytes()], |r| r.get(0))?;
        added.push(Added {
            id: seen.id,
            repo,
            name,
            already,
        });
    }
    members_follow(tx, tenant, now)?;
    Ok(added)
}

/// The installation as the tenant holds it, while it gives access.
pub struct Live {
    pub app: GithubAppId,
    pub tenant: TenantId,
    pub external: u64,
    pub account: u64,
}

pub fn live(conn: &Connection, tenant: TenantId, installation: InstallationId) -> Result<Live> {
    type Row = (String, Option<i64>, bool, bool, [u8; 16]);
    let row: Option<Row> = conn
        .prepare_cached(
            "SELECT external_id, account_id, suspended, permissions_valid, app_id FROM installations
             WHERE id = ?1 AND tenant_id = ?2",
        )?
        .query_row(params![installation.as_bytes(), tenant.as_bytes()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .optional()?;
    match row {
        None => Err(Error::NotFound),
        Some((external, Some(account), false, true, app)) => Ok(Live {
            app: GithubAppId::from_bytes(app).map_err(|_| Error::Corrupt("github_apps.id"))?,
            tenant,
            external: external
                .parse()
                .map_err(|_| Error::Corrupt("installation id"))?,
            account: account as u64,
        }),
        Some(_) => Err(Error::Conflict),
    }
}

/// Whether every repository of the installation, present and future, is added. Turning it off removes nothing.
pub fn set_follow(
    tx: &Transaction<'_>,
    authority: Authority,
    tenant: TenantId,
    installation: InstallationId,
    follow: bool,
    now: UnixMillis,
) -> Result<()> {
    let principal = authority.principal().ok_or(Error::Forbidden)?;
    crate::auth::require_tenant_admin(tx, principal, tenant)?;
    let changed = tx
        .prepare_cached("UPDATE installations SET follow = ?3 WHERE id = ?1 AND tenant_id = ?2")?
        .execute(params![installation.as_bytes(), tenant.as_bytes(), follow])?;
    if changed != 1 {
        return Err(Error::NotFound);
    }
    if follow {
        github_events::schedule(tx, installation, now)?;
    }
    Ok(())
}

/// Gives the installation back: its repositories stop building and keep their runs, and return if it is bound to this
/// tenant again.
pub fn release(
    tx: &Transaction<'_>,
    authority: Authority,
    tenant: TenantId,
    installation: InstallationId,
    now: UnixMillis,
) -> Result<()> {
    let principal = authority.principal().ok_or(Error::Forbidden)?;
    crate::auth::require_tenant_admin(tx, principal, tenant)?;
    authority.require_fresh(tx)?;
    let bound: bool = tx
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM installations WHERE id = ?1 AND tenant_id = ?2)",
        )?
        .query_row(params![installation.as_bytes(), tenant.as_bytes()], |r| {
            r.get(0)
        })?;
    if !bound {
        return Err(Error::NotFound);
    }
    crate::registration::release_installation(tx, installation, Some(principal.user), now)?;
    local_auth::audit_about(
        tx,
        local_auth::Event::InstallationUnbound,
        Some(principal.user),
        local_auth::About::Tenant(tenant),
        false,
        None,
    )
}

/// One GitHub account the tenant's repositories come from.
#[derive(Clone, Debug)]
pub struct Installation {
    pub id: InstallationId,
    pub external: u64,
    pub account: String,
    pub personal: bool,
    pub suspended: bool,
    pub permissions_valid: bool,
    pub follow: bool,
    pub writes: WritePermissions,
    /// Repositories of it that are added now.
    pub repositories: u64,
}

pub fn installations(conn: &Connection, tenant: TenantId) -> Result<Vec<Installation>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, external_id, account_login, COALESCE(account_personal, 0), suspended, permissions_valid, follow,
                write_permissions,
                (SELECT COUNT(*) FROM source_bindings b WHERE b.installation_id = i.id AND b.revoked = 0)
         FROM installations i WHERE tenant_id = ?1 ORDER BY account_login, id LIMIT 100",
    )?;
    let mut rows = stmt.query([tenant.as_bytes()])?;
    let mut found = Vec::new();
    while let Some(row) = rows.next()? {
        found.push(Installation {
            id: InstallationId::from_bytes(row.get(0)?)
                .map_err(|_| Error::Corrupt("installation id"))?,
            external: row
                .get::<_, String>(1)?
                .parse()
                .map_err(|_| Error::Corrupt("installation id"))?,
            account: row.get(2)?,
            personal: row.get(3)?,
            suspended: row.get(4)?,
            permissions_valid: row.get(5)?,
            follow: row.get(6)?,
            writes: row
                .get::<_, u8>(7)
                .ok()
                .and_then(WritePermissions::from_bits)
                .ok_or(Error::Corrupt("installation write permissions"))?,
            repositories: row.get::<_, i64>(8)? as u64,
        });
    }
    Ok(found)
}
