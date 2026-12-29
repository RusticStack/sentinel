use crate::{Error, Result};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_auth::sealed::Key;
use sentinel_core::{
    AttemptId, InstallationId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Permissions, Principal},
};
use sentinel_protocol::source::{Access, Binding, Credential};

use crate::registration::Authority;

pub(crate) fn context(tenant: TenantId, repo: RepoId, version: u64) -> [u8; 48] {
    let mut out = [0; 48];
    out[..8].copy_from_slice(b"source01");
    out[8..24].copy_from_slice(tenant.as_bytes());
    out[24..40].copy_from_slice(repo.as_bytes());
    out[40..].copy_from_slice(&version.to_be_bytes());
    out
}

pub struct Update<'a> {
    pub repo: RepoId,
    pub expected: u64,
    pub binding: &'a Binding,
    pub credential: &'a Credential,
    pub forge: Option<(InstallationId, u64)>,
}

pub fn bind(
    tx: &Transaction<'_>,
    authority: Authority,
    actor: Option<UserId>,
    update: Update<'_>,
    destinations: &[String],
    key: &Key,
    now: UnixMillis,
) -> Result<u64> {
    let tenant = administered(tx, authority, update.repo)?;
    if sentinel_protocol::source::remote(&update.binding.remote).is_none() {
        return Err(Error::InvalidInput("source remote"));
    }
    if !destination_approved(destinations, &update.binding.remote, update.forge.is_some()) {
        return Err(Error::InvalidInput(DESTINATION));
    }
    if !update.binding.validate() {
        return Err(Error::InvalidInput("source binding"));
    }
    if !update.credential.valid_for(&update.binding.remote) {
        return Err(Error::InvalidInput("credential for this transport"));
    }
    if let Some((installation, repo_id)) = update.forge {
        if repo_id == 0
            || repo_id > i64::MAX as u64
            || !matches!(update.credential, Credential::Public)
            || !update.binding.remote.starts_with("https://github.com/")
        {
            return Err(Error::InvalidInput("forge association"));
        }
        let allowed: bool = tx.prepare_cached("SELECT EXISTS(SELECT 1 FROM installations WHERE id=?1 AND tenant_id=?2 AND suspended=0 AND permissions_valid=1 AND account_id IS NOT NULL)")?.query_row(params![installation.as_bytes(),tenant.as_bytes()], |r|r.get(0))?;
        if !allowed {
            return Err(Error::NotFound);
        }
    }
    let version = update
        .expected
        .checked_add(1)
        .filter(|v| *v <= i64::MAX as u64)
        .ok_or(Error::InvalidInput("source version"))?;
    let binding =
        serde_json::to_vec(update.binding).map_err(|_| Error::InvalidInput("source binding"))?;
    let plain = serde_json::to_vec(update.credential)
        .map_err(|_| Error::InvalidInput("source credential"))?;
    // GitHub's tokens are minted per use: such a binding has nothing to keep.
    let sealed = match update.forge {
        Some(_) => Vec::new(),
        None => key.seal(&context(tenant, update.repo, version), &plain),
    };
    if binding.len() > 32768 || sealed.len() > 32768 {
        return Err(Error::InvalidInput("source size"));
    }
    let changed = if update.expected == 0 {
        tx.prepare_cached("INSERT INTO source_bindings(repo_id,tenant_id,version,binding,credential,installation_id,forge_repo_id,updated_ms)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(repo_id) DO NOTHING")?.execute(
            params![update.repo.as_bytes(),tenant.as_bytes(),version as i64,binding,sealed,update.forge.as_ref().map(|f|f.0.as_bytes()),update.forge.map(|f|f.1 as i64),now.0])?
    } else {
        tx.prepare_cached("UPDATE source_bindings SET version=?3,binding=?4,credential=?5,installation_id=?6,forge_repo_id=?7,updated_ms=?8,revoked=0,lost=0,former='[]' WHERE repo_id=?1 AND tenant_id=?2 AND version=?9")?.execute(
            params![update.repo.as_bytes(),tenant.as_bytes(),version as i64,binding,sealed,update.forge.as_ref().map(|f|f.0.as_bytes()),update.forge.map(|f|f.1 as i64),now.0,update.expected as i64])?
    };
    if changed != 1 {
        return Err(Error::Conflict);
    }
    tx.prepare_cached("UPDATE poll_configs SET baseline_ms=NULL,updated_ms=?2 WHERE repo_id=?1")?
        .execute(params![update.repo.as_bytes(), now.0])?;
    tx.prepare_cached("DELETE FROM poll_observations WHERE repo_id=?1")?
        .execute([update.repo.as_bytes()])?;
    let recorded = actor.or_else(|| authority.actor());
    let recorded = recorded.map(|a| *a.as_bytes());
    tx.prepare_cached("INSERT INTO source_audit(tenant_id,repo_id,version,actor,action,at_ms) VALUES(?1,?2,?3,?4,'bind',?5)")?.execute(params![tenant.as_bytes(),update.repo.as_bytes(),version as i64,recorded,now.0])?;
    Ok(version)
}

/// A change of a binding. What is `None` stays as it is.
pub struct Edit {
    pub expected: u64,
    pub remote: Option<String>,
    pub allowed_refs: Option<Vec<String>>,
    pub pipeline_path: Option<String>,
    pub trust: Option<String>,
    pub credential: Option<Credential>,
}

/// Changes a binding under the version it was read at. A GitHub repository's remote and access are GitHub's to say.
pub fn edit(
    tx: &Transaction<'_>,
    authority: Authority,
    repo: RepoId,
    edit: Edit,
    destinations: &[String],
    key: Option<&Key>,
    now: UnixMillis,
) -> Result<u64> {
    let tenant = administered(tx, authority, repo)?;
    let held = load_metadata(tx, repo)?;
    if held.version != edit.expected {
        return Err(Error::Conflict);
    }
    let old_remote = held.binding.remote.clone();
    let binding = Binding {
        remote: edit.remote.unwrap_or(held.binding.remote),
        allowed_refs: edit.allowed_refs.unwrap_or(held.binding.allowed_refs),
        pipeline_path: edit.pipeline_path.unwrap_or(held.binding.pipeline_path),
        trust: edit.trust.unwrap_or(held.binding.trust),
    };
    if held.forge.is_some() {
        if held.revoked
            || edit.credential.is_some()
            || binding.remote != old_remote
            || !binding.trust.is_empty()
            || !binding.validate()
        {
            return Err(Error::InvalidInput("change of a GitHub repository"));
        }
        let bytes =
            serde_json::to_vec(&binding).map_err(|_| Error::InvalidInput("source binding"))?;
        tx.prepare_cached("UPDATE source_bindings SET binding = ?2, version = version + 1, updated_ms = ?3 WHERE repo_id = ?1")?.execute(
            params![repo.as_bytes(), bytes, now.0],
        )?;
        let version = edit.expected + 1;
        tx.prepare_cached("INSERT INTO source_audit(tenant_id,repo_id,version,actor,action,at_ms) VALUES(?1,?2,?3,?4,'bind',?5)")?.execute(params![tenant.as_bytes(),repo.as_bytes(),version as i64,authority.actor().map(|user| *user.as_bytes()),now.0])?;
        return Ok(version);
    }
    let key = key.ok_or(Error::InvalidInput("source credential"))?;
    let credential = match edit.credential {
        Some(credential) => credential,
        // Nobody can read the stored one, so nobody may send it to a server it was not given for.
        None if sentinel_protocol::source::remote(&binding.remote)
            != sentinel_protocol::source::remote(&old_remote) =>
        {
            return Err(Error::InvalidInput(
                "source: give the credential again for another server",
            ));
        }
        None => stored_credential(tx, tenant, repo, held.version, key)?,
    };
    bind(
        tx,
        authority,
        None,
        Update {
            repo,
            expected: edit.expected,
            binding: &binding,
            credential: &credential,
            forge: None,
        },
        destinations,
        key,
        now,
    )
}

fn stored_credential(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    version: u64,
    key: &Key,
) -> Result<Credential> {
    let sealed: Vec<u8> = conn
        .prepare_cached("SELECT credential FROM source_bindings WHERE repo_id = ?1")?
        .query_row([repo.as_bytes()], |r| r.get(0))?;
    if sealed.is_empty() {
        return Err(Error::InvalidInput("source credential"));
    }
    let bytes = key
        .open(&context(tenant, repo, version), &sealed)
        .map_err(|_| Error::Corrupt("sealed source credential"))?;
    serde_json::from_slice(&bytes).map_err(|_| Error::Corrupt("source credential"))
}

/// The tenant of a repository whose source the caller may change.
pub(crate) fn administered(
    conn: &Connection,
    authority: Authority,
    repo: RepoId,
) -> Result<TenantId> {
    match authority.principal() {
        Some(principal) => {
            let tenant = crate::auth::require_repo(conn, principal, repo, Permissions::READ)?;
            crate::auth::require_tenant_admin(conn, principal, tenant)?;
            Ok(tenant)
        }
        None => repo_tenant(conn, repo),
    }
}

/// What a refusal of [`bind`] says when the deployment does not approve the server.
pub const DESTINATION: &str = "remote outside the deployment's source destinations";

/// Whether tenants may have the remote fetched: the deployment's settings approve its server, or it is a repository of the
/// deployment's own GitHub App.
pub fn destination_approved(approved: &[String], remote: &str, forge: bool) -> bool {
    sentinel_protocol::source::remote(remote)
        .is_some_and(|server| forge || approved.iter().any(|known| known == server))
}

pub fn revoke(
    tx: &Transaction<'_>,
    authority: Authority,
    actor: Option<UserId>,
    repo: RepoId,
    expected: u64,
    now: UnixMillis,
) -> Result<()> {
    let tenant = administered(tx, authority, repo)?;
    if expected >= i64::MAX as u64 {
        return Err(Error::InvalidInput("source version"));
    }
    if tx.prepare_cached("UPDATE source_bindings SET revoked=1,lost=0,version=version+1,credential=x'',updated_ms=?3 WHERE repo_id=?1 AND version=?2 AND (revoked=0 OR lost=1)")?.execute(params![repo.as_bytes(),expected as i64,now.0])? != 1 { return Err(Error::Conflict); }
    // A revoked binding's hook secret must not keep accepting events.
    tx.prepare_cached("DELETE FROM source_intake_tokens WHERE repo_id = ?1")?
        .execute([repo.as_bytes()])?;
    tx.prepare_cached("DELETE FROM poll_configs WHERE repo_id = ?1")?
        .execute([repo.as_bytes()])?;
    tx.prepare_cached("DELETE FROM poll_observations WHERE repo_id = ?1")?
        .execute([repo.as_bytes()])?;
    let recorded = actor.or_else(|| authority.actor());
    let recorded = recorded.map(|a| *a.as_bytes());
    tx.prepare_cached("INSERT INTO source_audit(tenant_id,repo_id,version,actor,action,at_ms) VALUES(?1,?2,?3,?4,'revoke',?5)")?.execute(params![tenant.as_bytes(),repo.as_bytes(),(expected+1) as i64,recorded,now.0])?;
    Ok(())
}

pub fn repo_tenant(conn: &Connection, repo: RepoId) -> Result<TenantId> {
    let bytes: Option<[u8; 16]> = conn
        .prepare_cached(
            "SELECT r.tenant_id FROM repos r JOIN tenants t ON t.id = r.tenant_id AND t.active = 1 WHERE r.id = ?1",
        )?
        .query_row([repo.as_bytes()], |r| r.get(0))
        .optional()?;
    TenantId::from_bytes(bytes.ok_or(Error::NotFound)?).map_err(|_| Error::Corrupt("tenant_id"))
}

/// What runs on a server, as far as the addresses of its pages depend on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forge {
    GitHub,
    GitLab,
    /// Forgejo has the same addresses.
    Gitea,
}

/// Where people read a repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebPage {
    pub forge: Forge,
    pub url: String,
}

impl WebPage {
    /// `None` for a server that is not known by its name: a remote does not say what runs there, and a guessed address
    /// leads nowhere.
    pub fn of(remote: &str) -> Option<Self> {
        let server = sentinel_protocol::source::remote(remote)?;
        let path = remote[server.len()..].trim_prefix('/').trim_suffix(".git");
        let (_, authority) = server.split_once("://")?;
        let host = authority.split_once('@').map_or(authority, |(_, h)| h);
        let forge = match host {
            "github.com" => Forge::GitHub,
            "gitlab.com" => Forge::GitLab,
            "codeberg.org" | "gitea.com" => Forge::Gitea,
            _ => return None,
        };
        // Only GitLab has groups within groups.
        match path.split('/').count() {
            2 => {}
            3.. if forge == Forge::GitLab => {}
            _ => return None,
        }
        let url = format!("https://{host}/{path}");
        Some(Self { forge, url })
    }
}

/// Where the source of a repository is read, for who may read the repository.
pub fn web_page(conn: &Connection, repo: RepoId) -> Result<Option<WebPage>> {
    match load_metadata(conn, repo) {
        Ok(held) => Ok(WebPage::of(&held.binding.remote)),
        Err(Error::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

#[derive(Debug)]
pub struct Metadata {
    pub binding: Binding,
    pub version: u64,
    pub revoked: bool,
    pub forge: Option<(InstallationId, u64)>,
    /// GitHub withdrew the access, and the binding returns with it.
    pub lost: bool,
    /// The remotes the repository had before it was renamed on GitHub.
    pub former: Vec<String>,
}

pub fn metadata(conn: &Connection, principal: Principal, repo: RepoId) -> Result<Metadata> {
    crate::auth::require_repo(conn, principal, repo, Permissions::READ)?;
    load_metadata(conn, repo)
}

pub fn metadata_trusted(conn: &Connection, repo: RepoId) -> Result<Metadata> {
    repo_tenant(conn, repo)?;
    load_metadata(conn, repo)
}

pub fn load_metadata(conn: &Connection, repo: RepoId) -> Result<Metadata> {
    type Row = (
        Vec<u8>,
        i64,
        bool,
        Option<[u8; 16]>,
        Option<i64>,
        bool,
        String,
    );
    let (bytes, version, revoked, installation, forge, lost, former): Row = conn
        .prepare_cached(
            "SELECT binding, version, revoked, installation_id, forge_repo_id, lost, former
             FROM source_bindings WHERE repo_id = ?1",
        )?
        .query_row([repo.as_bytes()], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        })
        .optional()?
        .ok_or(Error::NotFound)?;
    Ok(Metadata {
        binding: serde_json::from_slice(&bytes).map_err(|_| Error::Corrupt("source binding"))?,
        version: version as u64,
        revoked,
        forge: match (installation, forge) {
            (Some(i), Some(r)) => Some((
                InstallationId::from_bytes(i).map_err(|_| Error::Corrupt("installation id"))?,
                r as u64,
            )),
            (None, None) => None,
            _ => return Err(Error::Corrupt("forge association")),
        },
        lost,
        former: serde_json::from_str(&former).map_err(|_| Error::Corrupt("former remotes"))?,
    })
}

pub fn validate_source(
    conn: &Connection,
    repo: RepoId,
    source: &sentinel_pipeline::PinnedSource,
) -> Result<()> {
    match load_metadata(conn, repo) {
        Ok(m)
            if !m.revoked
                && (m.binding.remote == source.repo || m.former.contains(&source.repo))
                && source.ref_name.as_ref().is_none_or(|r| m.binding.allows(r)) =>
        {
            Ok(())
        }
        Ok(_) => Err(Error::Forbidden),
        Err(Error::NotFound) => Ok(()),
        Err(e) => Err(e),
    }
}

// Manual runs carry no credential, so only an unauthenticated public https remote may be fetched.
pub fn manual_remote_allowed(remote: &str) -> bool {
    #[cfg(feature = "test-support")]
    if LOCAL_MANUAL_SOURCES.load(std::sync::atomic::Ordering::Relaxed) {
        return true;
    }
    sentinel_protocol::source::manual_destination_allowed(remote)
}

#[cfg(feature = "test-support")]
static LOCAL_MANUAL_SOURCES: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Switches the manual-destination policy off for the whole process. Only
/// built with the `test-support` feature, which dev-dependencies enable and
/// no shipped binary does.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn permit_any_manual_source_for_tests() {
    LOCAL_MANUAL_SOURCES.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Whether the remote is on an https host the administrators approved, public or not.
fn approved(conn: &Connection, remote: &str) -> Result<bool> {
    let Some(host) =
        sentinel_protocol::source::remote(remote).filter(|h| h.starts_with("https://"))
    else {
        return Ok(false);
    };
    let settings = crate::settings::load(conn)?;
    Ok(settings.source_destinations.iter().any(|d| d == host))
}

pub fn validate_manual(
    conn: &Connection,
    repo: RepoId,
    source: &sentinel_pipeline::PinnedSource,
) -> Result<()> {
    match load_metadata(conn, repo) {
        Ok(_) => validate_source(conn, repo, source),
        Err(Error::NotFound)
            if manual_remote_allowed(&source.repo) || approved(conn, &source.repo)? =>
        {
            Ok(())
        }
        Err(Error::NotFound) => Err(Error::InvalidInput("manual source remote")),
        Err(e) => Err(e),
    }
}

pub fn attempt_repo(
    conn: &Connection,
    worker: WorkerId,
    attempt: AttemptId,
    now: UnixMillis,
) -> Result<(TenantId, RepoId)> {
    let (tenant,repo): ([u8;16],[u8;16]) = conn.prepare_cached("SELECT r.tenant_id,r.id FROM attempts a JOIN jobs j ON j.id=a.job_id JOIN runs x ON x.id=j.run_id JOIN repos r ON r.id=x.repo_id JOIN tenants t ON t.id=r.tenant_id AND t.active=1 JOIN workers w ON w.id=a.worker_id AND w.revoked_ms IS NULL JOIN pools p ON p.id=w.pool_id LEFT JOIN pool_grants g ON g.pool_id=p.id AND g.tenant_id=t.id WHERE a.id=?1 AND a.worker_id=?2 AND a.released_ms IS NULL AND a.acked_ms IS NOT NULL AND a.lease_until_ms>?3 AND j.fence=a.fence AND j.cancel_requested=0 AND x.cancel_requested=0 AND j.state_code IN (2,3) AND (p.owner_tenant_id=t.id OR g.tenant_id IS NOT NULL)")?.query_row(params![attempt.as_bytes(),worker.as_bytes(),now.0],|r|Ok((r.get(0)?,r.get(1)?))).optional()?.ok_or(Error::NotFound)?;
    Ok((
        TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant"))?,
        RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo"))?,
    ))
}

pub fn issue(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    key: &Key,
    now: UnixMillis,
) -> Result<Access> {
    // One statement: the terms, version and ciphertext come from one row image, so a concurrent rotation cannot mix them.
    type Row = (Vec<u8>, i64, bool, Option<[u8; 16]>, Vec<u8>);
    let (binding, version, revoked, installation, sealed): Row = conn
        .prepare_cached(
            "SELECT b.binding, b.version, b.revoked, b.installation_id, b.credential
             FROM source_bindings b JOIN tenants t ON t.id = b.tenant_id AND t.active = 1
             WHERE b.repo_id = ?1 AND b.tenant_id = ?2",
        )?
        .query_row(params![repo.as_bytes(), tenant.as_bytes()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .optional()?
        .ok_or(Error::NotFound)?;
    if revoked || installation.is_some() {
        return Err(Error::Forbidden);
    }
    let version = u64::try_from(version).map_err(|_| Error::Corrupt("source version"))?;
    let bytes = key
        .open(&context(tenant, repo, version), &sealed)
        .map_err(|_| Error::Corrupt("sealed source credential"))?;
    let access = Access {
        binding: serde_json::from_slice(&binding).map_err(|_| Error::Corrupt("source binding"))?,
        version,
        expires_ms: now.0.saturating_add(60_000),
        credential: serde_json::from_slice(&bytes)
            .map_err(|_| Error::Corrupt("source credential"))?,
    };
    if !access.validate(now.0) {
        return Err(Error::Corrupt("source access"));
    }
    Ok(access)
}

/// One checkout of a job in a run's source manifest: the repository, where it lands, the revision the
/// controller resolved for it, and the history selection the compiled spec declared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedSource {
    pub job_index: u32,
    pub checkout_index: u32,
    pub repo: RepoId,
    pub name: String,
    pub path: String,
    pub ref_name: Option<String>,
    pub revision: String,
    /// `shallow`, `full`, or the depth as a decimal string.
    pub history: String,
    pub resolved: UnixMillis,
}

impl ResolvedSource {
    fn check(&self) -> Result<()> {
        let hex = |sha: &str| {
            (sha.len() == 40 || sha.len() == 64)
                && sha
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if !hex(&self.revision)
            || self.name.is_empty()
            || self.name.len() > 256
            || self.path.len() > 256
            || !self.history.is_empty() && self.history.len() > 16
            || self
                .ref_name
                .as_ref()
                .is_some_and(|r| r.is_empty() || r.len() > 1024)
            || self
                .name
                .bytes()
                .chain(self.path.bytes())
                .chain(self.history.bytes())
                .any(|b| b < 32 || b == 127)
        {
            return Err(Error::InvalidInput("source manifest"));
        }
        Ok(())
    }
}

/// Records the revision a checkout resolved to for a job of a run. The row is written once — the first
/// attempt's resolution is the run's, so a rerun checks out that revision and never the branch's current
/// tip. Returns whether this call wrote it.
pub fn record_resolution(
    tx: &Transaction<'_>,
    tenant: TenantId,
    run: RunId,
    source: &ResolvedSource,
) -> Result<bool> {
    source.check()?;
    if source.job_index > i64::MAX as u32 || source.checkout_index > i64::MAX as u32 {
        return Err(Error::InvalidInput("source manifest"));
    }
    let changed = tx.prepare_cached("INSERT OR IGNORE INTO run_sources(tenant_id, run_id, job_index, checkout_index, repo_id,
            name, path, ref_name, revision, history, resolved_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)")?.execute(
        params![
            tenant.as_bytes(),
            run.as_bytes(),
            source.job_index as i64,
            source.checkout_index as i64,
            source.repo.as_bytes(),
            source.name,
            source.path,
            source.ref_name,
            source.revision,
            source.history,
            source.resolved.0
        ],
    )?;
    Ok(changed == 1)
}

/// One manifest row as SQLite returns it, before the ids are decoded.
type ManifestRow = (
    i64,
    i64,
    [u8; 16],
    String,
    String,
    Option<String>,
    String,
    String,
    i64,
);

fn resolved_source(row: &rusqlite::Row<'_>) -> rusqlite::Result<ManifestRow> {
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
    ))
}

fn decode_source(
    (job, checkout, repo, name, path, ref_name, revision, history, resolved): ManifestRow,
) -> Result<ResolvedSource> {
    let index =
        |value: i64, what: &'static str| u32::try_from(value).map_err(|_| Error::Corrupt(what));
    Ok(ResolvedSource {
        job_index: index(job, "run_sources.job_index")?,
        checkout_index: index(checkout, "run_sources.checkout_index")?,
        repo: RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?,
        name,
        path,
        ref_name,
        revision,
        history,
        resolved: UnixMillis(resolved),
    })
}

/// Every checkout of every job in a run, in job and checkout order: the run's source manifest.
pub fn manifest(conn: &Connection, tenant: TenantId, run: RunId) -> Result<Vec<ResolvedSource>> {
    let mut stmt = conn.prepare_cached(
        "SELECT job_index, checkout_index, repo_id, name, path, ref_name, revision, history,
                resolved_ms
         FROM run_sources WHERE tenant_id = ?1 AND run_id = ?2
         ORDER BY job_index, checkout_index",
    )?;
    let rows = stmt.query_map(params![tenant.as_bytes(), run.as_bytes()], resolved_source)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_source(row?)?);
    }
    Ok(out)
}

/// One job's checkouts, in checkout order.
pub fn job_manifest(
    conn: &Connection,
    tenant: TenantId,
    run: RunId,
    job_index: u32,
) -> Result<Vec<ResolvedSource>> {
    let mut stmt = conn.prepare_cached(
        "SELECT job_index, checkout_index, repo_id, name, path, ref_name, revision, history,
                resolved_ms
         FROM run_sources WHERE tenant_id = ?1 AND run_id = ?2 AND job_index = ?3
         ORDER BY checkout_index",
    )?;
    let rows = stmt.query_map(
        params![tenant.as_bytes(), run.as_bytes(), i64::from(job_index)],
        resolved_source,
    )?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_source(row?)?);
    }
    Ok(out)
}
