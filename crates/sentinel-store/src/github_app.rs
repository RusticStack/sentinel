//! The GitHub Apps, and the one-time states that carry a person from Sentinel to GitHub and back.
//!
//! GitHub shows an App's name and owner to everyone who installs it, signs in through it or reads a check, so an
//! organization has an App of its own, and one that several share exists only on purpose. An App's private key, OAuth
//! client secret and webhook secret are sealed with `master.key`; nothing here ever returns them except [`load`],
//! which the controller calls to put the Apps in force. A state is stored as its digest, bound to the account, the
//! session, the App and the tenant that minted it, spent at most once and dead after ten minutes.

use std::fmt;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_auth::{sealed::Key, secret::Secret};
use sentinel_core::{
    GithubAppId, InstallationId, SessionId, TenantId, UnixMillis, UserId, auth::Principal,
};

use crate::{
    Error, Result, Store,
    local_auth::{Event, audit},
};

/// Ten minutes: long enough to read GitHub's form and confirm it, short enough that a state
/// copied out of a browser history is useless soon after. GitHub's own code lives an hour.
pub const STATE_TTL_MS: i64 = 10 * 60 * 1000;
/// Live states one account may hold; minting more drops its oldest.
pub const MAX_STATES_PER_USER: i64 = 16;

const REFUSAL_FLOOD_ROWS: i64 = 5;
const REFUSAL_FLOOD_WINDOW_MS: i64 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// Registering an App from a manifest, for one tenant or (platform administration) for all.
    Manifest = 1,
    /// Installing the App and binding the installation to one tenant.
    Install = 2,
}

impl Purpose {
    const fn name(self) -> &'static str {
        match self {
            Purpose::Manifest => "manifest",
            Purpose::Install => "installation",
        }
    }
}

/// Why a presented state was refused. The caller answers every case the same way; the reason
/// goes only to the audit log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Unknown,
    Foreign,
    Replayed,
    Expired,
}

impl Refusal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Refusal::Unknown => "unknown",
            Refusal::Foreign => "foreign",
            Refusal::Replayed => "replayed",
            Refusal::Expired => "expired",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spent {
    /// The App to register, or the one installed.
    pub app: GithubAppId,
    pub tenant: Option<TenantId>,
}

/// Mints a state for `purpose`, bound to this account and session, the App and the tenant.
pub fn mint(
    tx: &Transaction<'_>,
    purpose: Purpose,
    app: GithubAppId,
    user: UserId,
    session: SessionId,
    tenant: Option<TenantId>,
    now: UnixMillis,
) -> Result<(Secret, UnixMillis)> {
    if purpose == Purpose::Install && tenant.is_none() {
        return Err(Error::InvalidInput("state tenant"));
    }
    let secret = Secret::generate();
    let expires = UnixMillis(now.0 + STATE_TTL_MS);
    tx.prepare_cached(
        "INSERT INTO github_app_states(digest, purpose, user_id, session_id, tenant_id, created_ms, expires_ms, app_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?
    .execute(params![
        secret.digest().0,
        purpose as u8,
        user.as_bytes(),
        session.as_bytes(),
        tenant.as_ref().map(TenantId::as_bytes),
        now.0,
        expires.0,
        app.as_bytes()
    ])?;
    tx.prepare_cached(
        "DELETE FROM github_app_states WHERE user_id = ?1 AND digest IN (
             SELECT digest FROM github_app_states WHERE user_id = ?1
             ORDER BY created_ms DESC, digest LIMIT -1 OFFSET ?2)",
    )?
    .execute(params![user.as_bytes(), MAX_STATES_PER_USER])?;
    Ok((secret, expires))
}

/// purpose, user, session, tenant, expiry, spent, App.
type StateRow = (
    u8,
    [u8; 16],
    [u8; 16],
    Option<[u8; 16]>,
    i64,
    Option<i64>,
    [u8; 16],
);

/// Spends a presented state once. `Ok(Err(_))` is a refusal the caller audits with
/// [`audit_refusal`] in the same transaction and answers uniformly.
pub fn spend(
    tx: &Transaction<'_>,
    purpose: Purpose,
    presented: &Secret,
    user: UserId,
    session: SessionId,
    now: UnixMillis,
) -> Result<std::result::Result<Spent, Refusal>> {
    let digest = presented.digest().0;
    let row: Option<StateRow> = tx
        .prepare_cached(
            "SELECT purpose, user_id, session_id, tenant_id, expires_ms, used_ms, app_id
             FROM github_app_states WHERE digest = ?1",
        )?
        .query_row([digest], |r| {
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
        .optional()?;
    let Some((stored, owner, minted_in, tenant, expires, used, app)) = row else {
        return Ok(Err(Refusal::Unknown));
    };
    if stored != purpose as u8 || owner != *user.as_bytes() || minted_in != *session.as_bytes() {
        return Ok(Err(Refusal::Foreign));
    }
    if used.is_some() {
        return Ok(Err(Refusal::Replayed));
    }
    if expires <= now.0 {
        return Ok(Err(Refusal::Expired));
    }
    let spent = tx
        .prepare_cached(
            "UPDATE github_app_states SET used_ms = ?2 WHERE digest = ?1 AND used_ms IS NULL",
        )?
        .execute(params![digest, now.0])?;
    if spent != 1 {
        return Ok(Err(Refusal::Replayed));
    }
    let tenant = tenant
        .map(|t| TenantId::from_bytes(t).map_err(|_| Error::Corrupt("github_app_states.tenant_id")))
        .transpose()?;
    let app =
        GithubAppId::from_bytes(app).map_err(|_| Error::Corrupt("github_app_states.app_id"))?;
    Ok(Ok(Spent { app, tenant }))
}

/// Audits a refused state, at most five rows per account in ten seconds so a client repeating
/// a bad state cannot grow the log without bound.
pub fn audit_refusal(
    tx: &Transaction<'_>,
    purpose: Purpose,
    refusal: Refusal,
    user: UserId,
    now: UnixMillis,
) -> Result<()> {
    let detail = format!("{} {}", purpose.name(), refusal.as_str());
    tx.prepare_cached(
        "INSERT INTO auth_audit(at_ms, event, actor_user_id, subject_user_id, host_local, detail)
         SELECT ?1, ?2, ?3, NULL, 0, ?4
         WHERE (SELECT COUNT(*) FROM auth_audit
                WHERE at_ms > ?5 AND event = ?2 AND actor_user_id = ?3) < ?6",
    )?
    .execute(params![
        now.0,
        Event::GithubAppStateRefused as u8,
        user.as_bytes(),
        detail,
        now.0 - REFUSAL_FLOOD_WINDOW_MS,
        REFUSAL_FLOOD_ROWS
    ])?;
    Ok(())
}

/// Deletes expired states, spent or not, oldest first.
pub fn purge(store: &Store, now: UnixMillis, limit: u32) -> Result<usize> {
    store.writer().write(move |tx| {
        Ok(tx
            .prepare_cached(
                "DELETE FROM github_app_states WHERE digest IN (
                     SELECT digest FROM github_app_states WHERE expires_ms <= ?1
                     ORDER BY expires_ms LIMIT ?2)",
            )?
            .execute(params![now.0, limit])?)
    })
}

/// Audits why an installation could not be connected, bounded as [`audit_refusal`] is: the person who tried is told only
/// that it cannot be.
pub fn audit_not_connected(
    tx: &Transaction<'_>,
    why: &str,
    user: UserId,
    now: UnixMillis,
) -> Result<()> {
    tx.prepare_cached(
        "INSERT INTO auth_audit(at_ms, event, actor_user_id, subject_user_id, host_local, detail)
         SELECT ?1, ?2, ?3, NULL, 0, ?4
         WHERE (SELECT COUNT(*) FROM auth_audit
                WHERE at_ms > ?5 AND event = ?2 AND actor_user_id = ?3) < ?6",
    )?
    .execute(params![
        now.0,
        Event::InstallationRefused as u8,
        user.as_bytes(),
        why,
        now.0 - REFUSAL_FLOOD_WINDOW_MS,
        REFUSAL_FLOOD_ROWS
    ])?;
    Ok(())
}

/// The sealing context of one credential column, bound to our row and GitHub's App id: a value moved to another column
/// or another App does not open.
pub fn context(column: &str, id: GithubAppId, app_id: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(48 + column.len());
    out.extend_from_slice(b"sentinel github-app\0");
    out.extend_from_slice(column.as_bytes());
    out.push(0);
    out.extend_from_slice(id.as_bytes());
    out.extend_from_slice(&app_id.to_be_bytes());
    out
}

pub const KEY_COLUMN: &str = "sealed_key";
pub const CLIENT_SECRET_COLUMN: &str = "sealed_client_secret";
pub const WEBHOOK_SECRET_COLUMN: &str = "sealed_webhook_secret";

/// The App's public facts as GitHub reported them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Public {
    /// GitHub's web and API origins, where this App lives.
    pub web_url: String,
    pub api_url: String,
    pub app_id: u64,
    pub slug: String,
    pub name: String,
    pub owner: String,
    pub owner_id: u64,
    pub html_url: String,
    /// The OAuth client; without its secret nobody signs in through the App.
    pub client_id: Option<String>,
}

/// The App's credentials, already sealed: only ciphertext reaches the writer thread.
pub struct SealedValues {
    pub key: Vec<u8>,
    pub client_secret: Option<Vec<u8>>,
    pub webhook_secret: Option<Vec<u8>>,
}

impl fmt::Debug for SealedValues {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealedValues(..)")
    }
}

/// Seals the credentials under contexts naming their column, our row and GitHub's App id.
pub fn seal(
    key: &Key,
    id: GithubAppId,
    app_id: u64,
    pem: &str,
    client_secret: Option<&str>,
    webhook_secret: Option<&str>,
) -> SealedValues {
    let seal = |column, value: &str| key.seal(&context(column, id, app_id), value.as_bytes());
    SealedValues {
        key: seal(KEY_COLUMN, pem),
        client_secret: client_secret.map(|s| seal(CLIENT_SECRET_COLUMN, s)),
        webhook_secret: webhook_secret.map(|s| seal(WEBHOOK_SECRET_COLUMN, s)),
    }
}

/// The web and API origins of the GitHub this deployment works with, once it has an App or a linked identity. Account ids
/// count per GitHub: an identity proved on a second one could be anybody's on the first, so there is no second one.
pub fn server(conn: &Connection) -> Result<Option<(String, String)>> {
    Ok(conn
        .prepare_cached(
            "SELECT web_url, api_url FROM github_apps
             WHERE removed_ms IS NULL OR EXISTS(SELECT 1 FROM external_identities)
             ORDER BY created_ms DESC LIMIT 1",
        )?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?)
}

/// Stores an App for `tenant`, or the shared one: `Conflict` when there is one already, or when the same GitHub App is
/// registered elsewhere. Audited naming the App id and slug, which are public.
pub fn store(
    tx: &Transaction<'_>,
    id: GithubAppId,
    tenant: Option<TenantId>,
    app: &Public,
    sealed: &SealedValues,
    actor: Option<UserId>,
    now: UnixMillis,
) -> Result<()> {
    if app.app_id == 0 || app.app_id > i64::MAX as u64 || app.owner_id > i64::MAX as u64 {
        return Err(Error::InvalidInput("app id"));
    }
    if let Some(tenant) = tenant {
        tenant_is_personal(tx, tenant)?;
    }
    if server(tx)?.is_some_and(|(web, _)| web != app.web_url) {
        return Err(Error::InvalidInput("a second GitHub server"));
    }
    let inserted = tx.prepare_cached("INSERT INTO github_apps(id, tenant_id, web_url, api_url, app_id, slug, name, owner, owner_id, html_url,
             client_id, sealed_key, sealed_client_secret, sealed_webhook_secret, created_by, created_ms, sign_in_code)
         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17
         WHERE NOT EXISTS(SELECT 1 FROM github_apps WHERE removed_ms IS NULL
             AND (tenant_id IS ?2 OR (app_id = ?5 AND api_url = ?4)))")?.execute(params![
            id.as_bytes(),
            tenant.as_ref().map(TenantId::as_bytes),
            app.web_url,
            app.api_url,
            app.app_id as i64,
            app.slug,
            app.name,
            app.owner,
            app.owner_id as i64,
            app.html_url,
            app.client_id,
            sealed.key,
            sealed.client_secret,
            sealed.webhook_secret,
            actor.as_ref().map(UserId::as_bytes),
            now.0,
            tenant.map(|_| sign_in_code()),
        ],
    )?;
    if inserted == 0 {
        return Err(Error::Conflict);
    }
    record(tx, Event::GithubAppCreated, app.app_id, &app.slug, actor)
}

/// 128 random bits.
fn sign_in_code() -> String {
    let mut code = String::with_capacity(Secret::TEXT_LEN);
    Secret::generate().expose(&mut code);
    code.truncate(32);
    code
}

/// The page at which the people of the organization with this code sign in, from the root of the deployment.
pub fn sign_in_path(code: &str) -> String {
    format!("/login?organization={code}")
}

/// Gives the organization's own App another sign-in address. The one before answers from then on like one that never was.
pub fn renew_sign_in(tx: &Transaction<'_>, tenant: TenantId, actor: Option<UserId>) -> Result<()> {
    let app = owned(tx, Some(tenant))?.ok_or(Error::NotFound)?;
    tx.prepare_cached("UPDATE github_apps SET sign_in_code = ?2 WHERE id = ?1")?
        .execute(params![app.id.as_bytes(), sign_in_code()])?;
    record(
        tx,
        Event::SignInAddressRenewed,
        app.app_id,
        &app.slug,
        actor,
    )
}

/// Replaces the credentials of a stored App, whose GitHub identity stays.
pub fn replace(
    tx: &Transaction<'_>,
    id: GithubAppId,
    app: &Public,
    sealed: &SealedValues,
    actor: Option<UserId>,
) -> Result<()> {
    let changed = tx.prepare_cached("UPDATE github_apps SET slug = ?4, name = ?5, owner = ?6, owner_id = ?7, html_url = ?8, client_id = ?9,
             sealed_key = ?10, sealed_client_secret = ?11, sealed_webhook_secret = ?12, credentials = credentials + 1
         WHERE id = ?1 AND app_id = ?2 AND api_url = ?3 AND removed_ms IS NULL")?.execute(params![
            id.as_bytes(),
            app.app_id as i64,
            app.api_url,
            app.slug,
            app.name,
            app.owner,
            app.owner_id as i64,
            app.html_url,
            app.client_id,
            sealed.key,
            sealed.client_secret,
            sealed.webhook_secret,
        ],
    )?;
    if changed == 0 {
        return Err(Error::NotFound);
    }
    record(tx, Event::GithubAppReplaced, app.app_id, &app.slug, actor)
}

/// Forgets an App and its credentials. Its installations are given back, so repositories that came through it stop
/// building and return once an installation of another App shows them again.
pub fn remove(
    tx: &Transaction<'_>,
    id: GithubAppId,
    actor: Option<UserId>,
    now: UnixMillis,
) -> Result<()> {
    let found = facts(tx, id)?.ok_or(Error::NotFound)?;
    let bound: Vec<[u8; 16]> = tx
        .prepare_cached("SELECT id FROM installations WHERE app_id = ?1 AND tenant_id IS NOT NULL")?
        .query_map([id.as_bytes()], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for installation in bound {
        let installation = InstallationId::from_bytes(installation)
            .map_err(|_| Error::Corrupt("installation id"))?;
        crate::registration::release_installation(tx, installation, actor, now)?;
    }
    tx.prepare_cached(
        "DELETE FROM github_refresh WHERE id IN (SELECT id FROM installations WHERE app_id = ?1)",
    )?
    .execute([id.as_bytes()])?;
    tx.prepare_cached(
        "UPDATE github_apps SET removed_ms = ?2, sealed_key = NULL, sealed_client_secret = NULL,
             sealed_webhook_secret = NULL, sign_in_code = NULL WHERE id = ?1",
    )?
    .execute(params![id.as_bytes(), now.0])?;
    record(
        tx,
        Event::GithubAppRemoved,
        found.app_id,
        &found.slug,
        actor,
    )
}

fn record(
    tx: &Transaction<'_>,
    event: Event,
    app_id: u64,
    slug: &str,
    actor: Option<UserId>,
) -> Result<()> {
    let detail = format!("app {app_id} {slug}");
    audit(tx, event, actor, None, actor.is_none(), Some(&detail))
}

/// A stored App's public facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    pub id: GithubAppId,
    /// The organization it belongs to; `None` for the shared one.
    pub tenant: Option<TenantId>,
    pub web_url: String,
    pub api_url: String,
    pub app_id: u64,
    pub slug: String,
    pub name: String,
    pub owner: String,
    pub owner_id: u64,
    pub html_url: String,
    pub client_id: Option<String>,
    /// The random part of the organization's sign-in address; a shared App has none. For its administrators alone.
    pub sign_in_code: Option<String>,
}

const FACTS: &str =
    "id, tenant_id, web_url, api_url, app_id, slug, name, owner, owner_id, html_url, client_id,
     sign_in_code";

fn decode_facts(r: &rusqlite::Row<'_>) -> Result<Facts> {
    Ok(Facts {
        id: GithubAppId::from_bytes(r.get(0)?).map_err(|_| Error::Corrupt("github_apps.id"))?,
        tenant: r
            .get::<_, Option<[u8; 16]>>(1)?
            .map(|t| TenantId::from_bytes(t).map_err(|_| Error::Corrupt("github_apps.tenant_id")))
            .transpose()?,
        web_url: r.get(2)?,
        api_url: r.get(3)?,
        app_id: r.get::<_, i64>(4)? as u64,
        slug: r.get(5)?,
        name: r.get(6)?,
        owner: r.get(7)?,
        owner_id: r.get::<_, i64>(8)? as u64,
        html_url: r.get(9)?,
        client_id: r.get(10)?,
        sign_in_code: r.get(11)?,
    })
}

fn one(conn: &Connection, filter: &str, value: impl rusqlite::ToSql) -> Result<Option<Facts>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {FACTS} FROM github_apps WHERE removed_ms IS NULL AND {filter}"
    ))?;
    let mut rows = stmt.query([value])?;
    rows.next()?.map(decode_facts).transpose()
}

pub fn facts(conn: &Connection, id: GithubAppId) -> Result<Option<Facts>> {
    one(conn, "id = ?1", id.as_bytes())
}

/// The App of `tenant` alone, or the shared one.
pub fn owned(conn: &Connection, tenant: Option<TenantId>) -> Result<Option<Facts>> {
    one(
        conn,
        "COALESCE(tenant_id, x'') = COALESCE(?1, x'')",
        tenant.as_ref().map(TenantId::as_bytes),
    )
}

/// The App `tenant` speaks through: its own, else the shared one.
pub fn for_tenant(conn: &Connection, tenant: TenantId) -> Result<Option<Facts>> {
    match owned(conn, Some(tenant))? {
        Some(own) => Ok(Some(own)),
        None => owned(conn, None),
    }
}

/// The App of the active organization whose sign-in address holds `code`.
pub fn at_sign_in(conn: &Connection, code: &str) -> Result<Option<GithubAppId>> {
    conn.prepare_cached(
        "SELECT a.id FROM github_apps a JOIN tenants t ON t.id = a.tenant_id AND t.active = 1
         WHERE a.sign_in_code = ?1 AND a.removed_ms IS NULL",
    )?
    .query_row([code], |r| r.get(0))
    .optional()?
    .map(|id| GithubAppId::from_bytes(id).map_err(|_| Error::Corrupt("github_apps.id")))
    .transpose()
}

/// Every App, for the platform administrator and the start of the controller.
pub fn all(conn: &Connection) -> Result<Vec<Facts>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {FACTS} FROM github_apps WHERE removed_ms IS NULL ORDER BY created_ms, id"
    ))?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(decode_facts(row)?);
    }
    Ok(out)
}

/// An App with its credentials opened. Never printed; wiped on drop. A credential that does not open is absent and
/// counted in `unopened`, so that one lost key costs one App.
pub struct Credentials {
    pub facts: Facts,
    pub pem: Option<String>,
    pub client_secret: Option<String>,
    pub webhook_secret: Option<String>,
    pub unopened: u32,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("facts", &self.facts)
            .field("unopened", &self.unopened)
            .finish_non_exhaustive()
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        [
            &mut self.pem,
            &mut self.client_secret,
            &mut self.webhook_secret,
        ]
        .into_iter()
        .flatten()
        .for_each(sentinel_auth::secret::wipe_string);
    }
}

fn open_text(key: &Key, column: &'static str, facts: &Facts, sealed: &[u8]) -> Option<String> {
    let plain = key
        .open(&context(column, facts.id, facts.app_id), sealed)
        .ok()?;
    String::from_utf8(plain)
        .map_err(|e| sentinel_auth::secret::wipe(&mut e.into_bytes()))
        .ok()
}

type SealedRow = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);

pub fn load(conn: &Connection, key: &Key, facts: Facts) -> Result<Credentials> {
    let (pem, client, hook): SealedRow = conn
        .prepare_cached(
            "SELECT sealed_key, sealed_client_secret, sealed_webhook_secret FROM github_apps
             WHERE id = ?1 AND removed_ms IS NULL",
        )?
        .query_row([facts.id.as_bytes()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?
        .ok_or(Error::NotFound)?;
    let mut unopened = 0;
    let mut open = |column, sealed: Option<Vec<u8>>| {
        let opened = open_text(key, column, &facts, &sealed?);
        unopened += u32::from(opened.is_none());
        opened
    };
    let pem = open(KEY_COLUMN, Some(pem));
    let client_secret = open(CLIENT_SECRET_COLUMN, client);
    let webhook_secret = open(WEBHOOK_SECRET_COLUMN, hook);
    Ok(Credentials {
        facts,
        pem,
        client_secret,
        webhook_secret,
        unopened,
    })
}

/// The GitHub account id linked to this account that counts for `tenant`: proven through the tenant's own App, else
/// through the shared one. Without a tenant only the latter counts.
pub fn linked_github_id(
    conn: &Connection,
    user: UserId,
    tenant: Option<TenantId>,
) -> Result<Option<u64>> {
    let subject: Option<String> = conn
        .prepare_cached(
            "SELECT subject FROM external_identities
             WHERE provider = 'github' AND user_id = ?1 AND (tenant_id IS NULL OR tenant_id = ?2)
             ORDER BY tenant_id IS NULL, created_ms, subject LIMIT 1",
        )?
        .query_row(
            params![user.as_bytes(), tenant.as_ref().map(TenantId::as_bytes)],
            |r| r.get(0),
        )
        .optional()?;
    subject
        .map(|s| s.parse().map_err(|_| Error::Corrupt("github subject")))
        .transpose()
}

/// Whether `tenant` is a personal namespace (`Some(true)`), an organization or absent.
pub fn tenant_is_personal(conn: &Connection, tenant: TenantId) -> Result<bool> {
    let kind: i64 = conn
        .prepare_cached("SELECT kind FROM tenants WHERE id = ?1 AND active = 1")?
        .query_row([tenant.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::NotFound)?;
    Ok(kind == 1)
}

/// An installation as GitHub reported it to the App just now.
pub struct Observed<'a> {
    pub external_id: u64,
    pub account_id: u64,
    pub login: &'a str,
    pub personal: bool,
    pub suspended: bool,
    pub permissions_valid: bool,
    /// What runner mode needs, as this snapshot states it.
    pub runner: sentinel_core::RunnerPermissions,
    /// Which write permissions of the runner label pull request it grants.
    pub write: sentinel_core::WritePermissions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    Bound(InstallationId),
    /// Already bound to this tenant: nothing changed (GitHub's `setup_action=update`).
    Already(InstallationId),
}

/// Records the fresh snapshot and binds the installation of `app` to `tenant` through the
/// [`crate::registration::bind_installation`] rule. An organization's installation binds only to an organization tenant
/// (`Forbidden`); one bound to another tenant is `Conflict`.
pub fn bind(
    tx: &Transaction<'_>,
    principal: Principal,
    app: GithubAppId,
    tenant: TenantId,
    observed: &Observed<'_>,
    now: UnixMillis,
) -> Result<Bound> {
    if !observed.personal && tenant_is_personal(tx, tenant)? {
        return Err(Error::Forbidden);
    }
    let existing: Option<(Option<[u8; 16]>, i64)> = tx
        .prepare_cached(
            "SELECT tenant_id, lifecycle_version FROM installations
             WHERE app_id = ?1 AND external_id = ?2",
        )?
        .query_row(
            params![app.as_bytes(), observed.external_id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((Some(bound), _)) = existing
        && bound != *tenant.as_bytes()
    {
        return Err(Error::Conflict);
    }
    let id = crate::sources_forge::refresh(
        tx,
        crate::sources_forge::Snapshot {
            app,
            external_id: observed.external_id,
            account_id: observed.account_id,
            login: observed.login,
            personal: observed.personal,
            suspended: observed.suspended,
            permissions_valid: observed.permissions_valid,
            runner: observed.runner,
            write: observed.write,
            expected: existing.map_or(0, |(_, version)| version as u64),
        },
        now,
    )?;
    crate::github_events::schedule(tx, id, now)?;
    if matches!(existing, Some((Some(_), _))) {
        crate::auth::require_tenant_admin(tx, principal, tenant)?;
        return Ok(Bound::Already(id));
    }
    crate::registration::bind_installation(tx, principal, id, tenant, now)?;
    Ok(Bound::Bound(id))
}

/// Whether an installation is one that whoever connects `tenant` must have meant. GitHub's page offers every account of
/// the person, so one that merely came back may be a slip, and it would show a stranger's repositories to the members.
pub fn is_expected(
    conn: &Connection,
    app: &Facts,
    tenant: TenantId,
    external_id: u64,
    account_id: u64,
    login: &str,
) -> Result<bool> {
    let bound: Option<[u8; 16]> = conn
        .prepare_cached(
            "SELECT tenant_id FROM installations WHERE app_id = ?1 AND external_id = ?2",
        )?
        .query_row(params![app.id.as_bytes(), external_id.to_string()], |r| {
            r.get(0)
        })
        .optional()?
        .flatten();
    if bound == Some(*tenant.as_bytes()) {
        return Ok(true);
    }
    if app.tenant.is_some() {
        return Ok(account_id == app.owner_id);
    }
    Ok(tenant_is_personal(conn, tenant)?
        || crate::registration::tenant_slug(conn, tenant)?
            .is_some_and(|slug| slug.eq_ignore_ascii_case(login)))
}

/// The App of tests that only need installations to have one: shared, with an id that never changes and a key that does
/// not open. Built only with the `test-support` feature, which dev-dependencies enable and no shipped binary does.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn stand_in(conn: &Connection) -> Result<GithubAppId> {
    let id = stand_in_id();
    conn.prepare_cached("INSERT INTO github_apps(id, web_url, api_url, app_id, slug, name, owner, owner_id, html_url, sealed_key,
             created_ms)
         SELECT ?1, 'https://github.com', 'https://api.github.com', 1, 'shared', 'Shared', 'platform', 1,
             'https://github.com/apps/shared', x'00', 0
         WHERE NOT EXISTS(SELECT 1 FROM github_apps WHERE id = ?1)")?.execute([id.as_bytes()],
    )?;
    Ok(id)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn stand_in_id() -> GithubAppId {
    let mut bytes = [0x11; 16];
    (bytes[6], bytes[8]) = (0x41, 0x81);
    GithubAppId::from_bytes(bytes).expect("a version 4 UUID")
}
