use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_auth::secret::Secret;
use sentinel_core::{GithubAppId, TenantId, UnixMillis, UserId};

use crate::{
    Error, Result, Store,
    auth::Authority,
    local_auth::{Client, Event, Issued, Policy, audit, begin_session},
};

pub const STATE_TTL_MS: i64 = 10 * 60 * 1000;

pub const MAX_REDIRECT_BYTES: usize = 2048;

fn destination(redirect_to: Option<&str>) -> Result<Option<String>> {
    let Some(path) = redirect_to else {
        return Ok(None);
    };
    let acceptable = path.starts_with('/')
        && !path.starts_with("//")
        && path.len() <= MAX_REDIRECT_BYTES
        && !path.contains('\\')
        && !path.chars().any(char::is_control);
    if !acceptable {
        return Err(Error::InvalidInput("redirect target"));
    }
    Ok(Some(path.to_owned()))
}

// The callback must present both the state and the cookie, so a stolen redirect URL is not enough.
pub fn begin(
    store: &Store,
    provider: &str,
    app: GithubAppId,
    redirect_to: Option<&str>,
    now: UnixMillis,
    ttl_ms: i64,
) -> Result<Secret> {
    if provider.is_empty() || provider.len() > 64 {
        return Err(Error::InvalidInput("identity provider"));
    }
    if !(1..=STATE_TTL_MS).contains(&ttl_ms) {
        return Err(Error::InvalidInput("sign-in state lifetime"));
    }
    let destination = destination(redirect_to)?;
    let provider = provider.to_owned();
    let state = Secret::generate();
    let digest = state.digest();
    store.writer().write(move |tx| {
        tx.execute(
            "INSERT INTO sign_in_states(state_digest, provider, redirect_to, created_ms, expires_ms, app_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                digest.0,
                provider,
                destination,
                now.0,
                now.0.saturating_add(ttl_ms),
                app.as_bytes()
            ],
        )?;
        Ok(())
    })?;
    Ok(state)
}

/// The App the person was sent to, and where they wanted to go.
pub fn consume(
    store: &Store,
    provider: &str,
    presented: &Secret,
    now: UnixMillis,
) -> Result<(GithubAppId, Option<String>)> {
    let digest = presented.digest();
    let provider = provider.to_owned();
    store.writer().write(move |tx| {
        let (app, destination): ([u8; 16], Option<String>) = tx
            .prepare_cached(
                "UPDATE sign_in_states SET consumed_ms = ?3
                 WHERE state_digest = ?1 AND provider = ?2 AND consumed_ms IS NULL
                 AND expires_ms > ?3 RETURNING app_id, redirect_to",
            )?
            .query_row(params![digest.0, provider, now.0], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?
            .ok_or(Error::NotFound)?;
        let app =
            GithubAppId::from_bytes(app).map_err(|_| Error::Corrupt("sign_in_states.app_id"))?;
        Ok((app, destination))
    })
}

#[derive(Debug)]
pub enum Outcome {
    SignedIn(Issued),
    NoAccount,
}

pub fn complete(
    store: &Store,
    provider: &str,
    subject: &str,
    tenant: Option<TenantId>,
    policy: Policy,
    now: UnixMillis,
) -> Result<Outcome> {
    match linked(store, provider, subject, tenant)? {
        Some(user) => finish(
            store,
            provider,
            user,
            tenant,
            Browser::default(),
            policy,
            now,
        ),
        None => {
            reject(store, provider)?;
            Ok(Outcome::NoAccount)
        }
    }
}

fn linked(
    store: &Store,
    provider: &str,
    subject: &str,
    tenant: Option<TenantId>,
) -> Result<Option<UserId>> {
    match store.read(|conn| {
        crate::auth::provisioning::resolve_verified_identity(conn, provider, subject, tenant)
    }) {
        Ok(user) => Ok(Some(user)),
        Err(Error::NotFound) => Ok(None),
        Err(other) => Err(other),
    }
}

fn reject(store: &Store, provider: &str) -> Result<()> {
    let provider = provider.to_owned();
    store
        .writer()
        .write(move |tx| audit(tx, Event::LoginRejected, None, None, false, Some(&provider)))
}

/// The active account a verified identity signs in to, through the App of `tenant` or the shared one. An identity nobody
/// linked is admitted when an invitation names it; any other gets none, and the attempt is audited.
///
/// An organization's App admits its members and nobody else, and every other person is answered alike: it must not tell
/// an administrator of the organization that somebody has an account here.
pub fn resolve(
    store: &Store,
    provider: &str,
    subject: &str,
    display_name: &str,
    tenant: Option<TenantId>,
    now: UnixMillis,
) -> Result<Option<UserId>> {
    let known = match linked(store, provider, subject, tenant)? {
        Some(user) => Some((user, true)),
        None => store
            .read(|c| crate::auth::provisioning::resolve_elsewhere(c, provider, subject))?
            .map(|user| (user, false)),
    };
    let user = match known {
        None => crate::registration::admit_identity(
            store,
            provider,
            subject,
            tenant,
            display_name,
            now,
        )?,
        Some((user, linked)) => {
            let (provider, subject) = (provider.to_owned(), subject.to_owned());
            let entered = store.writer().write(move |tx| {
                if let Some(tenant) = tenant
                    && !crate::registration::enter(tx, &provider, &subject, tenant, user, now)?
                {
                    // GitHub may count them among its members already: linked, they are looked up at once.
                    if !linked && crate::github_members::is_github_backed(tx, tenant)? {
                        record_link(tx, user, &provider, &subject, Some(tenant), now)?;
                    }
                    crate::github_members::enqueue_user(tx, user, now)?;
                    return Ok(None);
                }
                if !linked {
                    record_link(tx, user, &provider, &subject, tenant, now)?;
                }
                Ok(Some(user))
            });
            match entered {
                // A deactivated account holds the link.
                Err(Error::Conflict) => None,
                other => other?,
            }
        }
    };
    if user.is_none() {
        reject(store, provider)?;
    }
    Ok(user)
}

/// The browser a sign-in comes from, with the session it had before, which ends.
#[derive(Default)]
pub struct Browser<'a> {
    pub previous: Option<&'a Secret>,
    pub client: Client,
}

// Through an organization's App the session reaches that organization alone.
// The browser's previous session is revoked in the same transaction, so it cannot outlive the switch.
pub fn finish(
    store: &Store,
    provider: &str,
    user: UserId,
    tenant: Option<TenantId>,
    browser: Browser<'_>,
    policy: Policy,
    now: UnixMillis,
) -> Result<Outcome> {
    let provider = provider.to_owned();
    let Browser { previous, client } = browser;
    let previous = previous.map(Secret::digest);
    let issued = store.writer().write(move |tx| {
        if let Some(digest) = previous {
            let ended: Option<[u8; 16]> = tx
                .prepare_cached(
                    "UPDATE sessions SET revoked_ms = ?2 WHERE token_digest = ?1
                     AND revoked_ms IS NULL RETURNING user_id",
                )?
                .query_row(params![digest.0, now.0], |r| r.get(0))
                .optional()?;
            if let Some(owner) = ended {
                let owner = UserId::from_bytes(owner).map_err(|_| Error::Corrupt("user_id"))?;
                audit(tx, Event::Logout, Some(owner), Some(owner), false, None)?;
            }
        }
        let issued = match begin_session(tx, user, &client, tenant, false, policy, now) {
            Err(Error::Sqlite(rusqlite::Error::SqliteFailure(code, _)))
                if code.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                return Err(Error::NotFound);
            }
            other => other?,
        };
        audit(
            tx,
            Event::LoginAccepted,
            Some(user),
            Some(user),
            false,
            Some(&provider),
        )?;
        Ok(issued)
    });
    match issued {
        Ok(issued) => Ok(Outcome::SignedIn(issued)),
        Err(Error::NotFound) => Ok(Outcome::NoAccount),
        Err(other) => Err(other),
    }
}

// Linking needs recent proof of presence: a stolen cookie must not attach an attacker's account. The proof is
// the session row itself, read in the transaction that links, so a session revoked or stamped out of its window
// after the request was identified attaches nothing (`Authority::require_fresh`).
// There is no host-local counterpart on purpose: whoever could name a subject could sign in as anybody.
pub fn link(
    store: &Store,
    authority: Authority,
    provider: &str,
    subject: &str,
    tenant: Option<TenantId>,
    now: UnixMillis,
) -> Result<()> {
    let principal = authority.principal().ok_or(Error::Forbidden)?;
    if principal.tenant.is_some() {
        return Err(Error::Forbidden);
    }
    let user = principal.user;
    let (provider, subject) = (provider.to_owned(), subject.to_owned());
    store.writer().write(move |tx| {
        authority.require_fresh(tx)?;
        record_link(tx, user, &provider, &subject, tenant, now)
    })
}

fn record_link(
    tx: &Transaction<'_>,
    user: UserId,
    provider: &str,
    subject: &str,
    tenant: Option<TenantId>,
    now: UnixMillis,
) -> Result<()> {
    crate::auth::provisioning::link_verified_identity(tx, user, provider, subject, tenant, now)
        .map_err(|error| match error {
            Error::Sqlite(rusqlite::Error::SqliteFailure(code, _))
                if code.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Error::Conflict
            }
            other => other,
        })?;
    crate::github_members::enqueue_user(tx, user, now)?;
    audit(
        tx,
        Event::IdentityLinked,
        Some(user),
        Some(user),
        false,
        Some(provider),
    )
}

pub fn unlink_host_local(
    store: &Store,
    user: UserId,
    provider: &str,
    now: UnixMillis,
) -> Result<()> {
    let provider = provider.to_owned();
    store.writer().write(move |tx| {
        let removed = tx.execute(
            "DELETE FROM external_identities WHERE user_id = ?1 AND provider = ?2",
            params![user.as_bytes(), provider],
        )?;
        if removed == 0 {
            return Err(Error::NotFound);
        }
        if provider == crate::github_members::PROVIDER {
            crate::github_members::identity_unlinked(tx, user, now)?;
        }
        audit(
            tx,
            Event::IdentityUnlinked,
            None,
            Some(user),
            true,
            Some(&provider),
        )
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct Identity {
    pub provider: String,
    pub subject: String,
    /// The organization whose App proved it, by its address; `None` for the shared App.
    pub organization: Option<String>,
    pub linked: UnixMillis,
}

/// What `authority` may see of the account's identities: one confined to an organization sees none that another
/// organization's App proved.
pub fn identities(conn: &Connection, authority: Authority, user: UserId) -> Result<Vec<Identity>> {
    if authority.actor() != Some(user) {
        authority
            .require_platform(conn)
            .map_err(|_| Error::NotFound)?;
    }
    let mut stmt = conn.prepare_cached(
        "SELECT e.provider, e.subject, e.created_ms, t.slug FROM external_identities e
         LEFT JOIN tenants t ON t.id = e.tenant_id
         WHERE e.user_id = ?1 AND (?2 IS NULL OR e.tenant_id IS NULL OR e.tenant_id = ?2)
         ORDER BY e.provider, e.created_ms, e.subject",
    )?;
    let within = authority.principal().and_then(|p| p.tenant);
    let within = within.as_ref().map(TenantId::as_bytes);
    let rows = stmt.query_map(params![user.as_bytes(), within], |r| {
        Ok(Identity {
            provider: r.get(0)?,
            subject: r.get(1)?,
            linked: UnixMillis(r.get(2)?),
            organization: r.get(3)?,
        })
    })?;
    rows.map(|row| row.map_err(Error::from)).collect()
}

pub(crate) const PURGE_STATES: &str = "DELETE FROM sign_in_states WHERE state_digest IN
     (SELECT state_digest FROM sign_in_states
      WHERE expires_ms <= ?1
      UNION ALL SELECT state_digest FROM sign_in_states WHERE consumed_ms IS NOT NULL LIMIT ?2)";

pub fn purge_expired(store: &Store, now: UnixMillis, limit: u32) -> Result<usize> {
    store
        .writer()
        .write(move |tx| Ok(tx.execute(PURGE_STATES, params![now.0, limit])?))
}
