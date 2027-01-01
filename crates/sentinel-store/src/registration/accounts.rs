//! Who gets an account, at once or after approval.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_auth::{password, secret::Secret};
use sentinel_core::{InvitationId, TenantId, UnixMillis, UserId};

use super::{
    Authority, Registration,
    invitations::{
        Select, Usable, invitation_for_identity, redeem, tenant_is_open, usable_invitation,
    },
    policy,
};
use crate::{
    Error, Result, Store,
    local_auth::{Event, audit, audit_flood, record_flood},
};

pub enum Applicant<'a> {
    Local {
        display_name: &'a str,
        username: &'a str,
        password: &'a [u8],
    },
    Email {
        display_name: &'a str,
        email: &'a str,
        password: &'a [u8],
    },
    External {
        display_name: &'a str,
        provider: &'a str,
        subject: &'a str,
        /// The organization whose own App proved the identity; `None` for the shared App.
        tenant: Option<TenantId>,
    },
}

impl Applicant<'_> {
    fn display_name(&self) -> &str {
        match self {
            Applicant::Local { display_name, .. }
            | Applicant::Email { display_name, .. }
            | Applicant::External { display_name, .. } => display_name,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    RegistrationClosed,
    InvitationRequired,
    InvitationUnusable,
    AlreadyRegistered,
}

#[derive(Debug)]
pub enum Admission {
    Admitted(UserId),
    Pending(UserId),
    Refused(Refusal),
}

pub fn register(
    store: &Store,
    applicant: Applicant<'_>,
    invitation: Option<&Secret>,
    now: UnixMillis,
) -> Result<Admission> {
    register_with(store, applicant, invitation, None, now)
}

pub(crate) fn generated_username(user: UserId) -> String {
    format!("user-{}", sentinel_core::hex::encode(&user.as_bytes()[..6]))
}

struct Admissible {
    /// Spent when the account is created.
    redeemed: Option<Usable>,
    /// Rides on the verification link and is spent when the invited mailbox is proved.
    deferred: Option<InvitationId>,
}

/// What the registration policy and the presented invitation say about an applicant, before anything
/// is looked up about the applicant itself.
fn admissible(
    conn: &Connection,
    presented: Option<Select>,
    identity: Option<(&str, &str)>,
    email: Option<&str>,
    now: UnixMillis,
) -> Result<std::result::Result<Admissible, Refusal>> {
    let registration = policy(conn)?.registration;
    if registration == Registration::Closed {
        return Ok(Err(Refusal::RegistrationClosed));
    }
    let Some(selected) = presented else {
        return Ok(if registration == Registration::InviteOnly {
            Err(Refusal::InvitationRequired)
        } else {
            Ok(Admissible {
                redeemed: None,
                deferred: None,
            })
        });
    };
    let Some(found) = usable_invitation(conn, selected, now)? else {
        return Ok(Err(Refusal::InvitationUnusable));
    };
    if let Some((provider, subject)) = &found.identity
        && identity != Some((provider, subject))
    {
        return Ok(Err(Refusal::InvitationUnusable));
    }
    let Some(invited) = found.email.as_deref() else {
        return Ok(Ok(Admissible {
            redeemed: Some(found),
            deferred: None,
        }));
    };
    let open = match found.tenant {
        Some(tenant) => tenant_is_open(conn, tenant)?,
        None => true,
    };
    if email != Some(invited) || !open {
        return Ok(Err(Refusal::InvitationUnusable));
    }
    Ok(Ok(Admissible {
        redeemed: None,
        deferred: Some(found.id),
    }))
}

pub fn register_with(
    store: &Store,
    applicant: Applicant<'_>,
    invitation: Option<&Secret>,
    key: Option<std::sync::Arc<sentinel_auth::sealed::Key>>,
    now: UnixMillis,
) -> Result<Admission> {
    let presented = invitation.map(|secret| Select::Digest(secret.digest().0));
    apply(store, applicant, presented, key, now)
}

/// Admits the holder of a provider account the caller has just verified, when an unspent invitation
/// names that account. The verified identity stands in for the invitation's secret, which binds to it.
pub(crate) fn admit_identity(
    store: &Store,
    provider: &str,
    subject: &str,
    tenant: Option<TenantId>,
    display_name: &str,
    now: UnixMillis,
) -> Result<Option<UserId>> {
    let Some(invitation) =
        store.read(|conn| invitation_for_identity(conn, provider, subject, tenant, now))?
    else {
        return Ok(None);
    };
    let applicant = Applicant::External {
        display_name,
        provider,
        subject,
        tenant,
    };
    match apply(store, applicant, Some(Select::Id(invitation)), None, now)? {
        Admission::Admitted(user) => Ok(Some(user)),
        Admission::Pending(_) | Admission::Refused(_) => Ok(None),
    }
}

fn apply(
    store: &Store,
    applicant: Applicant<'_>,
    presented: Option<Select>,
    key: Option<std::sync::Arc<sentinel_auth::sealed::Key>>,
    now: UnixMillis,
) -> Result<Admission> {
    let display_name = applicant.display_name().to_owned();
    let proven_by = match applicant {
        Applicant::External { tenant, .. } => tenant,
        _ => None,
    };
    let (provider, subject, address) = match applicant {
        Applicant::Local { .. } => (None, None, None),
        Applicant::Email { email, .. } => (None, None, Some(crate::email::normalize(email)?)),
        Applicant::External {
            provider, subject, ..
        } => (Some(provider.to_owned()), Some(subject.to_owned()), None),
    };
    let identity = provider.as_deref().zip(subject.as_deref());
    // Asked before the password is hashed, so a refused stranger costs neither a hash nor the writer.
    if let Err(refusal) =
        store.read(|conn| admissible(conn, presented, identity, address.as_deref(), now))?
    {
        record_flood(
            store,
            Event::RegistrationRefused,
            None,
            Some(format!("{refusal:?}")),
        )?;
        return Ok(Admission::Refused(refusal));
    }
    let (username, phc, provider, subject, email) = match applicant {
        Applicant::Local {
            username, password, ..
        } => {
            let username = crate::local_auth::username(username)?.to_owned();
            let phc = password::hash(password).map_err(|_| Error::InvalidInput("password"))?;
            (Some(username), Some(phc), None, None, None)
        }
        Applicant::Email { password, .. } => {
            let phc = password::hash(password).map_err(|_| Error::InvalidInput("password"))?;
            (None, Some(phc), None, None, address)
        }
        Applicant::External { .. } => (None, None, provider, subject, None),
    };
    let outcome = store.writer().write(move |tx| {
        // Judged again inside the writer so a policy change committed in flight decides this application.
        let identity = provider.as_deref().zip(subject.as_deref());
        let (redeemed, deferred) = match admissible(tx, presented, identity, email.as_deref(), now)?
        {
            Ok(Admissible { redeemed, deferred }) => (redeemed, deferred),
            Err(refusal) => return refuse(tx, refusal),
        };

        let taken: bool = match (&username, &provider, &subject, &email) {
            (Some(username), _, _, _) => tx
                .prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM local_credentials WHERE username = ?1)",
                )?
                .query_row([username], |r| r.get(0))?,
            (_, Some(provider), Some(subject), _) => tx
                .prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM external_identities
                     WHERE provider = ?1 AND subject = ?2 AND tenant_id IS ?3)",
                )?
                .query_row(
                    params![
                        provider,
                        subject,
                        proven_by.as_ref().map(TenantId::as_bytes)
                    ],
                    |r| r.get(0),
                )?,
            (_, _, _, Some(email)) => tx
                .prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM users
                     WHERE email = ?1 AND email_verified_ms IS NOT NULL)",
                )?
                .query_row([email], |r| r.get(0))?,
            _ => return Err(Error::InvalidInput("applicant")),
        };
        if taken {
            return refuse(tx, Refusal::AlreadyRegistered);
        }

        let approved = redeemed.is_some();
        let user = UserId::new();
        tx.execute(
            "INSERT INTO users(id, display_name, created_ms, status, active, email)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                user.as_bytes(),
                display_name,
                now.0,
                if approved { 1 } else { 0 },
                approved,
                email
            ],
        )?;
        let claimed = match (&username, &phc, &provider, &subject, &email) {
            (Some(username), Some(phc), _, _, _) => {
                crate::local_auth::insert_credential(tx, user, username, phc, now)
            }
            (_, Some(phc), _, _, Some(_)) => {
                crate::local_auth::insert_credential(tx, user, &generated_username(user), phc, now)
            }
            (_, _, Some(provider), Some(subject), _) => {
                crate::auth::provisioning::link_verified_identity(
                    tx, user, provider, subject, proven_by, now,
                )
            }
            _ => Err(Error::InvalidInput("applicant")),
        };
        if let Err(Error::Sqlite(rusqlite::Error::SqliteFailure(code, _))) = &claimed
            && code.code == rusqlite::ErrorCode::ConstraintViolation
        {
            return Err(Error::Conflict);
        }
        claimed?;

        if let Some(found) = &redeemed {
            redeem(tx, found, user, now)?;
        }
        audit(
            tx,
            if approved {
                Event::RegistrationAdmitted
            } else {
                Event::RegistrationPending
            },
            None,
            Some(user),
            false,
            None,
        )?;
        if let Some(address) = &email {
            crate::email::request(tx, key.as_deref(), user, address, deferred, now)?;
        }
        Ok(if approved {
            Admission::Admitted(user)
        } else {
            Admission::Pending(user)
        })
    });
    match outcome {
        Err(Error::Conflict) => store
            .writer()
            .write(move |tx| refuse(tx, Refusal::AlreadyRegistered)),
        other => other,
    }
}

fn refuse(tx: &Transaction<'_>, reason: Refusal) -> Result<Admission> {
    audit_flood(
        tx,
        Event::RegistrationRefused,
        None,
        Some(&format!("{reason:?}")),
    )?;
    Ok(Admission::Refused(reason))
}

pub fn approve(
    tx: &Transaction<'_>,
    authority: Authority,
    user: UserId,
    now: UnixMillis,
) -> Result<()> {
    let _ = now;
    authority.require_platform(tx)?;
    let changed = tx.execute(
        "UPDATE users SET status = 1, active = 1 WHERE id = ?1 AND kind = 0 AND status = 0",
        [user.as_bytes()],
    )?;
    if changed == 0 {
        return Err(Error::NotFound);
    }
    audit(
        tx,
        Event::AccountApproved,
        authority.actor(),
        Some(user),
        authority.host_local(),
        None,
    )
}

/// Rejecting an approved account is irreversible, so it needs the same step-up as deactivation.
pub fn reject(
    tx: &Transaction<'_>,
    authority: Authority,
    user: UserId,
    now: UnixMillis,
) -> Result<()> {
    authority.require_platform(tx)?;
    let status: Option<i64> = tx
        .prepare_cached("SELECT status FROM users WHERE id = ?1 AND kind = 0 AND status != 2")?
        .query_row([user.as_bytes()], |r| r.get(0))
        .optional()?;
    match status {
        None => return Err(Error::NotFound),
        Some(0) => {}
        Some(_) => authority.require_privileged(tx)?,
    }
    let changed = tx.execute(
        "UPDATE users SET active = 0, status = 2 WHERE id = ?1 AND kind = 0 AND status != 2",
        [user.as_bytes()],
    )?;
    if changed == 0 {
        return Err(Error::NotFound);
    }
    crate::local_auth::revoke_all(tx, user, now)?;
    crate::tokens::revoke_all_for_user(tx, user, now)?;
    crate::oauth::revoke_all_for_user(tx, user, crate::oauth::reason::ACCOUNT, now)?;
    audit(
        tx,
        Event::AccountRejected,
        authority.actor(),
        Some(user),
        authority.host_local(),
        None,
    )
}

#[derive(Debug, PartialEq, Eq)]
pub struct Application {
    pub user: UserId,
    pub display_name: String,
    /// The address the applicant claims, and whether they proved it.
    pub email: Option<(String, bool)>,
    pub applied: UnixMillis,
}

pub fn pending(conn: &Connection, authority: Authority, limit: u16) -> Result<Vec<Application>> {
    if !(1..=100).contains(&limit) {
        return Err(Error::InvalidInput("page size"));
    }
    authority.require_platform(conn)?;
    let mut stmt = conn.prepare_cached(
        "SELECT id, display_name, created_ms, email, email_verified_ms IS NOT NULL FROM users
         WHERE kind = 0 AND status = 0 ORDER BY created_ms, id LIMIT ?1",
    )?;
    let rows = stmt.query_map([limit], |r| {
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, bool>(4)?,
        ))
    })?;
    rows.map(|row| {
        let row = row?;
        Ok(Application {
            user: UserId::from_bytes(row.0).map_err(|_| Error::Corrupt("user_id"))?,
            display_name: row.1,
            email: row.3.map(|email| (email, row.4)),
            applied: UnixMillis(row.2),
        })
    })
    .collect()
}
