use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_auth::secret::Secret;
use sentinel_core::{
    InvitationId, TenantId, UnixMillis, UserId,
    auth::{Permissions, Role},
};

use super::Authority;
use crate::{
    Error, Result, Store,
    local_auth::{Event, audit},
};

const DAY_MS: i64 = 24 * 60 * 60 * 1000;
pub const DEFAULT_INVITATION_MS: i64 = 7 * DAY_MS;
pub const MAX_INVITATION_MS: i64 = 30 * DAY_MS;
pub const INVITATION_RETAIN_MS: i64 = 7 * DAY_MS;

#[derive(Clone, Copy, Debug)]
pub struct Terms<'a> {
    pub tenant: Option<TenantId>,
    pub role: Option<Role>,
    pub identity: Option<(&'a str, &'a str)>,
    pub lifetime_ms: i64,
}

impl Default for Terms<'_> {
    fn default() -> Self {
        Self {
            tenant: None,
            role: None,
            identity: None,
            lifetime_ms: DEFAULT_INVITATION_MS,
        }
    }
}

pub struct Invitation {
    pub id: InvitationId,
    pub secret: Secret,
    pub expires: UnixMillis,
}

fn check_terms(terms: &Terms<'_>) -> Result<()> {
    if terms.tenant.is_some() != terms.role.is_some() {
        return Err(Error::InvalidInput("invitation membership"));
    }
    if let Some((provider, subject)) = terms.identity
        && (provider.is_empty() || provider.len() > 64 || subject.is_empty() || subject.len() > 255)
    {
        return Err(Error::InvalidInput("invitation identity"));
    }
    if !(1..=MAX_INVITATION_MS).contains(&terms.lifetime_ms) {
        return Err(Error::InvalidInput("invitation lifetime"));
    }
    Ok(())
}

pub fn invite(
    tx: &Transaction<'_>,
    authority: Authority,
    terms: Terms<'_>,
    now: UnixMillis,
) -> Result<Invitation> {
    invite_to(tx, authority, terms, None, now)
}

pub const EMAIL_INVITES_PER_HOUR: i64 = 50;
const EMAIL_INVITES_WINDOW_MS: i64 = 60 * 60 * 1000;

/// When an organization that has sent as many invitations as it may in an hour can send the next one.
pub fn next_email_invite(
    conn: &Connection,
    tenant: TenantId,
    now: UnixMillis,
) -> Result<Option<UnixMillis>> {
    Ok(conn
        .prepare_cached(
            "SELECT created_ms FROM invitations
             WHERE tenant_id = ?1 AND email IS NOT NULL AND created_ms > ?2
             ORDER BY created_ms DESC LIMIT 1 OFFSET ?3",
        )?
        .query_row(
            params![
                tenant.as_bytes(),
                now.0 - EMAIL_INVITES_WINDOW_MS,
                EMAIL_INVITES_PER_HOUR - 1
            ],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
        .map(|created| UnixMillis(created + EMAIL_INVITES_WINDOW_MS)))
}

pub fn invite_by_email(
    tx: &Transaction<'_>,
    authority: Authority,
    terms: Terms<'_>,
    email: &str,
    key: Option<&sentinel_auth::sealed::Key>,
    now: UnixMillis,
) -> Result<Invited> {
    let email = crate::email::normalize(email)?;
    let invitation = invite_to(tx, authority, terms, Some(&email), now)?;
    let sign_in_code = match terms.tenant {
        Some(_) => crate::github_app::owned(tx, terms.tenant)?.and_then(|app| app.sign_in_code),
        None => None,
    };
    let (Some(key), Some(url), Some(tenant)) = (key, crate::email::delivery_url(tx)?, terms.tenant)
    else {
        return Ok(Invited {
            invitation,
            sign_in_code,
            queued: false,
        });
    };
    let slug: String = tx
        .prepare_cached("SELECT slug FROM tenants WHERE id = ?1")?
        .query_row([tenant.as_bytes()], |r| r.get(0))?;
    let (subject, body) =
        crate::email::invitation_message(&url, &invitation.secret, &slug, sign_in_code.as_deref());
    // The organization's own messages to the mailbox are the only ones it is told about.
    let (own, last): (i64, Option<i64>) = tx
        .prepare_cached(
            "SELECT COUNT(*), MAX(created_ms) FROM invitations
             WHERE tenant_id = ?1 AND email = ?2 AND created_ms > ?3 AND id != ?4",
        )?
        .query_row(
            params![
                tenant.as_bytes(),
                email,
                now.0 - crate::email::RESEND_WINDOW_MS,
                invitation.id.as_bytes()
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
    if own >= crate::email::RECIPIENT_PER_WINDOW
        || last.is_some_and(|last| last > now.0 - crate::email::RECIPIENT_COOLDOWN_MS)
    {
        return Ok(Invited {
            invitation,
            sign_in_code,
            queued: false,
        });
    }
    let queued = crate::email::enqueue(
        tx,
        key,
        &crate::email::Outgoing {
            kind: crate::email::Kind::Invitation,
            recipient: &email,
            subject: &subject,
            body: &body,
            ttl_ms: terms.lifetime_ms,
        },
        now,
    )?;
    Ok(Invited {
        invitation,
        sign_in_code,
        queued,
    })
}

/// At most so many repositories are named by one invitation; "all" has no such bound.
pub const MAX_INVITED_REPOS: usize = 1_000;

/// Which repositories an invitation opens.
#[derive(Clone, Copy, Debug)]
pub enum Opens<'a> {
    /// Every one there is when the person joins.
    All,
    Named(&'a [String]),
}

/// Adds what the invited person may do from the start. Belongs into the transaction that made the invitation.
pub fn open_with_invitation(
    tx: &Transaction<'_>,
    authority: Authority,
    tenant: TenantId,
    invitation: InvitationId,
    opens: Opens<'_>,
    permissions: Permissions,
) -> Result<()> {
    if authority.require_platform(tx).is_err() {
        let principal = authority.principal().ok_or(Error::Forbidden)?;
        crate::auth::require_tenant_admin(tx, principal, tenant)?;
    }
    if permissions == Permissions::NONE || !Permissions::REPOSITORY.contains(permissions) {
        return Err(Error::InvalidInput("repository permissions"));
    }
    let admin: bool = tx
        .prepare_cached(
            "SELECT role IS 3 FROM invitations
             WHERE id = ?1 AND tenant_id = ?2 AND redeemed_ms IS NULL AND revoked_ms IS NULL",
        )?
        .query_row(params![invitation.as_bytes(), tenant.as_bytes()], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or(Error::NotFound)?;
    if admin {
        return Err(Error::InvalidInput(
            "repositories of an administrator, who has all",
        ));
    }
    let names = match opens {
        Opens::All => {
            tx.prepare_cached(
                "INSERT INTO invitation_repos(invitation_id, tenant_id, permissions) VALUES (?1, ?2, ?3)",
            )?
            .execute(params![invitation.as_bytes(), tenant.as_bytes(), permissions.bits()])?;
            return Ok(());
        }
        Opens::Named(names) => names,
    };
    if names.is_empty() || names.len() > MAX_INVITED_REPOS {
        return Err(Error::InvalidInput("invited repositories"));
    }
    let mut insert = tx.prepare_cached(
        "INSERT INTO invitation_repos(invitation_id, tenant_id, repo_id, permissions)
         SELECT ?1, tenant_id, id, ?4 FROM repos WHERE tenant_id = ?2 AND name = ?3",
    )?;
    let mut given = std::collections::BTreeSet::new();
    for name in names.iter().filter(|name| given.insert(name.as_str())) {
        if insert.execute(params![
            invitation.as_bytes(),
            tenant.as_bytes(),
            name,
            permissions.bits()
        ])? == 0
        {
            return Err(Error::NotFound);
        }
    }
    Ok(())
}

/// Returns how many repositories were opened.
fn give_invited(
    tx: &Transaction<'_>,
    invitation: InvitationId,
    tenant: TenantId,
    user: UserId,
) -> Result<usize> {
    Ok(tx
        .prepare_cached(
            "INSERT INTO repo_grants(tenant_id, user_id, repo_id, permissions)
             SELECT r.tenant_id, ?3, r.id, i.permissions
             FROM invitation_repos i JOIN repos r
               ON r.tenant_id = i.tenant_id AND (i.repo_id IS NULL OR r.id = i.repo_id)
             WHERE i.invitation_id = ?1 AND i.tenant_id = ?2
             ON CONFLICT(tenant_id, user_id, repo_id) DO NOTHING",
        )?
        .execute(params![
            invitation.as_bytes(),
            tenant.as_bytes(),
            user.as_bytes()
        ])?)
}

pub struct Invited {
    pub invitation: Invitation,
    /// Of the organization's own App, for the link to lead there.
    pub sign_in_code: Option<String>,
    pub queued: bool,
}

fn invite_to(
    tx: &Transaction<'_>,
    authority: Authority,
    terms: Terms<'_>,
    email: Option<&str>,
    now: UnixMillis,
) -> Result<Invitation> {
    check_terms(&terms)?;
    if authority.require_platform(tx).is_err() {
        let principal = authority.principal().ok_or(Error::Forbidden)?;
        let tenant = terms.tenant.ok_or(Error::Forbidden)?;
        crate::auth::require_tenant_admin(tx, principal, tenant)?;
    }
    if email.is_some() {
        let tenant = terms
            .tenant
            .ok_or(Error::InvalidInput("invitation organization"))?;
        if terms.identity.is_some() {
            return Err(Error::InvalidInput("invitation identity"));
        }
        if crate::github_members::is_github_backed(tx, tenant)? {
            return Err(Error::InvalidInput("organization backed by GitHub"));
        }
        if next_email_invite(tx, tenant, now)?.is_some() {
            return Err(Error::Overloaded);
        }
    }
    if let Some(tenant) = terms.tenant {
        crate::github_members::require_app_managed(tx, tenant, None)?;
    }
    let id = InvitationId::new();
    let secret = Secret::generate();
    let expires = UnixMillis(now.0.saturating_add(terms.lifetime_ms));
    let (provider, subject) = match terms.identity {
        Some((provider, subject)) => (Some(provider), Some(subject)),
        None => (None, None),
    };
    tx.execute(
        "INSERT INTO invitations(token_digest, id, tenant_id, role, provider, subject,
            created_by, created_ms, expires_ms, email)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            secret.digest().0,
            id.as_bytes(),
            terms.tenant.as_ref().map(TenantId::as_bytes),
            terms.role.map(|role| role as u8),
            provider,
            subject,
            authority.actor().as_ref().map(UserId::as_bytes),
            now.0,
            expires.0,
            email
        ],
    )?;
    audit(
        tx,
        Event::InvitationCreated,
        authority.actor(),
        None,
        authority.host_local(),
        email.map(|_| "email"),
    )?;
    Ok(Invitation {
        id,
        secret,
        expires,
    })
}

pub fn tenant_slug(conn: &Connection, tenant: TenantId) -> Result<Option<String>> {
    Ok(conn
        .prepare_cached("SELECT slug FROM tenants WHERE id = ?1")?
        .query_row([tenant.as_bytes()], |r| r.get(0))
        .optional()?)
}

pub fn revoke_tenant_invitation(
    tx: &Transaction<'_>,
    authority: Authority,
    tenant: TenantId,
    id: InvitationId,
    now: UnixMillis,
) -> Result<()> {
    let owner: Option<Option<[u8; 16]>> = tx
        .prepare_cached("SELECT tenant_id FROM invitations WHERE id = ?1")?
        .query_row([id.as_bytes()], |r| r.get(0))
        .optional()?;
    if owner.flatten().as_ref() != Some(tenant.as_bytes()) {
        return Err(Error::NotFound);
    }
    revoke_invitation(tx, authority, id, now)
}

pub fn revoke_invitation(
    tx: &Transaction<'_>,
    authority: Authority,
    id: InvitationId,
    now: UnixMillis,
) -> Result<()> {
    let tenant: Option<[u8; 16]> = tx
        .prepare_cached("SELECT tenant_id FROM invitations WHERE id = ?1")?
        .query_row([id.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::NotFound)?;
    if authority.require_platform(tx).is_err() {
        let principal = authority.principal().ok_or(Error::NotFound)?;
        let tenant = tenant.ok_or(Error::NotFound)?;
        let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?;
        crate::auth::require_tenant_admin(tx, principal, tenant).map_err(|_| Error::NotFound)?;
    }
    tx.execute(
        "UPDATE invitations SET revoked_ms = ?2 WHERE id = ?1 AND revoked_ms IS NULL",
        params![id.as_bytes(), now.0],
    )?;
    audit(
        tx,
        Event::InvitationRevoked,
        authority.actor(),
        None,
        authority.host_local(),
        None,
    )
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvitationRecord {
    pub id: InvitationId,
    pub tenant: Option<TenantId>,
    pub role: Option<Role>,
    pub identity: Option<(String, String)>,
    pub expires: UnixMillis,
    pub redeemed: bool,
    pub revoked: bool,
    pub email: Option<String>,
    pub opened: Option<Opened>,
}

/// The repositories an invitation names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// All there are when the person joins; `count` and `names` are empty then.
    pub all: bool,
    pub count: u32,
    /// The first few by name.
    pub names: Vec<String>,
    pub permissions: Permissions,
}

fn opened(conn: &Connection, invitation: &[u8; 16]) -> Result<Option<Opened>> {
    let mut stmt = conn.prepare_cached(
        "SELECT i.permissions, r.name, COUNT(*) OVER () FROM invitation_repos i
         LEFT JOIN repos r ON r.id = i.repo_id
         WHERE i.invitation_id = ?1 ORDER BY r.name LIMIT 5",
    )?;
    let mut rows = stmt.query([invitation])?;
    let mut out: Option<Opened> = None;
    while let Some(r) = rows.next()? {
        let name: Option<String> = r.get(1)?;
        let permissions = Permissions::from_bits(r.get(0)?)
            .ok_or(Error::Corrupt("invitation_repos.permissions"))?;
        let count = if name.is_some() { r.get(2)? } else { 0 };
        let out = out.get_or_insert(Opened {
            all: name.is_none(),
            count,
            names: Vec::new(),
            permissions,
        });
        out.names.extend(name);
    }
    Ok(out)
}

pub fn invitations(
    conn: &Connection,
    authority: Authority,
    tenant: Option<TenantId>,
    limit: u16,
) -> Result<Vec<InvitationRecord>> {
    if !(1..=100).contains(&limit) {
        return Err(Error::InvalidInput("page size"));
    }
    if authority.require_platform(conn).is_err() {
        let principal = authority.principal().ok_or(Error::NotFound)?;
        let tenant = tenant.ok_or(Error::NotFound)?;
        crate::auth::require_tenant_admin(conn, principal, tenant).map_err(|_| Error::NotFound)?;
    }
    let mut stmt = conn.prepare_cached(
        "SELECT id, tenant_id, role, provider, subject, expires_ms, redeemed_ms, revoked_ms, email
         FROM invitations WHERE (?1 IS NULL OR tenant_id = ?1)
         ORDER BY created_ms DESC, id LIMIT ?2",
    )?;
    let rows = stmt.query_map(
        params![tenant.as_ref().map(TenantId::as_bytes), limit],
        |r| {
            Ok((
                r.get::<_, [u8; 16]>(0)?,
                r.get::<_, Option<[u8; 16]>>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, Option<i64>>(6)?,
                r.get::<_, Option<i64>>(7)?,
                r.get::<_, Option<String>>(8)?,
            ))
        },
    )?;
    rows.map(|row| {
        let row = row?;
        Ok(InvitationRecord {
            id: InvitationId::from_bytes(row.0).map_err(|_| Error::Corrupt("invitation id"))?,
            tenant: match row.1 {
                Some(b) => Some(TenantId::from_bytes(b).map_err(|_| Error::Corrupt("tenant_id"))?),
                None => None,
            },
            role: decode_role(row.2)?,
            identity: row.3.zip(row.4),
            expires: UnixMillis(row.5),
            redeemed: row.6.is_some(),
            revoked: row.7.is_some(),
            email: row.8,
            opened: opened(conn, &row.0)?,
        })
    })
    .collect()
}

pub(super) struct Usable {
    pub id: InvitationId,
    pub tenant: Option<TenantId>,
    pub role: Option<Role>,
    pub identity: Option<(String, String)>,
    pub email: Option<String>,
    /// Issued by the host-local CLI, so no tenant administrator stands behind it.
    pub host_local: bool,
}

#[derive(Clone, Copy)]
pub(super) enum Select {
    Digest([u8; 32]),
    Id(InvitationId),
}

macro_rules! usable_sql {
    ($selector:literal) => {
        concat!(
            "SELECT i.id, i.tenant_id, i.role, i.provider, i.subject, i.email, i.created_by IS NULL
             FROM invitations i
             LEFT JOIN users c ON c.id = i.created_by
             LEFT JOIN memberships cm
               ON cm.tenant_id = i.tenant_id AND cm.user_id = i.created_by
             WHERE ",
            $selector,
            " AND i.redeemed_ms IS NULL
             AND i.revoked_ms IS NULL AND i.expires_ms > ?2
             AND NOT EXISTS(SELECT 1 FROM tenants gt
                  WHERE gt.id = i.tenant_id AND gt.membership_source = 1)
             AND (i.created_by IS NULL OR
                  (c.active = 1 AND (c.super_admin = 1 OR cm.role = 3)))"
        )
    };
}

fn decode_role(code: Option<i64>) -> Result<Option<Role>> {
    Ok(match code {
        Some(1) => Some(Role::Reader),
        Some(2) => Some(Role::Operator),
        Some(3) => Some(Role::TenantAdmin),
        Some(_) => return Err(Error::Corrupt("invitations.role")),
        None => None,
    })
}

/// Usable only while the creator still holds the authority it delegated, so demoting or removing a creator voids their unspent invitations.
pub(super) fn usable_invitation(
    conn: &Connection,
    by: Select,
    now: UnixMillis,
) -> Result<Option<Usable>> {
    #[allow(clippy::type_complexity)]
    let row: Option<(
        [u8; 16],
        Option<[u8; 16]>,
        Option<i64>,
        Option<String>,
        Option<String>,
        Option<String>,
        bool,
    )> = {
        let map = |r: &rusqlite::Row<'_>| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        };
        match by {
            Select::Digest(digest) => conn
                .prepare_cached(usable_sql!("i.token_digest = ?1"))?
                .query_row(params![digest, now.0], map)
                .optional()?,
            Select::Id(id) => conn
                .prepare_cached(usable_sql!("i.id = ?1"))?
                .query_row(params![id.as_bytes(), now.0], map)
                .optional()?,
        }
    };
    let Some((id, tenant, role, provider, subject, email, host_local)) = row else {
        return Ok(None);
    };
    Ok(Some(Usable {
        id: InvitationId::from_bytes(id).map_err(|_| Error::Corrupt("invitation id"))?,
        tenant: tenant
            .map(|b| TenantId::from_bytes(b).map_err(|_| Error::Corrupt("tenant_id")))
            .transpose()?,
        role: decode_role(role)?,
        identity: provider.zip(subject),
        email,
        host_local,
    }))
}

/// Through an organization's own App only that organization's invitations count.
pub(super) fn invitation_for_identity(
    conn: &Connection,
    provider: &str,
    subject: &str,
    tenant: Option<TenantId>,
    now: UnixMillis,
) -> Result<Option<InvitationId>> {
    conn.prepare_cached(concat!(
        usable_sql!(
            "i.provider = ?1 AND i.subject = ?3 AND i.email IS NULL
             AND (?4 IS NULL OR i.tenant_id = ?4)"
        ),
        " ORDER BY i.created_ms, i.id LIMIT 1"
    ))?
    .query_row(
        params![
            provider,
            now.0,
            subject,
            tenant.as_ref().map(TenantId::as_bytes)
        ],
        |r| r.get(0),
    )
    .optional()?
    .map(|id| InvitationId::from_bytes(id).map_err(|_| Error::Corrupt("invitation id")))
    .transpose()
}

/// Whether an account whose identity was just verified may enter `tenant`: as a member, or by an invitation that names the
/// identity, which it spends.
pub(crate) fn enter(
    tx: &Transaction<'_>,
    provider: &str,
    subject: &str,
    tenant: TenantId,
    user: UserId,
    now: UnixMillis,
) -> Result<bool> {
    let member: bool = tx
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM memberships m JOIN tenants t ON t.id = m.tenant_id AND t.active = 1
             WHERE m.tenant_id = ?1 AND m.user_id = ?2)",
        )?
        .query_row(params![tenant.as_bytes(), user.as_bytes()], |r| r.get(0))?;
    if member {
        return Ok(true);
    }
    let Some(id) = invitation_for_identity(tx, provider, subject, Some(tenant), now)? else {
        return Ok(false);
    };
    let Some(invitation) = usable_invitation(tx, Select::Id(id), now)? else {
        return Ok(false);
    };
    Ok(redeem(tx, &invitation, user, now)?.is_some())
}

/// Whether people join by email. An App that is installed says nothing about it: only an organization that takes its members
/// from GitHub has them named elsewhere.
pub(super) fn tenant_is_open(conn: &Connection, tenant: TenantId) -> Result<bool> {
    let active: bool = conn
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM tenants WHERE id = ?1 AND active = 1)")?
        .query_row([tenant.as_bytes()], |r| r.get(0))?;
    Ok(active && !crate::github_members::is_github_backed(conn, tenant)?)
}

/// A platform administrator has no ambient tenant access, and joining one needs step-up and an audited
/// reason ([`crate::auth::Authority::require_tenant_access_change`]). A host-local invitation carries
/// neither, so it must not be a way around that: it stays unspent for the person it was meant for.
fn barred_platform_admin(conn: &Connection, invitation: &Usable, user: UserId) -> Result<bool> {
    if invitation.tenant.is_none() || !invitation.host_local {
        return Ok(false);
    }
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id = ?1 AND kind = 0 AND super_admin = 1)",
        )?
        .query_row([user.as_bytes()], |r| r.get(0))?)
}

pub(super) fn redeem(
    tx: &Transaction<'_>,
    invitation: &Usable,
    user: UserId,
    now: UnixMillis,
) -> Result<Option<TenantId>> {
    if barred_platform_admin(tx, invitation, user)? {
        return Ok(None);
    }
    let spent = tx.execute(
        "UPDATE invitations SET redeemed_ms = ?2, redeemed_by = ?3
         WHERE id = ?1 AND redeemed_ms IS NULL AND revoked_ms IS NULL",
        params![invitation.id.as_bytes(), now.0, user.as_bytes()],
    )?;
    if spent != 1 {
        return Ok(None);
    }
    let mut opened = 0;
    let joined = match (invitation.tenant, invitation.role) {
        (Some(tenant), Some(role)) => {
            // Both or neither, so a redemption that already held the membership moved no access.
            let added = tx.execute(
                "INSERT INTO memberships(tenant_id, user_id, role) VALUES (?1, ?2, ?3)
                 ON CONFLICT(tenant_id, user_id) DO NOTHING",
                params![tenant.as_bytes(), user.as_bytes(), role as u8],
            )?;
            if added == 1 {
                opened = give_invited(tx, invitation.id, tenant, user)?;
                crate::tenancy::bump_epoch(tx, tenant)?;
            }
            Some(tenant)
        }
        _ => None,
    };
    audit(
        tx,
        Event::InvitationRedeemed,
        Some(user),
        Some(user),
        false,
        (opened > 0)
            .then(|| format!("repositories={opened}"))
            .as_deref(),
    )?;
    Ok(joined)
}

pub(crate) fn redeem_verified(
    tx: &Transaction<'_>,
    id: InvitationId,
    user: UserId,
    email: &str,
    now: UnixMillis,
) -> Result<Option<TenantId>> {
    let Some(invitation) = usable_invitation(tx, Select::Id(id), now)? else {
        return Ok(None);
    };
    if invitation.email.as_deref() != Some(email) {
        return Ok(None);
    }
    if let Some(tenant) = invitation.tenant
        && !tenant_is_open(tx, tenant)?
    {
        return Ok(None);
    }
    let joined = redeem(tx, &invitation, user, now)?;
    if joined.is_some() {
        let admitted = tx.execute(
            "UPDATE users SET status = 1, active = 1 WHERE id = ?1 AND kind = 0 AND status = 0",
            [user.as_bytes()],
        )?;
        if admitted == 1 {
            audit(
                tx,
                Event::RegistrationAdmitted,
                None,
                Some(user),
                false,
                None,
            )?;
        }
    }
    Ok(joined)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accepted {
    Joined(TenantId),
    Redeemed,
    AlreadyMember,
    VerificationSent,
    /// Made on the machine, which lets no platform administrator into the organization; the caller is one. The invitation still
    /// works for somebody else.
    NotForPlatformAdmins(TenantId),
    Unusable,
}

/// `within` is the one organization a confined session reaches: it accepts no invitation to another.
pub fn accept_invitation(
    store: &Store,
    user: UserId,
    within: Option<TenantId>,
    secret: &Secret,
    key: Option<std::sync::Arc<sentinel_auth::sealed::Key>>,
    now: UnixMillis,
) -> Result<Accepted> {
    let digest = secret.digest();
    store.writer().write(move |tx| {
        let Some(invitation) = usable_invitation(tx, Select::Digest(digest.0), now)? else {
            return Ok(Accepted::Unusable);
        };
        if within.is_some() && within != invitation.tenant {
            return Ok(Accepted::Unusable);
        }
        let active: bool = tx
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM users WHERE id = ?1 AND kind = 0 AND active = 1)",
            )?
            .query_row([user.as_bytes()], |r| r.get(0))?;
        if !active {
            return Ok(Accepted::Unusable);
        }
        let member = match invitation.tenant {
            Some(tenant) => tx
                .prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM memberships WHERE tenant_id = ?1 AND user_id = ?2)",
                )?
                .query_row(params![tenant.as_bytes(), user.as_bytes()], |r| r.get(0))?,
            None => false,
        };
        if let Some(tenant) = invitation.tenant
            && barred_platform_admin(tx, &invitation, user)?
        {
            return Ok(if member {
                Accepted::AlreadyMember
            } else {
                Accepted::NotForPlatformAdmins(tenant)
            });
        }
        if let Some((provider, subject)) = &invitation.identity {
            let linked: bool = tx
                .prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM external_identities
                     WHERE provider = ?1 AND subject = ?2 AND user_id = ?3
                       AND (tenant_id IS NULL OR tenant_id = ?4))",
                )?
                .query_row(
                    params![
                        provider,
                        subject,
                        user.as_bytes(),
                        invitation.tenant.as_ref().map(TenantId::as_bytes)
                    ],
                    |r| r.get(0),
                )?;
            if !linked {
                return Ok(Accepted::Unusable);
            }
        }
        if let Some(tenant) = invitation.tenant {
            if member {
                return Ok(Accepted::AlreadyMember);
            }
            if invitation.email.is_some() && !tenant_is_open(tx, tenant)? {
                return Ok(Accepted::Unusable);
            }
        }
        let Some(address) = invitation.email.as_deref() else {
            return Ok(match redeem(tx, &invitation, user, now)? {
                Some(tenant) => Accepted::Joined(tenant),
                None => Accepted::Redeemed,
            });
        };
        let held: Option<(Option<String>, bool)> = tx
            .prepare_cached("SELECT email, email_verified_ms IS NOT NULL FROM users WHERE id = ?1")?
            .query_row([user.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        match held {
            Some((Some(email), true)) if email == address => {
                Ok(match redeem(tx, &invitation, user, now)? {
                    Some(tenant) => Accepted::Joined(tenant),
                    None => Accepted::Redeemed,
                })
            }
            Some((Some(_), true)) => Ok(Accepted::Unusable),
            Some(_) => {
                // Every outcome answers alike, so the response reveals nothing about another account's address.
                crate::email::request(tx, key.as_deref(), user, address, Some(invitation.id), now)?;
                Ok(Accepted::VerificationSent)
            }
            None => Ok(Accepted::Unusable),
        }
    })
}

/// Removes invitations, with the addresses they name, `INVITATION_RETAIN_MS` after they expired. A spent
/// or revoked one goes at the same time, so an administrator's list keeps showing what became of it.
pub fn purge_expired_invitations(store: &Store, now: UnixMillis, limit: u32) -> Result<usize> {
    store.writer().write(move |tx| {
        let removed = tx.execute(
            "DELETE FROM invitations WHERE token_digest IN
             (SELECT token_digest FROM invitations WHERE expires_ms <= ?1 LIMIT ?2)",
            params![now.0.saturating_sub(INVITATION_RETAIN_MS), limit],
        )?;
        Ok(removed)
    })
}
