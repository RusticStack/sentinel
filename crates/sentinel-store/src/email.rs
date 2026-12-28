//! Tokens are stored as digests. A message carrying a link is kept only as a sealed
//! outbox row, deleted once Resend accepts it.

use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_auth::{
    password::{self, Verdict},
    sealed::Key,
    secret::{Secret, wipe, wipe_string},
    token,
};
use sentinel_core::{InvitationId, MailId, TenantId, UnixMillis, UserId};

use crate::{
    Error, Result, Store,
    local_auth::{self, Event, Policy, audit},
    registration::{self, Authority},
};

const HOUR_MS: i64 = 60 * 60 * 1000;
const DAY_MS: i64 = 24 * HOUR_MS;

pub const VERIFICATION_TTL_MS: i64 = DAY_MS;
pub const RESENDS_PER_WINDOW: i64 = 5;
pub const RESEND_WINDOW_MS: i64 = HOUR_MS;
/// Messages one mailbox may be sent per `RESEND_WINDOW_MS`, whoever asked for them.
pub const RECIPIENT_PER_WINDOW: i64 = 5;
/// Least gap between two messages of one kind to one mailbox, whoever asked for them.
pub const RECIPIENT_COOLDOWN_MS: i64 = 60 * 1000;
pub const MAX_PENDING: i64 = 2_000;
pub const MAX_ATTEMPTS: u32 = 8;
pub const RETAIN_MS: i64 = 7 * DAY_MS;
/// An email-registered account whose address was never verified is retired this long after it registered.
pub const UNVERIFIED_TTL_MS: i64 = 7 * DAY_MS;
pub const MAX_EMAIL_BYTES: usize = 254;
const MAX_LOCAL_BYTES: usize = 64;

/// Stored as `mail_outbox.kind`: never renumber.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Verification = 1,
    Invitation = 2,
    StorageNotice = 3,
}

impl Kind {
    pub const fn name(self) -> &'static str {
        match self {
            Kind::Verification => "verification",
            Kind::Invitation => "invitation",
            Kind::StorageNotice => "storage-notice",
        }
    }

    const fn from_code(code: i64) -> Option<Kind> {
        match code {
            1 => Some(Kind::Verification),
            2 => Some(Kind::Invitation),
            3 => Some(Kind::StorageNotice),
            _ => None,
        }
    }
}

const fn atext(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'/'
                | b'='
                | b'?'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
                | b'~'
        )
}

pub fn normalize_domain(input: &str) -> Result<String> {
    let bad = || Error::InvalidInput("email domain");
    let text = input.trim();
    if text.is_empty()
        || text.len() > 512
        || text.starts_with('.')
        || text.ends_with('.')
        || text
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '@')
    {
        return Err(bad());
    }
    let ascii = idna::domain_to_ascii_strict(text).map_err(|_| bad())?;
    let valid = ascii.len() <= 253
        && ascii.contains('.')
        && ascii.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && !ascii
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()));
    if valid { Ok(ascii) } else { Err(bad()) }
}

pub fn normalize(input: &str) -> Result<String> {
    let bad = || Error::InvalidInput("email address");
    let text = input.trim_matches([' ', '\t']);
    if text.is_empty() || text.len() > 512 {
        return Err(bad());
    }
    let (local, domain) = text.rsplit_once('@').ok_or_else(bad)?;
    let acceptable = (1..=MAX_LOCAL_BYTES).contains(&local.len())
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local.bytes().all(|b| b == b'.' || atext(b));
    if !acceptable {
        return Err(bad());
    }
    let domain = normalize_domain(domain).map_err(|_| bad())?;
    if local.len() + 1 + domain.len() > MAX_EMAIL_BYTES {
        return Err(bad());
    }
    let mut out = String::with_capacity(local.len() + 1 + domain.len());
    out.push_str(&local.to_ascii_lowercase());
    out.push('@');
    out.push_str(&domain);
    Ok(out)
}

pub fn local_part_of(normalized: &str) -> &str {
    normalized
        .rsplit_once('@')
        .map_or(normalized, |(local, _)| local)
}

pub fn domain_of(normalized: &str) -> &str {
    normalized
        .rsplit_once('@')
        .map_or(normalized, |(_, domain)| domain)
}

pub(crate) fn delivery_url(conn: &Connection) -> Result<Option<String>> {
    Ok(conn
        .prepare_cached("SELECT public_url FROM mail_settings WHERE id = 1 AND enabled = 1")?
        .query_row([], |r| r.get::<_, Option<String>>(0))
        .optional()?
        .flatten())
}

pub fn delivery_enabled(conn: &Connection) -> Result<bool> {
    Ok(delivery_url(conn)?.is_some())
}

pub fn public_url(conn: &Connection) -> Result<Option<String>> {
    Ok(conn
        .prepare_cached("SELECT public_url FROM mail_settings WHERE id = 1")?
        .query_row([], |r| r.get::<_, Option<String>>(0))
        .optional()?
        .flatten())
}

pub fn set_delivery(
    store: &Store,
    enabled: bool,
    public_url: Option<&str>,
    now: UnixMillis,
) -> Result<()> {
    if enabled && public_url.is_none() {
        return Err(Error::InvalidInput("mail public url"));
    }
    let url = public_url.map(str::to_owned);
    store.writer().write(move |tx| {
        tx.execute(
            "UPDATE mail_settings SET enabled = ?1, public_url = ?2, updated_ms = ?3 WHERE id = 1",
            params![enabled, url, now.0],
        )?;
        Ok(())
    })
}

pub(crate) fn sealing_context(id: &MailId) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[..8].copy_from_slice(b"mail/v1:");
    out[8..].copy_from_slice(id.as_bytes());
    out
}

pub(crate) struct Outgoing<'a> {
    pub kind: Kind,
    pub recipient: &'a str,
    pub subject: &'a str,
    pub body: &'a str,
    pub ttl_ms: i64,
}

/// When the mailbox may get its next message of a kind, whoever asked for the ones before it: `RECIPIENT_PER_WINDOW` in a
/// window, and a cooldown between two of one kind (an invitation does not delay a verification). `None` when the outbox
/// is full. A time that is not `now` is nothing to tell a requester: it says that somebody else wrote there.
fn next_for_recipient(
    conn: &Connection,
    recipient: &str,
    kind: Kind,
    now: UnixMillis,
) -> Result<Option<UnixMillis>> {
    let pending: i64 = conn
        .prepare_cached("SELECT COUNT(*) FROM mail_outbox WHERE state = 0")?
        .query_row([], |r| r.get(0))?;
    if pending >= MAX_PENDING {
        return Ok(None);
    }
    let (last_of_kind, full_until): (Option<i64>, Option<i64>) = conn
        .prepare_cached(
            "SELECT (SELECT MAX(next_attempt_ms) FROM mail_outbox WHERE recipient = ?1 AND kind = ?2),
                    (SELECT next_attempt_ms FROM mail_outbox WHERE recipient = ?1
                     ORDER BY next_attempt_ms DESC LIMIT 1 OFFSET ?3)",
        )?
        .query_row(params![recipient, kind as u8, RECIPIENT_PER_WINDOW - 1], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let next = [
        last_of_kind.map(|at| at.saturating_add(RECIPIENT_COOLDOWN_MS)),
        full_until.map(|at| at.saturating_add(RESEND_WINDOW_MS)),
    ];
    Ok(Some(UnixMillis(
        next.into_iter().flatten().fold(now.0, i64::max),
    )))
}

/// Queues the message for when the mailbox may get it, or answers that the outbox is full.
pub(crate) fn enqueue(
    tx: &Transaction<'_>,
    key: &Key,
    message: &Outgoing<'_>,
    now: UnixMillis,
) -> Result<bool> {
    let Some(at) = next_for_recipient(tx, message.recipient, message.kind, now)? else {
        return Ok(false);
    };
    enqueue_at(tx, key, message, at, now)?;
    Ok(true)
}

fn enqueue_at(
    tx: &Transaction<'_>,
    key: &Key,
    message: &Outgoing<'_>,
    at: UnixMillis,
    now: UnixMillis,
) -> Result<()> {
    let Outgoing {
        kind,
        recipient,
        subject,
        body,
        ttl_ms,
    } = *message;
    let id = MailId::new();
    let mut plain = String::with_capacity(subject.len() + 1 + body.len());
    plain.push_str(subject);
    plain.push('\n');
    plain.push_str(body);
    let sealed = key.seal(&sealing_context(&id), plain.as_bytes());
    wipe_string(&mut plain);
    tx.execute(
        "INSERT INTO mail_outbox(id, kind, recipient, body, state, attempts, next_attempt_ms,
            created_ms, expires_ms) VALUES (?1, ?2, ?3, ?4, 0, 0, ?5, ?6, ?7)",
        params![
            id.as_bytes(),
            kind as u8,
            recipient,
            sealed,
            at.0,
            now.0,
            now.0.saturating_add(ttl_ms)
        ],
    )?;
    Ok(())
}

fn verification_message(url: &str, secret: &Secret) -> (&'static str, String) {
    let mut link = String::new();
    secret.expose(&mut link);
    let body = format!(
        "Someone, hopefully you, asked to use this address for a Sentinel account.\n\
         \n\
         To confirm it, open this link within 24 hours:\n\
         \n\
         {url}/verify-email#token={link}\n\
         \n\
         The page asks for the password chosen at sign-up, unless you are signed in to that account.\n\
         If this was not you, ignore this message: nothing changes without that password.\n"
    );
    wipe_string(&mut link);
    ("Verify your Sentinel email address", body)
}

pub(crate) fn invitation_message(
    url: &str,
    secret: &Secret,
    tenant_slug: &str,
    sign_in_code: Option<&str>,
) -> (String, String) {
    let link = token::format(secret);
    // So that the page offers the way in through the organization's own App.
    let at = sign_in_code.map_or_default(|code| format!("?organization={code}"));
    let body = format!(
        "You have been invited to join {tenant_slug} on Sentinel.\n\
         \n\
         To accept, sign in (or register with this address) and open this link:\n\
         \n\
         {url}/invitations/accept{at}#token={link}\n\
         \n\
         The link works once and expires. If you did not expect this invitation, ignore this message.\n"
    );
    (
        format!("You are invited to join {tenant_slug} on Sentinel"),
        body,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Requested {
    Queued,
    /// A link was made and no message will bring it: there is no delivery, or somebody else has proven the address. The
    /// requester is not told which.
    Undelivered,
    /// This account asked too often, or the outbox is full.
    Throttled,
    Suppressed,
}

fn live_user(tx: &Connection, user: UserId) -> Result<bool> {
    Ok(tx
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id = ?1 AND kind = 0 AND status != 2 AND (active = 1 OR status = 0))",
        )?
        .query_row([user.as_bytes()], |r| r.get(0))?)
}

fn verified_elsewhere(conn: &Connection, email: &str, user: UserId) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM users WHERE email = ?1 AND email_verified_ms IS NOT NULL
             AND id != ?2)",
        )?
        .query_row(params![email, user.as_bytes()], |r| r.get(0))?)
}

fn mint(
    tx: &Transaction<'_>,
    user: UserId,
    email: &str,
    invitation: Option<InvitationId>,
    now: UnixMillis,
    host_local: bool,
) -> Result<Secret> {
    tx.execute(
        "UPDATE email_verifications SET used_ms = ?2 WHERE user_id = ?1 AND used_ms IS NULL",
        params![user.as_bytes(), now.0],
    )?;
    tx.execute(
        "UPDATE users SET email = ?2 WHERE id = ?1 AND email_verified_ms IS NULL
         AND email IS NOT ?2",
        params![user.as_bytes(), email],
    )?;
    let secret = Secret::generate();
    tx.execute(
        "INSERT INTO email_verifications(token_digest, user_id, email, invitation, created_ms,
            expires_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            secret.digest().0,
            user.as_bytes(),
            email,
            invitation.as_ref().map(InvitationId::as_bytes),
            now.0,
            now.0.saturating_add(VERIFICATION_TTL_MS)
        ],
    )?;
    audit(
        tx,
        Event::EmailVerificationRequested,
        (!host_local).then_some(user),
        Some(user),
        host_local,
        None,
    )?;
    Ok(secret)
}

pub fn request(
    tx: &Transaction<'_>,
    key: Option<&Key>,
    user: UserId,
    email: &str,
    invitation: Option<InvitationId>,
    now: UnixMillis,
) -> Result<Requested> {
    let email = normalize(email)?;
    request_canonical(tx, key, user, &email, invitation, now)
}

fn request_canonical(
    tx: &Transaction<'_>,
    key: Option<&Key>,
    user: UserId,
    email: &str,
    invitation: Option<InvitationId>,
    now: UnixMillis,
) -> Result<Requested> {
    if !live_user(tx, user)? {
        return Ok(Requested::Suppressed);
    }
    let already: bool = tx
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id = ?1 AND email = ?2
             AND email_verified_ms IS NOT NULL)",
        )?
        .query_row(params![user.as_bytes(), email], |r| r.get(0))?;
    if already && invitation.is_none() {
        return Ok(Requested::Suppressed);
    }
    let (minted, last): (i64, Option<i64>) = tx
        .prepare_cached(
            "SELECT COUNT(*), MAX(CASE WHEN email = ?3 THEN created_ms END)
             FROM email_verifications WHERE user_id = ?1 AND created_ms > ?2",
        )?
        .query_row(
            params![user.as_bytes(), now.0 - RESEND_WINDOW_MS, email],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
    if minted >= RESENDS_PER_WINDOW {
        return Ok(Requested::Throttled);
    }
    let delivery = match (key, delivery_url(tx)?) {
        (Some(key), Some(url)) => Some((key, url)),
        _ => None,
    };
    // Judged before the token is minted: a refused request must not void the link already mailed.
    let mut at = now;
    if delivery.is_some() {
        if last.is_some_and(|last| last > now.0.saturating_sub(RECIPIENT_COOLDOWN_MS)) {
            return Ok(Requested::Throttled);
        }
        let Some(next) = next_for_recipient(tx, email, Kind::Verification, now)? else {
            return Ok(Requested::Throttled);
        };
        at = next;
    }
    // An address somebody else has proven is claimed like any other: the account shows it and asks again as often.
    let secret = mint(tx, user, email, invitation, now, false)?;
    let Some((key, url)) = delivery else {
        return Ok(Requested::Undelivered);
    };
    if verified_elsewhere(tx, email, user)? {
        return Ok(Requested::Undelivered);
    }
    let (subject, mut body) = verification_message(&url, &secret);
    let queued = enqueue_at(
        tx,
        key,
        &Outgoing {
            kind: Kind::Verification,
            recipient: email,
            subject,
            body: &body,
            ttl_ms: VERIFICATION_TTL_MS,
        },
        at,
        now,
    );
    wipe_string(&mut body);
    queued?;
    Ok(Requested::Queued)
}

fn pending_for(conn: &Connection, user: UserId) -> Result<Option<(String, Option<InvitationId>)>> {
    let current: Option<(Option<String>, Option<i64>)> = conn
        .prepare_cached(
            "SELECT email, email_verified_ms FROM users WHERE id = ?1 AND kind = 0 AND status != 2 AND (active = 1 OR status = 0)",
        )?
        .query_row([user.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let Some((email, verified)) = current else {
        return Ok(None);
    };
    let latest: Option<(String, Option<[u8; 16]>)> = conn
        .prepare_cached(
            "SELECT email, invitation FROM email_verifications WHERE user_id = ?1
             ORDER BY created_ms DESC, token_digest LIMIT 1",
        )?
        .query_row([user.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let invitation = |bytes: Option<[u8; 16]>| match bytes {
        Some(bytes) => InvitationId::from_bytes(bytes)
            .map(Some)
            .map_err(|_| Error::Corrupt("invitation id")),
        None => Ok(None),
    };
    match latest {
        Some((target, inv))
            if !(verified.is_some() && email.as_deref() == Some(target.as_str())) =>
        {
            Ok(Some((target, invitation(inv)?)))
        }
        _ => Ok(match (email, verified) {
            (Some(email), None) => Some((email, None)),
            _ => None,
        }),
    }
}

pub fn resend(
    tx: &Transaction<'_>,
    key: Option<&Key>,
    user: UserId,
    now: UnixMillis,
) -> Result<Requested> {
    match pending_for(tx, user)? {
        Some((email, invitation)) => request_canonical(tx, key, user, &email, invitation, now),
        None => Ok(Requested::Suppressed),
    }
}

/// Accounts an address-and-password resend compares against, oldest claim first.
const CLAIMANTS: usize = 3;

/// Sends the link again to the account that claims `email` and has this password. Several accounts
/// may claim one unverified address, so the address alone does not say whose link is wanted.
/// Always hashes `CLAIMANTS` times, so the time taken does not tell how many claims exist.
pub fn resend_for_address(
    store: &Store,
    key: Option<Arc<Key>>,
    email: &str,
    password_bytes: &[u8],
    now: UnixMillis,
) -> Result<Requested> {
    let email = normalize(email)?;
    let claims = store.read(|conn| {
        conn.prepare_cached(
            "SELECT u.id, c.phc FROM users u JOIN local_credentials c ON c.user_id = u.id
             WHERE u.email = ?1 AND u.email_verified_ms IS NULL AND u.kind = 0
             AND u.status != 2 AND (u.active = 1 OR u.status = 0)
             ORDER BY u.created_ms, u.id LIMIT ?2",
        )?
        .query_map(params![email, CLAIMANTS as i64], |r| {
            Ok((r.get::<_, [u8; 16]>(0)?, r.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Error::from)
    })?;
    let mut owner = None;
    for at in 0..CLAIMANTS {
        match claims.get(at) {
            Some((user, phc)) => {
                if password::verify(phc, password_bytes) == Verdict::Accepted {
                    owner = owner.or(Some(*user));
                }
            }
            None => password::spend_equal_work(password_bytes),
        }
    }
    let Some(owner) = owner else {
        return Ok(Requested::Suppressed);
    };
    let owner = UserId::from_bytes(owner).map_err(|_| Error::Corrupt("user_id"))?;
    store
        .writer()
        .write(move |tx| resend(tx, key.as_deref(), owner, now))
}

pub struct IssuedLink {
    pub email: String,
    pub secret: Secret,
    pub expires: UnixMillis,
}

pub fn issue_link(
    tx: &Transaction<'_>,
    authority: Authority,
    user: UserId,
    email: Option<&str>,
    now: UnixMillis,
) -> Result<IssuedLink> {
    authority.require_platform(tx)?;
    if !live_user(tx, user)? {
        return Err(Error::NotFound);
    }
    let (email, invitation) = match email {
        Some(address) => (normalize(address)?, None),
        None => pending_for(tx, user)?.ok_or(Error::NotFound)?,
    };
    if verified_elsewhere(tx, &email, user)? {
        return Err(Error::Conflict);
    }
    let secret = mint(tx, user, &email, invitation, now, true)?;
    Ok(IssuedLink {
        email,
        secret,
        expires: UnixMillis(now.0.saturating_add(VERIFICATION_TTL_MS)),
    })
}

pub fn verify_host_local(
    tx: &Transaction<'_>,
    authority: Authority,
    user: UserId,
    now: UnixMillis,
) -> Result<()> {
    authority.require_platform(tx)?;
    let email: Option<String> = tx
        .prepare_cached(
            "SELECT email FROM users WHERE id = ?1 AND kind = 0 AND status != 2 AND (active = 1 OR status = 0)
             AND email_verified_ms IS NULL",
        )?
        .query_row([user.as_bytes()], |r| r.get(0))
        .optional()?
        .flatten();
    let email = email.ok_or(Error::NotFound)?;
    if verified_elsewhere(tx, &email, user)? {
        return Err(Error::Conflict);
    }
    claim_verified(tx, user, &email, now)?;
    audit(
        tx,
        Event::EmailVerified,
        authority.actor(),
        Some(user),
        authority.host_local(),
        None,
    )?;
    crate::auto_join::apply(tx, user, now)?;
    Ok(())
}

pub(crate) fn claim_verified(
    tx: &Transaction<'_>,
    user: UserId,
    email: &str,
    now: UnixMillis,
) -> Result<()> {
    tx.execute(
        "UPDATE users SET email = NULL WHERE email = ?1 AND id != ?2
         AND email_verified_ms IS NULL",
        params![email, user.as_bytes()],
    )?;
    tx.execute(
        "UPDATE users SET email = ?2, email_verified_ms = ?3 WHERE id = ?1",
        params![user.as_bytes(), email, now.0],
    )?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirmation {
    Verified {
        user: UserId,
        joined: Option<TenantId>,
    },
    Refused,
    /// The link is good, but nothing showed that whoever opened it owns the account it belongs to.
    /// The link stays usable.
    NotOwner,
    /// The account's password is locked after too many wrong attempts.
    Locked {
        until: UnixMillis,
    },
}

/// What whoever opened a link presents to show that the account behind it is theirs.
#[derive(Clone, Copy, Default)]
pub struct Claimant<'a> {
    pub signed_in: Option<UserId>,
    pub password: Option<&'a [u8]>,
}

/// Opening the link proves the mailbox only: anyone may have asked for an account under this
/// address. The address is given to the account when the same person also proves the account.
pub fn confirm(
    store: &Store,
    secret: &Secret,
    claimant: Claimant<'_>,
    policy: Policy,
    now: UnixMillis,
) -> Result<Confirmation> {
    let digest = secret.digest();
    let owner: Option<([u8; 16], Option<String>, Option<i64>)> = store.read(|conn| {
        Ok(conn
            .prepare_cached(
                "SELECT v.user_id, c.phc, c.locked_until_ms FROM email_verifications v
                 LEFT JOIN local_credentials c ON c.user_id = v.user_id
                 WHERE v.token_digest = ?1 AND v.used_ms IS NULL AND v.expires_ms > ?2",
            )?
            .query_row(params![digest.0, now.0], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?)
    })?;
    let Some((owner, phc, locked_until)) = owner else {
        return Ok(Confirmation::Refused);
    };
    let owner = UserId::from_bytes(owner).map_err(|_| Error::Corrupt("user_id"))?;
    let proved = if claimant.signed_in == Some(owner) {
        None
    } else {
        let (Some(phc), Some(presented)) = (phc, claimant.password) else {
            return Ok(Confirmation::NotOwner);
        };
        if let Some(until) = locked_until.filter(|until| *until > now.0) {
            return Ok(Confirmation::Locked {
                until: UnixMillis(until),
            });
        }
        if password::verify(&phc, presented) != Verdict::Accepted {
            store
                .writer()
                .write(move |tx| local_auth::refuse_login(tx, owner, &phc, policy, now))?;
            return Ok(Confirmation::NotOwner);
        }
        Some(phc)
    };
    store.writer().write(move |tx| {
        if let Some(phc) = &proved
            && !local_auth::password_stands(tx, owner, phc, now)?
        {
            return Ok(Confirmation::NotOwner);
        }
        let row: Option<([u8; 16], String, Option<[u8; 16]>)> = tx
            .prepare_cached(
                "SELECT user_id, email, invitation FROM email_verifications
                 WHERE token_digest = ?1 AND used_ms IS NULL AND expires_ms > ?2",
            )?
            .query_row(params![digest.0, now.0], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        let Some((user, email, invitation)) = row else {
            return Ok(Confirmation::Refused);
        };
        let user = UserId::from_bytes(user).map_err(|_| Error::Corrupt("user_id"))?;
        let spent = tx.execute(
            "UPDATE email_verifications SET used_ms = ?2 WHERE token_digest = ?1 AND used_ms IS NULL",
            params![digest.0, now.0],
        )?;
        if spent != 1 || !live_user(tx, user)? || verified_elsewhere(tx, &email, user)? {
            return Ok(Confirmation::Refused);
        }
        claim_verified(tx, user, &email, now)?;
        audit(
            tx,
            Event::EmailVerified,
            Some(user),
            Some(user),
            false,
            None,
        )?;
        let joined = match invitation {
            Some(bytes) => {
                let id = InvitationId::from_bytes(bytes)
                    .map_err(|_| Error::Corrupt("invitation id"))?;
                registration::redeem_verified(tx, id, user, &email, now)?
            }
            None => None,
        };
        // After the invitation: an account it just admitted is eligible.
        crate::auto_join::apply(tx, user, now)?;
        Ok(Confirmation::Verified { user, joined })
    })
}

pub fn user_by_address(conn: &Connection, address: &str) -> Result<Option<UserId>> {
    let address = normalize(address)?;
    let row: Option<[u8; 16]> = conn
        .prepare_cached(
            "SELECT id FROM users WHERE email = ?1 AND kind = 0 AND status != 2
             ORDER BY email_verified_ms IS NULL, created_ms DESC, id LIMIT 1",
        )?
        .query_row([&address], |r| r.get(0))
        .optional()?;
    row.map(|bytes| UserId::from_bytes(bytes).map_err(|_| Error::Corrupt("user_id")))
        .transpose()
}

pub fn account_email(conn: &Connection, user: UserId) -> Result<Option<(String, bool)>> {
    Ok(conn
        .prepare_cached("SELECT email, email_verified_ms IS NOT NULL FROM users WHERE id = ?1")?
        .query_row([user.as_bytes()], |r| {
            Ok((r.get::<_, Option<String>>(0)?, r.get::<_, bool>(1)?))
        })
        .optional()?
        .and_then(|(email, verified)| email.map(|email| (email, verified))))
}

#[derive(Clone, Debug)]
pub struct Pending {
    pub id: MailId,
    pub kind: Kind,
    pub recipient: String,
    pub attempts: u32,
    pub expires_ms: i64,
    sealed: Vec<u8>,
}

/// A message opened from its sealed body: one buffer, holding the subject, a newline and the body, wiped when dropped.
pub struct Message {
    text: String,
    split: usize,
}

impl Message {
    pub fn subject(&self) -> &str {
        &self.text[..self.split]
    }

    pub fn body(&self) -> &str {
        &self.text[self.split + 1..]
    }
}

impl Drop for Message {
    fn drop(&mut self) {
        wipe_string(&mut self.text);
    }
}

impl Pending {
    pub fn open(&self, key: &Key) -> Option<Message> {
        let plain = key.open(&sealing_context(&self.id), &self.sealed).ok()?;
        let mut text = match String::from_utf8(plain) {
            Ok(text) => text,
            Err(error) => {
                wipe(&mut error.into_bytes());
                return None;
            }
        };
        let Some(split) = text.find('\n') else {
            wipe_string(&mut text);
            return None;
        };
        Some(Message { text, split })
    }
}

pub fn due(conn: &Connection, now: UnixMillis, limit: u16) -> Result<Vec<Pending>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, kind, recipient, body, attempts, expires_ms FROM mail_outbox
         WHERE state = 0 AND next_attempt_ms <= ?1 ORDER BY next_attempt_ms, id LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![now.0, limit], |r| {
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Vec<u8>>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)?,
        ))
    })?;
    rows.map(|row| {
        let (id, kind, recipient, sealed, attempts, expires_ms) = row?;
        Ok(Pending {
            id: MailId::from_bytes(id).map_err(|_| Error::Corrupt("mail id"))?,
            kind: Kind::from_code(kind).ok_or(Error::Corrupt("mail_outbox.kind"))?,
            recipient,
            attempts: u32::try_from(attempts).unwrap_or(u32::MAX),
            expires_ms,
            sealed,
        })
    })
    .collect()
}

pub fn next_due_ms(conn: &Connection) -> Result<Option<i64>> {
    Ok(conn
        .prepare_cached(
            "SELECT next_attempt_ms FROM mail_outbox WHERE state = 0
             ORDER BY next_attempt_ms LIMIT 1",
        )?
        .query_row([], |r| r.get(0))
        .optional()?)
}

pub fn backoff_ms(attempts: u32) -> i64 {
    (30_000i64 << attempts.min(10)).min(15 * 60 * 1000)
}

pub fn delivered(tx: &Transaction<'_>, id: MailId, now: UnixMillis) -> Result<()> {
    let changed = tx.execute(
        "UPDATE mail_outbox SET state = 1, body = NULL, settled_ms = ?2 WHERE id = ?1 AND state = 0",
        params![id.as_bytes(), now.0],
    )?;
    if changed == 1 {
        Ok(())
    } else {
        Err(Error::Conflict)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retry {
    Scheduled { attempts: u32, next_attempt_ms: i64 },
    GaveUp,
}

fn brief(reason: &str) -> String {
    let mut text: String = reason
        .chars()
        .filter(|c| !c.is_control())
        .take(100)
        .collect();
    if text.trim().is_empty() {
        text = "failed".into();
    }
    text
}

pub const MAX_RETRY_AFTER_MS: i64 = 60 * 60 * 1000;

pub fn retry(
    tx: &Transaction<'_>,
    id: MailId,
    now: UnixMillis,
    reason: &str,
    retry_after_ms: i64,
) -> Result<Retry> {
    let row: Option<(i64, i64, i64)> = tx
        .prepare_cached(
            "SELECT attempts, expires_ms, kind FROM mail_outbox WHERE id = ?1 AND state = 0",
        )?
        .query_row([id.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    let (attempts, expires_ms, kind) = row.ok_or(Error::Conflict)?;
    let next = u32::try_from(attempts.saturating_add(1)).unwrap_or(u32::MAX);
    let wait_ms = backoff_ms(next).max(retry_after_ms.clamp(0, MAX_RETRY_AFTER_MS));
    let next_attempt_ms = now.0.saturating_add(wait_ms);
    if next >= MAX_ATTEMPTS || next_attempt_ms >= expires_ms {
        give_up_row(tx, id, kind, "attempts", reason, now)?;
        return Ok(Retry::GaveUp);
    }
    tx.execute(
        "UPDATE mail_outbox SET attempts = ?2, next_attempt_ms = ?3 WHERE id = ?1 AND state = 0",
        params![id.as_bytes(), next, next_attempt_ms],
    )?;
    Ok(Retry::Scheduled {
        attempts: next,
        next_attempt_ms,
    })
}

pub fn give_up(tx: &Transaction<'_>, id: MailId, reason: &str, now: UnixMillis) -> Result<()> {
    let kind: i64 = tx
        .prepare_cached("SELECT kind FROM mail_outbox WHERE id = ?1 AND state = 0")?
        .query_row([id.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::Conflict)?;
    give_up_row(tx, id, kind, "refused", reason, now)
}

fn give_up_row(
    tx: &Transaction<'_>,
    id: MailId,
    kind: i64,
    why: &str,
    detail: &str,
    now: UnixMillis,
) -> Result<()> {
    tx.execute(
        "UPDATE mail_outbox SET state = 2, body = NULL, settled_ms = ?2, reason = ?3
         WHERE id = ?1 AND state = 0",
        params![id.as_bytes(), now.0, why],
    )?;
    let kind = Kind::from_code(kind).map_or("message", Kind::name);
    audit(
        tx,
        Event::MailAbandoned,
        None,
        None,
        false,
        Some(&format!("{kind} {why}: {}", brief(detail))),
    )
}

pub fn purge(store: &Store, now: UnixMillis, limit: u32) -> Result<usize> {
    store.writer().write(move |tx| {
        let expired: Vec<([u8; 16], i64)> = {
            let mut stmt = tx.prepare_cached(
                "SELECT id, kind FROM mail_outbox WHERE state = 0 AND expires_ms <= ?1 LIMIT ?2",
            )?;
            stmt.query_map(params![now.0, limit], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<std::result::Result<_, _>>()?
        };
        let mut touched = expired.len();
        for (id, kind) in expired {
            let id = MailId::from_bytes(id).map_err(|_| Error::Corrupt("mail id"))?;
            give_up_row(
                tx,
                id,
                kind,
                "expired",
                "not delivered before it expired",
                now,
            )?;
        }
        let horizon = now.0.saturating_sub(RETAIN_MS);
        touched += tx.execute(
            "DELETE FROM mail_outbox WHERE id IN (
                SELECT id FROM mail_outbox WHERE state != 0 AND settled_ms <= ?1 LIMIT ?2)",
            params![horizon, limit],
        )?;
        touched += tx.execute(
            "DELETE FROM email_verifications WHERE token_digest IN (
                SELECT token_digest FROM email_verifications WHERE expires_ms <= ?1 LIMIT ?2)",
            params![horizon, limit],
        )?;
        Ok(touched)
    })
}

/// Retires email-registered accounts whose address was never verified within `UNVERIFIED_TTL_MS` of
/// registering, at most `limit` per call. Only an account that holds nothing qualifies: no
/// membership, session, API token, OAuth grant, external identity or second factor, and not a
/// platform administrator. Its generated sign-in name, password hash, pending links and address are
/// removed and the row stays as a rejected tombstone with a placeholder name, because the
/// append-only audit record references it.
pub fn purge_unverified(store: &Store, now: UnixMillis, limit: u32) -> Result<usize> {
    let horizon = now.0.saturating_sub(UNVERIFIED_TTL_MS);
    store.writer().write(move |tx| {
        let ids: Vec<[u8; 16]> = {
            let mut stmt = tx.prepare_cached(
                "SELECT u.id FROM users u
                 WHERE u.kind = 0 AND u.status IN (0, 1) AND u.super_admin = 0
                   AND u.email IS NOT NULL AND u.email_verified_ms IS NULL AND u.created_ms <= ?1
                   AND EXISTS(SELECT 1 FROM local_credentials c WHERE c.user_id = u.id
                              AND c.username = 'user-' || lower(hex(substr(u.id, 1, 6))))
                   AND NOT EXISTS(SELECT 1 FROM memberships WHERE user_id = u.id)
                   AND NOT EXISTS(SELECT 1 FROM sessions WHERE user_id = u.id)
                   AND NOT EXISTS(SELECT 1 FROM api_tokens WHERE user_id = u.id)
                   AND NOT EXISTS(SELECT 1 FROM oauth_grants WHERE user_id = u.id)
                   AND NOT EXISTS(SELECT 1 FROM external_identities WHERE user_id = u.id)
                   AND NOT EXISTS(SELECT 1 FROM mfa_totp WHERE user_id = u.id)
                 ORDER BY u.created_ms LIMIT ?2",
            )?;
            stmt.query_map(params![horizon, limit], |r| r.get(0))?
                .collect::<std::result::Result<_, _>>()?
        };
        for id in &ids {
            let user = UserId::from_bytes(*id).map_err(|_| Error::Corrupt("user_id"))?;
            tx.execute("DELETE FROM local_credentials WHERE user_id = ?1", [id])?;
            tx.execute("DELETE FROM email_verifications WHERE user_id = ?1", [id])?;
            tx.execute(
                "UPDATE users SET active = 0, status = 2, email = NULL,
                    display_name = 'expired registration' WHERE id = ?1",
                [id],
            )?;
            audit(
                tx,
                Event::UnverifiedAccountPurged,
                None,
                Some(user),
                false,
                Some("address never verified"),
            )?;
        }
        Ok(ids.len())
    })
}

pub fn oldest_pending_ms(conn: &Connection) -> Result<Option<i64>> {
    Ok(conn
        .prepare_cached("SELECT MIN(created_ms) FROM mail_outbox WHERE state = 0")?
        .query_row([], |r| r.get(0))?)
}

pub fn counts(conn: &Connection) -> Result<(i64, i64, i64)> {
    let count = |state: i64| -> Result<i64> {
        Ok(conn
            .prepare_cached("SELECT COUNT(*) FROM mail_outbox WHERE state = ?1")?
            .query_row([state], |r| r.get(0))?)
    };
    Ok((count(0)?, count(1)?, count(2)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_invitation_leads_to_the_sign_in_of_its_organization() {
        let secret = Secret::generate();
        let link = token::format(&secret);
        let mail = |code| invitation_message("https://ci.example.com", &secret, "acme", code).1;
        let page = "https://ci.example.com/invitations/accept";
        assert!(mail(None).contains(&format!("\n{page}#token={link}\n")));
        assert!(mail(Some("c0de")).contains(&format!("\n{page}?organization=c0de#token={link}\n")));
    }

    #[test]
    fn addresses_are_canonicalized_and_hostile_ones_refused() {
        assert_eq!(
            normalize("  Alice.Smith+ci@Example.COM ").unwrap(),
            "alice.smith+ci@example.com"
        );
        assert_eq!(
            normalize("a@BÜCHER.example").unwrap(),
            normalize("a@xn--bcher-kva.example").unwrap()
        );
        assert_eq!(
            normalize("a@xn--bcher-kva.example").unwrap(),
            "a@xn--bcher-kva.example"
        );
        for bad in [
            "",
            "plain",
            "@example.com",
            "a@",
            "a@localhost",
            "a@127.0.0.1",
            "a@[::1]",
            "a b@example.com",
            "a@exa mple.com",
            ".a@example.com",
            "a.@example.com",
            "a..b@example.com",
            "\"a\"@example.com",
            "a<b@example.com",
            "a@example.com.",
            "a@-example.com",
            "ä@example.com",
            "a@exa_mple.com",
            "a\r\nBcc: x@example.com@example.com",
        ] {
            assert!(normalize(bad).is_err(), "{bad:?}");
        }
        let long_local = "a".repeat(65);
        assert!(normalize(&format!("{long_local}@example.com")).is_err());
        let long_domain = format!("{}.example.com", "a".repeat(64));
        assert!(normalize(&format!("a@{long_domain}")).is_err());
    }

    #[test]
    fn a_domain_matches_exactly_never_by_suffix() {
        let a = normalize_domain("Example.COM").unwrap();
        assert_eq!(a, "example.com");
        assert_ne!(a, normalize_domain("mail.example.com").unwrap());
        assert_ne!(a, normalize_domain("notexample.com").unwrap());
        assert!(normalize_domain("com").is_err());
        assert!(normalize_domain("a@example.com").is_err());
    }

    fn pending(key: &Key, plain: &[u8]) -> Pending {
        let id = MailId::new();
        Pending {
            id,
            kind: Kind::Verification,
            recipient: "a@example.com".into(),
            attempts: 0,
            expires_ms: i64::MAX,
            sealed: key.seal(&sealing_context(&id), plain),
        }
    }

    #[test]
    fn a_sealed_message_opens_into_one_buffer_split_into_subject_and_body() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("master.key");
        Key::create(&path).unwrap();
        let key = Key::load(&path).unwrap();

        let message = pending(&key, b"The subject\nline one\nline two\n")
            .open(&key)
            .unwrap();
        assert_eq!(message.subject(), "The subject");
        assert_eq!(message.body(), "line one\nline two\n");
        let empty_body = pending(&key, b"Only a subject\n").open(&key).unwrap();
        assert_eq!(
            (empty_body.subject(), empty_body.body()),
            ("Only a subject", "")
        );

        assert!(
            pending(&key, b"no newline at all").open(&key).is_none(),
            "a body without the separator is refused"
        );
        assert!(pending(&key, b"bad \xff utf-8\nbody").open(&key).is_none());
        let other = dir.path().join("other.key");
        Key::create(&other).unwrap();
        let wrong = Key::load(&other).unwrap();
        assert!(pending(&key, b"s\nb").open(&wrong).is_none());
    }

    #[test]
    fn backoff_doubles_to_a_ceiling() {
        assert_eq!(backoff_ms(1), 60_000);
        assert_eq!(backoff_ms(2), 120_000);
        assert_eq!(backoff_ms(20), 15 * 60 * 1000);
    }
}
