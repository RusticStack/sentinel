//! Argon2id runs on the caller's thread, never inside the writer: the writer transaction rechecks the
//! verified credential, so a password change or lockout committed in between cannot be overtaken.

use std::net::IpAddr;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_auth::{
    password::{self, Verdict},
    secret::{Digest, Secret},
};
use sentinel_core::{
    PoolId, SessionId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Permissions, Principal},
};

pub use crate::auth::Authority;

use crate::{Error, Result, Store};

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub idle_ms: i64,
    pub absolute_ms: i64,
    pub max_failures: i64,
    pub lockout_ms: i64,
    pub refresh_after_ms: i64,
    pub step_up_ms: i64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            idle_ms: 8 * 60 * 60 * 1000,
            absolute_ms: 7 * 24 * 60 * 60 * 1000,
            max_failures: 10,
            lockout_ms: 15 * 60 * 1000,
            refresh_after_ms: 5 * 60 * 1000,
            step_up_ms: 10 * 60 * 1000,
        }
    }
}

/// Persisted as these codes: never renumber or reuse one. No audit row carries a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Event {
    Bootstrap = 1,
    LoginAccepted = 2,
    LoginRejected = 3,
    LoginLocked = 4,
    Logout = 5,
    LogoutAll = 6,
    PasswordChanged = 7,
    PasswordRecovered = 8,
    SuperAdminGranted = 9,
    SuperAdminRevoked = 10,
    AccountActivated = 11,
    AccountDeactivated = 12,
    TokenIssued = 13,
    TokenRevoked = 14,
    IdentityLinked = 15,
    IdentityUnlinked = 16,
    RegistrationAdmitted = 17,
    RegistrationPending = 18,
    RegistrationRefused = 19,
    AccountApproved = 20,
    AccountRejected = 21,
    InvitationCreated = 22,
    InvitationRedeemed = 23,
    InvitationRevoked = 24,
    PolicyChanged = 25,
    InstallationBound = 26,
    InstallationUnbound = 27,
    MfaEnrolled = 28,
    MfaDisabled = 29,
    SteppedUp = 30,
    StepUpFailed = 31,
    RecoveryCodeUsed = 32,
    RecoveryCodesIssued = 33,
    SessionRevoked = 34,
    TenantSuspended = 35,
    TenantReactivated = 36,
    MembershipSet = 37,
    MembershipRemoved = 38,
    GrantChanged = 39,
    PoolCreated = 40,
    PoolGranted = 41,
    PoolGrantRevoked = 42,
    NamespaceCreated = 43,
    WorkerEnrollmentIssued = 44,
    WorkerEnrollmentRefused = 45,
    WorkerEnrolled = 46,
    WorkerRevoked = 47,
    OAuthGrantIssued = 48,
    OAuthGrantRevoked = 49,
    OAuthRefreshReplay = 50,
    OAuthCodeReplay = 51,
    OAuthConsentDenied = 52,
    OAuthDeviceApproved = 53,
    OAuthDeviceDenied = 54,
    ServiceGrantIssued = 55,
    ServiceAccountCreated = 56,
    PlatformOverride = 57,
    MemberAdded = 58,
    EmailVerificationRequested = 59,
    EmailVerified = 60,
    MailAbandoned = 61,
    UnverifiedAccountPurged = 62,
    GithubMemberJoined = 70,
    GithubMemberRoleChanged = 71,
    GithubMemberRemoved = 72,
    TenantBackingChanged = 73,
    DomainAutoJoined = 74,
    MfaEnrollmentStarted = 75,
    GithubAppCreated = 76,
    GithubAppStateRefused = 77,
    WorkerUninstallRequested = 90,
    WorkerUninstalled = 91,
    WorkerEnrollmentRevoked = 93,
    WorkerPolicyChanged = 94,
    RunnerModeChanged = 98,
    StorageNotice = 99,
    GithubAppReplaced = 100,
    GithubAppRemoved = 101,
    InstallationRefused = 102,
    SignInAddressRenewed = 103,
    StorageCleanup = 104,
    StorageCleanupCalledOff = 105,
    RetentionShortened = 106,
    RetentionCalledOff = 107,
    WindowsKeySet = 108,
    WindowsKeyRemoved = 109,
    PoolBounded = 110,
    WindowsActivationAsked = 111,
    UpdateAsked = 120,
    WorkersUpdateAsked = 121,
}

impl Event {
    pub const fn name(self) -> &'static str {
        match self {
            Event::Bootstrap => "bootstrap",
            Event::LoginAccepted => "login-accepted",
            Event::LoginRejected => "login-rejected",
            Event::LoginLocked => "login-locked",
            Event::Logout => "logout",
            Event::LogoutAll => "logout-all",
            Event::PasswordChanged => "password-changed",
            Event::PasswordRecovered => "password-recovered",
            Event::SuperAdminGranted => "super-admin-granted",
            Event::SuperAdminRevoked => "super-admin-revoked",
            Event::AccountActivated => "account-activated",
            Event::AccountDeactivated => "account-deactivated",
            Event::TokenIssued => "token-issued",
            Event::TokenRevoked => "token-revoked",
            Event::IdentityLinked => "identity-linked",
            Event::IdentityUnlinked => "identity-unlinked",
            Event::RegistrationAdmitted => "registration-admitted",
            Event::RegistrationPending => "registration-pending",
            Event::RegistrationRefused => "registration-refused",
            Event::AccountApproved => "account-approved",
            Event::AccountRejected => "account-rejected",
            Event::InvitationCreated => "invitation-created",
            Event::InvitationRedeemed => "invitation-redeemed",
            Event::InvitationRevoked => "invitation-revoked",
            Event::PolicyChanged => "policy-changed",
            Event::InstallationBound => "installation-bound",
            Event::InstallationUnbound => "installation-unbound",
            Event::MfaEnrolled => "mfa-enrolled",
            Event::MfaDisabled => "mfa-disabled",
            Event::SteppedUp => "stepped-up",
            Event::StepUpFailed => "step-up-failed",
            Event::RecoveryCodeUsed => "recovery-code-used",
            Event::RecoveryCodesIssued => "recovery-codes-issued",
            Event::SessionRevoked => "session-revoked",
            Event::TenantSuspended => "tenant-suspended",
            Event::TenantReactivated => "tenant-reactivated",
            Event::MembershipSet => "membership-set",
            Event::MembershipRemoved => "membership-removed",
            Event::GrantChanged => "grant-changed",
            Event::PoolCreated => "pool-created",
            Event::PoolGranted => "pool-granted",
            Event::PoolBounded => "pool-bounded",
            Event::PoolGrantRevoked => "pool-grant-revoked",
            Event::NamespaceCreated => "namespace-created",
            Event::WorkerEnrollmentIssued => "worker-enrollment-issued",
            Event::WorkerEnrollmentRefused => "worker-enrollment-refused",
            Event::WorkerEnrolled => "worker-enrolled",
            Event::WorkerRevoked => "worker-revoked",
            Event::OAuthGrantIssued => "oauth-grant-issued",
            Event::OAuthGrantRevoked => "oauth-grant-revoked",
            Event::OAuthRefreshReplay => "oauth-refresh-replay",
            Event::OAuthCodeReplay => "oauth-code-replay",
            Event::OAuthConsentDenied => "oauth-consent-denied",
            Event::OAuthDeviceApproved => "oauth-device-approved",
            Event::OAuthDeviceDenied => "oauth-device-denied",
            Event::ServiceGrantIssued => "service-grant-issued",
            Event::ServiceAccountCreated => "service-account-created",
            Event::PlatformOverride => "platform-override",
            Event::MemberAdded => "member-added",
            Event::EmailVerificationRequested => "email-verification-requested",
            Event::EmailVerified => "email-verified",
            Event::MailAbandoned => "mail-abandoned",
            Event::UnverifiedAccountPurged => "unverified-account-purged",
            Event::GithubMemberJoined => "github-member-joined",
            Event::GithubMemberRoleChanged => "github-member-role-changed",
            Event::GithubMemberRemoved => "github-member-removed",
            Event::TenantBackingChanged => "tenant-backing-changed",
            Event::DomainAutoJoined => "domain-auto-joined",
            Event::MfaEnrollmentStarted => "mfa-enrollment-started",
            Event::GithubAppCreated => "github-app-created",
            Event::GithubAppStateRefused => "github-app-state-refused",
            Event::WorkerUninstallRequested => "worker-uninstall-requested",
            Event::WorkerUninstalled => "worker-uninstalled",
            Event::WorkerEnrollmentRevoked => "worker-enrollment-revoked",
            Event::WorkerPolicyChanged => "worker-policy-changed",
            Event::RunnerModeChanged => "runner-mode-changed",
            Event::StorageNotice => "storage-threshold-notified",
            Event::GithubAppReplaced => "github-app-replaced",
            Event::GithubAppRemoved => "github-app-removed",
            Event::InstallationRefused => "installation-refused",
            Event::SignInAddressRenewed => "sign-in-address-renewed",
            Event::StorageCleanup => "storage-cleanup",
            Event::StorageCleanupCalledOff => "storage-cleanup-called-off",
            Event::RetentionShortened => "retention-shortened",
            Event::RetentionCalledOff => "retention-called-off",
            Event::WindowsKeySet => "windows-key-set",
            Event::WindowsKeyRemoved => "windows-key-removed",
            Event::WindowsActivationAsked => "windows-activation-asked",
            Event::UpdateAsked => "update-asked",
            Event::WorkersUpdateAsked => "workers-update-asked",
        }
    }

    const fn from_code(code: i64) -> Option<Event> {
        Some(match code {
            1 => Event::Bootstrap,
            2 => Event::LoginAccepted,
            3 => Event::LoginRejected,
            4 => Event::LoginLocked,
            5 => Event::Logout,
            6 => Event::LogoutAll,
            7 => Event::PasswordChanged,
            8 => Event::PasswordRecovered,
            9 => Event::SuperAdminGranted,
            10 => Event::SuperAdminRevoked,
            11 => Event::AccountActivated,
            12 => Event::AccountDeactivated,
            13 => Event::TokenIssued,
            14 => Event::TokenRevoked,
            15 => Event::IdentityLinked,
            16 => Event::IdentityUnlinked,
            17 => Event::RegistrationAdmitted,
            18 => Event::RegistrationPending,
            19 => Event::RegistrationRefused,
            20 => Event::AccountApproved,
            21 => Event::AccountRejected,
            22 => Event::InvitationCreated,
            23 => Event::InvitationRedeemed,
            24 => Event::InvitationRevoked,
            25 => Event::PolicyChanged,
            26 => Event::InstallationBound,
            27 => Event::InstallationUnbound,
            28 => Event::MfaEnrolled,
            29 => Event::MfaDisabled,
            30 => Event::SteppedUp,
            31 => Event::StepUpFailed,
            32 => Event::RecoveryCodeUsed,
            33 => Event::RecoveryCodesIssued,
            34 => Event::SessionRevoked,
            35 => Event::TenantSuspended,
            36 => Event::TenantReactivated,
            37 => Event::MembershipSet,
            38 => Event::MembershipRemoved,
            39 => Event::GrantChanged,
            40 => Event::PoolCreated,
            41 => Event::PoolGranted,
            42 => Event::PoolGrantRevoked,
            43 => Event::NamespaceCreated,
            44 => Event::WorkerEnrollmentIssued,
            45 => Event::WorkerEnrollmentRefused,
            46 => Event::WorkerEnrolled,
            47 => Event::WorkerRevoked,
            48 => Event::OAuthGrantIssued,
            49 => Event::OAuthGrantRevoked,
            50 => Event::OAuthRefreshReplay,
            51 => Event::OAuthCodeReplay,
            52 => Event::OAuthConsentDenied,
            53 => Event::OAuthDeviceApproved,
            54 => Event::OAuthDeviceDenied,
            55 => Event::ServiceGrantIssued,
            56 => Event::ServiceAccountCreated,
            57 => Event::PlatformOverride,
            58 => Event::MemberAdded,
            59 => Event::EmailVerificationRequested,
            60 => Event::EmailVerified,
            61 => Event::MailAbandoned,
            62 => Event::UnverifiedAccountPurged,
            70 => Event::GithubMemberJoined,
            71 => Event::GithubMemberRoleChanged,
            72 => Event::GithubMemberRemoved,
            73 => Event::TenantBackingChanged,
            74 => Event::DomainAutoJoined,
            75 => Event::MfaEnrollmentStarted,
            76 => Event::GithubAppCreated,
            77 => Event::GithubAppStateRefused,
            90 => Event::WorkerUninstallRequested,
            91 => Event::WorkerUninstalled,
            93 => Event::WorkerEnrollmentRevoked,
            94 => Event::WorkerPolicyChanged,
            98 => Event::RunnerModeChanged,
            99 => Event::StorageNotice,
            100 => Event::GithubAppReplaced,
            101 => Event::GithubAppRemoved,
            102 => Event::InstallationRefused,
            103 => Event::SignInAddressRenewed,
            104 => Event::StorageCleanup,
            105 => Event::StorageCleanupCalledOff,
            106 => Event::RetentionShortened,
            107 => Event::RetentionCalledOff,
            108 => Event::WindowsKeySet,
            109 => Event::WindowsKeyRemoved,
            110 => Event::PoolBounded,
            111 => Event::WindowsActivationAsked,
            120 => Event::UpdateAsked,
            121 => Event::WorkersUpdateAsked,
            _ => return None,
        })
    }
}

/// Where a sign-in comes from, for its owner to recognize it by.
#[derive(Clone, Debug, Default)]
pub struct Client {
    pub address: Option<IpAddr>,
    /// A short name of the browser, never what it sent.
    pub agent: Option<String>,
}

#[derive(Debug)]
pub struct Issued {
    pub user: UserId,
    pub session: Secret,
    pub csrf: Secret,
    pub max_age_secs: u32,
}

pub enum Login {
    Accepted(Issued),
    Rejected,
    Locked { until: UnixMillis },
}

#[derive(Clone, Copy, Debug)]
pub struct Session {
    pub id: SessionId,
    pub user: UserId,
    pub super_admin: bool,
    pub csrf: Digest,
    pub idle_deadline: UnixMillis,
    pub absolute_deadline: UnixMillis,
    pub created: UnixMillis,
    /// When it was last extended.
    pub seen: UnixMillis,
    pub stepped_up: Option<UnixMillis>,
    /// The one organization this session reaches: it was opened through that organization's own GitHub App, whose
    /// owner's word counts there and nowhere else.
    pub tenant: Option<TenantId>,
}

impl Session {
    pub fn stepped_up_within(&self, policy: Policy, now: UnixMillis) -> bool {
        self.stepped_up
            .is_some_and(|at| at <= now && now.0.saturating_sub(at.0) < policy.step_up_ms)
    }

    pub fn signed_in_within(&self, policy: Policy, now: UnixMillis) -> bool {
        self.created <= now && now.0.saturating_sub(self.created.0) < policy.step_up_ms
    }

    pub fn require_step_up(&self, policy: Policy, now: UnixMillis) -> Result<()> {
        if self.stepped_up_within(policy, now) {
            Ok(())
        } else {
            Err(Error::StepUpRequired)
        }
    }

    pub fn principal(&self) -> Principal {
        let mut permissions = Permissions::REPOSITORY.union(Permissions::TENANT_ADMIN);
        if self.super_admin && self.tenant.is_none() {
            permissions = permissions.union(Permissions::PLATFORM_ADMIN);
        }
        Principal::new(self.user, permissions, self.tenant, None)
    }
}

/// Case is rejected, never folded, so two spellings can never name one account.
pub fn username(value: &str) -> Result<&str> {
    let bytes = value.as_bytes();
    let acceptable = matches!(bytes.len(), 1..=63)
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        });
    if acceptable {
        Ok(value)
    } else {
        Err(Error::InvalidInput("username"))
    }
}

fn bounded_detail(detail: &str) -> &str {
    match detail
        .char_indices()
        .take_while(|(at, _)| *at <= 128)
        .last()
    {
        Some((at, c)) if at + c.len_utf8() <= 128 => &detail[..at + c.len_utf8()],
        _ => "",
    }
}

pub(crate) fn audit(
    tx: &Transaction<'_>,
    event: Event,
    actor: Option<UserId>,
    subject: Option<UserId>,
    host_local: bool,
    detail: Option<&str>,
) -> Result<()> {
    tx.prepare_cached(
        "INSERT INTO auth_audit(at_ms, event, actor_user_id, subject_user_id, host_local, detail)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?
    .execute(params![
        UnixMillis::now().0,
        event as u8,
        actor.as_ref().map(UserId::as_bytes),
        subject.as_ref().map(UserId::as_bytes),
        host_local,
        detail.map(bounded_detail)
    ])?;
    Ok(())
}

/// What an event that concerns no account is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum About {
    Tenant(TenantId),
    Pool(PoolId),
    Worker(WorkerId),
}

impl About {
    fn code(&self) -> (u8, &[u8; 16]) {
        match self {
            About::Tenant(id) => (0, id.as_bytes()),
            About::Pool(id) => (1, id.as_bytes()),
            About::Worker(id) => (2, id.as_bytes()),
        }
    }

    fn from_code(kind: u8, id: [u8; 16]) -> Option<Self> {
        match kind {
            0 => TenantId::from_bytes(id).ok().map(About::Tenant),
            1 => PoolId::from_bytes(id).ok().map(About::Pool),
            2 => WorkerId::from_bytes(id).ok().map(About::Worker),
            _ => None,
        }
    }
}

impl std::fmt::Display for About {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            About::Tenant(id) => id.fmt(f),
            About::Pool(id) => id.fmt(f),
            About::Worker(id) => id.fmt(f),
        }
    }
}

/// [`audit`] for an event about an organization, a pool or a worker.
pub(crate) fn audit_about(
    tx: &Transaction<'_>,
    event: Event,
    actor: Option<UserId>,
    about: About,
    host_local: bool,
    detail: Option<&str>,
) -> Result<()> {
    let (kind, id) = about.code();
    tx.prepare_cached(
        "INSERT INTO auth_audit(at_ms, event, actor_user_id, host_local, detail, about_kind, about_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?
    .execute(params![
        UnixMillis::now().0,
        event as u8,
        actor.as_ref().map(UserId::as_bytes),
        host_local,
        detail.map(bounded_detail),
        kind,
        id
    ])?;
    Ok(())
}

const FLOOD_ROWS: i64 = 5;
const FLOOD_WINDOW_MS: i64 = 10_000;

/// Audits an event a stranger can cause at will: past a few rows a window, further ones are only counted.
///
/// It always changes the database, so a refusal waits for the disk like the answer it must not be told from.
pub(crate) fn audit_flood(
    tx: &Transaction<'_>,
    event: Event,
    subject: Option<UserId>,
    detail: Option<&str>,
) -> Result<()> {
    let now = UnixMillis::now().0;
    let kept = tx
        .prepare_cached(
            "INSERT INTO auth_audit(at_ms, event, actor_user_id, subject_user_id, host_local, detail)
             SELECT ?1, ?2, NULL, ?3, 0, ?4
             WHERE (SELECT COUNT(*) FROM auth_audit
                    WHERE at_ms > ?5 AND event = ?2 AND subject_user_id IS ?3) < ?6",
        )?
        .execute(params![
            now,
            event as u8,
            subject.as_ref().map(UserId::as_bytes),
            detail.map(bounded_detail),
            now - FLOOD_WINDOW_MS,
            FLOOD_ROWS
        ])?;
    if kept == 0 {
        tx.prepare_cached("UPDATE audit_dropped SET events = events + 1")?
            .execute([])?;
    }
    Ok(())
}

/// `audit_flood` for a caller holding no transaction: once the window is full it does not wake the writer. Only for a
/// refusal that says why, since how long it takes tells a full window from an answer that was written.
pub(crate) fn record_flood(
    store: &Store,
    event: Event,
    subject: Option<UserId>,
    detail: Option<String>,
) -> Result<()> {
    let room = store.read(|conn| {
        let rows: i64 = conn
            .prepare_cached(
                "SELECT COUNT(*) FROM auth_audit
                 WHERE at_ms > ?1 AND event = ?2 AND subject_user_id IS ?3",
            )?
            .query_row(
                params![
                    UnixMillis::now().0 - FLOOD_WINDOW_MS,
                    event as u8,
                    subject.as_ref().map(UserId::as_bytes)
                ],
                |r| r.get(0),
            )?;
        Ok(rows < FLOOD_ROWS)
    })?;
    if room {
        store
            .writer()
            .write(move |tx| audit_flood(tx, event, subject, detail.as_deref()))?;
    }
    Ok(())
}

pub fn bootstrap(
    store: &Store,
    login_name: &str,
    display_name: &str,
    password_bytes: &[u8],
    now: UnixMillis,
) -> Result<UserId> {
    let login_name = username(login_name)?.to_owned();
    if store.read(bootstrap_complete)? {
        return Err(Error::Forbidden);
    }
    let phc = password::hash(password_bytes).map_err(|_| Error::InvalidInput("password"))?;
    let user = UserId::new();
    let display_name = display_name.to_owned();
    store.writer().write(move |tx| {
        if bootstrap_complete(tx)? {
            return Err(Error::Forbidden);
        }
        crate::auth::provisioning::insert_human(tx, user, &display_name, true, now)?;
        insert_credential(tx, user, &login_name, &phc, now)?;
        tx.execute(
            "INSERT INTO bootstrap(id, completed_ms, user_id) VALUES (1, ?1, ?2)",
            params![now.0, user.as_bytes()],
        )?;
        tx.execute("DELETE FROM setup_token", [])?;
        audit(
            tx,
            Event::Bootstrap,
            None,
            Some(user),
            true,
            Some(&login_name),
        )?;
        Ok(user)
    })
}

pub(crate) fn bootstrap_complete(conn: &Connection) -> Result<bool> {
    let complete: bool = conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM bootstrap)
             OR EXISTS(SELECT 1 FROM users WHERE kind = 0 AND super_admin = 1 AND active = 1)",
        )?
        .query_row([], |r| r.get(0))?;
    Ok(complete)
}

pub fn username_of(conn: &Connection, user: UserId) -> Result<Option<String>> {
    Ok(conn
        .prepare_cached("SELECT username FROM local_credentials WHERE user_id = ?1")?
        .query_row([user.as_bytes()], |r| r.get(0))
        .optional()?)
}

pub fn display_name_of(conn: &Connection, user: UserId) -> Result<String> {
    Ok(conn
        .prepare_cached("SELECT display_name FROM users WHERE id = ?1")?
        .query_row([user.as_bytes()], |r| r.get(0))?)
}

pub fn bootstrap_available(conn: &Connection) -> Result<bool> {
    bootstrap_complete(conn).map(|done| !done)
}

pub(crate) fn insert_credential(
    tx: &Transaction<'_>,
    user: UserId,
    login_name: &str,
    phc: &str,
    now: UnixMillis,
) -> Result<()> {
    tx.execute(
        "INSERT INTO local_credentials(user_id, username, phc, updated_ms) VALUES (?1, ?2, ?3, ?4)",
        params![user.as_bytes(), login_name, phc, now.0],
    )?;
    Ok(())
}

struct Candidate {
    user: UserId,
    phc: String,
    locked_until: i64,
}

fn candidate(conn: &Connection, login_name: &str) -> Result<Option<Candidate>> {
    let row = conn
        .prepare_cached(
            "SELECT c.user_id, c.phc, c.locked_until_ms FROM local_credentials c
             JOIN users u ON u.id = c.user_id
             WHERE c.username = ?1 AND u.kind = 0 AND u.active = 1",
        )?
        .query_row([login_name], |r| {
            Ok((
                r.get::<_, [u8; 16]>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .optional()?;
    let Some((id, phc, locked_until)) = row else {
        return Ok(None);
    };
    Ok(Some(Candidate {
        user: UserId::from_bytes(id).map_err(|_| Error::Corrupt("user_id"))?,
        phc,
        locked_until,
    }))
}

fn candidate_by_email(conn: &Connection, email: &str) -> Result<Option<Candidate>> {
    let row = conn
        .prepare_cached(
            "SELECT c.user_id, c.phc, c.locked_until_ms FROM users u
             JOIN local_credentials c ON c.user_id = u.id
             WHERE u.email = ?1 AND u.email_verified_ms IS NOT NULL
               AND u.kind = 0 AND u.active = 1",
        )?
        .query_row([email], |r| {
            Ok((
                r.get::<_, [u8; 16]>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .optional()?;
    let Some((id, phc, locked_until)) = row else {
        return Ok(None);
    };
    Ok(Some(Candidate {
        user: UserId::from_bytes(id).map_err(|_| Error::Corrupt("user_id"))?,
        phc,
        locked_until,
    }))
}

pub fn login(
    store: &Store,
    login_name: &str,
    password_bytes: &[u8],
    policy: Policy,
    now: UnixMillis,
) -> Result<Login> {
    login_from(
        store,
        login_name,
        password_bytes,
        Client::default(),
        policy,
        now,
    )
}

pub fn login_from(
    store: &Store,
    login_name: &str,
    password_bytes: &[u8],
    client: Client,
    policy: Policy,
    now: UnixMillis,
) -> Result<Login> {
    let (found, detail) = if login_name.contains('@') {
        let found = match crate::email::normalize(login_name) {
            Ok(email) => store.read(|conn| candidate_by_email(conn, &email))?,
            Err(_) => None,
        };
        (found, None)
    } else {
        match username(login_name) {
            Ok(name) => (
                store.read(|conn| candidate(conn, name))?,
                Some(name.to_owned()),
            ),
            Err(_) => (None, None),
        }
    };
    let Some(candidate) = found else {
        password::spend_equal_work(password_bytes);
        store
            .writer()
            .write(move |tx| audit_flood(tx, Event::LoginRejected, None, detail.as_deref()))?;
        return Ok(Login::Rejected);
    };
    if candidate.locked_until > now.0 {
        password::spend_equal_work(password_bytes);
        let until = UnixMillis(candidate.locked_until);
        let user = candidate.user;
        store
            .writer()
            .write(move |tx| audit_flood(tx, Event::LoginLocked, Some(user), None))?;
        return Ok(Login::Locked { until });
    }

    let verdict = password::verify(&candidate.phc, password_bytes);
    let upgraded = (verdict == Verdict::Accepted && password::needs_rehash(&candidate.phc))
        .then(|| password::hash(password_bytes).ok())
        .flatten();
    let user = candidate.user;
    let verified = candidate.phc;

    if verdict != Verdict::Accepted {
        store
            .writer()
            .write(move |tx| refuse_login(tx, user, &verified, policy, now))?;
        return Ok(Login::Rejected);
    }

    let issued = store.writer().write(move |tx| {
        let current: Option<(String, i64)> = tx
            .prepare_cached(
                "SELECT c.phc, c.locked_until_ms FROM local_credentials c
                 JOIN users u ON u.id = c.user_id
                 WHERE c.user_id = ?1 AND u.kind = 0 AND u.active = 1",
            )?
            .query_row([user.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        match current {
            Some((phc, locked_until)) if phc == verified && locked_until <= now.0 => {}
            _ => return Err(Error::Conflict),
        }
        tx.execute(
            "UPDATE local_credentials SET failures = 0, locked_until_ms = 0,
             phc = COALESCE(?2, phc),
             updated_ms = CASE WHEN ?2 IS NULL THEN updated_ms ELSE ?3 END
             WHERE user_id = ?1",
            params![user.as_bytes(), upgraded, now.0],
        )?;
        let issued = begin_session(tx, user, &client, None, true, policy, now)?;
        audit(
            tx,
            Event::LoginAccepted,
            Some(user),
            Some(user),
            false,
            None,
        )?;
        Ok(issued)
    });
    match issued {
        Ok(issued) => Ok(Login::Accepted(issued)),
        Err(Error::Conflict) => Ok(Login::Rejected),
        Err(error) => Err(error),
    }
}

/// Counts one wrong password against the account, locking it at the policy's limit, and audits it.
pub(crate) fn refuse_login(
    tx: &Transaction<'_>,
    user: UserId,
    phc: &str,
    policy: Policy,
    now: UnixMillis,
) -> Result<()> {
    let locked: Option<i64> = tx
        .prepare_cached(
            "UPDATE local_credentials SET
             failures = CASE WHEN locked_until_ms != 0 AND locked_until_ms <= ?5
                 THEN 1 ELSE failures + 1 END,
             locked_until_ms = CASE
                 WHEN (CASE WHEN locked_until_ms != 0 AND locked_until_ms <= ?5
                       THEN 1 ELSE failures + 1 END) >= ?3 THEN ?4
                 WHEN locked_until_ms <= ?5 THEN 0
                 ELSE locked_until_ms END
             WHERE user_id = ?1 AND phc = ?2 RETURNING locked_until_ms",
        )?
        .query_row(
            params![
                user.as_bytes(),
                phc,
                policy.max_failures,
                now.0.saturating_add(policy.lockout_ms),
                now.0
            ],
            |r| r.get(0),
        )
        .optional()?;
    let event = match locked {
        Some(until) if until > now.0 => Event::LoginLocked,
        _ => Event::LoginRejected,
    };
    audit(tx, event, None, Some(user), false, None)
}

/// Whether the password verified against `phc` outside the writer is still the account's and unlocked.
pub(crate) fn password_stands(
    conn: &Connection,
    user: UserId,
    phc: &str,
    now: UnixMillis,
) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM local_credentials
             WHERE user_id = ?1 AND phc = ?2 AND locked_until_ms <= ?3)",
        )?
        .query_row(params![user.as_bytes(), phc, now.0], |r| r.get(0))?)
}

/// The session of a sign-in. A password given for it is the proof a step-up would ask for, unless the account has a
/// second factor: signing in does not ask for its code, so the first change that needs one does.
pub(crate) fn begin_session(
    tx: &Transaction<'_>,
    user: UserId,
    client: &Client,
    tenant: Option<TenantId>,
    password_given: bool,
    policy: Policy,
    now: UnixMillis,
) -> Result<Issued> {
    let issued = issue_session_in(tx, user, tenant, policy, now)?;
    let proven = password_given && !crate::mfa::enrolled(tx, user)?;
    tx.execute(
        "UPDATE sessions SET address = ?2, agent = ?3, stepped_up_ms = COALESCE(?4, stepped_up_ms)
         WHERE token_digest = ?1",
        params![
            issued.session.digest().0,
            client.address.map(|address| address.to_string()),
            client.agent,
            proven.then_some(now.0),
        ],
    )?;
    Ok(issued)
}

pub fn issue_session(
    tx: &Transaction<'_>,
    user: UserId,
    policy: Policy,
    now: UnixMillis,
) -> Result<Issued> {
    issue_session_in(tx, user, None, policy, now)
}

/// A session that reaches only `tenant`, where there is one. An account that has neither password nor second factor can
/// prove its presence in no other way than by signing in, so such a session starts out proven.
pub(crate) fn issue_session_in(
    tx: &Transaction<'_>,
    user: UserId,
    tenant: Option<TenantId>,
    policy: Policy,
    now: UnixMillis,
) -> Result<Issued> {
    let session = Secret::generate();
    let csrf = session.csrf();
    let absolute = now.0.saturating_add(policy.absolute_ms);
    tx.execute(
        "INSERT INTO sessions(token_digest, user_id, csrf_digest, created_ms,
            idle_deadline_ms, absolute_deadline_ms, id, tenant_id, seen_ms, stepped_up_ms)
         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?4, CASE WHEN ?8 IS NOT NULL
             AND NOT EXISTS(SELECT 1 FROM local_credentials WHERE user_id = ?2)
             AND NOT EXISTS(SELECT 1 FROM mfa_totp WHERE user_id = ?2 AND confirmed_ms IS NOT NULL)
             THEN ?4 END",
        params![
            session.digest().0,
            user.as_bytes(),
            csrf.digest().0,
            now.0,
            now.0.saturating_add(policy.idle_ms).min(absolute),
            absolute,
            SessionId::new().as_bytes(),
            tenant.as_ref().map(TenantId::as_bytes)
        ],
    )?;
    crate::github_members::enqueue_user(tx, user, now)?;
    crate::auto_join::apply_if_due(tx, user, now)?;
    Ok(Issued {
        user,
        session,
        csrf,
        max_age_secs: (policy.absolute_ms / 1000).clamp(0, i64::from(u32::MAX)) as u32,
    })
}

pub fn authenticate(conn: &Connection, presented: &Secret, now: UnixMillis) -> Result<Session> {
    let digest = presented.digest();
    let row = conn
        .prepare_cached(
            "SELECT s.user_id, s.csrf_digest, s.idle_deadline_ms, s.absolute_deadline_ms,
                    u.super_admin AND s.tenant_id IS NULL, s.id, s.stepped_up_ms, s.created_ms, s.tenant_id,
                    s.seen_ms
             FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token_digest = ?1 AND s.revoked_ms IS NULL
             AND s.idle_deadline_ms > ?2 AND s.absolute_deadline_ms > ?2
             AND u.kind = 0 AND u.active = 1",
        )?
        .query_row(params![digest.0, now.0], |r| {
            Ok((
                r.get::<_, [u8; 16]>(0)?,
                r.get::<_, [u8; 32]>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, bool>(4)?,
                r.get::<_, [u8; 16]>(5)?,
                r.get::<_, Option<i64>>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, Option<[u8; 16]>>(8)?,
                r.get::<_, i64>(9)?,
            ))
        })
        .optional()?
        .ok_or(Error::NotFound)?;
    Ok(Session {
        tenant: row
            .8
            .map(|t| TenantId::from_bytes(t).map_err(|_| Error::Corrupt("tenant_id")))
            .transpose()?,
        id: SessionId::from_bytes(row.5).map_err(|_| Error::Corrupt("session id"))?,
        user: UserId::from_bytes(row.0).map_err(|_| Error::Corrupt("user_id"))?,
        super_admin: row.4,
        csrf: Digest(row.1),
        idle_deadline: UnixMillis(row.2),
        absolute_deadline: UnixMillis(row.3),
        created: UnixMillis(row.7),
        seen: UnixMillis(row.9),
        stepped_up: row.6.map(UnixMillis),
    })
}

pub fn refresh_due(session: &Session, policy: Policy, now: UnixMillis) -> bool {
    now.0.saturating_sub(session.seen.0) >= policy.refresh_after_ms
}

/// Extends the session and notes the use. An unknown `address` leaves the last known one.
pub fn refresh(
    store: &Store,
    presented: &Secret,
    address: Option<IpAddr>,
    policy: Policy,
    now: UnixMillis,
) -> Result<()> {
    let digest = presented.digest();
    store.writer().write(move |tx| {
        tx.prepare_cached(
            "UPDATE sessions SET idle_deadline_ms = MIN(?2 + ?3, absolute_deadline_ms),
                 seen_ms = MAX(seen_ms, ?2), address = COALESCE(?4, address)
             WHERE token_digest = ?1 AND revoked_ms IS NULL AND idle_deadline_ms > ?2",
        )?
        .execute(params![
            digest.0,
            now.0,
            policy.idle_ms,
            address.map(|address| address.to_string())
        ])?;
        Ok(())
    })
}

/// Notes that a person looked at the organization that day. It writes once a day for each of an organization's members, and
/// never for anybody else, whatever name they ask for.
pub fn here(store: &Store, user: UserId, slug: &str, day: i64) -> Result<()> {
    let new: bool = store.read(|c| {
        Ok(c.prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM tenants t JOIN memberships m ON m.tenant_id = t.id
             WHERE t.slug = ?1 AND m.user_id = ?2
               AND (m.last_here_day IS NULL OR m.last_here_day < ?3))",
        )?
        .query_row(params![slug, user.as_bytes(), day], |r| r.get(0))?)
    })?;
    if !new {
        return Ok(());
    }
    let slug = slug.to_owned();
    store.writer().write(move |tx| {
        tx.prepare_cached(
            "UPDATE memberships SET last_here_day = ?3
             WHERE user_id = ?2 AND tenant_id = (SELECT id FROM tenants WHERE slug = ?1)
               AND (last_here_day IS NULL OR last_here_day < ?3)",
        )?
        .execute(params![slug, user.as_bytes(), day])?;
        Ok(())
    })
}

pub fn logout(store: &Store, presented: &Secret, now: UnixMillis) -> Result<()> {
    let digest = presented.digest();
    store.writer().write(move |tx| {
        let user: Option<[u8; 16]> = tx
            .prepare_cached(
                "UPDATE sessions SET revoked_ms = ?2 WHERE token_digest = ?1
                 AND revoked_ms IS NULL RETURNING user_id",
            )?
            .query_row(params![digest.0, now.0], |r| r.get(0))
            .optional()?;
        if let Some(user) = user {
            let user = UserId::from_bytes(user).map_err(|_| Error::Corrupt("user_id"))?;
            audit(tx, Event::Logout, Some(user), Some(user), false, None)?;
        }
        Ok(())
    })
}

pub fn revoke_all(tx: &Transaction<'_>, user: UserId, now: UnixMillis) -> Result<usize> {
    let since: Option<i64> = tx
        .prepare_cached(
            "SELECT MIN(created_ms) FROM sessions WHERE user_id = ?1 AND revoked_ms IS NULL",
        )?
        .query_row(params![user.as_bytes()], |r| r.get(0))?;
    crate::oauth::revoke_all_minted(tx, user, since.map(UnixMillis), now)?;
    let revoked = tx.execute(
        "UPDATE sessions SET revoked_ms = ?2 WHERE user_id = ?1 AND revoked_ms IS NULL",
        params![user.as_bytes(), now.0],
    )?;
    Ok(revoked)
}

/// Ends what a session confined to `tenant` can speak for: the account's sessions there.
fn revoke_all_in(
    tx: &Transaction<'_>,
    user: UserId,
    tenant: TenantId,
    now: UnixMillis,
) -> Result<usize> {
    let ended: Vec<([u8; 16], i64)> = tx
        .prepare_cached(
            "UPDATE sessions SET revoked_ms = ?3
             WHERE user_id = ?1 AND tenant_id = ?2 AND revoked_ms IS NULL RETURNING id, created_ms",
        )?
        .query_map(params![user.as_bytes(), tenant.as_bytes(), now.0], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    for (id, created) in &ended {
        let session = SessionId::from_bytes(*id).map_err(|_| Error::Corrupt("session id"))?;
        crate::oauth::revoke_minted_for_session(tx, user, session, UnixMillis(*created), now)?;
    }
    Ok(ended.len())
}

pub fn logout_all(store: &Store, session: &Session, now: UnixMillis) -> Result<usize> {
    let (user, tenant) = (session.user, session.tenant);
    store.writer().write(move |tx| {
        let revoked = match tenant {
            None => revoke_all(tx, user, now)?,
            Some(tenant) => revoke_all_in(tx, user, tenant, now)?,
        };
        audit(tx, Event::LogoutAll, Some(user), Some(user), false, None)?;
        Ok(revoked)
    })
}

pub fn change_password(
    store: &Store,
    presented: &Secret,
    session: &Session,
    policy: Policy,
    current: &[u8],
    new: &[u8],
    now: UnixMillis,
) -> Result<bool> {
    password::acceptable(new).map_err(|_| Error::InvalidInput("password"))?;
    let user = session.user;
    let (enrolled, stored) = store.read(|conn| {
        conn.prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM mfa_totp
                WHERE user_id = ?1 AND confirmed_ms IS NOT NULL),
                (SELECT phc FROM local_credentials WHERE user_id = ?1)",
        )?
        .query_row([user.as_bytes()], |r| {
            Ok((r.get::<_, bool>(0)?, r.get::<_, Option<String>>(1)?))
        })
        .map_err(Error::from)
    })?;
    let Some(stored) = stored else {
        password::spend_equal_work(current);
        return Err(Error::NotFound);
    };
    if enrolled {
        session.require_step_up(policy, now)?;
    }
    if password::verify(&stored, current) != Verdict::Accepted {
        crate::mfa::refuse_password(store, presented.digest().0, user, now)?;
        return Ok(false);
    }
    let phc = password::hash(new).map_err(|_| Error::InvalidInput("password"))?;
    store.writer().write(move |tx| {
        let changed = tx.execute(
            "UPDATE local_credentials SET phc = ?2, updated_ms = ?3, failures = 0,
             locked_until_ms = 0 WHERE user_id = ?1 AND phc = ?4",
            params![user.as_bytes(), phc, now.0, stored],
        )?;
        if changed == 0 {
            return Err(Error::Conflict);
        }
        revoke_all(tx, user, now)?;
        crate::oauth::revoke_all_for_user(tx, user, crate::oauth::reason::ACCOUNT, now)?;
        audit(
            tx,
            Event::PasswordChanged,
            Some(user),
            Some(user),
            false,
            None,
        )?;
        Ok(true)
    })
}

pub fn recover(
    store: &Store,
    login_name: &str,
    password_bytes: &[u8],
    now: UnixMillis,
) -> Result<UserId> {
    let login_name = username(login_name)?.to_owned();
    let phc = password::hash(password_bytes).map_err(|_| Error::InvalidInput("password"))?;
    store.writer().write(move |tx| {
        let user: [u8; 16] = tx
            .prepare_cached(
                "UPDATE local_credentials SET phc = ?2, updated_ms = ?3, failures = 0,
                 locked_until_ms = 0 WHERE username = ?1 RETURNING user_id",
            )?
            .query_row(params![login_name, phc, now.0], |r| r.get(0))
            .optional()?
            .ok_or(Error::NotFound)?;
        let user = UserId::from_bytes(user).map_err(|_| Error::Corrupt("user_id"))?;
        revoke_all(tx, user, now)?;
        crate::oauth::revoke_all_for_user(tx, user, crate::oauth::reason::ACCOUNT, now)?;
        crate::mfa::clear_factor_lockout(tx, user)?;
        audit(
            tx,
            Event::PasswordRecovered,
            None,
            Some(user),
            true,
            Some(&login_name),
        )?;
        Ok(user)
    })
}

pub fn provision_credential(
    tx: &Transaction<'_>,
    authority: Authority,
    target: UserId,
    login_name: &str,
    phc: &str,
    now: UnixMillis,
) -> Result<()> {
    authority.require_privileged(tx)?;
    insert_credential(tx, target, username(login_name)?, phc, now)
}

/// Only an active person can be made a super admin.
pub fn set_super_admin(
    tx: &Transaction<'_>,
    authority: Authority,
    target: UserId,
    super_admin: bool,
    now: UnixMillis,
) -> Result<()> {
    authority.require_privileged(tx)?;
    let changed = tx.execute(
        "UPDATE users SET super_admin = ?2 WHERE id = ?1 AND kind = 0 AND super_admin != ?2
         AND (?2 = 0 OR active = 1)",
        params![target.as_bytes(), super_admin],
    )?;
    if changed == 0 {
        return Err(Error::NotFound);
    }
    revoke_all(tx, target, now)?;
    let event = if super_admin {
        Event::SuperAdminGranted
    } else {
        Event::SuperAdminRevoked
    };
    audit(
        tx,
        event,
        authority.actor(),
        Some(target),
        authority.host_local(),
        None,
    )
}

/// Suspends or reactivates an approved account; a pending or rejected one is not found.
pub fn set_active(
    tx: &Transaction<'_>,
    authority: Authority,
    target: UserId,
    active: bool,
    now: UnixMillis,
) -> Result<()> {
    authority.require_privileged(tx)?;
    let changed = tx.execute(
        "UPDATE users SET active = ?2 WHERE id = ?1 AND active != ?2 AND status = 1",
        params![target.as_bytes(), active],
    )?;
    if changed == 0 {
        return Err(Error::NotFound);
    }
    if !active {
        revoke_all(tx, target, now)?;
        crate::tokens::revoke_all_for_user(tx, target, now)?;
        crate::oauth::revoke_all_for_user(tx, target, crate::oauth::reason::ACCOUNT, now)?;
    }
    let event = if active {
        Event::AccountActivated
    } else {
        Event::AccountDeactivated
    };
    audit(
        tx,
        event,
        authority.actor(),
        Some(target),
        authority.host_local(),
        None,
    )
}

#[derive(Debug, PartialEq, Eq)]
pub struct SessionRecord {
    pub id: SessionId,
    pub created: UnixMillis,
    pub idle_deadline: UnixMillis,
    pub absolute_deadline: UnixMillis,
    pub stepped_up: Option<UnixMillis>,
    pub revoked: bool,
}

/// One browser an account is signed in with.
#[derive(Debug, PartialEq, Eq)]
pub struct SignedIn {
    pub id: SessionId,
    pub created: UnixMillis,
    pub seen: UnixMillis,
    pub address: Option<String>,
    pub agent: Option<String>,
}

pub const MOST_SIGNED_IN: usize = 50;

/// Served by `sessions_by_user`; the plan is asserted in `tests/local_auth.rs`.
#[doc(hidden)]
pub const SIGNED_IN: &str = "SELECT id, created_ms, seen_ms, address, agent FROM sessions
     WHERE user_id = ?1 AND revoked_ms IS NULL AND idle_deadline_ms > ?3
     AND (?5 IS NULL OR tenant_id = ?5)
     ORDER BY id = ?2 DESC, seen_ms DESC, id LIMIT ?4";

/// The live sessions of an account that `current` may see, itself first and then the most recently used, at most
/// `MOST_SIGNED_IN`.
pub fn signed_in(conn: &Connection, current: &Session, now: UnixMillis) -> Result<Vec<SignedIn>> {
    let mut stmt = conn.prepare_cached(SIGNED_IN)?;
    let rows = stmt.query_map(
        params![
            current.user.as_bytes(),
            current.id.as_bytes(),
            now.0,
            MOST_SIGNED_IN as i64,
            current.tenant.as_ref().map(TenantId::as_bytes)
        ],
        |r| {
            Ok((
                r.get::<_, [u8; 16]>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get(3)?,
                r.get(4)?,
            ))
        },
    )?;
    rows.map(|row| {
        let (id, created, seen, address, agent) = row?;
        Ok(SignedIn {
            id: SessionId::from_bytes(id).map_err(|_| Error::Corrupt("session id"))?,
            created: UnixMillis(created),
            seen: UnixMillis(seen),
            address,
            agent,
        })
    })
    .collect()
}

/// The organization whose sessions `authority` may see and end; `None` for all of the account's.
fn may_administer(
    conn: &Connection,
    authority: Authority,
    user: UserId,
) -> Result<Option<TenantId>> {
    if let Some(principal) = authority.principal()
        && principal.user == user
    {
        return Ok(principal.tenant);
    }
    authority
        .require_platform(conn)
        .map_err(|_| Error::NotFound)?;
    Ok(None)
}

pub fn sessions(
    conn: &Connection,
    authority: Authority,
    user: UserId,
    limit: u16,
) -> Result<Vec<SessionRecord>> {
    if !(1..=100).contains(&limit) {
        return Err(Error::InvalidInput("page size"));
    }
    let within = may_administer(conn, authority, user)?;
    let mut stmt = conn.prepare_cached(
        "SELECT id, created_ms, idle_deadline_ms, absolute_deadline_ms, stepped_up_ms, revoked_ms
         FROM sessions WHERE user_id = ?1 AND (?3 IS NULL OR tenant_id = ?3)
         ORDER BY created_ms DESC, token_digest LIMIT ?2",
    )?;
    let within = within.as_ref().map(TenantId::as_bytes);
    let rows = stmt.query_map(params![user.as_bytes(), limit, within], |r| {
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<i64>>(5)?,
        ))
    })?;
    rows.map(|row| {
        let row = row?;
        Ok(SessionRecord {
            id: SessionId::from_bytes(row.0).map_err(|_| Error::Corrupt("session id"))?,
            created: UnixMillis(row.1),
            idle_deadline: UnixMillis(row.2),
            absolute_deadline: UnixMillis(row.3),
            stepped_up: row.4.map(UnixMillis),
            revoked: row.5.is_some(),
        })
    })
    .collect()
}

pub fn revoke_session(
    tx: &Transaction<'_>,
    authority: Authority,
    user: UserId,
    session: SessionId,
    now: UnixMillis,
) -> Result<()> {
    let within = may_administer(tx, authority, user)?;
    let created: i64 = tx
        .prepare_cached(
            "SELECT created_ms FROM sessions WHERE id = ?1 AND user_id = ?2 AND revoked_ms IS NULL
             AND (?3 IS NULL OR tenant_id = ?3)",
        )?
        .query_row(
            params![
                session.as_bytes(),
                user.as_bytes(),
                within.as_ref().map(TenantId::as_bytes)
            ],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    let revoked = tx.execute(
        "UPDATE sessions SET revoked_ms = ?3 WHERE id = ?1 AND user_id = ?2 AND revoked_ms IS NULL",
        params![session.as_bytes(), user.as_bytes(), now.0],
    )?;
    if revoked == 0 {
        return Err(Error::NotFound);
    }
    audit(
        tx,
        Event::SessionRevoked,
        authority.actor(),
        Some(user),
        authority.host_local(),
        None,
    )?;
    crate::oauth::revoke_minted_for_session(tx, user, session, UnixMillis(created), now)?;
    Ok(())
}

pub fn revoke_all_host_local(store: &Store, user: UserId, now: UnixMillis) -> Result<usize> {
    store.writer().write(move |tx| {
        let revoked = revoke_all(tx, user, now)?;
        audit(tx, Event::LogoutAll, None, Some(user), true, None)?;
        Ok(revoked)
    })
}

/// The idle deadline is never past the absolute one, so it alone says a session is over.
const PURGE_SESSIONS: &str = "DELETE FROM sessions WHERE token_digest IN
     (SELECT token_digest FROM sessions
      WHERE idle_deadline_ms <= ?1
      UNION ALL SELECT token_digest FROM sessions WHERE revoked_ms IS NOT NULL LIMIT ?2)";

pub fn purge_expired(store: &Store, now: UnixMillis, limit: u32) -> Result<usize> {
    store
        .writer()
        .write(move |tx| Ok(tx.execute(PURGE_SESSIONS, params![now.0, limit])?))
}

#[derive(Debug, PartialEq, Eq)]
pub struct AuditRecord {
    pub seq: i64,
    pub at: UnixMillis,
    pub event: Event,
    pub actor: Option<UserId>,
    pub actor_name: Option<String>,
    pub subject: Option<UserId>,
    /// Never beside a `subject`.
    pub about: Option<About>,
    /// The name now of the `subject`, or of what it is `about`. `None` where that is gone.
    pub subject_name: Option<String>,
    pub host_local: bool,
    pub detail: Option<String>,
}

const AUDIT_PAGE: &str =
    "SELECT a.seq, a.at_ms, a.event, a.actor_user_id, a.subject_user_id, a.host_local, a.detail,
            a.about_kind, a.about_id, actor.display_name,
            COALESCE(subject.display_name, t.slug, p.name, w.name)
     FROM auth_audit a
     LEFT JOIN users actor ON actor.id = a.actor_user_id
     LEFT JOIN users subject ON subject.id = a.subject_user_id
     LEFT JOIN tenants t ON a.about_kind = 0 AND t.id = a.about_id
     LEFT JOIN pools p ON a.about_kind = 1 AND p.id = a.about_id
     LEFT JOIN workers w ON a.about_kind = 2 AND w.id = a.about_id
     WHERE a.seq < ?1 ORDER BY a.seq DESC LIMIT ?2";

pub fn recent_audit(conn: &Connection, limit: u16) -> Result<Vec<AuditRecord>> {
    audit_page(conn, None, limit)
}

pub fn audit_page(conn: &Connection, before: Option<i64>, limit: u16) -> Result<Vec<AuditRecord>> {
    if !(1..=100).contains(&limit) {
        return Err(Error::InvalidInput("page size"));
    }
    let mut stmt = conn.prepare_cached(AUDIT_PAGE)?;
    let rows = stmt.query_map(params![before.unwrap_or(i64::MAX), limit], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, Option<[u8; 16]>>(3)?,
            r.get::<_, Option<[u8; 16]>>(4)?,
            r.get::<_, bool>(5)?,
            r.get::<_, Option<String>>(6)?,
            r.get::<_, Option<u8>>(7)?
                .zip(r.get::<_, Option<[u8; 16]>>(8)?),
            r.get::<_, Option<String>>(9)?,
            r.get::<_, Option<String>>(10)?,
        ))
    })?;
    let id = |bytes: Option<[u8; 16]>| match bytes {
        Some(b) => UserId::from_bytes(b)
            .map(Some)
            .map_err(|_| Error::Corrupt("user_id")),
        None => Ok(None),
    };
    rows.map(|row| {
        let row = row?;
        Ok(AuditRecord {
            seq: row.0,
            at: UnixMillis(row.1),
            event: Event::from_code(row.2).ok_or(Error::Corrupt("auth_audit.event"))?,
            actor: id(row.3)?,
            actor_name: row.8,
            subject: id(row.4)?,
            about: row
                .7
                .map(|(kind, id)| {
                    About::from_code(kind, id).ok_or(Error::Corrupt("auth_audit.about"))
                })
                .transpose()?,
            subject_name: row.9,
            host_local: row.5,
            detail: row.6,
        })
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    use super::Event;

    #[test]
    fn audit_event_codes_and_names_are_unique_and_round_trip() {
        let mut names = std::collections::HashSet::new();
        let mut known = 0;
        for code in 0..=255i64 {
            if let Some(event) = Event::from_code(code) {
                known += 1;
                assert_eq!(event as i64, code, "{event:?} decodes from another code");
                assert!(names.insert(event.name()), "name {} reused", event.name());
            }
        }
        // 62 contiguous codes, then 70..=77, 90, 91, 93, 94, 98..=111, 120 and 121; a new event must be added to `from_code` too.
        assert_eq!(known, 62 + 8 + 20, "an event is missing from from_code");
        assert!(Event::from_code(0).is_none() && Event::from_code(63).is_none());
    }

    #[test]
    fn purges_and_the_audit_find_their_rows_by_index() {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrate(&mut conn).unwrap();
        for sql in [
            super::PURGE_SESSIONS,
            crate::tokens::PURGE_TOKENS,
            crate::sign_in::PURGE_STATES,
            super::AUDIT_PAGE,
        ] {
            let plans: Vec<String> = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map([0, 1], |r| r.get(3))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert!(
                plans.iter().all(|p| !p.starts_with("SCAN ")),
                "{sql}: {plans:?}"
            );
        }
    }

    #[test]
    fn session_validation_and_credential_lookup_are_index_searches() {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrate(&mut conn).unwrap();
        for sql in [
            "EXPLAIN QUERY PLAN SELECT s.user_id, s.csrf_digest, s.idle_deadline_ms,
                s.absolute_deadline_ms, u.super_admin
             FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token_digest = ?1 AND s.revoked_ms IS NULL
             AND s.idle_deadline_ms > ?2 AND s.absolute_deadline_ms > ?2
             AND u.kind = 0 AND u.active = 1",
            "EXPLAIN QUERY PLAN SELECT c.user_id, c.phc, c.locked_until_ms
             FROM local_credentials c JOIN users u ON u.id = c.user_id
             WHERE c.username = ?1 AND u.kind = 0 AND u.active = 1",
        ] {
            let mut stmt = conn.prepare(sql).unwrap();
            let values = vec![rusqlite::types::Value::Null; stmt.parameter_count()];
            let plans: Vec<String> = stmt
                .query_map(rusqlite::params_from_iter(values), |r| r.get(3))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert!(plans.iter().all(|p| !p.starts_with("SCAN ")), "{plans:?}");
            assert!(
                plans.iter().all(|p| !p.contains("TEMP B-TREE")),
                "{plans:?}"
            );
            assert!(plans.iter().any(|p| p.contains("SEARCH")), "{plans:?}");
        }
    }
}
