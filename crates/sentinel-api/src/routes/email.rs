use sentinel_auth::{secret::Secret, token};
use sentinel_core::{
    InvitationId, UnixMillis,
    auth::{Permissions, Role, Scopes},
};
use sentinel_protocol::error::{ApiError, ErrorCode};
use sentinel_store::{
    Error as StoreError, auth as authz, email,
    registration::{self, Accepted, Admission, Applicant, Opens, Refusal, Terms},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    JSON, Reply, Route,
    account::{browser_session, whole_session},
    err, header_value, id, identify,
    login::account_policy,
    ok, parse, public_body_limit, store_error,
};
use crate::{State, auth, http::Request, oauth::Budget};

const MAX_BODY_BYTES: usize = 8 << 10;
/// Names `registration::MAX_INVITED_REPOS` repositories.
const MAX_INVITE_BYTES: usize = 160 << 10;
const MAX_PASSWORD_BYTES: usize = sentinel_auth::password::MAX_LEN;

pub(super) fn route(
    state: &State,
    request: &mut Request,
    method: &str,
    parts: &[&str],
) -> Option<Route> {
    Some(match (method, parts) {
        ("POST", ["api", "v1", "register"]) => register(state, request),
        ("POST", ["api", "v1", "email", "verify"]) => verify(state, request),
        ("POST", ["api", "v1", "email", "resend"]) => resend_public(state, request),
        ("POST", ["api", "v1", "me", "email"]) => set_email(state, request),
        ("POST", ["api", "v1", "me", "email", "resend"]) => resend_own(state, request),
        ("POST", ["api", "v1", "invitations", "accept"]) => accept(state, request),
        ("GET", ["api", "v1", "tenants", slug, "invitations"]) => {
            list_invitations(state, request, slug)
        }
        ("POST", ["api", "v1", "tenants", slug, "invitations"]) => invite(state, request, slug),
        ("DELETE", ["api", "v1", "tenants", slug, "invitations", invitation]) => {
            revoke_invitation(state, request, slug, invitation)
        }
        _ => return None,
    })
}

fn delivery_mode(state: &State) -> &'static str {
    let delivered =
        state.secret_key.is_some() && state.store.read(email::delivery_enabled).unwrap_or(false);
    if delivered { "email" } else { "operator" }
}

fn accepted(state: &State) -> Route {
    Ok(Reply::Json(
        202,
        json!({ "status": "accepted", "verification": delivery_mode(state) }),
        Vec::new(),
    ))
}

fn rate_limited() -> ApiError {
    err(ErrorCode::RateLimited, "too many requests; retry later")
        .with_detail("retry_after_ms", 60_000)
}

/// Cross-site forms cannot send application/json without a preflight, which this server never grants.
fn public_json(state: &State, request: &mut Request, budget: Budget) -> Result<Vec<u8>, ApiError> {
    let json_body = header_value(request, "content-type").is_some_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|t| t.trim().eq_ignore_ascii_case(JSON))
    });
    if !json_body {
        return Err(err(
            ErrorCode::InvalidRequest,
            "this route takes an application/json body",
        ));
    }
    if header_value(request, "origin").is_some_and(|origin| origin != state.oauth.origin) {
        return Err(err(
            ErrorCode::Forbidden,
            "requests from another site are refused",
        )
        .with_detail("reason", "wrong_origin"));
    }
    if !crate::oauth::admitted(state, request, budget) {
        return Err(rate_limited());
    }
    public_body_limit(request, MAX_BODY_BYTES)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterBody {
    email: String,
    password: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    invitation: Option<String>,
}

fn not_admitted(message: &'static str, reason: &'static str) -> ApiError {
    err(ErrorCode::Forbidden, message).with_detail("reason", reason)
}

fn register(state: &State, request: &mut Request) -> Route {
    let bytes = public_json(state, request, Budget::Signup)?;
    let body: RegisterBody = parse(&bytes)?;
    if body.password.is_empty() || body.password.len() > MAX_PASSWORD_BYTES {
        return Err(err(ErrorCode::InvalidRequest, "invalid password"));
    }
    let address = email::normalize(&body.email).map_err(store_error)?;
    let invitation: Option<Secret> =
        match body.invitation.as_deref() {
            None | Some("") => None,
            Some(text) => Some(token::parse(text).ok_or_else(|| {
                not_admitted("the invitation cannot be used", "invitation_unusable")
            })?),
        };
    let display_name = match body.display_name.as_deref().map(str::trim) {
        Some(name) if !name.is_empty() => name.to_owned(),
        _ => email::local_part_of(&address).to_owned(),
    };
    if display_name.chars().count() > 128 || display_name.chars().any(char::is_control) {
        return Err(err(ErrorCode::InvalidRequest, "invalid display name"));
    }
    let outcome = registration::register_with(
        &state.store,
        Applicant::Email {
            display_name: &display_name,
            email: &address,
            password: body.password.as_bytes(),
        },
        invitation.as_ref(),
        state.secret_key.clone(),
        UnixMillis::now(),
    )
    .map_err(store_error)?;
    match outcome {
        Admission::Admitted(_)
        | Admission::Pending(_)
        | Admission::Refused(Refusal::AlreadyRegistered) => accepted(state),
        Admission::Refused(Refusal::RegistrationClosed) => Err(not_admitted(
            "registration is closed",
            "registration_closed",
        )),
        Admission::Refused(Refusal::InvitationRequired) => Err(not_admitted(
            "registration needs an invitation",
            "invitation_required",
        )),
        Admission::Refused(Refusal::InvitationUnusable) => Err(not_admitted(
            "the invitation cannot be used",
            "invitation_unusable",
        )),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenBody {
    token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyBody {
    token: String,
    #[serde(default)]
    password: Option<String>,
}

fn verify(state: &State, request: &mut Request) -> Route {
    let bytes = public_json(state, request, Budget::Mail)?;
    let body: VerifyBody = parse(&bytes)?;
    if body
        .password
        .as_ref()
        .is_some_and(|p| p.len() > MAX_PASSWORD_BYTES)
    {
        return Err(err(ErrorCode::InvalidRequest, "invalid password"));
    }
    let refused = || {
        err(
            ErrorCode::InvalidRequest,
            "the link is invalid or has expired",
        )
    };
    let secret = Secret::parse(body.token.trim()).ok_or_else(refused)?;
    let claimant = email::Claimant {
        signed_in: whole_session(state, request)
            .ok()
            .map(|(_, session, _)| session.user),
        password: body.password.as_deref().map(str::as_bytes),
    };
    let now = UnixMillis::now();
    match email::confirm(&state.store, &secret, claimant, account_policy(state), now)
        .map_err(store_error)?
    {
        email::Confirmation::Verified { joined, .. } => {
            ok(json!({ "verified": true, "joined": joined.is_some() }))
        }
        email::Confirmation::Refused => Err(refused()),
        email::Confirmation::NotOwner => Err(err(
            ErrorCode::Forbidden,
            "enter the password of the account this link belongs to",
        )
        .with_detail("reason", "not_owner")),
        email::Confirmation::Locked { until } => Err(err(
            ErrorCode::RateLimited,
            "too many wrong passwords; retry later",
        )
        .with_detail("retry_after_ms", until.0.saturating_sub(now.0))),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmailBody {
    email: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResendBody {
    email: String,
    password: String,
}

fn resend_public(state: &State, request: &mut Request) -> Route {
    let bytes = public_json(state, request, Budget::Mail)?;
    let body: ResendBody = parse(&bytes)?;
    if body.password.is_empty() || body.password.len() > MAX_PASSWORD_BYTES {
        return Err(err(ErrorCode::InvalidRequest, "invalid password"));
    }
    email::resend_for_address(
        &state.store,
        state.secret_key.clone(),
        &body.email,
        body.password.as_bytes(),
        UnixMillis::now(),
    )
    .map_err(store_error)?;
    accepted(state)
}

/// Replacing a verified address needs a recent sign-in or step-up, since it changes who can sign in.
fn set_email(state: &State, request: &mut Request) -> Route {
    let (_, session, now) = whole_session(state, request)?;
    if !crate::oauth::admitted(state, request, Budget::Mail) {
        return Err(rate_limited());
    }
    let body: EmailBody = parse(&super::body_limit(request, MAX_BODY_BYTES)?)?;
    let address = email::normalize(&body.email).map_err(store_error)?;
    let user = session.user;
    let current = state
        .store
        .read(|c| email::account_email(c, user))
        .map_err(store_error)?;
    if let Some((held, true)) = &current
        && *held != address
        && !(session.signed_in_within(state.sessions, now)
            || session.stepped_up_within(state.sessions, now))
    {
        return Err(store_error(StoreError::StepUpRequired));
    }
    let key = state.secret_key.clone();
    state
        .store
        .writer()
        .write(move |tx| email::request(tx, key.as_deref(), user, &address, None, now))
        .map_err(store_error)?;
    // One answer for every address state, so nothing reveals whether another account holds it.
    accepted(state)
}

fn resend_own(state: &State, request: &mut Request) -> Route {
    let (_, session, now) = whole_session(state, request)?;
    if !crate::oauth::admitted(state, request, Budget::Mail) {
        return Err(rate_limited());
    }
    let user = session.user;
    let key = state.secret_key.clone();
    let requested = state
        .store
        .writer()
        .write(move |tx| email::resend(tx, key.as_deref(), user, now))
        .map_err(store_error)?;
    match requested {
        email::Requested::Throttled => Err(rate_limited()),
        email::Requested::Suppressed => Err(err(
            ErrorCode::Conflict,
            "no address is waiting for verification",
        )),
        _ => accepted(state),
    }
}

fn accept(state: &State, request: &mut Request) -> Route {
    let (_, session, now) = browser_session(state, request, true)?;
    if !crate::oauth::admitted(state, request, Budget::Mail) {
        return Err(rate_limited());
    }
    let body: TokenBody = parse(&super::body_limit(request, MAX_BODY_BYTES)?)?;
    let unusable = || err(ErrorCode::NotFound, "invitation not found");
    let secret = token::parse(body.token.trim()).ok_or_else(unusable)?;
    let user = session.user;
    let outcome = registration::accept_invitation(
        &state.store,
        user,
        session.tenant,
        &secret,
        state.secret_key.clone(),
        now,
    )
    .map_err(store_error)?;
    let slug = |tenant| {
        state
            .store
            .read(|c| registration::tenant_slug(c, tenant))
            .map_err(store_error)
    };
    match outcome {
        Accepted::Joined(tenant) => ok(json!({ "status": "joined", "tenant": slug(tenant)? })),
        Accepted::NotForPlatformAdmins(tenant) => Err(err(
            ErrorCode::Forbidden,
            "an invitation made on the machine does not work for a platform administrator",
        )
        .with_detail("reason", "platform_administrator")
        .with_detail("tenant", slug(tenant)?)),
        Accepted::Redeemed => ok(json!({ "status": "redeemed" })),
        Accepted::AlreadyMember => ok(json!({ "status": "already_member" })),
        Accepted::VerificationSent => Ok(Reply::Json(
            202,
            json!({ "status": "verification_sent", "verification": delivery_mode(state) }),
            Vec::new(),
        )),
        Accepted::Unusable => Err(unusable()),
    }
}

fn tenant_admin(
    state: &State,
    request: &Request,
    mutation: bool,
) -> Result<auth::Identity, ApiError> {
    let who = identify(state, request, mutation)?;
    auth::require_scope(&who, Scopes::TENANT_ADMIN)?;
    Ok(who)
}

fn parse_role(text: &str) -> Result<Role, ApiError> {
    match text {
        "reader" => Ok(Role::Reader),
        "operator" => Ok(Role::Operator),
        "admin" => Ok(Role::TenantAdmin),
        _ => Err(err(
            ErrorCode::InvalidRequest,
            "role must be reader, operator or admin",
        )),
    }
}

const fn role_name(role: Role) -> &'static str {
    match role {
        Role::Reader => "reader",
        Role::Operator => "operator",
        Role::TenantAdmin => "admin",
    }
}

/// `"all"`, or the names.
#[derive(Deserialize)]
#[serde(untagged)]
enum Opened {
    Named(Vec<String>),
    All(AllOfThem),
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum AllOfThem {
    All,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteBody {
    email: String,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    repositories: Option<Opened>,
    /// What the person may do there; to read them unless it says more.
    #[serde(default)]
    access: Option<Vec<String>>,
    #[serde(default)]
    expires_in_secs: Option<u64>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeBody {
    #[serde(default)]
    reason: Option<String>,
}

fn invite(state: &State, request: &mut Request, slug: &str) -> Route {
    let who = tenant_admin(state, request, true)?;
    let body: InviteBody = parse(&super::body_limit(request, MAX_INVITE_BYTES)?)?;
    let opens = body.repositories;
    let access = body
        .access
        .as_deref()
        .map_or(Ok(Permissions::READ), super::admin::access_of)?;
    if opens.is_none() && body.access.is_some() {
        return Err(err(
            ErrorCode::InvalidRequest,
            "access needs the repositories it is for",
        ));
    }
    let role = body.role.as_deref().map_or(Ok(Role::Reader), parse_role)?;
    let lifetime_ms = match body.expires_in_secs {
        None => registration::DEFAULT_INVITATION_MS,
        Some(secs) => i64::try_from(secs)
            .ok()
            .and_then(|s| s.checked_mul(1000))
            .filter(|ms| (1..=registration::MAX_INVITATION_MS).contains(ms))
            .ok_or_else(|| {
                err(
                    ErrorCode::InvalidRequest,
                    "expires_in_secs must be 1 second to 30 days",
                )
            })?,
    };
    let named = slug;
    let (slug, address) = (slug.to_owned(), body.email);
    let (principal, authority, reason) = (who.principal, who.authority(), body.reason);
    let key = state.secret_key.clone();
    let now = UnixMillis::now();
    let invited = state
        .store
        .writer()
        .write(move |tx| {
            let tenant = authz::member_tenant_by_slug(tx, principal, &slug)?;
            let strict = role == Role::TenantAdmin;
            authority.require_tenant_access_change(tx, tenant, strict, reason.as_deref())?;
            let invited = registration::invite_by_email(
                tx,
                authority,
                Terms {
                    tenant: Some(tenant),
                    role: Some(role),
                    identity: None,
                    lifetime_ms,
                },
                &address,
                key.as_deref(),
                now,
            )?;
            if let Some(opens) = &opens {
                let opens = match opens {
                    Opened::All(AllOfThem::All) => Opens::All,
                    Opened::Named(names) => Opens::Named(names),
                };
                registration::open_with_invitation(
                    tx,
                    authority,
                    tenant,
                    invited.invitation.id,
                    opens,
                    access,
                )?;
            }
            Ok(invited)
        })
        .map_err(|e| match e {
            StoreError::InvalidInput("organization backed by GitHub") => err(
                ErrorCode::InvalidRequest,
                "this organization's members come from GitHub; email invitations do not apply",
            ),
            // Also what a busy controller answers, so ask whether it was the organization's own limit.
            StoreError::Overloaded => match state
                .store
                .read(|c| {
                    let tenant = authz::member_tenant_by_slug(c, principal, named)?;
                    registration::next_email_invite(c, tenant, now)
                })
                .ok()
                .flatten()
            {
                Some(at) => err(
                    ErrorCode::RateLimited,
                    format!(
                        "an organization can send {} invitations an hour",
                        registration::EMAIL_INVITES_PER_HOUR
                    ),
                )
                .with_detail("reason", "invitation_limit")
                .with_detail("retry_after_ms", at.0.saturating_sub(now.0)),
                None => store_error(StoreError::Overloaded),
            },
            e => store_error(e),
        })?;
    let mut value = json!({
        "id": invited.invitation.id.to_string(),
        "role": role_name(role),
        "expires_ms": invited.invitation.expires.0,
        "delivery": if invited.queued { "email" } else { "link" },
    });
    if !invited.queued {
        value["token"] = Value::String(token::format(&invited.invitation.secret));
        value["sign_in_code"] = json!(invited.sign_in_code);
    }
    Ok(Reply::Json(201, value, Vec::new()))
}

fn list_invitations(state: &State, request: &Request, slug: &str) -> Route {
    let who = tenant_admin(state, request, false)?;
    let (slug, authority, principal) = (slug.to_owned(), who.authority(), who.principal);
    let records = state
        .store
        .read(move |c| {
            let tenant = authz::member_tenant_by_slug(c, principal, &slug)?;
            registration::invitations(c, authority, Some(tenant), 100)
        })
        .map_err(store_error)?;
    let now = UnixMillis::now();
    ok(json!({
        "invitations": records.iter().map(|r| json!({
            "id": r.id.to_string(),
            "email": r.email,
            "github_account": r.identity.as_ref()
                .filter(|(provider, _)| provider == "github").map(|(_, id)| id),
            "role": r.role.map(role_name),
            "expires_ms": r.expires.0,
            "repositories": r.opened.as_ref().map(|opened| json!({
                "all": opened.all,
                "count": opened.count,
                "names": opened.names,
                "access": super::admin::access_names(opened.permissions),
            })),
            "state": if r.redeemed { "redeemed" }
                else if r.revoked { "revoked" }
                else if r.expires <= now { "expired" }
                else { "pending" },
        })).collect::<Vec<_>>(),
    }))
}

fn revoke_invitation(state: &State, request: &mut Request, slug: &str, invitation: &str) -> Route {
    let who = tenant_admin(state, request, true)?;
    let invitation: InvitationId = id(invitation, "invitation")?;
    let bytes = super::body_limit(request, MAX_BODY_BYTES)?;
    let reason = if bytes.is_empty() {
        None
    } else {
        parse::<RevokeBody>(&bytes)?.reason
    };
    let (slug, authority, principal) = (slug.to_owned(), who.authority(), who.principal);
    let now = UnixMillis::now();
    state
        .store
        .writer()
        .write(move |tx| {
            let tenant = authz::member_tenant_by_slug(tx, principal, &slug)?;
            authority.require_tenant_access_change(tx, tenant, false, reason.as_deref())?;
            registration::revoke_tenant_invitation(tx, authority, tenant, invitation, now)
        })
        .map_err(store_error)?;
    ok(json!({ "revoked": true }))
}
