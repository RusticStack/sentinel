use sentinel_auth::{
    cookie,
    password::MAX_LEN as MAX_PASSWORD_BYTES,
    secret::{Secret, wipe_string},
};
use sentinel_core::{TenantId, UnixMillis, auth::Role, auth::Scopes};
use sentinel_mail::{Failure, Mail};
use sentinel_protocol::error::{ApiError, ErrorCode};
use sentinel_store::{
    Error as StoreError, email,
    local_auth::Client,
    registration::{Registration, TenantCreation},
    setup::{self, Setup},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    JSON, Reply, Route, account::browser_session, err, header, header_value, identify, ok, parse,
    public_body_limit, store_error,
};
use crate::{State, auth, http::Request, oauth::Budget};

const MAX_BODY_BYTES: usize = 8 << 10;

/// One answer for every token refusal, so it never says which case applied.
fn token_refused() -> ApiError {
    err(ErrorCode::Forbidden, "setup token refused").with_detail("reason", "setup_token")
}

pub(super) fn route(
    state: &State,
    request: &mut Request,
    method: &str,
    parts: &[&str],
) -> Option<Route> {
    Some(match (method, parts) {
        ("GET", ["api", "v1", "setup"]) => status(state, request),
        ("POST", ["api", "v1", "setup"]) => complete(state, request),
        ("POST", ["api", "v1", "setup", "mail-test"]) => mail_test(state, request),
        ("POST", ["api", "v1", "orgs"]) => create_organization(state, request),
        ("GET", ["api", "v1", "tenants", slug, "settings"]) => settings(state, request, slug),
        _ => return None,
    })
}

fn setup_error(error: StoreError) -> ApiError {
    match error {
        StoreError::Forbidden => token_refused(),
        StoreError::NotFound => err(ErrorCode::NotFound, "setup is not available"),
        StoreError::Conflict => err(ErrorCode::Conflict, "that address or name is already taken"),
        other => store_error(other),
    }
}

/// How long a store read that found setup open stands. `admin bootstrap` runs in another process and
/// cannot tell this one, so an answer may lag a closure by this long; the wizard closing it in this
/// process takes effect at once.
const OPEN_TTL_MS: u64 = 1_000;

/// A monotonic millisecond clock for the status cache: no allocation, no wall-clock jumps.
fn now_ms() -> u64 {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    u64::try_from(
        EPOCH
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

/// Whether setup is open. Once closed it stays closed, so that answer is one atomic load and spends no
/// budget; an open one is admitted per client and answered from a one-second cache before the store.
fn status(state: &State, request: &Request) -> Route {
    use std::sync::atomic::Ordering;
    let body = |open: bool| {
        Ok(Reply::Json(
            200,
            json!({ "open": open, "mail_configured": open && state.mail.is_some() }),
            vec![header("cache-control", "no-store")],
        ))
    };
    if state.setup_closed.load(Ordering::Acquire) {
        return body(false);
    }
    if !crate::oauth::admitted(state, request, Budget::SetupStatus) {
        return Err(
            err(ErrorCode::RateLimited, "too many requests; retry later")
                .with_detail("retry_after_ms", 2_000),
        );
    }
    let now = now_ms();
    if now < state.setup_open_until.load(Ordering::Acquire) {
        return body(true);
    }
    let open = state.store.read(setup::is_open).map_err(store_error)?;
    if open {
        state
            .setup_open_until
            .store(now.saturating_add(OPEN_TTL_MS), Ordering::Release);
    } else {
        state.setup_closed.store(true, Ordering::Release);
    }
    body(open)
}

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
        return Err(
            err(ErrorCode::RateLimited, "too many requests; retry later")
                .with_detail("retry_after_ms", 10_000),
        );
    }
    public_body_limit(request, MAX_BODY_BYTES)
}

/// A malformed token is refused before the store, so only well-formed guesses count against the lock.
fn token_of(text: &str) -> Result<Secret, ApiError> {
    Secret::parse(text.trim()).ok_or_else(token_refused)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupBody {
    token: String,
    email: String,
    password: String,
    #[serde(default)]
    display_name: Option<String>,
    registration: String,
    #[serde(default)]
    tenant_creation: Option<String>,
    instance_name: String,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    personal_namespace: Option<String>,
    #[serde(default)]
    organization: Option<String>,
}

fn registration_of(text: &str) -> Result<Registration, ApiError> {
    match text {
        "closed" => Ok(Registration::Closed),
        "invite-only" => Ok(Registration::InviteOnly),
        "approval-required" => Ok(Registration::ApprovalRequired),
        _ => Err(err(ErrorCode::InvalidRequest, "invalid registration")),
    }
}

fn tenant_creation_of(text: Option<&str>) -> Result<TenantCreation, ApiError> {
    match text {
        None | Some("super-admin-only") => Ok(TenantCreation::SuperAdminOnly),
        Some("approved-users") => Ok(TenantCreation::ApprovedUsers),
        Some(_) => Err(err(ErrorCode::InvalidRequest, "invalid tenant_creation")),
    }
}

fn complete(state: &State, request: &mut Request) -> Route {
    let bytes = public_json(state, request, Budget::Setup)?;
    let mut body: SetupBody = parse(&bytes)?;
    let outcome = complete_with(state, &body, crate::browser::client(state, request));
    wipe_string(&mut body.password);
    outcome
}

fn complete_with(state: &State, body: &SetupBody, client: Client) -> Route {
    if body.password.is_empty() || body.password.len() > MAX_PASSWORD_BYTES {
        return Err(err(ErrorCode::InvalidRequest, "invalid password"));
    }
    let token = token_of(&body.token)?;
    let registration = registration_of(&body.registration)?;
    let tenant_creation = tenant_creation_of(body.tenant_creation.as_deref())?;
    let address = email::normalize(&body.email).map_err(store_error)?;
    let display_name = match body.display_name.as_deref().map(str::trim) {
        Some(name) if !name.is_empty() => name.to_owned(),
        _ => email::local_part_of(&address).to_owned(),
    };
    let completed = setup::complete(
        &state.store,
        &Setup {
            token: &token,
            email: &address,
            display_name: &display_name,
            password: body.password.as_bytes(),
            registration,
            tenant_creation,
            instance_name: &body.instance_name,
            base_url: body.base_url.as_deref(),
            personal_namespace: body.personal_namespace.as_deref(),
            organization: body.organization.as_deref(),
            client,
        },
        state.sessions,
        UnixMillis::now(),
    )
    .map_err(setup_error)?;
    state
        .setup_closed
        .store(true, std::sync::atomic::Ordering::Release);
    let issued = completed.issued;
    let mut csrf = String::new();
    issued.csrf.expose(&mut csrf);
    let set_cookie = cookie::issue(cookie::SESSION_COOKIE, &issued.session, issued.max_age_secs);
    Ok(Reply::Json(
        201,
        json!({
            "user": issued.user.to_string(),
            "csrf": csrf,
            "organization": body.organization.as_ref().filter(|_| completed.organization.is_some()),
            "personal_namespace": body.personal_namespace.as_ref().filter(|_| completed.personal.is_some()),
            "mfa_enrollment": "available",
        }),
        vec![
            header("set-cookie", &set_cookie),
            header("cache-control", "no-store"),
        ],
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MailTestBody {
    token: String,
    to: String,
}

const MAX_REASON_CHARS: usize = 200;

/// The reason is the client's own short text, never the key, the address or a message body.
fn mail_test(state: &State, request: &mut Request) -> Route {
    let bytes = public_json(state, request, Budget::Setup)?;
    let body: MailTestBody = parse(&bytes)?;
    let token = token_of(&body.token)?;
    setup::verify(&state.store, &token, UnixMillis::now()).map_err(setup_error)?;
    let not_sent = |failure: &str, reason: String| {
        ok(json!({ "sent": false, "failure": failure, "reason": reason }))
    };
    let Some(resend) = state.mail.as_ref() else {
        return not_sent(
            "not_configured",
            "email delivery is not configured: set [mail] api_key_file and from in the controller's configuration, then restart".into(),
        );
    };
    let Some(_slot) = state.setup_mail.take() else {
        return Err(err(ErrorCode::RateLimited, "busy; retry shortly"));
    };
    let to = match email::normalize(&body.to) {
        Ok(to) => to,
        Err(_) => return not_sent("invalid_settings", "to must be a plain address".into()),
    };
    let sent = resend.deliver(&Mail {
        id: sentinel_core::MailId::new(),
        to: &to,
        subject: "Sentinel setup: test message",
        body: "This is a test message from your Sentinel setup. If you can read it, \
               email delivery works.\r\n",
        now: UnixMillis::now(),
    });
    match sent {
        Ok(()) => ok(json!({ "sent": true })),
        Err(Failure::Transient { why, .. }) => not_sent("transient", brief(&why)),
        Err(Failure::Permanent(reason) | Failure::Service(reason)) => {
            not_sent("permanent", brief(&reason))
        }
    }
}

fn brief(reason: &str) -> String {
    reason
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_REASON_CHARS)
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OrgBody {
    slug: String,
}

fn create_organization(state: &State, request: &mut Request) -> Route {
    if !crate::oauth::admitted(state, request, Budget::Organization) {
        return Err(
            err(ErrorCode::RateLimited, "too many requests; retry later")
                .with_detail("retry_after_ms", 10_000),
        );
    }
    let (_, session, now) = browser_session(state, request, true)?;
    let bytes = super::body_limit(request, 1 << 10)?;
    let body: OrgBody = parse(&bytes)?;
    let principal = session.principal();
    let tenant = TenantId::new();
    let slug = body.slug.clone();
    state
        .store
        .writer()
        .write(move |tx| {
            sentinel_store::organizations::create_self_service(tx, principal, tenant, &slug, now)
        })
        .map_err(|error| match error {
            StoreError::QuotaExceeded => err(
                ErrorCode::QuotaExceeded,
                "organization limit reached; retry later or ask an administrator",
            ),
            StoreError::Conflict => err(ErrorCode::Conflict, "that name is taken"),
            StoreError::Forbidden => err(
                ErrorCode::Forbidden,
                "creating organizations is not enabled for this account",
            ),
            other => store_error(other),
        })?;
    Ok(Reply::Json(
        201,
        json!({ "slug": body.slug, "role": "admin" }),
        Vec::new(),
    ))
}

fn settings(state: &State, request: &mut Request, slug: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    let principal = who.principal;
    let found = state
        .store
        .read(|c| sentinel_store::organizations::settings(c, principal, slug))
        .map_err(store_error)?;
    let administers = found.role == Some(Role::TenantAdmin) || who.super_admin;
    let github = found.github_backed || found.installation_bound;
    let mut value = json!({
        "slug": found.slug,
        "kind": if found.personal { "personal" } else { "organization" },
        "membership": if found.github_backed { "github" } else { "app" },
        "github_installation": found.installation_bound,
        "role": found.role.map(|role| match role {
            Role::Reader => "reader",
            Role::Operator => "operator",
            Role::TenantAdmin => "admin",
        }),
        "created_ms": found.created_ms,
    });
    if found.github_backed
        && let Value::Object(map) = &mut value
    {
        let now = UnixMillis::now().0;
        map.insert(
            "github_sync".into(),
            json!({
                "confirmed_ms": found.github_confirmed_ms,
                "check_due": found.github_check_next_ms.is_some_and(|next| next <= now),
                "unanswered": found.github_check_failures.unwrap_or(0),
            }),
        );
    }
    if administers && let Value::Object(map) = &mut value {
        let rules =
            sentinel_store::auto_join::parse(&state.store.settings().auto_join.join(",")).rules;
        let domains: Vec<&str> = rules
            .iter()
            .filter(|rule| rule.slug == found.slug)
            .map(|rule| rule.domain.as_str())
            .collect();
        map.insert(
            "auto_join".into(),
            json!({
                "applies": !found.personal && !github && !domains.is_empty(),
                "domains": domains,
            }),
        );
    }
    ok(value)
}
