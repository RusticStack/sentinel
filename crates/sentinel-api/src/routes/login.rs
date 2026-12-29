//! Signing in with a password, the session that follows, and signing out.

use sentinel_auth::cookie;
use sentinel_core::UnixMillis;
use sentinel_protocol::error::ErrorCode;
use sentinel_store::local_auth;
use serde::Deserialize;
use serde_json::json;

use super::{
    JSON, Reply, Route, err, header, header_value, identify, parse, public_body_limit, store_error,
};
use crate::{State, auth, browser, http::Request};

const MAX_LOGIN_BODY_BYTES: usize = 16 << 10;

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

/// The account-wide lock sits above the per-client one, so one client alone cannot lock an account out.
pub(super) fn account_policy(state: &State) -> local_auth::Policy {
    local_auth::Policy {
        max_failures: state
            .sessions
            .max_failures
            .saturating_mul(crate::login_guard::ACCOUNT_LOCK_FACTOR),
        ..state.sessions
    }
}

pub(super) fn login(state: &State, request: &mut Request) -> Route {
    // Login CSRF: a cross-site form cannot send application/json without a CORS preflight.
    let json_body = header_value(request, "content-type").is_some_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|t| t.trim().eq_ignore_ascii_case(JSON))
    });
    if !json_body {
        return Err(err(
            ErrorCode::InvalidRequest,
            "sign-in takes an application/json body",
        ));
    }
    if header_value(request, "origin").is_some_and(|origin| origin != state.oauth.origin) {
        return Err(err(
            ErrorCode::Forbidden,
            "sign-in from another site is refused",
        ));
    }
    if !crate::oauth::admitted(state, request, crate::oauth::Budget::Login) {
        return Err(err(
            ErrorCode::RateLimited,
            "too many sign-in attempts; retry shortly",
        )
        .with_detail("retry_after_ms", 2000));
    }
    let bytes = public_body_limit(request, MAX_LOGIN_BODY_BYTES)?;
    let creds: LoginBody = parse(&bytes)?;
    let identifier = if creds.username.contains('@') {
        sentinel_store::email::normalize(&creds.username).unwrap_or_else(|_| creds.username.clone())
    } else {
        creds.username.clone()
    };
    let creds = LoginBody {
        username: identifier,
        ..creds
    };
    let client = crate::oauth::client_of(state, request);
    let now = std::time::Instant::now();
    if !state.logins.allowed(client, &creds.username, now) {
        return Err(err(ErrorCode::Unauthenticated, "sign-in refused"));
    }
    let outcome = local_auth::login_from(
        &state.store,
        &creds.username,
        creds.password.as_bytes(),
        browser::client(state, request),
        account_policy(state),
        UnixMillis::now(),
    )
    .map_err(store_error)?;
    match outcome {
        local_auth::Login::Accepted(issued) => {
            state.logins.succeeded(client, &creds.username);
            crate::oauth::login_succeeded(state, request);
            let mut csrf = String::new();
            issued.csrf.expose(&mut csrf);
            let set_cookie =
                cookie::issue(cookie::SESSION_COOKIE, &issued.session, issued.max_age_secs);
            Ok(Reply::Json(
                200,
                json!({ "user": issued.user.to_string(), "csrf": csrf }),
                vec![header("set-cookie", &set_cookie)],
            ))
        }
        local_auth::Login::Rejected | local_auth::Login::Locked { .. } => {
            state.logins.failed(
                client,
                &creds.username,
                state.sessions.max_failures,
                std::time::Duration::from_millis(state.sessions.lockout_ms.max(0) as u64),
                now,
            );
            Err(err(ErrorCode::Unauthenticated, "sign-in refused"))
        }
    }
}

/// The CSRF secret of the browser session that asked, so a page can act whichever page signed in.
/// Absent for a session issued before the secret was derived from it.
pub(super) fn session_csrf(request: &Request, who: &auth::Identity) -> Option<String> {
    let expected = who.csrf?;
    let session = cookie::read(cookie::SESSION_COOKIE, header_value(request, "cookie")?)?;
    let csrf = session.csrf();
    if !sentinel_auth::secret::digest_eq(&csrf.digest(), &expected) {
        return None;
    }
    let mut text = String::new();
    csrf.expose(&mut text);
    Some(text)
}

pub(super) fn logout(state: &State, request: &mut Request) -> Route {
    let who = identify(state, request, true)?;
    if who.via != auth::Via::Session {
        return Err(err(
            ErrorCode::InvalidRequest,
            "logout applies to a session",
        ));
    }
    if let Some(secret) =
        header_value(request, "cookie").and_then(|h| cookie::read(cookie::SESSION_COOKIE, h))
    {
        // The session row must go before the client is told it logged out.
        local_auth::logout(&state.store, &secret, UnixMillis::now()).map_err(store_error)?;
    }
    Ok(Reply::Json(
        200,
        json!({ "ok": true }),
        vec![header("set-cookie", &cookie::clear(cookie::SESSION_COOKIE))],
    ))
}
