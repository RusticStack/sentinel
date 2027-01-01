//! The HTTP API: which handler answers a path, and what the handlers share.

use std::{
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use sentinel_auth::cookie;
use sentinel_core::{
    ArtifactId, AttemptId, JobId, RunId, RunState, TenantId, UnixMillis, WorkerId,
    auth::{Permissions, Principal, Scopes},
};
use sentinel_protocol::{
    error::{ApiError, ErrorCode},
    limits::{MAX_API_BODY_BYTES, page_size},
};
use sentinel_store::{
    Error as StoreError, artifacts,
    auth::{self as authz, Authority},
    dispatch, local_auth, lookup, operations, runs, status, workers,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use self::{
    evidence::attempt_evidence, failure::attempt_failure, views::decoded, waiting::wait_reason_json,
};
use crate::{
    Share, State,
    auth::{self, Identity, Refusal, Via},
    http::{BodyErr, Header, Request, Response, StatusCode},
    streams::Opening,
};

pub(crate) mod account;
pub(crate) mod admin;
mod approvals;
pub(crate) mod cleanup;
mod downloads;
mod email;
mod evidence;
mod failure;
mod history;
mod launch;
mod login;
mod logs;
mod overview;
pub(crate) mod proof;
mod run;
mod setup;
mod shorter;
mod start;
mod summaries;
pub mod updates;
mod uploads;
mod views;
mod waiting;
mod waits;
mod webhooks;
pub mod windows;
mod worker_enrollment;

pub(crate) use admin::prove;
pub(crate) use downloads::Held;
use downloads::{artifact_archive, artifact_link, object_download, redeem_link};
pub(crate) use failure::Failures;
use launch::dispatch_run;
use login::{login, logout, session_csrf};
use logs::{attempt_logs, log_search};
pub(crate) use logs::{no_log, stream_name};
pub(crate) use run::{OnGithub, run_json};
use uploads::{
    artifact_json, artifact_pin, run_artifact_attach, upload_abort, upload_begin, upload_chunk,
    upload_commit, upload_status,
};
use waits::{list_events, log_stream, run_events, run_wait};
use webhooks::{generic_intake, github_hook};

pub(crate) enum Reply {
    Json(u16, Value, Vec<Header>),
    JsonText(u16, String, Vec<Header>),
    Empty(u16, Vec<Header>),
    Stream(u16, Box<dyn Read + Send>, u64, Vec<Header>),
    Html(u16, String, Vec<Header>),
    Text(u16, &'static str, String),
    /// A shell script to save and run: an attachment, never rendered.
    Script(u16, String),
    /// Server-sent events: the connection leaves for [`crate::streams`].
    Events(Box<Opening>),
}
pub(crate) type Route = Result<Reply, ApiError>;

const JSON: &str = "application/json";

pub(crate) fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("static header")
}

/// An answer written out as it is read, without a [`Value`] in between.
fn json_text(status: u16, body: &impl Serialize, headers: Vec<Header>) -> Route {
    serde_json::to_string(body)
        .map(|text| Reply::JsonText(status, text, headers))
        .map_err(|_| err(ErrorCode::Internal, "controller fault"))
}

pub(crate) fn ok(value: Value) -> Route {
    Ok(Reply::Json(200, value, Vec::new()))
}

pub(crate) fn err(code: ErrorCode, message: impl Into<String>) -> ApiError {
    ApiError::new(code, message)
}

pub(crate) fn store_error(e: StoreError) -> ApiError {
    match e {
        StoreError::NotFound => err(ErrorCode::NotFound, "not found"),
        StoreError::Forbidden => err(ErrorCode::Forbidden, "not permitted"),
        StoreError::StepUpRequired => {
            err(ErrorCode::Forbidden, "step-up required").with_detail("step_up", true)
        }
        StoreError::Conflict | StoreError::Transition(_) => {
            err(ErrorCode::Conflict, "not allowed from the current state")
        }
        StoreError::InvalidInput(what) => err(ErrorCode::InvalidRequest, format!("invalid {what}")),
        StoreError::Unresolved => err(
            ErrorCode::InvalidRequest,
            "image digest and platform not resolved",
        ),
        StoreError::WriterUnavailable | StoreError::Overloaded => {
            err(ErrorCode::RateLimited, "controller busy; retry")
        }
        // The write may still commit; an identical unkeyed retry could apply it twice.
        StoreError::WriteAmbiguous => err(
            ErrorCode::OutcomeUnknown,
            "the write may still commit; re-read before retrying",
        )
        .with_detail("retry_with_idempotency_key", true),
        StoreError::StorageFull => err(ErrorCode::StorageFull, "storage below watermark; retry"),
        StoreError::QuotaExceeded => err(ErrorCode::QuotaExceeded, "tenant storage quota exceeded"),
        StoreError::IdempotencyMismatch => err(
            ErrorCode::IdempotencyMismatch,
            "Idempotency-Key was used with a different request",
        ),
        _ => err(ErrorCode::Internal, "controller fault"),
    }
}

pub(crate) fn handle(state: &State, request: &mut Request) {
    let started = std::time::Instant::now();
    let method = request.method().to_owned();
    let url = request.url().to_owned();
    let (full_path, query) = match url.split_once('?') {
        Some((p, q)) => (p.to_owned(), q.to_owned()),
        None => (url.clone(), String::new()),
    };
    let path = state.oauth.local_path(&full_path);
    let outcome = route(state, request, &method, path, &query);
    let reply = match outcome {
        Ok(reply) => reply,
        Err(error) => {
            let headers = challenge(state, request, path, &error);
            Reply::Json(error.http_status(), json!(error), headers)
        }
    };
    let status = match &reply {
        Reply::Json(s, ..)
        | Reply::JsonText(s, ..)
        | Reply::Empty(s, ..)
        | Reply::Stream(s, ..)
        | Reply::Html(s, ..)
        | Reply::Text(s, ..)
        | Reply::Script(s, ..) => *s,
        Reply::Events(_) => 200,
    };
    state.requests.observe(status, started.elapsed());
    match reply {
        Reply::Events(opening) => {
            let headers = [
                header("content-type", "text/event-stream"),
                header("cache-control", "no-store"),
                // nginx would otherwise collect the events before it passes them on.
                header("x-accel-buffering", "no"),
            ];
            if let Ok(connection) = request.detach(&headers) {
                state.streams.adopt(*opening, connection);
            }
        }
        Reply::Text(status, content_type, body) => {
            let response = Response::from_string(body)
                .with_status_code(StatusCode(status))
                .with_header(header("content-type", content_type))
                .with_header(header("cache-control", "no-store"));
            let _ = request.respond(response);
        }
        Reply::Script(status, body) => {
            let response = Response::from_string(body)
                .with_status_code(StatusCode(status))
                .with_header(header("content-type", "text/x-shellscript; charset=utf-8"))
                .with_header(header(
                    "content-disposition",
                    "attachment; filename=\"sentinel-worker-install.sh\"",
                ))
                .with_header(header("x-content-type-options", "nosniff"))
                .with_header(header("cache-control", "no-store"));
            let _ = request.respond(response);
        }
        Reply::Json(status, body, headers) => {
            let mut response = Response::from_string(body.to_string())
                .with_status_code(StatusCode(status))
                .with_header(header("content-type", JSON))
                .with_header(header("cache-control", "no-store"));
            for h in headers {
                response = response.with_header(h);
            }
            let _ = request.respond(response);
        }
        Reply::JsonText(status, body, headers) => {
            let mut response = Response::from_string(body)
                .with_status_code(StatusCode(status))
                .with_header(header("content-type", JSON))
                .with_header(header("cache-control", "no-store"));
            for h in headers {
                response = response.with_header(h);
            }
            let _ = request.respond(response);
        }
        Reply::Empty(status, headers) => {
            let mut response =
                Response::from_string(String::new()).with_status_code(StatusCode(status));
            for h in headers {
                response = response.with_header(h);
            }
            let _ = request.respond(response);
        }
        Reply::Html(status, body, headers) => {
            let mut response = Response::from_string(body)
                .with_status_code(StatusCode(status))
                .with_header(header("content-type", "text/html; charset=utf-8"));
            for (name, value) in crate::oauth::html::SECURITY_HEADERS {
                response = response.with_header(header(name, value));
            }
            for h in headers {
                response = response.with_header(h);
            }
            let _ = request.respond(response);
        }
        Reply::Stream(status, reader, len, headers) => {
            // A body whose type the caller named (an archive) keeps it; everything else is opaque bytes.
            let mut base = vec![header("cache-control", "no-store")];
            if !headers.iter().any(|h| h.field.equiv("content-type")) {
                base.push(header("content-type", "application/octet-stream"));
            }
            let mut response =
                Response::new(StatusCode(status), base, reader, Some(len as usize), None);
            for h in headers {
                response = response.with_header(h);
            }
            let _ = request.respond(response);
        }
    }
}

fn challenge(state: &State, request: &Request, path: &str, error: &ApiError) -> Vec<Header> {
    if path == "/mcp" {
        return match error.code {
            ErrorCode::Unauthenticated => {
                let mut value = format!(
                    "Bearer realm=\"sentinel-mcp\", resource_metadata=\"{}\"",
                    state.oauth.mcp_resource_metadata
                );
                if header_value(request, "authorization").is_some() {
                    value.push_str(", error=\"invalid_token\"");
                }
                vec![header("www-authenticate", &value)]
            }
            ErrorCode::Forbidden => error.details.as_ref()
                .and_then(|details| details.get("scope"))
                .and_then(Value::as_str)
                .map(|scope| vec![header("www-authenticate", &format!(
                    "Bearer error=\"insufficient_scope\", scope=\"{scope}\", resource_metadata=\"{}\"",
                    state.oauth.mcp_resource_metadata
                ))])
                .unwrap_or_default(),
            _ => Vec::new(),
        };
    }
    let Some(rest) = path.strip_prefix("/api/v1/") else {
        return Vec::new();
    };
    if rest.starts_with("hooks/")
        || rest.starts_with("intake/")
        || matches!(
            rest,
            "login" | "register" | "email/verify" | "email/resend" | "setup" | "setup/mail-test"
        )
    {
        return Vec::new();
    }
    match error.code {
        ErrorCode::Unauthenticated => {
            let mut value = format!(
                "Bearer realm=\"sentinel\", resource_metadata=\"{}\"",
                state.oauth.resource_metadata
            );
            if header_value(request, "authorization").is_some() {
                value.push_str(", error=\"invalid_token\"");
            }
            vec![header("www-authenticate", &value)]
        }
        ErrorCode::Forbidden => match error
            .details
            .as_ref()
            .and_then(|d| d.get("scope"))
            .and_then(Value::as_str)
        {
            Some(scope) => vec![header(
                "www-authenticate",
                &format!("Bearer error=\"insufficient_scope\", scope=\"{scope}\""),
            )],
            None => Vec::new(),
        },
        _ => Vec::new(),
    }
}

pub(crate) fn actor(who: &Identity) -> operations::Actor {
    match (who.via, who.grant) {
        (Via::OAuth, Some(grant)) => operations::Actor::OAuth(who.user, grant),
        (Via::Session, _) => operations::Actor::Session(who.user),
        _ => operations::Actor::Credential(who.user),
    }
}

pub(crate) fn header_value<'a>(request: &'a Request, name: &'static str) -> Option<&'a str> {
    request
        .headers()
        .iter()
        .find(|h| h.field.equiv(name))
        .map(|h| h.value.as_str())
}

pub(crate) fn body(request: &mut Request) -> Result<Vec<u8>, ApiError> {
    body_limit(request, MAX_API_BODY_BYTES)
}

pub(crate) fn body_limit(request: &mut Request, limit: usize) -> Result<Vec<u8>, ApiError> {
    let mut bytes = Vec::new();
    request
        .body_into(limit, &mut bytes)
        .map_err(|e| body_error(e, limit))?;
    Ok(bytes)
}

pub(crate) fn public_body_limit(request: &mut Request, limit: usize) -> Result<Vec<u8>, ApiError> {
    request.public_body(limit).map_err(|e| body_error(e, limit))
}

pub(crate) fn body_error(e: BodyErr, limit: usize) -> ApiError {
    match e {
        BodyErr::TooLarge => {
            err(ErrorCode::PayloadTooLarge, "body too large").with_detail("limit_bytes", limit)
        }
        BodyErr::Busy => err(ErrorCode::RateLimited, "busy; retry shortly"),
        BodyErr::Unreadable => err(ErrorCode::InvalidRequest, "unreadable body"),
    }
}

pub(crate) fn parse<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(bytes).map_err(|_| err(ErrorCode::InvalidRequest, "invalid JSON body"))
}

pub(crate) fn query_param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('=').or(Some((pair, ""))))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

pub(crate) fn identify(
    state: &State,
    request: &Request,
    mutation: bool,
) -> Result<Identity, ApiError> {
    if let Some(identity) = request.trusted_identity() {
        return Ok(identity);
    }
    let now = UnixMillis::now();
    auth::identify(
        &state.store,
        state.sessions,
        auth::Headers {
            authorization: header_value(request, "authorization"),
            cookie: header_value(request, "cookie"),
            csrf: header_value(request, cookie::CSRF_HEADER),
        },
        mutation,
        || crate::oauth::address_of(state, request),
        now,
    )
    .inspect(|who| {
        if who.via == auth::Via::Session {
            state
                .visits
                .note(&state.store, who.user, request.url(), now);
        }
    })
    .map_err(|refusal| match refusal {
        Refusal::Unauthenticated => err(
            ErrorCode::Unauthenticated,
            "sign in or present a credential",
        ),
        Refusal::Csrf => err(ErrorCode::Forbidden, "missing or wrong CSRF header"),
        // Never `401`: an OAuth client answers `401` by spending its refresh token.
        Refusal::Busy => err(ErrorCode::RateLimited, "controller busy; retry")
            .with_detail("retry_after_ms", 1000),
        Refusal::Fault => err(ErrorCode::Internal, "controller fault"),
    })
}

pub(crate) fn id<T: std::str::FromStr>(text: &str, what: &str) -> Result<T, ApiError> {
    text.parse().map_err(|_| {
        err(
            ErrorCode::InvalidRequest,
            format!("malformed {what} identifier"),
        )
    })
}

pub(crate) fn route(
    state: &State,
    request: &mut Request,
    method: &str,
    path: &str,
    query: &str,
) -> Route {
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if let Some(reply) = crate::oauth::route(state, request, method, &parts, query) {
        return reply;
    }
    if let Some(reply) = crate::github::route(state, request, method, &parts, query) {
        return reply;
    }
    if let Some(reply) = crate::github_app::route(state, request, method, &parts) {
        return reply;
    }
    if let Some(reply) = crate::repositories::route(state, request, method, &parts, query) {
        return reply;
    }
    if let Some(reply) = crate::first_pipeline::route(state, request, method, &parts) {
        return reply;
    }
    if let Some(reply) = account::route(state, request, method, &parts) {
        return reply;
    }
    if let Some(reply) = setup::route(state, request, method, &parts) {
        return reply;
    }
    if let Some(reply) = email::route(state, request, method, &parts) {
        return reply;
    }
    if let Some(reply) = cleanup::route(state, request, method, &parts, query) {
        return reply;
    }
    if let Some(reply) = windows::route(state, request, method, &parts) {
        return reply;
    }
    if let Some(reply) = updates::route(state, request, method, &parts) {
        return reply;
    }
    if let Some(reply) = shorter::route(state, request, method, &parts, query) {
        return reply;
    }
    if let Some(reply) = admin::route(state, request, method, &parts, query) {
        return reply;
    }
    if let Some(reply) = worker_enrollment::route(state, request, method, &parts, query) {
        return reply;
    }
    match (method, parts.as_slice()) {
        ("GET", ["metrics"]) | ("GET", ["api", "v1", "metrics"]) => {
            let who = identify(state, request, false)?;
            auth::require_scope(&who, Scopes::PLATFORM_ADMIN)?;
            let authority = who.authority();
            state
                .store
                .read(move |c| authority.require_platform(c))
                .map_err(store_error)?;
            Ok(Reply::Text(
                200,
                "text/plain; version=0.0.4; charset=utf-8",
                crate::metrics::render(state),
            ))
        }
        ("GET", ["api", "v1", "version"]) => {
            identify(state, request, false)?;
            let schema = state
                .store
                .read(sentinel_store::schema::version)
                .map_err(store_error)?;
            ok(json!({
                "version": env!("CARGO_PKG_VERSION"),
                "api": "v1",
                "schema": { "database": schema, "binary": sentinel_store::schema::LATEST },
                "worker_protocol": {
                    "min": sentinel_protocol::negotiate::SUPPORTED_MIN.0,
                    "max": sentinel_protocol::negotiate::SUPPORTED_MAX.0,
                },
            }))
        }
        ("GET", ["api", "v1", "health"]) => {
            // The process ends when it loses a thread it needs; until it has, it must not pass for healthy.
            let whole =
                !state.stop.load(Ordering::Acquire) && sentinel_core::vital::ended().is_none();
            Ok(Reply::Json(
                if whole { 200 } else { 503 },
                json!({ "ok": whole, "github_sign_in": state.github.shared_start().is_some() }),
                Vec::new(),
            ))
        }
        ("GET", ["api", "v1", "ready"]) => ready(state, request),
        ("POST", ["mcp"]) => crate::mcp::post(state, request),
        ("GET", ["mcp"]) => crate::mcp::get(state, request),
        ("DELETE", ["mcp"]) => crate::mcp::delete(state, request),
        ("POST", ["api", "v1", "hooks", "github", app]) => github_hook(state, request, app),
        ("POST", ["api", "v1", "hooks", "actions-secrets"]) => {
            crate::actions_imports::deliver(state, request)
        }
        ("POST", ["api", "v1", "intake", repo]) => generic_intake(state, request, repo),
        ("POST", ["api", "v1", "login"]) => login(state, request),
        ("POST", ["api", "v1", "logout"]) => logout(state, request),
        ("GET", ["api", "v1", "me"]) => {
            let who = identify(state, request, false)?;
            let (username, display_name, address) = state
                .store
                .read(|c| {
                    Ok((
                        local_auth::username_of(c, who.user)?,
                        local_auth::display_name_of(c, who.user)?,
                        sentinel_store::email::account_email(c, who.user)?,
                    ))
                })
                .map_err(store_error)?;
            let mut reply = json!({
                "user": who.user.to_string(),
                "username": username,
                "display_name": display_name,
                "email": address.as_ref().map(|(email, _)| email),
                "email_verified": address.as_ref().is_some_and(|(_, verified)| *verified),
                "super_admin": who.super_admin,
                "via": match who.via {
                    auth::Via::Bearer => "bearer",
                    auth::Via::Session => "session",
                    auth::Via::OAuth => "oauth",
                },
                "tenant": who.principal.tenant.map(|t| t.to_string()),
                "repo": who.principal.repo.map(|r| r.to_string()),
                "scopes": who.scopes.names().collect::<Vec<_>>(),
                "grant": who.grant.map(|g| g.to_string()),
                "expires_ms": who.expires.map(|t| t.0),
                "stepped_up": who.stepped_up,
                "mfa": admin::mfa_enrolled(state, who.user)?,
            });
            if who.scopes.contains(Scopes::RUNS_READ) {
                reply["changes"] = crate::streams::position(&state.store, who.principal)
                    .map_err(store_error)?
                    .into();
            }
            if let Some(csrf) = session_csrf(request, &who) {
                reply["csrf"] = csrf.into();
            }
            ok(reply)
        }
        ("GET", ["api", "v1", "tenants"]) => views::my_tenants(state, request),
        ("GET", ["api", "v1", "tenants", slug, "sync"]) => views::sync(state, request, slug, query),
        ("GET", ["api", "v1", "attempts", attempt, "steps"]) => {
            views::attempt_steps(state, request, attempt)
        }
        ("GET", ["api", "v1", "tenants", slug, "repos"]) => {
            let who = identify(state, request, false)?;
            auth::require_scope(&who, Scopes::RUNS_READ)?;
            let after = query_param(query, "after")
                .map(|v| id(v, "repository"))
                .transpose()?;
            let limit = page_size(query_param(query, "limit").and_then(|v| v.parse().ok()))
                .min(sentinel_store::views::MAX_PAGE as usize) as u16;
            let slug = (*slug).to_owned();
            let now = UnixMillis::now();
            let (repos, stale) = state
                .store
                .read(|c| {
                    let tenant = authz::member_tenant_by_slug(c, who.principal, &slug)?;
                    let repos = authz::list_repos(c, who.principal, tenant, after, limit)?;
                    let stale = sentinel_store::github_members::touch(
                        c,
                        tenant,
                        who.principal.user,
                        sentinel_store::github_members::OPEN_TTL_MS,
                        now,
                    )?;
                    Ok((repos, stale))
                })
                .map_err(store_error)?;
            if stale {
                // Off the request path: the refresh is filed, never written here.
                state
                    .refresh
                    .request(who.principal.user, std::time::Instant::now());
            }
            let next = (repos.len() == usize::from(limit))
                .then(|| repos.last().map(|r| r.id.to_string()))
                .flatten();
            ok(json!({
                "repos": repos.iter().map(|r| json!({ "id": r.id.to_string(), "name": r.name })).collect::<Vec<_>>(),
                "next": next,
            }))
        }
        ("GET", ["api", "v1", "tenants", slug, "repos", name, "runs"]) => {
            views::runs(state, request, slug, name, query)
        }
        ("GET", ["api", "v1", "tenants", slug, "repos", name, "durations"]) => {
            history::durations(state, request, slug, name, query)
        }
        ("GET", ["api", "v1", "tenants", slug, "repos", name, "compare"]) => {
            history::compare(state, request, slug, name, query)
        }
        ("GET", ["api", "v1", "tenants", slug, "repos", name, "flakes"]) => {
            history::flakes(state, request, slug, name, query)
        }
        (
            "GET",
            [
                "api",
                "v1",
                "tenants",
                slug,
                "repos",
                name,
                "logs",
                "search",
            ],
        ) => history::log_search(state, request, slug, name, query),
        (
            _,
            [
                "api",
                "v1",
                "tenants",
                slug,
                "secrets" | "secret-bindings",
                rest @ ..,
            ],
        ) => crate::secret_routes::route(state, request, method, slug, parts[4], rest, query),
        ("GET", ["api", "v1", "tenants", slug, "repos", name, "start"]) => {
            start::view(state, request, slug, name, query)
        }
        ("POST", ["api", "v1", "tenants", slug, "repos", name, "runs"]) => {
            dispatch_run(state, request, slug, name)
        }
        ("GET", ["api", "v1", "tenants", slug, "repos", name, "workflows"]) => {
            crate::workflows::inventory(state, request, slug, name, query)
        }
        (
            "POST",
            [
                "api",
                "v1",
                "tenants",
                slug,
                "repos",
                name,
                "workflows",
                "preview",
            ],
        ) => crate::workflows::preview(state, request, slug, name),
        (
            "POST",
            [
                "api",
                "v1",
                "tenants",
                slug,
                "repos",
                name,
                "workflows",
                "pull-request",
            ],
        ) => crate::workflows::pull_request(state, request, slug, name),
        ("GET", ["api", "v1", "runs"]) => views::feed(state, request, query),
        ("GET", ["api", "v1", "events"]) => list_events(state, request, query),
        ("GET", ["api", "v1", "runs", "histogram"]) => overview::histogram(state, request, query),
        ("GET", ["api", "v1", "repositories", "summary"]) => {
            overview::repositories(state, request, query)
        }
        ("GET", ["api", "v1", "repositories", repository]) => {
            overview::repository(state, request, repository)
        }
        ("POST", ["api", "v1", "runs", run, "rerun"]) => overview::rerun(state, request, run),
        ("GET", ["api", "v1", "workers", worker, "jobs"]) => {
            overview::worker_jobs(state, request, worker, query)
        }
        ("GET", ["api", "v1", "attempts", attempt, "logs", "outline"]) => {
            overview::log_outline(state, request, attempt, query)
        }
        ("GET", ["api", "v1", "attempts", attempt, "source"]) => {
            crate::excerpt::read(state, request, attempt)
        }
        ("GET", ["api", "v1", "runs", run, "wait"]) => run_wait(state, request, run, query),
        ("GET", ["api", "v1", "runs", run, "events"]) => run_events(state, request, run, query),
        ("GET", ["api", "v1", "runs", run, "pipeline"]) => {
            let who = identify(state, request, false)?;
            auth::require_scope(&who, Scopes::RUNS_READ)?;
            let run: RunId = id(run, "run")?;
            let spec = state
                .store
                .read(|c| {
                    let repo = lookup::run_repo(c, run)?;
                    let tenant = authz::require_repo(c, who.principal, repo, Permissions::READ)?;
                    runs::get_run_spec(c, tenant, run)
                })
                .map_err(store_error)?;
            ok(json!(sentinel_pipeline::Explanation::of(&spec.pipeline)))
        }
        ("GET", ["api", "v1", "runs", run, "sources"]) => {
            let who = identify(state, request, false)?;
            auth::require_scope(&who, Scopes::RUNS_READ)?;
            let run: RunId = id(run, "run")?;
            let (manifest, images) = state
                .store
                .read(|c| {
                    let repo = lookup::run_repo(c, run)?;
                    let tenant = authz::require_repo(c, who.principal, repo, Permissions::READ)?;
                    Ok((
                        sentinel_store::sources::manifest(c, tenant, run)?,
                        runs::images(c, tenant, run)?,
                    ))
                })
                .map_err(store_error)?;
            ok(json!({
                "run": run.to_string(),
                "images": images
                    .iter()
                    .map(|image| json!({
                        "job": image.job,
                        "service": image.service,
                        "image": image.image,
                        "digest": image.digest,
                        "platform": image.platform,
                    }))
                    .collect::<Vec<_>>(),
                "sources": manifest
                    .iter()
                    .map(|source| json!({
                        "job_index": source.job_index,
                        "checkout_index": source.checkout_index,
                        "repo": source.repo.to_string(),
                        "name": source.name,
                        "path": source.path,
                        "ref": source.ref_name,
                        "revision": source.revision,
                        "history": source.history,
                        "resolved_ms": source.resolved.0,
                    }))
                    .collect::<Vec<_>>(),
            }))
        }
        ("GET", ["api", "v1", "attempts", attempt, "logs", "search"]) => {
            log_search(state, request, attempt, query)
        }
        ("GET", ["api", "v1", "attempts", attempt, "summary"]) => {
            attempt_summary(state, request, attempt)
        }
        ("GET", ["api", "v1", "attempts", attempt, "evidence"]) => {
            attempt_evidence(state, request, attempt, query)
        }
        ("GET", ["api", "v1", "attempts", attempt, "failure"]) => {
            attempt_failure(state, request, attempt, query)
        }
        ("GET", ["api", "v1", "runs", run]) => {
            let who = identify(state, request, false)?;
            auth::require_scope(&who, Scopes::RUNS_READ)?;
            let run: RunId = id(run, "run")?;
            let known = header_value(request, "if-none-match");
            let (tag, view) = state
                .store
                .read(|c| {
                    let snapshot = c.unchecked_transaction()?;
                    let repo = lookup::run_repo(&snapshot, run)?;
                    let tenant =
                        authz::require_repo(&snapshot, who.principal, repo, Permissions::READ)?;
                    // Weak: the version covers what a job does, not a renamed account beside it.
                    let version = status::run_version(&snapshot, tenant, run)?.version;
                    let tag = format!("W/\"{version:016x}\"");
                    let unchanged = known.is_some_and(|k| k.split(',').any(|t| t.trim() == tag));
                    let view = (!unchanged)
                        .then(|| status::run(&snapshot, tenant, run))
                        .transpose()?;
                    Ok((tag, view))
                })
                .map_err(store_error)?;
            let tag = vec![header("etag", &tag)];
            Ok(match view {
                Some(view) => {
                    let logs = who.scopes.contains(Scopes::LOGS_READ);
                    json_text(200, &run_json(&view, logs), tag)?
                }
                None => Reply::Empty(304, tag),
            })
        }
        ("POST", ["api", "v1", "runs", run, "cancel"]) => {
            let who = identify(state, request, true)?;
            auth::require_scope(&who, Scopes::RUNS_WRITE)?;
            let run: RunId = id(run, "run")?;
            let tenant = authorize_run(state, who.principal, run, Permissions::RUN)?;
            let count = state
                .store
                .writer()
                .write(move |tx| {
                    let now = UnixMillis::now();
                    let count = dispatch::cancel_run(tx, tenant, run, UnixMillis::steady())?;
                    operations::record(
                        tx,
                        tenant,
                        operations::Action::CancelRun,
                        *run.as_bytes(),
                        actor(&who),
                        now,
                    )?;
                    Ok(count)
                })
                .map_err(store_error)?;
            state.controller.cancel_hint();
            ok(json!({ "run": run.to_string(), "canceled": count }))
        }
        ("POST", ["api", "v1", "jobs", job, "cancel"]) => {
            let who = identify(state, request, true)?;
            auth::require_scope(&who, Scopes::RUNS_WRITE)?;
            let job: JobId = id(job, "job")?;
            let tenant = authorize_job(state, who.principal, job, Permissions::RUN)?;
            let outcome = state
                .store
                .writer()
                .write(move |tx| {
                    let now = UnixMillis::now();
                    let outcome = dispatch::cancel(tx, tenant, job, UnixMillis::steady())?;
                    operations::record(
                        tx,
                        tenant,
                        operations::Action::CancelJob,
                        *job.as_bytes(),
                        actor(&who),
                        now,
                    )?;
                    Ok(outcome)
                })
                .map_err(store_error)?;
            state.controller.cancel_hint();
            ok(json!({ "job": job.to_string(), "outcome": format!("{outcome:?}").to_lowercase() }))
        }
        ("GET", ["api", "v1", "approvals"]) => approvals::open(state, request, query),
        ("POST", ["api", "v1", "jobs", job, "approve"]) => {
            approvals::answer(state, request, job, true)
        }
        ("POST", ["api", "v1", "jobs", job, "refuse"]) => {
            approvals::answer(state, request, job, false)
        }
        ("POST", ["api", "v1", "jobs", job, "rerun"]) => {
            let who = identify(state, request, true)?;
            auth::require_scope(&who, Scopes::RUNS_WRITE)?;
            let job: JobId = id(job, "job")?;
            let tenant = authorize_job(state, who.principal, job, Permissions::RUN)?;
            let next = state
                .store
                .writer()
                .write(move |tx| {
                    let now = UnixMillis::now();
                    let next = runs::rerun_job(tx, tenant, job, who.user, UnixMillis::steady())?;
                    operations::record(
                        tx,
                        tenant,
                        operations::Action::RerunJob,
                        *job.as_bytes(),
                        actor(&who),
                        now,
                    )?;
                    Ok(next)
                })
                .map_err(store_error)?;
            state.controller.wake();
            ok(json!({ "job": job.to_string(), "state": next.as_str() }))
        }
        ("GET", ["api", "v1", "runs", run, "summaries"]) => {
            summaries::of_run(state, request, run, query)
        }
        ("GET", ["api", "v1", "runs", run, "artifacts"]) => {
            let who = identify(state, request, false)?;
            auth::require_scope(&who, Scopes::ARTIFACTS_READ)?;
            let run: RunId = id(run, "run")?;
            let (slug, rows) = state
                .store
                .read(|c| {
                    let repo = lookup::run_repo(c, run)?;
                    let (tenant, slug) =
                        authz::require_repo_slug(c, who.principal, repo, Permissions::READ)?;
                    Ok((slug, artifacts::for_run(c, tenant, run)?))
                })
                .map_err(store_error)?;
            ok(json!({
                "tenant": slug,
                "artifacts": rows.iter().map(artifact_json).collect::<Vec<_>>()
            }))
        }
        ("GET", ["api", "v1", "runs", run, "artifacts", art]) => {
            let who = identify(state, request, false)?;
            auth::require_scope(&who, Scopes::ARTIFACTS_READ)?;
            let (run, art): (RunId, ArtifactId) = (id(run, "run")?, id(art, "artifact")?);
            let (slug, row, manifest) = state
                .store
                .read(|c| {
                    let repo = lookup::run_repo(c, run)?;
                    let (tenant, slug) =
                        authz::require_repo_slug(c, who.principal, repo, Permissions::READ)?;
                    let row = artifacts::get(c, tenant, run, art)?;
                    let manifest = match row.manifest_version {
                        Some(version) => Some(state.objects.manifest(
                            c,
                            tenant,
                            sentinel_store::objects::Kind::Artifact,
                            &row.manifest(),
                            Some(version),
                        )?),
                        None => None,
                    };
                    Ok((slug, row, manifest))
                })
                .map_err(store_error)?;
            let mut body = artifact_json(&row);
            body["tenant"] = Value::String(slug);
            if let Some(manifest) = manifest {
                body["manifest"] = json!({
                    "version": manifest.version,
                    "digest": manifest.digest.to_string(),
                    "payload_len": manifest.payload_len,
                    "entries": manifest.entries.iter().map(|e| json!({
                        "path": e.path,
                        "digest": e.digest.to_string(),
                        "len": e.len,
                        "mode": e.mode,
                        "preview": crate::preview::label(&e.path, e.len),
                    })).collect::<Vec<_>>(),
                });
            }
            ok(body)
        }
        ("POST", ["api", "v1", "runs", run, "artifacts"]) => {
            run_artifact_attach(state, request, run)
        }
        ("GET", ["api", "v1", "runs", run, "artifacts", art, "archive"]) => {
            artifact_archive(state, request, run, art, query)
        }
        ("GET", ["api", "v1", "runs", run, "artifacts", art, "preview"]) => {
            crate::preview::entry(state, request, run, art, query)
        }
        ("POST", ["api", "v1", "runs", run, "artifacts", art, "link"]) => {
            artifact_link(state, request, run, art)
        }
        ("GET", ["dl", token]) => redeem_link(state, token),
        ("PUT" | "DELETE", ["api", "v1", "runs", run, "artifacts", art, "pin"]) => {
            artifact_pin(state, request, run, art, method == "PUT")
        }
        ("GET", ["api", "v1", "attempts", attempt, "logs"]) => {
            attempt_logs(state, request, attempt, query)
        }
        ("GET", ["api", "v1", "attempts", attempt, "logs", "stream"]) => {
            log_stream(state, request, attempt, query)
        }
        ("GET", ["api", "v1", "workers"]) => views::workers_view(state, request, query),
        ("GET", ["api", "v1", "queue"]) => {
            let who = identify(state, request, false)?;
            auth::require_scope(&who, Scopes::RUNS_READ)?;
            let slug = query_param(query, "tenant")
                .ok_or_else(|| err(ErrorCode::InvalidRequest, "tenant query parameter required"))?
                .to_owned();
            let limit = page_size(query_param(query, "limit").and_then(|v| v.parse().ok()));
            let connected = state.controller.connected();
            let (platform, page) = state
                .store
                .read(|c| {
                    let tenant = authz::member_tenant_by_slug(c, who.principal, &slug)?;
                    authz::require_tenant_member(c, who.principal, tenant, false)?;
                    Ok((
                        sentinel_store::auth::is_platform_admin(c, who.principal)?,
                        dispatch::list_queue(c, who.principal, tenant, &connected, limit)?,
                    ))
                })
                .map_err(store_error)?;
            let logs = who.scopes.contains(Scopes::LOGS_READ);
            // The disk is everybody's, so its state would tell a member of the others.
            let storage = state
                .objects
                .admission()
                .filter(|a| platform && !a.is_open())
                .map(|_| "disk_below_watermark");
            ok(json!({
                "jobs": page.jobs.iter().map(|row| {
                    let mut job = queued_json(row, logs);
                    if let Some(detail) = storage
                        && matches!(row.reason, dispatch::WaitReason::Ready | dispatch::WaitReason::Capacity)
                    {
                        job["reason"] = json!({
                            "code": "storage",
                            "detail": detail,
                            "text": "the controller is short of disk space",
                        });
                    }
                    job
                }).collect::<Vec<_>>(),
                "total": page.total,
                "truncated": page.total > page.jobs.len(),
                "placement_paused": storage,
            }))
        }
        ("POST", ["api", "v1", "workers", worker, "drain"]) => {
            worker_drain(state, request, worker, true)
        }
        ("POST", ["api", "v1", "workers", worker, "undrain"]) => {
            worker_drain(state, request, worker, false)
        }
        ("POST", ["api", "v1", "tenants", slug, "uploads"]) => upload_begin(state, request, slug),
        ("GET", ["api", "v1", "uploads", upload]) => upload_status(state, request, upload),
        ("PUT", ["api", "v1", "uploads", upload]) => upload_chunk(state, request, upload, query),
        ("POST", ["api", "v1", "uploads", upload, "commit"]) => {
            upload_commit(state, request, upload)
        }
        ("DELETE", ["api", "v1", "uploads", upload]) => upload_abort(state, request, upload),
        ("GET", ["api", "v1", "tenants", slug, "objects", digest]) => {
            object_download(state, request, slug, digest)
        }
        _ => Err(err(ErrorCode::NotFound, "no such route")),
    }
}

fn authorize_run(
    state: &State,
    principal: Principal,
    run: RunId,
    required: Permissions,
) -> Result<TenantId, ApiError> {
    state
        .store
        .read(|c| {
            let repo = lookup::run_repo(c, run)?;
            authz::require_repo(c, principal, repo, required)
        })
        .map_err(store_error)
}

fn authorize_job(
    state: &State,
    principal: Principal,
    job: JobId,
    required: Permissions,
) -> Result<TenantId, ApiError> {
    state
        .store
        .read(|c| {
            let run = lookup::job_run(c, job)?;
            let repo = lookup::run_repo(c, run)?;
            authz::require_repo(c, principal, repo, required)
        })
        .map_err(store_error)
}

fn run_state(state: RunState) -> &'static str {
    match state {
        RunState::Pending => "pending",
        RunState::Active => "active",
        RunState::Terminal(outcome) => outcome.as_str(),
    }
}

fn parse_run_state(name: &str) -> Option<RunState> {
    use sentinel_core::Outcome as O;
    [RunState::Pending, RunState::Active]
        .into_iter()
        .chain(
            [
                O::Passed,
                O::Skipped,
                O::AllowedFailure,
                O::Canceled,
                O::TimedOut,
                O::Failed,
                O::InfraFailed,
            ]
            .map(RunState::Terminal),
        )
        .find(|state| run_state(*state) == name)
}

fn worker_drain(state: &State, request: &mut Request, worker: &str, drain: bool) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::PLATFORM_ADMIN)?;
    let worker: WorkerId = id(worker, "worker")?;
    let authority = Authority::credential(who.principal);
    state
        .store
        .read(move |c| authority.require_platform(c))
        .map_err(store_error)?;
    let now = UnixMillis::now();
    state
        .store
        .writer()
        .write(move |tx| {
            if drain {
                workers::drain(tx, authority, worker, now)
            } else {
                workers::undrain(tx, authority, worker)
            }
        })
        .map_err(store_error)?;
    state.controller.wake();
    ok(json!({ "worker": worker.to_string(), "draining": drain }))
}

fn transport_json(t: &sentinel_link::session::TransportStats) -> Value {
    let mut out = json!({
        "reconnects": t.reconnects,
        "bytes_in": t.bytes_in,
        "bytes_out": t.bytes_out,
    });
    if let Some(rtt) = t.rtt_ns {
        out["rtt_ns"] = json!(rtt);
    }
    out
}

/// `logs`: whether the reader may see what a log says, which the reason of a fault may quote.
fn queued_json(row: &dispatch::QueuedJob, logs: bool) -> Value {
    let mut out = json!({
        "job": row.job.to_string(),
        "name": row.name,
        "run": row.run.to_string(),
        "repo": row.repo.to_string(),
        "age_ms": row.age_ms,
        "reason": wait_reason_json(&row.reason),
    });
    if let Some(fault) = &row.fault {
        let failure = fault.failure.as_deref().filter(|_| logs);
        out["fault"] = json!({
            "failure_class": fault.class.map(|class| class.as_str()),
            "failure": failure.and_then(|body| serde_json::from_str::<Value>(body).ok()),
        });
    }
    out
}

pub(crate) struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

pub(crate) fn take_slot(counter: &Arc<AtomicUsize>, cap: usize) -> Option<Slot> {
    counter
        .try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
            (held < cap).then_some(held + 1)
        })
        .ok()?;
    Some(Slot(Arc::clone(counter)))
}

pub(crate) fn slot(state: &State, tenant: TenantId) -> Result<Share, ApiError> {
    state
        .transfers
        .take(tenant)
        .ok_or_else(|| err(ErrorCode::RateLimited, "transfer slots exhausted; retry"))
}

fn ready(state: &State, request: &Request) -> Route {
    let stopping = state.stop.load(Ordering::Acquire);
    let reads = state
        .store
        .read(|c| {
            Ok(c.prepare_cached("SELECT 1")?
                .query_row([], |r| r.get::<_, i64>(0))?)
        })
        .is_ok();
    let commits = !stopping && state.store.writer().write(|_| Ok(())).is_ok();
    // Whether any worker is connected or the disk is full depends on every organization, so only a platform administrator
    // is told.
    let platform = identify(state, request, false).is_ok_and(|who| {
        state
            .store
            .read(|c| sentinel_store::auth::is_platform_admin(c, who.principal))
            .unwrap_or(false)
    });
    let mut degraded: Vec<&str> = Vec::new();
    if let Some(a) = state.objects.admission()
        && !a.is_open()
    {
        degraded.push("disk_below_watermark");
    }
    if let Some(backups) = state.objects.backups() {
        let status = backups.status();
        if !status["schedule"]["last_failure"].is_null() {
            degraded.push("backup_failing");
        }
        if crate::metrics::backup_objects_lost(&status).is_some_and(|lost| lost > 0) {
            degraded.push("backup_incomplete");
        }
    }
    if state.controller.connected().is_empty() {
        degraded.push("no_workers_connected");
    }
    let ended = sentinel_core::vital::ended();
    let ready = !stopping && reads && commits && ended.is_none();
    let mut answer = json!({
        "ready": ready,
        "checks": {
            "stopping": stopping,
            "store_reads": reads,
            "store_commits": commits,
            "ended_thread": ended,
        },
    });
    if platform {
        answer["degraded"] = json!(degraded);
    }
    Ok(Reply::Json(
        if ready { 200 } else { 503 },
        answer,
        Vec::new(),
    ))
}

fn attempt_summary(state: &State, request: &Request, attempt: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::CACHE_READ)?;
    let attempt: AttemptId = id(attempt, "attempt")?;
    let bytes = state
        .store
        .read(|c| {
            let job = lookup::attempt_job(c, attempt)?;
            let run = lookup::job_run(c, job)?;
            let repo = lookup::run_repo(c, run)?;
            let tenant = authz::require_repo(c, who.principal, repo, Permissions::READ)?;
            dispatch::attempt_summary(c, tenant, attempt)
        })
        .map_err(store_error)?;
    let Some(bytes) = bytes else {
        return ok(json!({ "attempt": attempt.to_string(), "present": false }));
    };
    let summary = sentinel_protocol::summary::AttemptSummary::decode(&bytes)
        .map_err(|_| err(ErrorCode::Internal, "stored summary unreadable"))?;
    ok(json!({
        "attempt": attempt.to_string(),
        "present": true,
        "image_present": summary.image_present,
        "caches": summary.caches,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_write_that_may_commit_is_reported_as_outcome_unknown() {
        for refused in [StoreError::WriterUnavailable, StoreError::Overloaded] {
            let e = store_error(refused);
            assert_eq!(
                (e.code, e.http_status(), e.retryable),
                (ErrorCode::RateLimited, 429, true)
            );
        }
        let e = store_error(StoreError::WriteAmbiguous);
        assert_eq!(
            (e.code, e.http_status(), e.retryable),
            (ErrorCode::OutcomeUnknown, 503, false)
        );
        assert_eq!(
            e.details
                .as_ref()
                .and_then(|d| d.get("retry_with_idempotency_key")),
            Some(&Value::Bool(true))
        );
    }

    #[test]
    fn transport_telemetry_leaves_unmeasured_fields_out() {
        use sentinel_link::session::TransportStats;
        let bare = transport_json(&TransportStats::default());
        assert!(bare.get("rtt_ns").is_none());
        let measured = transport_json(&TransportStats {
            rtt_ns: Some(12_000_000),
            reconnects: 2,
            bytes_out: 10,
            bytes_in: 20,
        });
        assert_eq!(measured["rtt_ns"], 12_000_000);
        assert_eq!(
            (
                measured["reconnects"].as_u64(),
                measured["bytes_in"].as_u64()
            ),
            (Some(2), Some(20))
        );
    }
}
