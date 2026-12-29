use std::{
    io::{Read, Seek, SeekFrom},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use crate::http::{BodyErr, Header, Request, Response, StatusCode};
use crate::streams::{Lists, LogTail, Opening, Subject};
use sentinel_auth::cookie;
use sentinel_core::{
    ArtifactId, AttemptId, JobId, RepoId, RunId, RunState, TenantId, UnixMillis, UploadId, UserId,
    WorkerId,
    auth::{Permissions, Principal, Scopes},
};
use sentinel_intake::ingest;
use sentinel_pipeline::{PinnedSource, RunSpec};
use sentinel_protocol::{
    cursor::{Cursor, Seq, StreamKind},
    error::{ApiError, ErrorCode},
    idempotency::{Fingerprint, IdempotencyKey},
    intake::{MAX_HOOK_BODY_BYTES, MAX_WEBHOOK_BODY_BYTES},
    limits::{MAX_API_BODY_BYTES, page_size},
};
use sentinel_store::{
    Error as StoreError, artifacts, auth as authz,
    auth::Authority,
    checks, dispatch, idempotency, local_auth, logs, lookup,
    objects::{Digest, Touch},
    operations, provenance, runs, status, workers,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    LOG_WAIT, MAX_UPLOAD_CHUNK, Share, State,
    archive::{Archive, Format},
    auth::{self, Identity, Refusal, Via},
    browser, download_link,
};

pub(crate) mod account;
pub(crate) mod admin;
mod approvals;
mod email;
mod evidence;
mod failure;
mod history;
mod overview;
mod run;
mod setup;
mod start;
mod summaries;
mod views;
mod waiting;
mod worker_enrollment;

pub(crate) use admin::prove;
use evidence::attempt_evidence;
pub(crate) use failure::Failures;
use failure::attempt_failure;
pub(crate) use run::run_json;
use views::decoded;
use waiting::wait_reason_json;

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

const MAX_LOGIN_BODY_BYTES: usize = 16 << 10;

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

fn actor(who: &Identity) -> operations::Actor {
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

fn intake_error(error: ingest::Error) -> ApiError {
    match error {
        ingest::Error::Unauthenticated => err(ErrorCode::Unauthenticated, "invalid credential"),
        ingest::Error::InvalidRequest(what) => {
            err(ErrorCode::InvalidRequest, format!("invalid {what}"))
        }
        ingest::Error::NotFound => err(ErrorCode::NotFound, "not found"),
        ingest::Error::Forbidden(what) => err(ErrorCode::Forbidden, format!("forbidden: {what}")),
        ingest::Error::Conflict => err(
            ErrorCode::Conflict,
            "delivery identity reused with different content",
        ),
        ingest::Error::RateLimited => err(ErrorCode::RateLimited, "intake queue full; retry"),
        ingest::Error::Internal => err(ErrorCode::Internal, "controller fault"),
    }
}

fn bounded_header(request: &Request, name: &'static str, max: usize) -> Option<String> {
    header_value(request, name)
        .filter(|value| value.len() <= max)
        .map(str::to_owned)
}

fn authorization_value(header: &str) -> Option<&str> {
    let (scheme, value) = header.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| value.trim_start())
}

fn wake_intake(state: &State, duplicate: bool) {
    if !duplicate && let Some(waker) = &state.intake {
        waker.wake();
    }
}

/// A delivery to one App's own address: only that App's secret is tried. An address of no App answers like a wrong
/// signature, so nobody learns which Apps there are.
fn github_hook(state: &State, request: &mut Request, app: &str) -> Route {
    let event =
        bounded_header(request, sentinel_github::webhook::EVENT_HEADER, 64).unwrap_or_default();
    let delivery = bounded_header(request, sentinel_github::webhook::DELIVERY_HEADER, 128);
    let signature = bounded_header(request, sentinel_github::webhook::SIGNATURE_HEADER, 128);
    let body = public_body_limit(request, MAX_WEBHOOK_BODY_BYTES)?;
    let app = app
        .parse()
        .ok()
        .and_then(|app| state.github_app.apps().get(app));
    let Some((app, secret)) = app
        .as_ref()
        .and_then(|app| Some((app.id, app.webhook_secret.as_deref()?)))
    else {
        return Err(intake_error(ingest::Error::Unauthenticated));
    };
    let outcome = ingest::github(
        &state.store,
        (app, secret),
        &event,
        delivery.as_deref(),
        signature.as_deref(),
        &body,
        UnixMillis::now(),
    )
    .map_err(intake_error)?;
    match outcome {
        ingest::Github::Pong => ok(json!({ "pong": true })),
        ingest::Github::Ignored(why) => ok(json!({ "ignored": why })),
        ingest::Github::Controlled { outcome, duplicate } => {
            if outcome == "rerequested" && !duplicate {
                state.controller.wake();
            }
            ok(json!({ "controlled": outcome, "duplicate": duplicate }))
        }
        ingest::Github::Ingested(ingested) => {
            wake_intake(state, ingested.duplicate);
            Ok(Reply::Json(
                202,
                json!({ "delivery": ingested.id.to_string(), "duplicate": ingested.duplicate }),
                Vec::new(),
            ))
        }
    }
}

fn generic_intake(state: &State, request: &mut Request, repo: &str) -> Route {
    let repo: RepoId = id(repo, "repository")?;
    let presented = bounded_header(request, "authorization", 128)
        .and_then(|header| authorization_value(&header).map(str::to_owned))
        .ok_or_else(|| {
            err(
                ErrorCode::Unauthenticated,
                "present the repository hook secret",
            )
        })?;
    let body = public_body_limit(request, MAX_HOOK_BODY_BYTES)?;
    let ingested = ingest::generic(&state.store, &presented, repo, &body, UnixMillis::now())
        .map_err(intake_error)?;
    wake_intake(state, ingested.duplicate);
    Ok(Reply::Json(
        202,
        json!({ "delivery": ingested.id.to_string(), "duplicate": ingested.duplicate }),
        Vec::new(),
    ))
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

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

/// The account-wide lock sits above the per-client one, so one client alone cannot lock an account out.
fn account_policy(state: &State) -> local_auth::Policy {
    local_auth::Policy {
        max_failures: state
            .sessions
            .max_failures
            .saturating_mul(crate::login_guard::ACCOUNT_LOCK_FACTOR),
        ..state.sessions
    }
}

fn login(state: &State, request: &mut Request) -> Route {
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
fn session_csrf(request: &Request, who: &auth::Identity) -> Option<String> {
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

fn logout(state: &State, request: &mut Request) -> Route {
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

#[derive(Default, Deserialize)]
struct SourceBody {
    repo: Option<String>,
    sha: Option<String>,
    #[serde(rename = "ref")]
    ref_name: Option<String>,
}

#[derive(Deserialize)]
struct DispatchBody {
    /// Absent: the file of the commit, which the controller reads from the repository's own source.
    #[serde(default)]
    pipeline: Option<String>,
    #[serde(default)]
    source: SourceBody,
    /// The named pipeline of the document to run; absent names the document's only pipeline.
    #[serde(default)]
    name: Option<String>,
    /// Typed values for the pipeline's declared inputs, checked against their bounds here.
    #[serde(default)]
    inputs: std::collections::BTreeMap<String, Value>,
    /// Run every task this run carries instead of serving a sealed result for it. A forced run seals
    /// nothing, so it behaves exactly as a pipeline that declares no `reuse:`.
    #[serde(default)]
    fresh: bool,
}

/// The pipeline a manual dispatch names, or the document's only pipeline.
fn select_pipeline(
    text: &str,
    name: Option<&str>,
) -> std::result::Result<sentinel_pipeline::CompiledPipeline, ApiError> {
    let mut pipelines = sentinel_pipeline::compile_document(text)
        .map_err(|e| err(ErrorCode::InvalidRequest, format!("pipeline: {e}")))?;
    match name {
        Some(name) => pipelines
            .into_iter()
            .find(|pipeline| pipeline.name.as_deref() == Some(name))
            .ok_or_else(|| {
                err(
                    ErrorCode::InvalidRequest,
                    format!("pipeline: the document declares no pipeline `{name}`"),
                )
            }),
        None => match pipelines.len() {
            1 => Ok(pipelines.pop().expect("one pipeline")),
            n => Err(err(
                ErrorCode::InvalidRequest,
                format!("pipeline: the document declares {n} pipelines; name one"),
            )),
        },
    }
}

/// The typed values a manual dispatch passes, refused against the declaration that bounds them.
fn resolve_inputs(
    pipeline: &sentinel_pipeline::CompiledPipeline,
    provided: &std::collections::BTreeMap<String, Value>,
) -> std::result::Result<Vec<(String, sentinel_pipeline::InputValue)>, ApiError> {
    let typed = provided
        .iter()
        .map(|(name, value)| Ok((name.clone(), input_value(name, value)?)))
        .collect::<std::result::Result<Vec<_>, ApiError>>()?;
    pipeline
        .inputs
        .resolve(&typed)
        .map_err(|e| err(ErrorCode::InvalidRequest, e.to_string()))
}

fn input_value(
    name: &str,
    value: &Value,
) -> std::result::Result<sentinel_pipeline::InputValue, ApiError> {
    let found = match value {
        Value::String(s) => return Ok(sentinel_pipeline::InputValue::Str(s.clone())),
        Value::Bool(b) => return Ok(sentinel_pipeline::InputValue::Bool(*b)),
        Value::Number(n) => {
            return n
                .as_i64()
                .map(sentinel_pipeline::InputValue::Int)
                .ok_or_else(|| {
                    err(
                        ErrorCode::InvalidRequest,
                        format!("inputs.{name}: expected an integer"),
                    )
                });
        }
        Value::Null => "null",
        Value::Array(_) => "a sequence",
        Value::Object(_) => "a mapping",
    };
    Err(err(
        ErrorCode::InvalidRequest,
        format!("inputs.{name}: expected a string, boolean or integer, found {found}"),
    ))
}

/// A pipeline the controller read from the repository, and the commit and ref it is the file of.
struct Committed {
    binding: sentinel_intake::source::Binding,
    repo: RepoId,
    ref_name: String,
    commit: String,
    pipeline: String,
}

/// For each of the listing, the ancestry and the file. The caller waits for all of them.
const COMMITTED_BUDGET: std::time::Duration = std::time::Duration::from_secs(20);

/// Reads the pipeline of the commit a manual run names, which has to be on a ref the source allows.
fn committed(
    state: &State,
    request: &Request,
    who: &auth::Identity,
    (slug, name): (&str, &str),
    wanted: &SourceBody,
) -> Result<Committed, ApiError> {
    use sentinel_git::{Cause, Error as Git};
    use sentinel_intake::resolve::Uncommitted;

    use crate::repositories::conflict as refused;
    // Judged again with the run: this one only decides whether to ask the source for the caller.
    let (tenant, repo, default_branch) = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
            let repo = lookup::repo_by_name(c, tenant, name)?;
            let tenant = authz::require_repo(c, who.principal, repo, Permissions::RUN)?;
            Ok((
                tenant,
                repo,
                sentinel_store::forge_repos::default_branch(c, repo)?,
            ))
        })
        .map_err(store_error)?;
    let none = || {
        refused(
            "no_source",
            "this repository has no source to read a pipeline from; send one with the run",
        )
    };
    let sources = state.sources.as_ref().ok_or_else(none)?;
    let binding = sources
        .0
        .source(repo)
        .map_err(store_error)?
        .ok_or_else(none)?;
    let terms = &binding.metadata.binding;
    if wanted
        .repo
        .as_ref()
        .is_some_and(|repo| *repo != terms.remote)
    {
        return Err(err(
            ErrorCode::InvalidRequest,
            "source.repo: not this repository's source; leave it out",
        ));
    }
    let ref_name = match (&wanted.ref_name, &default_branch) {
        (Some(name), _) if name.starts_with("refs/") => name.clone(),
        (Some(branch), _) | (None, Some(branch)) => format!("refs/heads/{branch}"),
        (None, None) => {
            return Err(err(
                ErrorCode::InvalidRequest,
                "source.ref: the default branch is not known; name the branch or tag",
            ));
        }
    };
    if !terms
        .allowed_refs
        .iter()
        .any(|allowed| sentinel_protocol::source::ref_matches(allowed, &ref_name))
    {
        return Err(refused(
            "ref_not_allowed",
            format!(
                "{ref_name} is not a ref this repository builds; its source allows {}",
                terms.allowed_refs.join(", ")
            ),
        ));
    }
    let slot = crate::repositories::lookup(state, tenant)?;
    request.yield_handler();
    let found = sources
        .0
        .committed(&binding, &ref_name, wanted.sha.as_deref(), COMMITTED_BUDGET);
    drop(slot);
    request.resume_handler();
    let found = found.map_err(|error| match error {
        Uncommitted::NoRef => refused("ref_missing", format!("the repository has no {ref_name}")),
        Uncommitted::NotOnRef
        | Uncommitted::Git(Git::Remote {
            cause: Cause::NotOnRef,
            ..
        }) => refused(
            "commit_not_on_ref",
            format!("the commit is not among the newest ones of {ref_name}; name the ref it is on"),
        ),
        Uncommitted::Git(Git::Missing) => refused(
            "no_pipeline",
            format!("the commit has no file {}", terms.pipeline_path),
        ),
        Uncommitted::Git(Git::TooLarge(_)) => {
            refused("too_large", "the pipeline file is over the size limit")
        }
        Uncommitted::Git(error @ Git::FetchLimit(_)) => refused("too_large", error.to_string()),
        Uncommitted::Git(Git::Io(e)) if e.kind() == std::io::ErrorKind::StorageFull => err(
            ErrorCode::StorageFull,
            "the controller's disk is too full to read a repository",
        ),
        Uncommitted::Git(Git::Remote {
            cause: Cause::Auth, ..
        }) => refused(
            "refused",
            "the Git server does not give the repository to its credential",
        ),
        Uncommitted::Git(Git::Preparation(_)) => err(
            ErrorCode::InvalidRequest,
            "source: the ref or the commit is malformed",
        ),
        Uncommitted::Git(Git::UnsupportedPlatform) => none(),
        Uncommitted::Git(_) => err(
            ErrorCode::UpstreamFailed,
            "the Git server did not answer in time; retry shortly",
        ),
    })?;
    let pipeline = String::from_utf8(found.file)
        .map_err(|_| err(ErrorCode::InvalidRequest, "pipeline: not UTF-8"))?;
    Ok(Committed {
        repo,
        ref_name,
        commit: found.commit,
        pipeline,
        binding,
    })
}

/// Refuses a run whose jobs would not get the GitHub token they declare, before it exists and in the same words.
fn require_tokens(
    state: &State,
    request: &Request,
    who: &auth::Identity,
    from: &Committed,
    spec: &RunSpec,
) -> Result<(), ApiError> {
    let mut declared = spec
        .pipeline
        .jobs
        .iter()
        .filter(|job| !job.spec.permissions.is_empty())
        .peekable();
    if declared.peek().is_none() {
        return Ok(());
    }
    let withheld = state
        .store
        .read(|c| {
            for job in declared {
                let permissions = &job.spec.permissions;
                if let Some(why) = sentinel_store::job_tokens::withheld_from(
                    c,
                    who.principal,
                    from.repo,
                    &from.ref_name,
                    permissions,
                )? {
                    return Ok(Some(format!("jobs.{}.{why}", job.name)));
                }
            }
            Ok(None)
        })
        .map_err(store_error)?;
    if let Some(why) = withheld {
        return Err(err(ErrorCode::Forbidden, why).with_detail("reason", "token_withheld"));
    }
    let Some(sources) = &state.sources else {
        return Err(err(ErrorCode::Internal, "controller fault"));
    };
    let slot = crate::repositories::lookup(state, from.binding.tenant)?;
    request.yield_handler();
    let ungranted = sources.0.ungranted(&from.binding, spec);
    drop(slot);
    request.resume_handler();
    match ungranted.map_err(store_error)? {
        Ok(None) => Ok(()),
        Ok(Some(why)) => Err(crate::repositories::conflict("app_permission", why)),
        Err(_) => Err(err(
            ErrorCode::UpstreamFailed,
            "GitHub did not say what the App may do; retry shortly",
        )),
    }
}

/// Gives every image named by tag the digest its registry has for it now, which the run records.
fn resolve_tags(
    state: &State,
    request: &Request,
    who: &auth::Identity,
    (slug, name): (&str, &str),
    from: Option<&Committed>,
    spec: &mut RunSpec,
) -> Result<(), ApiError> {
    use sentinel_intake::images::{Error as Image, Wanted};
    use sentinel_store::secrets::{Login, guarded_login};
    if spec.images.iter().all(|image| image.is_pinned()) {
        return Ok(());
    }
    // Judged again with the run: this one only decides whether to ask a registry for the caller.
    let tenant = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
            let repo = lookup::repo_by_name(c, tenant, name)?;
            authz::require_repo(c, who.principal, repo, Permissions::RUN)
        })
        .map_err(store_error)?;
    let mut wanted: Vec<Wanted> = Vec::new();
    // For each job whose image is asked for, its position and that of the question.
    let mut asked: Vec<(usize, usize)> = Vec::new();
    for (index, (image, job)) in spec.images.iter().zip(&spec.pipeline.jobs).enumerate() {
        if image.is_pinned() {
            continue;
        }
        let auth = match (from, &state.sources, &job.spec.registry_auth) {
            (Some(from), Some(sources), Some(secret)) => match sources
                .0
                .registry_auth(from.repo, &job.name, secret)
                .map_err(store_error)?
            {
                Login::Given(auth) => Some(auth),
                Login::Missing => None,
                Login::Guarded => {
                    return Err(err(
                        ErrorCode::InvalidRequest,
                        format!("pipeline: {}", guarded_login(&job.name, secret)),
                    ));
                }
            },
            _ => None,
        };
        let same = wanted
            .iter()
            .position(|known| known.image == *image && known.auth == auth);
        asked.push((
            index,
            same.unwrap_or_else(|| {
                wanted.push(Wanted {
                    image: image.clone(),
                    auth,
                });
                wanted.len() - 1
            }),
        ));
    }
    let slot = crate::repositories::lookup(state, tenant)?;
    request.yield_handler();
    let answers = state.images.digests(&wanted);
    drop(slot);
    request.resume_handler();
    for (index, answer) in asked {
        let (image, job) = (&mut spec.images[index], &spec.pipeline.jobs[index]);
        match &answers[answer] {
            Ok(digest) => image
                .pin(digest)
                .map_err(|_| err(ErrorCode::Internal, "controller fault"))?,
            Err(Image::Refused(why)) => {
                return Err(err(
                    ErrorCode::InvalidRequest,
                    format!("pipeline: jobs.{}.image: {why}", job.name),
                ));
            }
            Err(Image::Unavailable { why, pause }) => {
                let again = match pause.as_secs().div_ceil(60) {
                    0 | 1 => "shortly".to_owned(),
                    minutes => format!("in {minutes} minutes"),
                };
                return Err(err(
                    ErrorCode::UpstreamFailed,
                    format!("jobs.{}.image: {why}; retry {again}", job.name),
                ));
            }
        }
    }
    Ok(())
}

fn dispatch_run(state: &State, request: &mut Request, slug: &str, name: &str) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::RUNS_WRITE)?;
    let logs = who.scopes.contains(Scopes::LOGS_READ);
    let key = header_value(request, "idempotency-key")
        .map(|raw| {
            IdempotencyKey::parse(raw)
                .map_err(|_| err(ErrorCode::InvalidRequest, "malformed Idempotency-Key"))
        })
        .transpose()?;
    let bytes = body(request)?;
    let fingerprint = Fingerprint::of(&bytes);
    let dispatch: DispatchBody = parse(&bytes)?;
    if dispatch
        .pipeline
        .as_ref()
        .is_some_and(|text| text.len() > sentinel_protocol::limits::MAX_PIPELINE_FILE_BYTES)
    {
        return Err(
            err(ErrorCode::PayloadTooLarge, "pipeline too large").with_detail(
                "limit_bytes",
                sentinel_protocol::limits::MAX_PIPELINE_FILE_BYTES,
            ),
        );
    }
    let committed = match dispatch.pipeline {
        Some(_) => None,
        None => Some(committed(
            state,
            request,
            &who,
            (slug, name),
            &dispatch.source,
        )?),
    };
    let text = match (&dispatch.pipeline, &committed) {
        (Some(text), _) => text,
        (None, Some(committed)) => &committed.pipeline,
        (None, None) => unreachable!("read above when none was sent"),
    };
    let compiled = select_pipeline(text, dispatch.name.as_deref())?;
    if committed.is_some() && !compiled.on.admits(&sentinel_pipeline::Event::manual()) {
        return Err(crate::repositories::conflict(
            "no_trigger",
            "the pipeline of this commit does not have `manual` in `on`",
        ));
    }
    // A value the declaration does not allow is refused here, before any run exists.
    let inputs = resolve_inputs(&compiled, &dispatch.inputs)?;
    if committed.is_none()
        && compiled.jobs.iter().any(|job| {
            !job.spec.secrets.is_empty()
                || job.spec.registry_auth.is_some()
                || !job.spec.permissions.is_empty()
        })
    {
        return Err(err(
            ErrorCode::Forbidden,
            "a pipeline that is sent along gets no secrets and no GitHub token; start the run without `pipeline`, \
             and it takes the file of the commit",
        )
        .with_detail("reason", "pipeline_sent_along"));
    }
    // A class the deployment does not define is refused here too, not only when the artifact is
    // recorded: a manual run that could never publish its artifacts should not be created.
    let classes = state
        .store
        .read(sentinel_store::retention::artifact_classes)
        .map_err(store_error)?;
    let declared = compiled
        .jobs
        .iter()
        .flat_map(|job| job.spec.artifacts.iter())
        .filter_map(|a| a.class.as_deref());
    if let Some(unknown) = sentinel_store::retention::unknown_class(&classes, declared) {
        return Err(err(
            ErrorCode::InvalidRequest,
            format!("pipeline: artifact class `{unknown}` is not defined by this deployment"),
        ));
    }
    let source = match &committed {
        Some(from) => PinnedSource::new(
            &from.binding.metadata.binding.remote,
            &from.commit,
            Some(&from.ref_name),
        ),
        None => {
            let (Some(repo), Some(sha)) = (&dispatch.source.repo, &dispatch.source.sha) else {
                return Err(err(
                    ErrorCode::InvalidRequest,
                    "source: a pipeline that is sent along needs `repo` and `sha`",
                ));
            };
            PinnedSource::new(repo, sha, dispatch.source.ref_name.as_deref())
        }
    }
    .map_err(|e| err(ErrorCode::InvalidRequest, format!("source: {e:?}")))?;
    let mut spec = RunSpec::new(source, compiled)
        .map_err(|e| err(ErrorCode::InvalidRequest, format!("spec: {e:?}")))?;
    spec.inputs = inputs;
    if let Some(from) = &committed {
        require_tokens(state, request, &who, from, &spec)?;
    }
    resolve_tags(
        state,
        request,
        &who,
        (slug, name),
        committed.as_ref(),
        &mut spec,
    )?;
    let images = runs::pinned_images(&spec).map_err(store_error)?;
    let digest = spec.pipeline.digest.to_le_bytes();
    let pipeline_sha = spec.source.sha.clone();
    let source_ref = spec.source.ref_name.clone();
    let pipeline_path = committed
        .as_ref()
        .map(|from| from.binding.metadata.binding.pipeline_path.clone());
    let (slug, name) = (slug.to_owned(), name.to_owned());
    let principal = who.principal;
    let principal_text = who.user.to_string();
    let triggered_by = who.user;
    let created = state
        .store
        .writer()
        .write(move |tx| {
            let tenant = authz::member_tenant_by_slug(tx, principal, &slug)?;
            let repo = lookup::repo_by_name(tx, tenant, &name)?;
            let scope = idempotency::Scope {
                tenant,
                principal: &principal_text,
                route: "runs.create",
            };
            let now = UnixMillis::now();
            let steady = UnixMillis::steady();
            if let Some(key) = key {
                match idempotency::recall(tx, scope, key, fingerprint, steady)? {
                    idempotency::Recall::New => {}
                    idempotency::Recall::Replay(run) => return Ok(Err(Some(run))),
                    idempotency::Recall::Mismatch => return Ok(Err(None)),
                }
            }
            let run = RunId::new();
            let jobs = authz::create_run(tx, principal, repo, run, &spec, steady)?;
            if dispatch.fresh {
                runs::force_fresh(tx, tenant, run)?;
            }
            for (job, (digest, platform)) in jobs.iter().zip(&images) {
                runs::resolve_image(tx, tenant, *job, digest, platform)?;
            }
            provenance::insert_with_actor(
                tx,
                &provenance::Provenance {
                    tenant,
                    repo,
                    trigger: "manual".into(),
                    delivery: None,
                    provider: None,
                    ref_name: source_ref.clone(),
                    old_sha: None,
                    new_sha: Some(pipeline_sha.clone()),
                    head_sha: None,
                    base_sha: None,
                    merge_sha: None,
                    pipeline_sha: pipeline_sha.clone(),
                    pipeline_path: pipeline_path.clone(),
                    pipeline_digest: digest,
                    pr_number: None,
                    group_ref: None,
                },
                run,
                now,
                Some(triggered_by),
            )?;
            // A manual run publishes nothing: it must never satisfy the required aggregate.
            checks::record_run(tx, tenant, run, now)?;
            if let Some(key) = key {
                idempotency::record(tx, scope, key, fingerprint, run, steady)?;
            }
            Ok(Ok((tenant, run, jobs)))
        })
        .map_err(store_error)?;
    match created {
        Ok((tenant, run, _)) => {
            state.controller.cancel_hint();
            let view = state
                .store
                .read(|c| status::run(c, tenant, run))
                .map_err(store_error)?;
            json_text(201, &run_json(&view, logs), Vec::new())
        }
        Err(Some(run)) => {
            let view = state
                .store
                .read(|c| {
                    let repo = lookup::run_repo(c, run)?;
                    let tenant = authz::require_repo(c, principal, repo, Permissions::READ)?;
                    status::run(c, tenant, run)
                })
                .map_err(store_error)?;
            json_text(200, &run_json(&view, logs), Vec::new())
        }
        Err(None) => Err(err(
            ErrorCode::IdempotencyMismatch,
            "Idempotency-Key was used with a different body",
        )),
    }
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

const SUBSCRIBER_RETRY_MS: u64 = 1_000;
const MAX_WAIT_MS: u64 = LOG_WAIT.as_millis() as u64;
const RECHECK: std::time::Duration = std::time::Duration::from_millis(10);
const STOP_SLICE: std::time::Duration = std::time::Duration::from_millis(250);

struct Standing {
    tenant: TenantId,
    epoch: i64,
    checked: std::time::Instant,
}

impl Standing {
    fn new(state: &State, tenant: TenantId) -> Result<Standing, ApiError> {
        let epoch = state
            .store
            .read(|c| sentinel_store::tenancy::epoch(c, tenant))
            .map_err(store_error)?;
        Ok(Standing {
            tenant,
            epoch,
            checked: std::time::Instant::now(),
        })
    }

    fn recheck(
        &mut self,
        state: &State,
        request: &Request,
        reauthorize: impl FnOnce() -> Result<(), ApiError>,
    ) -> Result<(), ApiError> {
        if self.checked.elapsed() < STOP_SLICE {
            return Ok(());
        }
        self.checked = std::time::Instant::now();
        if request.peer_gone() {
            return Err(err(ErrorCode::InvalidRequest, "the client went away"));
        }
        let tenant = self.tenant;
        let epoch = state
            .store
            .read(|c| sentinel_store::tenancy::epoch(c, tenant))
            .map_err(store_error)?;
        if epoch != self.epoch {
            reauthorize()?;
            self.epoch = epoch;
        }
        Ok(())
    }
}

fn subscriber(state: &State, user: UserId, tenant: TenantId) -> Result<crate::Seat, ApiError> {
    state
        .subscribers
        .take(user, Some(tenant))
        .map_err(|_| no_seat("parked subscribers"))
}

/// The same answer whoever holds the seats: which limit it was would tell of others. The metrics tell the operator.
fn no_seat(what: &str) -> ApiError {
    err(ErrorCode::RateLimited, format!("too many {what}; retry"))
        .with_detail("retry_after_ms", SUBSCRIBER_RETRY_MS)
}

fn attempt_log(
    state: &State,
    principal: Principal,
    attempt: AttemptId,
) -> Result<(TenantId, RunId, JobId), ApiError> {
    state
        .store
        .read(|c| {
            let job = lookup::attempt_job(c, attempt)?;
            let run = lookup::job_run(c, job)?;
            let repo = lookup::run_repo(c, run)?;
            let tenant = authz::require_repo(c, principal, repo, Permissions::READ)?;
            Ok((tenant, run, job))
        })
        .map_err(store_error)
}

fn attempt_logs(state: &State, request: &mut Request, attempt: &str, query: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::LOGS_READ)?;
    let attempt: AttemptId = id(attempt, "attempt")?;
    let after: Option<u64> = query_param(query, "after")
        .map(|v| {
            v.parse()
                .map_err(|_| err(ErrorCode::InvalidRequest, "malformed after"))
        })
        .transpose()?;
    let limit = page_size(
        query_param(query, "limit")
            .map(|v| {
                v.parse()
                    .map_err(|_| err(ErrorCode::InvalidRequest, "malformed limit"))
            })
            .transpose()?,
    );
    let step: Option<u32> = query_param(query, "step")
        .map(|v| {
            v.parse()
                .map_err(|_| err(ErrorCode::InvalidRequest, "malformed step"))
        })
        .transpose()?;
    let wait = query_param(query, "wait").is_some_and(|v| v == "1" || v == "true");
    let line: Option<u64> = query_param(query, "line")
        .map(|v| {
            v.parse()
                .ok()
                .filter(|n: &u64| *n > 0)
                .ok_or_else(|| err(ErrorCode::InvalidRequest, "malformed line"))
        })
        .transpose()?;
    let at: Option<u64> = query_param(query, "at")
        .map(|v| {
            v.parse()
                .map_err(|_| err(ErrorCode::InvalidRequest, "malformed at"))
        })
        .transpose()?;
    let (tenant, run, job) = attempt_log(state, who.principal, attempt)?;
    if let Some(expired) = state
        .store
        .read(|c| sentinel_store::retention::log_expired(c, attempt))
        .map_err(store_error)?
    {
        return ok(json!({
            "attempt": attempt.to_string(),
            "complete": true,
            "gaps": [],
            "next_after": null,
            "step_done": false,
            "first_line": null,
            "frames": [],
            "expired_ms": expired.0,
        }));
    }
    if line.is_some() && at.is_some() {
        return Err(err(ErrorCode::InvalidRequest, "line and at are exclusive"));
    }
    // The line and wall-clock lookups answer a plain sequence position that `read_page` continues from, so the
    // page, the cursor and every other bound of the route stay exactly what they are.
    let (seek_after, seek) = match (line, at) {
        (Some(line), _) => {
            let seek = state
                .logs
                .seek_line(run, job, attempt, line)
                .map_err(store_error)?;
            (
                seek.after,
                json!({
                    "line": line,
                    "after": seek.after,
                    "found": seek.found,
                    "exact": seek.exact,
                    "complete": seek.complete,
                }),
            )
        }
        (None, Some(at)) => {
            let seek = state
                .logs
                .seek_time(run, job, attempt, UnixMillis(at as i64))
                .map_err(store_error)?;
            (
                seek.after,
                json!({
                    "at_ms": at,
                    "after": seek.after,
                    "until": seek.until,
                    "complete": seek.complete,
                }),
            )
        }
        (None, None) => (0, Value::Null),
    };
    let after = if seek.is_null() {
        match (after, query_param(query, "cursor")) {
            (Some(_), Some(_)) => {
                return Err(err(
                    ErrorCode::InvalidRequest,
                    "after and cursor are exclusive",
                ));
            }
            (Some(after), None) => after,
            (None, Some(text)) => {
                let cursor = Cursor::parse(text, tenant)
                    .ok()
                    .filter(|c| c.kind == StreamKind::AttemptLog && c.stream == *attempt.as_bytes())
                    .ok_or_else(|| err(ErrorCode::InvalidCursor, "invalid cursor"))?;
                cursor.seq.0
            }
            (None, None) => 0,
        }
    } else if after.is_some() || query_param(query, "cursor").is_some() {
        return Err(err(
            ErrorCode::InvalidRequest,
            "line and at are exclusive with after and cursor",
        ));
    } else {
        seek_after
    };
    let page = logs::Page {
        limit,
        bytes: logs::PAGE_BYTES,
        scan: logs::PAGE_SCAN_BYTES,
    };
    let read = || {
        state
            .logs
            .tail_page(run, job, attempt, after, page, step)
            .or_else(|e| match e {
                // A log that has not begun is waited for like the next line of one that has. Once its attempt is
                // over there is nothing to wait for.
                StoreError::NotFound if wait && log_may_begin(state, attempt)? => Ok(logs::Tail {
                    frames: Vec::new(),
                    first_line: None,
                    complete: false,
                    gaps: Vec::new(),
                    next_after: None,
                    step_done: false,
                }),
                e => Err(e),
            })
            .map_err(store_error)
    };
    let changes = state.logs.changes();
    // Take the generation and frontier before the read, so a park never misses a frame.
    let mut seen = changes.generation();
    let mut frontier = state.logs.frontier(attempt);
    let mut tail = read()?;
    let deadline = std::time::Instant::now() + LOG_WAIT;
    let mut parked: Option<crate::Seat> = None;
    let mut standing: Option<Standing> = None;
    while wait
        && tail.frames.is_empty()
        && !tail.complete
        && !tail.step_done
        && tail.next_after.is_none()
    {
        if parked.is_none() {
            parked = Some(subscriber(state, who.principal.user, tenant)?);
            standing = Some(Standing::new(state, tenant)?);
            request.yield_handler();
        }
        if let Some(standing) = standing.as_mut() {
            standing.recheck(state, request, || {
                attempt_log(state, who.principal, attempt).map(|_| ())
            })?;
        }
        let now = std::time::Instant::now();
        if now >= deadline || state.stop.load(Ordering::Acquire) {
            break;
        }
        let next = changes.wait_past(seen, deadline.min(now + STOP_SLICE));
        if next == seen {
            continue;
        }
        seen = next;
        let moved = state.logs.frontier(attempt);
        // Without an open writer the log may have begun and ended since: only its files know.
        if moved == frontier && moved.is_some() {
            continue;
        }
        frontier = moved;
        tail = read()?;
    }
    if parked.take().is_some() {
        request.resume_handler();
    }
    let position = tail
        .next_after
        .or_else(|| tail.frames.last().map(|f| f.seq))
        .unwrap_or(after)
        .max(after);
    let next = Cursor {
        tenant,
        kind: StreamKind::AttemptLog,
        stream: *attempt.as_bytes(),
        seq: Seq(position),
    };
    let mut body = json!({
        "attempt": attempt.to_string(),
        "complete": tail.complete,
        "gaps": tail.gaps,
        "next_after": tail.next_after,
        "next": next.to_string(),
        "step_done": tail.step_done,
        "first_line": tail.first_line,
        "frames": tail.frames.iter().map(|f| json!({
            "seq": f.seq, "step": f.step,
            "stream": stream_name(f.stream),
            "text": String::from_utf8_lossy(&f.bytes),
        })).collect::<Vec<_>>(),
    });
    if let Some(object) = body.as_object_mut() {
        object.insert("seek".into(), seek);
    }
    ok(body)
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
        if !status["last_failure"].is_null() {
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

fn log_may_begin(state: &State, attempt: AttemptId) -> Result<bool, StoreError> {
    let standing = state
        .store
        .read(|c| sentinel_store::retention::log_standing(c, attempt))?;
    Ok(standing.released.is_none())
}

pub(crate) fn no_log() -> ApiError {
    err(ErrorCode::NotFound, "this attempt left no log")
}

/// Where a stream goes on: the id of the last event its client got, which a reconnecting browser sends by itself, or
/// else the place its address names.
fn resume<'a>(request: &'a Request, query: &'a str, name: &str) -> Option<&'a str> {
    header_value(request, "last-event-id")
        .filter(|id| !id.is_empty())
        .or_else(|| query_param(query, name))
}

fn events(
    state: &State,
    request: &Request,
    who: &Identity,
    scope: Scopes,
    subject: Subject,
) -> Route {
    let presented = auth::Presented::of(
        header_value(request, "authorization"),
        header_value(request, "cookie"),
    )
    .ok_or_else(|| {
        err(
            ErrorCode::Unauthenticated,
            "a stream needs its own credential",
        )
    })?;
    let seat = state
        .streams
        .admit(
            who.principal.user,
            subject.tenant().or(who.principal.tenant),
        )
        .map_err(|_| no_seat("open streams"))?;
    Ok(Reply::Events(Box::new(Opening {
        _seat: seat,
        who: presented,
        scope,
        subject,
    })))
}

/// What changed in the lists, counts and overviews of everything the caller may read.
fn list_events(state: &State, request: &Request, query: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    // A filter that is not understood must not be answered as if there were none.
    if form_urlencoded::parse(query.as_bytes()).any(|(name, _)| name != "tenant") {
        return Err(err(
            ErrorCode::InvalidRequest,
            "the only parameter is tenant",
        ));
    }
    let tenant = decoded(query, "tenant")?;
    let resume = header_value(request, "last-event-id")
        .filter(|id| !id.is_empty())
        .map(str::to_owned);
    let lists = Lists::open(&state.store, who.principal, tenant, resume).map_err(store_error)?;
    events(
        state,
        request,
        &who,
        Scopes::RUNS_READ,
        Subject::Lists(lists),
    )
}

fn run_events(state: &State, request: &Request, run: &str, query: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    let run: RunId = id(run, "run")?;
    let version = resume(request, query, "since")
        .map(run_version)
        .transpose()?;
    let place = state
        .store
        .read(|c| {
            let repo = lookup::run_repo(c, run)?;
            let tenant = authz::require_repo(c, who.principal, repo, Permissions::READ)?;
            Ok((tenant, repo))
        })
        .map_err(store_error)?;
    let subject = Subject::Run {
        place,
        run,
        version,
        logs: who.scopes.contains(Scopes::LOGS_READ),
    };
    events(state, request, &who, Scopes::RUNS_READ, subject)
}

fn log_stream(state: &State, request: &Request, attempt: &str, query: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::LOGS_READ)?;
    let attempt: AttemptId = id(attempt, "attempt")?;
    let after: u64 = resume(request, query, "after")
        .map(|v| {
            v.parse()
                .map_err(|_| err(ErrorCode::InvalidRequest, "malformed after"))
        })
        .transpose()?
        .unwrap_or(0);
    let (place, run, job, standing) = state
        .store
        .read(|c| {
            let job = lookup::attempt_job(c, attempt)?;
            let run = lookup::job_run(c, job)?;
            let repo = lookup::run_repo(c, run)?;
            let tenant = authz::require_repo(c, who.principal, repo, Permissions::READ)?;
            let standing = sentinel_store::retention::log_standing(c, attempt)?;
            Ok(((tenant, repo), run, job, standing))
        })
        .map_err(store_error)?;
    let subject = match standing.expired {
        Some(at) => Subject::Expired { attempt, at },
        None => {
            let at = match state.logs.position(run, job, attempt, after) {
                Ok(at) => Some(at),
                Err(StoreError::NotFound) if standing.released.is_none() => None,
                Err(StoreError::NotFound) => return Err(no_log()),
                Err(e) => return Err(store_error(e)),
            };
            Subject::Log(LogTail::new(place, (run, job, attempt), after, at))
        }
    };
    events(state, request, &who, Scopes::LOGS_READ, subject)
}

/// A run's version as its answers write it.
fn run_version(text: &str) -> Result<u64, ApiError> {
    (text.len() == 16)
        .then(|| u64::from_str_radix(text, 16).ok())
        .flatten()
        .ok_or_else(|| err(ErrorCode::InvalidRequest, "a run version is 16 hex digits"))
}

fn run_wait(state: &State, request: &mut Request, run: &str, query: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    let run: RunId = id(run, "run")?;
    let since = query_param(query, "since").map(run_version).transpose()?;
    let timeout_ms = match query_param(query, "timeout_ms") {
        None => MAX_WAIT_MS,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|ms| (1..=MAX_WAIT_MS).contains(ms))
            .ok_or_else(|| {
                err(
                    ErrorCode::InvalidRequest,
                    format!("timeout_ms must be 1..{MAX_WAIT_MS}"),
                )
            })?,
    };
    let tenant = authorize_run(state, who.principal, run, Permissions::READ)?;
    let started = std::time::Instant::now();
    let deadline = started + std::time::Duration::from_millis(timeout_ms);
    let changes = state.store.changes();
    let version = || {
        state
            .store
            .read(|c| status::run_version(c, tenant, run))
            .map_err(store_error)
    };
    let mut seen = changes.generation();
    let mut current = version()?;
    let mut checked = std::time::Instant::now();
    let mut parked: Option<crate::Seat> = None;
    let mut standing: Option<Standing> = None;
    while since == Some(current.version) && !current.finished {
        if parked.is_none() {
            parked = Some(subscriber(state, who.principal.user, tenant)?);
            standing = Some(Standing::new(state, tenant)?);
            request.yield_handler();
        }
        if let Some(standing) = standing.as_mut() {
            standing.recheck(state, request, || {
                authorize_run(state, who.principal, run, Permissions::READ).map(|_| ())
            })?;
        }
        let now = std::time::Instant::now();
        if now >= deadline || state.stop.load(std::sync::atomic::Ordering::Acquire) {
            break;
        }
        let next = changes.wait_past(seen, deadline.min(now + STOP_SLICE));
        if next == seen {
            continue;
        }
        seen = next;
        let since_check = checked.elapsed();
        if since_check < RECHECK {
            std::thread::sleep((RECHECK - since_check).min(deadline - now));
            seen = changes.generation();
        }
        current = version()?;
        checked = std::time::Instant::now();
    }
    if parked.take().is_some() {
        request.resume_handler();
    }
    let (current, view) = state
        .store
        .read(|c| {
            let snapshot = c.unchecked_transaction()?;
            Ok((
                status::run_version(&snapshot, tenant, run)?,
                status::run(&snapshot, tenant, run)?,
            ))
        })
        .map_err(store_error)?;
    ok(json!({
        "version": format!("{:016x}", current.version),
        "changed": since != Some(current.version),
        "finished": current.finished,
        "run": run_json(&view, who.scopes.contains(Scopes::LOGS_READ)),
    }))
}

fn log_search(state: &State, request: &Request, attempt: &str, query: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::LOGS_READ)?;
    let attempt: AttemptId = id(attempt, "attempt")?;
    let mut needle = None;
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        if key == "q" {
            if needle.is_some() {
                return Err(err(ErrorCode::InvalidRequest, "q given twice"));
            }
            needle = Some(value);
        }
    }
    let needle = needle
        .filter(|q| (1..=MAX_SEARCH_TEXT).contains(&q.len()))
        .ok_or_else(|| {
            err(
                ErrorCode::InvalidRequest,
                format!("q must be 1..{MAX_SEARCH_TEXT} bytes"),
            )
        })?;
    let after: u64 = match query_param(query, "after") {
        None => 0,
        Some(v) => v
            .parse()
            .map_err(|_| err(ErrorCode::InvalidRequest, "malformed after"))?,
    };
    let limit = page_size(query_param(query, "limit").and_then(|v| v.parse().ok()));
    let carry = query_param(query, "carry");
    let (_, run, job) = attempt_log(state, who.principal, attempt)?;
    if let Some(expired) = state
        .store
        .read(|c| sentinel_store::retention::log_expired(c, attempt))
        .map_err(store_error)?
    {
        return ok(json!({
            "attempt": attempt.to_string(),
            "matches": [],
            "next_after": null,
            "next_carry": null,
            "complete": true,
            "expired_ms": expired.0,
        }));
    }
    let search = logs::SearchQuery {
        needle: needle.as_bytes(),
        after,
        limit,
        budget: logs::SEARCH_SCAN_BYTES,
        carry,
    };
    let found = state
        .logs
        .search(run, job, attempt, search)
        .map_err(store_error)?;
    ok(json!({
        "attempt": attempt.to_string(),
        "matches": found.matches.iter().map(|m| json!({
            "seq": m.seq,
            "step": m.step,
            "stream": stream_name(m.stream),
            "text": String::from_utf8_lossy(&m.text),
        })).collect::<Vec<_>>(),
        "next_after": found.next_after,
        "next_carry": found.carry,
        "complete": found.complete,
    }))
}

const MAX_SEARCH_TEXT: usize = logs::MAX_NEEDLE;

pub(crate) fn stream_name(stream: sentinel_protocol::logs::Stream) -> &'static str {
    match stream {
        sentinel_protocol::logs::Stream::Stdout => "stdout",
        sentinel_protocol::logs::Stream::Stderr => "stderr",
    }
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

#[derive(Deserialize)]
struct UploadBody {
    len: u64,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    ttl_ms: Option<i64>,
}

fn upload_tenant(
    state: &State,
    principal: Principal,
    upload: UploadId,
    write: bool,
) -> Result<TenantId, ApiError> {
    state
        .store
        .read(|c| {
            let tenant = state.objects.upload_owner(c, upload)?;
            authz::require_tenant_member(c, principal, tenant, write)?;
            Ok(tenant)
        })
        .map_err(store_error)
}

fn artifact_json(row: &artifacts::Row) -> Value {
    let mut body = json!({
        "id": row.id.to_string(),
        "origin": row.origin.as_str(),
        "run": row.run.to_string(),
        "job": row.job.map(|job| job.to_string()),
        "job_name": row.job_name,
        "attempt": row.attempt.map(|attempt| attempt.to_string()),
        "name": row.name,
        "state": row.state.as_str(),
        "manifest_version": row.manifest_version,
        "entries": row.entries,
        "bytes": row.bytes,
        "class": row.class,
        "charged_bytes": row.charged_bytes,
        "retain_until_ms": row.retain_until_ms.0,
        "pinned_ms": row.pinned_ms.map(|p| p.0),
        "created_ms": row.created_ms.0,
        "failure": row.failure,
    });
    if let Some(uploader) = &row.uploader {
        body["uploader"] = json!({
            "user_id": uploader.user.to_string(),
            "display_name": uploader.display_name,
        });
    }
    body
}

/// Pin keeps an artifact past its deadline (and its bytes counted) until an administrator unpins it;
/// unpinning puts the stored deadline back into effect.
fn artifact_pin(state: &State, request: &mut Request, run: &str, art: &str, pin: bool) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::ARTIFACTS_READ)?;
    auth::require_scope(&who, Scopes::TENANT_ADMIN)?;
    let (run, art): (RunId, ArtifactId) = (id(run, "run")?, id(art, "artifact")?);
    let authority = who.authority();
    let pinned = state
        .store
        .writer()
        .write(move |tx| {
            let tenant = lookup::run_tenant(tx, run)?;
            if authz::require_tenant_admin(tx, who.principal, tenant).is_err() {
                // Only somebody who can read the run learns that it is there.
                let repo = lookup::run_repo(tx, run)?;
                authz::require_repo(tx, who.principal, repo, Permissions::READ)?;
                return Err(StoreError::Forbidden);
            }
            if pin {
                Ok(Some(sentinel_store::retention::pin(
                    tx,
                    &authority,
                    tenant,
                    run,
                    art,
                    UnixMillis::now(),
                )?))
            } else {
                sentinel_store::retention::unpin(tx, &authority, tenant, run, art)?;
                Ok(None)
            }
        })
        .map_err(store_error)?;
    ok(json!({ "pinned_ms": pinned.map(|at| at.0) }))
}

fn upload_json(upload: UploadId, status: &sentinel_store::objects::UploadStatus) -> Value {
    json!({
        "upload": upload.to_string(),
        "state": match status.state {
            sentinel_store::objects::UploadState::Open => "open",
            sentinel_store::objects::UploadState::Committed => "committed",
            sentinel_store::objects::UploadState::Aborted => "aborted",
        },
        "declared_len": status.declared_len,
        "received": status.received,
        "ranges": status.ranges.iter().map(|(s, e)| json!([s, e])).collect::<Vec<_>>(),
        "expires_ms": status.expires_ms,
    })
}

fn upload_begin(state: &State, request: &mut Request, slug: &str) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::RUNS_WRITE)?;
    let body: UploadBody = parse(&body(request)?)?;
    let digest = body
        .digest
        .map(|text| {
            Digest::parse(&text).map_err(|_| err(ErrorCode::InvalidRequest, "malformed digest"))
        })
        .transpose()?;
    let ttl = body
        .ttl_ms
        .unwrap_or(sentinel_store::objects::MAX_UPLOAD_TTL_MS);
    let (name, principal, len) = (slug.to_owned(), who.principal, body.len);
    let scope = move |c: &sentinel_store::Connection| {
        let tenant = authz::member_tenant_by_slug(c, principal, &name)?;
        authz::require_tenant_member(c, principal, tenant, true)?;
        Ok(tenant)
    };
    state.store.read(&scope).map_err(store_error)?;
    let staged = state.objects.stage_upload(len).map_err(store_error)?;
    let objects = Arc::clone(&state.objects);
    let upload = state
        .store
        .writer()
        .write(move |tx| {
            let tenant = scope(tx)?;
            objects.open_upload(tx, staged, tenant, digest, ttl, UnixMillis::now())
        })
        .map_err(|e| {
            // The tenant's caches give way before an upload is refused for good: the eviction runs outside the
            // writer, and a retry is admitted once the tenant's workers reported what they removed.
            if matches!(e, sentinel_store::Error::QuotaExceeded)
                && let Ok(tenant) = state
                    .store
                    .read(|c| authz::member_tenant_by_slug(c, principal, slug))
            {
                state.controller.upload_refused(tenant, len);
            }
            store_error(e)
        })?;
    let status = state
        .store
        .read(|c| {
            let tenant = state.objects.upload_owner(c, upload)?;
            state.objects.upload(c, tenant, upload)
        })
        .map_err(store_error)?;
    Ok(Reply::Json(201, upload_json(upload, &status), Vec::new()))
}

fn upload_status(state: &State, request: &mut Request, upload: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_WRITE)?;
    let upload: UploadId = id(upload, "upload")?;
    let tenant = upload_tenant(state, who.principal, upload, true)?;
    let status = state
        .store
        .read(|c| state.objects.upload(c, tenant, upload))
        .map_err(store_error)?;
    ok(upload_json(upload, &status))
}

fn upload_chunk(state: &State, request: &mut Request, upload: &str, query: &str) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::RUNS_WRITE)?;
    let upload: UploadId = id(upload, "upload")?;
    let tenant = upload_tenant(state, who.principal, upload, true)?;
    let offset: u64 = query_param(query, "offset")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| err(ErrorCode::InvalidRequest, "offset query parameter required"))?;
    let _slot = slot(state, tenant)?;
    let bytes = body_limit(request, MAX_UPLOAD_CHUNK)?;
    if bytes.is_empty() {
        return Err(err(ErrorCode::InvalidRequest, "empty chunk"));
    }
    let written = state
        .store
        .read(|c| state.objects.upload_session(c, tenant, upload))
        .and_then(|session| {
            state
                .objects
                .write_chunk(session, offset, &bytes, UnixMillis::now())
        })
        .map_err(store_error)?;
    let chunk = match written {
        Touch::Ready(chunk) => chunk,
        Touch::Expired => return Err(retire_expired(state, tenant, upload)),
    };
    let objects = Arc::clone(&state.objects);
    let received = state
        .store
        .writer()
        .write(move |tx| objects.record_chunk(tx, chunk))
        .map_err(store_error)?;
    ok(json!({ "upload": upload.to_string(), "received": received }))
}

/// Retire in its own transaction: inside the refused request's, it would roll back.
fn retire_expired(state: &State, tenant: TenantId, upload: UploadId) -> ApiError {
    let objects = Arc::clone(&state.objects);
    if let Ok(true) = state
        .store
        .writer()
        .write(move |tx| objects.retire_expired(tx, tenant, upload, UnixMillis::now()))
    {
        state.objects.drop_upload(upload);
    }
    err(ErrorCode::InvalidRequest, "invalid upload expired")
}

fn upload_commit(state: &State, request: &mut Request, upload: &str) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::RUNS_WRITE)?;
    let upload: UploadId = id(upload, "upload")?;
    let tenant = upload_tenant(state, who.principal, upload, true)?;
    let _slot = slot(state, tenant)?;
    let prepared = state
        .store
        .read(|c| state.objects.upload_session(c, tenant, upload))
        .and_then(|session| state.objects.prepare_seal(session, UnixMillis::now()))
        .map_err(store_error)?;
    let plan = match prepared {
        Touch::Ready(plan) => plan,
        Touch::Expired => return Err(retire_expired(state, tenant, upload)),
    };
    let objects = Arc::clone(&state.objects);
    let digest = state
        .store
        .writer()
        .write(move |tx| objects.finish_seal(tx, plan))
        .map_err(store_error)?;
    ok(json!({ "upload": upload.to_string(), "digest": digest.to_string() }))
}

fn upload_abort(state: &State, request: &mut Request, upload: &str) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::RUNS_WRITE)?;
    let upload: UploadId = id(upload, "upload")?;
    let tenant = upload_tenant(state, who.principal, upload, true)?;
    let objects = Arc::clone(&state.objects);
    state
        .store
        .writer()
        .write(move |tx| objects.abort_upload(tx, tenant, upload))
        .map_err(store_error)?;
    ok(json!({ "upload": upload.to_string(), "aborted": true }))
}

/// One file of an artifact an authorized client is recording: bytes it already holds as a
/// committed object, put there through an upload session.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachEntry {
    path: String,
    digest: String,
    len: u64,
    #[serde(default)]
    mode: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachBody {
    name: String,
    entries: Vec<AttachEntry>,
    #[serde(default)]
    class: Option<String>,
    #[serde(default)]
    retain_secs: Option<u64>,
}

/// The entries of an attach request, validated before the manifest is written: a path the manifest
/// would refuse, an unparsable digest, an entry count or size past the artifact bounds are all
/// `invalid_request`, so a malformed request never stages a manifest.
fn attach_entries(
    entries: &[AttachEntry],
) -> Result<Vec<sentinel_store::objects::Entry>, ApiError> {
    use sentinel_protocol::limits::{MAX_ARTIFACT_BYTES, MAX_ARTIFACT_ENTRIES};
    if entries.is_empty() || entries.len() > MAX_ARTIFACT_ENTRIES {
        return Err(err(ErrorCode::InvalidRequest, "invalid artifact entries"));
    }
    let mut out = Vec::with_capacity(entries.len());
    let mut total = 0u64;
    for entry in entries {
        let digest = Digest::parse(&entry.digest)
            .map_err(|_| err(ErrorCode::InvalidRequest, "malformed digest"))?;
        if !sentinel_store::objects::valid_entry_path(&entry.path) {
            return Err(err(ErrorCode::InvalidRequest, "invalid entry path"));
        }
        total = total.saturating_add(entry.len);
        out.push(sentinel_store::objects::Entry {
            path: entry.path.clone(),
            digest,
            len: entry.len,
            mode: entry.mode.unwrap_or(0o644) & 0o777,
        });
    }
    if total > MAX_ARTIFACT_BYTES {
        return Err(err(ErrorCode::InvalidRequest, "artifact too large"));
    }
    Ok(out)
}

/// The tenant and repository of the run an artifact is attached to, for a caller who may put it there. A name the
/// run already holds is a conflict.
fn attach_scope(
    c: &sentinel_store::Connection,
    principal: Principal,
    run: RunId,
    name: &str,
) -> sentinel_store::Result<(TenantId, RepoId)> {
    let repo = lookup::run_repo(c, run)?;
    let tenant = authz::require_repo(c, principal, repo, Permissions::RUN)?;
    if artifacts::run_upload_exists(c, run, name)? {
        return Err(StoreError::Conflict);
    }
    Ok((tenant, repo))
}

/// Records one artifact from objects the tenant already holds — bytes that went through the
/// existing upload sessions — and answers the row it wrote. It names its run and its uploader and carries
/// no attempt, so it cannot stand in for a job's declared required artifact. The repository quota counts the
/// class's charge and the run's budget its bytes.
fn run_artifact_attach(state: &State, request: &mut Request, run: &str) -> Route {
    let run: RunId = id(run, "run")?;
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::ARTIFACTS_WRITE)?;
    let body: AttachBody = parse(&body(request)?)?;
    if body.name.is_empty()
        || body.name.len() > artifacts::MAX_NAME
        || body.name.bytes().any(|b| b < 32 || b == 127)
    {
        return Err(err(ErrorCode::InvalidRequest, "invalid artifact name"));
    }
    let entries = attach_entries(&body.entries)?;
    let bytes: u64 = entries.iter().map(|entry| entry.len).sum();
    let ceiling = sentinel_store::retention::MAX_RETENTION_MS / 1_000;
    if body
        .retain_secs
        .is_some_and(|secs| secs == 0 || secs > u64::try_from(ceiling).unwrap_or(0))
    {
        return Err(err(ErrorCode::InvalidRequest, "retain_secs out of range"));
    }
    let deployment = state.objects.deployment();
    let objects = Arc::clone(&state.objects);
    let principal = who.principal;
    let uploader = who.user;
    let name = body.name;
    let class = body.class;
    let requested = body.retain_secs;
    let (tenant, _) = state
        .store
        .read(|c| attach_scope(c, principal, run, &name))
        .map_err(store_error)?;
    let manifest = artifacts::run_manifest_name(run, &name);
    // Written and synced before the transaction, so no other write waits for this one's disk.
    let staged = state
        .objects
        .stage_manifest(
            tenant,
            sentinel_store::objects::Kind::Artifact,
            &manifest,
            &entries,
        )
        .map_err(store_error)?;
    let count = entries.len() as u64;
    let (slug, row) = state
        .store
        .writer()
        .write(move |tx| {
            let now = UnixMillis::now();
            // Everything the read decided is decided again here: a grant, a name or a slug may have moved since.
            let (tenant, repo) = attach_scope(tx, principal, run, &name)?;
            if !staged.is_for(tenant, &manifest) {
                return Err(StoreError::Conflict);
            }
            let charge = artifacts::charge(tx, class.as_deref(), bytes)?;
            sentinel_store::retention::check_repo(tx, &deployment, tenant, repo, charge.charged)?;
            if artifacts::run_bytes(tx, tenant, run)?.saturating_add(bytes)
                > deployment.run_artifact_bytes
            {
                // The run budget is the artifact's logical size, charged before the row commits.
                return Err(StoreError::QuotaExceeded);
            }
            // The deadline is the request's, or the effective artifact retention of the repository;
            // the insert trigger narrows it further to the class's maximum age.
            let effective =
                sentinel_store::retention::effective(tx, &deployment, tenant, Some(repo))?;
            let retain_until = UnixMillis(
                now.0
                    + requested
                        .and_then(|secs| i64::try_from(secs).ok())
                        .map_or(effective.artifact_retention_ms, |secs| secs * 1_000),
            );
            // The manifest commits in the row's own transaction, so a captured row always names one
            // committed manifest; a row the insert refuses leaves only that manifest's file behind,
            // which the orphan sweep collects once its grace has passed.
            let version = objects.commit_staged_manifest(tx, staged)?;
            let id = artifacts::record_upload(
                tx,
                tenant,
                run,
                &name,
                &charge,
                version,
                count,
                bytes,
                retain_until,
                uploader,
                now,
            )?;
            let row = artifacts::get(tx, tenant, run, id)?;
            let slug = lookup::tenant_slug(tx, tenant)?;
            Ok((slug, row))
        })
        .map_err(store_error)?;
    let mut body = artifact_json(&row);
    body["tenant"] = Value::String(slug);
    Ok(Reply::Json(201, body, Vec::new()))
}

fn byte_range(spec: &str, len: u64) -> Result<(u64, u64), ApiError> {
    let invalid = || err(ErrorCode::InvalidRequest, "unsatisfiable range");
    let spec = spec.strip_prefix("bytes=").ok_or_else(invalid)?;
    if spec.contains(',') {
        return Err(err(
            ErrorCode::InvalidRequest,
            "multiple ranges unsupported",
        ));
    }
    let (a, b) = spec.split_once('-').ok_or_else(invalid)?;
    let (start, end) = if a.is_empty() {
        let n: u64 = b.parse().map_err(|_| invalid())?;
        if n == 0 || len == 0 {
            return Err(invalid());
        }
        (len.saturating_sub(n), len)
    } else {
        let start: u64 = a.parse().map_err(|_| invalid())?;
        let end = if b.is_empty() {
            len
        } else {
            b.parse::<u64>()
                .map_err(|_| invalid())?
                .checked_add(1)
                .ok_or_else(invalid)?
                .min(len)
        };
        (start, end)
    };
    if start >= end {
        return Err(invalid());
    }
    Ok((start, end))
}

/// The whole artifact as one archive, generated from the stored manifest as the body streams: nothing is staged on
/// disk, and the length is stated up front so a damaged entry truncates the body instead of completing it.
fn artifact_archive(
    state: &State,
    request: &mut Request,
    run: &str,
    art: &str,
    query: &str,
) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::ARTIFACTS_READ)?;
    let format = match query_param(query, "format") {
        None => Format::Tar,
        Some(text) => Format::parse(text)
            .ok_or_else(|| err(ErrorCode::InvalidRequest, "format is tar or zip"))?,
    };
    let (run, art): (RunId, ArtifactId) = (id(run, "run")?, id(art, "artifact")?);
    let (tenant, row, manifest) = state
        .store
        .read(|c| {
            let repo = lookup::run_repo(c, run)?;
            let (tenant, _) = authz::require_repo_slug(c, who.principal, repo, Permissions::READ)?;
            let row = artifacts::get(c, tenant, run, art)?;
            // Retention is re-checked here and not only by the sweep: an artifact past its deadline is gone to the
            // client from the moment it is due, whatever the maintenance pass has reached. A pin holds it.
            if row.pinned_ms.is_none() && row.retain_until_ms <= UnixMillis::now() {
                return Err(StoreError::NotFound);
            }
            let Some(version) = row.manifest_version else {
                return Err(StoreError::NotFound);
            };
            let manifest = state.objects.manifest(
                c,
                tenant,
                sentinel_store::objects::Kind::Artifact,
                &row.manifest(),
                Some(version),
            )?;
            Ok((tenant, row, manifest))
        })
        .map_err(store_error)?;
    archive_reply(state, tenant, &row, manifest, format)
}

/// Streams one artifact's archive, from the manifest alone.
fn archive_reply(
    state: &State,
    tenant: TenantId,
    row: &artifacts::Row,
    manifest: sentinel_store::objects::Manifest,
    format: Format,
) -> Route {
    let objects = Arc::clone(&state.objects);
    let mut archive = Archive::new(
        format,
        manifest.entries,
        manifest.created_ms.0,
        Box::new(move |entry| {
            objects
                .open_entry(tenant, entry.digest)
                .map(|reader| Box::new(reader) as Box<dyn Read + Send>)
                .map_err(|_| std::io::Error::other("entry unavailable"))
        }),
    );
    // The first entry opens here, so one that cannot be read at all is a response, not a truncated body.
    archive
        .prime()
        .map_err(|_| err(ErrorCode::Internal, "controller fault"))?;
    let len = archive.len();
    let slot = slot(state, tenant)?;
    let headers = vec![
        header("content-type", format.content_type()),
        header(
            "content-disposition",
            &format!(
                "attachment; filename=\"{}\"",
                archive_file_name(row, format)
            ),
        ),
        header("x-content-type-options", "nosniff"),
    ];
    Ok(Reply::Stream(
        200,
        Box::new(Held {
            inner: archive,
            _slot: slot,
        }),
        len,
        headers,
    ))
}

/// The download's file name: the job's and the artifact's own names, cut to what a manifest name may hold and
/// stripped of anything that is not a plain file-name character.
fn archive_file_name(row: &artifacts::Row, format: Format) -> String {
    let owner = row.owner_label();
    let mut name = String::with_capacity(owner.len() + row.name.len() + 8);
    for (at, part) in [owner, row.name.as_str()].into_iter().enumerate() {
        if at > 0 {
            name.push('-');
        }
        for c in part.chars() {
            name.push(match c {
                'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' => c,
                _ => '_',
            });
        }
    }
    name.truncate(200);
    name.push('.');
    name.push_str(format.extension());
    name
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkBody {
    #[serde(default)]
    entry: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    expires_secs: Option<u64>,
}

/// Mints a short-lived link for one artifact — a whole archive or one entry of it — for a caller who could download
/// it now. The response is the only place the token appears.
fn artifact_link(state: &State, request: &mut Request, run: &str, art: &str) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::ARTIFACTS_READ)?;
    let Some(key) = state.secret_key.as_deref() else {
        return Err(err(
            ErrorCode::Forbidden,
            "download links require sealed secret storage",
        ));
    };
    let (run, art): (RunId, ArtifactId) = (id(run, "run")?, id(art, "artifact")?);
    let body: LinkBody = parse(&body(request)?)?;
    let secs = body.expires_secs.unwrap_or(download_link::DEFAULT_SECS);
    if !(1..=download_link::MAX_SECS).contains(&secs) {
        return Err(err(
            ErrorCode::InvalidRequest,
            "expires_secs is from 1 to 3600",
        ));
    }
    let target = match (body.entry, body.format) {
        (Some(_), Some(_)) => {
            return Err(err(
                ErrorCode::InvalidRequest,
                "an entry link takes no format",
            ));
        }
        (Some(path), None) if path.is_empty() || path.len() > download_link::MAX_PATH => {
            return Err(err(ErrorCode::InvalidRequest, "invalid entry path"));
        }
        (Some(path), None) => download_link::Target::Entry(path),
        (None, Some(format)) => download_link::Target::Archive(
            Format::parse(&format)
                .ok_or_else(|| err(ErrorCode::InvalidRequest, "format is tar or zip"))?,
        ),
        (None, None) => download_link::Target::Archive(Format::Tar),
    };
    let tenant = state
        .store
        .read(|c| {
            let repo = lookup::run_repo(c, run)?;
            let (tenant, _) = authz::require_repo_slug(c, who.principal, repo, Permissions::READ)?;
            let row = artifacts::get(c, tenant, run, art)?;
            // A link is minted only while the artifact is downloadable: past its deadline unless a pin holds it, or
            // with no manifest, there is nothing it could redeem to.
            if row.pinned_ms.is_none() && row.retain_until_ms <= UnixMillis::now() {
                return Err(StoreError::NotFound);
            }
            let Some(version) = row.manifest_version else {
                return Err(StoreError::NotFound);
            };
            if let download_link::Target::Entry(path) = &target {
                let manifest = state.objects.manifest(
                    c,
                    tenant,
                    sentinel_store::objects::Kind::Artifact,
                    &row.manifest(),
                    Some(version),
                )?;
                if !manifest.entries.iter().any(|entry| entry.path == *path) {
                    return Err(StoreError::NotFound);
                }
            }
            Ok(tenant)
        })
        .map_err(store_error)?;
    let link = download_link::Link {
        tenant,
        artifact: art,
        target,
        expires_ms: UnixMillis::now().0 + i64::try_from(secs * 1_000).unwrap_or(i64::MAX),
    };
    let token = download_link::mint(key, &link, key.active_id());
    ok(json!({
        "url": format!("{}/dl/{token}", state.oauth.issuer),
        "expires_ms": link.expires_ms,
    }))
}

/// Redeems a link. Every refusal — a forged, expired, old-epoch, cross-tenant or retired-artifact token — is the same
/// `not_found`, and the access log keeps a digest of the token rather than the token.
fn redeem_link(state: &State, token: &str) -> Route {
    let now = UnixMillis::now();
    let link = state
        .secret_key
        .as_deref()
        .and_then(|key| download_link::verify(key, token, now, key.active_id()));
    let Some(link) = link else {
        log_link(token, None, "refused");
        return Err(err(ErrorCode::NotFound, "not found"));
    };
    let (row, manifest) = match state.store.read(|c| {
        let row = artifacts::for_link(c, link.tenant, link.artifact)?;
        // Retention and tenant status are re-checked at redemption: minting authorized a caller once, and this is what
        // makes a link worthless from the moment its artifact is due unless a pin holds it, whatever happens to the
        // minting session.
        if row.pinned_ms.is_none() && row.retain_until_ms <= now {
            return Err(StoreError::NotFound);
        }
        let Some(version) = row.manifest_version else {
            return Err(StoreError::NotFound);
        };
        let manifest = state.objects.manifest(
            c,
            link.tenant,
            sentinel_store::objects::Kind::Artifact,
            &row.manifest(),
            Some(version),
        )?;
        Ok((row, manifest))
    }) {
        Ok(found) => found,
        Err(error) => {
            log_link(token, Some(link.target.label()), "refused");
            return Err(store_error(error));
        }
    };
    let reply = match &link.target {
        download_link::Target::Archive(format) => {
            archive_reply(state, link.tenant, &row, manifest, *format)
        }
        download_link::Target::Entry(path) => {
            let Some(entry) = manifest.entries.iter().find(|entry| entry.path == *path) else {
                log_link(token, Some(link.target.label()), "refused");
                return Err(err(ErrorCode::NotFound, "not found"));
            };
            entry_reply(state, link.tenant, entry)
        }
    };
    log_link(
        token,
        Some(link.target.label()),
        if reply.is_ok() { "served" } else { "refused" },
    );
    reply
}

/// One entry's bytes, verified while they stream exactly as a whole-object download is.
fn entry_reply(state: &State, tenant: TenantId, entry: &sentinel_store::objects::Entry) -> Route {
    let reader = state
        .objects
        .open_entry(tenant, entry.digest)
        .map_err(|_| err(ErrorCode::Internal, "controller fault"))?;
    let slot = slot(state, tenant)?;
    let headers = vec![
        header(
            "content-disposition",
            &format!("attachment; filename=\"{}\"", entry_file_name(&entry.path)),
        ),
        header("x-content-type-options", "nosniff"),
    ];
    Ok(Reply::Stream(
        200,
        Box::new(Verified {
            inner: Box::new(reader) as Box<dyn Read + Send>,
            left: entry.len,
            hasher: blake3::Hasher::new(),
            digest: entry.digest,
            _slot: slot,
        }),
        entry.len,
        headers,
    ))
}

/// An entry's file name: its last path component, stripped of anything that is not a plain file-name character.
fn entry_file_name(path: &str) -> String {
    let base = path
        .rmatch_indices('/')
        .next()
        .map_or(path, |(at, _)| &path[at + 1..]);
    let mut name: String = base
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' => c,
            _ => '_',
        })
        .collect();
    name.truncate(200);
    if name.is_empty() {
        name.push_str("entry");
    }
    name
}

/// One access-log record per redemption attempt, accepted or refused. The token never enters it: the digest
/// correlates a mint with its redemption and cannot be spent.
fn log_link(token: &str, target: Option<&'static str>, outcome: &'static str) {
    let digest = download_link::digest(token);
    tracing::info!(
        event = "download_link",
        token_digest = digest.as_str(),
        target = target.unwrap_or("-"),
        outcome,
        "short-lived download link"
    );
}

fn object_download(state: &State, request: &mut Request, slug: &str, digest: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::ARTIFACTS_READ)?;
    let digest =
        Digest::parse(digest).map_err(|_| err(ErrorCode::InvalidRequest, "malformed digest"))?;
    let (slug, principal) = (slug.to_owned(), who.principal);
    let (tenant, (mut reader, len)) = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, principal, &slug)?;
            authz::require_object_read(c, principal, tenant, digest.as_bytes())?;
            Ok((tenant, state.objects.open_read(c, tenant, digest)?))
        })
        .map_err(store_error)?;
    let slot = slot(state, tenant)?;
    let tag = digest.to_string();
    let mut headers = vec![
        header("accept-ranges", "bytes"),
        header("etag", &format!("\"{tag}\"")),
    ];
    match header_value(request, "range") {
        None => Ok(Reply::Stream(
            200,
            Box::new(Verified {
                inner: reader,
                left: len,
                hasher: blake3::Hasher::new(),
                digest,
                _slot: slot,
            }),
            len,
            headers,
        )),
        Some(spec) => {
            let (start, end) = byte_range(spec, len)?;
            reader
                .seek(SeekFrom::Start(start))
                .map_err(|_| err(ErrorCode::Internal, "controller fault"))?;
            headers.push(header(
                "content-range",
                &format!("bytes {start}-{}/{len}", end - 1),
            ));
            Ok(Reply::Stream(
                206,
                Box::new(Held {
                    inner: reader.take(end - start),
                    _slot: slot,
                }),
                end - start,
                headers,
            ))
        }
    }
}

pub(crate) struct Held<R, S> {
    pub(crate) inner: R,
    pub(crate) _slot: S,
}

impl<R: Read, S> Read for Held<R, S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

struct Verified<R> {
    inner: R,
    left: u64,
    hasher: blake3::Hasher,
    digest: Digest,
    _slot: Share,
}

impl<R: Read> Read for Verified<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let got = self.inner.read(&mut buf[..want])?;
        if got == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "object shorter than recorded",
            ));
        }
        self.hasher.update(&buf[..got]);
        self.left -= got as u64;
        if self.left == 0 && self.hasher.finalize().as_bytes() != self.digest.as_bytes() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "object content does not match its digest",
            ));
        }
        Ok(got)
    }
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
