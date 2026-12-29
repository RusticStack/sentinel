//! Deleting an organization's logs or artifacts before their time: what it would take, asking for it, calling it off.
//!
//! An administrator of the organization asks under `/tenants`, one of the platform under `/admin/tenants`.

use sentinel_core::{CleanupId, UnixMillis};
use sentinel_protocol::error::{ApiError, ErrorCode};
use sentinel_store::{
    Error as StoreError, Transaction, auth as authz, cleanup, lookup, mfa, retention, views,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Route, admin, body, err, id, ok, parse, query_param, store_error};
use crate::{
    State,
    auth::{Identity, Via},
    http::Request,
};

const DAY_MS: i64 = 86_400_000;
/// Repositories a preview names.
const REPOS_NAMED: usize = 20;
/// Requests a storage page lists.
pub(super) const LISTED: u32 = 10;

pub(super) fn route(
    state: &State,
    request: &mut Request,
    method: &str,
    parts: &[&str],
    query: &str,
) -> Option<Route> {
    Some(match (method, parts) {
        ("GET", ["api", "v1", "tenants", slug, "storage", "cleanups"]) => {
            preview(state, request, false, slug, query)
        }
        ("POST", ["api", "v1", "tenants", slug, "storage", "cleanups"]) => {
            start(state, request, false, slug)
        }
        ("DELETE", ["api", "v1", "tenants", slug, "storage", "cleanups", id]) => {
            call_off(state, request, false, slug, id)
        }
        ("GET", ["api", "v1", "admin", "tenants", slug, "storage", "cleanups"]) => {
            preview(state, request, true, slug, query)
        }
        ("POST", ["api", "v1", "admin", "tenants", slug, "storage", "cleanups"]) => {
            start(state, request, true, slug)
        }
        (
            "DELETE",
            [
                "api",
                "v1",
                "admin",
                "tenants",
                slug,
                "storage",
                "cleanups",
                id,
            ],
        ) => call_off(state, request, true, slug, id),
        _ => return None,
    })
}

/// Who asks, once it is certain that they may delete there: a stranger learns nothing from what is wrong with their request.
fn admitted(
    state: &State,
    request: &Request,
    platform: bool,
    mutation: bool,
    slug: &str,
) -> Result<Identity, ApiError> {
    let who = if platform {
        admin::platform(state, request, mutation)?
    } else {
        admin::tenant_admin(state, request, mutation)?
    };
    let by = (who.authority(), who.principal);
    state
        .store
        .read(|c| tenant_of(c, &by, platform, slug))
        .map_err(store_error)?;
    Ok(who)
}

/// The organization, once it is certain that the caller may delete there.
fn tenant_of(
    conn: &sentinel_store::Connection,
    who: &(authz::Authority, sentinel_core::auth::Principal),
    platform: bool,
    slug: &str,
) -> sentinel_store::Result<sentinel_core::TenantId> {
    if platform {
        return views::tenant_for_platform(conn, who.0, slug);
    }
    let tenant = authz::member_tenant_by_slug(conn, who.1, slug)?;
    authz::require_tenant_admin(conn, who.1, tenant)?;
    Ok(tenant)
}

fn kind_of(text: Option<&str>) -> Result<cleanup::Kind, ApiError> {
    text.and_then(cleanup::Kind::parse)
        .ok_or_else(|| err(ErrorCode::InvalidRequest, "kind must be logs or artifacts"))
}

/// Reads what a deletion would take, which can be seconds: one at a time for each organization, and no longer than the client
/// waits for it.
fn counted<T>(
    state: &State,
    request: &Request,
    whose: impl Into<Option<sentinel_core::TenantId>>,
    read: impl FnOnce(&sentinel_store::Connection) -> sentinel_store::Result<T>,
) -> Result<T, ApiError> {
    let _turn = state.previews.take(whose).ok_or_else(|| {
        err(
            ErrorCode::RateLimited,
            // Whose count it waits for may be another organization's, which nobody is told of.
            "this cannot be counted just now; retry",
        )
        .with_detail("retry_after_ms", 1_000)
    })?;
    state
        .store
        .read_unless(request.peer_watch(), read)
        .map_err(|e| {
            if request.peer_gone() {
                err(ErrorCode::InvalidRequest, "the client went away")
            } else {
                store_error(e)
            }
        })
}

fn preview(state: &State, request: &Request, platform: bool, slug: &str, query: &str) -> Route {
    let who = admitted(state, request, platform, false, slug)?;
    let kind = kind_of(query_param(query, "kind"))?;
    let days = query_param(query, "older_than_days")
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|days| (1..=3650).contains(days))
        .ok_or_else(|| {
            err(
                ErrorCode::InvalidRequest,
                "older_than_days must be 1 to 3650",
            )
        })?;
    let repo = form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == "repo")
        .map(|(_, value)| value.into_owned());
    let before = UnixMillis(UnixMillis::now().0 - days * DAY_MS);
    let who = (who.authority(), who.principal);
    let scope = state
        .store
        .read(|c| {
            let tenant = tenant_of(c, &who, platform, slug)?;
            let repo = repo
                .map(|name| lookup::repo_by_name(c, tenant, &name))
                .transpose()?;
            Ok(cleanup::Scope {
                tenant,
                repo,
                kind,
                before,
            })
        })
        .map_err(store_error)?;
    let found = counted(state, request, scope.tenant, |c| {
        cleanup::preview(c, &scope)
    })?;
    ok(json!({
        "kind": kind.as_str(),
        "before_ms": before.0,
        "items": found.items,
        "bytes": found.bytes,
        "runs": found.runs,
        "pinned": found.pinned,
        "oldest_ms": found.oldest.map(|at| at.0),
        "newest_ms": found.newest.map(|at| at.0),
        "repos": found.repos.iter().take(REPOS_NAMED).map(|(name, items, bytes)| json!({
            "name": name, "items": items, "bytes": bytes,
        })).collect::<Vec<_>>(),
        "more_repos": found.repos.len().saturating_sub(REPOS_NAMED),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartBody {
    kind: String,
    #[serde(default)]
    repo: Option<String>,
    /// As the preview gave it, so that nothing goes that was not in it.
    before_ms: i64,
    /// The name of the repository, or of the organization when it is about all of them.
    confirm: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    code: Option<String>,
    /// `totp` unless stated, or `recovery`.
    #[serde(default)]
    method: Option<String>,
}

fn start(state: &State, request: &mut Request, platform: bool, slug: &str) -> Route {
    let who = admitted(state, request, platform, true, slug)?;
    // Only somebody signed in can prove who they are. The machine's administrator has the command line.
    if who.via != Via::Session {
        return Err(store_error(StoreError::StepUpRequired));
    }
    let wanted: StartBody = parse(&body(request)?)?;
    let kind = kind_of(Some(&wanted.kind))?;
    if wanted.confirm != wanted.repo.as_deref().unwrap_or(slug) {
        return Err(err(
            ErrorCode::InvalidRequest,
            "confirm must be the name of what is cleaned up",
        )
        .with_detail("field", "confirm"));
    }
    let scope = {
        let who = (who.authority(), who.principal);
        let (slug, repo) = (slug.to_owned(), wanted.repo.clone());
        move |conn: &sentinel_store::Connection| {
            let tenant = tenant_of(conn, &who, platform, &slug)?;
            let repo = repo
                .as_ref()
                .map(|name| lookup::repo_by_name(conn, tenant, name))
                .transpose()?;
            Ok::<_, StoreError>(cleanup::Scope {
                tenant,
                repo,
                kind,
                before: UnixMillis(wanted.before_ms),
            })
        }
    };
    // Before the proof: a code is spent by it.
    state.store.read(&scope).map_err(store_error)?;
    prove(state, request, &wanted)?;
    let authority = who.authority();
    let asker = cleanup::Asker {
        user: Some(who.user),
        platform,
    };
    let now = UnixMillis::now();
    let id = state
        .store
        .writer()
        .write(move |tx: &Transaction<'_>| {
            let scope = scope(tx)?;
            cleanup::request(tx, &authority, asker, &scope, now)
        })
        .map_err(store_error)?;
    ok(json!({ "id": id.to_string(), "starts_ms": now.0 + cleanup::DELAY_MS }))
}

fn prove(state: &State, request: &Request, given: &StartBody) -> Result<(), ApiError> {
    let sized = |text: &Option<String>| text.as_ref().is_none_or(|t| (1..=1024).contains(&t.len()));
    if !sized(&given.password) || !sized(&given.code) {
        return Err(err(ErrorCode::InvalidRequest, "invalid proof"));
    }
    let code = match (given.code.as_deref(), given.method.as_deref()) {
        (None, _) => None,
        (Some(code), None | Some("totp")) => Some(mfa::Proof::Totp(code)),
        (Some(code), Some("recovery")) => Some(mfa::Proof::Recovery(code)),
        _ => {
            return Err(err(
                ErrorCode::InvalidRequest,
                "method must be totp or recovery",
            ));
        }
    };
    super::account::admit(state, request)?;
    let refused = admin::prove_again(
        state,
        request,
        given.password.as_deref().map(str::as_bytes),
        code,
    )?;
    let Some(refused) = refused else {
        crate::oauth::login_succeeded(state, request);
        return Ok(());
    };
    let (reason, message) = match refused {
        mfa::Refused::Password => ("wrong_password", "that password was not accepted"),
        mfa::Refused::Code => ("wrong_code", "that code was not accepted"),
    };
    Err(err(ErrorCode::Forbidden, message).with_detail("reason", reason))
}

fn call_off(state: &State, request: &Request, platform: bool, slug: &str, cleanup: &str) -> Route {
    let who = admitted(state, request, platform, true, slug)?;
    let cleanup: CleanupId = id(cleanup, "cleanup")?;
    let asker = cleanup::Asker {
        user: Some(who.user),
        platform,
    };
    let who = (who.authority(), who.principal);
    let slug = slug.to_owned();
    state
        .store
        .writer()
        .write(move |tx| {
            let tenant = tenant_of(tx, &who, platform, &slug)?;
            cleanup::call_off(tx, asker, tenant, cleanup, UnixMillis::now())
        })
        .map_err(store_error)?;
    ok(json!({ "called_off": true }))
}

fn by_json(by: &cleanup::By) -> Value {
    json!({ "name": by.name, "platform": by.platform })
}

pub(super) fn list_json(cleanups: &[cleanup::Cleanup]) -> Value {
    cleanups
        .iter()
        .map(|c| {
            json!({
                "id": c.id.to_string(),
                "kind": c.kind.as_str(),
                "repo": c.repo,
                "before_ms": c.before.0,
                "by": by_json(&c.by),
                "created_ms": c.created.0,
                "starts_ms": c.starts.0,
                "state": match c.state {
                    cleanup::State::Open => "open",
                    cleanup::State::Done => "done",
                    cleanup::State::CalledOff => "called_off",
                },
                "items": c.items,
                "bytes": c.bytes,
                "ended_ms": c.ended.map(|at| at.0),
            })
        })
        .collect()
}

/// Null when the time of the log was over.
pub(crate) fn deleted_by(gone: &retention::Gone) -> Value {
    gone.by.as_ref().map_or(Value::Null, by_json)
}
