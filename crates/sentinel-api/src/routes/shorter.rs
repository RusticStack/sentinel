//! A shorter retention: what it would delete, what waits, and calling it off. It is set where the policy or the setting is.

use sentinel_core::UnixMillis;
use sentinel_protocol::error::{ApiError, ErrorCode};
use sentinel_store::{
    auth as authz, lookup, retention,
    shorter::{self, Level},
    views,
};
use serde_json::{Value, json};

use super::{Route, admin, cleanup, err, ok, query_param, store_error};
use crate::{State, auth::Identity, http::Request};

/// Who may set the time: of a repository an administrator of its organization, of the rest one of the platform.
#[derive(Clone, Copy)]
enum Whose<'a> {
    Platform,
    Tenant(&'a str),
    Repo(&'a str, &'a str),
}

pub(super) fn route(
    state: &State,
    request: &Request,
    method: &str,
    parts: &[&str],
    query: &str,
) -> Option<Route> {
    let whose = match (method, parts) {
        ("GET" | "DELETE", ["api", "v1", "admin", "storage", "shorter"]) => Whose::Platform,
        ("GET" | "DELETE", ["api", "v1", "admin", "tenants", slug, "storage", "shorter"]) => {
            Whose::Tenant(slug)
        }
        (
            "GET" | "DELETE",
            [
                "api",
                "v1",
                "tenants",
                slug,
                "repos",
                name,
                "storage",
                "shorter",
            ],
        ) => Whose::Repo(slug, name),
        _ => return None,
    };
    Some(if method == "GET" {
        preview(state, request, whose, query)
    } else {
        call_off(state, request, whose, query)
    })
}

fn admitted(
    state: &State,
    request: &Request,
    whose: Whose<'_>,
    mutation: bool,
) -> Result<Identity, ApiError> {
    match whose {
        Whose::Repo(..) => admin::tenant_admin(state, request, mutation),
        _ => admin::platform(state, request, mutation),
    }
}

fn level_of(
    conn: &sentinel_store::Connection,
    who: &Identity,
    whose: Whose<'_>,
) -> sentinel_store::Result<Level> {
    Ok(match whose {
        Whose::Platform => Level::Platform,
        Whose::Tenant(slug) => {
            Level::Tenant(views::tenant_for_platform(conn, who.authority(), slug)?)
        }
        Whose::Repo(slug, name) => {
            let tenant = authz::member_tenant_by_slug(conn, who.principal, slug)?;
            authz::require_tenant_admin(conn, who.principal, tenant)?;
            Level::Repo(tenant, lookup::repo_by_name(conn, tenant, name)?)
        }
    })
}

fn preview(state: &State, request: &Request, whose: Whose<'_>, query: &str) -> Route {
    let who = admitted(state, request, whose, false)?;
    let level = state
        .store
        .read(|c| level_of(c, &who, whose))
        .map_err(store_error)?;
    let kind = cleanup::kind_of(query_param(query, "kind"))?;
    let wanted = query_param(query, "retention_secs")
        .map(|secs| {
            secs.parse::<i64>()
                .ok()
                .and_then(|secs| secs.checked_mul(1_000))
                .filter(|ms| {
                    (retention::MIN_RETENTION_MS..=retention::MAX_RETENTION_MS).contains(ms)
                })
                .ok_or_else(|| {
                    err(
                        ErrorCode::InvalidRequest,
                        "retention_secs must be 3600 to 31622400",
                    )
                })
        })
        .transpose()?;
    let d = state.objects.deployment();
    let whose = match level {
        Level::Platform => None,
        Level::Tenant(tenant) | Level::Repo(tenant, _) => Some(tenant),
    };
    let (before, found) = cleanup::counted(state, request, whose, |c| {
        shorter::preview(c, &d, level, kind, wanted, UnixMillis::now())
    })?;
    ok(cleanup::preview_json(kind, before, &found))
}

fn call_off(state: &State, request: &Request, whose: Whose<'_>, query: &str) -> Route {
    let who = admitted(state, request, whose, true)?;
    let level = state
        .store
        .read(|c| level_of(c, &who, whose))
        .map_err(store_error)?;
    let kind = match query_param(query, "kind") {
        None => None,
        kind => Some(cleanup::kind_of(kind)?),
    };
    let authority = who.authority();
    state
        .store
        .writer()
        .write(move |tx| shorter::call_off(tx, &authority, level, kind, UnixMillis::now()))
        .map_err(store_error)?;
    ok(json!({ "called_off": true }))
}

pub(super) fn waiting_json(waiting: &[shorter::Waiting]) -> Value {
    waiting
        .iter()
        .map(|one| {
            json!({
                "kind": one.kind.as_str(),
                "retention_ms": one.retention_ms,
                "starts_ms": one.starts.0,
            })
        })
        .collect()
}
