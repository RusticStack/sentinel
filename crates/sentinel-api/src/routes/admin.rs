use sentinel_core::{
    PoolId, TenantId, UnixMillis, UserId,
    auth::{Namespace, Permissions, Role, Scopes},
};
use sentinel_protocol::{
    error::{ApiError, ErrorCode},
    limits::page_size,
};
use sentinel_store::{
    auth as authz, classes, cleanup as store_cleanup, forecast, local_auth, lookup, mfa, notices,
    operations,
    registration::{self, DeploymentPolicy, InstallationBinding, Registration},
    retention, settings,
    shorter::{self as store_shorter, Level, Shorten},
    tenancy, views,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    Reply, Route, body, cleanup, err, id, identify, ok, parse,
    proof::{Final, Proof, last_step},
    query_param, shorter, store_error,
};
use crate::{State, auth, auth::Identity, http::Request};

/// Checks live platform rows, not the credential's claims, so a revoked super admin is refused at once.
pub(super) fn platform(
    state: &State,
    request: &Request,
    mutation: bool,
) -> Result<Identity, ApiError> {
    let who = identify(state, request, mutation)?;
    auth::require_scope(&who, Scopes::PLATFORM_ADMIN)?;
    let authority = who.authority();
    state
        .store
        .read(move |c| authority.require_platform(c))
        .map_err(store_error)?;
    Ok(who)
}

pub(super) fn tenant_admin(
    state: &State,
    request: &Request,
    mutation: bool,
) -> Result<Identity, ApiError> {
    let who = identify(state, request, mutation)?;
    auth::require_scope(&who, Scopes::TENANT_ADMIN)?;
    Ok(who)
}

pub(super) fn limit(query: &str) -> u16 {
    page_size(query_param(query, "limit").and_then(|v| v.parse().ok()))
        .min(usize::from(views::MAX_PAGE)) as u16
}

pub(super) fn before(query: &str) -> Result<Option<i64>, ApiError> {
    query_param(query, "before")
        .map(|v| {
            v.parse::<i64>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(|| err(ErrorCode::InvalidRequest, "malformed before"))
        })
        .transpose()
}

const ACCESS: [(&str, Permissions); 4] = [
    ("read", Permissions::READ),
    ("run", Permissions::RUN),
    ("publish", Permissions::PUBLISH),
    ("secrets", Permissions::WRITE_SECRETS),
];

/// The names of a request's `access` as permissions.
pub(crate) fn access_of(names: &[String]) -> Result<Permissions, ApiError> {
    names.iter().try_fold(Permissions::NONE, |sum, name| {
        ACCESS
            .into_iter()
            .find(|(known, _)| known == name)
            .map(|(_, bit)| sum.union(bit))
            .ok_or_else(|| {
                err(
                    ErrorCode::InvalidRequest,
                    "access entries are read, run, publish or secrets",
                )
            })
    })
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Reader => "reader",
        Role::Operator => "operator",
        Role::TenantAdmin => "admin",
    }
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

pub(super) fn route(
    state: &State,
    request: &mut Request,
    method: &str,
    parts: &[&str],
    query: &str,
) -> Option<Route> {
    Some(match (method, parts) {
        ("POST", ["api", "v1", "step-up"]) => step_up(state, request),
        ("GET", ["api", "v1", "admin", "tenants"]) => list_tenants(state, request, query),
        ("POST", ["api", "v1", "admin", "tenants"]) => create_tenant(state, request),
        (
            "POST",
            [
                "api",
                "v1",
                "admin",
                "tenants",
                slug,
                action @ ("suspend" | "reactivate"),
            ],
        ) => suspend(state, request, slug, *action == "suspend"),
        ("PUT" | "DELETE", ["api", "v1", "admin", "tenants", slug, "quota"]) => {
            quota(state, request, slug, method == "PUT")
        }
        ("PUT", ["api", "v1", "admin", "tenants", slug, "storage"]) => {
            set_storage(state, request, slug, None)
        }
        ("GET", ["api", "v1", "admin", "storage"]) => deployment_storage(state, request),
        ("GET", ["api", "v1", "admin", "storage", "usage"]) => storage_usage(state, request, query),
        ("GET", ["api", "v1", "admin", "backups"]) => list_backups(state, request),
        ("POST", ["api", "v1", "admin", "backups"]) => start_backup(state, request),
        ("GET", ["api", "v1", "admin", "diagnostics"]) => diagnostics(state, request, query),
        ("GET", ["api", "v1", "tenants", slug, "storage"]) => {
            tenant_storage(state, request, slug, query)
        }
        ("PUT", ["api", "v1", "tenants", slug, "repos", name, "storage"]) => {
            set_storage(state, request, slug, Some(name))
        }
        ("GET", ["api", "v1", "admin", "registrations"]) => registrations(state, request, query),
        (
            "POST",
            [
                "api",
                "v1",
                "admin",
                "registrations",
                user,
                action @ ("approve" | "reject"),
            ],
        ) => decide(state, request, user, *action == "approve"),
        ("GET", ["api", "v1", "admin", "policy"]) => get_policy(state, request),
        ("PUT", ["api", "v1", "admin", "policy"]) => set_policy(state, request),
        ("GET", ["api", "v1", "admin", "settings"]) => get_settings(state, request),
        ("PATCH", ["api", "v1", "admin", "settings"]) => change_settings(state, request),
        ("GET", ["api", "v1", "admin", "pools"]) => list_pools(state, request),
        ("POST", ["api", "v1", "admin", "pools"]) => create_pool(state, request),
        ("PUT" | "DELETE", ["api", "v1", "admin", "pools", pool, "grants", slug]) => {
            pool_grant(state, request, pool, slug, method == "PUT")
        }
        ("PUT", ["api", "v1", "admin", "pools", pool, "bound"]) => bound_pool(state, request, pool),
        ("PUT", ["api", "v1", "admin", "pools", pool, "shares"]) => {
            share_pool_out(state, request, pool)
        }
        ("GET", ["api", "v1", "admin", "audit"]) => audit(state, request, query),
        ("GET", ["api", "v1", "admin", "service-log"]) => service_log(state, request),
        ("GET", ["api", "v1", "tenants", slug, "members"]) => members(state, request, slug, query),
        ("PUT" | "DELETE", ["api", "v1", "tenants", slug, "members", user]) => {
            set_member(state, request, slug, user, method == "PUT")
        }
        ("PUT", ["api", "v1", "tenants", slug, "membership-source"]) => {
            set_backing(state, request, slug)
        }
        ("GET", ["api", "v1", "tenants", slug, "members", user, "access"]) => {
            member_access(state, request, slug, user, query)
        }
        ("GET", ["api", "v1", "tenants", slug, "repos", name, "grants"]) => {
            repo_grants(state, request, slug, name, query)
        }
        ("PUT", ["api", "v1", "tenants", slug, "repos", name, "grants", user]) => {
            repo_grant(state, request, slug, name, user)
        }
        ("GET", ["api", "v1", "tenants", slug, "audit"]) => {
            tenant_audit(state, request, slug, query)
        }
        _ => return None,
    })
}

#[derive(Deserialize)]
struct StepUpBody {
    method: String,
    code: String,
}

/// Judges a proof against the request's browser session and, when it holds, stamps that session.
pub(crate) fn prove(
    state: &State,
    request: &Request,
    proof: mfa::Proof<'_>,
) -> Result<bool, ApiError> {
    let (key, presented, session) = proving(state, request)?;
    let now = UnixMillis::now();
    mfa::step_up(&state.store, key, &presented, &session, proof, now).map_err(store_error)
}

/// The same for something that cannot be taken back: the whole proof, however recent the last one is.
pub(super) fn prove_again(
    state: &State,
    request: &Request,
    password: Option<&[u8]>,
    code: Option<mfa::Proof<'_>>,
) -> Result<Option<mfa::Refused>, ApiError> {
    let (key, presented, session) = proving(state, request)?;
    let now = UnixMillis::now();
    mfa::prove_again(&state.store, key, &presented, &session, password, code, now)
        .map_err(store_error)
}

type Proving<'a> = (
    &'a sentinel_auth::sealed::Key,
    sentinel_auth::secret::Secret,
    local_auth::Session,
);

fn proving<'a>(state: &'a State, request: &Request) -> Result<Proving<'a>, ApiError> {
    let Some(key) = state.secret_key.as_deref() else {
        return Err(err(
            ErrorCode::Forbidden,
            "step-up needs the deployment master key; initialize it first",
        ));
    };
    let presented = super::header_value(request, "cookie")
        .and_then(|h| sentinel_auth::cookie::read(sentinel_auth::cookie::SESSION_COOKIE, h))
        .ok_or_else(|| err(ErrorCode::Unauthenticated, "sign in"))?;
    let now = UnixMillis::now();
    let session = state
        .store
        .read(|c| local_auth::authenticate(c, &presented, now))
        .map_err(|_| err(ErrorCode::Unauthenticated, "sign in"))?;
    Ok((key, presented, session))
}

fn step_up(state: &State, request: &mut Request) -> Route {
    let who = identify(state, request, true)?;
    if who.via != auth::Via::Session {
        return Err(err(
            ErrorCode::InvalidRequest,
            "only a browser session steps up",
        ));
    }
    let bytes = body(request)?;
    let proof: StepUpBody = parse(&bytes)?;
    if proof.code.is_empty() || proof.code.len() > 1024 {
        return Err(err(ErrorCode::InvalidRequest, "invalid code"));
    }
    let proof_kind = match proof.method.as_str() {
        "totp" => mfa::Proof::Totp(&proof.code),
        "recovery" => mfa::Proof::Recovery(&proof.code),
        "password" => mfa::Proof::Password(proof.code.as_bytes()),
        _ => {
            return Err(err(
                ErrorCode::InvalidRequest,
                "method must be totp, recovery or password",
            ));
        }
    };
    let now = UnixMillis::now();
    if !prove(state, request, proof_kind)? {
        return Err(err(ErrorCode::Forbidden, "step-up refused").with_detail("step_up", true));
    }
    ok(json!({
        "stepped_up": true,
        "until_ms": now.0.saturating_add(state.sessions.step_up_ms),
    }))
}

fn list_tenants(state: &State, request: &Request, query: &str) -> Route {
    let who = platform(state, request, false)?;
    let after = query_param(query, "after").map(str::to_owned);
    let limit = limit(query);
    let d = state.objects.deployment();
    let rows = state
        .store
        .read(|c| {
            let rows = views::tenants(c, who.authority(), after.as_deref(), limit)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let effective = state.objects.quota(c, row.id)?;
                let standing = retention::standing(c, &d, row.id)?;
                out.push((row, effective, standing));
            }
            Ok(out)
        })
        .map_err(store_error)?;
    let next = (rows.len() == usize::from(limit))
        .then(|| rows.last().map(|(r, _, _)| r.slug.clone()))
        .flatten();
    ok(json!({
        "tenants": rows.iter().map(|(t, effective, standing)| json!({
            "id": t.id.to_string(),
            "slug": t.slug,
            "kind": if t.personal { "personal" } else { "organization" },
            "active": t.active,
            "created_ms": t.created.0,
            "members": t.members,
            "usage_bytes": t.usage_bytes,
            "quota_bytes": effective,
            "quota_set": t.quota_bytes.is_some(),
            "log_retention_ms": t.log_retention_ms,
            "artifact_retention_ms": t.artifact_retention_ms,
            "used_percent": percent_used(standing),
            "state": standing.state.as_str(),
            "soft_limit_bytes": standing.soft_bytes,
            "hard_limit_bytes": standing.hard_bytes,
        })).collect::<Vec<_>>(),
        "next": next,
    }))
}

#[derive(Deserialize)]
struct CreateTenant {
    slug: String,
}

fn create_tenant(state: &State, request: &mut Request) -> Route {
    let who = platform(state, request, true)?;
    let body: CreateTenant = parse(&body(request)?)?;
    if Namespace::parse(&body.slug).is_none() {
        return Err(err(
            ErrorCode::InvalidRequest,
            "slug must be 2-63 lowercase letters, digits or inner hyphens",
        ));
    }
    let tenant = TenantId::new();
    let authority = who.authority();
    let slug = body.slug.clone();
    state
        .store
        .writer()
        .write(move |tx| {
            let parsed =
                Namespace::parse(&slug).ok_or(sentinel_store::Error::InvalidInput("slug"))?;
            tenancy::create_organization(tx, authority, tenant, parsed, UnixMillis::now())
        })
        .map_err(|e| match e {
            sentinel_store::Error::Sqlite(_) => err(ErrorCode::Conflict, "slug already taken"),
            e => store_error(e),
        })?;
    Ok(Reply::Json(
        201,
        json!({ "id": tenant.to_string(), "slug": body.slug }),
        Vec::new(),
    ))
}

fn suspend(state: &State, request: &mut Request, slug: &str, suspend: bool) -> Route {
    let who = platform(state, request, true)?;
    let authority = who.authority();
    if suspend {
        state
            .store
            .read(|c| views::tenant_for_platform(c, authority, slug))
            .map_err(store_error)?;
        let given = Final::read(request)?;
        last_step(state, request, &who, given.proof.as_ref(), slug)?;
    }
    let slug = slug.to_owned();
    let now = UnixMillis::now();
    let outcome = state
        .store
        .writer()
        .write(move |tx| {
            let tenant = views::tenant_for_platform(tx, authority, &slug)?;
            if suspend {
                tenancy::suspend(tx, authority, tenant, now).map(Some)
            } else {
                tenancy::reactivate(tx, authority, tenant, now).map(|()| None)
            }
        })
        .map_err(store_error)?;
    state.controller.wake();
    ok(match outcome {
        Some(s) => json!({
            "active": false,
            "tokens_revoked": s.tokens_revoked,
            "invitations_revoked": s.invitations_revoked,
            "jobs_canceled": s.jobs_canceled,
            "jobs_cancel_requested": s.jobs_cancel_requested,
        }),
        None => json!({ "active": true }),
    })
}

#[derive(Deserialize)]
struct QuotaBody {
    bytes: u64,
}

fn quota(state: &State, request: &mut Request, slug: &str, set: bool) -> Route {
    let who = platform(state, request, true)?;
    let bytes = if set {
        let body: QuotaBody = parse(&body(request)?)?;
        if body.bytes > i64::MAX as u64 {
            return Err(err(ErrorCode::InvalidRequest, "bytes must fit in 63 bits"));
        }
        Some(body.bytes)
    } else {
        None
    };
    let authority = who.authority();
    let slug = slug.to_owned();
    let objects = std::sync::Arc::clone(&state.objects);
    let effective = state
        .store
        .writer()
        .write(move |tx| {
            let tenant = views::tenant_for_platform(tx, authority, &slug)?;
            match bytes {
                Some(bytes) => objects.set_quota(tx, tenant, bytes)?,
                None => objects.clear_quota(tx, tenant)?,
            }
            objects.quota(tx, tenant)
        })
        .map_err(store_error)?;
    ok(json!({ "quota_bytes": effective, "quota_set": bytes.is_some() }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StorageBody {
    #[serde(default)]
    quota_bytes: Option<u64>,
    #[serde(default)]
    log_retention_secs: Option<u64>,
    #[serde(default)]
    artifact_retention_secs: Option<u64>,
    #[serde(default)]
    soft_percent: Option<u8>,
    #[serde(default)]
    hard_percent: Option<u8>,
    /// Needed where a time gets shorter.
    #[serde(default)]
    proof: Option<Proof>,
}

fn secs_ms(secs: Option<u64>) -> Result<Option<i64>, ApiError> {
    secs.map(|s| {
        s.checked_mul(1000)
            .and_then(|ms| i64::try_from(ms).ok())
            .filter(|ms| (retention::MIN_RETENTION_MS..=retention::MAX_RETENTION_MS).contains(ms))
            .ok_or_else(|| {
                err(
                    ErrorCode::InvalidRequest,
                    "retention must be between 1 hour and 366 days",
                )
            })
    })
    .transpose()
}

fn storage_policy_json(p: &retention::Policy) -> Value {
    json!({
        "quota_bytes": p.quota_bytes,
        "log_retention_ms": p.log_retention_ms,
        "artifact_retention_ms": p.artifact_retention_ms,
        "soft_percent": p.soft_percent,
        "hard_percent": p.hard_percent,
    })
}

fn effective_json(e: &retention::Effective) -> Value {
    json!({
        "tenant_quota_bytes": e.tenant_quota_bytes,
        "repo_quota_bytes": e.repo_quota_bytes,
        "log_retention_ms": e.log_retention_ms,
        "artifact_retention_ms": e.artifact_retention_ms,
        "soft_percent": e.soft_percent,
        "hard_percent": e.hard_percent,
    })
}

/// The tenant's own thresholds as byte counts, so a client never re-derives a boundary the controller rounds.
fn thresholds_json(standing: &retention::Standing) -> Value {
    json!({
        "state": standing.state.as_str(),
        "soft_limit_bytes": standing.soft_bytes,
        "hard_limit_bytes": standing.hard_bytes,
    })
}

/// How full a tenant is, in whole percent, or `null` for an unlimited one: the same ratio `sentinel_storage_tenants`
/// counts by state, so a list and a metric cannot disagree. Rounded down, so 100 means the hard line is reached.
fn percent_used(standing: &retention::Standing) -> Option<u64> {
    (standing.quota_bytes > 0).then(|| standing.used.saturating_mul(100) / standing.quota_bytes)
}

/// The classes the tenant quota counts, in `classes::CLASS_NAMES` order: the stored ones. The cache classes are
/// reported beside them and never part of the quota.
const COUNTED_CLASSES: [&str; 3] = ["artifacts", "uploads", "logs"];

fn classes_json(classes: &classes::Classes) -> Value {
    let mut out = serde_json::Map::with_capacity(8);
    for (name, bytes) in classes.by_name() {
        out.insert(name.to_owned(), json!(bytes));
    }
    out.insert("counted".to_owned(), json!(COUNTED_CLASSES));
    Value::Object(out)
}

fn items_json(items: &[classes::Item]) -> Value {
    Value::Array(
        items
            .iter()
            .map(|i| {
                json!({
                    "id": i.artifact.to_string(),
                    "name": i.name,
                    "class": i.class,
                    "repo": i.repo,
                    "bytes": i.bytes,
                    "expires_ms": i.expires.0,
                    "pinned": i.pinned,
                })
            })
            .collect(),
    )
}

/// The snapshots newest first, each with the total the quota counts beside its classes: the trend's one figure.
fn trend_json(rows: &[classes::Snapshot]) -> Value {
    Value::Array(
        rows.iter()
            .map(|s| {
                let mut one = json!({
                    "day": s.day,
                    "taken_ms": s.taken_ms,
                    "stored_bytes": s.classes.stored(),
                });
                if let Value::Object(map) = &mut one {
                    map.insert("classes".to_owned(), classes_json(&s.classes));
                }
                one
            })
            .collect(),
    )
}

fn set_storage(state: &State, request: &mut Request, slug: &str, repo: Option<&str>) -> Route {
    let who = if repo.is_some() {
        tenant_admin(state, request, true)?
    } else {
        platform(state, request, true)?
    };
    let body: StorageBody = parse(&body(request)?)?;
    // 0 is the explicit unlimited a platform administrator may state on a tenant, and the store refuses it
    // on a repository's row: the authority that makes it legal is the store's to judge, beside the value.
    if body.quota_bytes.is_some_and(|q| q > i64::MAX as u64) {
        return Err(err(
            ErrorCode::InvalidRequest,
            "quota_bytes must fit in 63 bits",
        ));
    }
    let policy = retention::Policy {
        quota_bytes: body.quota_bytes,
        log_retention_ms: secs_ms(body.log_retention_secs)?,
        artifact_retention_ms: secs_ms(body.artifact_retention_secs)?,
        soft_percent: body.soft_percent,
        hard_percent: body.hard_percent,
    };
    let authority = who.authority();
    let principal = who.principal;
    let d = state.objects.deployment();
    let of = {
        let (slug, repo) = (slug.to_owned(), repo.map(str::to_owned));
        move |c: &sentinel_store::Connection| {
            let Some(name) = &repo else {
                return Ok((views::tenant_for_platform(c, authority, &slug)?, None));
            };
            let tenant = authz::member_tenant_by_slug(c, principal, &slug)?;
            authz::require_tenant_admin(c, principal, tenant)?;
            Ok((tenant, Some(lookup::repo_by_name(c, tenant, name)?)))
        }
    };
    state.store.read(&of).map_err(store_error)?;
    let how = confirmed(
        state,
        request,
        &who,
        body.proof.as_ref(),
        repo.unwrap_or(slug),
    )?;
    let (own, effective, waiting, (tenant, repo, rest)) = state
        .store
        .writer()
        .write(move |tx| {
            let now = UnixMillis::now();
            let (tenant, repo) = of(tx)?;
            let rest = retention::set_with(tx, &authority, &d, (tenant, repo), policy, how, now)?;
            Ok((
                retention::policy(tx, tenant, repo)?,
                retention::effective(tx, &d, tenant, repo)?,
                store_shorter::waiting(tx, Level::of(tenant, repo))?,
                (tenant, repo, rest),
            ))
        })
        .map_err(store_error)?;
    // Re-stamping runs a bounded write at a time, so the writer serves other requests between batches.
    retention::finish_reapply(&state.store, &d, tenant, repo, rest).map_err(store_error)?;
    ok(json!({
        "policy": storage_policy_json(&own),
        "effective": effective_json(&effective),
        "waiting": shorter::waiting_json(&waiting),
    }))
}

/// Without a proof a change that deletes is refused. With one a shorter time waits, and fewer backups hold from the next one on.
fn confirmed(
    state: &State,
    request: &Request,
    who: &Identity,
    proof: Option<&Proof>,
    name: &str,
) -> Result<Shorten, ApiError> {
    if proof.is_none() {
        return Ok(Shorten::Refused);
    }
    last_step(state, request, who, proof, name)?;
    Ok(Shorten::Later)
}

/// How many days of snapshots the trend carries unless the request names fewer.
const TREND_DAYS: usize = 30;
/// How far ahead the storage page looks for what expires: the window the page's own section is titled by.
const EXPIRY_WINDOW_MS: i64 = 7 * 86_400_000;
/// The heaviest artifacts listed, and the soonest expiring ones: a page is read by a person, so both are short.
const LARGEST_LISTED: usize = 10;
const SOONEST_LISTED: usize = 10;

/// Everything the tenant's storage page reads, gathered in one read connection so the parts cannot disagree.
struct StorageReport {
    usage: retention::Usage,
    own: retention::Policy,
    effective: retention::Effective,
    standing: retention::Standing,
    waiting: Vec<store_shorter::Waiting>,
    repos: Vec<(
        retention::RepoStorage,
        retention::Effective,
        Vec<store_shorter::Waiting>,
    )>,
    notice: Option<notices::Notice>,
    by_class: classes::Classes,
    trend: Vec<classes::Snapshot>,
    largest: Vec<classes::Item>,
    expiring: classes::Expiry,
    cleanups: Vec<store_cleanup::Cleanup>,
}

fn tenant_storage(state: &State, request: &Request, slug: &str, query: &str) -> Route {
    let who = tenant_admin(state, request, false)?;
    let days = match query_param(query, "days") {
        Some(v) => v
            .parse::<usize>()
            .ok()
            .filter(|d| (1..=classes::SNAPSHOT_DAYS).contains(d))
            .ok_or_else(|| err(ErrorCode::InvalidRequest, "days must be 1 to 90 snapshots"))?,
        None => TREND_DAYS,
    };
    let principal = who.principal;
    let d = state.objects.deployment();
    let slug = slug.to_owned();
    let until = UnixMillis(UnixMillis::now().0.saturating_add(EXPIRY_WINDOW_MS));
    let report = state
        .store
        .read(move |c| {
            let tenant = authz::member_tenant_by_slug(c, principal, &slug)?;
            authz::require_tenant_admin(c, principal, tenant)?;
            let repos = retention::repos(c, tenant)?
                .into_iter()
                .map(|r| {
                    let e = retention::effective(c, &d, tenant, Some(r.repo))?;
                    let waiting = store_shorter::waiting(c, Level::Repo(tenant, r.repo))?;
                    Ok((r, e, waiting))
                })
                .collect::<sentinel_store::Result<Vec<_>>>()?;
            Ok(StorageReport {
                usage: retention::tenant_usage(c, tenant)?,
                own: retention::policy(c, tenant, None)?,
                effective: retention::effective(c, &d, tenant, None)?,
                standing: retention::standing(c, &d, tenant)?,
                waiting: store_shorter::waiting(c, Level::Tenant(tenant))?,
                repos,
                notice: notices::notice(c, tenant)?,
                by_class: classes::tenant(c, tenant)?,
                trend: classes::snapshots(c, tenant, days)?,
                largest: classes::largest(c, tenant, LARGEST_LISTED)?,
                expiring: classes::expiring(c, tenant, until, SOONEST_LISTED)?,
                cleanups: store_cleanup::recent(c, tenant, cleanup::LISTED)?,
            })
        })
        .map_err(store_error)?;
    let StorageReport {
        usage,
        own,
        effective,
        standing,
        waiting,
        repos,
        notice,
        by_class,
        trend,
        largest,
        expiring,
        cleanups,
    } = report;
    let shared = state.objects.shared_cache();
    ok(json!({
        "usage": { "object_bytes": usage.object_bytes, "log_bytes": usage.log_bytes },
        "classes": classes_json(&by_class),
        "policy": storage_policy_json(&own),
        "effective": effective_json(&effective),
        "thresholds": thresholds_json(&standing),
        "trend": trend_json(&trend),
        "largest": items_json(&largest),
        "expiring": {
            "window_ms": EXPIRY_WINDOW_MS,
            "artifact_bytes": expiring.artifact_bytes,
            "artifacts": expiring.artifacts,
            "log_bytes": expiring.log_bytes,
            "logs": expiring.logs,
            "soonest": items_json(&expiring.items),
        },
        "cleanups": cleanup::list_json(&cleanups),
        "waiting": shorter::waiting_json(&waiting),
        "notice": notice.map(|n| json!({
            "threshold_percent": n.threshold_percent,
            "used_bytes": n.used_bytes,
            "limit_bytes": n.limit_bytes,
            "delivery": match n.delivery {
                notices::Delivery::Mail => "mail",
                notices::Delivery::InApp => "in_app",
            },
            "notified_ms": n.notified_ms,
        })),
        "repos": repos.iter().map(|(r, e, waiting)| json!({
            "id": r.repo.to_string(),
            "name": r.name,
            "usage": {
                "artifact_bytes": r.usage.artifact_bytes,
                "log_bytes": r.usage.log_bytes,
                "shared_cache_bytes": shared
                    .as_ref()
                    .map(|by| by.get(&r.repo).copied().unwrap_or(0)),
            },
            "policy": storage_policy_json(&r.policy),
            "effective": effective_json(e),
            "waiting": shorter::waiting_json(waiting),
        })).collect::<Vec<_>>(),
    }))
}

fn deployment_storage(state: &State, request: &Request) -> Route {
    use std::sync::atomic::Ordering::Relaxed;
    platform(state, request, false)?;
    let d = state.objects.deployment();
    let admission = state.objects.admission();
    let (stored, classes, by_class, forecast) = state
        .store
        .read(|c| {
            let forecast = admission
                .map(|a| forecast::forecast(c, a.free(), a.stops_at(), UnixMillis::now()))
                .transpose()?
                .flatten();
            Ok((
                retention::deployment_usage(c)?,
                retention::classes(c)?,
                classes::deployment(c)?,
                forecast,
            ))
        })
        .map_err(store_error)?;
    let backups = state.objects.backups().map(|b| {
        let status = b.status();
        json!({ "bytes": status["stored_bytes"], "same_disk": status["same_disk"] })
    });
    let total = sentinel_store::space::total_bytes(state.objects.root()).ok();
    // What the maintenance pass removed since start, so a lowered retention or a passed deadline is
    // something an operator reads rather than something nobody sees.
    let stats = state.controller.stats();
    let removed = json!({
        "artifacts": stats.artifacts_expired.load(Relaxed),
        "logs": stats.logs_expired.load(Relaxed),
        "objects": stats.objects_reclaimed.load(Relaxed),
        "bytes": stats.bytes_reclaimed.load(Relaxed),
    });
    ok(json!({
        "filesystem_bytes": total,
        "free_bytes": admission.map(|a| a.free()),
        "metadata_bytes": state.store.metadata_bytes(),
        "admission_open": admission.map(|a| a.is_open()),
        "inflight_bytes": admission.map(|a| a.total_inflight()),
        "watermarks": admission.map(|a| {
            let m = a.watermarks();
            json!({
                "reserve_bytes": a.reserve(),
                "configured_reserve_bytes": m.reserve,
                "low_watermark_bytes": m.low,
                "high_watermark_bytes": m.high,
                "log_floor_bytes": m.floor,
            })
        }),
        "forecast": forecast.map(|f| json!({
            "full_ms": f.full.0,
            "bytes_per_day": f.bytes_per_day,
            "since_ms": f.since.0,
        })),
        "stored_bytes": stored,
        "classes": classes_json(&by_class),
        "backups": backups,
        "removed": removed,
        "quota_bytes": d.quota_bytes,
        "tenant_quota_bytes": d.tenant_quota_bytes,
        "personal_quota_bytes": d.personal_quota_bytes,
        "soft_percent": d.soft_percent,
        "hard_percent": d.hard_percent,
        "log_retention_ms": d.log_retention_ms,
        "artifact_retention_ms": d.artifact_retention_ms,
        "run_artifact_bytes": d.run_artifact_bytes,
        "artifact_classes": {
            "default_class": classes.default_class,
            "classes": classes.classes.iter().map(|c| json!({
                "name": c.name,
                "max_age_ms": c.max_age_ms,
                "weight": c.weight,
            })).collect::<Vec<_>>(),
        },
    }))
}

/// Organizations a list of what takes the room names; the rest is a number.
const USERS_LISTED: usize = 200;

/// What takes the room on the controller: by organization, or by repository of one.
fn storage_usage(state: &State, request: &Request, query: &str) -> Route {
    let who = platform(state, request, false)?;
    if let Some(slug) = query_param(query, "tenant") {
        let authority = who.authority();
        let slug = slug.to_owned();
        let (mut repos, cleanups) = state
            .store
            .read(move |c| {
                let tenant = views::tenant_for_platform(c, authority, &slug)?;
                Ok((
                    retention::repos(c, tenant)?,
                    store_cleanup::recent(c, tenant, cleanup::LISTED)?,
                ))
            })
            .map_err(store_error)?;
        let shared = state.objects.shared_cache();
        let in_cache = |repo| {
            shared
                .as_ref()
                .map(|by| by.get(&repo).copied().unwrap_or(0))
        };
        repos.sort_by_key(|r| {
            std::cmp::Reverse(
                r.usage
                    .total()
                    .saturating_add(in_cache(r.repo).unwrap_or(0)),
            )
        });
        return ok(json!({
            "cleanups": cleanup::list_json(&cleanups),
            "repos": repos.iter().map(|r| json!({
                "id": r.repo.to_string(),
                "name": r.name,
                "logs": r.usage.log_bytes,
                "artifacts": r.usage.artifact_bytes,
                "shared_cache": in_cache(r.repo),
            })).collect::<Vec<_>>(),
        }));
    }
    let (tenants, all) = state
        .store
        .read(|c| classes::by_tenant(c, USERS_LISTED))
        .map_err(store_error)?;
    ok(json!({
        "more": all.saturating_sub(tenants.len() as u64),
        "tenants": tenants.iter().map(|t| json!({
            "id": t.tenant.to_string(),
            "slug": t.slug,
            "kind": if t.personal { "personal" } else { "organization" },
            "active": t.active,
            "logs": t.classes.logs,
            "artifacts": t.classes.artifacts,
            "uploads": t.classes.uploads,
            "shared_cache": t.classes.remote_cache,
        })).collect::<Vec<_>>(),
    }))
}

fn list_backups(state: &State, request: &Request) -> Route {
    platform(state, request, false)?;
    let Some(backups) = state.objects.backups() else {
        return ok(json!({ "configured": false, "backups": [] }));
    };
    let target = backups.target().to_path_buf();
    let ids = sentinel_store::backup::list(&target).map_err(store_error)?;
    let listed: Vec<Value> = ids
        .iter()
        .rev()
        .filter_map(|id| sentinel_store::backup::manifest(&target, id).ok())
        .map(|m| {
            json!({
                "id": m["id"],
                "started_ms": m["started_ms"],
                "took_ms": m["took_ms"],
                "schema": m["schema"],
                "version": m["version"],
                "by_hand": sentinel_store::backup::made(&m) == sentinel_store::backup::Made::ByHand,
                "metadata_bytes": m["metadata"]["bytes"],
                "objects": m["objects"]["rows"],
                "key_required": m["key"]["required"],
                "key_ids": m["key"]["key_ids"],
            })
        })
        .collect();
    ok(json!({ "configured": true, "scheduler": backups.status(), "backups": listed }))
}

fn diagnostics(state: &State, request: &Request, query: &str) -> Route {
    use std::sync::atomic::Ordering::Relaxed;
    platform(state, request, false)?;
    let integrity = query_param(query, "integrity") == Some("1");
    let now = UnixMillis::now().0;
    let mut bundle = state
        .store
        .read(move |c| sentinel_store::bundle::collect(c, now, integrity))
        .map_err(store_error)?;
    let process = sentinel_core::process::figures();
    let s = state.controller.stats();
    let ready = match super::ready(state, request) {
        Ok(Reply::Json(_, v, _)) => v,
        _ => Value::Null,
    };
    let backups = state.objects.backups().map(|b| {
        let mut status = b.status();
        if let Some(o) = status.as_object_mut() {
            o.remove("target");
        }
        status
    });
    bundle["runtime"] = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "schema_binary": sentinel_store::schema::LATEST,
        "worker_protocol": [
            sentinel_protocol::negotiate::SUPPORTED_MIN.0,
            sentinel_protocol::negotiate::SUPPORTED_MAX.0,
        ],
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "process": {
            "resident_bytes": process.resident_bytes,
            "cpu_seconds": process.cpu_seconds,
            "open_fds": process.open_fds,
            "threads": process.threads,
        },
        "ready": ready,
        "workers_connected": state.controller.connected().len(),
        "link": {
            "admitted": s.admitted.load(Relaxed),
            "rejected": s.rejected.load(Relaxed),
            "lapsed": s.lapsed.load(Relaxed),
            "expired": s.expired.load(Relaxed),
            "abandoned": s.abandoned.load(Relaxed),
            "log_refused": s.log_refused.load(Relaxed),
            "placement_errors": s.placement_errors.load(Relaxed),
            "sweep_errors": s.sweep_errors.load(Relaxed),
        },
        "http": state.requests.snapshot(),
        "storage": {
            "metadata_bytes": state.store.metadata_bytes(),
            "admission": state.objects.admission().map(|a| json!({
                "open": a.is_open(),
                "free_bytes": a.free(),
                "reserve_bytes": a.reserve(),
            })),
            "backups": backups,
        },
    });
    ok(bundle)
}

fn start_backup(state: &State, request: &mut Request) -> Route {
    let authority = platform(state, request, true)?.authority();
    // It deletes the oldest of those made by hand.
    state
        .store
        .read(move |c| authority.require_fresh(c))
        .map_err(store_error)?;
    let Some(backups) = state.objects.backups() else {
        return Err(err(
            ErrorCode::Conflict,
            "backups are not configured: set [backup] dir in the controller's configuration",
        ));
    };
    if !backups.trigger() {
        return Err(err(ErrorCode::Conflict, "a backup is already running"));
    }
    Ok(Reply::Json(202, json!({ "started": true }), Vec::new()))
}

fn registrations(state: &State, request: &Request, query: &str) -> Route {
    let who = platform(state, request, false)?;
    let limit = limit(query);
    let pending = state
        .store
        .read(|c| registration::pending(c, who.authority(), limit))
        .map_err(store_error)?;
    ok(json!({
        "pending": pending.iter().map(|a| json!({
            "user": a.user.to_string(),
            "display_name": a.display_name,
            "email": a.email.as_ref().map(|(address, _)| address),
            "email_verified": a.email.as_ref().is_some_and(|(_, verified)| *verified),
            "applied_ms": a.applied.0,
        })).collect::<Vec<_>>(),
    }))
}

fn decide(state: &State, request: &mut Request, user: &str, approve: bool) -> Route {
    let who = platform(state, request, true)?;
    let user: UserId = id(user, "user")?;
    let authority = who.authority();
    let now = UnixMillis::now();
    state
        .store
        .writer()
        .write(move |tx| {
            if approve {
                registration::approve(tx, authority, user, now)
            } else {
                registration::reject(tx, authority, user, now)
            }
        })
        .map_err(store_error)?;
    ok(json!({ "user": user.to_string(), "approved": approve }))
}

fn policy_json(p: DeploymentPolicy) -> Value {
    json!({
        "registration": match p.registration {
            Registration::Closed => "closed",
            Registration::InviteOnly => "invite_only",
            Registration::ApprovalRequired => "approval_required",
        },
        "installation_binding": match p.installation_binding {
            InstallationBinding::SuperAdminOnly => "super_admin_only",
            InstallationBinding::TenantAdmins => "tenant_admins",
        },
    })
}

fn get_policy(state: &State, request: &Request) -> Route {
    platform(state, request, false)?;
    let policy = state
        .store
        .read(registration::policy)
        .map_err(store_error)?;
    ok(policy_json(policy))
}

#[derive(Deserialize)]
struct PolicyBody {
    registration: String,
    installation_binding: String,
}

fn set_policy(state: &State, request: &mut Request) -> Route {
    let who = platform(state, request, true)?;
    let body: PolicyBody = parse(&body(request)?)?;
    let invalid = |what: &str| err(ErrorCode::InvalidRequest, format!("invalid {what}"));
    let policy = DeploymentPolicy {
        registration: match body.registration.as_str() {
            "closed" => Registration::Closed,
            "invite_only" => Registration::InviteOnly,
            "approval_required" => Registration::ApprovalRequired,
            _ => return Err(invalid("registration")),
        },
        installation_binding: match body.installation_binding.as_str() {
            "super_admin_only" => InstallationBinding::SuperAdminOnly,
            "tenant_admins" => InstallationBinding::TenantAdmins,
            _ => return Err(invalid("installation_binding")),
        },
    };
    let authority = who.authority();
    state
        .store
        .writer()
        .write(move |tx| registration::set_policy(tx, authority, policy, UnixMillis::now()))
        .map_err(store_error)?;
    ok(policy_json(policy))
}

fn get_settings(state: &State, request: &Request) -> Route {
    platform(state, request, false)?;
    settings_json(state)
}

fn change_settings(state: &State, request: &mut Request) -> Route {
    let who = platform(state, request, true)?;
    let mut patch: Value = parse(&body(request)?)?;
    let proof: Option<Proof> = match patch
        .as_object_mut()
        .and_then(|patch| patch.remove("proof"))
    {
        None => None,
        Some(proof) => Some(
            serde_json::from_value(proof)
                .map_err(|_| err(ErrorCode::InvalidRequest, "invalid proof"))?,
        ),
    };
    let how = confirmed(state, request, &who, proof.as_ref(), PLATFORM)?;
    let limits =
        settings::change_with(&state.store, who.authority(), patch, how, UnixMillis::now())
            .map_err(store_error)?;
    state.objects.set_deployment(limits);
    settings_json(state)
}

/// What is typed to confirm a change for everybody.
const PLATFORM: &str = "platform";

/// `sized` is what a quota nobody stated is on this disk, also while one is stated: a form shows it as what an empty field means.
fn settings_json(state: &State) -> Route {
    let (tenant, personal) = settings::sized(&state.store);
    let waiting = state
        .store
        .read(|c| store_shorter::waiting(c, Level::Platform))
        .map_err(store_error)?;
    ok(json!({
        "waiting": shorter::waiting_json(&waiting),
        "settings": *state.store.settings(),
        "defaults": settings::Settings::default(),
        "sized": {
            "tenant_quota_bytes": tenant,
            "personal_quota_bytes": personal,
        },
    }))
}

fn list_pools(state: &State, request: &Request) -> Route {
    let who = platform(state, request, false)?;
    let pools = state
        .store
        .read(|c| views::pools(c, who.authority()))
        .map_err(store_error)?;
    ok(json!({
        "pools": pools.iter().map(|p| json!({
            "id": p.id.to_string(),
            "name": p.name,
            "kind": match p.kind { tenancy::PoolKind::Shared => "shared", tenancy::PoolKind::Dedicated(_) => "dedicated" },
            "owner": p.owner,
            "grants": p.grants.iter().map(|g| &g.tenant).collect::<Vec<_>>(),
            "shares": p.grants.iter().filter_map(|g| Some((g.tenant.clone(), json!({
                "cpu_millis": g.share?.cpu_millis,
                "memory_bytes": g.share?.memory_bytes,
                "disk_bytes": g.share?.disk_bytes,
            })))).collect::<serde_json::Map<_, _>>(),
            "workers": p.workers,
            "hold_percent": p.hold_percent,
        })).collect::<Vec<_>>(),
    }))
}

#[derive(Deserialize)]
struct PoolBody {
    name: String,
    kind: String,
    #[serde(default)]
    tenant: Option<String>,
}

fn create_pool(state: &State, request: &mut Request) -> Route {
    let who = platform(state, request, true)?;
    let body: PoolBody = parse(&body(request)?)?;
    if body.name.is_empty() || body.name.len() > 64 {
        return Err(err(ErrorCode::InvalidRequest, "name must be 1-64 bytes"));
    }
    let dedicated = match (body.kind.as_str(), &body.tenant) {
        ("shared", None) => false,
        ("dedicated", Some(_)) => true,
        _ => {
            return Err(err(
                ErrorCode::InvalidRequest,
                "a shared pool takes no tenant; a dedicated pool needs one",
            ));
        }
    };
    let pool = PoolId::new();
    let authority = who.authority();
    let name = body.name.clone();
    state
        .store
        .writer()
        .write(move |tx| {
            let kind = if dedicated {
                let slug = body.tenant.as_deref().unwrap_or_default();
                tenancy::PoolKind::Dedicated(views::tenant_for_platform(tx, authority, slug)?)
            } else {
                tenancy::PoolKind::Shared
            };
            tenancy::create_pool(tx, authority, pool, &name, kind, UnixMillis::now())
        })
        .map_err(|e| match e {
            sentinel_store::Error::Sqlite(_) => err(ErrorCode::Conflict, "pool name already taken"),
            e => store_error(e),
        })?;
    Ok(Reply::Json(
        201,
        json!({ "id": pool.to_string(), "name": body.name }),
        Vec::new(),
    ))
}

/// All of them or none: without a share the organization competes for the whole pool.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareBody {
    cpu_millis: Option<i64>,
    memory_bytes: Option<i64>,
    disk_bytes: Option<i64>,
}

fn pool_grant(state: &State, request: &mut Request, pool: &str, slug: &str, grant: bool) -> Route {
    let who = platform(state, request, true)?;
    let pool: PoolId = id(pool, "pool")?;
    let stated = match &*body(request)? {
        [] => ShareBody::default(),
        bytes => parse(bytes)?,
    };
    let share = match stated {
        ShareBody {
            cpu_millis: None,
            memory_bytes: None,
            disk_bytes: None,
        } => None,
        ShareBody {
            cpu_millis: Some(cpu_millis),
            memory_bytes: Some(memory_bytes),
            disk_bytes: Some(disk_bytes),
        } if grant => Some(sentinel_store::dispatch::Capacity {
            cpu_millis,
            memory_bytes,
            disk_bytes,
        }),
        _ => {
            return Err(err(
                ErrorCode::InvalidRequest,
                "a share is cpu_millis, memory_bytes and disk_bytes together",
            ));
        }
    };
    let authority = who.authority();
    let slug = slug.to_owned();
    state
        .store
        .writer()
        .write(move |tx| {
            let tenant = views::tenant_for_platform(tx, authority, &slug)?;
            let now = UnixMillis::now();
            if grant {
                tenancy::grant_pool_share(tx, authority, pool, tenant, share, now)
            } else {
                tenancy::revoke_pool_grant(tx, authority, pool, tenant, now)
            }
        })
        .map_err(store_error)?;
    state.controller.wake();
    ok(json!({ "pool": pool.to_string(), "granted": grant }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoundBody {
    percent: i64,
}

fn bound_pool(state: &State, request: &mut Request, pool: &str) -> Route {
    let who = platform(state, request, true)?;
    let pool: PoolId = id(pool, "pool")?;
    let BoundBody { percent } = parse(&body(request)?)?;
    let authority = who.authority();
    state
        .store
        .writer()
        .write(move |tx| tenancy::bound_pool(tx, authority, pool, percent))
        .map_err(store_error)?;
    // What waited for the bound may start now.
    state.controller.wake();
    ok(json!({ "pool": pool.to_string(), "hold_percent": percent }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SharesBody {
    /// By organization. Empty takes every share away.
    shares: std::collections::BTreeMap<String, WholeShare>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WholeShare {
    cpu_millis: i64,
    memory_bytes: i64,
    disk_bytes: i64,
}

fn share_pool_out(state: &State, request: &mut Request, pool: &str) -> Route {
    let who = platform(state, request, true)?;
    let pool: PoolId = id(pool, "pool")?;
    let SharesBody { shares } = parse(&body(request)?)?;
    let authority = who.authority();
    let given = shares.len();
    state
        .store
        .writer()
        .write(move |tx| {
            let shares = shares
                .iter()
                .map(|(slug, share)| {
                    let share = sentinel_store::dispatch::Capacity {
                        cpu_millis: share.cpu_millis,
                        memory_bytes: share.memory_bytes,
                        disk_bytes: share.disk_bytes,
                    };
                    Ok((views::tenant_for_platform(tx, authority, slug)?, share))
                })
                .collect::<sentinel_store::Result<Vec<_>>>()?;
            tenancy::share_pool_out(tx, authority, pool, &shares, UnixMillis::now())
        })
        .map_err(store_error)?;
    state.controller.wake();
    ok(json!({ "pool": pool.to_string(), "shares": given }))
}

fn service_log(state: &State, request: &Request) -> Route {
    platform(state, request, false)?;
    let log = &state.service_log;
    let entries: Vec<_> = log
        .entries()
        .iter()
        .map(|each| {
            json!({
                "level": if each.error { "error" } else { "warning" },
                "event": each.event,
                "text": each.text,
                "first_ms": each.first.0,
                "last_ms": each.last.0,
                "times": each.times,
            })
        })
        .collect();
    ok(json!({
        "started_ms": log.started().0,
        "most": sentinel_core::service_log::KEPT,
        "entries": entries,
    }))
}

fn audit(state: &State, request: &Request, query: &str) -> Route {
    let who = platform(state, request, false)?;
    let before = before(query)?;
    let limit = limit(query);
    let records = state
        .store
        .read(|c| views::audit(c, who.authority(), before, limit))
        .map_err(store_error)?;
    let next = (records.len() == usize::from(limit))
        .then(|| records.last().map(|r| r.seq))
        .flatten();
    ok(json!({
        "events": records.iter().map(|r| json!({
            "seq": r.seq,
            "at_ms": r.at.0,
            "event": r.event.name(),
            "actor": r.actor.map(|u| u.to_string()),
            "actor_name": r.actor_name,
            "subject": r.subject.map(|u| u.to_string()).or_else(|| r.about.map(|a| a.to_string())),
            "subject_name": r.subject_name,
            "host_local": r.host_local,
            "detail": r.detail,
        })).collect::<Vec<_>>(),
        "next": next,
    }))
}

fn members(state: &State, request: &Request, slug: &str, query: &str) -> Route {
    let who = tenant_admin(state, request, false)?;
    let after: Option<UserId> = query_param(query, "after")
        .map(|v| id(v, "user"))
        .transpose()?;
    let limit = limit(query);
    let slug = slug.to_owned();
    let rows = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, &slug)?;
            views::members(c, who.principal, tenant, after, limit)
        })
        .map_err(store_error)?;
    let next = (rows.len() == usize::from(limit))
        .then(|| rows.last().map(|m| m.user.to_string()))
        .flatten();
    ok(json!({
        "members": rows.iter().map(|m| json!({
            "user": m.user.to_string(),
            "display_name": m.display_name,
            "username": m.username,
            "kind": if m.service { "service" } else { "person" },
            "role": role_name(m.role),
            "active": m.active,
            "source": if m.synced.is_some() { "github" } else { "app" },
            "synced_ms": m.synced.map(|t| t.0),
            "last_here": m.last_here,
            "second_factor": m.second_factor,
        })).collect::<Vec<_>>(),
        "next": next,
    }))
}

pub(crate) fn access_names(permissions: Permissions) -> Vec<&'static str> {
    ACCESS
        .into_iter()
        .filter(|(_, bit)| permissions.contains(*bit))
        .map(|(name, _)| name)
        .collect()
}

/// `access` is what was given, which `PUT …/grants/{user}` replaces, and `may` what it comes to with the role.
fn put_access(out: &mut Value, access: &views::Access) {
    out["access"] = json!(access_names(access.granted));
    out["may"] = json!(access_names(access.may));
    out["source"] = json!(if access.synced { "github" } else { "app" });
}

fn repo_grants(state: &State, request: &Request, slug: &str, name: &str, query: &str) -> Route {
    let who = tenant_admin(state, request, false)?;
    let after: Option<UserId> = query_param(query, "after")
        .map(|v| id(v, "user"))
        .transpose()?;
    let limit = limit(query);
    let rows = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
            // Before the name is looked up: a member who is no administrator does not learn which repositories exist.
            authz::require_tenant_admin(c, who.principal, tenant)?;
            let repo = lookup::repo_by_name(c, tenant, name)?;
            views::repo_members(c, who.principal, tenant, repo, after, limit)
        })
        .map_err(store_error)?;
    let next = (rows.len() == usize::from(limit))
        .then(|| rows.last().map(|m| m.user.to_string()))
        .flatten();
    ok(json!({
        "grants": rows.iter().map(|m| {
            let mut out = json!({
                "user": m.user.to_string(),
                "display_name": m.display_name,
                "username": m.username,
                "kind": if m.service { "service" } else { "person" },
                "role": role_name(m.role),
                "active": m.active,
            });
            put_access(&mut out, &m.access);
            out
        }).collect::<Vec<_>>(),
        "next": next,
    }))
}

fn member_access(state: &State, request: &Request, slug: &str, user: &str, query: &str) -> Route {
    let who = identify(state, request, false)?;
    let own = user == "me" || user.parse() == Ok(who.user);
    auth::require_scope(
        &who,
        if own {
            Scopes::RUNS_READ
        } else {
            Scopes::TENANT_ADMIN
        },
    )?;
    let after = query_param(query, "after");
    let limit = limit(query);
    let (user, role, rows) = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
            let user = if own {
                who.user
            } else {
                // Before the name is looked up, which would tell who is a member.
                authz::require_tenant_admin(c, who.principal, tenant)?;
                authz::resolve_member(c, tenant, user)?
            };
            let (role, rows) = views::member_repos(c, who.principal, tenant, user, after, limit)?;
            Ok((user, role, rows))
        })
        .map_err(store_error)?;
    let next = (rows.len() == usize::from(limit))
        .then(|| rows.last().map(|(name, _)| name.clone()))
        .flatten();
    ok(json!({
        "user": user.to_string(),
        "role": role_name(role),
        "repositories": rows.iter().map(|(name, access)| {
            let mut out = json!({ "name": name });
            put_access(&mut out, access);
            out
        }).collect::<Vec<_>>(),
        "next": next,
    }))
}

#[derive(Deserialize)]
struct BackingBody {
    source: String,
    #[serde(default)]
    reason: Option<String>,
}

/// Converting removes members GitHub does not confirm, so the admin must have linked GitHub first.
fn set_backing(state: &State, request: &mut Request, slug: &str) -> Route {
    let who = tenant_admin(state, request, true)?;
    let body: BackingBody = parse(&body(request)?)?;
    let github = match body.source.as_str() {
        "github" => true,
        "app" => false,
        _ => {
            return Err(err(
                ErrorCode::InvalidRequest,
                "source must be github or app",
            ));
        }
    };
    let (slug, reason, authority) = (slug.to_owned(), body.reason, who.authority());
    let principal = who.principal;
    state
        .store
        .writer()
        .write(move |tx| {
            let tenant = authz::member_tenant_by_slug(tx, principal, &slug)?;
            authz::require_tenant_admin(tx, principal, tenant)?;
            sentinel_store::github_members::set_backing(
                tx,
                authority,
                tenant,
                github,
                reason.as_deref(),
                UnixMillis::now(),
            )
        })
        .map_err(|e| match e {
            sentinel_store::Error::Conflict => err(
                ErrorCode::Conflict,
                "bind an installation of a GitHub organization to the tenant first",
            ),
            e => store_error(e),
        })?;
    ok(json!({ "source": body.source }))
}

#[derive(Deserialize)]
struct MemberBody {
    role: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
struct ReasonBody {
    #[serde(default)]
    reason: Option<String>,
}

fn set_member(state: &State, request: &mut Request, slug: &str, user: &str, put: bool) -> Route {
    let who = tenant_admin(state, request, true)?;
    let (role, reason) = if put {
        let body: MemberBody = parse(&body(request)?)?;
        (Some(parse_role(&body.role)?), body.reason)
    } else {
        let bytes = body(request)?;
        let reason = if bytes.is_empty() {
            None
        } else {
            parse::<ReasonBody>(&bytes)?.reason
        };
        (None, reason)
    };
    let (slug, user) = (slug.to_owned(), user.to_owned());
    let (principal, authority) = (who.principal, who.authority());
    let member = state
        .store
        .writer()
        .write(move |tx| {
            let tenant = authz::member_tenant_by_slug(tx, principal, &slug)?;
            // Check administration before resolving the name: resolving first would reveal which accounts exist.
            authz::require_tenant_admin(tx, principal, tenant)?;
            let user = authz::resolve_member(tx, tenant, &user)?;
            match role {
                Some(role) => {
                    authz::set_membership_as(tx, authority, tenant, user, role, reason.as_deref())?
                }
                None => authz::remove_membership_as(
                    tx,
                    authority,
                    tenant,
                    user,
                    reason.as_deref(),
                    UnixMillis::now(),
                )?,
            }
            Ok(user)
        })
        .map_err(|e| match e {
            sentinel_store::Error::Conflict => err(
                ErrorCode::Conflict,
                "the tenant's last administrator keeps the admin role",
            ),
            e => store_error(e),
        })?;
    ok(json!({
        "user": member.to_string(),
        "role": role.map(role_name),
    }))
}

#[derive(Deserialize)]
struct GrantBody {
    access: Vec<String>,
    #[serde(default)]
    reason: Option<String>,
}

fn repo_grant(state: &State, request: &mut Request, slug: &str, name: &str, user: &str) -> Route {
    let who = tenant_admin(state, request, true)?;
    let body: GrantBody = parse(&body(request)?)?;
    let permissions = access_of(&body.access)?;
    let (principal, authority, reason) = (who.principal, who.authority(), body.reason.clone());
    let (slug, name, user) = (slug.to_owned(), name.to_owned(), user.to_owned());
    let user = state
        .store
        .writer()
        .write(move |tx| {
            let tenant = authz::member_tenant_by_slug(tx, principal, &slug)?;
            let repo = lookup::repo_by_name(tx, tenant, &name)?;
            authz::require_tenant_admin(tx, principal, tenant).map_err(|e| match e {
                sentinel_store::Error::Forbidden => sentinel_store::Error::NotFound,
                other => other,
            })?;
            let user = authz::resolve_member(tx, tenant, &user)?;
            authz::set_repo_grant_as(tx, authority, repo, user, permissions, reason.as_deref())?;
            Ok(user)
        })
        .map_err(store_error)?;
    ok(json!({ "user": user.to_string(), "access": body.access }))
}

fn tenant_audit(state: &State, request: &Request, slug: &str, query: &str) -> Route {
    let who = tenant_admin(state, request, false)?;
    let before = before(query)?;
    let limit = limit(query);
    let slug = slug.to_owned();
    let records = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, &slug)?;
            views::operations(c, who.principal, tenant, before, limit)
        })
        .map_err(store_error)?;
    let next = (records.len() == usize::from(limit))
        .then(|| records.last().map(|(seq, _)| *seq))
        .flatten();
    ok(json!({
        "events": records.iter().map(|(seq, r)| {
            let (via, actor) = match r.actor {
                operations::Actor::HostLocal => ("host_local", None),
                operations::Actor::Credential(u) => ("credential", Some(u)),
                operations::Actor::Session(u) => ("session", Some(u)),
                operations::Actor::OAuth(u, _) => ("oauth", Some(u)),
                operations::Actor::ActionsRun(u) => ("actions_run", Some(u)),
            };
            let target = match r.action {
                operations::Action::CancelRun => {
                    sentinel_core::RunId::from_bytes(r.target).map(|id| id.to_string()).ok()
                }
                operations::Action::OpenImport
                | operations::Action::EndImport
                | operations::Action::DeliverImport => {
                    sentinel_core::ActionsImportId::from_bytes(r.target).map(|id| id.to_string()).ok()
                }
                _ => sentinel_core::JobId::from_bytes(r.target).map(|id| id.to_string()).ok(),
            };
            json!({
                "seq": seq,
                "at_ms": r.at.0,
                "action": match r.action {
                    operations::Action::CancelRun => "cancel_run",
                    operations::Action::CancelJob => "cancel_job",
                    operations::Action::RerunJob => "rerun_job",
                    operations::Action::ApproveJob => "approve_job",
                    operations::Action::RefuseJob => "refuse_job",
                    operations::Action::OpenImport => "open_import",
                    operations::Action::EndImport => "end_import",
                    operations::Action::DeliverImport => "deliver_import",
                },
                "target": target,
                "actor": actor.map(|u| u.to_string()),
                "via": via,
                "client": r.client,
                "details": r.details.as_deref().and_then(|text| serde_json::from_str::<Value>(text).ok()),
            })
        }).collect::<Vec<_>>(),
        "next": next,
    }))
}

pub(super) fn mfa_enrolled(state: &State, user: UserId) -> Result<bool, ApiError> {
    state
        .store
        .read(|c| mfa::enrolled(c, user))
        .map_err(store_error)
}
