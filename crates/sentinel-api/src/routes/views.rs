use sentinel_core::{
    AttemptId, RepoId, UnixMillis,
    auth::{Permissions, Principal, Scopes},
};
use sentinel_protocol::{
    error::ErrorCode,
    limits::{MAX_PAGE_ITEMS, page_size},
    summary::{AttemptSummary, StepOutcome},
};
use sentinel_store::{
    auth as authz, auth::Authority, dispatch, feed, lookup, oauth::code::consent_choices, tenancy,
    views, workers,
};
use serde_json::{Value, json};

use super::{Route, err, id, identify, ok, overview::Include, query_param, store_error};
use crate::{
    State, auth,
    evidence::{step_outcome_name, step_state},
};

pub(super) fn decoded(
    query: &str,
    name: &str,
) -> Result<Option<String>, sentinel_protocol::error::ApiError> {
    let mut found = None;
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        if key == name {
            if found.is_some() {
                return Err(err(
                    ErrorCode::InvalidRequest,
                    format!("{name} given twice"),
                ));
            }
            found = Some(value.into_owned());
        }
    }
    Ok(found)
}

pub(super) fn my_tenants(state: &State, request: &crate::http::Request) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    let choices = state
        .store
        .read(|c| consent_choices(c, who.principal))
        .map_err(store_error)?;
    ok(json!({
        "tenants": choices
            .iter()
            .map(|c| json!({
                "slug": c.slug,
                "role": match c.role {
                    sentinel_core::auth::Role::Reader => "reader",
                    sentinel_core::auth::Role::Operator => "operator",
                    sentinel_core::auth::Role::TenantAdmin => "admin",
                },
                "kind": if c.personal { "personal" } else { "organization" },
                "membership": if c.github_backed { "github" } else { "app" },
            }))
            .collect::<Vec<_>>(),
        "super_admin": who.super_admin,
    }))
}

fn number(text: &str, what: &str) -> Result<u64, sentinel_protocol::error::ApiError> {
    text.parse()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| err(ErrorCode::InvalidRequest, format!("malformed {what}")))
}

/// A bare name means the branch: intake records full refs.
fn full_ref(name: String) -> String {
    if name.starts_with("refs/") {
        name
    } else {
        format!("refs/heads/{name}")
    }
}

/// The page `after` and `limit` ask for.
fn paging(query: &str) -> Result<(Option<feed::After>, u16), sentinel_protocol::error::ApiError> {
    let limit = page_size(query_param(query, "limit").and_then(|v| v.parse().ok()))
        .min(MAX_PAGE_ITEMS) as u16;
    let after = query_param(query, "after")
        .map(|v| {
            v.parse()
                .map_err(|_| err(ErrorCode::InvalidCursor, "invalid cursor"))
        })
        .transpose()?;
    if query_param(query, "before").is_some() {
        // Ignored, it would answer the first page again and again.
        return Err(err(
            ErrorCode::InvalidRequest,
            "page with after, not before",
        ));
    }
    Ok((after, limit))
}

/// The page as the answer states it, with what `include` adds to each run.
fn page_json(
    conn: &sentinel_store::Connection,
    page: &feed::Page,
    include: Include,
) -> sentinel_store::Result<Value> {
    let mut runs = Vec::with_capacity(page.runs.len());
    for r in &page.runs {
        let mut run = json!({
            "id": r.id.to_string(),
            "number": r.number,
            "repository": { "tenant": r.tenant, "name": r.repository },
            "sha": r.sha,
            "ref": r.ref_name,
            "head_ref": r.head_ref,
            "pr": r.pr_number,
            "pipeline": r.pipeline,
            "subject": r.subject,
            "author": r.author,
            "created_ms": r.created.0,
            "queued_ms": r.queued.0,
            "started_ms": r.started.map(|at| at.0),
            "finished_ms": r.finished.map(|at| at.0),
            "usual_ms": r.usual_ms,
            "state": super::run_state(r.state),
            "trigger": r.trigger,
            "waits_for_approval": r.asks,
        });
        include.read(conn, r, &mut run)?;
        runs.push(run);
    }
    Ok(json!({
        "runs": runs,
        "next": page.next.map(|next| next.to_string()),
    }))
}

/// The `repository=organization/name` of a query.
pub(super) fn repository(
    query: &str,
) -> Result<Option<(String, String)>, sentinel_protocol::error::ApiError> {
    decoded(query, "repository")?
        .map(|text| match text.split_once('/') {
            Some((tenant, name)) if !tenant.is_empty() && !name.is_empty() => {
                Ok((tenant.to_owned(), name.to_owned()))
            }
            _ => Err(err(
                ErrorCode::InvalidRequest,
                "repository is organization/name",
            )),
        })
        .transpose()
}

/// That repository, for a principal who may read it.
pub(super) fn readable(
    conn: &sentinel_store::Connection,
    principal: Principal,
    repository: Option<&(String, String)>,
) -> sentinel_store::Result<Option<RepoId>> {
    let Some((slug, name)) = repository else {
        return Ok(None);
    };
    let tenant = authz::member_tenant_by_slug(conn, principal, slug)?;
    let repo = lookup::repo_by_name(conn, tenant, name)?;
    authz::require_repo(conn, principal, repo, Permissions::READ)?;
    Ok(Some(repo))
}

/// The caller within the `tenant` a query names, so that every read is narrowed by the condition that already bounds a
/// credential of one tenant. A tenant the caller has no part in is one that does not exist.
pub(super) fn within(
    conn: &sentinel_store::Connection,
    principal: Principal,
    tenant: Option<&str>,
) -> sentinel_store::Result<Principal> {
    let Some(slug) = tenant else {
        return Ok(principal);
    };
    Ok(Principal {
        tenant: Some(authz::member_tenant_by_slug(conn, principal, slug)?),
        ..principal
    })
}

/// The newest runs of every repository the caller may read.
pub(super) fn feed(state: &State, request: &crate::http::Request, query: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    let (after, limit) = paging(query)?;
    let run_state = decoded(query, "state")?
        .map(|name| {
            super::parse_run_state(&name)
                .ok_or_else(|| err(ErrorCode::InvalidRequest, "no such run state"))
        })
        .transpose()?;
    let repository = repository(query)?;
    let tenant = decoded(query, "tenant")?;
    let include = Include::of(query, &who)?;
    let branch = decoded(query, "branch")?.map(full_ref);
    let mine = match decoded(query, "mine")?.as_deref() {
        None | Some("0") => false,
        Some("1") => true,
        Some(_) => return Err(err(ErrorCode::InvalidRequest, "mine is 1 or 0")),
    };
    let named = |key| {
        decoded(query, key)?
            .map(|value| number(&value, key))
            .transpose()
    };
    let mut ways = [
        branch.as_deref().map(feed::By::Ref),
        mine.then_some(feed::By::Mine),
        named("pr")?.map(feed::By::Pr),
        named("number")?.map(feed::By::Number),
    ]
    .into_iter()
    .flatten();
    let by = ways.next();
    if ways.next().is_some() {
        return Err(err(
            ErrorCode::InvalidRequest,
            "branch, mine, pr and number are exclusive",
        ));
    }
    let (event, author) = (decoded(query, "event")?, decoded(query, "author")?);
    let pipeline = decoded(query, "pipeline")?;
    let page = state
        .store
        .read(|c| {
            let principal = within(c, who.principal, tenant.as_deref())?;
            let filter = feed::Filter {
                repo: readable(c, principal, repository.as_ref())?,
                state: run_state,
                event: event.as_deref(),
                author: author.as_deref(),
                pipeline: pipeline.as_deref(),
                by,
            };
            let page = feed::page(c, principal, &filter, after, limit)?;
            page_json(c, &page, include)
        })
        .map_err(store_error)?;
    ok(page)
}

pub(super) fn runs(
    state: &State,
    request: &crate::http::Request,
    slug: &str,
    name: &str,
    query: &str,
) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    let (after, limit) = paging(query)?;
    let include = Include::of(query, &who)?;
    let ref_name = decoded(query, "ref")?.map(full_ref);
    let pr = decoded(query, "pr")?
        .map(|v| number(&v, "pr"))
        .transpose()?;
    let sha = decoded(query, "sha")?.map(|v| v.to_ascii_lowercase());
    let by = match (&ref_name, pr, &sha) {
        (None, None, None) => None,
        (Some(r), None, None) => Some(feed::By::Ref(r)),
        (None, Some(n), None) => Some(feed::By::Pr(n)),
        (None, None, Some(s)) => {
            if !(7..=64).contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(err(
                    ErrorCode::InvalidRequest,
                    "sha must be 7 to 64 hex digits",
                ));
            }
            Some(feed::By::Sha(s))
        }
        _ => {
            return Err(err(
                ErrorCode::InvalidRequest,
                "ref, pr and sha are exclusive",
            ));
        }
    };
    let page = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, slug)?;
            let repo = lookup::repo_by_name(c, tenant, name)?;
            authz::require_repo(c, who.principal, repo, Permissions::READ)?;
            let filter = feed::Filter {
                repo: Some(repo),
                by,
                ..feed::Filter::default()
            };
            let page = feed::page(c, who.principal, &filter, after, limit)?;
            page_json(c, &page, include)
        })
        .map_err(store_error)?;
    ok(page)
}

pub(super) fn attempt_steps(state: &State, request: &crate::http::Request, attempt: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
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
    let summary = AttemptSummary::decode(&bytes)
        .map_err(|_| err(ErrorCode::Internal, "stored summary unreadable"))?;
    let phases = summary.settle_phases;
    let mut timings = serde_json::Map::new();
    for (name, value) in [
        ("checkout", summary.checkout_ns),
        ("checkout_fetch", summary.checkout_fetch_ns),
        ("checkout_materialize", summary.checkout_materialize_ns),
        ("image_pull", summary.image_pull_ns),
        ("container_start", summary.container_start_ns),
        ("services", summary.services_ns),
        ("steps", summary.steps_ns),
        ("finalize", summary.finalize_ns),
        ("settle", summary.settle_ns),
        ("settle_services", phases.services_ns),
        ("settle_sources", phases.sources_ns),
        ("settle_copy_out", phases.copy_out_ns),
        ("settle_halt", phases.halt_ns),
        ("settle_store", phases.store_ns),
        ("settle_remove_sandbox", phases.remove_sandbox_ns),
        ("settle_remove_workspace", phases.remove_workspace_ns),
    ] {
        if let Some(ns) = value {
            timings.insert(name.to_owned(), json!(ns));
        }
    }
    ok(json!({
        "attempt": attempt.to_string(),
        "present": true,
        "timings_ns": timings,
        "image_present": summary.image_present,
        "guest_image": summary.guest_image,
        "services_ended": summary.services_ended,
        "oom_kills": summary.oom_kills,
        "reuse": summary.reuse.map(|reuse| json!({
            "entry": reuse.entry,
            "key": reuse.key,
            "generation": reuse.generation,
            "sealed_ms": reuse.sealed_ms,
            "files": reuse.files,
            "bytes": reuse.bytes,
            "restore_ns": reuse.restore_ns,
        })),
        "steps": summary.steps.iter().map(|s| {
            let mut step = json!({
                "index": s.index,
                "id": s.id,
                "outcome": step_state(s),
            });
            if s.allowed {
                step["allowed"] = json!(step_outcome_name(s.outcome));
            }
            if let Some(code) = s.outcome.exit_code() {
                step["exit_code"] = json!(code);
            }
            if let StepOutcome::Signaled { signal } = s.outcome {
                step["signal"] = json!(signal);
            }
            if let Some(ns) = s.duration_ns {
                step["duration_ns"] = json!(ns);
            }
            step
        }).collect::<Vec<_>>(),
        // What `finalize` did; null when the job has none or it did not run.
        "finalizer": summary.finalizer.map(|f| json!({
            "outcome": step_outcome_name(f.outcome),
            "duration_ns": f.duration_ns,
            "annotation": f.annotation,
        })),
        "detail": summary.detail,
    }))
}

pub(super) fn workers_view(state: &State, request: &crate::http::Request, query: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    let slug = query_param(query, "tenant")
        .ok_or_else(|| err(ErrorCode::InvalidRequest, "tenant query parameter required"))?
        .to_owned();
    let connected = state.controller.connected();
    let (platform, pools) = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, &slug)?;
            let authority = Authority::credential(who.principal);
            let platform = sentinel_store::auth::is_platform_admin(c, who.principal)?;
            let pools = tenancy::pools_for_tenant(c, authority, tenant)?;
            let mut out = Vec::with_capacity(pools.len());
            for pool in pools {
                let live = workers::in_pool(c, authority, pool.id)?;
                let mut loads = Vec::with_capacity(live.len());
                for worker in &live {
                    let member = (!platform).then_some((tenant, pool.share));
                    loads.push(views::worker_load(c, worker.id, member)?);
                }
                let share = !platform
                    && pool.share.is_some()
                    && tenancy::has_another_share(c, who.principal, pool.id, tenant)?;
                out.push((pool, live, loads, share));
            }
            Ok((platform, out))
        })
        .map_err(store_error)?;
    ok(json!({
        "pools": pools.iter().map(|(pool, live, loads, share)| {
            // The disk is what the machine measures, whoever fills it. That it is there for a share only would tell of one.
            let disk = platform;
            let mut out = json!({
            "id": pool.id.to_string(), "name": pool.name,
            "workers": live.iter().zip(loads).map(|(w, load)| {
                let mut worker = json!({
                    "id": w.id.to_string(), "name": w.name,
                    "arch": format!("{:?}", w.negotiated.arch).to_lowercase(),
                    "connected": connected.contains(&w.id),
                    "last_seen_ms": w.last_seen.map(|t| t.0),
                    "protocol": w.negotiated.protocol.0,
                    "software": w.software,
                    "draining": load.draining_since.is_some(),
                    "exposed": w.exposed,
                    "labels": load.labels,
                    "held_attempts": load.held_attempts,
                    "held": capacity_json(&load.held, false),
                    "free": capacity_json(&load.free, disk),
                });
                if platform {
                    worker["transport"] =
                        json!(state.controller.transport(w.id).map(|t| super::transport_json(&t)));
                }
                // A capacity the worker never reported is absent, not zero.
                if load.capacity.cpu_millis > 0 || load.capacity.memory_bytes > 0 {
                    worker["capacity"] = capacity_json(&load.capacity, disk);
                }
                if let Some(since) = load.draining_since {
                    worker["draining_since_ms"] = json!(since);
                }
                if let Some(until) = load.held_off_until {
                    worker["held_off_until_ms"] = json!(until);
                }
                if let Some(bytes) = load.cache_bytes {
                    worker["cache_bytes"] = json!(bytes);
                }
                if let Some(n) = load.host_workers {
                    worker["host_workers"] = json!(n);
                }
                worker
            }).collect::<Vec<_>>(),
            });
            if *share {
                out["share"] = json!(true);
            }
            // Who else uses the pool is not a member's to know, nor that somebody does.
            if platform {
                out["kind"] = json!(match pool.kind {
                    tenancy::PoolKind::Shared => "shared",
                    tenancy::PoolKind::Dedicated(_) => "dedicated",
                });
            }
            out
        }).collect::<Vec<_>>()
    }))
}

fn capacity_json(c: &dispatch::Capacity, report_zero_disk: bool) -> Value {
    let mut out = json!({ "cpu_millis": c.cpu_millis, "memory_bytes": c.memory_bytes });
    // Held zero stays absent; profile capacity and free explicitly report zero disk.
    if c.disk_bytes != 0 || report_zero_disk {
        out["disk_bytes"] = json!(c.disk_bytes);
    }
    out
}

const SYNC_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;

pub(super) fn sync(
    state: &State,
    request: &crate::http::Request,
    slug: &str,
    query: &str,
) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    let now = UnixMillis::now();
    let since = match query_param(query, "since_ms") {
        None => UnixMillis(now.0 - SYNC_WINDOW_MS),
        Some(v) => UnixMillis(
            v.parse::<i64>()
                .ok()
                .filter(|ms| *ms >= 0)
                .ok_or_else(|| err(ErrorCode::InvalidRequest, "malformed since_ms"))?,
        ),
    };
    let after = query_param(query, "after")
        .map(|v| id(v, "repository"))
        .transpose()?;
    let limit = page_size(query_param(query, "limit").and_then(|v| v.parse().ok()))
        .min(views::MAX_PAGE as usize) as u16;
    let slug = slug.to_owned();
    let (rows, refusals) = state
        .store
        .read(|c| {
            let tenant = authz::member_tenant_by_slug(c, who.principal, &slug)?;
            let rows = views::sync(c, who.principal, tenant, since, after, limit)?;
            let refusals = views::refusals(c, tenant, since, &rows)?;
            Ok((rows, refusals))
        })
        .map_err(store_error)?;
    let next = (rows.len() == usize::from(limit))
        .then(|| rows.last().map(|r| r.repo.to_string()))
        .flatten();
    ok(json!({
        "now_ms": now.0,
        "since_ms": since.0,
        "repos": rows.iter().map(|r| json!({
            "id": r.repo.to_string(),
            "name": r.name,
            "pending": r.pending,
            "oldest_pending_ms": r.oldest_pending_ms,
            "refused": r.refused,
            "last_refused_ms": r.last_refused_ms,
            "last_published_ms": r.last_published_ms,
            "open_deliveries": r.open_deliveries,
            "oldest_delivery_ms": r.oldest_delivery_ms,
        })).collect::<Vec<_>>(),
        "refusals": refusals.iter().map(|r| json!({
            "repository": { "id": r.repo.to_string(), "name": r.repo_name },
            "run": r.run.map(|run| run.to_string()),
            "job": r.job.map(|job| job.to_string()),
            "check": r.check,
            "reason": r.reason,
            "at_ms": r.at_ms,
        })).collect::<Vec<_>>(),
        "next": next,
    }))
}
