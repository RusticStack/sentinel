//! Answers that stay open: event streams and long polls, and the seat each of them takes.

use sentinel_core::{
    AttemptId, RunId, TenantId, UserId,
    auth::{Permissions, Scopes},
};
use sentinel_protocol::error::{ApiError, ErrorCode};
use sentinel_store::{Error as StoreError, auth as authz, lookup, status};
use serde_json::json;

use super::{
    Reply, Route, authorize_run, err, header_value, id, identify, logs::no_log, ok, query_param,
    run_json, store_error, views::decoded,
};
use crate::{
    LOG_WAIT, State,
    auth::{self, Identity},
    http::Request,
    streams::{Lists, LogTail, Opening, Subject},
};

const SUBSCRIBER_RETRY_MS: u64 = 1_000;
const MAX_WAIT_MS: u64 = LOG_WAIT.as_millis() as u64;
const RECHECK: std::time::Duration = std::time::Duration::from_millis(10);
pub(super) const STOP_SLICE: std::time::Duration = std::time::Duration::from_millis(250);

pub(super) struct Standing {
    tenant: TenantId,
    epoch: i64,
    checked: std::time::Instant,
}

impl Standing {
    pub(super) fn new(state: &State, tenant: TenantId) -> Result<Standing, ApiError> {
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

    pub(super) fn recheck(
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

pub(super) fn subscriber(
    state: &State,
    user: UserId,
    tenant: TenantId,
) -> Result<crate::Seat, ApiError> {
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
pub(super) fn list_events(state: &State, request: &Request, query: &str) -> Route {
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

pub(super) fn run_events(state: &State, request: &Request, run: &str, query: &str) -> Route {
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

pub(super) fn log_stream(state: &State, request: &Request, attempt: &str, query: &str) -> Route {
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
        Some(gone) => Subject::Expired { attempt, gone },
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
pub(super) fn run_version(text: &str) -> Result<u64, ApiError> {
    (text.len() == 16)
        .then(|| u64::from_str_radix(text, 16).ok())
        .flatten()
        .ok_or_else(|| err(ErrorCode::InvalidRequest, "a run version is 16 hex digits"))
}

pub(super) fn run_wait(state: &State, request: &mut Request, run: &str, query: &str) -> Route {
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
