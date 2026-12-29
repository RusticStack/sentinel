//! The log of an attempt, page by page or as it grows, and the search through the logs.

use std::sync::atomic::Ordering;

use sentinel_core::{
    AttemptId, JobId, RunId, TenantId, UnixMillis,
    auth::{Permissions, Principal, Scopes},
};
use sentinel_protocol::{
    cursor::{Cursor, Seq, StreamKind},
    error::{ApiError, ErrorCode},
    limits::page_size,
};
use sentinel_store::{Error as StoreError, auth as authz, logs, lookup};
use serde_json::{Value, json};

use super::{
    Route, err, id, identify, ok, query_param, store_error,
    waits::{STOP_SLICE, Standing, subscriber},
};
use crate::{LOG_WAIT, State, auth, http::Request};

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

pub(super) fn attempt_logs(
    state: &State,
    request: &mut Request,
    attempt: &str,
    query: &str,
) -> Route {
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
            "expired_ms": expired.at.0,
            "deleted_by": super::cleanup::deleted_by(&expired),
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

fn log_may_begin(state: &State, attempt: AttemptId) -> Result<bool, StoreError> {
    let standing = state
        .store
        .read(|c| sentinel_store::retention::log_standing(c, attempt))?;
    Ok(standing.released.is_none())
}

pub(crate) fn no_log() -> ApiError {
    err(ErrorCode::NotFound, "this attempt left no log")
}

pub(super) fn log_search(state: &State, request: &Request, attempt: &str, query: &str) -> Route {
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
            "expired_ms": expired.at.0,
            "deleted_by": super::cleanup::deleted_by(&expired),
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
