//! What a home page, a list and a worker's page read of many runs at once.

use sentinel_core::{
    AttemptId, JobId, JobState, Outcome, RunId, RunState, UnixMillis, WorkerId,
    auth::{Permissions, Scopes},
};
use sentinel_protocol::error::{ApiError, ErrorCode};
use sentinel_store::{
    auth as authz, failures,
    feed::{self, Listed},
    lookup, operations, overview, retention, runs, views,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    Request, Route, State, actor, auth, body, err, id, identify, ok, parse, run_state, store_error,
};

const DEFAULT_REPOSITORIES: u16 = 12;
const HISTOGRAM_MS: i64 = overview::DAY_MS;
const MAX_HISTOGRAM_MS: i64 = 7 * overview::DAY_MS;
const DEFAULT_BUCKETS: usize = 96;
const MAX_BUCKETS: usize = 200;
const WORKER_JOBS_MS: i64 = 30 * 60 * 1000;
const MAX_WORKER_JOBS_MS: i64 = overview::DAY_MS;
const MAX_WORKER_JOBS: u16 = 500;
const DEFAULT_POINTS: usize = 512;
const MAX_POINTS: usize = 2_000;

/// A whole number from `from` to `to`, or `default` when it is not given.
fn number<T>(query: &str, name: &str, default: T, from: T, to: T) -> Result<T, ApiError>
where
    T: std::str::FromStr + PartialOrd + std::fmt::Display + Copy,
{
    match super::decoded(query, name)? {
        None => Ok(default),
        Some(text) => text
            .parse()
            .ok()
            .filter(|n| *n >= from && *n <= to)
            .ok_or_else(|| {
                err(
                    ErrorCode::InvalidRequest,
                    format!("{name} must be a number from {from} to {to}"),
                )
            }),
    }
}

/// What a listing adds to each run when it is asked to.
#[derive(Clone, Copy, Default)]
pub(super) struct Include {
    jobs: bool,
    failure: bool,
}

impl Include {
    pub(super) fn of(query: &str, who: &auth::Identity) -> Result<Include, ApiError> {
        let mut include = Include::default();
        for part in super::decoded(query, "include")?
            .unwrap_or_default()
            .split(',')
            .filter(|part| !part.is_empty())
        {
            match part {
                "jobs" => include.jobs = true,
                "failure" => {
                    // A failure's words are the log's.
                    auth::require_scope(who, Scopes::LOGS_READ)?;
                    include.failure = true;
                }
                _ => {
                    return Err(err(
                        ErrorCode::InvalidRequest,
                        "include is jobs, failure or both",
                    ));
                }
            }
        }
        Ok(include)
    }

    /// The additions for the runs of one page: one keyed read of a run's jobs each, a second one for a failed run.
    pub(super) fn read(
        self,
        conn: &sentinel_store::Connection,
        run: &Listed,
        into: &mut Value,
    ) -> sentinel_store::Result<()> {
        if self.jobs {
            let shapes = feed::shapes(conn, run.tenant_id, run.id)?;
            into["jobs"] = shapes
                .iter()
                .map(|job| {
                    // A job that was not part of the rerun has no place on the rerun's time axis.
                    let before = run.queued != run.created
                        && job.times[3].is_some_and(|end| end.0 < run.queued.0);
                    let [ready, start, work, end] = job.times.map(|at| {
                        at.filter(|_| !before)
                            .map(|at| at.0.saturating_sub(run.queued.0).max(0))
                    });
                    json!([job.name, job.state.as_str(), ready, start, work, end])
                })
                .collect();
        }
        if self.failure {
            into["failure"] = match run.state {
                RunState::Terminal(outcome)
                    if !outcome.is_success() || outcome == Outcome::AllowedFailure =>
                {
                    first_failure(&failures::of_run(conn, run.tenant_id, run.id)?)
                }
                _ => Value::Null,
            };
        }
        Ok(())
    }
}

/// The first failed job that has a reason, with how many failed.
fn first_failure(failed: &[failures::FailedJob]) -> Value {
    failed
        .iter()
        .find_map(|job| {
            let mut failure = body_json(job.body.as_deref()?)?;
            failure["job"] = json!({ "id": job.job.to_string(), "name": job.name });
            let real = failed.iter().filter(|job| !job.allowed).count();
            failure["failed_jobs"] = json!(if real > 0 { real } else { failed.len() });
            Some(failure)
        })
        .unwrap_or(Value::Null)
}

/// A stored failure as part of an answer.
fn body_json(body: &str) -> Option<Value> {
    serde_json::from_str(body).ok()
}

pub(super) fn repositories(state: &State, request: &Request, query: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    let limit = number(query, "limit", DEFAULT_REPOSITORIES, 1, overview::MAX_PAGE)?;
    let brief = match super::decoded(query, "brief")?.as_deref() {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return Err(err(ErrorCode::InvalidRequest, "brief is true or false")),
    };
    let tenant = super::decoded(query, "tenant")?;
    let search = super::decoded(query, "q")?.unwrap_or_default();
    if search.len() > overview::MAX_SEARCH {
        return Err(err(ErrorCode::InvalidRequest, "q is too long"));
    }
    let by_standing = match super::decoded(query, "order")?.as_deref() {
        None | Some("newest") => false,
        Some("standing") => true,
        Some(_) => {
            return Err(err(
                ErrorCode::InvalidRequest,
                "order is newest or standing",
            ));
        }
    };
    let after = super::decoded(query, "after")?
        .map(|text| {
            cursor(&text, by_standing)
                .ok_or_else(|| err(ErrorCode::InvalidCursor, "invalid cursor"))
        })
        .transpose()?;
    let page = state
        .store
        .read(|c| {
            let within = super::views::within(c, who.principal, tenant.as_deref())?;
            // By standing it goes on counting the others, which are the choices beside this one.
            let (principal, organization) = if by_standing {
                (who.principal, tenant.as_deref())
            } else {
                (within, None)
            };
            let asked = overview::Asked {
                limit,
                after,
                search: &search,
                organization,
                by_standing,
                brief,
            };
            overview::summary(c, principal, asked, UnixMillis::now())
        })
        .map_err(store_error)?;
    let mut value = json!({
        "repositories": page.repositories.iter().map(|row| summary_json(row, brief)).collect::<Vec<_>>(),
        "total": page.total,
        "next": page.next.map(|at| match at.standing {
            Some(standing) => format!("{}.{}.{}", standing as u8, at.last_ms, at.repo),
            None => format!("{}.{}", at.last_ms, at.repo),
        }),
    });
    if let Some((found, organizations)) = &page.counts {
        value["standing"] = counts_json(found);
        value["organizations"] = organizations
            .iter()
            .map(|(slug, counts)| {
                let mut counts = counts_json(counts);
                counts["tenant"] = json!(slug);
                counts
            })
            .collect();
    }
    ok(value)
}

fn counts_json(counts: &overview::Counts) -> Value {
    let [failing, not_failing, unnamed, none, unread] = counts.standing;
    json!({
        "failing": failing,
        "not_failing": not_failing,
        "unnamed": unnamed,
        "none": none,
        "unread": unread,
    })
}

/// `next` of a page, given back: `standing.last_ms.repository`, in the order newest without the first part.
fn cursor(text: &str, by_standing: bool) -> Option<overview::Cursor> {
    let (standing, rest) = if by_standing {
        let (standing, rest) = text.split_once('.')?;
        let standing: usize = standing.parse().ok()?;
        (Some(*overview::Standing::ALL.get(standing)?), rest)
    } else {
        (None, text)
    };
    let (last_ms, repo) = rest.split_once('.')?;
    Some(overview::Cursor {
        standing,
        last_ms: last_ms.parse().ok()?,
        repo: repo.parse().ok()?,
    })
}

/// The row of one repository in the list above.
pub(super) fn repository(state: &State, request: &Request, text: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    let repo: sentinel_core::RepoId = id(text, "repository")?;
    let rows = state
        .store
        .read(|c| {
            authz::require_repo(c, who.principal, repo, Permissions::READ)?;
            let principal = sentinel_core::auth::Principal {
                repo: Some(repo),
                ..who.principal
            };
            overview::summary(c, principal, overview::Asked::newest(1), UnixMillis::now())
        })
        .map_err(store_error)?
        .repositories;
    match rows.first() {
        Some(row) => ok(summary_json(row, false)),
        None => Err(store_error(sentinel_store::Error::NotFound)),
    }
}

/// A part that was not asked for is absent: empty, it would say that there is nothing.
fn summary_json(r: &overview::Summary, brief: bool) -> Value {
    let mut value = json!({
            "id": r.repo.to_string(),
            "repository": { "tenant": r.tenant, "name": r.name },
            "branch": r.branch,
            "pipeline": r.pipeline,
            "state": r.state.map(run_state),
            "instead": r.instead.as_ref().map(|of| json!({
                "branch": of.branch,
                "state": run_state(of.state),
            })),
            "by": r.by.map(|by| json!({ "run": by.run.to_string(), "trigger": by.kind.as_str() })),
            "last_run_ms": r.last_run.map(|at| at.0),
            "usual_ms": r.usual_ms,
    });
    if !brief {
        value["results"] = r
            .results
            .iter()
            .map(|(state, length)| json!([run_state(*state), length]))
            .collect();
        value["days"] = r
            .days
            .iter()
            .map(|day| {
                json!({
                    "day_ms": day.day * overview::DAY_MS,
                    "median_ms": day.median_ms,
                    "passed": day.passed,
                    "failed": day.failed,
                })
            })
            .collect();
        value["change_ms"] = json!(r.change_ms);
        value["unstarted"] = json!(r.unstarted.as_ref().map(|came| json!({
            "event": came.event,
            "ref": came.ref_name,
            "subject": came.subject,
            "reason": came.reason,
            "detail": came.detail,
            "received_ms": came.received.0,
            "next_attempt_ms": came.next_attempt.map(|at| at.0),
        })));
    }
    value
}

pub(super) fn histogram(state: &State, request: &Request, query: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    let now = UnixMillis::now().0;
    let since = number(
        query,
        "since_ms",
        now - HISTOGRAM_MS,
        now - MAX_HISTOGRAM_MS,
        now - 1,
    )?;
    let buckets = number(query, "buckets", DEFAULT_BUCKETS, 1, MAX_BUCKETS)?;
    let bucket_ms = (now - since - 1).div_euclid(buckets as i64) + 1;
    let repository = super::views::repository(query)?;
    let tenant = super::decoded(query, "tenant")?;
    let counts = state
        .store
        .read(|c| {
            let principal = super::views::within(c, who.principal, tenant.as_deref())?;
            let repo = super::views::readable(c, principal, repository.as_ref())?;
            overview::histogram(c, principal, repo, UnixMillis(since), bucket_ms, buckets)
        })
        .map_err(store_error)?;
    ok(json!({
        "since_ms": since,
        "until_ms": since + bucket_ms * buckets as i64,
        "bucket_ms": bucket_ms,
        "buckets": counts.iter().map(|states| {
            states.iter()
                .map(|(state, n)| (run_state(*state).to_owned(), json!(n)))
                .collect::<serde_json::Map<String, Value>>()
        }).collect::<Vec<_>>(),
    }))
}

pub(super) fn worker_jobs(state: &State, request: &Request, worker: &str, query: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    let worker: WorkerId = id(worker, "worker")?;
    // Attempts are stamped with the steady clock.
    let now = UnixMillis::steady().0;
    let since = number(
        query,
        "since_ms",
        now - WORKER_JOBS_MS,
        now - MAX_WORKER_JOBS_MS,
        i64::MAX,
    )?;
    let ran = state
        .store
        .read(|c| views::worker_jobs(c, who.principal, worker, UnixMillis(since), MAX_WORKER_JOBS))
        .map_err(store_error)?;
    ok(json!({
        "worker": { "id": worker.to_string(), "name": ran.name },
        "since_ms": since,
        "now_ms": now,
        "jobs": ran.jobs.iter().map(|job| json!({
            "attempt": job.attempt.to_string(),
            "job": job.job.to_string(),
            "name": job.name,
            "run": job.run.to_string(),
            "repository": { "tenant": job.tenant, "name": job.repository },
            "state": job.state.map(JobState::as_str),
            "cpu_millis": job.cpu_millis,
            "memory_bytes": job.memory_bytes,
            "from_ms": job.from.0,
            "to_ms": job.to.map(|at| at.0),
        })).collect::<Vec<_>>(),
        "truncated": ran.truncated,
        "others": { "jobs": ran.others.0, "cpu_millis": ran.others.1 },
    }))
}

pub(super) fn log_outline(state: &State, request: &Request, attempt: &str, query: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::LOGS_READ)?;
    let attempt: AttemptId = id(attempt, "attempt")?;
    let limit = number(query, "points", DEFAULT_POINTS, 16, MAX_POINTS)?;
    let (run, job, standing) = state
        .store
        .read(|c| {
            let job = lookup::attempt_job(c, attempt)?;
            let run = lookup::job_run(c, job)?;
            let repo = lookup::run_repo(c, run)?;
            authz::require_repo(c, who.principal, repo, Permissions::READ)?;
            Ok((run, job, retention::log_standing(c, attempt)?))
        })
        .map_err(store_error)?;
    if let Some(gone) = standing.expired {
        return ok(json!({
            "attempt": attempt.to_string(),
            "complete": true,
            "expired_ms": gone.at.0,
            "deleted_by": super::cleanup::deleted_by(&gone),
            "lines": 0,
            "bytes": 0,
            "points": [],
        }));
    }
    let outline = state
        .logs
        .outline(run, job, attempt, limit)
        .map_err(|e| match e {
            sentinel_store::Error::NotFound => super::no_log(),
            e => store_error(e),
        })?;
    let last = outline.points.last();
    ok(json!({
        "attempt": attempt.to_string(),
        "complete": outline.complete,
        "lines": last.map_or(0, |p| p.lines),
        "bytes": last.map_or(0, |p| p.bytes),
        "points": outline.points.iter()
            .map(|p| json!([p.seq, p.lines, p.bytes, p.at.0, p.step]))
            .collect::<Vec<_>>(),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rerun {
    jobs: Which,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Which {
    Failed,
    All,
}

pub(super) fn rerun(state: &State, request: &mut Request, run: &str) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::RUNS_WRITE)?;
    let run: RunId = id(run, "run")?;
    let Rerun { jobs } = parse(&body(request)?)?;
    let again = state
        .store
        .writer()
        .write(move |tx| {
            let repo = lookup::run_repo(tx, run)?;
            let tenant = authz::require_repo(tx, who.principal, repo, Permissions::RUN)?;
            let now = UnixMillis::now();
            let steady = UnixMillis::steady();
            let again = match jobs {
                Which::Failed => runs::rerun_failed(tx, tenant, run, who.user, steady),
                Which::All => runs::rerun_all(tx, tenant, run, who.user, steady),
            }?;
            for (job, _) in &again {
                operations::record(
                    tx,
                    tenant,
                    operations::Action::RerunJob,
                    *job.as_bytes(),
                    actor(&who),
                    now,
                )?;
            }
            Ok(again)
        })
        .map_err(|e| match e {
            sentinel_store::Error::Conflict => match jobs {
                Which::Failed => err(ErrorCode::Conflict, "no job of this run failed")
                    .with_detail("reason", "nothing_failed"),
                Which::All => err(
                    ErrorCode::Conflict,
                    "this run goes on, was canceled or ran no job; start a new one instead",
                )
                .with_detail("reason", "not_whole"),
            },
            e => store_error(e),
        })?;
    state.controller.wake();
    ok(json!({
        "run": run.to_string(),
        "jobs": again.iter().map(|(job, state): &(JobId, JobState)| json!({
            "id": job.to_string(),
            "state": state.as_str(),
        })).collect::<Vec<_>>(),
    }))
}
