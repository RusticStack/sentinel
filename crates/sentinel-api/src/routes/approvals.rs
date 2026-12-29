//! The answers people give to jobs that wait for one, and what waits for the reader's.

use sentinel_core::{JobId, RunId, UnixMillis, auth::Scopes};
use sentinel_protocol::error::ErrorCode;
use sentinel_store::approvals::{self, Denied, Question};
use serde::Deserialize;
use serde_json::json;

use super::{
    Request, Route, State, actor, auth, body, err, id, identify, ok, operations, parse, store_error,
};

/// What an overview lists. Who has more waiting for them finds the others once these are answered.
const LISTED: u16 = 50;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Refusal {
    asked_ms: i64,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Consent {
    asked_ms: i64,
}

pub(super) fn open(state: &State, request: &Request, query: &str) -> Route {
    let who = identify(state, request, false)?;
    auth::require_scope(&who, Scopes::RUNS_READ)?;
    let tenant = super::decoded(query, "tenant")?;
    let run: Option<RunId> = super::decoded(query, "run")?
        .map(|text| id(&text, "run"))
        .transpose()?;
    let open = state
        .store
        .read(|c| {
            let principal = super::views::within(c, who.principal, tenant.as_deref())?;
            approvals::open_to(c, principal, run, LISTED)
        })
        .map_err(store_error)?;
    ok(json!({
        "approvals": open.iter().map(|open| {
            let mut one = json!({
                "job": { "id": open.job.to_string(), "name": open.job_name },
                "run": { "id": open.run.to_string(), "number": open.number },
                "repository": { "tenant": open.tenant, "name": open.repository },
                "ask": open.ask,
                "asked_ms": open.asked.0,
                "expires_ms": open.due.0,
            });
            if let Some(stakes) = &open.stakes {
                one["secrets"] = stakes.secrets.iter()
                    .map(|(name, guard)| json!({ "name": name, "approval": guard.as_str() }))
                    .collect();
                one["inputs"] = stakes.inputs.iter()
                    .map(|(name, value)| json!({ "name": name, "value": value }))
                    .collect();
            }
            one
        }).collect::<Vec<_>>(),
    }))
}

pub(super) fn answer(state: &State, request: &mut Request, job: &str, approve: bool) -> Route {
    let who = identify(state, request, true)?;
    auth::require_scope(&who, Scopes::RUNS_WRITE)?;
    let job: JobId = id(job, "job")?;
    let (asked, reason) = if approve {
        let Consent { asked_ms } = parse(&body(request)?)?;
        (asked_ms, None)
    } else {
        let Refusal { asked_ms, reason } = parse(&body(request)?)?;
        // One line, so that a terminal and a list can show it.
        let reason = reason
            .split(|c: char| c.is_whitespace() || c.is_control())
            .filter(|word| !word.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let reason = sentinel_core::text::line(&reason, approvals::MAX_REASON_CHARS + 1)
            .filter(|reason| reason.chars().count() <= approvals::MAX_REASON_CHARS)
            .ok_or_else(|| {
                err(
                    ErrorCode::InvalidRequest,
                    format!(
                        "say why in at most {} characters",
                        approvals::MAX_REASON_CHARS
                    ),
                )
            })?;
        (asked_ms, Some(reason))
    };
    let given = state
        .store
        .writer()
        .write(move |tx| {
            let answer = approvals::answer(
                tx,
                who.principal,
                job,
                UnixMillis(asked),
                approve,
                reason.as_deref(),
                UnixMillis::steady(),
            )?;
            if let Ok((tenant, _)) = &answer {
                operations::record(
                    tx,
                    *tenant,
                    if approve {
                        operations::Action::ApproveJob
                    } else {
                        operations::Action::RefuseJob
                    },
                    *job.as_bytes(),
                    actor(&who),
                    UnixMillis::now(),
                )?;
            }
            Ok(answer)
        })
        .map_err(store_error)?;
    match given {
        Ok((_, next)) => {
            state.controller.wake();
            ok(json!({ "job": job.to_string(), "state": next.as_str() }))
        }
        Err(denied) => {
            let (code, text) = match denied {
                Denied::NotAPerson => {
                    (ErrorCode::Forbidden, "a service account cannot answer this")
                }
                Denied::NotAnAdmin => (
                    ErrorCode::Forbidden,
                    "an administrator of the organization has to answer this",
                ),
                Denied::Author => (
                    ErrorCode::Forbidden,
                    "you caused this run, so somebody else has to answer",
                ),
                Denied::NotLinked => (
                    ErrorCode::Forbidden,
                    "this run came from GitHub, and no GitHub account was linked to yours when it began, so it cannot be told that you did not cause it; somebody else has to answer, and an account you link now counts for later runs",
                ),
                Denied::AuthorUnknown => (
                    ErrorCode::Forbidden,
                    "no person is known to have caused this run, so nobody can be told from its author; start a new run by hand, whose author you then are, and somebody else can answer, or leave not_author out of the pipeline",
                ),
                Denied::NotWaiting => {
                    (ErrorCode::Conflict, "the job does not wait for an approval")
                }
                Denied::AskedAgain => (
                    ErrorCode::Conflict,
                    "the job has asked again since then; look at the run once more and answer that",
                ),
            };
            Err(err(code, text).with_detail("reason", denied.as_str()))
        }
    }
}

/// The state of a question as the run's document has it.
#[derive(serde::Serialize)]
pub(super) struct Approval<'a> {
    state: &'static str,
    ask: &'a str,
    by: &'static str,
    not_author: bool,
    author_unknown: bool,
    asked_ms: Option<i64>,
    asked_again: bool,
    expires_ms: Option<i64>,
    answered_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    answered_by: Option<super::run::Actor<'a>>,
    reason: Option<&'a str>,
}

impl<'a> From<&'a Question> for Approval<'a> {
    fn from(question: &'a Question) -> Self {
        Self {
            state: question.standing.as_str(),
            ask: &question.ask,
            by: if question.by_admins {
                "admins"
            } else {
                "members"
            },
            not_author: question.not_author,
            author_unknown: question.author_unknown,
            asked_ms: question.asked.map(|at| at.0),
            asked_again: question.asked_again,
            expires_ms: question.due.map(|at| at.0),
            answered_ms: question.answered.map(|at| at.0),
            answered_by: super::run::named(question.answered_by.as_ref()),
            reason: question.reason.as_deref(),
        }
    }
}
