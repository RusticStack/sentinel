//! Rows hold coalesced desired state; the seq guard keeps a publisher that read an older generation from overwriting a newer one.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{CheckId, DeliveryId, JobId, RepoId, RunId, TenantId, UnixMillis};

use crate::{Error, Result, approvals::Standing, runs::SkipReason};

mod slot;
pub(crate) use slot::{Again, again};
use slot::{Content, Refuses};

pub const AGGREGATE_SCOPE: &str = "aggregate";
pub const AGGREGATE_NAME: &str = "sentinel / ci";
pub const JOB_PREFIX: &str = "sentinel / ";
pub const EXTERNAL_PREFIX: &str = "sentinel:";

pub const MAX_ATTEMPTS: u32 = 8;
pub const MAX_TERMINAL_ATTEMPTS: u32 = 40;
pub(crate) const BASE_BACKOFF_MS: i64 = 1_000;
const MAX_BACKOFF_MS: i64 = 5 * 60 * 1000;
const TERMINAL_MAX_BACKOFF_MS: i64 = 15 * 60 * 1000;
pub const MAX_DEFER_MS: i64 = 60 * 60 * 1000;
pub const REARM_WINDOW_MS: i64 = 7 * 24 * 60 * 60 * 1000;
pub const REARM_LIMIT: u32 = 1_000;

macro_rules! columns {
    () => {
        "id, tenant_id, repo_id, run_id, delivery_id, scope, name, head_sha,
    external_id, status, conclusion, title, summary, check_run_id, seq, published_seq, state, reason,
    check_suite_id, create_seq, waits"
    };
}
const COLUMNS: &str = columns!();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Pending,
    Published,
    Refused,
}

impl State {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Published => "published",
            Self::Refused => "refused",
        }
    }

    const fn decode(code: i64) -> Option<Self> {
        Some(match code {
            0 => Self::Pending,
            1 => Self::Published,
            2 => Self::Refused,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Queued,
    InProgress,
    Completed,
}

impl Status {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::InProgress => "in_progress",
            Self::Completed => "completed",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "queued" => Self::Queued,
            "in_progress" => Self::InProgress,
            "completed" => Self::Completed,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conclusion {
    Success,
    Failure,
    Neutral,
    Cancelled,
    TimedOut,
    Skipped,
    ActionRequired,
}

impl Conclusion {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Neutral => "neutral",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::Skipped => "skipped",
            Self::ActionRequired => "action_required",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "success" => Self::Success,
            "failure" => Self::Failure,
            "neutral" => Self::Neutral,
            "cancelled" => Self::Cancelled,
            "timed_out" => Self::TimedOut,
            "skipped" => Self::Skipped,
            "action_required" => Self::ActionRequired,
            _ => return None,
        })
    }

    fn of_reason(reason: &str) -> Option<Conclusion> {
        Some(match reason {
            // Nothing ran and nothing is owed: the transition already has a check.
            "ref_deleted" | "duplicate" | "superseded" | "merge_group_duplicate" | "pr_closed" => {
                return None;
            }
            // A job pushed or opened it with its token. A neutral check would satisfy a branch that requires one, for a
            // commit nothing has tested.
            "own_token" => return None,
            // A repository without a pipeline did not ask for a check.
            "no_pipeline" => return None,
            // Nobody waits for a group that is gone. One that GitHub makes again under the same name must not find
            // its commit approved.
            "merge_group_merged" | "merge_group_destroyed" => return None,
            // The repository's own pipeline says that nothing has to run.
            "no_trigger" => Conclusion::Neutral,
            // Nothing is wrong with the change, but nothing tested it: it must not satisfy a required check.
            "fork_pr" | "merge_unavailable" | "pull_request_dropped" => Conclusion::ActionRequired,
            _ => Conclusion::Failure,
        })
    }

    const fn of_outcome(outcome: sentinel_core::Outcome) -> Conclusion {
        use sentinel_core::Outcome;
        match outcome {
            Outcome::Passed => Self::Success,
            // GitHub accepts it for a required check, and does not show it as passed.
            Outcome::AllowedFailure => Self::Neutral,
            Outcome::Failed | Outcome::InfraFailed => Self::Failure,
            Outcome::TimedOut => Self::TimedOut,
            Outcome::Canceled => Self::Cancelled,
            Outcome::Skipped => Self::Skipped,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Publication {
    pub id: CheckId,
    pub tenant: TenantId,
    pub repo: RepoId,
    pub run: Option<RunId>,
    pub delivery: Option<DeliveryId>,
    pub scope: String,
    pub name: String,
    pub head_sha: String,
    pub external_id: String,
    pub status: Status,
    pub conclusion: Option<Conclusion>,
    pub title: String,
    pub summary: String,
    pub check_run_id: Option<i64>,
    pub check_suite_id: Option<i64>,
    pub create_seq: Option<i64>,
    pub seq: i64,
    pub published_seq: i64,
    pub state: State,
    pub reason: Option<String>,
    /// Why no worker can run the job, as the check now says it on GitHub: `None` when that was never sent for this state
    /// of the job, empty once it was taken back.
    pub waits: Option<String>,
}

#[derive(Debug, Default)]
pub struct Due {
    pub publications: Vec<Publication>,
    /// Durable keys of rows that could not be decoded, exactly as stored (a damaged row may hold its key as
    /// something other than a 16-byte blob). The batch limit bounds both vectors.
    pub corrupt: Vec<rusqlite::types::Value>,
}

impl Due {
    pub fn is_empty(&self) -> bool {
        self.publications.is_empty() && self.corrupt.is_empty()
    }
}

pub fn create_identity(external_id: &str, seq: i64) -> String {
    format!("{external_id}:{seq}")
}

impl Publication {
    /// What the forge knows this publication by, or will when it is created now.
    pub fn forge_identity(&self) -> String {
        create_identity(&self.external_id, self.create_seq.unwrap_or(self.seq))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retry {
    Scheduled {
        attempts: u32,
        next_attempt_ms: i64,
    },
    /// The attempt budget is spent; the row is refused with that reason.
    Exhausted,
}

pub fn backoff_ms(attempts: u32) -> i64 {
    BASE_BACKOFF_MS
        .saturating_mul(1i64 << attempts.min(20))
        .min(MAX_BACKOFF_MS)
}

fn terminal_backoff_ms(attempts: u32) -> i64 {
    BASE_BACKOFF_MS
        .saturating_mul(1i64 << attempts.min(20))
        .min(TERMINAL_MAX_BACKOFF_MS)
}

/// `lost`: a fault ended an attempt of the job, and it runs again by itself. The check stays in progress until then: on
/// GitHub a check that goes back to queued looks like a new one.
fn job_content(
    state: sentinel_core::JobState,
    class: Option<sentinel_core::FailureClass>,
    skip: Option<SkipReason>,
    lost: bool,
    asks: &Asks,
    job: &str,
) -> Content {
    use sentinel_core::JobState as S;
    let (status, conclusion, title, summary) = match state {
        S::Queued if lost => (
            Status::InProgress,
            None,
            RUNNING_AGAIN,
            format!("job {job}: an infrastructure fault ended it, and it runs again by itself"),
        ),
        S::Blocked if asks.standing == Some(Standing::Waiting) => (
            Status::Queued,
            None,
            WAITS_FOR_APPROVAL,
            match &asks.ask {
                // The summary is Markdown, and the question is whatever the pipeline says.
                Some(ask) => format!(
                    "job {job} waits until somebody approves it: {}",
                    sentinel_core::text::escape_markdown(ask)
                ),
                None => format!("job {job} waits until somebody approves it"),
            },
        ),
        S::Blocked | S::Queued => (
            Status::Queued,
            None,
            "Queued",
            format!("job {job}: waiting for a worker"),
        ),
        S::Leased | S::Preparing | S::Running | S::Finalizing if lost => (
            Status::InProgress,
            None,
            RUNNING_AGAIN,
            format!("job {job}: running again after an infrastructure fault"),
        ),
        S::Leased | S::Preparing | S::Running | S::Finalizing => (
            Status::InProgress,
            None,
            "Running",
            format!("job {job}: running"),
        ),
        S::Terminal(outcome) => {
            use sentinel_core::Outcome as O;
            let class = class
                .map(sentinel_core::FailureClass::as_str)
                .unwrap_or("-");
            let (title, why) = match (outcome, class) {
                (O::Passed, _) => ("Passed", "passed".to_owned()),
                (O::AllowedFailure, "-") => (
                    "Passed, with allowed failures",
                    "a step failed that is allowed to fail".to_owned(),
                ),
                (O::AllowedFailure, class) => (
                    "Failed, and allowed to",
                    format!("failed ({class}), which the pipeline allows"),
                ),
                (O::Skipped, _) => (
                    "Skipped",
                    match skip {
                        Some(SkipReason::Paths) => "did not run, no file changed that it is about",
                        Some(SkipReason::Condition) => "did not run, its condition was false",
                        Some(SkipReason::Dependency) => "did not run, a job it needs did not pass",
                        Some(SkipReason::Canceled) => "did not run, the run was canceled",
                        None => "did not run",
                    }
                    .to_owned(),
                ),
                // Who refused stays in Sentinel: the check may be public.
                (O::Canceled, _) if asks.standing == Some(Standing::Refused) => {
                    ("Refused", "somebody refused to let it go on".to_owned())
                }
                (O::Canceled, _) if asks.standing == Some(Standing::Expired) => {
                    ("Not approved", "nobody approved it in time".to_owned())
                }
                (O::Canceled, _) => ("Cancelled", "cancellation was requested".to_owned()),
                (O::TimedOut, "queue_timeout") => {
                    ("Timed out", "waited too long for a worker".to_owned())
                }
                (O::TimedOut, _) => ("Timed out", "exceeded its time budget".to_owned()),
                (O::Failed, "command_failed") => ("Failed", "a command exited non-zero".to_owned()),
                (O::Failed, "command_signaled") => {
                    ("Failed", "a command was killed by a signal".to_owned())
                }
                (O::Failed, "out_of_memory") => {
                    ("Failed", "the container ran out of memory".to_owned())
                }
                (O::Failed, "artifact_missing") => {
                    ("Failed", "a required artifact is missing".to_owned())
                }
                (O::Failed, _) => ("Failed", "failed".to_owned()),
                (O::InfraFailed, _) => (
                    "Infrastructure failure",
                    format!("sentinel could not run it ({class})"),
                ),
            };
            (
                Status::Completed,
                Some(match skip {
                    // GitHub accepts `skipped` for a required check, and here something was not tested that should be.
                    Some(SkipReason::Dependency | SkipReason::Canceled)
                        if outcome == O::Skipped =>
                    {
                        Conclusion::Cancelled
                    }
                    _ => Conclusion::of_outcome(outcome),
                }),
                title,
                format!("job {job}: {why}"),
            )
        }
    };
    Content {
        status,
        conclusion,
        title: title.into(),
        summary,
    }
}

/// The title while a job runs again after a fault, or is about to.
pub const RUNNING_AGAIN: &str = "Running again";

pub const WAITS_FOR_APPROVAL: &str = "Waiting for approval";

/// How the question of a job stands, and what it asks while it is open.
struct Asks {
    standing: Option<Standing>,
    ask: Option<String>,
}

pub const NO_WORKER_FITS: &str = "No worker fits";

/// What the check of a waiting job says when no worker can run it. The check may be public, so it names no worker.
pub fn why(conn: &Connection, publication: &Publication) -> Result<Option<String>> {
    if publication.status != Status::Queued {
        return Ok(None);
    }
    let Ok(job) = publication.scope.parse::<JobId>() else {
        return Ok(None);
    };
    Ok(
        crate::dispatch::never_fits(conn, publication.tenant, job)?.map(|(name, reason)| {
            format!("{name} is waiting: {}", reason.public_text())
                .chars()
                .take(MAX_SUMMARY_CHARS)
                .collect()
        }),
    )
}

/// Records, with [`published`], what the check of a waiting job now says of the workers. While that is not empty, a change
/// of the workers makes the row due again (the triggers `check_waits_*`). One that came while the check was being sent is
/// seen here.
pub fn waits_said(
    tx: &Transaction<'_>,
    id: CheckId,
    seq: i64,
    waits: &str,
    now: UnixMillis,
) -> Result<()> {
    let said = tx
        .prepare_cached("UPDATE check_publications SET waits = ?3 WHERE id = ?1 AND seq = ?2")?
        .execute(params![id.as_bytes(), seq, waits])?;
    if said == 0 || waits.is_empty() {
        return Ok(());
    }
    let Some(publication) = get(tx, id)? else {
        return Ok(());
    };
    if why(tx, &publication)?.as_deref() != Some(waits) {
        tx.prepare_cached(
            "UPDATE check_publications SET seq = seq + 1, state = 0, attempts = 0,
                next_attempt_ms = NULL, settled_ms = NULL, updated_ms = ?2
             WHERE id = ?1",
        )?
        .execute(params![id.as_bytes(), now.0])?;
    }
    Ok(())
}

fn aggregate_content(
    states: impl Iterator<Item = (sentinel_core::JobState, bool, bool)>,
) -> Result<Content> {
    use sentinel_core::{JobState, Outcome as O};
    let (mut total, mut passed, mut failed, mut skipped, mut cancelled) = (0usize, 0, 0, 0, 0);
    let mut allowed = 0usize;
    let mut again = false;
    // Blocked jobs besides those that ask wait for others, so they move only once somebody answers.
    let (mut asking, mut moving) = (0usize, false);
    let state = sentinel_core::aggregate(states.map(|(state, lost, asks)| {
        total += 1;
        asking += usize::from(asks);
        moving |= !state.is_terminal() && state != JobState::Blocked;
        again |= lost && !state.is_terminal();
        if let JobState::Terminal(outcome) = state {
            match outcome {
                O::Passed => passed += 1,
                O::Failed | O::InfraFailed => failed += 1,
                O::Skipped => skipped += 1,
                O::AllowedFailure => allowed += 1,
                O::Canceled => cancelled += 1,
                O::TimedOut => {}
            }
        }
        state
    }));
    if total == 0 {
        return Err(Error::Corrupt("run has no jobs"));
    }
    let mut summary = format!(
        "{passed}/{total} jobs passed · {failed} failed · {skipped} skipped · {cancelled} cancelled",
    );
    if allowed > 0 {
        summary.push_str(&format!(" · {allowed} with allowed failures"));
    }
    let stopped = asking > 0 && !moving;
    if stopped {
        summary.push_str(&format!(" · {asking} waiting for approval"));
    }
    let (status, conclusion, title, summary) = match state {
        sentinel_core::RunState::Pending if stopped => {
            (Status::Queued, None, WAITS_FOR_APPROVAL, summary)
        }
        sentinel_core::RunState::Active if stopped => {
            (Status::InProgress, None, WAITS_FOR_APPROVAL, summary)
        }
        sentinel_core::RunState::Pending if again => {
            (Status::InProgress, None, RUNNING_AGAIN, summary)
        }
        sentinel_core::RunState::Pending => (
            Status::Queued,
            None,
            "Queued",
            format!("{total} jobs waiting for a worker"),
        ),
        sentinel_core::RunState::Active => (Status::InProgress, None, "Running", summary),
        sentinel_core::RunState::Terminal(outcome) => {
            let title = match outcome {
                O::Passed => "Passed",
                O::Skipped => "Skipped",
                O::AllowedFailure => "Passed, with allowed failures",
                O::Canceled => "Cancelled",
                O::TimedOut => "Timed out",
                O::Failed => "Failed",
                O::InfraFailed => "Infrastructure failure",
            };
            (
                Status::Completed,
                Some(Conclusion::of_outcome(outcome)),
                title,
                summary,
            )
        }
    };
    Ok(Content {
        status,
        conclusion,
        title: title.into(),
        summary,
    })
}

struct RunFacts {
    repo: RepoId,
    head_sha: String,
    /// The named pipeline the run belongs to; `None` is the document's unnamed one.
    pipeline: Option<String>,
    /// A newer run of its concurrency group took its place.
    replaced: bool,
}

fn run_facts(conn: &Connection, tenant: TenantId, run: RunId) -> Result<Option<RunFacts>> {
    /// `(head sha, repository, forge association, trigger, pipeline, replaced)`.
    type Row = (String, [u8; 16], i64, Option<String>, Option<String>, bool);
    let row: Option<Row> = conn
        .prepare_cached(
            "SELECT COALESCE(p.head_sha, r.source_sha), r.repo_id, (b.installation_id IS NOT NULL), p.trigger, r.pipeline,
                r.replaced
             FROM runs r
             LEFT JOIN source_bindings b ON b.repo_id = r.repo_id AND b.revoked = 0
             LEFT JOIN run_provenance p ON p.run_id = r.id
             WHERE r.id = ?1 AND r.tenant_id = ?2",
        )?
        .query_row(params![run.as_bytes(), tenant.as_bytes()], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })
        .optional()?;
    let Some((head_sha, repo, forge, trigger, pipeline, replaced)) = row else {
        return Ok(None);
    };
    let event_driven = matches!(
        trigger.as_deref(),
        Some("push" | "tag" | "pull_request" | "merge_group")
    );
    if forge == 0 || !event_driven {
        return Ok(None);
    }
    Ok(Some(RunFacts {
        repo: RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?,
        head_sha,
        pipeline,
        replaced,
    }))
}

/// The branch, tag, merge group or pull request a run is about, when that happened, and the event itself.
const EVENT_OF_RUN_SQL: &str =
    "SELECT CASE p.trigger WHEN 'pull_request' THEN 'pull:' || p.pr_number
            WHEN 'merge_group' THEN 'group:' || COALESCE(p.group_ref, p.ref_name, '')
            ELSE 'ref:' || COALESCE(p.ref_name, '') END,
        COALESCE(w.updated_ms, d.received_ms, p.created_ms), COALESCE(p.delivery_id, p.run_id)
     FROM run_provenance p
     LEFT JOIN webhook_deliveries d ON d.id = p.delivery_id
     LEFT JOIN pr_deliveries w ON w.delivery_id = d.id WHERE p.run_id = ?1";

struct Draft<'a> {
    tenant: TenantId,
    repo: RepoId,
    run: Option<RunId>,
    delivery: Option<DeliveryId>,
    scope: &'a str,
    name: &'a str,
    head_sha: &'a str,
    external: String,
    content: Content,
    /// It says nothing where another event speaks.
    yields: bool,
}

/// Records what a run, a job or an event has to say, and with it what every check of that name on the commit says.
/// `true`: the check is new, and its event has still to be recorded ([`arrived`]).
fn publish(tx: &Transaction<'_>, draft: Draft<'_>, now: UnixMillis) -> Result<bool> {
    let known: Option<[u8; 16]> = match (draft.run, draft.delivery) {
        (Some(run), _) => tx
            .prepare_cached("SELECT id FROM check_publications WHERE run_id = ?1 AND scope = ?2")?
            .query_row(params![run.as_bytes(), draft.scope], |r| r.get(0)),
        (None, delivery) => tx
            .prepare_cached(
                "SELECT id FROM check_publications WHERE delivery_id = ?1 AND name = ?2",
            )?
            .query_row(
                params![delivery.map(|d| d.as_bytes().to_vec()), draft.name],
                |r| r.get(0),
            ),
    }
    .optional()?;
    if let Some(id) = known {
        let news = slot::News {
            id: CheckId::from_bytes(id).map_err(|_| Error::Corrupt("check id"))?,
            own: draft.content,
            yields: draft.yields,
        };
        let slot = slot::Slot {
            repo: draft.repo,
            head: draft.head_sha,
            name: draft.name,
        };
        slot::settle(tx, slot, Some(&news), false, now)?;
        return Ok(false);
    }
    tx.prepare_cached(
        "INSERT INTO check_publications(id, tenant_id, repo_id, run_id, delivery_id, scope, name,
            head_sha, external_id, status, conclusion, title, summary, seq, state, created_ms, updated_ms,
            yields, event)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 1, 0, ?14, ?14, ?15,
            COALESCE(?5, (SELECT COALESCE(delivery_id, run_id) FROM run_provenance WHERE run_id = ?4)))",
    )?
    .execute(params![
        CheckId::new().as_bytes(),
        draft.tenant.as_bytes(),
        draft.repo.as_bytes(),
        draft.run.map(|r| r.as_bytes().to_vec()),
        draft.delivery.map(|d| d.as_bytes().to_vec()),
        draft.scope,
        draft.name,
        draft.head_sha,
        draft.external,
        draft.content.status.as_str(),
        draft.content.conclusion.map(Conclusion::as_str),
        draft.content.title,
        draft.content.summary,
        now.0,
        draft.yields
    ])?;
    Ok(true)
}

/// Records that the event of a run is the newest of its source, now that all its checks are there.
fn arrived(
    tx: &Transaction<'_>,
    tenant: TenantId,
    run: RunId,
    facts: &RunFacts,
    now: UnixMillis,
) -> Result<()> {
    let (source, at, id): (String, i64, [u8; 16]) = tx
        .prepare_cached(EVENT_OF_RUN_SQL)?
        .query_row([run.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    let event = slot::Event {
        tenant,
        repo: facts.repo,
        head: &facts.head_sha,
        source: &source,
        id,
        at,
        refuses: Refuses::Nothing,
    };
    let left = slot::came(tx, &event)?;
    slot::settle_head(tx, facts.repo, &facts.head_sha, false, now)?;
    settle_left(tx, facts.repo, &left, now)
}

fn settle_left(
    tx: &Transaction<'_>,
    repo: RepoId,
    heads: &[String],
    now: UnixMillis,
) -> Result<()> {
    for head in heads {
        slot::settle_head(tx, repo, head, false, now)?;
    }
    Ok(())
}

/// A branch or tag was deleted: what ran for it no longer counts where it was.
pub(crate) fn ref_gone(
    tx: &Transaction<'_>,
    repo: RepoId,
    reference: &str,
    now: UnixMillis,
) -> Result<()> {
    let left = slot::gone(tx, repo, &format!("ref:{reference}"), now.0)?;
    settle_left(tx, repo, &left, now)
}

fn external_id(run: RunId, scope: &str) -> String {
    format!("{EXTERNAL_PREFIX}{run}:{scope}")
}

pub fn record_run(
    tx: &Transaction<'_>,
    tenant: TenantId,
    run: RunId,
    now: UnixMillis,
) -> Result<usize> {
    let Some(facts) = run_facts(tx, tenant, run)? else {
        return Ok(0);
    };
    let rows = tx
        .prepare_cached(
            "SELECT id, name, state_code, failure_class, skip, lost_reruns > 0, approval,
                CASE approval WHEN 2 THEN (SELECT ask FROM approvals WHERE job_id = jobs.id) END FROM jobs
             WHERE run_id = ?1 AND tenant_id = ?2 ORDER BY spec_index",
        )?
        .query_map(params![run.as_bytes(), tenant.as_bytes()], |r| {
            Ok((r.get::<_, [u8; 16]>(0)?, job_row(r, 1)?))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut written = 0;
    let mut new = false;
    for (job, row) in rows {
        let job = JobId::from_bytes(job).map_err(|_| Error::Corrupt("job_id"))?;
        new |= upsert_job(tx, tenant, run, job, &facts, row, now)?;
        written += 1;
    }
    new |= record_aggregate(tx, tenant, run, &facts, now)?;
    if new {
        arrived(tx, tenant, run, &facts, now)?;
    }
    Ok(written + 1)
}

pub fn qualified_name(job: &str) -> String {
    let mut name = String::with_capacity(JOB_PREFIX.len() + job.len());
    name.push_str(JOB_PREFIX);
    name.push_str(job);
    name
}

/// The check a job of a run publishes: namespaced by its pipeline when that pipeline is named, and
/// the bare name when it is not.
pub fn qualified_name_for(pipeline: Option<&str>, job: &str) -> String {
    sentinel_pipeline::job_check_name(pipeline, job)
}

/// The aggregate a run publishes: `sentinel / ci` unnamed, `sentinel / <name>` named.
pub fn aggregate_name(pipeline: Option<&str>) -> String {
    sentinel_pipeline::compile::aggregate_check_name(pipeline)
}

/// The state of a job, whether it was lost before, and whether it waits for an approval.
fn standing(row: &rusqlite::Row<'_>) -> Result<(sentinel_core::JobState, bool, bool)> {
    let state = crate::codec::decode_state(row.get(0)?).ok_or(Error::Corrupt("state_code"))?;
    Ok((state, row.get(1)?, row.get(2)?))
}

fn record_aggregate(
    tx: &Transaction<'_>,
    tenant: TenantId,
    run: RunId,
    facts: &RunFacts,
    now: UnixMillis,
) -> Result<bool> {
    let mut stmt = tx.prepare_cached(
        "SELECT state_code, lost_reruns > 0, approval = 2 FROM jobs WHERE run_id = ?1 AND tenant_id = ?2",
    )?;
    let mut rows = stmt.query(params![run.as_bytes(), tenant.as_bytes()])?;
    let mut fault = None;
    let content = aggregate_content(std::iter::from_fn(|| match rows.next() {
        Ok(Some(row)) => match standing(row) {
            Ok(job) => Some(job),
            Err(e) => {
                fault = Some(e);
                None
            }
        },
        Ok(None) => None,
        Err(e) => {
            fault = Some(Error::from(e));
            None
        }
    }));
    if let Some(e) = fault {
        return Err(e);
    }
    let content = content?;
    let name = aggregate_name(facts.pipeline.as_deref());
    publish(
        tx,
        Draft {
            tenant,
            repo: facts.repo,
            run: Some(run),
            delivery: None,
            scope: AGGREGATE_SCOPE,
            name: &name,
            head_sha: &facts.head_sha,
            external: external_id(run, AGGREGATE_SCOPE),
            yields: facts.replaced && content.conclusion == Some(Conclusion::Cancelled),
            content,
        },
        now,
    )
}

/// The name, state, failure class and skip reason of a job, whether it was lost before, how its approval stands and what
/// it asks, from column `at` on.
type JobRow = (
    String,
    i64,
    Option<i64>,
    Option<i64>,
    bool,
    i64,
    Option<String>,
);

fn job_row(r: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<JobRow> {
    Ok((
        r.get(at)?,
        r.get(at + 1)?,
        r.get(at + 2)?,
        r.get(at + 3)?,
        r.get(at + 4)?,
        r.get(at + 5)?,
        r.get(at + 6)?,
    ))
}

fn upsert_job(
    tx: &Transaction<'_>,
    tenant: TenantId,
    run: RunId,
    job: JobId,
    facts: &RunFacts,
    (name, state, class, skip, lost, approval, ask): JobRow,
    now: UnixMillis,
) -> Result<bool> {
    let state = crate::codec::decode_state(state).ok_or(Error::Corrupt("state_code"))?;
    let class = class
        .map(|code| crate::codec::decode_failure(code).ok_or(Error::Corrupt("failure_class")))
        .transpose()?;
    let asks = Asks {
        standing: Standing::decode(approval)?,
        ask,
    };
    let content = job_content(state, class, SkipReason::decode(skip)?, lost, &asks, &name);
    let scope = job.to_string();
    publish(
        tx,
        Draft {
            tenant,
            repo: facts.repo,
            run: Some(run),
            delivery: None,
            scope: &scope,
            name: &qualified_name_for(facts.pipeline.as_deref(), &name),
            head_sha: &facts.head_sha,
            external: external_id(run, &scope),
            yields: facts.replaced && content.conclusion == Some(Conclusion::Cancelled),
            content,
        },
        now,
    )
}

pub fn record_job(
    tx: &Transaction<'_>,
    tenant: TenantId,
    job: JobId,
    now: UnixMillis,
) -> Result<()> {
    let row = tx
        .prepare_cached(
            "SELECT run_id, name, state_code, failure_class, skip, lost_reruns > 0, approval,
                CASE approval WHEN 2 THEN (SELECT ask FROM approvals WHERE job_id = jobs.id) END FROM jobs
             WHERE id = ?1 AND tenant_id = ?2",
        )?
        .query_row(params![job.as_bytes(), tenant.as_bytes()], |r| {
            Ok((r.get::<_, [u8; 16]>(0)?, job_row(r, 1)?))
        })
        .optional()?;
    let Some((run, row)) = row else {
        return Err(Error::Corrupt("job"));
    };
    let run = RunId::from_bytes(run).map_err(|_| Error::Corrupt("run_id"))?;
    let Some(facts) = run_facts(tx, tenant, run)? else {
        return Ok(());
    };
    let new = upsert_job(tx, tenant, run, job, &facts, row, now)?;
    if record_aggregate(tx, tenant, run, &facts, now)? || new {
        arrived(tx, tenant, run, &facts, now)?;
    }
    Ok(())
}

/// The bound the table puts on a summary, in characters.
const MAX_SUMMARY_CHARS: usize = 1024;

/// What a delivery is about, where a check can be owed for it.
struct Delivered {
    tenant: TenantId,
    repo: RepoId,
    head_sha: String,
    reference: Option<String>,
    source: String,
    at: i64,
    push: bool,
}

fn delivered(conn: &Connection, delivery: DeliveryId) -> Result<Option<Delivered>> {
    type Row = (
        [u8; 16],
        [u8; 16],
        String,
        Option<String>,
        Option<i64>,
        Option<i64>,
        bool,
        String,
        i64,
    );
    // A runner-mode delivery publishes no Sentinel check at all: GitHub reports that job
    // under the workflow's own name, so no outcome here is Sentinel's to report.
    let row: Option<Row> = conn
        .prepare_cached(
            "SELECT d.tenant_id, d.repo_id, COALESCE(p.head_sha, d.new_sha), d.ref_name,
                    (b.installation_id IS NOT NULL), b.revoked, d.event IN ('push', 'ref_update'),
                    CASE WHEN p.number IS NOT NULL THEN 'pull:' || p.number
                        WHEN m.head_ref IS NOT NULL THEN 'group:' || m.head_ref
                        ELSE 'ref:' || COALESCE(d.ref_name, '') END,
                    COALESCE(p.updated_ms, d.received_ms)
             FROM webhook_deliveries d
             LEFT JOIN pr_deliveries p ON p.delivery_id = d.id
             LEFT JOIN merge_deliveries m ON m.delivery_id = d.id
             LEFT JOIN source_bindings b ON b.repo_id = d.repo_id
             WHERE d.id = ?1 AND d.event <> 'workflow_job'",
        )?
        .query_row([delivery.as_bytes()], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
            ))
        })
        .optional()?;
    let Some((tenant, repo, head_sha, reference, forge, revoked, push, source, at)) = row else {
        return Ok(None);
    };
    // A deletion has no commit that a check could stand on.
    if forge != Some(1) || revoked == Some(1) || sentinel_protocol::intake::is_zero_sha(&head_sha) {
        return Ok(None);
    }
    Ok(Some(Delivered {
        tenant: TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?,
        repo: RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?,
        head_sha,
        reference,
        source,
        at,
        push,
    }))
}

/// Records what a delivery that did not run says of its commit: with a check of its own, or by where its branch or pull
/// request is now.
pub fn record_delivery(
    tx: &Transaction<'_>,
    delivery: DeliveryId,
    reason: &str,
    detail: Option<&str>,
    now: UnixMillis,
) -> Result<()> {
    // Told late, or of a group that is known: nothing is where it was not before.
    if matches!(
        reason,
        "superseded" | "merge_group_duplicate" | "merge_group_merged" | "merge_group_destroyed"
    ) {
        return Ok(());
    }
    let Some(about) = delivered(tx, delivery)? else {
        return Ok(());
    };
    let Delivered { repo, head_sha, .. } = &about;
    let conclusion = Conclusion::of_reason(reason).filter(|_| {
        about
            .reference
            .as_deref()
            .is_none_or(|r| !r.starts_with("refs/tags/"))
    });
    // Whoever may open a pull request from a fork must not be able to hold up what is tested here, nor to fill it.
    if reason == "fork_pr" {
        if !shown(tx, &about, true)? {
            publish_refusal(tx, &about, delivery, 0, AGGREGATE_NAME, reason, detail, now)?;
        }
        return Ok(());
    }
    // The push of a branch comes with the event of its pull request, which may be yet to come.
    let silent = reason == "no_trigger" && (about.push || shown(tx, &about, false)?);
    let conclusion = conclusion.filter(|_| !silent);
    let event = slot::Event {
        tenant: about.tenant,
        repo: *repo,
        head: head_sha,
        source: &about.source,
        id: *delivery.as_bytes(),
        at: about.at,
        refuses: match conclusion {
            None | Some(Conclusion::Neutral) => Refuses::Nothing,
            Some(_) => Refuses::Everything,
        },
    };
    let left = match reason {
        // A tag has no check to say it with, and a commit can have many of them.
        _ if about.source.starts_with("ref:refs/tags/") && reason != "duplicate" => {
            slot::leave(tx, &event)?
        }
        "pr_closed" => match slot::closed(tx, &event)? {
            Some(left) => left,
            None => return Ok(()),
        },
        "duplicate" => slot::came_back(tx, &event)?,
        _ => {
            if conclusion.is_some() {
                publish_refusal(tx, &about, delivery, 0, AGGREGATE_NAME, reason, detail, now)?;
            }
            slot::came(tx, &event)?
        }
    };
    slot::settle_head(tx, *repo, head_sha, true, now)?;
    settle_left(tx, *repo, &left, now)
}

/// The checks of the pipelines a delivery matched that could not run. Others of the same delivery may have.
pub(crate) fn record_refusals(
    tx: &Transaction<'_>,
    delivery: DeliveryId,
    refused: &[crate::intake::Refusal],
    now: UnixMillis,
) -> Result<()> {
    let Some(about) = delivered(tx, delivery)? else {
        return Ok(());
    };
    if about
        .reference
        .as_deref()
        .is_some_and(|r| r.starts_with("refs/tags/"))
    {
        return Ok(());
    }
    for (at, refusal) in refused.iter().enumerate() {
        let name = aggregate_name(refusal.pipeline.as_deref());
        let detail = crate::intake::describe_refusals(std::slice::from_ref(refusal));
        publish_refusal(
            tx,
            &about,
            delivery,
            at,
            &name,
            refusal.reason,
            Some(&detail),
            now,
        )?;
    }
    let left = slot::came(
        tx,
        &slot::Event {
            tenant: about.tenant,
            repo: about.repo,
            head: &about.head_sha,
            source: &about.source,
            id: *delivery.as_bytes(),
            at: about.at,
            refuses: Refuses::Pipelines,
        },
    )?;
    slot::settle_head(tx, about.repo, &about.head_sha, true, now)?;
    settle_left(tx, about.repo, &left, now)
}

/// Whether the commit has a check for the whole pipeline, `forks`: those of pull requests from forks too.
fn shown(conn: &Connection, about: &Delivered, forks: bool) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM check_publications c LEFT JOIN webhook_deliveries d ON d.id = c.delivery_id
             WHERE c.repo_id = ?1 AND c.head_sha = ?2 AND c.name = ?3 AND (?4 OR d.reason IS NOT 'fork_pr'))",
        )?
        .query_row(
            params![about.repo.as_bytes(), about.head_sha, AGGREGATE_NAME, forks],
            |r| r.get(0),
        )?)
}

#[expect(clippy::too_many_arguments, reason = "the fields of one check")]
fn publish_refusal(
    tx: &Transaction<'_>,
    about: &Delivered,
    delivery: DeliveryId,
    at: usize,
    name: &str,
    reason: &str,
    detail: Option<&str>,
    now: UnixMillis,
) -> Result<()> {
    let conclusion = Conclusion::of_reason(reason).unwrap_or(Conclusion::Failure);
    let external = match at {
        0 => format!("{EXTERNAL_PREFIX}dlv:{delivery}"),
        at => format!("{EXTERNAL_PREFIX}dlv:{delivery}/{at}"),
    };
    publish(
        tx,
        Draft {
            tenant: about.tenant,
            repo: about.repo,
            run: None,
            delivery: Some(delivery),
            scope: AGGREGATE_SCOPE,
            name,
            head_sha: &about.head_sha,
            external,
            content: delivery_content(conclusion, reason, about.reference.as_deref(), detail),
            yields: matches!(reason, "no_trigger" | "fork_pr"),
        },
        now,
    )?;
    Ok(())
}

/// What the check of an event says that did not run.
fn delivery_content(
    conclusion: Conclusion,
    reason: &str,
    ref_name: Option<&str>,
    detail: Option<&str>,
) -> Content {
    let (title, why) = match reason {
        "no_trigger" => ("Not run", "the pipeline does not declare this event"),
        "fork_pr" => (
            "Not tested",
            "a pull request from a fork does not run here; somebody with write access can push its branch to this repository and open a pull request from there",
        ),
        "merge_unavailable" => (
            "Not tested",
            "GitHub made no merge of this pull request that could be tested; resolve the conflict with the base branch and push",
        ),
        "pull_request_dropped" => (
            "Not tested",
            "the base branch runs this pipeline for pull requests, and the pull request takes that out of it; somebody who may merge without the check has to look at it",
        ),
        "merge_group_repository" => (
            "Not run",
            "the merge group belongs to another repository than the source",
        ),
        "binding_revoked" => ("Not run", "the source binding was revoked"),
        "tenant_suspended" => ("Not run", "the repository's tenant is suspended"),
        "access_removed" => (
            "Not run",
            "the GitHub App installation no longer grants access",
        ),
        "destination_refused" => (
            "Not run",
            "the deployment no longer approves this source's destination",
        ),
        "ref_not_allowed" => ("Not run", "the binding does not allow this ref"),
        "pipeline_invalid" => ("Not run", "the pipeline did not compile"),
        "image_unresolved" => ("Not run", "a job image cannot be had from its registry"),
        "artifact_class_unknown" => (
            "Not run",
            "an artifact names a retention class this deployment does not define",
        ),
        "app_permission" => (
            "Not run",
            "the GitHub App lacks a permission that a job declares",
        ),
        "pusher_unknown" => (
            "Not run",
            "nobody says who made this tag, and a job could write to the repository",
        ),
        "pipeline_too_large" => ("Not run", "the pipeline file is over the size limit"),
        "source_unavailable" => ("Not run", "no usable source credential exists"),
        "no_forge_association" => ("Not run", "the pull request has no forge association"),
        "pr_metadata" => ("Not run", "the pull request metadata is incomplete"),
        "resolution_attempts" => ("Not run", "source resolution failed repeatedly"),
        _ => ("Not run", "the event did not produce a run"),
    };
    let mut summary = match ref_name {
        Some(reference) => format!("{why} ({reason}): {}", slot::quoted(reference)),
        None => format!("{why} ({reason})"),
    };
    if let Some(detail) = detail {
        summary.push_str("\n\n");
        summary.extend(detail.chars().filter(|c| *c == '\n' || !c.is_control()));
    }
    if let Some((end, _)) = summary.char_indices().nth(MAX_SUMMARY_CHARS) {
        summary.truncate(end);
    }
    Content {
        status: Status::Completed,
        conclusion: Some(conclusion),
        title: title.into(),
        summary,
    }
}

pub fn due(conn: &Connection, now: UnixMillis, limit: u16) -> Result<Due> {
    let mut stmt = conn.prepare_cached(concat!(
        "SELECT ",
        columns!(),
        " FROM check_publications
         WHERE state = 0 AND published_seq < seq
           AND (next_attempt_ms IS NULL OR next_attempt_ms <= ?1)
         ORDER BY created_ms, id LIMIT ?2"
    ))?;
    let mut rows = stmt.query(params![now.0, limit])?;
    let mut due = Due::default();
    while let Some(row) = rows.next()? {
        // Keep the durable key even when the typed ID or any other column is corrupt, and even when the key
        // itself is not a blob: any stored value reads as a `Value`, so one damaged row cannot fail the batch.
        let id: rusqlite::types::Value = row.get(0)?;
        match decode_row(row) {
            Ok(fields) => match decode(fields) {
                Ok(publication) => due.publications.push(publication),
                Err(Error::Corrupt(_)) => due.corrupt.push(id),
                Err(error) => return Err(error),
            },
            // Row extraction only decodes SQLite values; stepping errors above remain lane faults.
            Err(_) => due.corrupt.push(id),
        }
    }
    Ok(due)
}

pub fn next_due_ms(conn: &Connection) -> Result<Option<i64>> {
    Ok(conn
        .prepare_cached(
            "SELECT COALESCE(next_attempt_ms, 0) FROM check_publications
             WHERE state = 0 AND published_seq < seq
             ORDER BY next_attempt_ms LIMIT 1",
        )?
        .query_row([], |r| r.get(0))
        .optional()?)
}

pub fn get(conn: &Connection, id: CheckId) -> Result<Option<Publication>> {
    let row = conn
        .prepare_cached(&format!(
            "SELECT {COLUMNS} FROM check_publications WHERE id = ?1"
        ))?
        .query_row([id.as_bytes()], decode_row)
        .optional()?;
    row.map(decode).transpose()
}

pub fn of_run(conn: &Connection, tenant: TenantId, run: RunId) -> Result<Vec<Publication>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {COLUMNS} FROM check_publications
         WHERE tenant_id = ?1 AND run_id = ?2 ORDER BY scope"
    ))?;
    let rows = stmt.query_map(params![tenant.as_bytes(), run.as_bytes()], decode_row)?;
    rows.map(|row| decode(row?)).collect()
}

pub fn of_delivery(conn: &Connection, delivery: DeliveryId) -> Result<Option<Publication>> {
    let row = conn
        .prepare_cached(&format!(
            "SELECT {COLUMNS} FROM check_publications WHERE delivery_id = ?1 ORDER BY name LIMIT 1"
        ))?
        .query_row([delivery.as_bytes()], decode_row)
        .optional()?;
    row.map(decode).transpose()
}

type Fields = (
    [u8; 16],
    [u8; 16],
    [u8; 16],
    Option<[u8; 16]>,
    Option<[u8; 16]>,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    String,
    Option<i64>,
    i64,
    i64,
    i64,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<String>,
);

fn decode_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Fields> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
        r.get(10)?,
        r.get(11)?,
        r.get(12)?,
        r.get(13)?,
        r.get(14)?,
        r.get(15)?,
        r.get(16)?,
        r.get(17)?,
        r.get(18)?,
        r.get(19)?,
        r.get(20)?,
    ))
}

fn decode(row: Fields) -> Result<Publication> {
    let (
        id,
        tenant,
        repo,
        run,
        delivery,
        scope,
        name,
        head_sha,
        external_id,
        status,
        conclusion,
        title,
        summary,
        check_run_id,
        seq,
        published_seq,
        state,
        reason,
        check_suite_id,
        create_seq,
        waits,
    ) = row;
    Ok(Publication {
        id: CheckId::from_bytes(id).map_err(|_| Error::Corrupt("check id"))?,
        tenant: TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?,
        repo: RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?,
        run: run
            .map(|b| RunId::from_bytes(b).map_err(|_| Error::Corrupt("run_id")))
            .transpose()?,
        delivery: delivery
            .map(|b| DeliveryId::from_bytes(b).map_err(|_| Error::Corrupt("delivery_id")))
            .transpose()?,
        scope,
        name,
        head_sha,
        external_id,
        status: Status::parse(&status).ok_or(Error::Corrupt("check status"))?,
        conclusion: match conclusion.as_deref() {
            None => None,
            Some(text) => Some(Conclusion::parse(text).ok_or(Error::Corrupt("check conclusion"))?),
        },
        title,
        summary,
        check_run_id,
        check_suite_id,
        create_seq,
        seq,
        published_seq,
        state: State::decode(state).ok_or(Error::Corrupt("check state"))?,
        reason,
        waits,
    })
}

/// Durably marked before a create request, so a retry adopts by external_id instead of creating a second run.
pub fn create_started(tx: &Transaction<'_>, id: CheckId, seq: i64, now: UnixMillis) -> Result<()> {
    started(tx, id, seq, None, now)
}

/// Durably marked before a completed payload is sent to an existing run, which takes this generation's identity with it.
/// The handle is recorded too: a run found by its old identity could not be found by it again.
pub fn completion_started(
    tx: &Transaction<'_>,
    id: CheckId,
    seq: i64,
    check_run_id: i64,
    now: UnixMillis,
) -> Result<()> {
    started(tx, id, seq, Some(check_run_id), now)
}

fn started(
    tx: &Transaction<'_>,
    id: CheckId,
    seq: i64,
    check_run_id: Option<i64>,
    now: UnixMillis,
) -> Result<()> {
    let changed = tx
        .prepare_cached(
            "UPDATE check_publications SET create_seq = ?2,
                check_run_id = COALESCE(?4, check_run_id), updated_ms = ?3
             WHERE id = ?1 AND seq = ?2",
        )?
        .execute(params![id.as_bytes(), seq, now.0, check_run_id])?;
    if changed != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

pub fn published(
    tx: &Transaction<'_>,
    id: CheckId,
    seq: i64,
    check_run_id: i64,
    check_suite_id: Option<i64>,
    now: UnixMillis,
    sent_status: Status,
) -> Result<bool> {
    let current =
        tx.prepare_cached(
            "UPDATE check_publications SET check_run_id = ?3,
                check_suite_id = COALESCE(?4, check_suite_id), published_seq = ?2, state = 1,
                reason = NULL, next_attempt_ms = NULL, settled_ms = ?5, updated_ms = ?5
             WHERE id = ?1 AND seq = ?2",
        )?
        .execute(params![
            id.as_bytes(),
            seq,
            check_run_id,
            check_suite_id,
            now.0
        ])? == 1;
    // A run sent before completion is still live, so the newer generation updates it. A completed one is not.
    if !current && sent_status != Status::Completed {
        tx.prepare_cached(
            "UPDATE check_publications SET check_run_id = ?2,
                check_suite_id = COALESCE(?3, check_suite_id), updated_ms = ?4 WHERE id = ?1",
        )?
        .execute(params![id.as_bytes(), check_run_id, check_suite_id, now.0])?;
    }
    Ok(current)
}

pub fn retry(
    tx: &Transaction<'_>,
    id: CheckId,
    seq: i64,
    now: UnixMillis,
    delay_ms: i64,
) -> Result<Retry> {
    let (attempts, status): (i64, String) = tx
        .prepare_cached(
            "SELECT attempts, status FROM check_publications WHERE id = ?1 AND seq = ?2",
        )?
        .query_row(params![id.as_bytes(), seq], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?
        .ok_or(Error::Conflict)?;
    let terminal = status == Status::Completed.as_str();
    let (budget, ceiling) = if terminal {
        (MAX_TERMINAL_ATTEMPTS, TERMINAL_MAX_BACKOFF_MS)
    } else {
        (MAX_ATTEMPTS, MAX_BACKOFF_MS)
    };
    let next = u32::try_from(attempts.saturating_add(1)).unwrap_or(u32::MAX);
    if next >= budget {
        refused(tx, id, seq, "attempts", now)?;
        return Ok(Retry::Exhausted);
    }
    let base = if terminal {
        terminal_backoff_ms(next)
    } else {
        backoff_ms(next)
    };
    let wait = base.max(delay_ms.clamp(0, ceiling));
    let next_attempt_ms = now.0.saturating_add(wait);
    let changed = tx
        .prepare_cached(
            "UPDATE check_publications SET attempts = ?3, next_attempt_ms = ?4, updated_ms = ?5
         WHERE id = ?1 AND seq = ?2",
        )?
        .execute(params![
            id.as_bytes(),
            seq,
            next as i64,
            next_attempt_ms,
            now.0
        ])?;
    if changed != 1 {
        return Err(Error::Conflict);
    }
    Ok(Retry::Scheduled {
        attempts: next,
        next_attempt_ms,
    })
}

pub fn defer(
    tx: &Transaction<'_>,
    id: CheckId,
    seq: i64,
    now: UnixMillis,
    until_ms: i64,
) -> Result<bool> {
    let until = until_ms.min(now.0.saturating_add(MAX_DEFER_MS));
    let changed = tx
        .prepare_cached(
            "UPDATE check_publications SET next_attempt_ms = ?3, updated_ms = ?4
         WHERE id = ?1 AND seq = ?2 AND state = 0",
        )?
        .execute(params![id.as_bytes(), seq, until, now.0])?;
    Ok(changed == 1)
}

/// Park an undecodable row without trusting any of its other columns, including its typed ID. `id` is the
/// key as `due` returned it, so it matches the stored value whatever its type.
pub fn defer_raw(
    tx: &Transaction<'_>,
    id: &rusqlite::types::Value,
    now: UnixMillis,
    until_ms: i64,
) -> Result<bool> {
    let until = until_ms.min(now.0.saturating_add(MAX_DEFER_MS));
    let changed = tx
        .prepare_cached(
            "UPDATE check_publications SET next_attempt_ms = ?2, updated_ms = ?3
         WHERE id = ?1 AND state = 0 AND published_seq < seq",
        )?
        .execute(params![id, until, now.0])?;
    Ok(changed == 1)
}

/// Reasons a completed check is refused for that can pass without a new event: an outage longer than the attempt budget,
/// or a permission the App lacked.
const REARMED_REASONS: &str = "('attempts', 'forbidden', 'lookup: forbidden')";

/// Gives rows of recent runs that were refused for a passing reason another budget. The window is measured from
/// `created_ms`, which is written once on insert: `settled_ms` moves whenever a row is refused again, so a
/// window on it would restart on every exhaustion and a check that never publishes would be re-armed for ever.
pub fn rearm_exhausted(tx: &Transaction<'_>, now: UnixMillis, limit: u32) -> Result<usize> {
    Ok(tx.execute(
        &format!(
            "UPDATE check_publications SET state = 0, reason = NULL, attempts = 0,
                next_attempt_ms = NULL, settled_ms = NULL, updated_ms = ?1
             WHERE id IN (
                SELECT id FROM check_publications
                WHERE state = 2 AND reason IN {REARMED_REASONS} AND status = 'completed'
                  AND created_ms >= ?2
                ORDER BY created_ms DESC LIMIT ?3)"
        ),
        params![now.0, now.0.saturating_sub(REARM_WINDOW_MS), limit],
    )?)
}

pub fn refused(
    tx: &Transaction<'_>,
    id: CheckId,
    seq: i64,
    reason: &str,
    now: UnixMillis,
) -> Result<()> {
    let mut reason: String = reason
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect::<String>()
        .trim()
        .to_owned();
    if reason.is_empty() {
        reason.push_str("refused");
    }
    let changed = tx
        .prepare_cached(
            "UPDATE check_publications SET state = 2, reason = ?3, next_attempt_ms = NULL,
            settled_ms = ?4, updated_ms = ?4
         WHERE id = ?1 AND seq = ?2",
        )?
        .execute(params![id.as_bytes(), seq, reason, now.0])?;
    if changed != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_checks_of_one_name_on_a_commit_are_found_by_index() {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrate(&mut conn).unwrap();
        for (sql, index) in [
            (slot::OF_EVENT_SQL, "check_publications_head"),
            (slot::OPEN_SQL, "check_publications_open"),
            (slot::SOURCES_SQL, "PRIMARY KEY"),
            (slot::LATEST_SQL, "check_sources_of"),
            (slot::LEAVE_SQL, "check_sources_here"),
            (crate::intake::LAST_OF_PULL_SQL, "pr_deliveries_by_number"),
        ] {
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let values = vec![rusqlite::types::Value::Null; stmt.parameter_count()];
            let plan: Vec<String> = stmt
                .query_map(rusqlite::params_from_iter(values), |r| r.get(3))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert!(plan.iter().any(|step| step.contains(index)), "{plan:?}");
            assert!(
                plan.iter().all(|step| !step.starts_with("SCAN")),
                "{plan:?}"
            );
        }
    }

    #[test]
    fn a_change_of_a_worker_finds_the_checks_it_concerns_by_index() {
        // The search of the triggers check_waits_*.
        const SQL: &str = "SELECT id FROM check_publications WHERE tenant_id = ?1
              AND state = 1 AND status = 'queued' AND waits != '' LIMIT 500";
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrate(&mut conn).unwrap();
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {SQL}")).unwrap();
        let values = vec![rusqlite::types::Value::Null; stmt.parameter_count()];
        let plan: Vec<String> = stmt
            .query_map(rusqlite::params_from_iter(values), |r| r.get(3))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(plan.len(), 1, "{plan:?}");
        assert!(plan[0].contains("check_publications_waits"), "{plan:?}");
    }
}
