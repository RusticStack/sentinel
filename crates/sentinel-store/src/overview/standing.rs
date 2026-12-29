//! How one branch stands. Pushes, the schedule and people start runs for different reasons, often of the same pipeline and
//! commit, so one kind never answers for another.

use rusqlite::{Connection, OptionalExtension, Row, Transaction, params, types::ValueRef};
use sentinel_core::{Outcome, RepoId, RunId, RunState, TenantId, UnixMillis};

use super::RUNS_READ;
use crate::{Error, Result, codec::decode_run_state, schedule};

/// What started the run that decides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Push,
    Schedule,
    Manual,
}

impl Kind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Kind::Push => "push",
            Kind::Schedule => "schedule",
            Kind::Manual => "manual",
        }
    }
}

/// The run that a branch stands as it does by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct By {
    pub kind: Kind,
    pub run: RunId,
}

/// Newest runs of one kind, or of one pipeline, looked through for a verdict.
const KIND_READ: i64 = 400;

/// The pipelines of a file by their names, of which one may have none.
pub(super) type Pipelines = Vec<Option<String>>;

/// Which pipelines a push starts, as the file of its commit says.
pub struct Pushed {
    pub tenant: TenantId,
    pub repo: RepoId,
    pub ref_name: String,
    pub received: UnixMillis,
    pub pipelines: Vec<Option<String>>,
}

impl Pushed {
    /// Whether the repository's row says something else. It mostly does not, and then the writer is not asked. What is no
    /// push to the default branch says nothing.
    pub fn is_new(&self, conn: &Connection) -> Result<bool> {
        let known: Option<(Option<String>, Option<String>)> = conn
            .prepare_cached(
                "SELECT pushed_ref, pushed_pipelines FROM repos
                 WHERE id = ?1 AND tenant_id = ?2 AND ?3 = 'refs/heads/' || default_branch",
            )?
            .query_row(
                params![self.repo.as_bytes(), self.tenant.as_bytes(), self.ref_name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(known.is_some_and(|(on, names)| {
            on.as_ref() != Some(&self.ref_name) || names != Some(self.names())
        }))
    }

    fn names(&self) -> String {
        serde_json::json!(self.pipelines).to_string()
    }

    /// Keeps it with the repository. A push that is resolved behind a later one, after it was tried again, changes nothing.
    pub fn keep(&self, tx: &Transaction<'_>) -> Result<()> {
        tx.prepare_cached(KEEP_PUSHED_SQL)?.execute(params![
            self.repo.as_bytes(),
            self.tenant.as_bytes(),
            self.ref_name,
            self.received.0,
            self.names()
        ])?;
        Ok(())
    }
}

/// The newest runs of a branch, with the commit of those that count: started by hand, or the pushes, as `?5` says.
pub(super) const BRANCH_NEWEST_SQL: &str = "SELECT
       CASE WHEN p.trigger NOT IN ('delete', 'schedule') AND (p.trigger = 'manual') = (?5 = 'manual')
         THEN (SELECT source_sha FROM runs WHERE id = p.run_id) END, p.created_ms
     FROM run_provenance p INDEXED BY provenance_by_branch
     WHERE p.tenant_id = ?1 AND p.repo_id = ?2 AND p.ref_name = ?3
       AND p.trigger NOT IN ('pull_request', 'merge_group')
     ORDER BY p.created_ms DESC, p.run_id DESC LIMIT ?4";
/// The newest runs of a branch, without a run where it is no push.
pub(super) const BRANCH_PUSHES_SQL: &str =
    "SELECT p.trigger, p.created_ms, r.id, r.pipeline, r.state
     FROM run_provenance p INDEXED BY provenance_by_branch
     LEFT JOIN runs r ON r.id = p.run_id AND p.trigger NOT IN ('delete', 'schedule', 'manual')
     WHERE p.tenant_id = ?1 AND p.repo_id = ?2 AND p.ref_name = ?3
       AND p.trigger NOT IN ('pull_request', 'merge_group')
     ORDER BY p.created_ms DESC, p.run_id DESC LIMIT ?4";
/// A later push that found the same pipelines wrote nothing, so the runs that came of one are asked too.
pub(super) const KEEP_PUSHED_SQL: &str =
    "UPDATE repos SET pushed_ref = ?3, pushed_ms = ?4, pushed_pipelines = ?5
     WHERE id = ?1 AND tenant_id = ?2 AND ?3 = 'refs/heads/' || default_branch
       AND (pushed_ref IS NOT ?3 OR pushed_ms <= ?4)
       AND NOT EXISTS(SELECT 1 FROM webhook_deliveries d INDEXED BY deliveries_dispatched
         WHERE d.tenant_id = ?2 AND d.repo_id = ?1 AND d.ref_name = ?3 AND d.state = 4
           AND d.settled_ms >= ?4 AND d.received_ms > ?4 AND d.event != 'pull_request')";
/// Pushes to a branch among the newest runs of a named pipeline.
pub(super) const PIPELINE_PUSHES_SQL: &str =
    "SELECT recent.source_sha, recent.created_ms, recent.id, recent.pipeline, recent.state FROM (
       SELECT id, source_sha, created_ms, pipeline, state, trigger FROM runs INDEXED BY runs_by_pipeline
       WHERE tenant_id = ?1 AND repo_id = ?2 AND pipeline = ?5 ORDER BY created_ms DESC LIMIT ?4) recent
     CROSS JOIN run_provenance p ON p.run_id = recent.id
     WHERE recent.trigger = 'push' AND p.ref_name = ?3 ORDER BY recent.created_ms DESC";
/// Whether the change of a run concerned none of its jobs.
pub(super) const LEFT_OUT_SQL: &str =
    "SELECT COUNT(*) > 0 AND SUM(skip IS NOT 1) = 0 FROM jobs WHERE run_id = ?1 AND tenant_id = ?2";
/// Those of one trigger on a branch, however many others there are between them. It passes over those of other branches,
/// so it is asked only when the ones above say nothing.
pub(super) const KIND_NEWEST_SQL: &str =
    "SELECT r.source_sha, p.created_ms, r.id, r.pipeline, r.state
     FROM run_provenance p INDEXED BY provenance_by_trigger
     CROSS JOIN runs r ON r.id = p.run_id
     WHERE p.tenant_id = ?1 AND p.repo_id = ?2 AND p.trigger = ?5 AND p.ref_name = ?3
     ORDER BY p.created_ms DESC, p.run_id DESC LIMIT ?4";
/// Those of one commit up to `?7`, when its newest was created: a schedule may have run it many times since.
pub(super) const BRANCH_COMMIT_SQL: &str = "SELECT r.source_sha, r.created_ms, r.id, r.pipeline, r.state
     FROM runs r INDEXED BY runs_by_sha
     CROSS JOIN run_provenance p ON p.run_id = r.id
     WHERE r.tenant_id = ?1 AND r.repo_id = ?2 AND r.source_sha = ?6 AND r.created_ms <= ?7
       AND p.ref_name = ?3 AND p.trigger NOT IN ('pull_request', 'merge_group', 'delete', 'schedule')
       AND (p.trigger = 'manual') = (?5 = 'manual')
     ORDER BY r.created_ms DESC, r.id DESC LIMIT ?4";
pub(super) const SCHEDULE_SQL: &str = "SELECT updated_ms FROM schedules
     WHERE repo_id = ?1 AND tenant_id = ?2 AND ref_name = ?3 AND enabled = 1";
pub(super) const OCCURRENCES_SQL: &str =
    "SELECT o.at_ms, o.state, o.reason, p.ref_name, p.created_ms
     FROM schedule_occurrences o LEFT JOIN run_provenance p ON p.run_id = o.run_id
     WHERE o.schedule_id = ?1 ORDER BY o.at_ms DESC LIMIT ?2";
/// Newest occurrences looked through for one that says which pipelines are scheduled: a time that was missed or could not
/// start says nothing.
const OCCURRENCES_READ: i64 = 1_000;

struct Judged {
    run: RunId,
    pipeline: Option<String>,
    state: RunState,
}

fn judged(r: &Row<'_>) -> Result<Judged> {
    Ok(Judged {
        run: RunId::from_bytes(r.get(2)?).map_err(|_| Error::Corrupt("run_id"))?,
        pipeline: r.get(3)?,
        state: decode_run_state(r.get(4)?).ok_or(Error::Corrupt("run state"))?,
    })
}

/// The worst of what the pushes and the schedule say. Runs started by hand speak only where neither does. `pipelines` are
/// those that a push starts; without them the newest judged commit speaks for the pushes.
/// Asked for every repository of a reader at once, so it reads no further than it has to.
pub(super) fn standing(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    ref_name: &str,
    pipelines: Option<&[Option<String>]>,
) -> Result<Option<(Outcome, By)>> {
    let pushed = match pipelines {
        Some(pipelines) => by_pipeline(conn, tenant, repo, ref_name, pipelines)?,
        None => by_commit(conn, tenant, repo, ref_name, Kind::Push, None)?,
    };
    if matches!(pushed, Some((Outcome::Failed, _))) {
        return Ok(pushed);
    }
    let scheduled = scheduled(conn, tenant, repo, ref_name)?;
    match (pushed, scheduled) {
        (Some(pushed), Some(scheduled)) if severity(scheduled.0) > severity(pushed.0) => {
            Ok(Some(scheduled))
        }
        (None, None) => by_commit(conn, tenant, repo, ref_name, Kind::Manual, None),
        (pushed, scheduled) => Ok(pushed.or(scheduled)),
    }
}

/// What is known of one pipeline that a push starts.
#[derive(Clone, Copy, Default)]
struct Known {
    /// Its newest verdict was found.
    found: bool,
    live: bool,
    /// A later change concerned none of its jobs. It was compared with the last commit where the pipeline was fine, so what
    /// failed in between is gone again.
    fine: bool,
}

struct Weighed<'a> {
    pipelines: &'a [Option<String>],
    known: Vec<Known>,
    worst: Option<(Outcome, By)>,
}

impl Weighed<'_> {
    /// Takes in the next older run of a pipeline. Runs of others count for nothing.
    fn take(&mut self, conn: &Connection, tenant: TenantId, run: &Judged) -> Result<()> {
        let Some(at) = self.pipelines.iter().position(|name| *name == run.pipeline) else {
            return Ok(());
        };
        let of = &mut self.known[at];
        if of.found {
            return Ok(());
        }
        let outcome = match run.state {
            RunState::Pending | RunState::Active => {
                of.live = true;
                return Ok(());
            }
            RunState::Terminal(Outcome::Canceled) => return Ok(()),
            RunState::Terminal(Outcome::Skipped) => {
                of.fine = of.fine || left_out(conn, tenant, run.run)?;
                return Ok(());
            }
            RunState::Terminal(outcome) if of.fine && outcome != Outcome::Passed => return Ok(()),
            RunState::Terminal(outcome) => outcome,
        };
        of.found = true;
        if self
            .worst
            .is_none_or(|(worst, _)| severity(outcome) > severity(worst))
        {
            let by = By {
                kind: Kind::Push,
                run: run.run,
            };
            self.worst = Some((outcome, by));
        }
        Ok(())
    }

    fn decided(&self) -> bool {
        matches!(self.worst, Some((Outcome::Failed, _))) || self.known.iter().all(|of| of.found)
    }
}

/// The worst of the newest verdicts of the pipelines that a push starts. A commit that did not start one, or whose run was
/// canceled, says nothing about it.
fn by_pipeline(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    ref_name: &str,
    pipelines: &[Option<String>],
) -> Result<Option<(Outcome, By)>> {
    let mut all = Weighed {
        pipelines,
        known: vec![Known::default(); pipelines.len()],
        worst: None,
    };
    let mut read = 0;
    let mut stmt = conn.prepare_cached(BRANCH_PUSHES_SQL)?;
    let mut rows = stmt.query(params![
        tenant.as_bytes(),
        repo.as_bytes(),
        ref_name,
        RUNS_READ
    ])?;
    while !all.decided()
        && let Some(r) = rows.next()?
    {
        read += 1;
        if r.get_ref(2)? != ValueRef::Null {
            all.take(conn, tenant, &judged(r)?)?;
        }
    }
    // Other runs of the branch, or those of a busier pipeline, may stand before the last one of these.
    for (at, name) in pipelines.iter().enumerate() {
        if read < RUNS_READ || all.decided() {
            break;
        }
        if all.known[at].found {
            continue;
        }
        let (sql, of) = match name {
            Some(name) => (PIPELINE_PUSHES_SQL, name.as_str()),
            None => (KIND_NEWEST_SQL, Kind::Push.as_str()),
        };
        let mut stmt = conn.prepare_cached(sql)?;
        let mut rows = stmt.query(params![
            tenant.as_bytes(),
            repo.as_bytes(),
            ref_name,
            KIND_READ,
            of
        ])?;
        while !all.known[at].found
            && let Some(r) = rows.next()?
        {
            all.take(conn, tenant, &judged(r)?)?;
        }
    }
    // One that runs for the first time may still fail, so the others have not passed for it: the commit before speaks.
    let first = all.known.iter().any(|of| of.live && !of.found && !of.fine);
    if first
        && all
            .worst
            .is_none_or(|(worst, _)| matches!(worst, Outcome::Passed | Outcome::AllowedFailure))
    {
        return by_commit(conn, tenant, repo, ref_name, Kind::Push, Some(pipelines));
    }
    Ok(all.worst)
}

fn left_out(conn: &Connection, tenant: TenantId, run: RunId) -> Result<bool> {
    Ok(conn
        .prepare_cached(LEFT_OUT_SQL)?
        .query_row(params![run.as_bytes(), tenant.as_bytes()], |r| r.get(0))?)
}

/// The newest commit that has a verdict, of these `pipelines` if they are named.
fn by_commit(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    ref_name: &str,
    kind: Kind,
    pipelines: Option<&[Option<String>]>,
) -> Result<Option<(Outcome, By)>> {
    let mut of_commit = conn.prepare_cached(BRANCH_COMMIT_SQL)?;
    let mut seen: Vec<String> = Vec::new();
    for sql in [BRANCH_NEWEST_SQL, KIND_NEWEST_SQL] {
        let mut newest = conn.prepare_cached(sql)?;
        let mut runs = newest.query(params![
            tenant.as_bytes(),
            repo.as_bytes(),
            ref_name,
            RUNS_READ,
            kind.as_str()
        ])?;
        while let Some(r) = runs.next()? {
            let Some(sha) = r.get::<_, Option<String>>(0)? else {
                continue;
            };
            if seen.contains(&sha) {
                continue;
            }
            let mut of = of_commit
                .query_and_then(
                    params![
                        tenant.as_bytes(),
                        repo.as_bytes(),
                        ref_name,
                        RUNS_READ,
                        kind.as_str(),
                        sha,
                        r.get::<_, i64>(1)?
                    ],
                    judged,
                )?
                .collect::<Result<Vec<_>>>()?;
            if let Some(pipelines) = pipelines {
                of.retain(|run| pipelines.contains(&run.pipeline));
            }
            if let Some((outcome, run)) = verdict(&of) {
                return Ok(Some((outcome, By { kind, run })));
            }
            seen.push(sha);
        }
    }
    Ok(None)
}

/// Which pipelines are scheduled, as far as the newest occurrence that started runs on this ref tells.
enum Scheduled {
    /// Those with a run created then or later.
    Since(i64),
    /// One may have been refused then, so no other is known to be gone.
    Unknown,
    None,
}

fn which(conn: &Connection, repo: RepoId, ref_name: &str, changed: i64) -> Result<Scheduled> {
    let mut stmt = conn.prepare_cached(OCCURRENCES_SQL)?;
    let mut rows = stmt.query(params![repo.as_bytes(), OCCURRENCES_READ])?;
    while let Some(r) = rows.next()? {
        let state: i64 = r.get(1)?;
        let reason: Option<&str> = r
            .get_ref(2)?
            .as_str_or_null()
            .map_err(rusqlite::Error::from)?;
        if state == schedule::State::Dispatched as i64 {
            let on: Option<&str> = r
                .get_ref(3)?
                .as_str_or_null()
                .map_err(rusqlite::Error::from)?;
            if on == Some(ref_name) {
                return Ok(match reason {
                    Some(schedule::COMPLETE) => Scheduled::Since(r.get(4)?),
                    _ => Scheduled::Unknown,
                });
            }
        } else if state == schedule::State::Failed as i64
            && matches!(reason, Some("no_trigger" | "no_pipeline"))
            // It does not say on which ref, and the schedule may have named another one before it was changed.
            && r.get::<_, i64>(0)? > changed
        {
            return Ok(Scheduled::None);
        }
    }
    Ok(Scheduled::Unknown)
}

/// The worst of the newest verdicts of the scheduled pipelines. A failed one counts until it passes or is no longer
/// scheduled; a time that started nothing, or was canceled, changes nothing.
fn scheduled(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    ref_name: &str,
) -> Result<Option<(Outcome, By)>> {
    let changed: Option<i64> = conn
        .prepare_cached(SCHEDULE_SQL)?
        .query_row(params![repo.as_bytes(), tenant.as_bytes(), ref_name], |r| {
            r.get(0)
        })
        .optional()?;
    let Some(changed) = changed else {
        return Ok(None);
    };
    let since = match which(conn, repo, ref_name, changed)? {
        Scheduled::Since(at) => at,
        Scheduled::Unknown => i64::MIN,
        Scheduled::None => return Ok(None),
    };
    let mut stmt = conn.prepare_cached(KIND_NEWEST_SQL)?;
    let mut rows = stmt.query(params![
        tenant.as_bytes(),
        repo.as_bytes(),
        ref_name,
        KIND_READ,
        Kind::Schedule.as_str()
    ])?;
    // By pipeline, whether its newest verdict was found.
    let mut pipelines: Vec<(Option<String>, bool)> = Vec::new();
    let mut worst: Option<(Outcome, By)> = None;
    while let Some(r) = rows.next()? {
        let wanted = r.get::<_, i64>(1)? >= since;
        if !wanted && pipelines.iter().all(|(_, found)| *found) {
            break;
        }
        let run = judged(r)?;
        let at = pipelines.iter().position(|(name, _)| *name == run.pipeline);
        let found = match at {
            Some(at) => &mut pipelines[at].1,
            None if wanted => &mut pipelines.push_mut((run.pipeline, false)).1,
            None => continue,
        };
        let outcome = match run.state {
            RunState::Terminal(outcome)
                if !*found && !matches!(outcome, Outcome::Canceled | Outcome::Skipped) =>
            {
                outcome
            }
            _ => continue,
        };
        *found = true;
        if worst.is_none_or(|(w, _)| severity(outcome) > severity(w)) {
            let by = By {
                kind: Kind::Schedule,
                run: run.run,
            };
            worst = Some((outcome, by));
        }
        if outcome == Outcome::Failed {
            break;
        }
    }
    Ok(worst)
}

/// Of the runs of one commit, the newest first. One failed pipeline fails it at once; it passed only when every pipeline
/// that ran on it has ended well. Canceled and skipped runs say nothing.
fn verdict(runs: &[Judged]) -> Option<(Outcome, RunId)> {
    let mut pipelines: Vec<&Option<String>> = Vec::new();
    let mut live = false;
    let mut worst: Option<(Outcome, RunId)> = None;
    for run in runs {
        if pipelines.contains(&&run.pipeline) {
            continue;
        }
        match run.state {
            RunState::Terminal(Outcome::Canceled | Outcome::Skipped) => continue,
            RunState::Terminal(outcome) => {
                if worst.is_none_or(|(w, _)| severity(outcome) > severity(w)) {
                    worst = Some((outcome, run.run));
                }
            }
            RunState::Pending | RunState::Active => live = true,
        }
        pipelines.push(&run.pipeline);
    }
    worst.filter(|(w, _)| !(live && matches!(w, Outcome::Passed | Outcome::AllowedFailure)))
}

const fn severity(outcome: Outcome) -> u8 {
    match outcome {
        Outcome::Failed => 4,
        Outcome::TimedOut => 3,
        Outcome::InfraFailed => 2,
        Outcome::AllowedFailure => 1,
        Outcome::Passed | Outcome::Canceled | Outcome::Skipped => 0,
    }
}
