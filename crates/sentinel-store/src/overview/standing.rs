//! How one branch stands. Pushes, the schedule and people start runs for different reasons, often of the same pipeline and
//! commit, so one kind never answers for another.

use rusqlite::{Connection, OptionalExtension, Row, params};
use sentinel_core::{Outcome, RepoId, RunId, RunState, TenantId};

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

/// Newest scheduled runs looked through for a verdict of each pipeline.
const SCHEDULED_READ: i64 = 400;

/// The newest runs of a branch, with the commit of those that count: started by hand, or the pushes, as `?5` says.
pub(super) const BRANCH_NEWEST_SQL: &str = "SELECT
       CASE WHEN p.trigger NOT IN ('delete', 'schedule') AND (p.trigger = 'manual') = (?5 = 'manual')
         THEN (SELECT source_sha FROM runs WHERE id = p.run_id) END, p.created_ms
     FROM run_provenance p INDEXED BY provenance_by_branch
     WHERE p.tenant_id = ?1 AND p.repo_id = ?2 AND p.ref_name = ?3
       AND p.trigger NOT IN ('pull_request', 'merge_group')
     ORDER BY p.created_ms DESC, p.run_id DESC LIMIT ?4";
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

/// The worst of what the newest judged push and the schedule say. Runs started by hand speak only where neither does.
/// Asked for every repository of a reader at once, so it reads no further than it has to.
pub(super) fn standing(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    ref_name: &str,
) -> Result<Option<(Outcome, By)>> {
    let pushed = by_commit(conn, tenant, repo, ref_name, Kind::Push)?;
    if matches!(pushed, Some((Outcome::Failed, _))) {
        return Ok(pushed);
    }
    let scheduled = scheduled(conn, tenant, repo, ref_name)?;
    match (pushed, scheduled) {
        (Some(pushed), Some(scheduled)) if severity(scheduled.0) > severity(pushed.0) => {
            Ok(Some(scheduled))
        }
        (None, None) => by_commit(conn, tenant, repo, ref_name, Kind::Manual),
        (pushed, scheduled) => Ok(pushed.or(scheduled)),
    }
}

/// The newest commit that has a verdict.
fn by_commit(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    ref_name: &str,
    kind: Kind,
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
            let of = of_commit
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
        SCHEDULED_READ,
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
