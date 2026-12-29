//! What a home page says of many repositories at once: how their default branches stand, how long their runs take from day
//! to day, and how many runs there were lately.

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{
    Outcome, RepoId, RunId, RunState, TenantId, UnixMillis,
    auth::{Permissions, Principal},
};

use crate::{
    Error, Result,
    auth::{repo_query, repo_scope},
    codec::decode_run_state,
    usual,
};

pub const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// Whole days a summary covers.
pub const DAYS: i64 = 14;
/// Results a summary lists.
pub const RESULTS: usize = 60;
/// Newest runs read for them: some are still going, or were skipped.
const RUNS_READ: i64 = 80;
/// How long after its end a day is taken: a run that is still going then is not counted.
const SETTLE_MS: i64 = 60 * 60 * 1000;
/// Rows of `repo_days` older than this many days go.
const KEPT_DAYS: i64 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Day {
    /// Days since 1970, UTC.
    pub day: i64,
    /// Of the runs in `passed`, with enough of them.
    pub median_ms: Option<i64>,
    /// With those whose only failures are allowed.
    pub passed: u32,
    pub failed: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub repo: RepoId,
    pub tenant: String,
    pub name: String,
    /// The default branch, which everything below is about, or `None` while nobody has named it: then the results and
    /// lengths are those of every run, and `instead` says what `state` cannot.
    pub branch: Option<String>,
    /// The newest run of any branch.
    pub last_run: Option<UnixMillis>,
    /// How the newest commit whose runs have ended stands. Without a `branch` only ever a failure: that some branch
    /// passed says nothing of the repository.
    pub state: Option<RunState>,
    /// Only without a `branch`: the one that `state` is of, or else the one with the newest verdict.
    pub instead: Option<Instead>,
    /// The pipeline most of the results belong to; the lengths are its.
    pub pipeline: Option<String>,
    pub usual_ms: Option<i64>,
    /// The newest finished runs, oldest first, with their lengths.
    pub results: Vec<(RunState, Option<i64>)>,
    /// Past days with a finished run, oldest first.
    pub days: Vec<Day>,
    /// How the medians of the last seven days differ from those of the seven before.
    pub change_ms: Option<i64>,
    /// What came within [`UNSTARTED_MS`] and could not become a run.
    pub unstarted: Option<Unstarted>,
}

/// How one branch of a repository stands whose default branch nobody has named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instead {
    pub branch: String,
    pub state: RunState,
}

/// A push or pull request without a run: it failed, or waits for somebody else's server. No list of runs can show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unstarted {
    pub event: String,
    pub ref_name: Option<String>,
    pub subject: Option<String>,
    pub reason: Option<String>,
    pub detail: Option<String>,
    pub received: UnixMillis,
    /// When one that waits is looked at again.
    pub next_attempt: Option<UnixMillis>,
}

/// For so long nobody may have seen it.
const UNSTARTED_MS: i64 = DAY_MS;

/// The newest one whose branch has not started a run since. A ref that may not build was set so, and a job for GitHub's
/// runners is not a push.
const UNSTARTED_SQL: &str = "SELECT event, ref_name, subject, reason, detail, received_ms, next_ms FROM (
      SELECT event, ref_name, subject, reason, detail, received_ms, NULL AS next_ms
      FROM webhook_deliveries INDEXED BY deliveries_failed
      WHERE tenant_id = ?1 AND repo_id = ?2 AND received_ms > ?3 AND state = 3
        AND event <> 'workflow_job' AND reason IS NOT 'ref_not_allowed'
      UNION ALL
      SELECT event, ref_name, subject, reason, detail, received_ms, next_attempt_ms
      FROM webhook_deliveries INDEXED BY deliveries_pending_by_repo
      WHERE repo_id = ?2 AND tenant_id = ?1 AND received_ms > ?3 AND state IN (0, 1)
        AND event <> 'workflow_job' AND detail IS NOT NULL AND next_attempt_ms IS NOT NULL
    ) came
    WHERE NOT EXISTS (
      SELECT 1 FROM webhook_deliveries ran INDEXED BY deliveries_dispatched
      WHERE ran.tenant_id = ?1 AND ran.repo_id = ?2 AND ran.ref_name = came.ref_name AND ran.state = 4
        AND ran.settled_ms >= came.received_ms)
    ORDER BY received_ms DESC LIMIT 1";

/// `last` is the time of the newest run, or -1.
macro_rules! visible {
    ($tail:literal) => {
        concat!(
            "WITH visible(tenant_id, repo_id, slug, name, branch, last) AS MATERIALIZED (",
            repo_query!(
                "r.tenant_id, r.id, t.slug, r.name, r.default_branch,
                 COALESCE((SELECT x.created_ms FROM runs x INDEXED BY runs_by_repo
                  WHERE x.tenant_id = r.tenant_id AND x.repo_id = r.id
                  ORDER BY x.created_ms DESC LIMIT 1), -1)",
                ""
            ),
            ") ",
            $tail
        )
    };
}
const NEWEST_REPOS_SQL: &str = visible!(
    "SELECT v.tenant_id, v.repo_id, v.slug, v.name, v.branch, v.last,
            (SELECT COUNT(*) FROM visible every WHERE instr(lower(every.slug || '/' || every.name), ?6) > 0)
     FROM visible v
     WHERE instr(lower(v.slug || '/' || v.name), ?6) > 0
       AND (?7 IS NULL OR v.last < ?7 OR (v.last = ?7 AND v.repo_id > ?8))
     ORDER BY v.last DESC, v.repo_id LIMIT ?5"
);
const ALL_REPOS_SQL: &str = visible!(
    "SELECT v.tenant_id, v.repo_id, v.slug, v.name, v.branch, v.last
     FROM visible v ORDER BY v.last DESC, v.repo_id"
);
/// Of this many repositories, those with the newest runs, an answer about all of them says how they stand.
const STANDINGS: usize = 2_000;
pub const MAX_SEARCH: usize = 200;
/// Repositories in one answer.
pub const MAX_PAGE: u16 = 500;

/// A run about a deleted ref builds the default branch and says nothing of it: its jobs are often others than those of a
/// push, and whoever may delete a branch need not be able to push to this one.
macro_rules! branch_runs {
    ($columns:literal, $tail:literal) => {
        concat!(
            "SELECT ",
            $columns,
            " FROM run_provenance p INDEXED BY provenance_by_branch
             CROSS JOIN runs r ON r.id = p.run_id
             WHERE p.tenant_id = ?1 AND p.repo_id = ?2 AND p.ref_name = ?3
               AND p.trigger NOT IN ('pull_request', 'merge_group') AND p.trigger <> 'delete' ",
            $tail
        )
    };
}
macro_rules! repo_runs {
    ($columns:literal, $tail:literal) => {
        concat!(
            "SELECT ",
            $columns,
            " FROM runs r INDEXED BY runs_by_repo
             WHERE r.tenant_id = ?1 AND r.repo_id = ?2 AND ?3 IS NULL AND r.trigger IS NOT 'delete' ",
            $tail
        )
    };
}
const BRANCH_NEWEST_SQL: &str = branch_runs!(
    "r.source_sha, r.pipeline, r.state, CASE r.held WHEN 0 THEN r.finished_ms - COALESCE(r.rerun_ms, r.created_ms) END, r.rerun_ms IS NULL",
    "ORDER BY p.created_ms DESC, p.run_id DESC LIMIT ?4"
);
const REPO_NEWEST_SQL: &str = repo_runs!(
    "r.source_sha, r.pipeline, r.state, CASE r.held WHEN 0 THEN r.finished_ms - COALESCE(r.rerun_ms, r.created_ms) END, r.rerun_ms IS NULL",
    "ORDER BY r.created_ms DESC, r.id DESC LIMIT ?4"
);
/// The branches of the newest runs.
const RECENT_BRANCHES_SQL: &str = "SELECT p.ref_name, recent.created_ms FROM (
       SELECT id, created_ms FROM runs INDEXED BY runs_by_repo
       WHERE tenant_id = ?1 AND repo_id = ?2 ORDER BY created_ms DESC, id DESC LIMIT ?3) recent
     CROSS JOIN run_provenance p ON p.run_id = recent.id
     WHERE p.ref_name IS NOT NULL AND p.trigger NOT IN ('pull_request', 'merge_group', 'delete')
     ORDER BY recent.created_ms DESC, recent.id DESC";
/// Newest runs looked through for them, and how many of them are judged.
const RECENT_RUNS: i64 = 400;
const RECENT_BRANCHES: usize = 32;
/// How long a branch that is not run again goes on speaking for a repository without a known default branch.
const RECENT_MS: i64 = 7 * DAY_MS;
const BRANCH_COMMIT_SQL: &str = "SELECT r.pipeline, r.state FROM runs r INDEXED BY runs_by_sha
     CROSS JOIN run_provenance p ON p.run_id = r.id
     WHERE r.tenant_id = ?1 AND r.repo_id = ?2 AND r.source_sha = ?5 AND p.ref_name = ?3
       AND p.trigger NOT IN ('pull_request', 'merge_group', 'delete')
     ORDER BY r.created_ms DESC, r.id DESC LIMIT ?4";
const BRANCH_DAY_SQL: &str = branch_runs!(
    "r.pipeline, r.state, CASE r.held WHEN 0 THEN r.finished_ms - r.created_ms END, r.rerun_ms IS NULL",
    "AND p.created_ms >= ?4 AND p.created_ms < ?5"
);
const REPO_DAY_SQL: &str = repo_runs!(
    "r.pipeline, r.state, CASE r.held WHEN 0 THEN r.finished_ms - r.created_ms END, r.rerun_ms IS NULL",
    "AND r.created_ms >= ?4 AND r.created_ms < ?5"
);

struct Newest {
    pipeline: Option<String>,
    state: RunState,
    length: Option<i64>,
    first: bool,
}

/// How a default branch stands, in the order a list by standing has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Standing {
    Failing,
    NotFailing,
    /// Nobody has named its default branch, and none of its branches is known to fail.
    Unnamed,
    /// Nothing has a verdict yet.
    None,
    /// Beyond the `STANDINGS` that were looked at.
    Unread,
}

impl Standing {
    pub const ALL: [Standing; 5] = [
        Standing::Failing,
        Standing::NotFailing,
        Standing::Unnamed,
        Standing::None,
        Standing::Unread,
    ];

    fn of(found: &Stands) -> Standing {
        match found.state {
            Some(state) if fails(state) => Standing::Failing,
            Some(_) => Standing::NotFailing,
            None if found.instead.is_some() => Standing::Unnamed,
            None => Standing::None,
        }
    }
}

const fn fails(state: RunState) -> bool {
    matches!(
        state,
        RunState::Terminal(Outcome::Failed | Outcome::TimedOut | Outcome::InfraFailed)
    )
}

/// How a repository stands, as `Summary` says it.
#[derive(Clone, Debug, Default)]
struct Stands {
    state: Option<RunState>,
    instead: Option<Instead>,
}

/// Where a list goes on: behind this repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    /// Only in a list by standing.
    pub standing: Option<Standing>,
    pub last_ms: i64,
    pub repo: RepoId,
}

#[derive(Clone, Copy, Debug)]
pub struct Asked<'a> {
    pub limit: u16,
    pub after: Option<Cursor>,
    /// Part of `organization/name`; empty for all.
    pub search: &'a str,
    /// Only this organization's are listed, while `Counts` goes on telling of all.
    pub organization: Option<&'a str>,
    /// Those that fail first, then the others, each with the newest runs first. Reads the runs of every repository.
    pub by_standing: bool,
    /// Without `results`, `days`, `change_ms` and `unstarted`, which are most of an answer.
    pub brief: bool,
}

impl Asked<'_> {
    pub fn newest(limit: u16) -> Self {
        Self {
            limit,
            after: None,
            search: "",
            organization: None,
            by_standing: false,
            brief: false,
        }
    }
}

/// How the repositories of one organization stand, or those that a search found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// By `Standing`.
    pub standing: [u32; 5],
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Page {
    pub repositories: Vec<Summary>,
    /// Those that were asked for, on all pages.
    pub total: u64,
    pub next: Option<Cursor>,
    /// Of a list by standing: how those asked for stand, and all of each organization.
    pub counts: Option<(Counts, BTreeMap<String, Counts>)>,
}

struct Listed {
    tenant: TenantId,
    repo: RepoId,
    slug: String,
    name: String,
    branch: Option<String>,
    last_ms: i64,
    /// How it stands, once that was read.
    stands: Option<Stands>,
}

fn listed(r: &rusqlite::Row<'_>) -> Result<Listed> {
    Ok(Listed {
        tenant: TenantId::from_bytes(r.get(0)?).map_err(|_| Error::Corrupt("tenant_id"))?,
        repo: RepoId::from_bytes(r.get(1)?).map_err(|_| Error::Corrupt("repo_id"))?,
        slug: r.get(2)?,
        name: r.get(3)?,
        branch: r.get(4)?,
        last_ms: r.get(5)?,
        stands: None,
    })
}

/// The repositories the reader may read.
pub fn summary(
    conn: &Connection,
    principal: Principal,
    asked: Asked<'_>,
    now: UnixMillis,
) -> Result<Page> {
    if !(1..=MAX_PAGE).contains(&asked.limit) || asked.search.len() > MAX_SEARCH {
        return Err(Error::InvalidInput("page size"));
    }
    if repo_scope(principal, Permissions::READ).is_err() {
        return Ok(Page::default());
    }
    let search = asked.search.to_ascii_lowercase();
    let mut page = if asked.by_standing {
        by_standing(conn, principal, &asked, &search, now)?
    } else {
        by_newest(conn, principal, &asked, &search)?
    };
    let more = page.0.len() > usize::from(asked.limit);
    page.0.truncate(asked.limit.into());
    let next = page
        .0
        .last()
        .filter(|_| more)
        .map(|(standing, last)| Cursor {
            standing: *standing,
            last_ms: last.last_ms,
            repo: last.repo,
        });
    Ok(Page {
        repositories: page
            .0
            .into_iter()
            .map(|(_, repo)| summarize(conn, repo, now, asked.brief))
            .collect::<Result<_>>()?,
        total: page.1,
        next,
        counts: page.2,
    })
}

type Found = (
    Vec<(Option<Standing>, Listed)>,
    u64,
    Option<(Counts, BTreeMap<String, Counts>)>,
);

fn by_newest(
    conn: &Connection,
    principal: Principal,
    asked: &Asked<'_>,
    search: &str,
) -> Result<Found> {
    if asked.organization.is_some() {
        return Err(Error::InvalidInput("organization without a standing"));
    }
    let mut stmt = conn.prepare_cached(NEWEST_REPOS_SQL)?;
    let mut rows = stmt.query(params![
        principal.user.as_bytes(),
        Permissions::READ.bits(),
        principal.tenant.as_ref().map(TenantId::as_bytes),
        principal.repo.as_ref().map(RepoId::as_bytes),
        asked.limit + 1,
        search,
        asked.after.map(|after| after.last_ms),
        asked.after.map(|after| *after.repo.as_bytes()),
    ])?;
    let (mut out, mut total) = (Vec::new(), 0);
    while let Some(r) = rows.next()? {
        total = r.get::<_, i64>(6)?.unsigned_abs();
        out.push((None, listed(r)?));
    }
    Ok((out, total, None))
}

fn by_standing(
    conn: &Connection,
    principal: Principal,
    asked: &Asked<'_>,
    search: &str,
    now: UnixMillis,
) -> Result<Found> {
    let mut stmt = conn.prepare_cached(ALL_REPOS_SQL)?;
    let mut rows = stmt.query(params![
        principal.user.as_bytes(),
        Permissions::READ.bits(),
        principal.tenant.as_ref().map(TenantId::as_bytes),
        principal.repo.as_ref().map(RepoId::as_bytes),
    ])?;
    let mut found = Counts::default();
    let mut organizations: BTreeMap<String, Counts> = BTreeMap::new();
    let mut out = Vec::new();
    let mut read = 0;
    while let Some(r) = rows.next()? {
        let mut repo = listed(r)?;
        let is = if repo.last_ms < 0 {
            Standing::None
        } else if read == STANDINGS {
            Standing::Unread
        } else {
            read += 1;
            Standing::of(repo.stands.insert(stands(conn, &repo, now)?))
        };
        match organizations.get_mut(&repo.slug) {
            Some(counts) => counts.standing[is as usize] += 1,
            None => {
                let counts = organizations.entry(repo.slug.clone()).or_default();
                counts.standing[is as usize] += 1;
            }
        }
        if asked.organization.is_some_and(|slug| slug != repo.slug)
            || !format!("{}/{}", repo.slug, repo.name)
                .to_ascii_lowercase()
                .contains(search)
        {
            continue;
        }
        found.standing[is as usize] += 1;
        out.push((Some(is), repo));
    }
    // Stable: within a standing the newest stay first.
    out.sort_by_key(|(is, _)| *is);
    if let Some(after) = asked.after {
        let behind = |is: Option<Standing>, last_ms: i64, repo: RepoId| {
            (is, std::cmp::Reverse(last_ms), *repo.as_bytes())
        };
        let from = behind(after.standing, after.last_ms, after.repo);
        out.retain(|(is, repo)| behind(*is, repo.last_ms, repo.repo) > from);
    }
    out.truncate(usize::from(asked.limit) + 1);
    let total = found.standing.iter().map(|n| u64::from(*n)).sum();
    Ok((out, total, Some((found, organizations))))
}

fn summarize(conn: &Connection, mut of: Listed, now: UnixMillis, brief: bool) -> Result<Summary> {
    let today = now.0.div_euclid(DAY_MS);
    let Stands { state, instead } = match of.stands.take() {
        Some(stands) => stands,
        None => stands(conn, &of, now)?,
    };
    let runs = newest(conn, of.tenant, of.repo, of.branch.as_deref())?;
    let pipeline = main_pipeline(&runs);
    let mut lengths: Vec<i64> = runs
        .iter()
        .filter(|run| {
            run.first
                && Some(&run.pipeline) == pipeline.as_ref()
                && matches!(
                    run.state,
                    RunState::Terminal(Outcome::Passed | Outcome::AllowedFailure)
                )
        })
        .filter_map(|run| run.length)
        .take(usual::SAMPLES)
        .collect();
    let days = match &pipeline {
        Some(pipeline) if !brief => days(conn, of.repo, pipeline.as_deref(), today)?,
        _ => Vec::new(),
    };
    let mut results: Vec<_> = runs
        .iter()
        .filter(|_| !brief)
        .filter(|run| matches!(run.state, RunState::Terminal(o) if o != Outcome::Skipped))
        .take(RESULTS)
        .map(|run| (run.state, run.length))
        .collect();
    results.reverse();
    Ok(Summary {
        repo: of.repo,
        tenant: of.slug,
        name: of.name,
        branch: of.branch,
        last_run: (of.last_ms >= 0).then_some(UnixMillis(of.last_ms)),
        state,
        instead,
        usual_ms: usual::median(&mut lengths),
        pipeline: pipeline.flatten(),
        results,
        change_ms: change(&days, today),
        days,
        unstarted: if brief {
            None
        } else {
            unstarted(conn, of.tenant, of.repo, now)?
        },
    })
}

fn unstarted(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    now: UnixMillis,
) -> Result<Option<Unstarted>> {
    Ok(conn
        .prepare_cached(UNSTARTED_SQL)?
        .query_row(
            params![tenant.as_bytes(), repo.as_bytes(), now.0 - UNSTARTED_MS],
            |r| {
                Ok(Unstarted {
                    event: r.get(0)?,
                    ref_name: r.get(1)?,
                    subject: r.get(2)?,
                    reason: r.get(3)?,
                    detail: r.get(4)?,
                    received: UnixMillis(r.get(5)?),
                    next_attempt: r.get::<_, Option<i64>>(6)?.map(UnixMillis),
                })
            },
        )
        .optional()?)
}

fn newest(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    branch: Option<&str>,
) -> Result<Vec<Newest>> {
    let ref_name = branch.map(|branch| format!("refs/heads/{branch}"));
    let mut stmt = conn.prepare_cached(match branch {
        Some(_) => BRANCH_NEWEST_SQL,
        None => REPO_NEWEST_SQL,
    })?;
    let mut rows = stmt.query(params![
        tenant.as_bytes(),
        repo.as_bytes(),
        ref_name,
        RUNS_READ
    ])?;
    let mut out = Vec::with_capacity(RUNS_READ as usize);
    while let Some(r) = rows.next()? {
        out.push(Newest {
            pipeline: r.get(1)?,
            state: decode_run_state(r.get(2)?).ok_or(Error::Corrupt("run state"))?,
            length: r.get::<_, Option<i64>>(3)?.map(|ms| ms.max(0)),
            first: r.get(4)?,
        });
    }
    Ok(out)
}

/// The pipeline with the most finished runs, the one of the newest run among equals.
fn main_pipeline(runs: &[Newest]) -> Option<Option<String>> {
    let mut counts: Vec<(&Option<String>, usize)> = Vec::new();
    for run in runs {
        if !matches!(run.state, RunState::Terminal(_)) {
            continue;
        }
        match counts.iter_mut().find(|(name, _)| *name == &run.pipeline) {
            Some((_, count)) => *count += 1,
            None => counts.push((&run.pipeline, 1)),
        }
    }
    let most = counts.iter().map(|(_, count)| *count).max()?;
    counts
        .into_iter()
        .find(|(_, count)| *count == most)
        .map(|(name, _)| name.clone())
}

fn stands(conn: &Connection, of: &Listed, now: UnixMillis) -> Result<Stands> {
    let Some(branch) = &of.branch else {
        return unnamed(conn, of.tenant, of.repo, now);
    };
    let ref_name = format!("refs/heads/{branch}");
    Ok(Stands {
        state: standing(conn, of.tenant, of.repo, &ref_name)?,
        instead: None,
    })
}

/// Without a default branch to go by, one that fails counts for the repository, and one that passed only for itself: it
/// may stand beside the one that people build from and that broke.
fn unnamed(conn: &Connection, tenant: TenantId, repo: RepoId, now: UnixMillis) -> Result<Stands> {
    let mut stmt = conn.prepare_cached(RECENT_BRANCHES_SQL)?;
    let mut runs = stmt.query(params![tenant.as_bytes(), repo.as_bytes(), RECENT_RUNS])?;
    let mut seen: Vec<String> = Vec::new();
    let mut newest = None;
    while let Some(r) = runs.next()? {
        let ref_name: String = r.get(0)?;
        let recent = r.get::<_, i64>(1)? > now.0 - RECENT_MS;
        if seen.len() == RECENT_BRANCHES || (newest.is_some() && !recent) {
            break;
        }
        let Some(branch) = ref_name.strip_prefix("refs/heads/") else {
            continue;
        };
        if seen.contains(&ref_name) {
            continue;
        }
        if let Some(state) = standing(conn, tenant, repo, &ref_name)? {
            let found = Instead {
                branch: branch.to_owned(),
                state,
            };
            if fails(state) {
                return Ok(Stands {
                    state: Some(state),
                    instead: Some(found),
                });
            }
            newest.get_or_insert(found);
        }
        seen.push(ref_name);
    }
    Ok(Stands {
        state: None,
        instead: newest,
    })
}

/// How the branch stands: the newest commit that has a verdict. Asked for every repository of a reader at once, so it
/// reads no further than that commit.
fn standing(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    ref_name: &str,
) -> Result<Option<RunState>> {
    let mut newest = conn.prepare_cached(BRANCH_NEWEST_SQL)?;
    let mut of_commit = conn.prepare_cached(BRANCH_COMMIT_SQL)?;
    let mut runs = newest.query(params![
        tenant.as_bytes(),
        repo.as_bytes(),
        ref_name,
        RUNS_READ
    ])?;
    let mut seen: Vec<String> = Vec::new();
    while let Some(r) = runs.next()? {
        let sha: String = r.get(0)?;
        if seen.contains(&sha) {
            continue;
        }
        let of = of_commit
            .query_map(
                params![tenant.as_bytes(), repo.as_bytes(), ref_name, RUNS_READ, sha],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?
            .map(|row| {
                let (pipeline, state) = row?;
                let state = decode_run_state(state).ok_or(Error::Corrupt("run state"))?;
                Ok((pipeline, state))
            })
            .collect::<Result<Vec<_>>>()?;
        if let Some(outcome) = verdict(&of) {
            return Ok(Some(RunState::Terminal(outcome)));
        }
        seen.push(sha);
    }
    Ok(None)
}

/// Of the runs of one commit, the newest first. One failed pipeline fails it at once; it passed only when every pipeline
/// that ran on it has ended well. Canceled and skipped runs say nothing.
fn verdict(runs: &[(Option<String>, RunState)]) -> Option<Outcome> {
    let mut pipelines: Vec<&Option<String>> = Vec::new();
    let mut live = false;
    let mut worst: Option<Outcome> = None;
    for (pipeline, state) in runs {
        if pipelines.contains(&pipeline) {
            continue;
        }
        match state {
            RunState::Terminal(Outcome::Canceled | Outcome::Skipped) => continue,
            RunState::Terminal(outcome) => {
                if worst.is_none_or(|w| severity(*outcome) > severity(w)) {
                    worst = Some(*outcome);
                }
            }
            RunState::Pending | RunState::Active => live = true,
        }
        pipelines.push(pipeline);
    }
    worst.filter(|w| !(live && matches!(w, Outcome::Passed | Outcome::AllowedFailure)))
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

fn days(conn: &Connection, repo: RepoId, pipeline: Option<&str>, today: i64) -> Result<Vec<Day>> {
    let mut stmt = conn.prepare_cached(
        "SELECT day, median_ms, passed, failed FROM repo_days
         WHERE repo_id = ?1 AND pipeline = ?2 AND day >= ?3 AND day < ?4 ORDER BY day",
    )?;
    let rows = stmt.query_map(
        params![
            repo.as_bytes(),
            pipeline.unwrap_or_default(),
            today - DAYS,
            today
        ],
        |r| {
            Ok(Day {
                day: r.get(0)?,
                median_ms: r.get(1)?,
                passed: r.get(2)?,
                failed: r.get(3)?,
            })
        },
    )?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn change(days: &[Day], today: i64) -> Option<i64> {
    let week = |from: i64, to: i64| {
        let mut medians: Vec<i64> = days
            .iter()
            .filter(|day| (from..to).contains(&day.day))
            .filter_map(|day| day.median_ms)
            .collect();
        usual::median(&mut medians)
    };
    Some(week(today - DAYS / 2, today)? - week(today - DAYS, today - DAYS / 2)?)
}

/// The newest day that can be written now.
pub fn last_whole_day(now: UnixMillis) -> i64 {
    (now.0 - SETTLE_MS).div_euclid(DAY_MS) - 1
}

/// The days that have no rows yet, oldest first; a day without any run is asked for again by the next controller.
pub fn days_missing(conn: &Connection, now: UnixMillis) -> Result<std::ops::RangeInclusive<i64>> {
    let last = last_whole_day(now);
    let written: Option<i64> = conn
        .prepare_cached("SELECT MAX(day) FROM repo_days")?
        .query_row([], |r| r.get(0))?;
    let first = written.map_or(i64::MIN, |day| day + 1).max(last - DAYS + 1);
    Ok(first..=last)
}

/// One repository's day for one of its pipelines.
pub struct RepoDay {
    repo: RepoId,
    pipeline: String,
    day: Day,
}

/// What every repository did on one day, read an index range at a time.
pub fn day_of_all(conn: &Connection, day: i64) -> Result<Vec<RepoDay>> {
    let mut out = Vec::new();
    let mut repos = conn.prepare_cached("SELECT tenant_id, id, default_branch FROM repos")?;
    let mut repos = repos.query([])?;
    while let Some(r) = repos.next()? {
        let (tenant, repo): ([u8; 16], [u8; 16]) = (r.get(0)?, r.get(1)?);
        let branch: Option<String> = r.get(2)?;
        let ref_name = branch.map(|branch| format!("refs/heads/{branch}"));
        let mut stmt = conn.prepare_cached(match ref_name {
            Some(_) => BRANCH_DAY_SQL,
            None => REPO_DAY_SQL,
        })?;
        let mut rows = stmt.query(params![
            tenant,
            repo,
            ref_name,
            day * DAY_MS,
            (day + 1) * DAY_MS
        ])?;
        let mut pipelines: BTreeMap<String, (Vec<i64>, u32, u32)> = BTreeMap::new();
        while let Some(r) = rows.next()? {
            let state = decode_run_state(r.get(1)?).ok_or(Error::Corrupt("run state"))?;
            let of = match state {
                RunState::Terminal(Outcome::Passed | Outcome::AllowedFailure) => 0,
                RunState::Terminal(Outcome::Failed | Outcome::TimedOut) => 1,
                _ => continue,
            };
            let name: Option<String> = r.get(0)?;
            let (lengths, passed, failed) = pipelines.entry(name.unwrap_or_default()).or_default();
            if of == 1 {
                *failed += 1;
                continue;
            }
            *passed += 1;
            if let (Some(length), true) = (r.get::<_, Option<i64>>(2)?, r.get(3)?) {
                lengths.push(length.max(0));
            }
        }
        let repo = RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?;
        for (pipeline, (mut lengths, passed, failed)) in pipelines {
            out.push(RepoDay {
                repo,
                pipeline,
                day: Day {
                    day,
                    median_ms: usual::median(&mut lengths),
                    passed,
                    failed,
                },
            });
        }
    }
    Ok(out)
}

/// Writes one day whole, and drops what no summary reads any more.
pub fn record_day(tx: &Transaction<'_>, day: i64, rows: &[RepoDay]) -> Result<()> {
    let mut insert = tx.prepare_cached(
        "INSERT INTO repo_days(repo_id, pipeline, day, median_ms, passed, failed)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT DO NOTHING",
    )?;
    for row in rows {
        insert.execute(params![
            row.repo.as_bytes(),
            row.pipeline,
            row.day.day,
            row.day.median_ms,
            row.day.passed,
            row.day.failed
        ])?;
    }
    tx.prepare_cached("DELETE FROM repo_days WHERE day < ?1")?
        .execute([day - KEPT_DAYS])?;
    Ok(())
}

const HISTOGRAM_SQL: &str = concat!(
    "WITH visible(tenant_id, repo_id) AS MATERIALIZED (",
    repo_query!(
        "r.tenant_id, r.id",
        "AND (?5 IS NULL OR r.id = ?5)
            AND EXISTS(SELECT 1 FROM runs n INDEXED BY runs_by_repo
                       WHERE n.tenant_id = r.tenant_id AND n.repo_id = r.id AND n.created_ms >= ?6)"
    ),
    "), states(state) AS (VALUES (0), (1), (16), (17), (18), (19), (20), (21))
     SELECT x.created_ms, x.state
     FROM visible v CROSS JOIN states s
     CROSS JOIN runs x INDEXED BY runs_by_state
     WHERE x.tenant_id = v.tenant_id AND x.repo_id = v.repo_id AND x.state = s.state
       AND x.created_ms >= ?6"
);

/// How many runs of each state were created in each of `buckets` equal parts of the time from `since`, by the part.
/// The last one holds everything newer too. Reads one index entry per run in that time, and no run.
pub fn histogram(
    conn: &Connection,
    principal: Principal,
    repo: Option<RepoId>,
    since: UnixMillis,
    bucket_ms: i64,
    buckets: usize,
) -> Result<Vec<Vec<(RunState, u32)>>> {
    if bucket_ms <= 0 || buckets == 0 {
        return Err(Error::InvalidInput("buckets"));
    }
    if repo_scope(principal, Permissions::READ).is_err() {
        return Ok(vec![Vec::new(); buckets]);
    }
    // Counted here: a GROUP BY sorts every run of the time by its part first.
    let mut counts = vec![[0u32; 22]; buckets];
    let mut stmt = conn.prepare_cached(HISTOGRAM_SQL)?;
    let mut rows = stmt.query(params![
        principal.user.as_bytes(),
        Permissions::READ.bits(),
        principal.tenant.as_ref().map(TenantId::as_bytes),
        principal.repo.as_ref().map(RepoId::as_bytes),
        repo.as_ref().map(RepoId::as_bytes),
        since.0
    ])?;
    while let Some(r) = rows.next()? {
        let bucket = (r.get::<_, i64>(0)? - since.0) / bucket_ms;
        let bucket = usize::try_from(bucket).unwrap_or(0).min(buckets - 1);
        let state = usize::try_from(r.get::<_, i64>(1)?).ok();
        *state
            .and_then(|state| counts[bucket].get_mut(state))
            .ok_or(Error::Corrupt("run state"))? += 1;
    }
    let states = |counts: &[u32; 22]| {
        (0..)
            .zip(counts)
            .filter(|(_, n)| **n > 0)
            .map(|(code, n)| {
                let state = decode_run_state(code).ok_or(Error::Corrupt("run state"))?;
                Ok((state, *n))
            })
            .collect()
    };
    counts.iter().map(states).collect()
}

/// Where the source of an attempt's run is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceOf {
    pub tenant: TenantId,
    pub repo: RepoId,
    pub run: RunId,
    pub sha: String,
    /// The attempt's stored failure (see [`crate::failures`]).
    pub failure: Option<String>,
}

/// The commit an attempt ran and why it failed, for a reader of its repository.
pub fn source_of(
    conn: &Connection,
    principal: Principal,
    attempt: sentinel_core::AttemptId,
) -> Result<SourceOf> {
    let job = crate::lookup::attempt_job(conn, attempt)?;
    let run = crate::lookup::job_run(conn, job)?;
    let repo = crate::lookup::run_repo(conn, run)?;
    let tenant = crate::auth::require_repo(conn, principal, repo, Permissions::READ)?;
    let (sha, failure) = conn
        .prepare_cached(
            "SELECT r.source_sha, f.body FROM runs r
             LEFT JOIN attempt_failures f ON f.run_id = r.id AND f.attempt_id = ?3
             WHERE r.id = ?1 AND r.tenant_id = ?2",
        )?
        .query_row(
            params![run.as_bytes(), tenant.as_bytes(), attempt.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    Ok(SourceOf {
        tenant,
        repo,
        run,
        sha,
        failure,
    })
}

#[cfg(test)]
mod tests;
