//! What other Apps' checks on GitHub say of a commit. It is shown beside the run of the commit, or on the page of a
//! repository that has none, and decides nothing.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{GithubAppId, RepoId, RunId, TenantId, UnixMillis};

use crate::{Error, Result, intake};

/// Of one commit. What comes after them is not kept.
pub const MAX_PER_COMMIT: i64 = 100;
/// Of one repository. The commits that were first heard of longest ago go first, each with all it has.
const MAX_PER_REPOSITORY: i64 = 5_000;
/// How long the checks of a commit without a run wait for one: GitHub tells of its own jobs right after the push, before
/// the push has become a run.
const WAIT_MS: i64 = 60 * 60 * 1000;
/// The pushes to the default branch and the open pull requests of a repository whose checks are kept without a run.
const MAX_PUSHES: i64 = 20;
const MAX_PULLS: i64 = 50;

/// SQL: the commit of the row named has no run of ours.
macro_rules! no_run {
    ($row:literal) => {
        concat!(
            "NOT EXISTS(SELECT 1 FROM runs r WHERE r.tenant_id = ",
            $row,
            ".tenant_id
                    AND r.repo_id = ",
            $row,
            ".repo_id AND r.source_sha = ",
            $row,
            ".head_sha)
              AND NOT EXISTS(SELECT 1 FROM check_publications p WHERE p.repo_id = ",
            $row,
            ".repo_id
                    AND p.head_sha = ",
            $row,
            ".head_sha AND p.run_id IS NOT NULL)"
        )
    };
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
}

/// Every text of it was chosen by whoever made the check, and is bounded and one line before it comes here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// GitHub counts these up, so of two with one name in one suite the higher is the later.
    pub id: i64,
    pub suite: i64,
    pub head: String,
    pub name: String,
    /// The name of the App that reports it.
    pub app: String,
    pub status: Status,
    /// GitHub's word for how it ended; there is one if and only if it completed.
    pub conclusion: Option<String>,
    pub started: Option<UnixMillis>,
    pub completed: Option<UnixMillis>,
    /// An `https` address.
    pub url: Option<String>,
}

/// Whose commit a check is about. `None` when nothing is to be kept: the App whose event it is reports to nobody here,
/// or `reporter`, GitHub's number of the App that made the check, is that App itself.
pub fn target(
    conn: &Connection,
    app: GithubAppId,
    installation: &str,
    repository: i64,
    reporter: i64,
) -> Result<Option<(TenantId, RepoId)>> {
    let own: Option<i64> = conn
        .prepare_cached("SELECT app_id FROM github_apps WHERE id = ?1")?
        .query_row([app.as_bytes()], |r| r.get(0))
        .optional()?;
    if own == Some(reporter) {
        return Ok(None);
    }
    match intake::github_target(conn, app, installation, repository) {
        Ok(target) => Ok(Some(target)),
        Err(Error::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Keeps what a check says now. Events can come twice and in any order: an older one changes nothing.
pub fn record(
    tx: &Transaction<'_>,
    (tenant, repo): (TenantId, RepoId),
    check: &Check,
    now: UnixMillis,
) -> Result<bool> {
    let known: Option<(i64, String, Option<i64>)> = tx
        .prepare_cached(
            "SELECT check_id, status, completed_ms FROM github_checks
             WHERE tenant_id = ?1 AND repo_id = ?2 AND head_sha = ?3 AND suite_id = ?4 AND name = ?5",
        )?
        .query_row(
            params![tenant.as_bytes(), repo.as_bytes(), check.head, check.suite, check.name],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let mut seen = now.0;
    match known {
        Some((id, status, completed)) => {
            let over = status == Status::Completed.as_str();
            if check.id < id
                || (check.id == id
                    && over
                    && (check.status != Status::Completed
                        || check.completed.map(|at| at.0) <= completed))
            {
                return Ok(false);
            }
        }
        None => {
            let (held, first): (i64, Option<i64>) = tx
                .prepare_cached(
                    "SELECT COUNT(*), MIN(seen_ms) FROM github_checks
                     WHERE tenant_id = ?1 AND repo_id = ?2 AND head_sha = ?3",
                )?
                .query_row(
                    params![tenant.as_bytes(), repo.as_bytes(), check.head],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
            if held >= MAX_PER_COMMIT {
                return Ok(false);
            }
            match first {
                Some(first) => seen = first,
                None => trim(tx, tenant, repo)?,
            }
        }
    }
    tx.prepare_cached(
        "INSERT INTO github_checks(tenant_id, repo_id, head_sha, suite_id, name, check_id, app, status,
            conclusion, started_ms, completed_ms, url, seen_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
         ON CONFLICT(tenant_id, repo_id, head_sha, suite_id, name) DO UPDATE SET
            check_id = excluded.check_id, app = excluded.app, status = excluded.status,
            conclusion = excluded.conclusion, started_ms = excluded.started_ms,
            completed_ms = excluded.completed_ms, url = excluded.url",
    )?
    .execute(params![
        tenant.as_bytes(),
        repo.as_bytes(),
        check.head,
        check.suite,
        check.name,
        check.id,
        check.app,
        check.status.as_str(),
        check.conclusion,
        check.started.map(|at| at.0),
        check.completed.map(|at| at.0),
        check.url,
        seen,
    ])?;
    Ok(true)
}

/// Makes room for another commit of the repository.
fn trim(tx: &Transaction<'_>, tenant: TenantId, repo: RepoId) -> Result<()> {
    tx.prepare_cached(
        "DELETE FROM github_checks WHERE tenant_id = ?1 AND repo_id = ?2 AND seen_ms <= (
            SELECT seen_ms FROM github_checks WHERE tenant_id = ?1 AND repo_id = ?2
            ORDER BY seen_ms DESC LIMIT 1 OFFSET ?3)",
    )?
    .execute(params![
        tenant.as_bytes(),
        repo.as_bytes(),
        MAX_PER_REPOSITORY - MAX_PER_COMMIT
    ])?;
    Ok(())
}

/// The commit is a pull request's own where the run is of one, and not the merge that it builds.
macro_rules! of_run {
    ($select:literal, $order:literal) => {
        concat!(
            $select,
            " FROM runs r LEFT JOIN run_provenance p ON p.run_id = r.id
              CROSS JOIN github_checks c ON c.tenant_id = r.tenant_id AND c.repo_id = r.repo_id
                AND c.head_sha = COALESCE(p.head_sha, r.source_sha)
              WHERE r.id = ?1 AND r.tenant_id = ?2 ORDER BY ",
            $order
        )
    };
}

pub const OF_RUN_SQL: &str = of_run!(
    "SELECT c.check_id, c.suite_id, c.head_sha, c.name, c.app, c.status, c.conclusion, c.started_ms,
        c.completed_ms, c.url",
    "c.app, c.name, c.suite_id"
);
const MARK_SQL: &str = of_run!(
    "SELECT c.check_id, c.status, c.completed_ms",
    "c.suite_id, c.name"
);

/// The checks of a run's commit, those of one App together.
pub fn of_run(conn: &Connection, tenant: TenantId, run: RunId) -> Result<Vec<Check>> {
    let mut stmt = conn.prepare_cached(OF_RUN_SQL)?;
    let rows = stmt.query_map(params![run.as_bytes(), tenant.as_bytes()], read)?;
    rows.map(|row| checked(row?)).collect()
}

/// A row of the columns of [`OF_RUN_SQL`]; its status is not yet known to be one.
fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<(String, Check)> {
    Ok((
        r.get::<_, String>(5)?,
        Check {
            id: r.get(0)?,
            suite: r.get(1)?,
            head: r.get(2)?,
            name: r.get(3)?,
            app: r.get(4)?,
            status: Status::Queued,
            conclusion: r.get(6)?,
            started: r.get::<_, Option<i64>>(7)?.map(UnixMillis),
            completed: r.get::<_, Option<i64>>(8)?.map(UnixMillis),
            url: r.get(9)?,
        },
    ))
}

fn checked((status, check): (String, Check)) -> Result<Check> {
    let status = match status.as_str() {
        "queued" => Status::Queued,
        "in_progress" => Status::InProgress,
        "completed" => Status::Completed,
        _ => return Err(Error::Corrupt("github_checks.status")),
    };
    Ok(Check { status, ..check })
}

/// Where an event of GitHub says that the default branch or a pull request is now.
#[derive(Clone, Copy, Debug)]
pub struct At<'a> {
    /// 0 for a push.
    pub pull: u64,
    pub closed: bool,
    pub head: &'a str,
    /// The branch pushed to, as a full ref name, or the pull request's own as a bare one.
    pub ref_name: &'a str,
    pub subject: Option<&'a str>,
    pub author: Option<&'a str>,
    /// When GitHub says it was so, or else when it was heard of.
    pub at: UnixMillis,
}

/// Follows a commit, so that its checks stay without a run, and gives up the ones it takes the place of.
pub fn follow(tx: &Transaction<'_>, repo: RepoId, now: &At<'_>) -> Result<()> {
    let pull = i64::try_from(now.pull).map_err(|_| Error::InvalidInput("pull request"))?;
    let left: Vec<String> = if pull == 0 {
        let is_default = tx
            .prepare_cached(
                "SELECT 1 FROM repos WHERE id = ?1 AND ?2 = 'refs/heads/' || default_branch",
            )?
            .exists(params![repo.as_bytes(), now.ref_name])?;
        // A branch that was deleted is at no commit.
        if !is_default || now.head.bytes().all(|b| b == b'0') {
            return Ok(());
        }
        Vec::new()
    } else {
        // Events arrive in any order, and GitHub tells whole seconds: of one second, closing is the last. That one was
        // closed is known for as long as its delivery is kept.
        let newer = tx
            .prepare_cached(
                "SELECT 1 FROM github_commits WHERE repo_id = ?1 AND pull = ?2 AND at_ms > ?3
                 UNION ALL SELECT 1 FROM pr_deliveries
                 WHERE repo_id = ?1 AND number = ?2 AND action = 'closed' AND updated_ms >= ?3 + ?4",
            )?
            .exists(params![repo.as_bytes(), pull, now.at.0, now.closed])?;
        if newer {
            return Ok(());
        }
        tx.prepare_cached(
            "DELETE FROM github_commits WHERE repo_id = ?1 AND pull = ?2 RETURNING head_sha",
        )?
        .query_map(params![repo.as_bytes(), pull], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?
    };
    if !now.closed {
        tx.prepare_cached(
            "INSERT INTO github_commits(tenant_id, repo_id, pull, head_sha, ref_name, subject, author, at_ms)
             SELECT tenant_id, id, ?2, ?3, ?4, ?5, ?6, ?7 FROM repos WHERE id = ?1
             ON CONFLICT(repo_id, pull, head_sha) DO UPDATE SET at_ms = excluded.at_ms,
                ref_name = excluded.ref_name, subject = excluded.subject, author = excluded.author",
        )?
        .execute(params![
            repo.as_bytes(),
            pull,
            now.head,
            now.ref_name,
            now.subject,
            now.author,
            now.at.0
        ])?;
    }
    let over: Vec<String> = tx
        .prepare_cached(
            "DELETE FROM github_commits WHERE repo_id = ?1 AND (pull > 0) = ?2 AND (pull, head_sha) IN (
                SELECT pull, head_sha FROM github_commits WHERE repo_id = ?1 AND (pull > 0) = ?2
                ORDER BY at_ms DESC, pull DESC, head_sha LIMIT -1 OFFSET ?3)
             RETURNING head_sha",
        )?
        .query_map(
            params![
                repo.as_bytes(),
                pull > 0,
                if pull > 0 { MAX_PULLS } else { MAX_PUSHES }
            ],
            |r| r.get(0),
        )?
        .collect::<rusqlite::Result<_>>()?;
    for head in left.iter().chain(&over) {
        // They are looked at again, and go unless the commit has a run or is followed for another reason.
        tx.prepare_cached(
            "UPDATE github_checks SET kept = 0 WHERE kept = 1 AND repo_id = ?1 AND head_sha = ?2
                AND tenant_id = (SELECT tenant_id FROM repos WHERE id = ?1)",
        )?
        .execute(params![repo.as_bytes(), head])?;
    }
    Ok(())
}

/// A commit without a run of ours, and what others say of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commit {
    pub head: String,
    /// The pull request it is the head of; otherwise it was pushed to the default branch.
    pub pull: Option<u64>,
    pub ref_name: String,
    pub subject: Option<String>,
    pub author: Option<String>,
    pub at: UnixMillis,
    pub checks: Vec<Check>,
}

pub const COMMITS_SQL: &str = concat!(
    "SELECT g.head_sha, g.pull, g.ref_name, g.subject, g.author, g.at_ms FROM github_commits g
     JOIN repos o ON o.id = g.repo_id
     WHERE g.repo_id = ?1 AND g.tenant_id = ?2
       AND (g.pull > 0 OR g.ref_name = 'refs/heads/' || o.default_branch)
       AND EXISTS(SELECT 1 FROM github_checks c WHERE c.tenant_id = g.tenant_id AND c.repo_id = g.repo_id
            AND c.head_sha = g.head_sha)
       AND ",
    no_run!("g"),
    " ORDER BY g.at_ms DESC, g.pull DESC, g.head_sha"
);

/// The followed commits of a repository that others checked and that have no run here, the newest first.
pub fn commits(conn: &Connection, tenant: TenantId, repo: RepoId) -> Result<Vec<Commit>> {
    let mut commits = conn
        .prepare_cached(COMMITS_SQL)?
        .query_map(params![repo.as_bytes(), tenant.as_bytes()], |r| {
            Ok(Commit {
                head: r.get(0)?,
                pull: Some(r.get::<_, i64>(1)?.cast_unsigned()).filter(|pull| *pull > 0),
                ref_name: r.get(2)?,
                subject: r.get(3)?,
                author: r.get(4)?,
                at: UnixMillis(r.get(5)?),
                checks: Vec::new(),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut stmt = conn.prepare_cached(
        "SELECT check_id, suite_id, head_sha, name, app, status, conclusion, started_ms, completed_ms, url
         FROM github_checks WHERE tenant_id = ?1 AND repo_id = ?2 AND head_sha = ?3 ORDER BY app, name, suite_id",
    )?;
    for commit in &mut commits {
        commit.checks = stmt
            .query_map(
                params![tenant.as_bytes(), repo.as_bytes(), commit.head],
                read,
            )?
            .map(|row| checked(row?))
            .collect::<Result<_>>()?;
    }
    Ok(commits)
}

/// Hands `each` what tells one state of a run's checks from another.
pub(crate) fn mark(
    conn: &Connection,
    tenant: TenantId,
    run: RunId,
    mut each: impl FnMut(&[u8]),
) -> Result<()> {
    let mut stmt = conn.prepare_cached(MARK_SQL)?;
    let mut rows = stmt.query(params![run.as_bytes(), tenant.as_bytes()])?;
    while let Some(row) = rows.next()? {
        each(&row.get::<_, i64>(0)?.to_le_bytes());
        each(
            row.get_ref(1)?
                .as_str()
                .map_err(rusqlite::Error::from)?
                .as_bytes(),
        );
        each(&row.get::<_, Option<i64>>(2)?.unwrap_or(-1).to_le_bytes());
    }
    Ok(())
}

/// Drops the checks of commits that got no run in time and are not followed. The others stay for as long as the repository has room.
pub fn purge(tx: &Transaction<'_>, now: UnixMillis, limit: u32) -> Result<usize> {
    let before = now.0.saturating_sub(WAIT_MS);
    let dropped = tx
        .prepare_cached(concat!(
            "DELETE FROM github_checks WHERE (tenant_id, repo_id, head_sha, suite_id, name) IN (
                SELECT c.tenant_id, c.repo_id, c.head_sha, c.suite_id, c.name FROM github_checks c
                WHERE c.kept = 0 AND c.seen_ms <= ?1
                  AND NOT EXISTS(SELECT 1 FROM github_commits g
                        WHERE g.repo_id = c.repo_id AND g.head_sha = c.head_sha)
                  AND ",
            no_run!("c"),
            " LIMIT ?2)"
        ))?
        .execute(params![before, limit])?;
    // With fewer than the limit gone, every other that has waited long enough has its run or is of a followed commit.
    if dropped < limit as usize {
        tx.prepare_cached("UPDATE github_checks SET kept = 1 WHERE kept = 0 AND seen_ms <= ?1")?
            .execute([before])?;
    }
    Ok(dropped)
}
