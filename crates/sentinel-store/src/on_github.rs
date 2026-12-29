//! What other Apps' checks on GitHub say of the commit of a run. It is shown beside the run and decides nothing about it.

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
    let rows = stmt.query_map(params![run.as_bytes(), tenant.as_bytes()], |r| {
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
    })?;
    rows.map(|row| {
        let (status, check) = row?;
        let status = match status.as_str() {
            "queued" => Status::Queued,
            "in_progress" => Status::InProgress,
            "completed" => Status::Completed,
            _ => return Err(Error::Corrupt("github_checks.status")),
        };
        Ok(Check { status, ..check })
    })
    .collect()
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

/// Drops the checks of commits that got no run in time. The others stay for as long as the repository has room.
pub fn purge(tx: &Transaction<'_>, now: UnixMillis, limit: u32) -> Result<usize> {
    let before = now.0.saturating_sub(WAIT_MS);
    let dropped = tx
        .prepare_cached(
            "DELETE FROM github_checks WHERE (tenant_id, repo_id, head_sha, suite_id, name) IN (
                SELECT c.tenant_id, c.repo_id, c.head_sha, c.suite_id, c.name FROM github_checks c
                WHERE c.kept = 0 AND c.seen_ms <= ?1
                  AND NOT EXISTS(SELECT 1 FROM runs r WHERE r.tenant_id = c.tenant_id
                        AND r.repo_id = c.repo_id AND r.source_sha = c.head_sha)
                  AND NOT EXISTS(SELECT 1 FROM check_publications p WHERE p.repo_id = c.repo_id
                        AND p.head_sha = c.head_sha AND p.run_id IS NOT NULL)
                LIMIT ?2)",
        )?
        .execute(params![before, limit])?;
    // With fewer than the limit gone, every other that has waited long enough has its run.
    if dropped < limit as usize {
        tx.prepare_cached("UPDATE github_checks SET kept = 1 WHERE kept = 0 AND seen_ms <= ?1")?
            .execute([before])?;
    }
    Ok(dropped)
}
