//! Receipt, revocation and rerequest commit together; network refreshes never run on the writer.
use crate::{Error, Result, checks, forge_repos, intake, runs, sources_forge};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{
    DeliveryId, GithubAppId, InstallationId, JobState, Outcome, RepoId, RunId, TenantId, UnixMillis,
};

#[derive(Clone, Debug)]
pub enum Event {
    Rerequest {
        installation: u64,
        repository: u64,
        head: String,
        check: Option<(i64, String)>,
        suite: i64,
    },
    Installation {
        installation: u64,
        disable: bool,
    },
    Repositories {
        installation: u64,
        removed: Vec<u64>,
    },
    /// Something about the repository changed that only GitHub can tell. `gone`: the installation cannot use it any more.
    Repository {
        installation: u64,
        repository: u64,
        gone: bool,
    },
    /// The repository was made public.
    Publicized {
        installation: u64,
        repository: u64,
    },
    Members {
        installation: u64,
        user: Option<u64>,
        removed: bool,
    },
}

/// `app` is the App whose secret the delivery was verified with: it can name nothing but that App's installations.
pub fn accept(
    tx: &Transaction<'_>,
    app: GithubAppId,
    delivery: &str,
    digest: &[u8; 32],
    event: &Event,
    now: UnixMillis,
) -> Result<(String, bool)> {
    if !sentinel_protocol::intake::valid_delivery_id(delivery) {
        return Err(Error::InvalidInput("delivery"));
    }
    let old: Option<(Vec<u8>, String)> = tx
        .prepare_cached("SELECT digest,outcome FROM github_events WHERE app_id=?1 AND delivery=?2")?
        .query_row(params![app.as_bytes(), delivery], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    if let Some((old, outcome)) = old {
        return if old == digest {
            Ok((outcome, true))
        } else {
            Err(Error::Conflict)
        };
    }
    let installation = match event {
        Event::Rerequest { installation, .. }
        | Event::Installation { installation, .. }
        | Event::Repositories { installation, .. }
        | Event::Repository { installation, .. }
        | Event::Publicized { installation, .. }
        | Event::Members { installation, .. } => *installation,
    };
    let installed: Option<[u8; 16]> = tx
        .prepare_cached("SELECT id FROM installations WHERE app_id=?1 AND external_id=?2")?
        .query_row(params![app.as_bytes(), installation.to_string()], |r| {
            r.get(0)
        })
        .optional()?;
    let outcome = if let Some(id) = installed {
        let id = InstallationId::from_bytes(id).map_err(|_| Error::Corrupt("installation"))?;
        match event {
            Event::Rerequest {
                repository,
                head,
                check,
                suite,
                ..
            } => rerequest(
                tx,
                app,
                installation,
                *repository,
                head,
                check.as_ref(),
                *suite,
                now,
            )?,
            Event::Installation { disable, .. } => {
                sources_forge::remove(tx, id)?;
                schedule(tx, id, now)?;
                if *disable {
                    "installation_disabled"
                } else {
                    "refresh_pending"
                }
                .into()
            }
            Event::Repositories { removed, .. } => {
                for repo in removed {
                    forge_repos::lose_where(tx, id.as_bytes(), Some(*repo), now)?;
                }
                tx.prepare_cached(
                    "UPDATE installations SET lifecycle_version=lifecycle_version+1 WHERE id=?1",
                )?
                .execute([id.as_bytes()])?;
                schedule(tx, id, now)?;
                "repository_access_changed".into()
            }
            Event::Repository {
                repository, gone, ..
            } => {
                if *gone {
                    forge_repos::lose_where(tx, id.as_bytes(), Some(*repository), now)?;
                }
                schedule(tx, id, now)?;
                "refresh_pending".into()
            }
            Event::Publicized { repository, .. } => publicized(tx, id, *repository)?,
            Event::Members { user, removed, .. } => members(tx, id, *user, *removed, now)?,
        }
    } else {
        "unbound_installation".into()
    };
    tx.prepare_cached("INSERT INTO github_events(delivery,digest,outcome,created_ms,app_id) VALUES(?1,?2,?3,?4,?5)")?.execute(params![delivery, digest, outcome, now.0, app.as_bytes()],
    )?;
    Ok((outcome, false))
}

/// Runner mode serves private repositories only.
fn publicized(
    tx: &Transaction<'_>,
    installation: InstallationId,
    repository: u64,
) -> Result<String> {
    let repository = i64::try_from(repository).map_err(|_| Error::InvalidInput("repository"))?;
    let bound: Vec<([u8; 16], [u8; 16])> = tx
        .prepare_cached(
            "SELECT tenant_id, repo_id FROM source_bindings
             WHERE installation_id = ?1 AND forge_repo_id = ?2 AND revoked = 0",
        )?
        .query_map(params![installation.as_bytes(), repository], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    for (tenant, repo) in bound {
        crate::runner_lease::withdraw(
            tx,
            TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?,
            Some(RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?),
            crate::runner_lease::PUBLIC,
        )?;
    }
    Ok("repository_public".into())
}

fn members(
    tx: &Transaction<'_>,
    installation: InstallationId,
    user: Option<u64>,
    removed: bool,
    now: UnixMillis,
) -> Result<String> {
    let tenant: Option<[u8; 16]> = tx
        .prepare_cached(
            "SELECT i.tenant_id FROM installations i JOIN tenants t ON t.id = i.tenant_id
             WHERE i.id = ?1 AND i.account_personal = 0 AND t.membership_source = 1",
        )?
        .query_row([installation.as_bytes()], |r| r.get(0))
        .optional()?;
    let Some(tenant) = tenant else {
        return Ok("not_github_backed".into());
    };
    let tenant =
        sentinel_core::TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant"))?;
    match user {
        Some(user) if removed => {
            let revoked = crate::github_members::member_removed(tx, tenant, user, now)?;
            Ok(if revoked {
                "member_removed"
            } else {
                "member_removed_no_access"
            }
            .into())
        }
        user => {
            crate::github_members::hint(tx, tenant, user, now)?;
            Ok("membership_check_pending".into())
        }
    }
}

pub const MIN_RECEIPT_RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1000;

pub fn purge_receipts(
    tx: &Transaction<'_>,
    before: UnixMillis,
    now: UnixMillis,
    limit: u32,
) -> Result<usize> {
    let before = before.0.min(now.0.saturating_sub(MIN_RECEIPT_RETENTION_MS));
    Ok(tx
        .prepare_cached(
            "DELETE FROM github_events WHERE (app_id, delivery) IN (
            SELECT app_id, delivery FROM github_events WHERE created_ms <= ?1
            ORDER BY created_ms LIMIT ?2)",
        )?
        .execute(params![before, limit])?)
}

/// The runs a rerequested check or suite may rerun: one repository's publications for a head, on
/// `check_publications_head`.
pub const RERUN_CANDIDATES_SQL: &str = "SELECT DISTINCT run_id FROM check_publications
     WHERE repo_id = ?1 AND head_sha = ?2 AND run_id IS NOT NULL
       AND ((?3 IS NOT NULL AND check_run_id = ?3
             AND ?4 = external_id || ':' || create_seq)
            OR (?3 IS NULL AND (check_suite_id = ?5 OR check_suite_id IS NULL)))
     LIMIT 65";

/// Whether a newer run of the same repository, trigger, ref and pull request exists. The tenant bound lets
/// the repository's `runs_by_repo` range serve the join instead of a scan of every run.
pub const RERUN_STALE_SQL: &str = "SELECT EXISTS(SELECT 1 FROM run_provenance p
     JOIN runs r ON r.tenant_id = p.tenant_id AND r.repo_id = p.repo_id AND r.created_ms > p.created_ms
     CROSS JOIN run_provenance newer ON newer.run_id = r.id
       AND newer.trigger = p.trigger AND newer.ref_name IS p.ref_name AND newer.pr_number IS p.pr_number
     WHERE p.run_id = ?1)";

/// The pull requests a rerequested check or suite may look at again: those whose newest event found no merge to test.
pub const UNMERGED_SQL: &str = "SELECT DISTINCT c.delivery_id FROM check_publications c
     JOIN check_pulls p INDEXED BY check_pulls_head
        ON p.repo_id = c.repo_id AND p.head_sha = c.head_sha AND p.closed = 0 AND p.event = c.delivery_id
     JOIN webhook_deliveries d ON d.id = c.delivery_id
        AND d.state = 2 AND d.reason IN ('merge_unanswered', 'merge_unavailable')
     WHERE c.repo_id = ?1 AND c.head_sha = ?2 AND c.run_id IS NULL
       AND ((?3 IS NOT NULL AND c.check_run_id = ?3
             AND ?4 = c.external_id || ':' || c.create_seq)
            OR (?3 IS NULL AND (c.check_suite_id = ?5 OR c.check_suite_id IS NULL)))
     LIMIT 32";

#[expect(clippy::too_many_arguments, reason = "the fields of one event")]
fn rerequest(
    tx: &Transaction<'_>,
    app: GithubAppId,
    installation: u64,
    repository: u64,
    head: &str,
    check: Option<&(i64, String)>,
    suite: i64,
    now: UnixMillis,
) -> Result<String> {
    let repository = i64::try_from(repository).map_err(|_| Error::InvalidInput("repository"))?;
    let (tenant, repo) = match intake::github_target(tx, app, &installation.to_string(), repository)
    {
        Ok(target) => target,
        Err(Error::NotFound) => return Ok("unbound_repository".into()),
        Err(e) => return Err(e),
    };
    match sources_forge::grant(tx, tenant, repo) {
        Ok(_) => {}
        Err(Error::NotFound) => return Ok("access_removed".into()),
        Err(e) => return Err(e),
    }
    let candidates = |sql: &str| -> Result<Vec<[u8; 16]>> {
        Ok(tx
            .prepare_cached(sql)?
            .query_map(
                params![
                    repo.as_bytes(),
                    head,
                    check.map(|c| c.0),
                    check.map(|c| c.1.as_str()),
                    suite
                ],
                |r| r.get(0),
            )?
            .collect::<rusqlite::Result<_>>()?)
    };
    let mut ids = candidates(RERUN_CANDIDATES_SQL)?;
    if ids.len() > 64 {
        return Ok("rerequest_limit".into());
    }
    let unmerged = candidates(UNMERGED_SQL)?;
    for id in &unmerged {
        let id = DeliveryId::from_bytes(*id).map_err(|_| Error::Corrupt("delivery"))?;
        intake::accept_again(tx, id, now)?;
    }
    if ids.is_empty() {
        return Ok(if unmerged.is_empty() {
            "unknown_check"
        } else {
            "rerequested"
        }
        .into());
    }
    // The check may show the verdict of another run.
    let mut only_failed = false;
    if let Some((check, _)) = check {
        match checks::again(tx, repo, head, *check)? {
            checks::Again::Own => {}
            checks::Again::Decider(run) => {
                ids = vec![*run.as_bytes()];
                only_failed = true;
            }
            checks::Again::Elsewhere => return Ok("decided_elsewhere".into()),
        }
    }
    let mut reran = !unmerged.is_empty();
    let mut forbidden = false;
    for id in ids {
        let run = RunId::from_bytes(id).map_err(|_| Error::Corrupt("run"))?;
        let stale: bool = tx
            .prepare_cached(RERUN_STALE_SQL)?
            .query_row([run.as_bytes()], |r| r.get(0))?;
        if stale {
            continue;
        }
        let jobs = crate::jobs::for_run(tx, tenant, run)?;
        if jobs.is_empty()
            || jobs
                .iter()
                .any(|(_, row)| !matches!(row.state, JobState::Terminal(_)))
        {
            continue;
        }
        let spec = runs::get_run_spec(tx, tenant, run)?;
        // A binding that was revoked, repointed or narrowed after the run only forbids this candidate;
        // the others of the same head are still decided on their own. Any other failure is real damage.
        match crate::sources::validate_source(tx, repo, &spec.source) {
            Ok(()) => {}
            Err(Error::Forbidden) => {
                forbidden = true;
                continue;
            }
            Err(e) => return Err(e),
        }
        if jobs.len() != spec.pipeline.jobs.len() {
            return Err(Error::Corrupt("run jobs"));
        }
        let run_cancel: bool = tx
            .prepare_cached("SELECT cancel_requested FROM runs WHERE id=?1 AND tenant_id=?2")?
            .query_row(params![run.as_bytes(), tenant.as_bytes()], |row| row.get(0))?;
        // Queued on the steady clock that queue timeouts are judged against, not `now`.
        let queued = UnixMillis::steady();
        runs::begin_again(tx, tenant, run, queued)?;
        let mut chosen = vec![false; jobs.len()];
        for (at, ((job, row), compiled)) in jobs.iter().zip(&spec.pipeline.jobs).enumerate() {
            chosen[at] = !only_failed
                || matches!(row.state, JobState::Terminal(outcome) if !matches!(
                    outcome,
                    Outcome::Passed | Outcome::AllowedFailure | Outcome::Skipped
                ))
                // What was skipped because of one of them.
                || (row.state == JobState::Terminal(Outcome::Skipped)
                    && compiled.needs.iter().any(|need| chosen[usize::from(*need)]));
            if !chosen[at] {
                continue;
            }
            let ready = compiled.needs.is_empty() && compiled.spec.condition.is_none();
            let state = if ready {
                JobState::Queued
            } else {
                JobState::Blocked
            };
            runs::reset_terminal_job(tx, tenant, *job, row, state, queued, None)?;
        }
        let cleared = tx
            .prepare_cached(
                "UPDATE runs SET cancel_requested=0
             WHERE id=?1 AND tenant_id=?2 AND cancel_requested=?3",
            )?
            .execute(params![run.as_bytes(), tenant.as_bytes(), run_cancel])?;
        if cleared != 1 {
            return Err(Error::Conflict);
        }
        crate::dispatch::release_dependents(tx, tenant, run, now)?;
        checks::record_run(tx, tenant, run, now)?;
        reran = true;
    }
    Ok(if reran {
        "rerequested"
    } else if forbidden {
        "source_not_allowed"
    } else {
        "active_or_superseded"
    }
    .into())
}

/// Asks GitHub about the installation and its repositories as soon as the lane can.
pub fn schedule(tx: &Transaction<'_>, id: InstallationId, now: UnixMillis) -> Result<()> {
    tx.prepare_cached("INSERT INTO github_refresh(id,next_ms) VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET seq=seq+1,next_ms=excluded.next_ms,attempts=0")?.execute(params![id.as_bytes(),now.0])?;
    Ok(())
}
pub fn seed(tx: &Transaction<'_>, now: UnixMillis) -> Result<()> {
    tx.prepare_cached("INSERT OR IGNORE INTO github_refresh(id,next_ms) SELECT i.id,?1 FROM installations i JOIN github_apps a ON a.id=i.app_id AND a.removed_ms IS NULL")?.execute([now.0])?;
    Ok(())
}
#[derive(Clone, Copy, Debug)]
pub struct Refresh {
    pub id: [u8; 16],
    pub seq: i64,
    pub attempts: u32,
}
pub fn due(conn: &Connection, now: UnixMillis) -> Result<Option<Refresh>> {
    Ok(conn.prepare_cached("SELECT id,seq,attempts FROM github_refresh WHERE next_ms<=?1 ORDER BY next_ms,id LIMIT 1")?.query_row([now.0],|r|Ok(Refresh{id:r.get(0)?,seq:r.get(1)?,attempts:r.get(2)?})).optional()?)
}
/// The earliest `next_ms` of any refresh row, or `None` when nothing is queued.
pub fn next_due_ms(conn: &Connection) -> Result<Option<i64>> {
    Ok(conn
        .prepare_cached("SELECT MIN(next_ms) FROM github_refresh")?
        .query_row([], |r| r.get(0))?)
}
pub const QUARANTINE_AFTER: u32 = 12;
const QUARANTINE_MS: i64 = 60 * 60 * 1000;
/// How often GitHub is asked about an installation nobody reported a change of.
const REFRESH_EVERY_MS: i64 = 300_000;

/// Every outcome moves `next_ms` forward, so a poison row cannot spin the lane.
pub fn settled(tx: &Transaction<'_>, work: &Refresh, now: UnixMillis, retry: bool) -> Result<()> {
    let attempts = if retry {
        work.attempts.saturating_add(1)
    } else {
        0
    };
    let delay = if !retry {
        REFRESH_EVERY_MS
    } else if attempts >= QUARANTINE_AFTER {
        QUARANTINE_MS
    } else {
        checks::backoff_ms(attempts)
    };
    after(tx, work, attempts, now, delay)
}

fn after(
    tx: &Transaction<'_>,
    work: &Refresh,
    attempts: u32,
    now: UnixMillis,
    delay_ms: i64,
) -> Result<()> {
    tx.prepare_cached("UPDATE github_refresh SET attempts=?3,next_ms=?4 WHERE id=?1 AND seq=?2")?
        .execute(params![
            work.id,
            work.seq,
            attempts,
            now.0.saturating_add(delay_ms)
        ])?;
    Ok(())
}

pub struct InstallTarget {
    pub app: GithubAppId,
    pub external: u64,
    pub expected: u64,
}

pub fn install_target(conn: &Connection, id: &[u8; 16]) -> Result<Option<InstallTarget>> {
    let row: Option<([u8; 16], String, i64)> = conn
        .prepare_cached(
            "SELECT app_id, external_id, lifecycle_version FROM installations WHERE id = ?1",
        )?
        .query_row([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    row.map(|(app, external, version)| {
        Ok(InstallTarget {
            app: GithubAppId::from_bytes(app).map_err(|_| Error::Corrupt("github_apps.id"))?,
            external: external
                .parse()
                .map_err(|_| Error::Corrupt("installation id"))?,
            expected: u64::try_from(version).map_err(|_| Error::Corrupt("lifecycle version"))?,
        })
    })
    .transpose()
}

/// Records what GitHub said of the installation and brings its repositories in step. `more` says that changes were left out,
/// so the next pass comes at once.
pub fn apply_installation(
    tx: &Transaction<'_>,
    work: &Refresh,
    snapshot: sources_forge::Snapshot<'_>,
    changes: &[forge_repos::Change],
    more: bool,
    now: UnixMillis,
) -> Result<()> {
    sources_forge::refresh(tx, snapshot, now)?;
    forge_repos::apply(tx, &work.id, changes, now)?;
    if more {
        after(tx, work, 0, now, 0)
    } else {
        settled(tx, work, now, false)
    }
}

pub fn installation_gone(tx: &Transaction<'_>, work: &Refresh, now: UnixMillis) -> Result<()> {
    let id = InstallationId::from_bytes(work.id).map_err(|_| Error::Corrupt("installation"))?;
    sources_forge::remove(tx, id)?;
    forge_repos::lose_where(tx, id.as_bytes(), None, now)?;
    finished(tx, work)
}

pub fn finished(tx: &Transaction<'_>, work: &Refresh) -> Result<()> {
    tx.prepare_cached("DELETE FROM github_refresh WHERE id=?1 AND seq=?2")?
        .execute(params![work.id, work.seq])?;
    Ok(())
}
