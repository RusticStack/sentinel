//! Receipt, revocation and rerequest commit together; network refreshes never run on the writer.
use crate::{Error, Result, checks, intake, runs, sources_forge};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{InstallationId, JobState, RepoId, RunId, TenantId, UnixMillis};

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
    Repository {
        installation: u64,
        repository: u64,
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

pub fn accept(
    tx: &Transaction<'_>,
    delivery: &str,
    digest: &[u8; 32],
    event: &Event,
    now: UnixMillis,
) -> Result<(String, bool)> {
    if !sentinel_protocol::intake::valid_delivery_id(delivery) {
        return Err(Error::InvalidInput("delivery"));
    }
    let old: Option<(Vec<u8>, String)> = tx
        .query_row(
            "SELECT digest,outcome FROM github_events WHERE delivery=?1",
            [delivery],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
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
        .query_row(
            "SELECT id FROM installations WHERE provider='github' AND external_id=?1",
            [installation.to_string()],
            |r| r.get(0),
        )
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
                installation,
                *repository,
                head,
                check.as_ref(),
                *suite,
                now,
            )?,
            Event::Installation { disable, .. } => {
                sources_forge::remove(tx, id)?;
                schedule(tx, id.as_bytes(), 0, now)?;
                if *disable {
                    "installation_disabled"
                } else {
                    "refresh_pending"
                }
                .into()
            }
            Event::Repositories { removed, .. } => {
                for repo in removed {
                    let repo =
                        i64::try_from(*repo).map_err(|_| Error::InvalidInput("repository"))?;
                    tx.execute("UPDATE source_bindings SET revoked=1,credential=x'',version=version+1 WHERE installation_id=?1 AND forge_repo_id=?2 AND revoked=0",params![id.as_bytes(),repo])?;
                }
                tx.execute(
                    "UPDATE installations SET lifecycle_version=lifecycle_version+1 WHERE id=?1",
                    [id.as_bytes()],
                )?;
                schedule(tx, id.as_bytes(), 0, now)?;
                seed_repos(tx, id, now)?;
                "repository_access_changed".into()
            }
            Event::Repository { repository, .. } => {
                let repository =
                    i64::try_from(*repository).map_err(|_| Error::InvalidInput("repository"))?;
                tx.execute("UPDATE source_bindings SET revoked=1,credential=x'',version=version+1 WHERE installation_id=?1 AND forge_repo_id=?2 AND revoked=0",params![id.as_bytes(),repository])?;
                "repository_rebind_required".into()
            }
            Event::Publicized { repository, .. } => publicized(tx, id, *repository)?,
            Event::Members { user, removed, .. } => members(tx, id, *user, *removed, now)?,
        }
    } else {
        "unbound_installation".into()
    };
    tx.execute(
        "INSERT INTO github_events(delivery,digest,outcome,created_ms) VALUES(?1,?2,?3,?4)",
        params![delivery, digest, outcome, now.0],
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
        .query_row(
            "SELECT i.tenant_id FROM installations i JOIN tenants t ON t.id = i.tenant_id
             WHERE i.id = ?1 AND i.account_personal = 0 AND t.membership_source = 1",
            [installation.as_bytes()],
            |r| r.get(0),
        )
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
    Ok(tx.execute(
        "DELETE FROM github_events WHERE delivery IN (
            SELECT delivery FROM github_events WHERE created_ms <= ?1
            ORDER BY created_ms LIMIT ?2)",
        params![before, limit],
    )?)
}

/// The runs a rerequested check or suite may rerun: one repository's publications for a head, on
/// `check_publications_head`.
pub const RERUN_CANDIDATES_SQL: &str = "SELECT DISTINCT run_id FROM check_publications
     WHERE repo_id = ?1 AND head_sha = ?2 AND run_id IS NOT NULL
       AND ((?3 IS NOT NULL AND check_run_id = ?3
             AND (external_id = ?4 OR (create_seq IS NOT NULL AND ?4 = external_id || ':' || create_seq)))
            OR (?3 IS NULL AND (check_suite_id = ?5 OR check_suite_id IS NULL)))
     LIMIT 65";

/// Whether a newer run of the same repository, trigger, ref and pull request exists. The tenant bound lets
/// the repository's `provenance_by_repo` range serve the join instead of a scan of every run.
pub const RERUN_STALE_SQL: &str = "SELECT EXISTS(SELECT 1 FROM run_provenance p
     JOIN run_provenance newer ON newer.tenant_id = p.tenant_id AND newer.repo_id = p.repo_id
       AND newer.trigger = p.trigger AND newer.ref_name IS p.ref_name AND newer.pr_number IS p.pr_number
       AND newer.created_ms > p.created_ms
     WHERE p.run_id = ?1)";

fn rerequest(
    tx: &Transaction<'_>,
    installation: u64,
    repository: u64,
    head: &str,
    check: Option<&(i64, String)>,
    suite: i64,
    now: UnixMillis,
) -> Result<String> {
    let repository = i64::try_from(repository).map_err(|_| Error::InvalidInput("repository"))?;
    let (tenant, repo) = match intake::github_target(tx, &installation.to_string(), repository) {
        Ok(target) => target,
        Err(Error::NotFound) => return Ok("unbound_repository".into()),
        Err(e) => return Err(e),
    };
    match sources_forge::grant(tx, tenant, repo) {
        Ok(_) => {}
        Err(Error::NotFound) => return Ok("access_removed".into()),
        Err(e) => return Err(e),
    }
    let mut stmt = tx.prepare_cached(RERUN_CANDIDATES_SQL)?;
    let ids = stmt
        .query_map(
            params![
                repo.as_bytes(),
                head,
                check.map(|c| c.0),
                check.map(|c| c.1.as_str()),
                suite
            ],
            |r| r.get::<_, [u8; 16]>(0),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if ids.len() > 64 {
        return Ok("rerequest_limit".into());
    }
    if ids.is_empty() {
        return Ok("unknown_check".into());
    }
    let mut reran = false;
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
        let run_cancel: bool = tx.query_row(
            "SELECT cancel_requested FROM runs WHERE id=?1 AND tenant_id=?2",
            params![run.as_bytes(), tenant.as_bytes()],
            |row| row.get(0),
        )?;
        // Queued on the steady clock that queue timeouts are judged against, not `now`.
        let queued = UnixMillis::steady();
        runs::begin_again(tx, tenant, run, queued)?;
        for ((job, row), compiled) in jobs.iter().zip(&spec.pipeline.jobs) {
            let ready = compiled.needs.is_empty() && compiled.spec.condition.is_none();
            let state = if ready {
                JobState::Queued
            } else {
                JobState::Blocked
            };
            runs::reset_terminal_job(tx, tenant, *job, row, state, queued, true)?;
        }
        let cleared = tx.execute(
            "UPDATE runs SET cancel_requested=0
             WHERE id=?1 AND tenant_id=?2 AND cancel_requested=?3",
            params![run.as_bytes(), tenant.as_bytes(), run_cancel],
        )?;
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

pub fn schedule(tx: &Transaction<'_>, id: &[u8; 16], kind: i64, now: UnixMillis) -> Result<()> {
    tx.execute("INSERT INTO github_refresh(id,kind,next_ms) VALUES(?1,?2,?3) ON CONFLICT(id) DO UPDATE SET seq=seq+1,next_ms=excluded.next_ms,attempts=0",params![id,kind,now.0])?;
    Ok(())
}
pub fn seed(tx: &Transaction<'_>, now: UnixMillis) -> Result<()> {
    tx.execute("INSERT OR IGNORE INTO github_refresh(id,kind,next_ms) SELECT id,0,?1 FROM installations WHERE provider='github'",[now.0])?;
    tx.execute("INSERT OR IGNORE INTO github_refresh(id,kind,next_ms) SELECT repo_id,1,?1 FROM source_bindings WHERE installation_id IS NOT NULL AND revoked=0",[now.0])?;
    Ok(())
}
fn seed_repos(tx: &Transaction<'_>, id: InstallationId, now: UnixMillis) -> Result<()> {
    tx.execute("INSERT INTO github_refresh(id,kind,next_ms) SELECT repo_id,1,?2 FROM source_bindings WHERE installation_id=?1 AND revoked=0 ON CONFLICT(id) DO UPDATE SET seq=seq+1,next_ms=excluded.next_ms,attempts=0",params![id.as_bytes(),now.0])?;
    Ok(())
}
#[derive(Clone, Copy, Debug)]
pub struct Refresh {
    pub id: [u8; 16],
    pub kind: i64,
    pub seq: i64,
    pub attempts: u32,
}
pub fn due(conn: &Connection, now: UnixMillis) -> Result<Option<Refresh>> {
    Ok(conn.query_row("SELECT id,kind,seq,attempts FROM github_refresh WHERE next_ms<=?1 ORDER BY next_ms,id LIMIT 1",[now.0],|r|Ok(Refresh{id:r.get(0)?,kind:r.get(1)?,seq:r.get(2)?,attempts:r.get(3)?})).optional()?)
}
/// The earliest `next_ms` of any refresh row, or `None` when nothing is queued.
pub fn next_due_ms(conn: &Connection) -> Result<Option<i64>> {
    Ok(conn
        .prepare_cached("SELECT MIN(next_ms) FROM github_refresh")?
        .query_row([], |r| r.get(0))?)
}
pub const QUARANTINE_AFTER: u32 = 12;
const QUARANTINE_MS: i64 = 60 * 60 * 1000;

/// Every outcome moves `next_ms` forward, so a poison row cannot spin the lane.
pub fn settled(tx: &Transaction<'_>, work: &Refresh, now: UnixMillis, retry: bool) -> Result<()> {
    let attempts = if retry {
        work.attempts.saturating_add(1)
    } else {
        0
    };
    let delay = if !retry {
        300_000
    } else if attempts >= QUARANTINE_AFTER {
        QUARANTINE_MS
    } else {
        checks::backoff_ms(attempts)
    };
    tx.execute(
        "UPDATE github_refresh SET attempts=?3,next_ms=?4 WHERE id=?1 AND seq=?2",
        params![work.id, work.seq, attempts, now.0.saturating_add(delay)],
    )?;
    Ok(())
}

pub struct InstallTarget {
    pub external: u64,
    pub expected: u64,
}

pub fn install_target(conn: &Connection, id: &[u8; 16]) -> Result<Option<InstallTarget>> {
    let row:Option<(String,i64)>=conn.query_row("SELECT external_id,lifecycle_version FROM installations WHERE id=?1 AND provider='github'",[id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    row.map(|(external, version)| {
        Ok(InstallTarget {
            external: external
                .parse()
                .map_err(|_| Error::Corrupt("installation id"))?,
            expected: u64::try_from(version).map_err(|_| Error::Corrupt("lifecycle version"))?,
        })
    })
    .transpose()
}

pub struct RepoTarget {
    pub repo: RepoId,
    pub forge_repo: u64,
    pub remote: String,
    pub installation: [u8; 16],
    pub installation_external: u64,
    pub account: u64,
    pub version: i64,
}

pub fn repo_target(conn: &Connection, id: &[u8; 16]) -> Result<Option<RepoTarget>> {
    type Row = ([u8; 16], i64, Vec<u8>, [u8; 16], String, i64, i64);
    let row:Option<Row>=conn.query_row("SELECT b.repo_id,b.forge_repo_id,b.binding,i.id,i.external_id,i.account_id,b.version FROM source_bindings b JOIN installations i ON i.id=b.installation_id WHERE b.repo_id=?1 AND b.revoked=0",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).optional()?;
    row.map(
        |(repo, forge, binding, installation, external, account, version)| {
            let binding: sentinel_protocol::source::Binding =
                serde_json::from_slice(&binding).map_err(|_| Error::Corrupt("source binding"))?;
            Ok(RepoTarget {
                repo: RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?,
                forge_repo: u64::try_from(forge).map_err(|_| Error::Corrupt("forge repo"))?,
                remote: binding.remote,
                installation,
                installation_external: external
                    .parse()
                    .map_err(|_| Error::Corrupt("installation id"))?,
                account: u64::try_from(account).map_err(|_| Error::Corrupt("account"))?,
                version,
            })
        },
    )
    .transpose()
}

pub fn bound_repositories(
    conn: &Connection,
    installation: &[u8; 16],
) -> Result<Vec<(RepoId, u64, String, i64)>> {
    let mut stmt=conn.prepare_cached("SELECT repo_id,forge_repo_id,binding,version FROM source_bindings WHERE installation_id=?1 AND revoked=0")?;
    let rows = stmt.query_map([installation], |r| {
        Ok((
            r.get::<_, [u8; 16]>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, Vec<u8>>(2)?,
            r.get::<_, i64>(3)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (repo, forge, binding, version) = row?;
        let binding: sentinel_protocol::source::Binding =
            serde_json::from_slice(&binding).map_err(|_| Error::Corrupt("source binding"))?;
        out.push((
            RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?,
            u64::try_from(forge).map_err(|_| Error::Corrupt("forge repo"))?,
            binding.remote,
            version,
        ));
    }
    Ok(out)
}

fn revoke_binding(tx: &Transaction<'_>, repo: RepoId, version: i64) -> Result<()> {
    tx.execute("UPDATE source_bindings SET revoked=1,credential=x'',version=version+1 WHERE repo_id=?1 AND version=?2 AND revoked=0",params![repo.as_bytes(),version])?;
    Ok(())
}

pub fn apply_installation(
    tx: &Transaction<'_>,
    work: &Refresh,
    snapshot: sources_forge::Snapshot<'_>,
    revoked: &[(RepoId, i64)],
    now: UnixMillis,
) -> Result<()> {
    sources_forge::refresh(tx, snapshot, now)?;
    for (repo, version) in revoked {
        revoke_binding(tx, *repo, *version)?;
    }
    settled(tx, work, now, false)
}

pub fn installation_gone(tx: &Transaction<'_>, work: &Refresh, id: &[u8; 16]) -> Result<()> {
    let id = InstallationId::from_bytes(*id).map_err(|_| Error::Corrupt("installation"))?;
    sources_forge::remove(tx, id)?;
    tx.execute("UPDATE source_bindings SET revoked=1,credential=x'',version=version+1 WHERE installation_id=?1 AND revoked=0",[id.as_bytes()])?;
    finished(tx, work)
}

pub fn apply_repository(
    tx: &Transaction<'_>,
    work: &Refresh,
    repo: RepoId,
    version: i64,
    revoke: bool,
    now: UnixMillis,
) -> Result<()> {
    if revoke {
        revoke_binding(tx, repo, version)?;
    }
    settled(tx, work, now, false)
}

pub fn finished(tx: &Transaction<'_>, work: &Refresh) -> Result<()> {
    tx.execute(
        "DELETE FROM github_refresh WHERE id=?1 AND seq=?2",
        params![work.id, work.seq],
    )?;
    Ok(())
}
