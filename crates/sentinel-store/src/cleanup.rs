//! Logs and artifacts that somebody has deleted before their time was over.
//!
//! A request is written down with its date and nothing else: what it takes is looked for when it is carried out, by the
//! storage pass, a batch at a time. It never takes anything of a run that has not ended or that ended after the date, a
//! pinned artifact, or a log of a run that has one. By its end and not only by the age of what it left: a run that was
//! started again, or was still going when the preview counted, was not in what somebody agreed to. Each batch is judged again in the transaction that deletes it, so a run that was started again or an
//! artifact pinned meanwhile keeps what it has.

use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use sentinel_core::{AttemptId, CleanupId, JobId, RepoId, RunId, TenantId, UnixMillis, UserId};
use sentinel_protocol::step_summary;

use crate::{
    Error, Result, artifacts,
    auth::Authority,
    local_auth::{self, Event},
    objects::{Doomed, Objects},
    retention::Expiring,
    skipped,
};

/// How long a request can still be called off before anything is deleted.
pub const DELAY_MS: i64 = 10 * 60_000;
/// What is younger stays, whatever is asked for.
pub const MIN_AGE_MS: i64 = 24 * 3_600_000;
/// Requests of one organization that wait or run.
const MAX_OPEN: i64 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Logs = 1,
    Artifacts = 2,
}

impl Kind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Kind::Logs => "logs",
            Kind::Artifacts => "artifacts",
        }
    }

    pub fn parse(text: &str) -> Option<Kind> {
        [Kind::Logs, Kind::Artifacts]
            .into_iter()
            .find(|kind| kind.as_str() == text)
    }

    pub(crate) fn from_code(code: i64) -> Result<Kind> {
        [Kind::Logs, Kind::Artifacts]
            .into_iter()
            .find(|kind| *kind as i64 == code)
            .ok_or(Error::Corrupt("storage_cleanups.kind"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant: TenantId,
    /// Every repository of the organization when there is none.
    pub repo: Option<RepoId>,
    pub kind: Kind,
    pub before: UnixMillis,
}

impl Scope {
    fn repo_bytes(&self) -> Option<&[u8]> {
        self.repo.as_ref().map(|repo| repo.as_bytes().as_slice())
    }
}

const PINNED_RUN: &str =
    "EXISTS(SELECT 1 FROM artifacts p WHERE p.tenant_id = r.tenant_id AND p.run_id = r.id
        AND p.pinned_ms IS NOT NULL)";

/// Whether the run `r` had ended, for the last time, before the date. One without an end never had a job that did anything.
macro_rules! ended_before {
    ($date:literal) => {
        concat!(
            "r.state >= 16 AND COALESCE(r.finished_ms, r.created_ms) < ",
            $date
        )
    };
}

/// Every statement here that reads what grows with the use, for the test that none walks a whole table.
pub fn statements() -> [(&'static str, String); 6] {
    [
        ("preview_logs", preview_sql(Kind::Logs, true)),
        ("preview_artifacts", preview_sql(Kind::Artifacts, true)),
        ("aged_logs", preview_sql(Kind::Logs, false)),
        ("aged_artifacts", preview_sql(Kind::Artifacts, false)),
        ("due_logs", LOGS.to_owned()),
        ("due_artifacts", ARTIFACTS.to_owned()),
    ]
}

/// A log's own row says whose it is, which spares those of other repositories the way to their run. NULL is asked there.
///
/// `ended` leaves out what belongs to a run that had not ended by the date.
fn preview_sql(kind: Kind, ended: bool) -> String {
    let ended = if ended { ended_before!("?2") } else { "1" };
    match kind {
        Kind::Logs => format!(
            "SELECT r.repo_id, o.name, {PINNED_RUN} AS stays, COUNT(*), SUM(a.log_bytes), COUNT(DISTINCT r.id),
                MIN(a.released_ms), MAX(a.released_ms)
             FROM attempts a INDEXED BY attempts_log_reapply
             JOIN jobs j ON j.id = a.job_id JOIN runs r ON r.id = j.run_id JOIN repos o ON o.id = r.repo_id
             WHERE a.tenant_id = ?1 AND a.log_expires_ms IS NOT NULL AND a.log_expired_ms IS NULL
               AND a.log_bytes > 0 AND a.released_ms < ?2 AND {}
               AND (?3 IS NULL OR r.repo_id = ?3) AND (?3 IS NULL OR a.repo_id IS NULL OR a.repo_id = ?3)
             GROUP BY 1, 3",
            ended
        ),
        Kind::Artifacts => format!(
            "SELECT r.repo_id, o.name, a.pinned_ms IS NOT NULL AS stays, COUNT(*), SUM(a.bytes),
                COUNT(DISTINCT r.id), MIN(a.created_ms), MAX(a.created_ms)
             FROM artifacts a INDEXED BY artifacts_reapply
             JOIN runs r ON r.id = a.run_id JOIN repos o ON o.id = r.repo_id
             WHERE a.tenant_id = ?1 AND a.state_code = 0 AND a.created_ms < ?2 AND {}
               AND a.name != '{}' AND (?3 IS NULL OR r.repo_id = ?3)
             GROUP BY 1, 3",
            ended,
            step_summary::ARTIFACT
        ),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Preview {
    pub items: u64,
    /// Of artifacts the most that can come free: what two of them share goes with the last one.
    pub bytes: u64,
    pub runs: u64,
    pub oldest: Option<UnixMillis>,
    pub newest: Option<UnixMillis>,
    /// Old enough, but pinned, or a log of a run with something pinned.
    pub pinned: u64,
    /// By repository, the most first.
    pub repos: Vec<(String, u64, u64)>,
}

/// What a request would delete now. It walks what the organization has stored of that kind.
pub fn preview(conn: &Connection, scope: &Scope) -> Result<Preview> {
    counted(conn, scope, true)
}

/// What a retention that reaches back to the date would delete: it goes by the age of each log and artifact, also of a run
/// that goes on or was run again.
pub(crate) fn preview_by_age(conn: &Connection, scope: &Scope) -> Result<Preview> {
    counted(conn, scope, false)
}

fn counted(conn: &Connection, scope: &Scope, ended: bool) -> Result<Preview> {
    type Group = (String, bool, u64, u64, u64, i64, i64);
    let mut stmt = conn.prepare_cached(&preview_sql(scope.kind, ended))?;
    let count = |r: &Row<'_>, at| r.get::<_, i64>(at).map(|n| n.max(0) as u64);
    let groups = stmt
        .query_map(
            params![
                scope.tenant.as_bytes().as_slice(),
                scope.before.0,
                scope.repo_bytes()
            ],
            |r| {
                Ok((
                    r.get(1)?,
                    r.get(2)?,
                    count(r, 3)?,
                    count(r, 4)?,
                    count(r, 5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )?
        .collect::<std::result::Result<Vec<Group>, _>>()?;
    let mut out = Preview::default();
    for (name, stays, items, bytes, runs, oldest, newest) in groups {
        if stays {
            out.pinned += items;
            continue;
        }
        out.items += items;
        out.bytes += bytes;
        out.runs += runs;
        out.oldest = Some(
            out.oldest
                .map_or(UnixMillis(oldest), |at| at.min(UnixMillis(oldest))),
        );
        out.newest = out.newest.max(Some(UnixMillis(newest)));
        out.repos.push((name, items, bytes));
    }
    out.repos
        .sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    Ok(out)
}

/// Who asks: a member with their account, the platform's authority with or without one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asker {
    pub user: Option<UserId>,
    pub platform: bool,
}

/// Writes a request down. The caller has judged who may ask for this organization; that the proof is fresh is judged here.
pub fn request(
    tx: &Transaction<'_>,
    authority: &Authority,
    asker: Asker,
    scope: &Scope,
    now: UnixMillis,
) -> Result<CleanupId> {
    authority.require_fresh(tx)?;
    if scope.before.0 > now.0 - MIN_AGE_MS {
        return Err(Error::InvalidInput(
            "before_ms: what is younger than a day stays",
        ));
    }
    let open: i64 = tx
        .prepare_cached("SELECT COUNT(*) FROM storage_cleanups WHERE state = 0 AND tenant_id = ?1")?
        .query_row([scope.tenant.as_bytes().as_slice()], |r| r.get(0))?;
    if open >= MAX_OPEN {
        return Err(Error::Conflict);
    }
    let id = CleanupId::new();
    tx.prepare_cached(
        "INSERT INTO storage_cleanups(id, tenant_id, repo_id, kind, before_ms, user_id, platform, created_ms, starts_ms)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6,
            ?7 OR NOT EXISTS(SELECT 1 FROM memberships WHERE tenant_id = ?2 AND user_id = ?6 AND role = 3), ?8, ?9)",
    )?
    .execute(params![
        id.as_bytes().as_slice(),
        scope.tenant.as_bytes().as_slice(),
        scope.repo_bytes(),
        scope.kind as u8,
        scope.before.0,
        asker.user.as_ref().map(|user| user.as_bytes().as_slice()),
        asker.platform,
        now.0,
        now.0 + DELAY_MS,
    ])?;
    let repo: Option<String> = scope
        .repo
        .map(|repo| {
            tx.prepare_cached("SELECT name FROM repos WHERE id = ?1")?
                .query_row([repo.as_bytes().as_slice()], |r| r.get(0))
        })
        .transpose()?;
    let what = format!(
        "{} before {}{}",
        scope.kind.as_str(),
        crate::backup::backup_id(scope.before),
        repo.map_or_else(String::new, |name| format!(" of {name}"))
    );
    tell(tx, Event::StorageCleanup, asker, scope.tenant, &what)?;
    Ok(id)
}

fn tell(
    tx: &Transaction<'_>,
    event: Event,
    asker: Asker,
    tenant: TenantId,
    detail: &str,
) -> Result<()> {
    local_auth::audit_about(
        tx,
        event,
        asker.user,
        local_auth::About::Tenant(tenant),
        asker.user.is_none(),
        Some(detail),
    )
}

/// Ends a request that waits or runs. What it has deleted by then is gone. Only the platform calls off what the platform asked for.
pub fn call_off(
    tx: &Transaction<'_>,
    asker: Asker,
    tenant: TenantId,
    id: CleanupId,
    now: UnixMillis,
) -> Result<()> {
    let (state, platform): (i64, bool) = tx
        .prepare_cached(
            "SELECT state, platform FROM storage_cleanups WHERE id = ?1 AND tenant_id = ?2",
        )?
        .query_row(
            params![id.as_bytes().as_slice(), tenant.as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    if platform && !asker.platform {
        return Err(Error::Forbidden);
    }
    if state != 0 {
        return Err(Error::Conflict);
    }
    tx.prepare_cached("UPDATE storage_cleanups SET state = 2, ended_ms = ?2 WHERE id = ?1")?
        .execute(params![id.as_bytes().as_slice(), now.0])?;
    tell(
        tx,
        Event::StorageCleanupCalledOff,
        asker,
        tenant,
        &id.to_string(),
    )
}

/// Who had something deleted, as members of the organization are told: never the name of somebody who is not one of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct By {
    pub name: Option<String>,
    pub platform: bool,
}

const BY: &str = "LEFT JOIN memberships m ON m.tenant_id = c.tenant_id AND m.user_id = c.user_id
         LEFT JOIN users u ON u.id = m.user_id";

pub(crate) fn by(conn: &Connection, id: &[u8]) -> Result<Option<By>> {
    Ok(conn
        .prepare_cached(&format!(
            "SELECT u.display_name, c.platform FROM storage_cleanups c {BY} WHERE c.id = ?1"
        ))?
        .query_row([id], |r| {
            Ok(By {
                name: r.get(0)?,
                platform: r.get(1)?,
            })
        })
        .optional()?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Until `starts` nothing is deleted.
    Open,
    Done,
    CalledOff,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cleanup {
    pub id: CleanupId,
    pub repo: Option<String>,
    pub kind: Kind,
    pub before: UnixMillis,
    pub by: By,
    pub created: UnixMillis,
    pub starts: UnixMillis,
    pub state: State,
    pub items: u64,
    pub bytes: u64,
    pub ended: Option<UnixMillis>,
}

/// The newest requests of an organization, the newest first.
pub fn recent(conn: &Connection, tenant: TenantId, limit: u32) -> Result<Vec<Cleanup>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT c.id, o.name, c.kind, c.before_ms, u.display_name, c.platform, c.created_ms, c.starts_ms, c.state,
            c.items, c.bytes, c.ended_ms
         FROM storage_cleanups c LEFT JOIN repos o ON o.id = c.repo_id {BY}
         WHERE c.tenant_id = ?1 ORDER BY c.created_ms DESC LIMIT ?2"
    ))?;
    let mut rows = stmt.query(params![tenant.as_bytes().as_slice(), limit])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        out.push(Cleanup {
            id: CleanupId::from_bytes(r.get(0)?).map_err(|_| Error::Corrupt("cleanup id"))?,
            repo: r.get(1)?,
            kind: Kind::from_code(r.get(2)?)?,
            before: UnixMillis(r.get(3)?),
            by: By {
                name: r.get(4)?,
                platform: r.get(5)?,
            },
            created: UnixMillis(r.get(6)?),
            starts: UnixMillis(r.get(7)?),
            state: match r.get::<_, i64>(8)? {
                0 => State::Open,
                1 => State::Done,
                _ => State::CalledOff,
            },
            items: r.get::<_, i64>(9)?.max(0) as u64,
            bytes: r.get::<_, i64>(10)?.max(0) as u64,
            ended: r.get::<_, Option<i64>>(11)?.map(UnixMillis),
        });
    }
    Ok(out)
}

/// The requests to work on now: the oldest of every organization, then the second of each, so that none waits for all that
/// another asked for.
pub fn due(conn: &Connection, now: UnixMillis, limit: u32) -> Result<Vec<(CleanupId, Scope)>> {
    type Found = ([u8; 16], [u8; 16], Option<[u8; 16]>, i64, i64);
    let mut stmt = conn.prepare_cached(
        "SELECT id, tenant_id, repo_id, kind, before_ms FROM (
            SELECT *, ROW_NUMBER() OVER(PARTITION BY tenant_id ORDER BY starts_ms, id) AS turn
            FROM storage_cleanups INDEXED BY storage_cleanups_open WHERE state = 0 AND starts_ms <= ?1)
         ORDER BY turn, starts_ms LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![now.0, limit], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
    })?;
    let read = |(id, tenant, repo, kind, before): Found| {
        Ok((
            CleanupId::from_bytes(id).map_err(|_| Error::Corrupt("cleanup id"))?,
            Scope {
                tenant: TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?,
                repo: repo
                    .map(|repo| RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id")))
                    .transpose()?,
                kind: Kind::from_code(kind)?,
                before: UnixMillis(before),
            },
        ))
    };
    let mut out = Vec::new();
    for row in rows {
        let row: Found = row?;
        match read(row) {
            Ok(one) => out.push(one),
            Err(Error::Corrupt(_)) => skipped::note_blob("storage_cleanups", &row.0),
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

const LOGS: &str = concat!(
    "SELECT a.id, r.id, j.id, a.log_bytes
         FROM attempts a INDEXED BY attempts_log_reapply
         JOIN jobs j ON j.id = a.job_id JOIN runs r ON r.id = j.run_id
         WHERE a.tenant_id = ?1 AND a.id > ?2 AND a.log_expires_ms IS NOT NULL AND a.log_expired_ms IS NULL
           AND a.log_bytes > 0 AND a.released_ms < ?3 AND ",
    ended_before!("?3"),
    " AND (?4 IS NULL OR r.repo_id = ?4)
           AND (?4 IS NULL OR a.repo_id IS NULL OR a.repo_id = ?4)
           AND NOT EXISTS(SELECT 1 FROM artifacts p WHERE p.tenant_id = r.tenant_id AND p.run_id = r.id
             AND p.pinned_ms IS NOT NULL)
         ORDER BY a.id LIMIT ?5"
);
const ARTIFACTS: &str = concat!(
    "SELECT a.id, a.bytes
         FROM artifacts a INDEXED BY artifacts_reapply JOIN runs r ON r.id = a.run_id
         WHERE a.tenant_id = ?1 AND a.id > ?2 AND a.state_code = 0 AND a.pinned_ms IS NULL AND a.created_ms < ?3
           AND ",
    ended_before!("?3"),
    " AND (?4 IS NULL OR r.repo_id = ?4) AND a.name != ?6
         ORDER BY a.id LIMIT ?5"
);

/// What one batch is to delete, read before the transaction that does it.
pub struct Batch {
    logs: Vec<(Expiring, u64)>,
    artifacts: Vec<([u8; 16], u64)>,
    /// Where the next one begins.
    pub after: [u8; 16],
    /// Nothing is left behind it.
    pub last: bool,
}

pub fn batch(conn: &Connection, scope: &Scope, after: [u8; 16], limit: u32) -> Result<Batch> {
    let tenant = scope.tenant.as_bytes().as_slice();
    let mut out = Batch {
        logs: Vec::new(),
        artifacts: Vec::new(),
        after,
        last: false,
    };
    let mut read = 0;
    match scope.kind {
        Kind::Logs => {
            let mut stmt = conn.prepare_cached(LOGS)?;
            let mut rows = stmt.query(params![
                tenant,
                after.as_slice(),
                scope.before.0,
                scope.repo_bytes(),
                limit
            ])?;
            while let Some(r) = rows.next()? {
                read += 1;
                out.after = r.get(0)?;
                let ids = (
                    AttemptId::from_bytes(out.after),
                    RunId::from_bytes(r.get(1)?),
                    JobId::from_bytes(r.get(2)?),
                );
                if let (Ok(attempt), Ok(run), Ok(job)) = ids {
                    let bytes = r.get::<_, i64>(3)?.max(0) as u64;
                    out.logs.push((Expiring { attempt, run, job }, bytes));
                } else {
                    skipped::note_blob("attempts", &out.after);
                }
            }
        }
        Kind::Artifacts => {
            let mut stmt = conn.prepare_cached(ARTIFACTS)?;
            let mut rows = stmt.query(params![
                tenant,
                after.as_slice(),
                scope.before.0,
                scope.repo_bytes(),
                limit,
                step_summary::ARTIFACT
            ])?;
            while let Some(r) = rows.next()? {
                read += 1;
                out.after = r.get(0)?;
                out.artifacts
                    .push((out.after, r.get::<_, i64>(1)?.max(0) as u64));
            }
        }
    }
    out.last = read < limit;
    Ok(out)
}

/// What a batch took away in the database. The files go after the commit.
#[derive(Default)]
pub struct Taken {
    pub logs: Vec<Expiring>,
    pub artifacts: u64,
    pub doomed: Vec<Doomed>,
    pub bytes: u64,
}

/// Deletes what of the batch may still go, and ends the request with the last one. None when it was called off.
pub fn take(
    tx: &Transaction<'_>,
    objects: &Objects,
    id: CleanupId,
    batch: &Batch,
    now: UnixMillis,
) -> Result<Option<Taken>> {
    let request = id.as_bytes().as_slice();
    let before: Option<i64> = tx
        .prepare_cached("SELECT before_ms FROM storage_cleanups WHERE id = ?1 AND state = 0")?
        .query_row([request], |r| r.get(0))
        .optional()?;
    let Some(before) = before else {
        return Ok(None);
    };
    let mut out = Taken::default();
    for (log, bytes) in &batch.logs {
        let gone = tx
            .prepare_cached(concat!(
                "UPDATE attempts SET log_expired_ms = ?2, log_bytes = 0, log_cleanup = ?3
                 WHERE id = ?1 AND log_expired_ms IS NULL AND released_ms < ?4
                   AND EXISTS(SELECT 1 FROM jobs j JOIN runs r ON r.id = j.run_id
                     WHERE j.id = attempts.job_id AND ",
                ended_before!("?4"),
                " AND NOT EXISTS(SELECT 1 FROM artifacts p WHERE p.tenant_id = r.tenant_id AND p.run_id = r.id
                         AND p.pinned_ms IS NOT NULL))",
            ))?
            .execute(params![log.attempt.as_bytes().as_slice(), now.0, request, before])?;
        if gone == 1 {
            out.logs.push(*log);
            out.bytes += bytes;
        }
    }
    for (artifact, bytes) in &batch.artifacts {
        let due = artifacts::due(
            tx,
            concat!(
                "id = ?1 AND pinned_ms IS NULL AND created_ms < ?2
             AND EXISTS(SELECT 1 FROM runs r WHERE r.id = artifacts.run_id AND ",
                ended_before!("?2"),
                ")"
            ),
            params![artifact.as_slice(), before],
        )?;
        if due.is_empty() {
            continue;
        }
        match artifacts::remove(tx, objects, due) {
            Ok(doomed) => {
                out.artifacts += 1;
                out.bytes += bytes;
                out.doomed.extend(doomed);
            }
            // It is refused before anything of it is written, and must not keep what is behind it from going.
            Err(Error::Corrupt(_)) => skipped::note_blob("artifacts", artifact),
            Err(e) => return Err(e),
        }
    }
    tx.prepare_cached(
        "UPDATE storage_cleanups SET items = items + ?2, bytes = bytes + ?3, state = ?4, ended_ms = ?5 WHERE id = ?1",
    )?
    .execute(params![
        request,
        (out.logs.len() as u64 + out.artifacts) as i64,
        out.bytes as i64,
        batch.last,
        batch.last.then_some(now.0)
    ])?;
    Ok(Some(out))
}
