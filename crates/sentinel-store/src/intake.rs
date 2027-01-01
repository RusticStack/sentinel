//! Acceptance commits before the sender is acknowledged. A delivery's tenant comes from its repository row,
//! never from the caller, and every caller authenticates before reaching this module.

mod accept;
mod dispatching;
mod hook_token;
mod merge_group;
mod pull_request;
mod retry;
mod settle;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{DeliveryId, GithubAppId, RepoId, TenantId, UnixMillis, UserId};

use crate::{Error, Result, sources};

pub(crate) use accept::accept_again;
pub use accept::{
    Accepted, Authentication, MAX_PENDING_PER_REPO, MergeTerms, NewDelivery, PrTerms, Said, accept,
    accept_merge_group, accept_with_terms, describe,
};
pub use dispatching::{Part, dispatch, dispatch_all, settle_dispatched};
pub use hook_token::{
    authenticate, hook_token_parse, hook_token_text, issue_token, revoke_token, token_issued,
};
pub use merge_group::{
    MergeDelivery, MergeGroupState, destroy_merge_group, merge_for, merge_group_state,
};
pub use pull_request::{PrDelivery, last_dispatched_pull, pr_for};
pub(crate) use retry::pause_ms;
pub use retry::{
    MAX_ATTEMPTS, MERGE_UNANSWERED, Retry, WAIT_MS, any_due, await_merge, backoff_ms, begin, defer,
    due, due_where, next_due, resolve_due, retry, wait,
};
pub use settle::{
    PIPELINES_REFUSED, Refusal, Resolution, describe_refusals, note, refuse_pipelines, settle,
    settle_refused, settle_runner, settle_with, validate,
};
#[cfg(test)]
pub(crate) use {pull_request::LAST_OF_PULL_SQL, retry::NEXT_DUE_SQL};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Pending,
    Ready,
    Ignored,
    Failed,
    Dispatched,
}

impl State {
    pub const fn code(self) -> i64 {
        match self {
            Self::Pending => 0,
            Self::Ready => 1,
            Self::Ignored => 2,
            Self::Failed => 3,
            Self::Dispatched => 4,
        }
    }

    const fn decode(code: i64) -> Option<Self> {
        Some(match code {
            0 => Self::Pending,
            1 => Self::Ready,
            2 => Self::Ignored,
            3 => Self::Failed,
            4 => Self::Dispatched,
            _ => return None,
        })
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Ignored => "ignored",
            Self::Failed => "failed",
            Self::Dispatched => "dispatched",
        }
    }

    pub const fn is_open(self) -> bool {
        matches!(self, Self::Pending | Self::Ready)
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "pending" => Self::Pending,
            "ready" => Self::Ready,
            "ignored" => Self::Ignored,
            "failed" => Self::Failed,
            "dispatched" => Self::Dispatched,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug)]
pub struct Delivery {
    pub id: DeliveryId,
    pub tenant: TenantId,
    pub repo: RepoId,
    pub provider: String,
    pub external_id: String,
    pub event: String,
    pub ref_name: Option<String>,
    pub old_sha: Option<String>,
    pub new_sha: Option<String>,
    pub state: State,
    pub reason: Option<String>,
    pub attempts: u32,
    pub received: UnixMillis,
    pub settled: Option<UnixMillis>,
    pub run: Option<sentinel_core::RunId>,
}

/// The slug of the GitHub App whose bot caused the event.
pub fn sender_app(conn: &Connection, delivery: DeliveryId) -> Result<Option<String>> {
    Ok(conn
        .prepare_cached("SELECT sender_app FROM webhook_deliveries WHERE id = ?1")?
        .query_row([delivery.as_bytes()], |r| r.get(0))
        .optional()?
        .flatten())
}

/// `app` is the App whose secret the webhook was verified with.
pub fn github_target(
    conn: &Connection,
    app: GithubAppId,
    installation_external_id: &str,
    forge_repo_id: i64,
) -> Result<(TenantId, RepoId)> {
    let row = conn
        .prepare_cached(
            "SELECT b.tenant_id, b.repo_id FROM source_bindings b
             JOIN installations i ON i.id = b.installation_id
                AND i.tenant_id = b.tenant_id AND i.app_id = ?3
                AND i.external_id = ?1 AND i.suspended = 0
             JOIN tenants t ON t.id = b.tenant_id AND t.active = 1
             WHERE b.forge_repo_id = ?2 AND b.revoked = 0",
        )?
        .query_row(
            params![installation_external_id, forge_repo_id, app.as_bytes()],
            |r| Ok((r.get::<_, [u8; 16]>(0)?, r.get::<_, [u8; 16]>(1)?)),
        )
        .optional()?;
    let Some((tenant, repo)) = row else {
        return Err(Error::NotFound);
    };
    Ok((
        TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?,
        RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?,
    ))
}

const COLUMNS: &str = "id, tenant_id, repo_id, provider, external_id, event, ref_name, old_sha, \
    new_sha, state, reason, attempts, received_ms, settled_ms, run_id";

type Fields = (
    [u8; 16],
    [u8; 16],
    [u8; 16],
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    i64,
    Option<String>,
    i64,
    i64,
    Option<i64>,
    Option<[u8; 16]>,
);

fn map_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Fields> {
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
    ))
}

fn decode(row: Fields) -> Result<Delivery> {
    let (
        id,
        tenant,
        repo,
        provider,
        external_id,
        event,
        ref_name,
        old_sha,
        new_sha,
        state,
        reason,
        attempts,
        received,
        settled,
        run,
    ) = row;
    Ok(Delivery {
        id: DeliveryId::from_bytes(id).map_err(|_| Error::Corrupt("delivery id"))?,
        tenant: TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?,
        repo: RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("repo_id"))?,
        provider,
        external_id,
        event,
        ref_name,
        old_sha,
        new_sha,
        state: State::decode(state).ok_or(Error::Corrupt("delivery state"))?,
        reason,
        attempts: u32::try_from(attempts).map_err(|_| Error::Corrupt("delivery attempts"))?,
        received: UnixMillis(received),
        settled: settled.map(UnixMillis),
        run: match run {
            Some(bytes) => Some(
                sentinel_core::RunId::from_bytes(bytes).map_err(|_| Error::Corrupt("run_id"))?,
            ),
            None => None,
        },
    })
}

pub fn get(conn: &Connection, id: DeliveryId) -> Result<Delivery> {
    let row = conn
        .prepare_cached(&format!(
            "SELECT {COLUMNS} FROM webhook_deliveries WHERE id = ?1"
        ))?
        .query_row([id.as_bytes()], map_row)
        .optional()?
        .ok_or(Error::NotFound)?;
    decode(row)
}

pub fn list(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    state: Option<State>,
    limit: u16,
) -> Result<Vec<Delivery>> {
    if !(1..=100).contains(&limit) {
        return Err(Error::InvalidInput("page size"));
    }
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {COLUMNS} FROM webhook_deliveries
         WHERE tenant_id = ?1 AND repo_id = ?2 AND (?3 IS NULL OR state = ?3)
         ORDER BY received_ms DESC, id LIMIT ?4"
    ))?;
    let rows = stmt.query_map(
        params![
            tenant.as_bytes(),
            repo.as_bytes(),
            state.map(State::code),
            limit
        ],
        map_row,
    )?;
    rows.map(|row| decode(row?)).collect()
}

pub fn last_dispatched(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    ref_name: &str,
) -> Result<Option<Delivery>> {
    let row = conn
        .prepare_cached(&format!(
            "SELECT {COLUMNS} FROM webhook_deliveries
             WHERE tenant_id = ?1 AND repo_id = ?2 AND ref_name = ?3 AND state = 4
             AND event != 'pull_request'
             ORDER BY settled_ms DESC, id DESC LIMIT 1"
        ))?
        .query_row(
            params![tenant.as_bytes(), repo.as_bytes(), ref_name],
            map_row,
        )
        .optional()?;
    row.map(decode).transpose()
}

pub(crate) const STARTED_BY_HAND_SQL: &str = "SELECT 1 FROM run_provenance
     WHERE tenant_id = (SELECT tenant_id FROM repos WHERE id = ?1) AND repo_id = ?1 AND ref_name = ?2
       AND created_ms BETWEEN ?4 AND ?5 AND pipeline_sha = ?3 AND trigger = 'manual'
       AND pipeline_path IS NOT NULL LIMIT 1";

/// Whether somebody started this commit of the ref by hand in that time, with the pipeline file it has.
pub fn started_by_hand(
    conn: &Connection,
    repo: RepoId,
    (ref_name, commit): (&str, &str),
    (from, to): (UnixMillis, UnixMillis),
) -> Result<bool> {
    Ok(conn.prepare_cached(STARTED_BY_HAND_SQL)?.exists(params![
        repo.as_bytes(),
        ref_name,
        commit,
        from.0,
        to.0
    ])?)
}

/// A delivery as a person reads it.
#[derive(Clone, Debug)]
pub struct Record {
    pub delivery: Delivery,
    /// The commit's subject line, or the pull request's title.
    pub subject: Option<String>,
    /// Why it, or a pipeline it matched, did not run, or what it waits for.
    pub detail: Option<String>,
    /// When an open one is looked at again.
    pub next_attempt: Option<UnixMillis>,
}

pub fn records_sql() -> String {
    format!(
        "SELECT {COLUMNS}, subject, detail, CASE WHEN state IN (0, 1) THEN next_attempt_ms END
         FROM webhook_deliveries
         WHERE tenant_id = ?1 AND repo_id = ?2 ORDER BY received_ms DESC, id DESC LIMIT ?3"
    )
}

/// The repository's newest deliveries. The caller has authorized the repository.
pub fn records(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    limit: u16,
) -> Result<Vec<Record>> {
    let mut stmt = conn.prepare_cached(&records_sql())?;
    let mut rows = stmt.query(params![tenant.as_bytes(), repo.as_bytes(), limit])?;
    let mut records = Vec::new();
    while let Some(row) = rows.next()? {
        records.push(Record {
            delivery: decode(map_row(row)?)?,
            subject: row.get(15)?,
            detail: row.get(16)?,
            next_attempt: row.get::<_, Option<i64>>(17)?.map(UnixMillis),
        });
    }
    Ok(records)
}

/// Whether the controller saw the change itself, so that nobody has said who made it.
pub fn observed(conn: &Connection, id: DeliveryId) -> Result<bool> {
    Ok(conn
        .prepare_cached("SELECT authentication = 0 FROM webhook_deliveries WHERE id = ?1")?
        .query_row([id.as_bytes()], |r| r.get(0))
        .optional()?
        .unwrap_or(false))
}

pub fn purge_settled(tx: &Transaction<'_>, before: UnixMillis, limit: u32) -> Result<usize> {
    tx.prepare_cached(
        "DELETE FROM check_pulls WHERE closed = 1 AND (repo_id, number, event) IN (
            SELECT repo_id, number, event FROM check_pulls WHERE closed = 1 AND at_ms <= ?1 LIMIT ?2)",
    )?
    .execute(params![before.0, limit])?;
    Ok(tx
        .prepare_cached(
            "DELETE FROM webhook_deliveries WHERE id IN (
            SELECT id FROM webhook_deliveries
             WHERE state NOT IN (0, 1) AND run_id IS NULL AND settled_ms <= ?1
               AND NOT EXISTS (SELECT 1 FROM check_publications p
                               WHERE p.delivery_id = webhook_deliveries.id)
            ORDER BY settled_ms LIMIT ?2)",
        )?
        .execute(params![before.0, limit])?)
}

pub(crate) fn audit(
    tx: &Transaction<'_>,
    tenant: TenantId,
    repo: RepoId,
    actor: Option<UserId>,
    action: &str,
    now: UnixMillis,
) -> Result<()> {
    let version = sources::load_metadata(tx, repo)
        .map(|m| m.version)
        .unwrap_or(1) as i64;
    tx.prepare_cached(
        "INSERT INTO source_audit(tenant_id, repo_id, version, actor, action, at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?
    .execute(params![
        tenant.as_bytes(),
        repo.as_bytes(),
        version,
        actor.map(|a| *a.as_bytes()),
        action,
        now.0
    ])?;
    Ok(())
}
