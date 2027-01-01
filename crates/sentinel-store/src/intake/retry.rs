//! Which deliveries are due, and when one that could not be handled comes back.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{DeliveryId, RepoId, TenantId, UnixMillis};

use super::{COLUMNS, Delivery, Resolution, State, decode, map_row, note, settle, validate};
use crate::{Error, Result, sweep};

pub const MAX_ATTEMPTS: u32 = 8;
const BASE_BACKOFF_MS: i64 = 1_000;
const MAX_BACKOFF_MS: i64 = 5 * 60 * 1000;

pub fn due(conn: &Connection, state: State, now: UnixMillis, limit: u16) -> Result<Vec<Delivery>> {
    due_where(conn, state, now, usize::from(limit), |_, _| true)
}

/// Up to `limit` due deliveries `take` accepts, oldest first. A tenant or repository it refuses costs a walk
/// over its rows, never a place in the answer, so one backlog cannot hide another tenant's work.
pub fn due_where(
    conn: &Connection,
    state: State,
    now: UnixMillis,
    limit: usize,
    mut take: impl FnMut(TenantId, RepoId) -> bool,
) -> Result<Vec<Delivery>> {
    if !state.is_open() {
        return Ok(Vec::new());
    }
    // The literal IN (0, 1) lets SQLite pick the partial deliveries_open index; a bound state alone does not.
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {COLUMNS} FROM webhook_deliveries
         WHERE state IN (0, 1) AND state = ?1
           AND (next_attempt_ms IS NULL OR next_attempt_ms <= ?2)
         ORDER BY received_ms, id"
    ))?;
    let rows = stmt.query(params![state.code(), now.0])?;
    sweep::decoded_where(rows, limit, "webhook_deliveries", |row| {
        let tenant = TenantId::from_bytes(row.get(1)?).map_err(|_| Error::Corrupt("tenant_id"))?;
        let repo = RepoId::from_bytes(row.get(2)?).map_err(|_| Error::Corrupt("repo_id"))?;
        if !take(tenant, repo) {
            return Ok(None);
        }
        decode(map_row(row)?).map(Some)
    })
}

pub(crate) const NEXT_DUE_SQL: &str =
    "SELECT MIN(COALESCE(next_attempt_ms, 0)) FROM webhook_deliveries WHERE state IN (0, 1)";

/// When the next open delivery is due; one that was never put off is due at once.
pub fn next_due(conn: &Connection) -> Result<Option<UnixMillis>> {
    let at: Option<i64> = conn
        .prepare_cached(NEXT_DUE_SQL)?
        .query_row([], |r| r.get(0))?;
    Ok(at.map(UnixMillis))
}

pub fn any_due(conn: &Connection, state: State, now: UnixMillis) -> Result<bool> {
    if !state.is_open() {
        return Ok(false);
    }
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM webhook_deliveries
               WHERE state IN (0, 1) AND state = ?1
                 AND (next_attempt_ms IS NULL OR next_attempt_ms <= ?2))",
        )?
        .query_row(params![state.code(), now.0], |r| r.get(0))?)
}

/// GitHub never said whether the pull request can be merged.
pub const MERGE_UNANSWERED: &str = "merge_unanswered";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retry {
    Scheduled { attempts: u32, next_attempt_ms: i64 },
    Exhausted,
}

pub fn retry(
    tx: &Transaction<'_>,
    id: DeliveryId,
    now: UnixMillis,
    exhausted: Resolution,
) -> Result<Retry> {
    let attempts: i64 = tx
        .prepare_cached(
            "SELECT attempts FROM webhook_deliveries WHERE id = ?1 AND state IN (0, 1)",
        )?
        .query_row([id.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::Conflict)?;
    let next = u32::try_from(attempts.saturating_add(1)).unwrap_or(u32::MAX);
    reschedule(tx, id, next, now, exhausted)
}

/// Record that an attempt at `delivery` is about to do work that may not come back: if the process
/// dies in it, the delivery is due again after this attempt's back-off, and one that kills the process
/// every time is settled once the budget is spent. `defer` counts the same attempt, not another.
pub fn begin(tx: &Transaction<'_>, delivery: &Delivery, now: UnixMillis) -> Result<Retry> {
    if delivery.attempts >= MAX_ATTEMPTS {
        settle(
            tx,
            delivery.id,
            Resolution::Failed("resolution_attempts"),
            now,
        )?;
        return Ok(Retry::Exhausted);
    }
    schedule_attempt(tx, delivery.id, delivery.attempts + 1, now)
}

/// How long an event waits for a server that limits requests or is down. Docker Hub counts pulls over 6 hours.
pub const WAIT_MS: i64 = 6 * 60 * 60 * 1000;
/// The longest one goes without another look, in which a newer event or a changed credential counts.
const MAX_PAUSE_MS: i64 = 15 * 60 * 1000;

/// When an event that has waited for `age_ms` is looked at again: when the server asked for it, and otherwise less and
/// less often.
pub(crate) fn pause_ms(age_ms: i64, asked: std::time::Duration) -> i64 {
    let asked = i64::try_from(asked.as_millis()).unwrap_or(i64::MAX);
    (age_ms / 2)
        .clamp(2 * BASE_BACKOFF_MS, MAX_BACKOFF_MS)
        .max(asked.saturating_add(BASE_BACKOFF_MS))
        .min(MAX_PAUSE_MS)
}

/// Puts `delivery`, as it was read, off without spending an attempt: a server asked it to come back later. The caller
/// stops waiting after [`WAIT_MS`].
pub fn wait(
    tx: &Transaction<'_>,
    delivery: &Delivery,
    now: UnixMillis,
    asked: std::time::Duration,
) -> Result<()> {
    let at = now.0 + pause_ms(now.0 - delivery.received.0, asked);
    let changed = tx
        .prepare_cached(
            "UPDATE webhook_deliveries SET attempts = ?2, next_attempt_ms = ?3
             WHERE id = ?1 AND state IN (0, 1)",
        )?
        .execute(params![delivery.id.as_bytes(), delivery.attempts, at])?;
    if changed != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// How long, in seconds, the event of a pull request rests after each look for GitHub's test merge: about 15 minutes in
/// all, most of the looks soon, because GitHub is mostly done in seconds.
const MERGE_PAUSES_S: [i64; MAX_ATTEMPTS as usize - 1] = [2, 4, 10, 30, 90, 240, 540];

/// GitHub has no test merge for `delivery`, as it was read, and did not say that there is a conflict. `met` is what it
/// said instead, and `asked` how long it wants to be left alone.
pub fn await_merge(
    tx: &Transaction<'_>,
    delivery: &Delivery,
    met: Option<&str>,
    asked: std::time::Duration,
    now: UnixMillis,
) -> Result<Retry> {
    note(tx, delivery.id, met.unwrap_or_default())?;
    let Some(pause) = MERGE_PAUSES_S.get(delivery.attempts as usize) else {
        settle(tx, delivery.id, Resolution::Ignored(MERGE_UNANSWERED), now)?;
        return Ok(Retry::Exhausted);
    };
    let asked = i64::try_from(asked.as_millis()).unwrap_or(i64::MAX);
    let pause = (pause * 1000).max(asked.min(MAX_PAUSE_MS));
    attempt_at(tx, delivery.id, delivery.attempts + 1, now.0 + pause)
}

/// The attempt at `delivery`, as it was read, failed in a way another one may not.
pub fn defer(
    tx: &Transaction<'_>,
    delivery: &Delivery,
    now: UnixMillis,
    exhausted: Resolution,
) -> Result<Retry> {
    reschedule(tx, delivery.id, delivery.attempts + 1, now, exhausted)
}

fn reschedule(
    tx: &Transaction<'_>,
    id: DeliveryId,
    attempt: u32,
    now: UnixMillis,
    exhausted: Resolution,
) -> Result<Retry> {
    debug_assert!(
        !matches!(exhausted, Resolution::Ready),
        "an exhausted retry must settle"
    );
    if attempt >= MAX_ATTEMPTS {
        settle(tx, id, exhausted, now)?;
        return Ok(Retry::Exhausted);
    }
    schedule_attempt(tx, id, attempt, now)
}

fn schedule_attempt(
    tx: &Transaction<'_>,
    id: DeliveryId,
    attempt: u32,
    now: UnixMillis,
) -> Result<Retry> {
    attempt_at(tx, id, attempt, now.0.saturating_add(backoff_ms(attempt)))
}

fn attempt_at(
    tx: &Transaction<'_>,
    id: DeliveryId,
    attempt: u32,
    next_attempt_ms: i64,
) -> Result<Retry> {
    let changed = tx
        .prepare_cached(
            "UPDATE webhook_deliveries SET attempts = ?2, next_attempt_ms = ?3
         WHERE id = ?1 AND state IN (0, 1)",
        )?
        .execute(params![id.as_bytes(), attempt, next_attempt_ms])?;
    if changed != 1 {
        return Err(Error::Conflict);
    }
    Ok(Retry::Scheduled {
        attempts: attempt,
        next_attempt_ms,
    })
}

pub fn backoff_ms(attempts: u32) -> i64 {
    BASE_BACKOFF_MS
        .saturating_mul(1i64 << attempts.min(20))
        .min(MAX_BACKOFF_MS)
}

pub fn resolve_due(
    tx: &Transaction<'_>,
    now: UnixMillis,
    limit: u16,
) -> Result<Vec<(DeliveryId, Resolution)>> {
    let due = due(tx, State::Pending, now, limit)?;
    let mut settled = Vec::with_capacity(due.len());
    for delivery in due {
        let attempt = sweep::isolated(tx, || {
            let resolution = validate(tx, &delivery)?;
            settle(tx, delivery.id, resolution, now)?;
            Ok(resolution)
        })?;
        if let Ok(resolution) = attempt {
            settled.push((delivery.id, resolution));
            continue;
        }
        let exhausted = Resolution::Failed("resolution_attempts");
        match sweep::isolated(tx, || retry(tx, delivery.id, now, exhausted))? {
            Ok(Retry::Exhausted) => settled.push((delivery.id, exhausted)),
            Ok(Retry::Scheduled { .. }) => {}
            Err(_) => crate::skipped::note_blob("webhook_deliveries", delivery.id.as_bytes()),
        }
    }
    Ok(settled)
}
