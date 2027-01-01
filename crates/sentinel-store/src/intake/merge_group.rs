use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{DeliveryId, UnixMillis};

use super::{Delivery, Resolution, settle};
use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeDelivery {
    pub action: String,
    pub head_ref: String,
    pub head_sha: String,
    pub base_ref: String,
    pub base_sha: String,
    pub head_repo: u64,
    pub reason: Option<String>,
}

type MergeRow = (String, String, String, String, String, i64, Option<String>);

const MERGE_COLUMNS: &str = "m.action, m.head_ref, m.head_sha, m.base_ref, m.base_sha, \
    m.head_repo_id, m.reason";

fn map_merge(r: &rusqlite::Row<'_>) -> rusqlite::Result<MergeRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
    ))
}

fn decode_merge(row: MergeRow) -> Result<MergeDelivery> {
    let (action, head_ref, head_sha, base_ref, base_sha, head_repo, reason) = row;
    Ok(MergeDelivery {
        action,
        head_ref,
        head_sha,
        base_ref,
        base_sha,
        head_repo: u64::try_from(head_repo).map_err(|_| Error::Corrupt("head repository"))?,
        reason,
    })
}

pub fn merge_for(conn: &Connection, delivery: DeliveryId) -> Result<Option<MergeDelivery>> {
    let row: Option<MergeRow> = conn
        .prepare_cached(&format!(
            "SELECT {MERGE_COLUMNS} FROM merge_deliveries m WHERE m.delivery_id = ?1"
        ))?
        .query_row([delivery.as_bytes()], map_merge)
        .optional()?;
    row.map(decode_merge).transpose()
}

/// What a merge group's recorded deliveries say about one of them. A group is its commit
/// on its queue branch: a pull request queued again on the same base gets the same branch
/// name, and only the commit differs. So a `destroyed` that arrives after the next group's
/// request still means the group it names.
///
/// It says the run the group produced (one group produces one run, so this is both the
/// answer to a redelivery and the run a destroyed action cancels), whether a delivery
/// accepted before it is still waiting (this one is its duplicate, whoever reaches the
/// lane first), and whether the group has already gone away without a run — a destroyed or merged action settles any delivery of
/// it that arrives afterwards.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MergeGroupState {
    pub run: Option<sentinel_core::RunId>,
    pub earlier_open: bool,
    pub gone: bool,
}

pub fn merge_group_state(
    conn: &Connection,
    delivery: &Delivery,
    head_ref: &str,
    head_sha: &str,
) -> Result<MergeGroupState> {
    let (tenant, repo, id) = (delivery.tenant, delivery.repo, delivery.id);
    let run: Option<[u8; 16]> = conn
        .prepare_cached(
            "SELECT d.run_id FROM webhook_deliveries d
             JOIN merge_deliveries m ON m.delivery_id = d.id
             WHERE d.tenant_id = ?1 AND d.repo_id = ?2 AND m.head_ref = ?3 AND m.head_sha = ?4
               AND d.state = 4
             ORDER BY d.received_ms DESC, d.id DESC LIMIT 1",
        )?
        .query_row(
            params![tenant.as_bytes(), repo.as_bytes(), head_ref, head_sha],
            |r| r.get(0),
        )
        .optional()?;
    let (earlier_open, gone): (bool, bool) = conn
        .prepare_cached(
            "SELECT
               EXISTS(SELECT 1 FROM webhook_deliveries d
                      JOIN merge_deliveries m ON m.delivery_id = d.id
                      WHERE d.tenant_id = ?1 AND d.repo_id = ?2 AND m.head_ref = ?3
                        AND m.head_sha = ?4 AND d.state IN (0, 1) AND d.id <> ?5
                        AND (d.received_ms < ?6 OR (d.received_ms = ?6 AND d.id < ?5))),
               EXISTS(SELECT 1 FROM webhook_deliveries d
                      JOIN merge_deliveries m ON m.delivery_id = d.id
                      WHERE d.tenant_id = ?1 AND d.repo_id = ?2 AND m.head_ref = ?3
                        AND m.head_sha = ?4 AND d.id <> ?5 AND d.reason IN ('merge_group_destroyed',
                        'merge_group_merged'))",
        )?
        .query_row(
            params![
                tenant.as_bytes(),
                repo.as_bytes(),
                head_ref,
                head_sha,
                id.as_bytes(),
                delivery.received.0
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
    Ok(MergeGroupState {
        run: match run {
            Some(bytes) => Some(
                sentinel_core::RunId::from_bytes(bytes).map_err(|_| Error::Corrupt("run_id"))?,
            ),
            None => None,
        },
        earlier_open,
        gone,
    })
}

/// Close a merge group: cancel the run it produced, settle every delivery of it
/// still waiting and settle this one, all in the caller's transaction, so a group
/// cannot be cancelled and dispatched at the same time. Returns the reason this
/// delivery settled with — `merge_group_destroyed` when a run had to be cancelled,
/// `merge_group_merged` when the group went away before anything ran.
pub fn destroy_merge_group(
    tx: &Transaction<'_>,
    delivery: &Delivery,
    head_ref: &str,
    head_sha: &str,
    now: UnixMillis,
) -> Result<&'static str> {
    let state = merge_group_state(tx, delivery, head_ref, head_sha)?;
    if let Some(run) = state.run {
        crate::dispatch::cancel_run(tx, delivery.tenant, run, now)?;
    }
    let mut stmt = tx.prepare_cached(
        "SELECT d.id FROM webhook_deliveries d
         JOIN merge_deliveries m ON m.delivery_id = d.id
         WHERE d.tenant_id = ?1 AND d.repo_id = ?2 AND m.head_ref = ?3 AND m.head_sha = ?4
           AND d.state IN (0, 1) AND d.id <> ?5
         ORDER BY d.received_ms, d.id LIMIT 64",
    )?;
    let open = stmt
        .query_map(
            params![
                delivery.tenant.as_bytes(),
                delivery.repo.as_bytes(),
                head_ref,
                head_sha,
                delivery.id.as_bytes()
            ],
            |r| r.get::<_, [u8; 16]>(0),
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    drop(stmt);
    for bytes in open {
        let open = DeliveryId::from_bytes(bytes).map_err(|_| Error::Corrupt("delivery id"))?;
        match settle(tx, open, Resolution::Ignored("merge_group_merged"), now) {
            Ok(()) | Err(Error::Conflict) => {}
            Err(e) => return Err(e),
        }
    }
    let reason = if state.run.is_some() {
        "merge_group_destroyed"
    } else {
        "merge_group_merged"
    };
    settle(tx, delivery.id, Resolution::Ignored(reason), now)?;
    Ok(reason)
}
