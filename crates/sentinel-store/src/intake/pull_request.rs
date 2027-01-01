use rusqlite::{Connection, OptionalExtension, params};
use sentinel_core::{DeliveryId, RepoId, TenantId, UnixMillis};

use super::{Delivery, get};
use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrDelivery {
    pub number: u64,
    pub action: String,
    pub draft: bool,
    pub head_ref: String,
    pub head_sha: String,
    pub head_repo: u64,
    pub base_ref: String,
    pub base_sha: String,
    pub merge_sha: Option<String>,
    /// When it was as the event tells it, by GitHub's clock.
    pub updated: Option<UnixMillis>,
}

pub fn pr_for(conn: &Connection, delivery: DeliveryId) -> Result<Option<PrDelivery>> {
    type Row = (
        i64,
        String,
        bool,
        String,
        String,
        i64,
        String,
        String,
        Option<String>,
        Option<i64>,
    );
    let row: Option<Row> = conn
        .prepare_cached(
            "SELECT number, action, draft, head_ref, head_sha, head_repo_id, base_ref, base_sha,
                    merge_sha, updated_ms
             FROM pr_deliveries WHERE delivery_id = ?1",
        )?
        .query_row([delivery.as_bytes()], |r| {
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
            ))
        })
        .optional()?;
    let Some((
        number,
        action,
        draft,
        head_ref,
        head_sha,
        head_repo,
        base_ref,
        base_sha,
        merge_sha,
        updated,
    )) = row
    else {
        return Ok(None);
    };
    Ok(Some(PrDelivery {
        number: u64::try_from(number).map_err(|_| Error::Corrupt("pull request number"))?,
        action,
        draft,
        head_ref,
        head_sha,
        head_repo: u64::try_from(head_repo).map_err(|_| Error::Corrupt("head repository"))?,
        base_ref,
        base_sha,
        merge_sha,
        updated: updated.map(UnixMillis),
    }))
}

pub(crate) const LAST_OF_PULL_SQL: &str = "SELECT d.id FROM pr_deliveries p
     CROSS JOIN webhook_deliveries d ON d.id = p.delivery_id
     WHERE p.repo_id = ?1 AND p.number = ?2 AND p.tenant_id = ?3 AND d.state = 4
     ORDER BY d.settled_ms DESC, d.id DESC LIMIT 1";

/// The last event of a pull request that ran. Another one with the same head and base has a merge and a verdict of its
/// own.
pub fn last_dispatched_pull(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
    number: u64,
) -> Result<Option<Delivery>> {
    let number = i64::try_from(number).map_err(|_| Error::InvalidInput("pull request"))?;
    let id: Option<[u8; 16]> = conn
        .prepare_cached(LAST_OF_PULL_SQL)?
        .query_row(params![repo.as_bytes(), number, tenant.as_bytes()], |r| {
            r.get(0)
        })
        .optional()?;
    id.map(|id| {
        let id = DeliveryId::from_bytes(id).map_err(|_| Error::Corrupt("delivery_id"))?;
        get(conn, id)
    })
    .transpose()
}
