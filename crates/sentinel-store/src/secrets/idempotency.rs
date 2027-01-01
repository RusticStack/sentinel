use rusqlite::{OptionalExtension, Transaction, params};
use sentinel_core::{TenantId, UnixMillis};
use sentinel_protocol::idempotency::{Fingerprint, IDEMPOTENCY_TTL_MS, IdempotencyKey};

use crate::{Error, Result};

#[derive(Clone, Copy)]
pub struct Idempotency<'a> {
    pub tenant: TenantId,
    pub principal: &'a str,
    pub route: &'a str,
    pub key: IdempotencyKey,
    // Keyed MAC, never an unkeyed digest: this row is stored beside the ciphertext.
    pub fingerprint: Fingerprint,
}

pub fn idempotency_replay(
    tx: &Transaction<'_>,
    idempotency: Idempotency<'_>,
    now: UnixMillis,
) -> Result<Option<Vec<u8>>> {
    let stored: Option<(Vec<u8>, i64, Vec<u8>)> = tx
        .prepare_cached(
            "SELECT fingerprint,created_ms,response_json FROM secret_idempotency
             WHERE tenant_id=?1 AND principal=?2 AND route=?3 AND key=?4",
        )?
        .query_row(
            params![
                idempotency.tenant.as_bytes(),
                idempotency.principal,
                idempotency.route,
                idempotency.key.as_str()
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((bytes, created, response)) = stored else {
        return Ok(None);
    };
    if created < now.0.saturating_sub(IDEMPOTENCY_TTL_MS) {
        tx.prepare_cached("DELETE FROM secret_idempotency WHERE tenant_id=?1 AND principal=?2 AND route=?3 AND key=?4")?.execute(
            params![
                idempotency.tenant.as_bytes(),
                idempotency.principal,
                idempotency.route,
                idempotency.key.as_str()
            ],
        )?;
        return Ok(None);
    }
    let stored: [u8; 16] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::Corrupt("secret_idempotency.fingerprint"))?;
    if stored != idempotency.fingerprint.0.to_le_bytes() {
        return Err(Error::IdempotencyMismatch);
    }
    Ok(Some(response))
}

pub fn idempotency_save(
    tx: &Transaction<'_>,
    idempotency: Idempotency<'_>,
    response: &[u8],
    now: UnixMillis,
) -> Result<()> {
    if !(2..=65_536).contains(&response.len()) {
        return Err(Error::InvalidInput("secret response"));
    }
    tx.prepare_cached(
        "INSERT INTO secret_idempotency(tenant_id,principal,route,key,fingerprint,created_ms,response_json)
         VALUES(?1,?2,?3,?4,?5,?6,?7)
         ON CONFLICT(tenant_id,principal,route,key) DO UPDATE SET
           fingerprint=excluded.fingerprint,created_ms=excluded.created_ms,response_json=excluded.response_json",
    )?
    .execute(params![
        idempotency.tenant.as_bytes(),
        idempotency.principal,
        idempotency.route,
        idempotency.key.as_str(),
        idempotency.fingerprint.0.to_le_bytes(),
        now.0,
        response
    ])?;
    Ok(())
}

pub(crate) const PURGE_IDEMPOTENCY_SQL: &str = "WITH due AS MATERIALIZED (
        SELECT tenant_id, principal, route, key FROM secret_idempotency
        WHERE created_ms < ?1 ORDER BY created_ms LIMIT ?2)
    DELETE FROM secret_idempotency WHERE (tenant_id, principal, route, key) IN (SELECT * FROM due)";

pub fn purge_idempotency(store: &crate::Store, now: UnixMillis, limit: u32) -> Result<usize> {
    let cutoff = now.0 - IDEMPOTENCY_TTL_MS;
    store.writer().write(move |tx| {
        Ok(tx
            .prepare_cached(PURGE_IDEMPOTENCY_SQL)?
            .execute(params![cutoff, limit])?)
    })
}
