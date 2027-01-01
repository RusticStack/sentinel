//! Artifacts that are kept whatever the policy says.

use rusqlite::{OptionalExtension, Transaction, params};
use sentinel_core::{ArtifactId, RunId, TenantId, UnixMillis};

use crate::{Error, Result, auth::Authority};

/// A tenant administrator pins an artifact: it is kept until unpinned, and its bytes stay counted.
/// Pinning an artifact already pinned keeps the first pin's time.
pub fn pin(
    tx: &Transaction<'_>,
    authority: &Authority,
    tenant: TenantId,
    run: RunId,
    artifact: ArtifactId,
    now: UnixMillis,
) -> Result<UnixMillis> {
    require_artifact_admin(tx, authority, tenant)?;
    let pinned: Option<i64> = tx
        .prepare_cached(
            "UPDATE artifacts SET pinned_ms = COALESCE(pinned_ms, ?4)
             WHERE tenant_id = ?1 AND run_id = ?2 AND id = ?3
             RETURNING pinned_ms",
        )?
        .query_row(
            params![
                tenant.as_bytes().as_slice(),
                run.as_bytes().as_slice(),
                artifact.as_bytes().as_slice(),
                now.0
            ],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    pinned.map(UnixMillis).ok_or(Error::NotFound)
}

/// Unpinning restores the deadline the artifact already carries: the sweep collects it at the
/// next pass when that deadline has passed.
pub fn unpin(
    tx: &Transaction<'_>,
    authority: &Authority,
    tenant: TenantId,
    run: RunId,
    artifact: ArtifactId,
) -> Result<()> {
    require_artifact_admin(tx, authority, tenant)?;
    let changed = tx
        .prepare_cached(
            "UPDATE artifacts SET pinned_ms = NULL
             WHERE tenant_id = ?1 AND run_id = ?2 AND id = ?3 AND pinned_ms IS NOT NULL",
        )?
        .execute(params![
            tenant.as_bytes().as_slice(),
            run.as_bytes().as_slice(),
            artifact.as_bytes().as_slice()
        ])?;
    if changed == 1 {
        return Ok(());
    }
    let known: bool = tx
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM artifacts WHERE tenant_id = ?1 AND run_id = ?2 AND id = ?3)",
        )?
        .query_row(
            params![
                tenant.as_bytes().as_slice(),
                run.as_bytes().as_slice(),
                artifact.as_bytes().as_slice()
            ],
            |r| r.get(0),
        )?;
    if known { Ok(()) } else { Err(Error::NotFound) }
}

/// Retention is evidence, so pinning it is the tenant administrator's decision, never an operator's.
fn require_artifact_admin(
    tx: &Transaction<'_>,
    authority: &Authority,
    tenant: TenantId,
) -> Result<()> {
    match authority {
        Authority::HostLocal => Ok(()),
        Authority::Credential { principal, .. } | Authority::Session { principal, .. } => {
            crate::auth::require_tenant_admin(tx, *principal, tenant)
        }
    }
}
