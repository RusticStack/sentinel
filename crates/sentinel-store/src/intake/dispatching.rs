//! The runs a delivery starts.

use rusqlite::{Transaction, params};
use sentinel_core::{DeliveryId, UnixMillis};

use super::{Delivery, State};
use crate::{Error, Result};

pub fn settle_dispatched(
    tx: &Transaction<'_>,
    id: DeliveryId,
    run: sentinel_core::RunId,
    now: UnixMillis,
) -> Result<()> {
    let changed = tx
        .prepare_cached(
            "UPDATE webhook_deliveries SET state = 4, reason = NULL, settled_ms = ?2, run_id = ?3
         WHERE id = ?1 AND state = 1",
        )?
        .execute(params![id.as_bytes(), now.0, run.as_bytes()])?;
    if changed != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// One pipeline of a delivery that is about to run, with everything it needs pinned.
pub struct Part<'a> {
    pub spec: &'a sentinel_pipeline::RunSpec,
    pub images: &'a [(String, String)],
    pub provenance: &'a crate::provenance::Provenance,
    /// The jobs the change does not concern, by their place in the pipeline; empty when all of them run.
    pub left_out: &'a [bool],
}

/// Run every pipeline a delivery matched: one run each, in the document's order, and the delivery
/// settles once, in the same transaction that created them all, so a crash leaves either every run
/// or none. The run the delivery names is the first one's; every run carries the delivery id in its
/// provenance, and every publication the delivery owes is against that id.
pub fn dispatch_all(
    tx: &Transaction<'_>,
    delivery: &Delivery,
    parts: &[Part<'_>],
    now: UnixMillis,
) -> Result<sentinel_core::RunId> {
    if delivery.state != State::Ready {
        return Err(Error::Conflict);
    }
    let mut first: Option<sentinel_core::RunId> = None;
    for part in parts {
        if part.images.len() != part.spec.pipeline.jobs.len() {
            return Err(Error::InvalidInput("resolved images"));
        }
        let run = create(tx, delivery.tenant, delivery.repo, part, now)?;
        first = first.or(Some(run));
    }
    let run = first.ok_or(Error::InvalidInput("a dispatched delivery runs a pipeline"))?;
    settle_dispatched(tx, delivery.id, run, now)?;
    Ok(run)
}

/// The run one pipeline of a delivery creates, with its images pinned and its checks recorded.
fn create(
    tx: &Transaction<'_>,
    tenant: sentinel_core::TenantId,
    repo: sentinel_core::RepoId,
    part: &Part<'_>,
    now: UnixMillis,
) -> Result<sentinel_core::RunId> {
    let run = sentinel_core::RunId::new();
    let jobs =
        crate::runs::create_run_without(tx, tenant, repo, run, part.spec, part.left_out, now)?;
    for (job, (digest, platform)) in jobs.iter().zip(part.images) {
        crate::runs::resolve_image(tx, tenant, *job, digest, platform)?;
    }
    crate::provenance::insert(tx, part.provenance, run, now)?;
    crate::runs::apply_concurrency(tx, tenant, run, now)?;
    crate::dispatch::release_dependents(tx, tenant, run, now)?;
    crate::checks::record_run(tx, tenant, run, now)?;
    Ok(run)
}

pub fn dispatch(
    tx: &Transaction<'_>,
    delivery: &Delivery,
    spec: &sentinel_pipeline::RunSpec,
    images: &[(String, String)],
    provenance: &crate::provenance::Provenance,
    now: UnixMillis,
) -> Result<sentinel_core::RunId> {
    dispatch_all(
        tx,
        delivery,
        &[Part {
            spec,
            images,
            provenance,
            left_out: &[],
        }],
        now,
    )
}
