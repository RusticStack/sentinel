use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{DeliveryId, UnixMillis};

use super::{Delivery, State};
use crate::{Error, Result, sources};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    Ready,
    Ignored(&'static str),
    Failed(&'static str),
}

impl Resolution {
    pub fn describe(self) -> String {
        match self {
            Self::Ready => "ready".into(),
            Self::Ignored(reason) => format!("ignored:{reason}"),
            Self::Failed(reason) => format!("failed:{reason}"),
        }
    }
}

pub fn validate(conn: &Connection, delivery: &Delivery) -> Result<Resolution> {
    // Only NotFound is a verdict; any other error is a store fault and must not settle the delivery.
    match sources::repo_tenant(conn, delivery.repo) {
        Ok(_) => {}
        Err(Error::NotFound) => return Ok(Resolution::Failed("tenant_suspended")),
        Err(e) => return Err(e),
    }
    let metadata = match sources::load_metadata(conn, delivery.repo) {
        Ok(metadata) => metadata,
        Err(Error::NotFound) => return Ok(Resolution::Failed("binding_revoked")),
        Err(e) => return Err(e),
    };
    if metadata.revoked {
        return Ok(Resolution::Failed("binding_revoked"));
    }
    // A runner-mode job names its own commit and carries no ref, so no binding ref gates
    // it: what decides it is the tenant's switch and the installation's permissions, at
    // resolution, where a refusal is visible and never retried.
    if delivery.event == crate::runner::EVENT {
        return Ok(Resolution::Ready);
    }
    let (Some(ref_name), Some(new_sha)) = (&delivery.ref_name, &delivery.new_sha) else {
        return Ok(Resolution::Ignored("no_ref"));
    };
    // Whether a pipeline wants to hear of a deletion stands on the default branch, which only the resolver reads.
    if sentinel_protocol::intake::is_zero_sha(new_sha) {
        return Ok(
            if delivery.event != "merge_group" && metadata.binding.allows(ref_name) {
                Resolution::Ready
            } else {
                Resolution::Ignored("ref_deleted")
            },
        );
    }
    // A merge group's ref is GitHub's own queue branch, which names the group and
    // the base commit it was built on; no binding can list it, so the base branch it
    // targets is what the binding gates (checked before this, as for any delivery).
    if delivery.event != "merge_group" && !metadata.binding.allows(ref_name) {
        return Ok(Resolution::Failed("ref_not_allowed"));
    }
    Ok(Resolution::Ready)
}

pub fn settle(
    tx: &Transaction<'_>,
    id: DeliveryId,
    resolution: Resolution,
    now: UnixMillis,
) -> Result<()> {
    settle_with(tx, id, resolution, None, now)
}

/// Settle with what is wrong beyond the reason, for the check the outcome owes: text the controller
/// composed, never a copy of the pipeline file.
pub fn settle_with(
    tx: &Transaction<'_>,
    id: DeliveryId,
    resolution: Resolution,
    detail: Option<&str>,
    now: UnixMillis,
) -> Result<()> {
    let (reason, detail) = end(tx, id, resolution, detail, now)?;
    if let Some(reason) = reason {
        crate::checks::record_delivery(tx, id, reason, detail.as_deref(), now)?;
    }
    Ok(())
}

/// Settles a delivery that runs nothing because each of these pipelines was refused, at least one.
pub fn settle_refused(
    tx: &Transaction<'_>,
    id: DeliveryId,
    refused: &[Refusal],
    now: UnixMillis,
) -> Result<()> {
    let first = refused.first().ok_or(Error::Conflict)?;
    let detail = describe_refusals(refused);
    end(
        tx,
        id,
        Resolution::Ignored(first.reason),
        Some(&detail),
        now,
    )?;
    crate::checks::record_refusals(tx, id, refused, now)
}

fn end(
    tx: &Transaction<'_>,
    id: DeliveryId,
    resolution: Resolution,
    detail: Option<&str>,
    now: UnixMillis,
) -> Result<(Option<&'static str>, Option<String>)> {
    let (state, reason) = match resolution {
        Resolution::Ready => (State::Ready, None),
        Resolution::Ignored(reason) => (State::Ignored, Some(reason)),
        Resolution::Failed(reason) => (State::Failed, Some(reason)),
    };
    // Attempts that failed for a while leave what the last one met.
    let detail: Option<String> = tx
        .prepare_cached(
            "UPDATE webhook_deliveries SET state = ?2, reason = ?3, settled_ms = ?4, detail = COALESCE(?5, detail)
             WHERE id = ?1 AND state IN (0, 1) RETURNING detail",
        )?
        .query_row(
            params![
                id.as_bytes(),
                state.code(),
                reason,
                now.0,
                detail.map(bounded_detail)
            ],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(Error::Conflict)?;
    Ok((reason, detail))
}

const MAX_DETAIL_CHARS: usize = 1024;

/// A detail as it is stored and shown: lines of text, nothing that moves what is shown around it.
fn bounded_detail(detail: &str) -> Option<String> {
    let text: String = detail
        .chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .take(MAX_DETAIL_CHARS)
        .collect();
    (!text.is_empty()).then_some(text)
}

/// What an attempt that will be made again met, for whoever looks in between.
pub fn note(tx: &Transaction<'_>, id: DeliveryId, detail: &str) -> Result<()> {
    tx.prepare_cached(
        "UPDATE webhook_deliveries SET detail = ?2 WHERE id = ?1 AND state IN (0, 1)",
    )?
    .execute(params![id.as_bytes(), bounded_detail(detail)])?;
    Ok(())
}

/// A pipeline the delivery matched that cannot run, beside others of the same document that can.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub pipeline: Option<String>,
    pub reason: &'static str,
    pub detail: String,
}

/// The reason of a dispatched delivery whose document also has pipelines that were refused.
pub const PIPELINES_REFUSED: &str = "pipelines_refused";

/// Record the pipelines a dispatched delivery could not run, in the transaction that ran the others.
/// Each has a check of its own.
pub fn refuse_pipelines(
    tx: &Transaction<'_>,
    id: DeliveryId,
    refused: &[Refusal],
    now: UnixMillis,
) -> Result<()> {
    if refused.is_empty() {
        return Ok(());
    }
    let detail = describe_refusals(refused);
    tx.prepare_cached(
        "UPDATE webhook_deliveries SET reason = ?2, detail = ?3 WHERE id = ?1 AND state = 4",
    )?
    .execute(params![
        id.as_bytes(),
        PIPELINES_REFUSED,
        bounded_detail(&detail)
    ])?;
    crate::checks::record_refusals(tx, id, refused, now)
}

pub fn describe_refusals(refused: &[Refusal]) -> String {
    let mut out = String::new();
    for refusal in refused {
        if !out.is_empty() {
            out.push('\n');
        }
        if let Some(name) = &refusal.pipeline {
            out.push_str("pipelines.");
            out.push_str(name);
            out.push_str(": ");
        }
        out.push_str(&refusal.detail);
    }
    out
}

/// A delivery that produced a runner-mode job. GitHub orchestrates that job, so the delivery
/// dispatches no run of Sentinel's own — and `dispatched` is defined by having one, which the
/// table's check enforces — so it settles `ignored:runner_job`: nothing is owed, nothing
/// retries, and the job row is the durable record it produced.
pub fn settle_runner(tx: &Transaction<'_>, id: DeliveryId, now: UnixMillis) -> Result<()> {
    settle(tx, id, Resolution::Ignored("runner_job"), now)
}
