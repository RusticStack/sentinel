//! Whether Sentinel may write a pull request to a repository, and what became of each one.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{MigrationPermissions, RepoId, TenantId, UnixMillis, UserId};

use crate::{Error, Result, intake};

/// The write permissions the installation a repository is bound through does not grant, named as
/// GitHub's App settings name them. It reads the installation's last snapshot, so a permission
/// withdrawn on GitHub stops the next write. `NotFound` when no live installation binds it.
pub fn missing(
    conn: &Connection,
    tenant: TenantId,
    repo: RepoId,
) -> Result<&'static [&'static str]> {
    let bits: i64 = conn
        .prepare_cached(
            "SELECT i.migration_permissions
             FROM source_bindings b
             JOIN installations i ON i.id = b.installation_id AND i.tenant_id = b.tenant_id
             WHERE b.repo_id = ?1 AND b.tenant_id = ?2 AND b.revoked = 0
               AND i.suspended = 0 AND i.permissions_valid = 1",
        )?
        .query_row(params![repo.as_bytes(), tenant.as_bytes()], |r| r.get(0))
        .optional()?
        .ok_or(Error::NotFound)?;
    let granted = u8::try_from(bits)
        .ok()
        .and_then(MigrationPermissions::from_bits)
        .ok_or(Error::Corrupt("installation write permissions"))?;
    Ok(granted.missing())
}

/// What a pull request changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    RunnerLabels,
    FirstPipeline,
}

/// One step of a pull request, as the repository's source audit trail records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Written before the first request that changes anything, so no write goes unrecorded.
    Requested,
    Opened,
    Updated,
    /// GitHub declined it, or its branch holds someone else's commit.
    Refused,
    /// It ended without an answer, so what GitHub holds is not known.
    Failed,
}

impl Change {
    const fn action(self, step: Step) -> &'static str {
        match (self, step) {
            (Self::RunnerLabels, Step::Requested) => "runner_labels_requested",
            (Self::RunnerLabels, Step::Opened) => "runner_labels_opened",
            (Self::RunnerLabels, Step::Updated) => "runner_labels_updated",
            (Self::RunnerLabels, Step::Refused) => "runner_labels_refused",
            (Self::RunnerLabels, Step::Failed) => "runner_labels_failed",
            (Self::FirstPipeline, Step::Requested) => "first_pipeline_requested",
            (Self::FirstPipeline, Step::Opened) => "first_pipeline_opened",
            (Self::FirstPipeline, Step::Updated) => "first_pipeline_updated",
            (Self::FirstPipeline, Step::Refused) => "first_pipeline_refused",
            (Self::FirstPipeline, Step::Failed) => "first_pipeline_failed",
        }
    }
}

pub fn record(
    tx: &Transaction<'_>,
    tenant: TenantId,
    repo: RepoId,
    actor: UserId,
    change: Change,
    step: Step,
    now: UnixMillis,
) -> Result<()> {
    intake::audit(tx, tenant, repo, Some(actor), change.action(step), now)
}
