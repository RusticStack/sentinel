//! Whether the runner label pull request may be written for a repository, and what became of each one.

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

/// One step of a runner label pull request, as the repository's source audit trail records it.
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

impl Step {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "runner_labels_requested",
            Self::Opened => "runner_labels_opened",
            Self::Updated => "runner_labels_updated",
            Self::Refused => "runner_labels_refused",
            Self::Failed => "runner_labels_failed",
        }
    }
}

pub fn record(
    tx: &Transaction<'_>,
    tenant: TenantId,
    repo: RepoId,
    actor: UserId,
    step: Step,
    now: UnixMillis,
) -> Result<()> {
    intake::audit(tx, tenant, repo, Some(actor), step.as_str(), now)
}
