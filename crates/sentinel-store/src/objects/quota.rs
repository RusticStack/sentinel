use rusqlite::{Connection, Transaction, params};
use sentinel_core::{TenantId, UnixMillis};

use super::Objects;
use crate::{Error, Result};

impl Objects {
    pub fn set_default_quota(&self, bytes: u64) {
        self.deployment
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .tenant_quota_bytes = bytes;
    }

    pub fn set_deployment(&self, deployment: crate::retention::Deployment) {
        *self.deployment.lock().unwrap_or_else(|p| p.into_inner()) = deployment;
    }

    pub fn deployment(&self) -> crate::retention::Deployment {
        *self.deployment.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn usage(&self, conn: &Connection, tenant: TenantId) -> Result<u64> {
        Ok(crate::retention::tenant_usage(conn, tenant)?.total())
    }

    pub fn quota(&self, conn: &Connection, tenant: TenantId) -> Result<u64> {
        Ok(crate::retention::effective(conn, &self.deployment(), tenant, None)?.tenant_quota_bytes)
    }

    /// What a new charge is checked against: everything the quota counts plus the bytes still being written.
    pub(super) fn owed(&self, conn: &Connection, tenant: TenantId) -> Result<u64> {
        let inflight = self.admission.get().map_or(0, |a| a.inflight(tenant));
        Ok(crate::retention::tenant_usage(conn, tenant)?
            .total()
            .saturating_add(inflight))
    }

    /// A tenant's quota, 0 being the explicit unlimited only a platform administrator may state. The caller has judged
    /// who asks, so the value is judged here only for its width.
    pub fn set_quota(&self, tx: &Transaction<'_>, tenant: TenantId, bytes: u64) -> Result<()> {
        if bytes > i64::MAX as u64 {
            return Err(Error::InvalidInput("quota"));
        }
        tx.prepare_cached(
            "INSERT INTO storage_policies(tenant_id, repo_id, quota_bytes, updated_ms)
             VALUES (?1, X'', ?2, ?3)
             ON CONFLICT(tenant_id, repo_id) DO UPDATE SET
                 quota_bytes = excluded.quota_bytes, updated_ms = excluded.updated_ms",
        )?
        .execute(params![
            tenant.as_bytes().as_slice(),
            bytes as i64,
            UnixMillis::now().0
        ])?;
        Ok(())
    }

    pub fn clear_quota(&self, tx: &Transaction<'_>, tenant: TenantId) -> Result<()> {
        let t = tenant.as_bytes().as_slice();
        tx.prepare_cached(
            "UPDATE storage_policies SET quota_bytes = NULL, updated_ms = ?2
             WHERE tenant_id = ?1 AND repo_id = X''",
        )?
        .execute(params![t, UnixMillis::now().0])?;
        tx.prepare_cached(
            "DELETE FROM storage_policies WHERE tenant_id = ?1 AND repo_id = X''
             AND quota_bytes IS NULL AND log_retention_ms IS NULL
             AND artifact_retention_ms IS NULL",
        )?
        .execute(params![t])?;
        Ok(())
    }
}
