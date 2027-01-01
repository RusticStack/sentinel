//! Bringing what is stored under a policy or a class that changed, in batches.

use rusqlite::{OptionalExtension, Transaction, params};
use sentinel_core::{RepoId, TenantId};

use super::{Class, Deployment};
use crate::{Error, Result};

fn effective_sql(col: &str, repo: &str) -> String {
    format!(
        "(SELECT MIN(COALESCE(rp.{col}, tp), tp) FROM
            (SELECT COALESCE((SELECT {col} FROM storage_policies
                WHERE tenant_id = ?1 AND repo_id = X''), ?2) AS tp)
          LEFT JOIN storage_policies rp ON rp.tenant_id = ?1 AND rp.repo_id = {repo})"
    )
}

pub const REAPPLY_BATCH: i64 = 512;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[must_use = "the rows past the first batch are re-applied by finish_reapply"]
pub struct Reapply {
    phase: u8,
    after: [u8; 16],
}

impl Reapply {
    pub fn done(&self) -> bool {
        self.phase >= 2
    }
}

pub fn reapply_step(
    tx: &Transaction<'_>,
    d: &Deployment,
    tenant: TenantId,
    repo: Option<RepoId>,
    at: Reapply,
    batch: i64,
) -> Result<Reapply> {
    if batch < 1 {
        return Err(Error::InvalidInput("batch"));
    }
    if at.done() {
        return Ok(at);
    }
    let logs_phase = at.phase == 0;
    let (retention, expires) = if logs_phase {
        (d.log_retention_ms, "log_retention_ms")
    } else {
        (d.artifact_retention_ms, "artifact_retention_ms")
    };
    let t = tenant.as_bytes().as_slice();
    let r: Option<[u8; 16]> = repo.map(|r| *r.as_bytes());
    let (bound_sql, update) = reapply_sql(logs_phase, repo.is_some(), expires, batch);
    let bound: Option<[u8; 16]> = tx
        .prepare_cached(&bound_sql)?
        .query_row(
            params![
                t,
                retention,
                r.as_ref().map(|r| r.as_slice()),
                at.after.as_slice()
            ],
            |row| row.get(0),
        )
        .optional()?;
    let upper = bound.unwrap_or([0xff; 16]);
    tx.prepare_cached(&update)?.execute(params![
        t,
        retention,
        r.as_ref().map(|r| r.as_slice()),
        at.after.as_slice(),
        upper.as_slice()
    ])?;
    Ok(match (bound, logs_phase) {
        (Some(after), _) => Reapply { after, ..at },
        (None, true) => Reapply {
            phase: 1,
            after: [0; 16],
        },
        (None, false) => Reapply {
            phase: 2,
            after: [0; 16],
        },
    })
}

/// The two statements of one reapply step: the cursor bound and the update.
///
/// INDEXED BY pins the tenant's keyed index: without it the planner may walk every tenant's rows.
/// Both statements read at most one batch of the tenant's rows from the cursor: the bound stops at
/// `OFFSET batch - 1` and the update is confined to `(after, bound]`. A repository filter is a
/// per-row primary-key probe inside that range, never a set built from the repository's runs.
/// Public only so the query-plan tests in `tests/retention.rs` assert on the statements that run.
#[doc(hidden)]
pub fn reapply_sql(logs_phase: bool, scoped: bool, expires: &str, batch: i64) -> (String, String) {
    let (table, index, filter) = if logs_phase {
        (
            "attempts",
            "attempts_log_reapply",
            "tenant_id = ?1 AND log_expires_ms IS NOT NULL AND log_expired_ms IS NULL",
        )
    } else {
        (
            "artifacts",
            "artifacts_reapply",
            "tenant_id = ?1 AND pinned_ms IS NULL",
        )
    };
    let scope = match (scoped, logs_phase) {
        (false, _) => "",
        (true, true) => " AND repo_id = ?3",
        (true, false) => {
            " AND (SELECT repo_id FROM runs WHERE id = artifacts.run_id AND tenant_id = ?1) = ?3"
        }
    };
    let bound = format!(
        "SELECT id FROM {table} INDEXED BY {index} WHERE id > ?4 AND {filter}
         ORDER BY id LIMIT 1 OFFSET {}",
        batch - 1
    );
    let update = if logs_phase {
        format!(
            "UPDATE attempts INDEXED BY {index} SET log_expires_ms = released_ms + {}
             WHERE id > ?4 AND id <= ?5 AND {filter}{scope}",
            effective_sql(expires, "COALESCE(attempts.repo_id, X'')"),
        )
    } else {
        format!(
            "UPDATE artifacts INDEXED BY {index}
             SET retain_until_ms = MIN(retain_until_ms, created_ms + MIN(
                 COALESCE((SELECT max_age_ms FROM artifact_classes
                     WHERE name = artifacts.class), 9223372036854775807),
                 {}))
             WHERE id > ?4 AND id <= ?5 AND {filter}{scope}",
            effective_sql(
                expires,
                "(SELECT repo_id FROM runs WHERE id = artifacts.run_id)"
            ),
        )
    };
    (bound, update)
}

pub fn finish_reapply(
    store: &crate::Store,
    d: &Deployment,
    tenant: TenantId,
    repo: Option<RepoId>,
    mut at: Reapply,
) -> Result<()> {
    let d = *d;
    while !at.done() {
        at = store
            .writer()
            .write(move |tx| reapply_step(tx, &d, tenant, repo, at, REAPPLY_BATCH))?;
    }
    Ok(())
}

/// The same for every organization, when a time of the platform has changed.
pub(crate) fn reapply_all(store: &crate::Store, d: &Deployment) -> Result<()> {
    let tenants = store.read(|conn| {
        Ok(conn
            .prepare_cached("SELECT id FROM tenants")?
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<Vec<[u8; 16]>, _>>()?)
    })?;
    for tenant in tenants {
        let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("tenant_id"))?;
        finish_reapply(store, d, tenant, None, Reapply::default())?;
    }
    Ok(())
}

/// Where a class re-application had reached: the last row id of the class, or done.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[must_use = "the rows past the first batch are re-applied by finish_class_reapply"]
pub struct ClassReapply {
    after: [u8; 16],
    done: bool,
}

impl ClassReapply {
    pub fn done(&self) -> bool {
        self.done
    }
}

/// The two statements of one class re-application step: the cursor bound and the update.
///
/// INDEXED BY pins the class's own index, so a changed class reads only its rows and never walks
/// another class's: the bound stops at `OFFSET batch - 1` and the update is confined to
/// `(after, bound]`. The effective retention is resolved per row from its tenant and repository;
/// a pinned artifact keeps its deadline. Public only so the query-plan tests can assert on it.
#[doc(hidden)]
pub fn class_reapply_sql(batch: i64) -> (String, String) {
    let bound = format!(
        "SELECT id FROM artifacts INDEXED BY artifacts_class_reapply
         WHERE id > ?2 AND class = ?1 AND pinned_ms IS NULL
         ORDER BY id LIMIT 1 OFFSET {}",
        batch - 1
    );
    let update = "UPDATE artifacts INDEXED BY artifacts_class_reapply
         SET charged_bytes = bytes * ?2,
             retain_until_ms = MIN(retain_until_ms, created_ms + MIN(?3,
                 COALESCE((SELECT MIN(COALESCE(rp.artifact_retention_ms, tp.ms), tp.ms) FROM
                    (SELECT COALESCE(
                        (SELECT artifact_retention_ms FROM storage_policies
                         WHERE tenant_id = artifacts.tenant_id AND repo_id = X''), ?4) AS ms) tp
                    LEFT JOIN storage_policies rp ON rp.tenant_id = artifacts.tenant_id
                        AND rp.repo_id = (SELECT repo_id FROM runs WHERE id = artifacts.run_id)),
                 9223372036854775807)))
         WHERE class = ?1 AND id > ?5 AND id <= ?6 AND pinned_ms IS NULL"
        .to_owned();
    (bound, update)
}

pub fn class_reapply_step(
    tx: &Transaction<'_>,
    class: &Class,
    d: &Deployment,
    at: ClassReapply,
    batch: i64,
) -> Result<ClassReapply> {
    if batch < 1 {
        return Err(Error::InvalidInput("batch"));
    }
    if at.done {
        return Ok(at);
    }
    let (bound_sql, update) = class_reapply_sql(batch);
    let bound: Option<[u8; 16]> = tx
        .prepare_cached(&bound_sql)?
        .query_row(params![class.name, at.after.as_slice()], |row| row.get(0))
        .optional()?;
    let upper = bound.unwrap_or([0xff; 16]);
    tx.prepare_cached(&update)?.execute(params![
        class.name,
        i64::from(class.weight),
        class.max_age_ms,
        d.artifact_retention_ms,
        at.after.as_slice(),
        upper.as_slice()
    ])?;
    Ok(match bound {
        Some(after) => ClassReapply { after, done: false },
        None => ClassReapply {
            after: [0; 16],
            done: true,
        },
    })
}

/// Re-applies one class's retention ceiling and weight to every artifact of it, in bounded batches.
pub fn finish_class_reapply(store: &crate::Store, d: &Deployment, class: &Class) -> Result<()> {
    let d = *d;
    let class = class.clone();
    let mut at = ClassReapply::default();
    while !at.done() {
        let step = class.clone();
        at = store
            .writer()
            .write(move |tx| class_reapply_step(tx, &step, &d, at, REAPPLY_BATCH))?;
    }
    Ok(())
}
