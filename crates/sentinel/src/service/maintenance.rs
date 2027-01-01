//! The controller's housekeeping: rows whose time is over go, a batch at a time.

use std::{
    path::PathBuf,
    sync::{Arc, mpsc},
    time::Duration,
};

use sentinel_core::{UnixMillis, vital};
use sentinel_store::{Store, setup};

const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(600);
const BACKLOG_INTERVAL: Duration = Duration::from_secs(1);
const PURGE_BATCH: u32 = 1000;
/// How long a delivery that led to no run is kept: long enough to see what became of a push, and past the time in which
/// GitHub sends one again.
const DELIVERY_RETENTION_MS: i64 = 7 * 24 * 3_600_000;

pub struct Maintenance {
    stop: mpsc::SyncSender<()>,
    thread: std::thread::JoinHandle<()>,
}

impl Maintenance {
    pub fn start(store: Arc<Store>, data_dir: PathBuf) -> std::io::Result<Maintenance> {
        let (stop, wake) = mpsc::sync_channel::<()>(0);
        let thread = vital::spawn("sentinel-maintenance", move || {
            let mut interval = MAINTENANCE_INTERVAL;
            while let Err(mpsc::RecvTimeoutError::Timeout) = wake.recv_timeout(interval) {
                super::server::retire_setup_file(&store, &data_dir);
                interval = if purge_expired(&store, PURGE_BATCH) {
                    BACKLOG_INTERVAL
                } else {
                    MAINTENANCE_INTERVAL
                };
            }
        })?;
        Ok(Maintenance { stop, thread })
    }

    pub fn stop(self) {
        drop(self.stop);
        let _ = self.thread.join();
    }
}

type Purge = fn(&Store, UnixMillis, u32) -> sentinel_store::Result<usize>;

fn purge_expired(store: &Store, batch: u32) -> bool {
    let wall = UnixMillis::now();
    // Idempotency keys are stamped by the deadline clock, so their TTL is judged on it.
    let steady = UnixMillis::steady();
    let purges: [(&str, Purge, UnixMillis); 16] = [
        ("setup", setup::purge, wall),
        ("github_app_states", sentinel_store::github_app::purge, wall),
        ("oauth", sentinel_store::oauth::purge_expired, wall),
        ("api_tokens", sentinel_store::tokens::purge_expired, wall),
        ("sessions", sentinel_store::local_auth::purge_expired, wall),
        ("sign_in", sentinel_store::sign_in::purge_expired, wall),
        ("email", sentinel_store::email::purge, wall),
        (
            "invitations",
            sentinel_store::registration::purge_expired_invitations,
            wall,
        ),
        (
            "unverified_accounts",
            sentinel_store::email::purge_unverified,
            wall,
        ),
        (
            "idempotency",
            sentinel_store::idempotency::purge_expired,
            steady,
        ),
        (
            "secret_idempotency",
            sentinel_store::secrets::purge_idempotency,
            wall,
        ),
        (
            "schedule_occurrences",
            sentinel_store::schedule::purge,
            UnixMillis(wall.0 - sentinel_store::schedule::OCCURRENCE_RETENTION_MS),
        ),
        (
            "actions_imports",
            sentinel_store::actions_imports::purge,
            UnixMillis(wall.0 - sentinel_store::actions_imports::RETENTION_MS),
        ),
        ("deliveries", purge_deliveries, wall),
        ("github_receipts", purge_receipts, wall),
        ("github_checks", purge_github_checks, wall),
    ];
    let mut backlog = false;
    for (kind, purge, now) in purges {
        match purge(store, now, batch) {
            Ok(0) => {}
            Ok(removed) => {
                backlog |= removed >= batch as usize;
                tracing::info!(event = "expired_rows_purged", kind, removed);
            }
            Err(error) => {
                tracing::warn!(event = "expired_rows_purge_failed", kind, error = %error);
            }
        }
    }
    backlog
}

fn purge_deliveries(store: &Store, now: UnixMillis, batch: u32) -> sentinel_store::Result<usize> {
    let before = UnixMillis(now.0 - DELIVERY_RETENTION_MS);
    store
        .writer()
        .write(move |tx| sentinel_store::intake::purge_settled(tx, before, batch))
}

fn purge_receipts(store: &Store, now: UnixMillis, batch: u32) -> sentinel_store::Result<usize> {
    // It keeps the receipts of the replay window by itself.
    store
        .writer()
        .write(move |tx| sentinel_store::github_events::purge_receipts(tx, now, now, batch))
}

fn purge_github_checks(
    store: &Store,
    now: UnixMillis,
    batch: u32,
) -> sentinel_store::Result<usize> {
    store
        .writer()
        .write(move |tx| sentinel_store::on_github::purge(tx, now, batch))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_maintenance_tick_purges_idempotency_records_a_batch_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let store = sentinel_store::Store::open(
            dir.path().join("m.sqlite"),
            sentinel_store::Durability::Normal,
        )
        .unwrap();
        let tenant = sentinel_core::TenantId::new();
        let now = sentinel_core::UnixMillis::now().0;
        store
            .writer()
            .write(move |tx| {
                let (repo, run) = (sentinel_core::RepoId::new(), sentinel_core::RunId::new());
                let first = sentinel_core::UnixMillis(1);
                sentinel_store::jobs::insert_tenant(tx, tenant, "acme", first)?;
                sentinel_store::jobs::insert_repo(tx, tenant, repo, "app", first)?;
                sentinel_store::jobs::insert_run(tx, tenant, repo, run, "sha", first)?;
                for (key, created) in [("a", 0), ("b", 0), ("c", 0), ("live", now)] {
                    tx.execute(
                        "INSERT INTO idempotency_keys(tenant_id, principal, route, key, fingerprint, created_ms, run_id)
                         VALUES (?1, 'p', 'r', ?2, zeroblob(16), ?3, ?4)",
                        (tenant.as_bytes().as_slice(), key, created, run.as_bytes().as_slice()),
                    )?;
                }
                Ok(())
            })
            .unwrap();
        let keys = || -> Vec<String> {
            store
                .read(|c| {
                    let mut stmt = c.prepare("SELECT key FROM idempotency_keys ORDER BY key")?;
                    let keys = stmt
                        .query_map([], |r| r.get(0))?
                        .collect::<Result<_, _>>()?;
                    Ok(keys)
                })
                .unwrap()
        };
        assert!(purge_expired(&store, 2), "a full batch means a backlog");
        assert_eq!(keys().len(), 2, "one tick removes at most one batch");
        assert!(!purge_expired(&store, 2));
        assert_eq!(keys(), ["live"]);
    }
}
