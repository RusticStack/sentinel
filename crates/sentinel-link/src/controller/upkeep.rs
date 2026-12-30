//! Storage upkeep: what retention lets go, what quotas count, and the budget of the remote cache.

use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use sentinel_core::{TenantId, UnixMillis};
use sentinel_store::{artifacts, classes, cleanup, retention, shorter, skipped};

use super::Inner;

const STORAGE_BATCH: i64 = 256;
const ORPHAN_SCAN_BUDGET: u32 = 4096;
const LOG_STAMP_ROUNDS: u32 = 16;
const LOG_EXPIRE_ROUNDS: u32 = 16;
const STORAGE_ROUNDS: u32 = 16;
/// Requests of people a pass works on, and the batches each gets.
const CLEANUPS: u32 = 16;
const CLEANUP_ROUNDS: u32 = 32;
const MAINTENANCE_RETRY_MS: i64 = 250;
/// The longest rest between two storage passes: they go by the wall clock, which can be set.
const MAINTENANCE_REST: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct Upkeep {
    pub(super) policy: Option<StoragePolicy>,
    pub(super) stopped: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct StoragePolicy {
    pub interval_ms: i64,
}

/// What one maintenance pass removed: the artifacts whose retention had passed, the logs it expired and the
/// objects it reclaimed once nothing referenced them, with the bytes those objects held.
#[derive(Clone, Copy, Debug, Default)]
struct Removed {
    artifacts: u64,
    logs: u64,
    objects: u64,
    bytes: u64,
}

impl Removed {
    const fn any(self) -> bool {
        self.artifacts + self.logs + self.objects + self.bytes > 0
    }
}

impl std::ops::AddAssign for Removed {
    fn add_assign(&mut self, other: Removed) {
        self.artifacts += other.artifacts;
        self.logs += other.logs;
        self.objects += other.objects;
        self.bytes += other.bytes;
    }
}

pub fn default_remote_cache_budget(total: u64) -> u64 {
    (total / 10).clamp(1 << 30, sentinel_cache::gc::MAX_BUDGET_BYTES)
}

impl Inner {
    /// Runs one maintenance pass; `false` when a backup holds the maintenance lock and nothing ran.
    fn storage_pass(&self, now: UnixMillis) -> bool {
        // A backup holds this while it snapshots and copies unpinned manifests/logs; the objects it names stay pinned after that hold ends.
        let Some(_maintenance) = self.objects.try_maintenance() else {
            return false;
        };
        let skipped = skipped::total();
        // A full batch means more is due: go on while the backlog lasts, a round at a time so the writer is free between them,
        // and leave what is left to the next pass.
        let mut removed = Removed::default();
        for _ in 0..STORAGE_ROUNDS {
            let objects = Arc::clone(&self.objects);
            let Ok((doomed, more, done)) = self.write(move |tx| {
                let batch = STORAGE_BATCH as u32;
                let uploads = objects.sweep_uploads(tx, now)?;
                let leases = objects.sweep_leases(tx, now)?;
                let (mut doomed, artifacts) =
                    artifacts::sweep_expired_counted(tx, &objects, now, STORAGE_BATCH)?;
                let reclaimed = objects.reclaim(tx, now, STORAGE_BATCH)?;
                let more = uploads >= batch
                    || leases >= batch
                    || artifacts as i64 >= STORAGE_BATCH
                    || i64::from(reclaimed.objects) >= STORAGE_BATCH;
                doomed.extend(reclaimed.doomed);
                Ok((
                    doomed,
                    more,
                    Removed {
                        artifacts: artifacts as u64,
                        objects: u64::from(reclaimed.objects),
                        bytes: reclaimed.bytes,
                        logs: 0,
                    },
                ))
            }) else {
                break;
            };
            removed += done;
            if !doomed.is_empty() {
                let _ = self.objects.unlink_all(self.store.writer(), doomed);
            }
            if !more {
                break;
            }
        }
        let objects = Arc::clone(&self.objects);
        if let Ok((doomed, _)) = self
            .store
            .read(move |c| objects.orphans(c, STORAGE_BATCH as u32, ORPHAN_SCAN_BUDGET))
            && !doomed.is_empty()
        {
            let _ = self.objects.unlink_all(self.store.writer(), doomed);
        }
        self.logs.close_idle(sentinel_store::logs::WRITER_IDLE);
        removed.logs = self.log_retention(now);
        removed += self.clean_ups(now);
        // What it stamps goes with the next pass.
        let (limits, outcome) = shorter::put_in_force(&self.store, &self.objects.deployment(), now);
        if let Some(limits) = limits {
            self.objects.set_deployment(limits);
        }
        if let Err(error) = outcome {
            tracing::warn!(
                event = "retention_change_failed",
                %error,
                "a shorter retention is not in force yet; the next pass retries"
            );
        }
        self.class_snapshots(now);
        if removed.any() {
            self.stats
                .artifacts_expired
                .fetch_add(removed.artifacts, Ordering::Relaxed);
            self.stats
                .logs_expired
                .fetch_add(removed.logs, Ordering::Relaxed);
            self.stats
                .objects_reclaimed
                .fetch_add(removed.objects, Ordering::Relaxed);
            self.stats
                .bytes_reclaimed
                .fetch_add(removed.bytes, Ordering::Relaxed);
            tracing::info!(
                event = "storage_removed",
                artifacts = removed.artifacts,
                logs = removed.logs,
                objects = removed.objects,
                bytes = removed.bytes,
                "the storage pass removed what a retention had passed"
            );
        }
        let passed_over = skipped::total() - skipped;
        if passed_over > 0
            && let Some(row) = skipped::last()
        {
            tracing::warn!(
                event = "maintenance_rows_skipped",
                rows = passed_over,
                table = row.table,
                key = %row.key,
                "rows a maintenance batch could not read were passed over; the database or the named manifest needs inspection"
            );
        }
        true
    }

    /// Deletes what somebody asked to have deleted. The requests take turns, a batch each, so that a large one does not keep
    /// the others waiting; what a pass does not reach is looked for anew by the next.
    fn clean_ups(&self, now: UnixMillis) -> Removed {
        let mut removed = Removed::default();
        let Ok(due) = self.store.read(|c| cleanup::due(c, now, CLEANUPS)) else {
            return removed;
        };
        let mut waiting: Vec<_> = due
            .into_iter()
            .map(|(id, scope)| (id, scope, [0; 16]))
            .collect();
        for _ in 0..CLEANUP_ROUNDS {
            waiting.retain_mut(|(id, scope, after)| {
                let Ok(batch) = self
                    .store
                    .read(|c| cleanup::batch(c, scope, *after, STORAGE_BATCH as u32))
                else {
                    return false;
                };
                *after = batch.after;
                let (id, last, objects) = (*id, batch.last, Arc::clone(&self.objects));
                let Ok(Some(taken)) =
                    self.write(move |tx| cleanup::take(tx, &objects, id, &batch, now))
                else {
                    return false;
                };
                removed.logs += taken.logs.len() as u64;
                removed.artifacts += taken.artifacts;
                for log in &taken.logs {
                    let _ = self.logs.remove(log.run, log.job, log.attempt);
                }
                if !taken.doomed.is_empty() {
                    let _ = self.objects.unlink_all(self.store.writer(), taken.doomed);
                }
                if last {
                    tracing::info!(
                        event = "storage_cleanup_done",
                        cleanup = %id,
                        "everything that somebody asked to have deleted is gone"
                    );
                }
                !last
            });
            if waiting.is_empty() {
                break;
            }
        }
        removed
    }

    /// Writes each tenant's snapshot for the current UTC day, a batch per writer transaction and up to
    /// `STORAGE_ROUNDS` batches a pass; a day larger than that resumes after its last key on the next pass, and a day
    /// already complete costs nothing until the date changes. A snapshot already there is kept, so a restart repeats no work
    /// that matters.
    fn class_snapshots(&self, now: UnixMillis) {
        let day = classes::day_of(now);
        if self.snapshot_done.load(Ordering::Relaxed) >= day {
            return;
        }
        let mut after = self
            .snapshot_resume
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .filter(|(resumed, _)| *resumed == day)
            .map(|(_, key)| key);
        for _ in 0..STORAGE_ROUNDS {
            let cursor = after;
            let Ok((seen, last)) = self
                .write(move |tx| classes::snapshot_day(tx, day, now, cursor, STORAGE_BATCH as u32))
            else {
                return;
            };
            if i64::from(seen) < STORAGE_BATCH {
                self.snapshot_done.store(day, Ordering::Relaxed);
                *self
                    .snapshot_resume
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = None;
                return;
            }
            after = last;
        }
        *self
            .snapshot_resume
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = after.map(|key| (day, key));
    }

    /// Expires the logs whose deadline passed and purges abandoned uploads; answers how many logs it expired.
    fn log_retention(&self, now: UnixMillis) -> u64 {
        let deployment = self.objects.deployment();
        if let Some(admission) = self.objects.admission() {
            admission.set_metadata_bytes(self.store.metadata_bytes());
        }
        // A row passed over for a damaged id still filled a batch slot, so it counts toward "full".
        let batch_full = |rows: usize, skipped: u64| {
            rows as i64 + (skipped::total() - skipped) as i64 >= STORAGE_BATCH
        };
        for _ in 0..LOG_STAMP_ROUNDS {
            let skipped = skipped::total();
            let Ok(rows) = self
                .store
                .read(|c| retention::unstamped(c, STORAGE_BATCH as u32))
            else {
                break;
            };
            let full = batch_full(rows.len(), skipped);
            if rows.is_empty() {
                break;
            }
            let sized: Vec<_> = rows
                .into_iter()
                .map(|r| {
                    let bytes = self.logs.stored_bytes(r.run, r.job, r.attempt);
                    (r, bytes)
                })
                .collect();
            if self
                .write(move |tx| retention::stamp(tx, &deployment, &sized))
                .is_err()
                || !full
            {
                break;
            }
        }
        let mut expired = 0;
        for _ in 0..LOG_EXPIRE_ROUNDS {
            let skipped = skipped::total();
            let Ok(due) = self
                .store
                .read(|c| retention::expiring(c, now, STORAGE_BATCH as u32))
            else {
                break;
            };
            let full = batch_full(due.len(), skipped);
            if due.is_empty() {
                break;
            }
            let Ok(done) = self.write(move |tx| retention::expire(tx, &due, now)) else {
                break;
            };
            expired += done.len() as u64;
            for log in done {
                let _ = self.logs.remove(log.run, log.job, log.attempt);
            }
            if !full {
                break;
            }
        }
        let store = &self.store;
        let _ = self.logs.sweep_dirs(STORAGE_BATCH as u32, |attempt| {
            store
                .read(|c| retention::log_gone(c, attempt))
                .unwrap_or(false)
        });
        for _ in 0..LOG_EXPIRE_ROUNDS {
            match self
                .write(move |tx| retention::purge_aborted_uploads(tx, now, STORAGE_BATCH as u32))
            {
                Ok(purged) if i64::from(purged) >= STORAGE_BATCH => {}
                _ => break,
            }
        }
        expired
    }

    pub(super) fn maintenance_loop(&self) {
        let (upkeep, changed) = &self.maintenance;
        let mut last = 0;
        let mut now = upkeep.lock().unwrap_or_else(|p| p.into_inner());
        while !now.stopped && !self.stop.load(Ordering::Acquire) {
            let rest = if let Some(policy) = now.policy {
                let interval = policy.interval_ms.max(MAINTENANCE_RETRY_MS);
                let at = UnixMillis::now().0;
                let left = last + interval - at;
                if left <= 0 {
                    drop(now);
                    // A pass a backup kept out did not happen: it is tried again soon instead of a whole interval later.
                    last = if self.storage_pass(UnixMillis(at)) {
                        at
                    } else {
                        at - interval + MAINTENANCE_RETRY_MS
                    };
                    now = upkeep.lock().unwrap_or_else(|p| p.into_inner());
                    continue;
                }
                Duration::from_millis(left.unsigned_abs()).min(MAINTENANCE_REST)
            } else {
                MAINTENANCE_REST
            };
            now = changed
                .wait_timeout(now, rest)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
    }
}

pub const REMOTE_SWEEP_INTERVAL: Duration = Duration::from_secs(10 * 60);

impl Inner {
    /// The tenant's caches give way before its artifacts do. Every bundle of the tenant's repositories leaves the
    /// controller's store, least recently served first — the order the store's own byte-budget pass evicts in, so
    /// one policy governs both — and an entry a transfer is uploading survives it. Returns the bytes freed.
    pub(super) fn evict_remote_cache(&self, tenant: TenantId) -> u64 {
        let root = self
            .remote_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let Some(root) = root else {
            return 0;
        };
        let Ok(repos) = self.store.read(|c| retention::repo_ids(c, tenant)) else {
            return 0;
        };
        if repos.is_empty() {
            return 0;
        }
        // The tenant's cache gives way entirely: nothing of it is kept while its artifacts are refused.
        let evicted = sentinel_cache::remote::evict_repos(
            &root,
            &repos,
            0,
            sentinel_cache::gc::DEFAULT_PASS_WORK,
        );
        if evicted.entries > 0 || evicted.errors > 0 {
            self.stats
                .remote_cache_freed
                .fetch_add(evicted.bytes, Ordering::Relaxed);
            tracing::info!(
                event = "tenant_cache_evicted",
                entries = evicted.entries,
                bytes = evicted.bytes,
                errors = evicted.errors,
                "a tenant at its hard storage threshold gave up its remote-cache bundles"
            );
        }
        evicted.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_store_budget_is_a_tenth_of_the_disk_within_the_shared_bounds() {
        const GIB: u64 = 1 << 30;
        assert_eq!(default_remote_cache_budget(0), GIB);
        assert_eq!(default_remote_cache_budget(100 * GIB), 10 * GIB);
        assert_eq!(
            default_remote_cache_budget(u64::MAX),
            sentinel_cache::gc::MAX_BUDGET_BYTES
        );
    }
}
