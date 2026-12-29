//! Looks for a tenant that crossed its storage threshold and tells its administrators, off the request path.
//!
//! Nothing on a request path can notice a crossing without paying for every request: usage is written by triggers
//! from artifact commits, uploads, log stamps and their expiry. So one thread looks once an interval, and does no
//! database work at all when nothing has been committed since its last look. What it finds is written in the writer
//! transaction itself (`sentinel_store::notices::record`), so a restart re-reads the arm state instead of repeating
//! a notice, and a crossing that falls back under 75 % before the next pass is never told.
//!
//! The same thread keeps the free space of the disk once an hour, whether anything was committed or not.

use std::{
    sync::{Arc, Weak},
    time::Duration,
};

use sentinel_auth::sealed::Key;
use sentinel_core::UnixMillis;
use sentinel_store::{Store, forecast, notices, objects::Objects};

/// How often an idle controller looks. A crossing is told within this long, and the pass costs one read.
pub(crate) const EVERY: Duration = Duration::from_secs(60);
/// Crossings and re-arms one round handles; the round repeats while it finds a full batch, so a deployment that
/// crosses many tenants at once catches up within the same pass without holding the writer for all of them.
const BATCH: u32 = 64;
const ROUNDS: u32 = 4;

pub(crate) fn start(
    store: Weak<Store>,
    objects: Arc<Objects>,
    key: Option<Arc<Key>>,
    every: Duration,
) -> std::io::Result<()> {
    sentinel_core::vital::spawn("sentinel-api-storage-notices", move || {
        run(&store, &objects, key, every)
    })?;
    Ok(())
}

fn run(store: &Weak<Store>, objects: &Objects, key: Option<Arc<Key>>, every: Duration) {
    // The generation of the last pass: while nothing is committed it cannot have crossed, so the pass is one load.
    let mut seen = u64::MAX;
    let mut sampled = i64::MIN;
    loop {
        std::thread::sleep(every);
        let Some(store) = store.upgrade() else {
            return;
        };
        let hour = UnixMillis::now().0 / 3_600_000;
        if hour != sampled {
            match sample(&store, objects, key.clone()) {
                Ok(()) => sampled = hour,
                Err(error) => tracing::warn!(
                    event = "disk_forecast_failed",
                    %error,
                    "the free space of this hour was not kept; the next pass retries"
                ),
            }
        }
        let generation = store.changes().generation();
        if generation == seen {
            continue;
        }
        match pass(&store, objects, key.clone()) {
            Ok(()) => seen = generation,
            Err(error) => tracing::warn!(
                event = "storage_notices_failed",
                %error,
                "the storage-notice pass failed; the next one retries"
            ),
        }
    }
}

/// Keeps the free space of the hour, and warns when the disk will soon be full.
fn sample(store: &Store, objects: &Objects, key: Option<Arc<Key>>) -> sentinel_store::Result<()> {
    let Some(admission) = objects.admission() else {
        return Ok(());
    };
    let (free, stop, now) = (admission.free(), admission.stops_at(), UnixMillis::now());
    let near = store
        .writer()
        .write(move |tx| forecast::sample(tx, key.as_deref(), free, stop, now))?;
    if let Some(near) = near {
        tracing::warn!(
            event = "disk_filling",
            hours = (near.full.0 - now.0) / 3_600_000,
            bytes_per_day = near.bytes_per_day,
            free_bytes = free,
            "at the present rate the disk is full within a week"
        );
    }
    Ok(())
}

fn pass(store: &Store, objects: &Objects, key: Option<Arc<Key>>) -> sentinel_store::Result<()> {
    let deployment = objects.deployment();
    for _ in 0..ROUNDS {
        let crossings = store.read(|c| notices::crossings(c, &deployment, BATCH))?;
        let full = crossings.len() as u32 >= BATCH;
        for crossing in crossings {
            let (key, now) = (key.clone(), UnixMillis::now());
            store.writer().write(move |tx| {
                notices::record(tx, key.as_deref(), &deployment, &crossing, now)
            })?;
        }
        if !full {
            break;
        }
    }
    for _ in 0..ROUNDS {
        let recovered = store.read(|c| notices::recovered(c, &deployment, BATCH))?;
        let full = recovered.len() as u32 >= BATCH;
        if recovered.is_empty() {
            break;
        }
        store
            .writer()
            .write(move |tx| notices::rearm(tx, &recovered))?;
        if !full {
            break;
        }
    }
    Ok(())
}
