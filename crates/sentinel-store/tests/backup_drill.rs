//! Ignored by default: run on the verification VPS with SENTINEL_DRILL_DIR on the disk under test.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use sentinel_auth::secret::Secret;
use sentinel_core::{
    PoolId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions as P, Principal},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion};
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind, provisioning},
    backup,
    dispatch::{self, Capacity},
    jobs,
    logs::LogStore,
    objects::{Expect, Objects},
    runs, tenancy,
    workers::{self, Presentation},
};

const RUNS: u32 = 20_000;
// 1 MiB objects; SENTINEL_DRILL_BIG overrides it (102400 is the 100 GiB objective, which needs three times that in free disk).
const BIG_DEFAULT: u32 = 2_048;
const SMALL: u32 = 1_000;
const LOGS: u32 = 200;
// Each frame stays under `MAX_LOG_FRAME_BYTES`.
const LOG_FRAMES: u64 = 128;

fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn mib(bytes: u64) -> f64 {
    (bytes as f64 / (1u64 << 20) as f64 * 10.0).round() / 10.0
}

fn maintenance_probe(objects: &Arc<Objects>) -> (Arc<AtomicBool>, std::thread::JoinHandle<u128>) {
    let stop = Arc::new(AtomicBool::new(false));
    let objects = Arc::clone(objects);
    let stopped = Arc::clone(&stop);
    let probe = std::thread::spawn(move || {
        let mut blocked_since: Option<Instant> = None;
        let mut blocked = 0u128;
        while !stopped.load(Ordering::Relaxed) {
            if let Some(guard) = objects.try_maintenance() {
                drop(guard);
                if let Some(start) = blocked_since.take() {
                    blocked += start.elapsed().as_nanos();
                }
            } else if blocked_since.is_none() {
                blocked_since = Some(Instant::now());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        if let Some(start) = blocked_since.take() {
            blocked += start.elapsed().as_nanos();
        }
        blocked
    });
    (stop, probe)
}

fn probe_ms(stop: Arc<AtomicBool>, probe: std::thread::JoinHandle<u128>) -> u128 {
    stop.store(true, Ordering::Relaxed);
    probe.join().unwrap() / 1_000_000
}

#[test]
#[ignore = "the backup restore drill: minutes and gigabytes; run on the verification VPS"]
fn drill() {
    let big: u32 = std::env::var("SENTINEL_DRILL_BIG")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(BIG_DEFAULT);
    let root_dir = std::env::var_os("SENTINEL_DRILL_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let temp = tempfile::tempdir_in(&root_dir).unwrap();
    let data = temp.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let store = Arc::new(Store::open(data.join("metadata.sqlite"), Durability::Full).unwrap());
    let objects = Arc::new(Objects::open(&data).unwrap());
    let logs = LogStore::open(data.join("logs")).unwrap();
    let (root, tenant, repo, pool, worker) = (
        UserId::new(),
        TenantId::new(),
        RepoId::new(),
        PoolId::new(),
        WorkerId::new(),
    );
    let now = UnixMillis::now();
    store
        .writer()
        .write(move |tx| {
            provisioning::insert_human(tx, root, "Root", true, now)?;
            auth::create_namespace(
                tx,
                Principal::new(root, P::ALL, None, None),
                tenant,
                Namespace::parse("acme").unwrap(),
                NamespaceKind::Organization,
                now,
            )?;
            jobs::insert_repo(tx, tenant, repo, "app", now)?;
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                pool,
                "b",
                tenancy::PoolKind::Dedicated(tenant),
                now,
            )?;
            let issued = workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, now)?;
            let mut text = String::new();
            issued.secret.expose(&mut text);
            workers::enroll(
                tx,
                &Secret::parse(&text).unwrap(),
                Presentation {
                    worker,
                    fingerprint: Secret::generate().digest(),
                    name: "w",
                    negotiated: Negotiated {
                        protocol: ProtocolVersion(1),
                        capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                        arch: Arch::X86_64,
                    },
                },
                now,
            )?;
            dispatch::report_capacity(
                tx,
                worker,
                Capacity {
                    cpu_millis: 1 << 30,
                    memory_bytes: 1 << 50,
                    disk_bytes: 64 << 30,
                },
            )
        })
        .unwrap();

    let spec = RunSpec::new(
        PinnedSource::new("https://github.com/o/r.git", "0123456789abcdef0123456789abcdef01234567", Some("main")).unwrap(),
        compile_str("schema: 1\non: [push]\njobs:\n  build:\n    image: alpine:3\n    steps: [{ id: s, run: 'true' }]\n").unwrap(),
    )
    .unwrap();
    for _ in 0..RUNS / 1_000 {
        let spec = spec.clone();
        store
            .writer()
            .write(move |tx| {
                for _ in 0..1_000 {
                    let ids = runs::create_run(tx, tenant, repo, RunId::new(), &spec, now)?;
                    runs::resolve_image(
                        tx,
                        tenant,
                        ids[0],
                        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "linux/amd64",
                    )?;
                }
                Ok(())
            })
            .unwrap();
    }
    let line = bytes(7, 31 * 1024 - 1);
    for _ in 0..LOGS {
        let offer = store
            .writer()
            .write(move |tx| {
                let offer =
                    dispatch::place(tx, worker, pool, dispatch::DEFAULT_LEASE_MS, now)?.unwrap();
                tx.execute(
                    "UPDATE attempts SET released_ms = ?2 WHERE id = ?1",
                    (offer.attempt.as_bytes().as_slice(), now.0),
                )?;
                Ok(offer)
            })
            .unwrap();
        let run = store
            .read(|c| sentinel_store::lookup::job_run(c, offer.job))
            .unwrap();
        for seq in 1..=LOG_FRAMES {
            let mut text = line.clone();
            text.push(b'\n');
            logs.append_deferred(
                run,
                offer.job,
                offer.attempt,
                &sentinel_protocol::logs::Frame {
                    seq,
                    step: 0,
                    stream: sentinel_protocol::logs::Stream::Stdout,
                    bytes: text,
                },
            )
            .unwrap();
        }
        logs.finish(run, offer.job, offer.attempt, LOG_FRAMES, &[])
            .unwrap();
    }
    // The fixture's object payloads are immutable once written, so stage them beside one another and commit
    // the rows in bounded batches. The drill measures backup and restore, not the one-object-at-a-time setup cost.
    let setup_started = Instant::now();
    let total = usize::try_from(big + SMALL).unwrap();
    let workers = total
        .min(8)
        .min(
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
        )
        .max(1);
    let next = AtomicUsize::new(0);
    let mut indexed = Vec::new();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..workers {
            handles.push(scope.spawn(|| {
                let mut local = Vec::new();
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= total {
                        break;
                    }
                    let body = bytes(
                        i as u64 + 1,
                        if (i as u32) < big { 1 << 20 } else { 4 << 10 },
                    );
                    let staged = objects
                        .stage(tenant, body.as_slice(), u64::MAX, Expect::default())
                        .unwrap();
                    local.push((i, staged));
                }
                local
            }));
        }
        for handle in handles {
            indexed.extend(handle.join().unwrap());
        }
    });
    indexed.sort_by_key(|(i, _)| *i);
    let mut staged: Vec<_> = indexed.into_iter().map(|(_, staged)| staged).collect();
    while !staged.is_empty() {
        let chunk: Vec<_> = staged.drain(..staged.len().min(512)).collect();
        let o = Arc::clone(&objects);
        store
            .writer()
            .write(move |tx| {
                for staged in chunk {
                    o.commit(tx, &staged)?;
                }
                Ok(())
            })
            .unwrap();
    }
    let setup_ms = setup_started.elapsed().as_millis();
    std::thread::sleep(std::time::Duration::from_secs(5));
    let metadata_bytes = store.metadata_bytes();

    let target = temp.path().join("backups");
    let (stop, probe) = maintenance_probe(&objects);
    let t = Instant::now();
    let full = backup::create(
        &store,
        &objects,
        &data,
        &target,
        "drill",
        backup::Made::BySchedule,
    )
    .unwrap();
    let full_ms = t.elapsed().as_millis();
    let full_maintenance_blocked_ms = probe_ms(stop, probe);
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    let (stop, probe) = maintenance_probe(&objects);
    let t = Instant::now();
    let incremental = backup::create(
        &store,
        &objects,
        &data,
        &target,
        "drill",
        backup::Made::BySchedule,
    )
    .unwrap();
    let incremental_ms = t.elapsed().as_millis();
    let incremental_maintenance_blocked_ms = probe_ms(stop, probe);
    let t = Instant::now();
    let check = backup::verify(&target, &full.id).unwrap();
    let verify_ms = t.elapsed().as_millis();
    assert!(check.ok(), "{check:?}");

    let restored = temp.path().join("restored");
    let t = Instant::now();
    let report =
        backup::restore(&backup::Source::open(&target), &full.id, &restored, None).unwrap();
    let restore_ms = t.elapsed().as_millis();
    let t = Instant::now();
    let reopened = Store::open(restored.join("metadata.sqlite"), Durability::Full).unwrap();
    let reobjects = Objects::open(&restored).unwrap();
    let recovery = reopened.read(|c| reobjects.recover(c)).unwrap();
    let open_ms = t.elapsed().as_millis();
    assert!(
        recovery.missing.is_empty() && recovery.corrupt.is_empty(),
        "{recovery:?}"
    );
    assert_eq!(report.objects, u64::from(big + SMALL));
    assert!(report.log_files >= u64::from(LOGS) * 2);

    // Keep only the incremental backup. Even when no shared object becomes collectable, prune must walk the kept
    // snapshot's object, manifest and log sets once; this times that maintenance pass on the full-scale dataset.
    let t = Instant::now();
    let pruned = backup::prune(&target, backup::Made::BySchedule, 1).unwrap();
    let prune_ms = t.elapsed().as_millis();
    assert_eq!(pruned.backups.len(), 1, "{pruned:?}");

    // The restore is an I/O-bound copy, so its rate per GiB carries over to the objective's size.
    let gib = (u64::from(big) * (1 << 20) + u64::from(SMALL) * (4 << 10) + full.log_bytes_copied)
        as f64
        / (1u64 << 30) as f64;
    let restore_s_per_gib = (restore_ms + open_ms) as f64 / 1_000.0 / gib;
    let load = std::fs::read_to_string("/proc/pressure/cpu")
        .ok()
        .and_then(|p| p.lines().next().map(str::to_owned));
    println!(
        "{}",
        serde_json::json!({
            "record": "r04-backup-drill",
            "date_ms": UnixMillis::now().0,
            "dataset": {
                "runs": RUNS,
                "objects": big + SMALL,
                "object_mib": mib(u64::from(big) * (1 << 20) + u64::from(SMALL) * (4 << 10)),
                "logs": LOGS,
                "log_mib_copied": mib(full.log_bytes_copied),
                "metadata_mib": mib(metadata_bytes),
                "snapshot_mib": mib(full.metadata_bytes),
            },
            "setup_ms": setup_ms,
            "full_backup_ms": full_ms,
            "full_maintenance_blocked_ms": full_maintenance_blocked_ms,
            "incremental_backup_ms": incremental_ms,
            "incremental_maintenance_blocked_ms": incremental_maintenance_blocked_ms,
            "incremental_objects_copied": incremental.objects_copied,
            "verify_ms": verify_ms,
            "prune_ms": prune_ms,
            "restore_copy_ms": restore_ms,
            "restore_open_and_recover_ms": open_ms,
            "restore_total_ms": restore_ms + open_ms,
            "data_gib": (gib * 100.0).round() / 100.0,
            "restore_s_per_gib": (restore_s_per_gib * 100.0).round() / 100.0,
            "rto_100gib_extrapolated_s": (restore_s_per_gib * 100.0).round(),
            "cpu_pressure": load,
        })
    );
}
