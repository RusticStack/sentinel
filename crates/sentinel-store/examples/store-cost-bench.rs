//! Cost of three store maintenance paths the design leans on: the batched retention re-apply, the WAL
//! checkpoint under readers that hold snapshots, and the free-capacity read beside a long attempt history. A fourth
//! mode sizes the prepared-statement cache.
//!
//! Every mode goes through the real `sentinel_store` code on a real `Store` under `--dir`, and the bench prints
//! one `sentinel-bench/store-cost/1` JSON line (`docs/benchmarking.md#store-cost`). `bench/store-cost.sh` adds the
//! `build` and `host` stamp; run it through that script for a committed record.
//!
//!     cargo run --release -p sentinel-store --example store-cost-bench -- --dir /var/tmp/store-cost --modes reapply
//!
//! Modes (`--modes`, comma separated, default the first three):
//!
//! - `reapply`: `retention::reapply_step` over `--rows` released attempts and as many runner-mode
//!   artifacts, once per batch size in `--batches`
//!   (the last one is the whole table: the unbatched case). Each batch is its own writer transaction, so the longest
//!   step is the longest the single writer is held; the record carries the step count, the total, the longest step
//!   and the `EXPLAIN QUERY PLAN` text of the two statements for each batch size.
//! - `checkpoint`: `Store::checkpoint` after `--wal-rows` rows of writes, with 0 and each of `--readers` read
//!   transactions that began before the writes and stay open. A checkpoint blocked by a reader is `partial` after
//!   the store's own budget; the record counts the outcomes and times each call.
//! - `capacity`: `dispatch::free_capacity` for a worker with one live attempt, beside each of `--history` released
//!   attempts on the same host, to show whether the read grows with history.
//! - `statements`: one job from the creation of its run to its recorded outcome with the passes the controller makes
//!   beside it, on the writer connection, and the matching reads on a reader, once per statement-cache size in
//!   `--caches` (the last one must hold them all). The record carries how many distinct statements each connection
//!   keeps, what they weigh and the time of a cycle, commits left out.
//!
//! The table sizes are built from one real attempt per table by copying its row, so the bench stays right when a
//! migration adds a column. A round runs every case once; the case order reverses every round (ABBA). `--max-gib`
//! refuses a combination whose estimated size is above it before anything is written. The bench removes everything
//! it creates under `--dir`.

use std::{
    fs,
    hint::black_box,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, Transaction, params_from_iter, types::Null};
use sentinel_auth::secret::Secret;
use sentinel_core::{
    AttemptId, Event, PoolId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions as P, Principal},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion};
use sentinel_store::{
    Checkpointed, Durability, Store, artifacts,
    auth::{self, Authority, NamespaceKind, provisioning},
    checks,
    dispatch::{self, Capacity},
    feed, history, intake, jobs, locks, outcomes, poll, provenance,
    retention::{self, Deployment, Reapply},
    runs, schedule, status,
    tenancy::{self, PoolKind},
    views,
    workers::{self, Presentation},
};

const NOW: UnixMillis = UnixMillis(1_800_000_000_000);
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// What one copied attempt row costs in the database and its indexes, rounded up: the size estimate behind `--max-gib`.
const ROW_BYTES: u64 = 512;
const MODES: [&str; 4] = ["reapply", "checkpoint", "capacity", "statements"];

struct Args {
    dir: PathBuf,
    modes: Vec<&'static str>,
    rounds: usize,
    rows: u64,
    batches: Vec<i64>,
    readers: Vec<usize>,
    wal_rows: u64,
    history: Vec<u64>,
    calls: usize,
    caches: Vec<usize>,
    seed: u64,
    max_gib: f64,
}

fn parse() -> Result<Args, String> {
    let mut args = Args {
        dir: PathBuf::new(),
        modes: MODES[..3].to_vec(),
        rounds: 5,
        rows: 100_000,
        batches: vec![64, 512, 8192],
        readers: vec![1, 4],
        wal_rows: 2_000,
        history: vec![1_000, 10_000, 100_000],
        calls: 2_000,
        caches: vec![16, 32, 64, 128, 256, 1024],
        seed: 1,
        max_gib: 4.0,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = |name: &str| it.next().ok_or(format!("{name} needs a value"));
        match flag.as_str() {
            "--dir" => args.dir = PathBuf::from(value("--dir")?),
            "--modes" => {
                let wanted = value("--modes")?;
                let mut modes = Vec::new();
                for name in wanted.split(',') {
                    modes.push(
                        MODES
                            .iter()
                            .copied()
                            .find(|m| *m == name)
                            .ok_or(format!("unknown mode {name:?}"))?,
                    );
                }
                args.modes = MODES
                    .iter()
                    .copied()
                    .filter(|m| modes.contains(m))
                    .collect();
            }
            "--rounds" => args.rounds = number(&value("--rounds")?)?,
            "--rows" => args.rows = number(&value("--rows")?)?,
            "--batches" => args.batches = list(&value("--batches")?)?,
            "--readers" => args.readers = list(&value("--readers")?)?,
            "--wal-rows" => args.wal_rows = number(&value("--wal-rows")?)?,
            "--history" => args.history = list(&value("--history")?)?,
            "--caches" => args.caches = list(&value("--caches")?)?,
            "--calls" => args.calls = number(&value("--calls")?)?,
            "--seed" => args.seed = number(&value("--seed")?)?,
            "--max-gib" => args.max_gib = number(&value("--max-gib")?)?,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if args.dir.as_os_str().is_empty() {
        return Err("--dir is required: it must sit on the file system under test".into());
    }
    if args.modes.is_empty()
        || args.rounds == 0
        || args.rows == 0
        || args.batches.is_empty()
        || args.batches.contains(&0)
        || args.readers.is_empty()
        || args.history.is_empty()
        || args.history.contains(&0)
        || args.calls == 0
        || args.caches.is_empty()
        || args.wal_rows == 0
    {
        return Err("--modes, --rounds, --rows, --batches, --readers, --history, --calls, --caches and --wal-rows must be positive".into());
    }
    let biggest = args
        .rows
        .max(args.history.iter().copied().max().unwrap_or(0));
    // The re-apply fixture carries one artifact row beside every attempt row.
    let estimate =
        biggest.saturating_mul(ROW_BYTES).saturating_mul(2) as f64 / f64::from(1u32 << 30);
    if estimate > args.max_gib {
        return Err(format!(
            "{biggest} rows are about {estimate:.2} GiB, above --max-gib {}",
            args.max_gib
        ));
    }
    Ok(args)
}

fn number<T: std::str::FromStr>(text: &str) -> Result<T, String> {
    text.trim()
        .parse()
        .map_err(|_| format!("{text:?} is not a number"))
}

fn list<T: std::str::FromStr>(text: &str) -> Result<Vec<T>, String> {
    text.split(',').map(number).collect()
}

fn err<E: std::fmt::Debug>(what: &'static str) -> impl FnOnce(E) -> String {
    move |e| format!("{what}: {e:?}")
}

struct World {
    store: Store,
    pool: PoolId,
    tenant: TenantId,
    repo: RepoId,
    run: RunId,
    user: UserId,
    worker: WorkerId,
    /// A released attempt whose log expiry is stamped: the row `grow_history` multiplies.
    template: AttemptId,
}

fn spec() -> Result<RunSpec, String> {
    RunSpec::new(
        PinnedSource::new("https://github.com/o/r.git", SHA, Some("main")).map_err(err("source"))?,
        compile_str(
            "schema: 1\non: [push]\njobs:\n  build:\n    image: alpine:3\n    steps: [{ id: s, run: 'true' }]\n",
        )
        .map_err(err("pipeline"))?,
    )
    .map_err(err("spec"))
}

fn world(path: &Path) -> Result<World, String> {
    let store = Store::open(path.join("metadata.sqlite"), Durability::Full).map_err(err("open"))?;
    let (root, tenant, repo, pool, worker) = (
        UserId::new(),
        TenantId::new(),
        RepoId::new(),
        PoolId::new(),
        WorkerId::new(),
    );
    let d = Deployment::default();
    let (released_run, live_run) = (RunId::new(), RunId::new());
    let (released_spec, live_spec) = (spec()?, spec()?);
    let template = store
        .writer()
        .write(move |tx| {
            provisioning::insert_human(tx, root, "Root", true, NOW)?;
            let platform = Principal::new(root, P::ALL, None, None);
            auth::create_namespace(
                tx,
                platform,
                tenant,
                Namespace::parse("acme").ok_or(sentinel_store::Error::InvalidInput("namespace"))?,
                NamespaceKind::Organization,
                NOW,
            )?;
            jobs::insert_repo(tx, tenant, repo, "app", NOW)?;
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                pool,
                "builders",
                PoolKind::Dedicated(tenant),
                NOW,
            )?;
            retention::install(tx, &d)?;
            let issued = workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, NOW)?;
            let mut text = String::new();
            issued.secret.expose(&mut text);
            workers::enroll(
                tx,
                &Secret::parse(&text).ok_or(sentinel_store::Error::InvalidInput("secret"))?,
                Presentation {
                    worker,
                    fingerprint: Secret::generate().digest(),
                    name: "w",
                    negotiated: Negotiated {
                        protocol: ProtocolVersion(4),
                        capabilities: Capabilities::REQUIRED,
                        arch: Arch::X86_64,
                    },
                },
                NOW,
            )?;
            dispatch::report_capacity(
                tx,
                worker,
                Capacity {
                    cpu_millis: 64_000,
                    memory_bytes: 256 << 30,
                    disk_bytes: 0,
                },
            )?;
            let place = |run: RunId, spec: &RunSpec| -> sentinel_store::Result<AttemptId> {
                let ids = runs::create_run(tx, tenant, repo, run, spec, NOW)?;
                runs::resolve_image(tx, tenant, ids[0], DIGEST, "linux/amd64")?;
                let offer = dispatch::place(tx, worker, pool, dispatch::DEFAULT_LEASE_MS, NOW)?
                    .ok_or(sentinel_store::Error::NotFound)?;
                Ok(offer.attempt)
            };
            let released = place(released_run, &released_spec)?;
            tx.execute(
                "UPDATE attempts SET released_ms = ?2 WHERE id = ?1",
                rusqlite::params![released.as_bytes().as_slice(), NOW.0],
            )?;
            place(live_run, &live_spec)?;
            Ok(released)
        })
        .map_err(err("fixture"))?;
    // Stamp the released attempt so its log expiry is set, the state a re-apply works on.
    let rows = store
        .read(|c| retention::unstamped(c, 16))
        .map_err(err("unstamped"))?
        .into_iter()
        .map(|r| (r, 1_024u64))
        .collect::<Vec<_>>();
    if rows.len() != 1 {
        return Err(format!(
            "expected one released attempt to stamp, found {}",
            rows.len()
        ));
    }
    store
        .writer()
        .write(move |tx| retention::stamp(tx, &d, &rows))
        .map_err(err("stamp"))?;
    Ok(World {
        store,
        pool,
        tenant,
        repo,
        run: released_run,
        user: root,
        worker,
        template,
    })
}

/// Grows the released history to `total` attempts by copying the template row; every column but the id and the
/// fence comes from the template, whatever the schema's columns are today.
fn grow_history(w: &World, total: u64) -> Result<(), String> {
    let template = w.template;
    w.store
        .writer()
        .raw(move |conn| {
            let have: i64 = conn.query_row(
                "SELECT COUNT(*) FROM attempts WHERE released_ms IS NOT NULL",
                [],
                |r| r.get(0),
            )?;
            let need = i64::try_from(total).unwrap_or(i64::MAX) - have;
            if need <= 0 {
                return Ok(());
            }
            let columns: Vec<String> = conn
                .prepare("SELECT name FROM pragma_table_info('attempts')")?
                .query_map([], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            let target = columns
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            let source = columns
                .iter()
                .map(|c| match c.as_str() {
                    "id" => "randomblob(16)".to_owned(),
                    "fence" => format!("n.i + {have} + 1000000"),
                    other => format!("a.{other}"),
                })
                .collect::<Vec<_>>()
                .join(", ");
            conn.execute(
                &format!(
                    "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
                     INSERT INTO attempts({target}) SELECT {source} FROM attempts a, n WHERE a.id = ?2"
                ),
                rusqlite::params![need, template.as_bytes().as_slice()],
            )?;
            Ok(())
        })
        .map_err(err("grow history"))
}

/// Grows run-level artifacts to `total` rows. One real insert establishes every trigger-owned column,
/// then the row is copied like the attempt history under names of its own. Re-application scans and updates these rows whether or not their
/// retention value changes, so repeated rounds need no reset.
fn grow_artifacts(w: &World, total: u64) -> Result<(), String> {
    let (tenant, run, user) = (w.tenant, w.run, w.user);
    w.store
        .writer()
        .write(move |tx| {
            let have: i64 = tx.query_row(
                "SELECT COUNT(*) FROM artifacts WHERE tenant_id = ?1 AND run_id = ?2",
                rusqlite::params![tenant.as_bytes().as_slice(), run.as_bytes().as_slice()],
                |r| r.get(0),
            )?;
            if have == 0 {
                let charge = artifacts::charge(tx, None, 1)?;
                artifacts::record_upload(
                    tx,
                    tenant,
                    run,
                    "artifact",
                    &charge,
                    1,
                    1,
                    1,
                    UnixMillis(NOW.0 + 86_400_000),
                    user,
                    NOW,
                )?;
            }
            let have: i64 = tx.query_row(
                "SELECT COUNT(*) FROM artifacts WHERE tenant_id = ?1 AND run_id = ?2",
                rusqlite::params![tenant.as_bytes().as_slice(), run.as_bytes().as_slice()],
                |r| r.get(0),
            )?;
            let need = i64::try_from(total).unwrap_or(i64::MAX) - have;
            if need <= 0 {
                return Ok(());
            }
            let columns: Vec<String> = tx
                .prepare("SELECT name FROM pragma_table_info('artifacts')")?
                .query_map([], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            let target = columns
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            let source = columns
                .iter()
                .map(|c| match c.as_str() {
                    "id" => "randomblob(16)".to_owned(),
                    "name" => format!("a.name || '-' || (n.i + {have})"),
                    other => format!("a.{other}"),
                })
                .collect::<Vec<_>>()
                .join(", ");
            tx.execute(
                &format!(
                    "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
                     INSERT INTO artifacts({target})
                     SELECT {source} FROM (
                         SELECT * FROM artifacts WHERE tenant_id = ?2 AND run_id = ?3 AND name = 'artifact'
                     ) a, n"
                ),
                rusqlite::params![
                    need,
                    tenant.as_bytes().as_slice(),
                    run.as_bytes().as_slice()
                ],
            )?;
            Ok(())
        })
        .map_err(err("grow artifacts"))
}

fn median(sorted: &[u64]) -> u64 {
    sorted[sorted.len() / 2]
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    // Nearest rank.
    let rank = ((p * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len());
    sorted[rank - 1]
}

fn abba<T: Copy>(round: usize, cases: &[T]) -> Vec<T> {
    let mut order = cases.to_vec();
    if round % 2 == 1 {
        order.reverse();
    }
    order
}

fn plans(conn: &Connection, batch: i64) -> Result<serde_json::Value, String> {
    let mut out = serde_json::Map::new();
    for (name, logs) in [("attempts", true), ("artifacts", false)] {
        let column = if logs {
            "log_retention_ms"
        } else {
            "artifact_retention_ms"
        };
        let (bound, update) = retention::reapply_sql(logs, false, column, batch);
        for (kind, sql) in [("bound", bound), ("update", update)] {
            let mut stmt = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .map_err(err("explain"))?;
            let nulls = vec![Null; stmt.parameter_count()];
            let rows: Vec<String> = stmt
                .query_map(params_from_iter(nulls), |r| r.get::<_, String>(3))
                .map_err(err("explain"))?
                .collect::<Result<_, _>>()
                .map_err(err("explain"))?;
            out.insert(format!("{name}_{kind}"), serde_json::json!(rows));
        }
    }
    Ok(serde_json::Value::Object(out))
}

fn reapply(args: &Args, w: &World) -> Result<serde_json::Value, String> {
    grow_history(w, args.rows)?;
    grow_artifacts(w, args.rows)?;
    let d = Deployment::default();
    let whole = i64::try_from(args.rows).unwrap_or(i64::MAX);
    let mut cases: Vec<i64> = args.batches.clone();
    cases.push(whole);
    let mut samples: Vec<Vec<(u64, u64, usize)>> = cases.iter().map(|_| Vec::new()).collect();
    let mut order_log = Vec::new();
    for round in 0..args.rounds {
        let order = abba(round, &(0..cases.len()).collect::<Vec<_>>());
        order_log.push(order.iter().map(|&i| cases[i]).collect::<Vec<_>>());
        for i in order {
            let (tenant, batch) = (w.tenant, cases[i]);
            let mut at = Reapply::default();
            let (mut longest, mut steps) = (0u64, 0usize);
            let started = Instant::now();
            while !at.done() {
                let step = Instant::now();
                at = w
                    .store
                    .writer()
                    .write(move |tx| retention::reapply_step(tx, &d, tenant, None, at, batch))
                    .map_err(err("reapply"))?;
                longest = longest.max(step.elapsed().as_nanos() as u64);
                steps += 1;
            }
            samples[i].push((started.elapsed().as_nanos() as u64, longest, steps));
        }
    }
    let plan_text = w
        .store
        .read(|c| Ok(plans(c, 512)))
        .map_err(err("plans"))??;
    let results: Vec<serde_json::Value> = cases
        .iter()
        .zip(&samples)
        .map(|(&batch, s)| {
            let mut total: Vec<u64> = s.iter().map(|x| x.0).collect();
            total.sort_unstable();
            let mut longest: Vec<u64> = s.iter().map(|x| x.1).collect();
            longest.sort_unstable();
            serde_json::json!({
                "batch": batch,
                "unbatched": batch == whole,
                "steps": s.first().map_or(0, |x| x.2),
                "total_ns": s.iter().map(|x| x.0).collect::<Vec<_>>(),
                "median_total_ns": median(&total),
                "longest_step_ns": s.iter().map(|x| x.1).collect::<Vec<_>>(),
                "median_longest_step_ns": median(&longest),
                "max_longest_step_ns": longest[longest.len() - 1],
            })
        })
        .collect();
    Ok(serde_json::json!({
        "rows": args.rows,
        "phases": ["logs", "artifacts"],
        "artifact_rows": args.rows,
        "order": order_log,
        "results": results,
        "plans_batch_512": plan_text,
    }))
}

fn checkpoint(args: &Args, w: &World, dir: &Path) -> Result<serde_json::Value, String> {
    w.store
        .writer()
        .raw(|conn| {
            conn.execute_batch("CREATE TABLE IF NOT EXISTS bench_wal(id INTEGER PRIMARY KEY, payload BLOB NOT NULL)")?;
            Ok(())
        })
        .map_err(err("wal table"))?;
    let path = dir.join("metadata.sqlite");
    let mut cases: Vec<usize> = vec![0];
    cases.extend(args.readers.iter().copied());
    let mut samples: Vec<Vec<(u64, bool)>> = cases.iter().map(|_| Vec::new()).collect();
    let mut order_log = Vec::new();
    let mut rng = args.seed;
    for round in 0..args.rounds {
        let order = abba(round, &(0..cases.len()).collect::<Vec<_>>());
        order_log.push(order.iter().map(|&i| cases[i]).collect::<Vec<_>>());
        for i in order {
            // Settle whatever earlier cases left, then open the snapshots, then write.
            let _ = w.store.checkpoint();
            let mut held = Vec::new();
            for _ in 0..cases[i] {
                let conn = Connection::open(&path).map_err(err("reader"))?;
                conn.execute_batch("BEGIN; SELECT COUNT(*) FROM bench_wal;")
                    .map_err(err("snapshot"))?;
                held.push(conn);
            }
            let rows = args.wal_rows;
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let fill = (rng >> 56) as u8;
            w.store
                .writer()
                .write(move |tx| {
                    let payload = vec![fill; 1024];
                    let mut stmt =
                        tx.prepare_cached("INSERT INTO bench_wal(payload) VALUES (?1)")?;
                    for _ in 0..rows {
                        stmt.execute([&payload])?;
                    }
                    Ok(())
                })
                .map_err(err("wal writes"))?;
            let started = Instant::now();
            let outcome = w.store.checkpoint().map_err(err("checkpoint"))?;
            let took = started.elapsed().as_nanos() as u64;
            samples[i].push((took, outcome == Checkpointed::Complete));
            drop(held);
        }
    }
    let results: Vec<serde_json::Value> = cases
        .iter()
        .zip(&samples)
        .map(|(&readers, s)| {
            let mut ns: Vec<u64> = s.iter().map(|x| x.0).collect();
            ns.sort_unstable();
            serde_json::json!({
                "readers_holding_snapshots": readers,
                "checkpoint_ns": s.iter().map(|x| x.0).collect::<Vec<_>>(),
                "median_ns": median(&ns),
                "max_ns": ns[ns.len() - 1],
                "complete": s.iter().filter(|x| x.1).count(),
                "partial": s.iter().filter(|x| !x.1).count(),
            })
        })
        .collect();
    Ok(serde_json::json!({
        "wal_rows_per_checkpoint": args.wal_rows,
        "payload_bytes": 1024,
        "order": order_log,
        "results": results,
    }))
}

fn capacity(args: &Args, w: &World) -> Result<serde_json::Value, String> {
    let mut sizes = args.history.clone();
    sizes.sort_unstable();
    let mut samples: Vec<Vec<u64>> = sizes.iter().map(|_| Vec::new()).collect();
    let mut rows_seen = Vec::new();
    // History only grows, so the cases run smallest first; the round order is still ABBA over the sizes that exist.
    for (i, &size) in sizes.iter().enumerate() {
        grow_history(w, size)?;
        let released: i64 = w
            .store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM attempts WHERE released_ms IS NOT NULL",
                    [],
                    |r| r.get(0),
                )?)
            })
            .map_err(err("count"))?;
        rows_seen.push(released);
        let worker = w.worker;
        for _ in 0..args.rounds {
            let mut ns = Vec::with_capacity(args.calls);
            w.store
                .read(|conn| {
                    for _ in 0..3 {
                        black_box(dispatch::free_capacity(conn, worker)?);
                    }
                    for _ in 0..args.calls {
                        let started = Instant::now();
                        let free = dispatch::free_capacity(conn, worker);
                        ns.push(started.elapsed().as_nanos() as u64);
                        black_box(free)?;
                    }
                    Ok(())
                })
                .map_err(err("free_capacity"))?;
            samples[i].extend(ns);
        }
    }
    let results: Vec<serde_json::Value> = sizes
        .iter()
        .zip(&samples)
        .zip(&rows_seen)
        .map(|((&size, s), &released)| {
            let mut ns = s.clone();
            ns.sort_unstable();
            serde_json::json!({
                "released_attempts": released,
                "requested_history": size,
                "live_attempts": 1,
                "samples": ns.len(),
                "min_ns": ns[0],
                "median_ns": median(&ns),
                "p95_ns": percentile(&ns, 0.95),
                "p99_ns": percentile(&ns, 0.99),
                "max_ns": ns[ns.len() - 1],
            })
        })
        .collect();
    Ok(serde_json::json!({
        "calls_per_round": args.calls,
        "rounds": args.rounds,
        "order": "history sizes ascending: the table only grows",
        "results": results,
    }))
}

/// The statements `conn` holds prepared and the bytes they use. Between cycles nothing is running, so they are what its
/// cache kept.
fn prepared(conn: &Connection) -> (u64, u64) {
    use rusqlite::ffi;
    let (mut held, mut bytes) = (0, 0);
    let mut stmt = std::ptr::null_mut();
    loop {
        // SAFETY: the handle is open for as long as `conn` is borrowed, and `stmt` is null or a statement this loop just
        // got from it; nothing finalizes one in between, as no other thread uses the connection.
        stmt = unsafe { ffi::sqlite3_next_stmt(conn.handle(), stmt) };
        if stmt.is_null() {
            return (held, bytes);
        }
        held += 1;
        // SAFETY: `stmt` is a live statement of this connection, as above.
        let used = unsafe { ffi::sqlite3_stmt_status(stmt, ffi::SQLITE_STMTSTATUS_MEMUSED, 0) };
        bytes += used.max(0) as u64;
    }
}

/// One job from the creation of its run to its recorded outcome, with the passes beside it. Returns the attempt and
/// the time spent outside the commits.
fn writer_cycle(
    conn: &mut Connection,
    ids: (TenantId, RepoId, PoolId, WorkerId),
    spec: &RunSpec,
) -> sentinel_store::Result<(RunId, AttemptId, u64)> {
    let (tenant, repo, pool, worker) = ids;
    let run = RunId::new();
    let mut spent = 0;
    let mut step = |f: &mut dyn FnMut(&Transaction<'_>) -> sentinel_store::Result<()>| {
        let started = Instant::now();
        let tx = conn.transaction()?;
        f(&tx)?;
        spent += started.elapsed().as_nanos() as u64;
        tx.commit()?;
        sentinel_store::Result::Ok(())
    };
    let mut job = None;
    step(&mut |tx| {
        let ids = runs::create_run(tx, tenant, repo, run, spec, NOW)?;
        runs::resolve_image(tx, tenant, ids[0], DIGEST, "linux/amd64")?;
        checks::record_run(tx, tenant, run, NOW)?;
        job = ids.first().copied();
        Ok(())
    })?;
    let job = job.ok_or(sentinel_store::Error::NotFound)?;
    let mut offer = None;
    step(&mut |tx| {
        dispatch::expire_batch(tx, &[], NOW)?;
        dispatch::sweep_queue_timeouts(tx, NOW)?;
        locks::sweep_waits(tx, NOW)?;
        dispatch::lapse_due(tx, NOW, |_| false)?;
        dispatch::reconcile_revoked(tx, NOW, None)?;
        workers::settle_uninstalls(tx, NOW)?;
        intake::resolve_due(tx, NOW, 16)?;
        schedule::claim(tx, NOW, schedule::MAX_PER_PASS)?;
        offer = dispatch::place(tx, worker, pool, dispatch::DEFAULT_LEASE_MS, NOW)?;
        Ok(())
    })?;
    let offer = offer.ok_or(sentinel_store::Error::NotFound)?;
    let (attempt, fence) = (offer.attempt, offer.fence);
    step(&mut |tx| dispatch::acknowledge(tx, worker, attempt, fence, NOW).map(|_| ()))?;
    for event in [
        Event::StepsStarted,
        Event::FinalizationStarted,
        Event::Passed,
    ] {
        step(&mut |tx| {
            workers::seen(tx, worker, NOW)?;
            dispatch::renew(tx, worker, &[attempt], dispatch::DEFAULT_LEASE_MS, NOW)?;
            dispatch::report(tx, worker, attempt, fence, event, None, NOW, None)?;
            checks::record_job(tx, tenant, job, NOW)
        })?;
    }
    step(&mut |tx| {
        dispatch::log_ended(tx, attempt)?;
        let told = outcomes::Attempt {
            tenant,
            repo,
            attempt,
            sha: SHA,
        };
        let seen = [outcomes::Outcome {
            identity: "pkg::Test",
            suite: Some("pkg"),
            name: "Test",
            status: outcomes::Status::Passed,
        }];
        outcomes::ingest(tx, &told, NOW.0, &seen)?;
        let rows: Vec<_> = retention::unstamped(tx, 16)?
            .into_iter()
            .map(|r| (r, 1_024u64))
            .collect();
        retention::stamp(tx, &Deployment::default(), &rows)?;
        Ok(())
    })?;
    Ok((run, attempt, spent))
}

/// What the passes, the worker link and the interface read for that job.
fn reader_cycle(
    conn: &Connection,
    w: &World,
    run: RunId,
    attempt: AttemptId,
) -> sentinel_store::Result<u64> {
    let (tenant, repo, worker) = (w.tenant, w.repo, w.worker);
    let started = Instant::now();
    black_box(dispatch::expired_scoped(conn, NOW)?);
    black_box(dispatch::unacknowledged(conn, NOW)?);
    black_box(dispatch::cancel_pending(conn, worker)?);
    black_box(dispatch::prefetch_hints(conn, &[worker])?);
    black_box(dispatch::revoked_among(conn, &[worker])?);
    black_box(dispatch::cancel_requested(conn, worker, &[attempt])?);
    black_box(dispatch::is_held(conn, worker, attempt)?);
    black_box(dispatch::spec_gate(conn, worker, attempt)?);
    black_box(dispatch::free_capacity(conn, worker)?);
    black_box(dispatch::cache_scope(conn, worker, attempt, Some(UnixMillis(0))).is_ok());
    black_box(dispatch::job_context(conn, worker, attempt).is_ok());
    black_box(dispatch::spec_bytes(conn, worker, attempt).is_ok());
    black_box(outcomes::queued(conn, 0, 16)?);
    black_box(outcomes::flakes(conn, tenant, repo, NOW.0 + 1, 16)?);
    black_box(poll::due(conn, NOW, 16)?);
    black_box(intake::due(conn, intake::State::Pending, NOW, 16)?);
    black_box(intake::any_due(conn, intake::State::Ready, NOW)?);
    black_box(checks::due(conn, NOW, 16)?);
    black_box(checks::next_due_ms(conn)?);
    black_box(checks::of_run(conn, tenant, run)?);
    black_box(retention::unstamped(conn, 16)?);
    black_box(retention::expiring(conn, NOW, 16)?);
    black_box(retention::standing(conn, &Deployment::default(), tenant)?);
    black_box(status::waiting(conn)?);
    black_box(status::run_version(conn, tenant, run)?);
    black_box(status::run(conn, tenant, run)?);
    let reader = Principal::new(UserId::new(), P::READ, None, None);
    black_box(feed::page(
        conn,
        reader,
        &feed::Filter::default(),
        None,
        16,
    )?);
    black_box(history::search_runs(conn, tenant, repo, None, 16)?);
    black_box(provenance::of_run(conn, run)?);
    black_box(schedule::of_repo(conn, repo)?);
    black_box(poll::of_repo(conn, repo)?);
    black_box(views::worker_load(conn, worker)?);
    Ok(started.elapsed().as_nanos() as u64)
}

fn statements(args: &Args, w: &World) -> Result<serde_json::Value, String> {
    let ids = (w.tenant, w.repo, w.pool, w.worker);
    let mut writes: Vec<Vec<u64>> = args.caches.iter().map(|_| Vec::new()).collect();
    let mut reads = writes.clone();
    let mut held = vec![((0, 0), (0, 0)); args.caches.len()];
    let cases: Vec<usize> = (0..args.caches.len()).collect();
    for round in 0..args.rounds {
        for case in abba(round, &cases) {
            let size = args.caches[case];
            let spec = Arc::new(spec()?);
            let cycle = || {
                let spec = Arc::clone(&spec);
                w.store
                    .writer()
                    .raw(move |conn| writer_cycle(conn, ids, &spec))
                    .map_err(err("writer cycle"))
            };
            w.store
                .writer()
                .raw(move |conn| {
                    conn.flush_prepared_statement_cache();
                    conn.set_prepared_statement_cache_capacity(size);
                    Ok(())
                })
                .map_err(err("writer cache"))?;
            // The first cycle fills the cache.
            cycle()?;
            let ran = (0..args.calls)
                .map(|_| cycle())
                .collect::<Result<Vec<_>, String>>()?;
            held[case].0 = w
                .store
                .writer()
                .raw(|conn| Ok(prepared(conn)))
                .map_err(err("writer statements"))?;
            writes[case].extend(ran.iter().map(|(.., ns)| *ns));
            held[case].1 = w
                .store
                .read(|conn| {
                    conn.flush_prepared_statement_cache();
                    conn.set_prepared_statement_cache_capacity(size);
                    reader_cycle(conn, w, ran[0].0, ran[0].1)?;
                    for (run, attempt, _) in &ran {
                        reads[case].push(reader_cycle(conn, w, *run, *attempt)?);
                    }
                    Ok(prepared(conn))
                })
                .map_err(err("reader cycle"))?;
        }
    }
    let side = |samples: &[u64], (statements, bytes): (u64, u64)| {
        let mut ns = samples.to_vec();
        ns.sort_unstable();
        serde_json::json!({
            "statements_held": statements,
            "statement_bytes": bytes,
            "samples": ns.len(),
            "median_ns": median(&ns),
            "p95_ns": percentile(&ns, 0.95),
        })
    };
    let results: Vec<serde_json::Value> = (0..args.caches.len())
        .map(|i| {
            serde_json::json!({
                "cache": args.caches[i],
                "writer": side(&writes[i], held[i].0),
                "reader": side(&reads[i], held[i].1),
            })
        })
        .collect();
    Ok(serde_json::json!({
        "cycles_per_round": args.calls,
        "rounds": args.rounds,
        "order": "ABBA over the cache sizes",
        "results": results,
    }))
}

fn run() -> Result<(), String> {
    let args = parse()?;
    fs::create_dir_all(&args.dir).map_err(|e| format!("--dir: {e}"))?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let scratch = args
        .dir
        .join(format!("store-cost-bench-{}-{stamp}", std::process::id()));
    let outcome = (|| -> Result<serde_json::Value, String> {
        let mut modes = serde_json::Map::new();
        for mode in &args.modes {
            // A fresh store per mode: one mode's rows never sit under another's timings.
            let dir = scratch.join(mode);
            fs::create_dir_all(&dir).map_err(|e| format!("scratch: {e}"))?;
            let w = world(&dir)?;
            let result = match *mode {
                "reapply" => reapply(&args, &w)?,
                "checkpoint" => checkpoint(&args, &w, &dir)?,
                "statements" => statements(&args, &w)?,
                _ => capacity(&args, &w)?,
            };
            drop(w);
            modes.insert((*mode).to_owned(), result);
        }
        Ok(serde_json::Value::Object(modes))
    })();
    let _ = fs::remove_dir_all(&scratch);
    let modes = outcome?;
    let record = serde_json::json!({
        "schema": "sentinel-bench/store-cost/1",
        "workload": "store-cost",
        "started_at_unix_ms": (stamp / 1_000_000) as u64,
        "seed": args.seed,
        "rounds": args.rounds,
        "durability": "full",
        "modes": modes,
    });
    println!("{record}");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("store-cost-bench: {e}");
            ExitCode::FAILURE
        }
    }
}
