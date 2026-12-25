//! What one job costs the controller's database, and whether that grows with what the database has kept.
//!
//! `cycle` takes one job from the creation of its run to its recorded outcome, with the passes the controller makes
//! beside it, then the reads of the passes, the worker link and the interface. `capacity` reads a worker's free capacity
//! beside a growing attempt history. `reapply` re-stamps the log retention of that history in the batches the
//! maintenance pass uses; its longest step is how long the one writer is held.

use std::{hint::black_box, path::Path, sync::Arc, time::Instant};

use rusqlite::{Connection, Transaction};
use sentinel_auth::secret::Secret;
use sentinel_core::{
    AttemptId, Event, PoolId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions as P, Principal},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion};
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind, provisioning},
    checks,
    dispatch::{self, Capacity},
    history, intake, jobs, locks, outcomes, poll, provenance,
    retention::{self, Deployment, Reapply},
    runs, schedule, status,
    tenancy::{self, PoolKind},
    views,
    workers::{self, Presentation},
};

use crate::{err, spread};

const NOW: UnixMillis = UnixMillis(1_800_000_000_000);
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const REAPPLY_BATCH: i64 = 512;

struct World {
    store: Store,
    pool: PoolId,
    tenant: TenantId,
    repo: RepoId,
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
    black_box(status::runs_page(conn, tenant, repo, None, 16)?);
    black_box(history::search_runs(conn, tenant, repo, None, 16)?);
    black_box(provenance::of_run(conn, run)?);
    black_box(schedule::of_repo(conn, repo)?);
    black_box(poll::of_repo(conn, repo)?);
    black_box(views::worker_load(conn, worker)?);
    Ok(started.elapsed().as_nanos() as u64)
}

fn cycle(w: &World, jobs: usize) -> Result<serde_json::Value, String> {
    let ids = (w.tenant, w.repo, w.pool, w.worker);
    let spec = Arc::new(spec()?);
    let write = || {
        let spec = Arc::clone(&spec);
        w.store
            .writer()
            .raw(move |conn| writer_cycle(conn, ids, &spec))
            .map_err(err("writer cycle"))
    };
    // The first cycle prepares the statements the others reuse.
    write()?;
    let ran = (0..jobs)
        .map(|_| write())
        .collect::<Result<Vec<_>, String>>()?;
    let (write_statements, _) = w
        .store
        .writer()
        .raw(|conn| Ok(prepared(conn)))
        .map_err(err("writer statements"))?;
    let (reads, (read_statements, _)) = w
        .store
        .read(|conn| {
            reader_cycle(conn, w, ran[0].0, ran[0].1)?;
            let reads = ran
                .iter()
                .map(|(run, attempt, _)| reader_cycle(conn, w, *run, *attempt))
                .collect::<sentinel_store::Result<Vec<_>>>()?;
            Ok((reads, prepared(conn)))
        })
        .map_err(err("reader cycle"))?;
    Ok(serde_json::json!({
        "write_ns": spread(ran.iter().map(|(.., ns)| *ns).collect()),
        "read_ns": spread(reads),
        "write_statements": write_statements,
        "read_statements": read_statements,
    }))
}

fn capacity(w: &World, history: u64, calls: usize) -> Result<serde_json::Value, String> {
    grow_history(w, history)?;
    let worker = w.worker;
    let ns = w
        .store
        .read(move |conn| {
            black_box(dispatch::free_capacity(conn, worker)?);
            (0..calls)
                .map(|_| {
                    let started = Instant::now();
                    black_box(dispatch::free_capacity(conn, worker)?);
                    Ok(started.elapsed().as_nanos() as u64)
                })
                .collect::<sentinel_store::Result<Vec<_>>>()
        })
        .map_err(err("free capacity"))?;
    Ok(serde_json::json!({ "attempts": history, "ns": spread(ns) }))
}

fn reapply(w: &World) -> Result<serde_json::Value, String> {
    let tenant = w.tenant;
    let mut at = Reapply::default();
    let mut steps = Vec::new();
    while !at.done() {
        let started = Instant::now();
        at = w
            .store
            .writer()
            .write(move |tx| {
                retention::reapply_step(tx, &Deployment::default(), tenant, None, at, REAPPLY_BATCH)
            })
            .map_err(err("reapply"))?;
        steps.push(started.elapsed().as_nanos() as u64);
    }
    Ok(serde_json::json!({ "batch": REAPPLY_BATCH, "step_ns": spread(steps) }))
}

pub fn run(dir: &Path, quick: bool) -> Result<serde_json::Value, String> {
    let (jobs, calls, histories) = if quick {
        (3, 10, [10, 100])
    } else {
        (1_000, 2_000, [1_000, 100_000])
    };
    let w = world(dir)?;
    let cycle = cycle(&w, jobs)?;
    let capacity = histories
        .iter()
        .map(|&n| capacity(&w, n, calls))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(serde_json::json!({ "cycle": cycle, "capacity": capacity, "reapply": reapply(&w)? }))
}
