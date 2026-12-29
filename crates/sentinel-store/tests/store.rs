use std::{assert_matches, sync::Arc, thread, time::Duration};

use rusqlite::{Connection, params};
use sentinel_core::{
    Actor, Event, FailureClass, Fence, JobId, JobState, Outcome, RepoId, RunId, RunState, TenantId,
    UnixMillis, WorkerId,
};
use sentinel_store::{Durability, Error, Store, jobs, runs};

const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct Fixture {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
    store: Store,
    tenant: TenantId,
    run: RunId,
    job: JobId,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("meta.sqlite");
    let store = Store::open(&path, Durability::Full).unwrap();
    let (tenant, repo, run, job) = (TenantId::new(), RepoId::new(), RunId::new(), JobId::new());
    let now = UnixMillis(1_000);
    store
        .writer()
        .write(move |tx| {
            jobs::insert_tenant(tx, tenant, "acme", now)?;
            jobs::insert_repo(tx, tenant, repo, "app", now)?;
            jobs::insert_run(tx, tenant, repo, run, "0c87e018", now)?;
            jobs::insert_job(tx, tenant, run, job, "test", 5, 1)
        })
        .unwrap();
    Fixture {
        _dir: dir,
        path,
        store,
        tenant,
        run,
        job,
    }
}

#[test]
fn opening_again_applies_nothing_and_pragmas_hold() {
    let f = fixture();
    f.store.writer().raw(sentinel_store::migrate).unwrap();
    let version = f.store.read(sentinel_store::schema::version).unwrap();
    assert_eq!(version, sentinel_store::schema::LATEST);
    f.store
        .read(|c| {
            let journal: String = c.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
            let fk: i64 = c.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
            assert_eq!(journal, "wal");
            assert_eq!(fk, 1);
            Ok(())
        })
        .unwrap();
}

#[test]
fn full_lifecycle_with_fenced_lease_and_timestamps() {
    let f = fixture();
    let (tenant, job, run) = (f.tenant, f.job, f.run);
    let w = f.store.writer();
    let t = |ms: i64| UnixMillis(ms);
    assert_eq!(
        w.write(move |tx| jobs::transition(
            tx,
            tenant,
            job,
            Actor::Controller,
            Event::DependenciesSatisfied,
            t(10)
        ))
        .unwrap(),
        JobState::Queued
    );
    let worker = WorkerId::new();
    let (_attempt, fence) = w
        .write(move |tx| {
            runs::resolve_image(tx, tenant, job, DIGEST, "linux/amd64")?;
            jobs::lease(tx, tenant, job, worker, t(60_000), t(20))
        })
        .unwrap();
    assert_eq!(fence, Fence(1));
    let wk = Actor::Worker(fence);
    for (event, expected, ms) in [
        (Event::PreparationStarted, JobState::Preparing, 30),
        (Event::StepsStarted, JobState::Running, 40),
        (Event::FinalizationStarted, JobState::Finalizing, 50),
        (Event::Passed, JobState::Terminal(Outcome::Passed), 60),
    ] {
        assert_eq!(
            w.write(move |tx| jobs::transition(tx, tenant, job, wk, event, t(ms)))
                .unwrap(),
            expected
        );
    }
    let row = f.store.read(|c| jobs::get_job(c, tenant, job)).unwrap();
    assert_eq!(row.timestamps.queued, Some(t(10)));
    assert_eq!(row.timestamps.leased, Some(t(20)));
    assert_eq!(row.timestamps.running, Some(t(40)));
    assert_eq!(row.timestamps.terminal, Some(t(60)));
    assert_eq!(row.failure_class, None);
    assert_eq!(
        f.store.read(|c| jobs::run_state(c, tenant, run)).unwrap(),
        RunState::Terminal(Outcome::Passed)
    );
    assert_matches!(
        w.write(move |tx| jobs::transition(tx, tenant, job, wk, Event::Passed, t(70))),
        Err(Error::Transition(
            sentinel_core::TransitionError::AlreadyTerminal(Outcome::Passed)
        ))
    );
}

#[test]
fn stale_worker_fence_and_wrong_tenant_are_rejected() {
    let f = fixture();
    let (tenant, job) = (f.tenant, f.job);
    let w = f.store.writer();
    w.write(move |tx| {
        jobs::transition(
            tx,
            tenant,
            job,
            Actor::Controller,
            Event::DependenciesSatisfied,
            UnixMillis(1),
        )
    })
    .unwrap();
    w.write(move |tx| {
        runs::resolve_image(tx, tenant, job, DIGEST, "linux/amd64")?;
        jobs::lease(
            tx,
            tenant,
            job,
            WorkerId::new(),
            UnixMillis(9),
            UnixMillis(2),
        )
    })
    .unwrap();
    let stale = w.write(move |tx| {
        jobs::transition(
            tx,
            tenant,
            job,
            Actor::Worker(Fence::NONE),
            Event::StepsStarted,
            UnixMillis(3),
        )
    });
    assert_matches!(
        stale,
        Err(Error::Transition(
            sentinel_core::TransitionError::StaleFence { .. }
        ))
    );
    let other = TenantId::new();
    assert_matches!(
        w.write(move |tx| jobs::transition(
            tx,
            other,
            job,
            Actor::Controller,
            Event::WorkerLost,
            UnixMillis(4)
        )),
        Err(Error::NotFound)
    );
    assert_matches!(
        f.store.read(|c| jobs::get_job(c, other, job)),
        Err(Error::NotFound)
    );
    assert_matches!(
        w.write(move |tx| jobs::request_cancel(tx, other, job)),
        Err(Error::NotFound)
    );
}

#[test]
fn compare_and_set_detects_out_of_band_change() {
    let f = fixture();
    let (tenant, job) = (f.tenant, f.job);
    let result = f.store.writer().write(move |tx| {
        let row = jobs::get_job(tx, tenant, job)?;
        assert_eq!(row.fence, Fence::NONE);
        tx.execute(
            "UPDATE jobs SET fence = 7 WHERE id = ?1",
            params![job.as_bytes()],
        )?;
        let changed = tx.execute(
            "UPDATE jobs SET state_code = 1 WHERE id = ?1 AND state_code = 0 AND fence = ?2",
            params![job.as_bytes(), row.fence.0 as i64],
        )?;
        if changed == 0 {
            Err(Error::Conflict)
        } else {
            Ok(())
        }
    });
    assert_matches!(result, Err(Error::Conflict));
    let row = f.store.read(|c| jobs::get_job(c, tenant, job)).unwrap();
    assert_eq!(row.fence, Fence::NONE);
    assert_eq!(row.state, JobState::Blocked);
}

#[test]
fn foreign_keys_and_ownership_constraints_hold() {
    let f = fixture();
    let tenant = f.tenant;
    let w = f.store.writer();
    assert_matches!(
        w.write(move |tx| jobs::insert_job(tx, tenant, RunId::new(), JobId::new(), "x", 1, 1)),
        Err(Error::NotFound)
    );
    let other = TenantId::new();
    let other_repo = RepoId::new();
    w.write(move |tx| {
        jobs::insert_tenant(tx, other, "other", UnixMillis(1))?;
        jobs::insert_repo(tx, other, other_repo, "theirs", UnixMillis(1))
    })
    .unwrap();
    assert_matches!(
        w.write(move |tx| jobs::insert_run(
            tx,
            tenant,
            other_repo,
            RunId::new(),
            "sha",
            UnixMillis(2)
        )),
        Err(Error::NotFound)
    );
    let raw = w.write(|tx| {
        tx.execute(
            "INSERT INTO repos(id, tenant_id, name, created_ms) VALUES (?1, ?2, 'r', 1)",
            params![RepoId::new().as_bytes(), TenantId::new().as_bytes()],
        )?;
        Ok(())
    });
    assert_matches!(raw, Err(Error::Sqlite(_)));
}

#[test]
fn cancel_is_durable_desired_state() {
    let f = fixture();
    let (tenant, job) = (f.tenant, f.job);
    let w = f.store.writer();
    assert!(
        w.write(move |tx| jobs::request_cancel(tx, tenant, job))
            .unwrap()
    );
    w.write(move |tx| {
        jobs::transition(
            tx,
            tenant,
            job,
            Actor::Controller,
            Event::CancelBeforeStart,
            UnixMillis(1),
        )
    })
    .unwrap();
    let row = f.store.read(|c| jobs::get_job(c, tenant, job)).unwrap();
    assert!(row.cancel_requested);
    assert_eq!(row.state, JobState::Terminal(Outcome::Canceled));
    assert_eq!(row.failure_class, Some(FailureClass::Canceled));
}

#[test]
fn acknowledged_writes_survive_reopen_without_checkpoint() {
    let f = fixture();
    let (tenant, job, path) = (f.tenant, f.job, f.path.clone());
    f.store
        .writer()
        .write(move |tx| {
            jobs::transition(
                tx,
                tenant,
                job,
                Actor::Controller,
                Event::DependenciesSatisfied,
                UnixMillis(5),
            )
        })
        .unwrap();
    // Drop without checkpoint: the WAL must carry the commit.
    drop(f.store);
    let reopened = Store::open(&path, Durability::Full).unwrap();
    let row = reopened.read(|c| jobs::get_job(c, tenant, job)).unwrap();
    assert_eq!(row.state, JobState::Queued);
    reopened.checkpoint().unwrap();
}

// The transition, the fence it advances and the attempt row it opens are one commit: an image taken while
// that transaction is still open holds none of them, and the writer's own commit holds all of them.
#[test]
fn a_crash_between_a_transition_and_its_commit_leaves_none_of_it() {
    let Fixture {
        _dir,
        path,
        store,
        tenant,
        job,
        run: _,
    } = fixture();
    let lease_until = UnixMillis(60_000);
    store
        .writer()
        .write(move |tx| {
            runs::resolve_image(tx, tenant, job, DIGEST, "linux/amd64")?;
            jobs::transition(
                tx,
                tenant,
                job,
                Actor::Controller,
                Event::DependenciesSatisfied,
                UnixMillis(4),
            )?;
            Ok(())
        })
        .unwrap();
    // Small enough that the transaction's pages reach the log before the commit record does.
    store
        .writer()
        .raw(|c| {
            c.execute_batch("PRAGMA cache_size = -16")?;
            Ok(())
        })
        .unwrap();
    let crashed = tempfile::tempdir().unwrap();
    let image = crashed.path().join("meta.sqlite");
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel::<()>();
    let writer = thread::spawn(move || {
        let worker = WorkerId::new();
        store
            .writer()
            .write(move |tx| {
                jobs::lease(tx, tenant, job, worker, lease_until, UnixMillis(5))?;
                entered_tx.send(()).unwrap();
                // Held open until the test has photographed the files, as a power cut would leave them.
                let _ = resume_rx.recv();
                Ok(())
            })
            .unwrap();
    });
    entered_rx.recv().unwrap();
    for suffix in ["", "-wal"] {
        let from = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
        if from.exists() {
            std::fs::copy(&from, format!("{}{suffix}", image.display())).unwrap();
        }
    }
    let log = std::path::PathBuf::from(format!("{}-wal", image.display()));
    assert!(
        std::fs::metadata(&log).unwrap().len() > 0,
        "the image holds the uncommitted log the crash test needs"
    );
    resume_tx.send(()).unwrap();
    writer.join().unwrap();

    let reopened = Store::open(&image, Durability::Full).unwrap();
    let row = reopened.read(|c| jobs::get_job(c, tenant, job)).unwrap();
    assert_eq!(row.state, JobState::Queued, "the lease is not there");
    assert_eq!(row.fence, Fence::NONE, "the fence did not move");
    assert_eq!(row.failure_class, None);
    assert_eq!(row.timestamps.leased, None);
    let attempts: i64 = reopened
        .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM attempts", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(attempts, 0, "the attempt row went with it");
    reopened
        .read(|c| {
            let check: String = c.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
            assert_eq!(check, "ok");
            Ok(())
        })
        .unwrap();
    drop(reopened);

    // The same files after the commit carry the transition and the row it opened.
    let committed = Store::open(&path, Durability::Full).unwrap();
    let row = committed.read(|c| jobs::get_job(c, tenant, job)).unwrap();
    assert_eq!(row.state, JobState::Leased);
    assert_eq!(row.fence, Fence(1));
    let attempts: i64 = committed
        .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM attempts", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(attempts, 1);
}

#[test]
fn writer_queue_is_bounded_and_reports_back_pressure() {
    let f = fixture();
    let store = Arc::new(f.store);
    let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();
    let (running_tx, running_rx) = std::sync::mpsc::channel::<()>();
    let blocker = {
        let store = Arc::clone(&store);
        thread::spawn(move || {
            store.writer().raw(move |_| {
                running_tx.send(()).unwrap();
                // Released when the test drops `hold_tx` (also on a panic).
                let _ = hold_rx.recv();
                Ok(())
            })
        })
    };
    running_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("the blocking job never ran");
    const OVERFLOW: usize = 8;
    let (answer_tx, answers) = std::sync::mpsc::channel();
    let handles: Vec<_> = (0..sentinel_store::WRITER_QUEUE + OVERFLOW)
        .map(|_| {
            let (store, answer_tx) = (Arc::clone(&store), answer_tx.clone());
            thread::spawn(move || answer_tx.send(store.writer().raw(|_| Ok(()))).unwrap())
        })
        .collect();
    drop(answer_tx);
    let mut early = Vec::new();
    let mut rejected = 0;
    while rejected < OVERFLOW {
        match answers.recv_timeout(Duration::from_secs(60)) {
            Ok(Err(Error::WriterUnavailable)) => rejected += 1,
            Ok(Err(Error::WriteAmbiguous)) => early.push(Err(Error::WriteAmbiguous)),
            Ok(other) => panic!("a blocked writer answered {other:?}"),
            Err(_) => panic!("only {rejected} overflow answers"),
        }
    }
    drop(hold_tx);
    let blocked = blocker.join().unwrap();
    assert_matches!(blocked, Ok(()) | Err(Error::WriteAmbiguous));
    for handle in handles {
        handle.join().unwrap();
    }
    let rest: Vec<_> = early.into_iter().chain(answers.iter()).collect();
    assert_eq!(rest.len(), sentinel_store::WRITER_QUEUE);
    assert!(
        rest.iter()
            .all(|r| matches!(r, Ok(()) | Err(Error::WriteAmbiguous))),
        "accepted work was refused: {rest:?}"
    );
}

#[test]
fn the_offline_diagnostic_bundle_counts_without_naming() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let store = Store::open(&path, Durability::Full).unwrap();
    let (tenant, repo, run) = (TenantId::new(), RepoId::new(), RunId::new());
    store
        .writer()
        .write(move |tx| {
            jobs::insert_tenant(tx, tenant, "secret-tenant", UnixMillis(1_000))?;
            jobs::insert_repo(tx, tenant, repo, "secret-repo", UnixMillis(1_000))?;
            jobs::insert_run(tx, tenant, repo, run, "sha", UnixMillis(1_000))?;
            Ok(())
        })
        .unwrap();
    drop(store);
    let before = std::fs::read(&path).unwrap();
    let bundle = sentinel_store::bundle::collect_offline(dir.path(), 1_000, true).unwrap();
    assert_eq!(bundle["format"], sentinel_store::bundle::FORMAT);
    assert_eq!(bundle["integrity"], "ok");
    assert_eq!(bundle["schema"], sentinel_store::schema::LATEST);
    assert_eq!(bundle["counts"]["tenants"], 1);
    assert_eq!(bundle["counts"]["repos"], 1);
    assert_eq!(bundle["counts"]["runs"], 1);
    for (name, n) in bundle["counts"].as_object().unwrap() {
        if let Some(n) = n.as_i64() {
            assert!(n >= 0, "{name} = {n}");
        }
    }
    assert_eq!(bundle["runtime"]["offline"], true);
    let flat = bundle.to_string();
    assert!(
        !flat.contains("secret-tenant") && !flat.contains("secret-repo"),
        "{flat}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), before, "read-only");
}

#[test]
fn a_long_read_ends_when_nobody_waits_for_it_and_its_connection_serves_the_next() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap();
    let count = |c: &Connection, to: i64| -> Result<i64, Error> {
        let sql = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1) SELECT COUNT(*) FROM n";
        Ok(c.query_row(sql, [to], |r| r.get(0))?)
    };
    let mut asked = 0;
    let unwanted = move || {
        asked += 1;
        asked == 3
    };
    assert!(store.read_unless(unwanted, |c| count(c, i64::MAX)).is_err());
    assert_eq!(store.read(|c| count(c, 1_000_000)).unwrap(), 1_000_000);
    assert_eq!(
        store
            .read_unless(|| false, |c| count(c, 1_000_000))
            .unwrap(),
        1_000_000
    );
}
