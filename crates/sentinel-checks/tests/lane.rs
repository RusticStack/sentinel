use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use sentinel_auth::sealed::Key;
use sentinel_checks::{
    Lane,
    lane::{Batch, Config, Publish, Publisher},
};
use sentinel_core::{
    CheckId, PoolId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions, Principal},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::source::{Binding, Credential};
use sentinel_store::{
    Durability, Store,
    auth::{self, NamespaceKind, provisioning},
    checks::{self, State},
    provenance::{self, Provenance},
    registration::{self, Authority},
    runs, sources,
    sources_forge::{self, Snapshot},
};

const REF: &str = "refs/heads/main";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const GITHUB_REPO_ID: u64 = 91;
const INSTALLATION: u64 = 42;
const IMAGE: &str = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";

struct Fixture {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    tenant: TenantId,
    repo: RepoId,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("master.key");
    Key::create(&key_path).unwrap();
    let key = Key::load(&key_path).unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let (alice, tenant, repo) = (
        Principal::new(UserId::new(), Permissions::ALL, None, None),
        TenantId::new(),
        RepoId::new(),
    );
    let now = UnixMillis::now();
    store
        .writer()
        .write(move |tx| {
            provisioning::insert_human(tx, alice.user, "alice", true, now)?;
            auth::create_namespace(
                tx,
                alice,
                tenant,
                Namespace::parse("acme").unwrap(),
                NamespaceKind::Personal(alice.user),
                now,
            )?;
            auth::create_repo(tx, alice, tenant, repo, "app", now)?;
            sentinel_store::github_app::stand_in(tx)?;
            let installation = sources_forge::refresh(
                tx,
                Snapshot {
                    app: sentinel_store::github_app::stand_in_id(),
                    external_id: INSTALLATION,
                    account_id: 73,
                    login: "account",
                    personal: false,
                    suspended: false,
                    permissions_valid: true,
                    runner: sentinel_core::RunnerPermissions::ALL,
                    write: sentinel_core::WritePermissions::ALL,
                    expected: 0,
                },
                now,
            )?;
            registration::bind_installation_trusted(tx, installation, tenant, now)?;
            sources::bind(
                tx,
                Authority::HostLocal,
                Some(alice.user),
                sources::Update {
                    repo,
                    expected: 0,
                    binding: &Binding {
                        remote: "https://github.com/account/app.git".into(),
                        allowed_refs: vec![REF.into()],
                        pipeline_path: ".sentinel.yml".into(),
                        trust: String::new(),
                    },
                    credential: &Credential::Public,
                    forge: Some((installation, GITHUB_REPO_ID)),
                },
                &["https://github.com".into()],
                &key,
                now,
            )?;
            Ok(())
        })
        .unwrap();
    Fixture {
        _dir: dir,
        store,
        tenant,
        repo,
    }
}

fn event_run(f: &Fixture) -> RunId {
    event_run_on(f, "")
}

fn event_run_on(f: &Fixture, runs_on: &str) -> RunId {
    let (tenant, repo) = (f.tenant, f.repo);
    let run = RunId::new();
    let spec = RunSpec::new(
        PinnedSource::new("https://github.com/account/app.git", SHA_B, Some(REF)).unwrap(),
        compile_str(&format!(
            "schema: 1\non: [push]\njobs:\n  build:\n    image: {IMAGE}\n{runs_on}    steps: [{{ id: s, run: 'true' }}]\n"
        ))
        .unwrap(),
    )
    .unwrap();
    f.store
        .writer()
        .write(move |tx| {
            runs::create_run(tx, tenant, repo, run, &spec, UnixMillis::now())?;
            provenance::insert(
                tx,
                &Provenance {
                    tenant,
                    repo,
                    trigger: "push".into(),
                    delivery: None,
                    provider: None,
                    ref_name: Some(REF.into()),
                    old_sha: None,
                    new_sha: Some(SHA_B.into()),
                    head_sha: None,
                    base_sha: None,
                    merge_sha: None,
                    pipeline_sha: SHA_B.into(),
                    pipeline_path: Some(".sentinel.yml".into()),
                    pipeline_digest: spec.pipeline.digest.to_le_bytes(),
                    pr_number: None,
                    group_ref: None,
                },
                run,
                UnixMillis::now(),
            )?;
            checks::record_run(tx, tenant, run, UnixMillis::now())?;
            Ok(())
        })
        .unwrap();
    run
}

fn spend_budget(f: &Fixture) {
    f.store
        .writer()
        .write(|tx| {
            tx.execute(
                "UPDATE check_publications SET attempts = ?1",
                [checks::MAX_ATTEMPTS - 1],
            )?;
            Ok(())
        })
        .unwrap();
}

struct Stub {
    outcome: Publish,
}

impl Publisher for Stub {
    fn publish(&mut self, _publication: &checks::Publication) -> Publish {
        self.outcome.clone()
    }
}

fn start(f: &Fixture, outcome: Publish) -> (Lane, mpsc::Receiver<Batch>) {
    let (tx, rx) = mpsc::channel();
    let lane = Lane::start(
        Arc::clone(&f.store),
        Box::new(Stub { outcome }),
        Config {
            idle: Duration::from_millis(20),
            min_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(40),
            ..Config::default()
        },
        move |batch| {
            let _ = tx.send(batch.clone());
        },
    );
    (lane, rx)
}

fn wait_refused(f: &Fixture, run: RunId) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let rows = f.store.read(|c| checks::of_run(c, f.tenant, run)).unwrap();
        if !rows.is_empty() && rows.iter().all(|r| r.state == State::Refused) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for refusals: {rows:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_retry_that_spends_the_budget_is_counted_and_reported_as_refused() {
    let f = fixture();
    let run = event_run(&f);
    spend_budget(&f);
    let (lane, batches) = start(
        &f,
        Publish::Retry {
            after_ms: 0,
            detail: "upstream 502".into(),
        },
    );

    wait_refused(&f, run);
    let batch = batches
        .recv_timeout(Duration::from_secs(10))
        .expect("the settling batch");
    assert_eq!(batch.retried, 0, "nothing was scheduled: {batch:?}");
    assert_eq!(batch.refused, 2, "{batch:?}");
    for entry in &batch.entries {
        assert!(
            entry.outcome.starts_with("refused:"),
            "a durable refusal must not read as a retry: {}",
            entry.outcome
        );
    }
    drop(lane);
}

struct Recovering {
    healthy: Arc<AtomicBool>,
}

impl Publisher for Recovering {
    fn publish(&mut self, _publication: &checks::Publication) -> Publish {
        if self.healthy.load(Ordering::Relaxed) {
            Publish::Published {
                check_run_id: 11,
                check_suite_id: None,
            }
        } else {
            Publish::Retry {
                after_ms: 0,
                detail: "upstream 502".into(),
            }
        }
    }
}

#[test]
fn a_final_check_exhausted_after_startup_rearms_on_the_live_lane() {
    let f = fixture();
    let run = event_run(&f);
    f.store
        .writer()
        .write(|tx| {
            tx.execute(
                "UPDATE check_publications SET status = 'completed', conclusion = 'failure',
                    attempts = ?1",
                [checks::MAX_TERMINAL_ATTEMPTS - 1],
            )?;
            Ok(())
        })
        .unwrap();
    let healthy = Arc::new(AtomicBool::new(false));
    let lane = Lane::start(
        Arc::clone(&f.store),
        Box::new(Recovering {
            healthy: Arc::clone(&healthy),
        }),
        Config {
            idle: Duration::from_secs(120),
            rearm_interval: Duration::from_millis(50),
            ..Config::default()
        },
        |_| {},
    );
    wait_refused(&f, run);

    healthy.store(true, Ordering::Relaxed);
    wait_for(
        &f,
        run,
        "the live lane re-arms and publishes",
        all_published,
    );
    drop(lane);
}

struct Scoped {
    throttle_until_ms: i64,
}

fn is_aggregate(publication: &checks::Publication) -> bool {
    publication.scope == checks::AGGREGATE_SCOPE
}

impl Publisher for Scoped {
    fn publish(&mut self, publication: &checks::Publication) -> Publish {
        if is_aggregate(publication) {
            Publish::Throttled {
                until_ms: self.throttle_until_ms,
                scope: 1,
            }
        } else {
            Publish::Published {
                check_run_id: 5,
                check_suite_id: None,
            }
        }
    }

    fn scope(&self, publication: &checks::Publication) -> u128 {
        u128::from(is_aggregate(publication))
    }
}

fn start_with(f: &Fixture, publisher: impl Publisher + 'static) -> Lane {
    Lane::start(
        Arc::clone(&f.store),
        Box::new(publisher),
        Config {
            idle: Duration::from_millis(20),
            min_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(40),
            ..Config::default()
        },
        |_| {},
    )
}

fn start_noticed(
    f: &Fixture,
    publisher: impl Publisher + 'static,
) -> (Lane, mpsc::Receiver<Batch>) {
    let (tx, rx) = mpsc::channel();
    let lane = Lane::start(
        Arc::clone(&f.store),
        Box::new(publisher),
        Config {
            idle: Duration::from_millis(20),
            min_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(40),
            ..Config::default()
        },
        move |batch| {
            let _ = tx.send(batch.clone());
        },
    );
    (lane, rx)
}

fn wait_for(f: &Fixture, run: RunId, what: &str, done: impl Fn(&[checks::Publication]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let rows = f.store.read(|c| checks::of_run(c, f.tenant, run)).unwrap();
        if done(&rows) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out ({what}): {rows:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_throttle_parks_the_row_without_spending_its_budget() {
    let f = fixture();
    let run = event_run(&f);
    spend_budget(&f);
    let until = UnixMillis::now().0 + 600_000;
    let (lane, batches) = start(
        &f,
        Publish::Throttled {
            until_ms: until,
            scope: 0,
        },
    );

    let first = batches
        .recv_timeout(Duration::from_secs(10))
        .expect("the throttled batch");
    assert_eq!(first.refused, 0, "a limit never refuses a row: {first:?}");
    assert_eq!(first.paused_until_ms, Some(until), "{first:?}");
    drop(lane);
    let rows = f.store.read(|c| checks::of_run(c, f.tenant, run)).unwrap();
    assert!(!rows.is_empty());
    for row in rows {
        assert_eq!(row.state, State::Pending, "{row:?}");
    }
    let sql = format!(
        "SELECT COUNT(*) FROM check_publications
         WHERE attempts = {} AND next_attempt_ms >= {}",
        checks::MAX_ATTEMPTS - 1,
        until - 1_000
    );
    let parked: i64 = f
        .store
        .read(move |c| Ok(c.query_row(&sql, (), |r| r.get(0))?))
        .unwrap();
    assert_eq!(parked, 2);
}

#[test]
fn one_scope_being_throttled_does_not_stop_the_others() {
    let f = fixture();
    let run = event_run(&f);
    let until = UnixMillis::now().0 + 600_000;
    let lane = start_with(
        &f,
        Scoped {
            throttle_until_ms: until,
        },
    );
    wait_for(&f, run, "the open scope publishes", |rows| {
        rows.iter()
            .filter(|r| !is_aggregate(r))
            .all(|r| r.state == State::Published)
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let parked = loop {
        if let Some(parked) = aggregate_parked_until(&f) {
            break parked;
        }
        assert!(
            Instant::now() < deadline,
            "the throttled row was never parked"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    drop(lane);
    assert!(parked >= until - 1_000, "parked until the reset: {parked}");
    let rows = f.store.read(|c| checks::of_run(c, f.tenant, run)).unwrap();
    let aggregate = rows.iter().find(|r| is_aggregate(r)).unwrap();
    assert_eq!(aggregate.state, State::Pending);
}

fn aggregate_parked_until(f: &Fixture) -> Option<i64> {
    f.store
        .read(|c| {
            Ok(c.query_row(
                "SELECT next_attempt_ms FROM check_publications WHERE scope = 'aggregate'",
                (),
                |r| r.get::<_, Option<i64>>(0),
            )?)
        })
        .unwrap()
}

fn poison_aggregate(f: &Fixture) {
    f.store
        .writer()
        .write(|tx| {
            tx.execute_batch(
                "CREATE TRIGGER poison BEFORE UPDATE ON check_publications
                 WHEN OLD.scope = 'aggregate' AND (NEW.state != OLD.state
                    OR NEW.published_seq != OLD.published_seq)
                 BEGIN SELECT RAISE(ABORT, 'poison'); END;",
            )?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn a_row_whose_store_writes_keep_failing_cannot_block_the_lane() {
    let f = fixture();
    let run = event_run(&f);
    poison_aggregate(&f);
    let (lane, batches) = start_noticed(&f, Deliver);
    wait_for(&f, run, "the healthy rows deliver", |rows| {
        rows.iter()
            .filter(|r| !is_aggregate(r))
            .all(|r| r.state == State::Published)
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let parked = loop {
        if let Some(parked) = aggregate_parked_until(&f) {
            break parked;
        }
        assert!(Instant::now() < deadline, "the poison row was never parked");
        std::thread::sleep(Duration::from_millis(20));
    };
    drop(lane);
    assert!(parked > UnixMillis::now().0 + 30 * 60 * 1000, "{parked}");
    let rows = f.store.read(|c| checks::of_run(c, f.tenant, run)).unwrap();
    let aggregate = rows.iter().find(|r| is_aggregate(r)).unwrap();
    assert_eq!(aggregate.state, State::Pending, "the poison row waits");

    // The lane says what it did: the store failing, the row set aside, the store answering again.
    let reported: Vec<Batch> = batches.try_iter().collect();
    assert!(
        reported.iter().any(|b| b.store_unavailable),
        "the first failed write is reported: {reported:?}"
    );
    assert_eq!(
        reported.iter().map(|b| b.quarantined).sum::<usize>(),
        1,
        "{reported:?}"
    );
    assert!(
        reported.iter().any(|b| b.store_recovered),
        "recovery is reported: {reported:?}"
    );
}

const LOCKED_SCOPE: &str = "locked";

/// The oldest row in the table, with a scope of its own so a trigger can single it out.
fn insert_oldest_row(f: &Fixture, run: RunId, id: rusqlite::types::Value, scope: &'static str) {
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO check_publications(id, tenant_id, repo_id, run_id, scope, name,
                    head_sha, external_id, status, conclusion, title, summary, seq,
                    published_seq, state, created_ms, updated_ms)
                 SELECT ?1, tenant_id, repo_id, run_id, ?3, name, head_sha,
                    'sentinel:oldest', status, conclusion, title, summary, 1, 0, 0, -1, updated_ms
                 FROM check_publications WHERE run_id = ?2 ORDER BY id LIMIT 1",
                rusqlite::params![id, run.as_bytes(), scope],
            )?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn a_row_that_rejects_even_the_write_that_parks_it_does_not_hold_back_the_healthy_rows() {
    let f = fixture();
    let run = event_run(&f);
    let raw = *CheckId::new().as_bytes();
    insert_oldest_row(
        &f,
        run,
        rusqlite::types::Value::Blob(raw.to_vec()),
        LOCKED_SCOPE,
    );
    f.store
        .writer()
        .write(|tx| {
            // Every update of that row fails, the parking one included.
            tx.execute_batch(
                "CREATE TRIGGER locked BEFORE UPDATE ON check_publications
                 WHEN OLD.scope = 'locked'
                 BEGIN SELECT RAISE(ABORT, 'locked'); END;",
            )?;
            Ok(())
        })
        .unwrap();
    let (lane, batches) = start_noticed(&f, Deliver);
    wait_for(&f, run, "the healthy rows deliver", |rows| {
        !rows.is_empty()
            && rows
                .iter()
                .filter(|r| r.scope != LOCKED_SCOPE)
                .all(|r| r.state == State::Published)
    });
    drop(lane);
    let (state, next): (i64, Option<i64>) = f
        .store
        .read(move |c| {
            Ok(c.query_row(
                "SELECT state, next_attempt_ms FROM check_publications WHERE id = ?1",
                [raw],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    assert_eq!(state, 0, "the row is untouched");
    assert_eq!(next, None, "nothing could be written to it");
    let reported: Vec<Batch> = batches.try_iter().collect();
    assert!(
        reported.iter().any(|b| b.quarantined > 0),
        "the row set aside is reported: {reported:?}"
    );
}

#[test]
fn a_malformed_oldest_row_is_parked_and_later_checks_publish() {
    let f = fixture();
    let run = event_run(&f);
    let raw = [0; 16];
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO check_publications(id, tenant_id, repo_id, run_id, scope, name,
                    head_sha, external_id, status, conclusion, title, summary, seq,
                    published_seq, state, created_ms, updated_ms)
                 SELECT ?1, tenant_id, repo_id, run_id, 'poison', name, head_sha,
                    'sentinel:poison', status, conclusion, title, summary, 1, 0, 0, -1, updated_ms
                 FROM check_publications WHERE run_id = ?2 ORDER BY id LIMIT 1",
                rusqlite::params![raw, run.as_bytes()],
            )?;
            Ok(())
        })
        .unwrap();
    let healthy = f
        .store
        .read(move |c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM check_publications WHERE run_id = ?1 AND id != ?2",
                rusqlite::params![run.as_bytes(), raw],
                |r| r.get::<_, i64>(0),
            )?)
        })
        .unwrap();
    let (lane, batches) = start_noticed(&f, Deliver);
    let deadline = Instant::now() + Duration::from_secs(20);
    let parked = loop {
        let (published, parked) = f
            .store
            .read(move |c| {
                let published = c.query_row(
                    "SELECT COUNT(*) FROM check_publications
                     WHERE run_id = ?1 AND id != ?2 AND state = 1",
                    rusqlite::params![run.as_bytes(), raw],
                    |r| r.get::<_, i64>(0),
                )?;
                let parked = c.query_row(
                    "SELECT next_attempt_ms FROM check_publications WHERE id = ?1",
                    [raw],
                    |r| r.get::<_, Option<i64>>(0),
                )?;
                Ok((published, parked))
            })
            .unwrap();
        if published == healthy
            && let Some(parked) = parked
        {
            break parked;
        }
        assert!(
            Instant::now() < deadline,
            "healthy rows published {published}/{healthy}; poison parked at {parked:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    drop(lane);
    assert!(parked > UnixMillis::now().0 + 30 * 60 * 1000, "{parked}");
    let reported: usize = batches.try_iter().map(|b| b.corrupt_parked).sum();
    assert_eq!(reported, 1, "the parked row is reported");
}

#[test]
fn a_row_whose_key_is_stored_as_text_is_parked_and_later_checks_publish() {
    let f = fixture();
    let run = event_run(&f);
    // Sixteen characters satisfy `length(id) = 16`, but the key is TEXT, not the 16-byte blob every typed read
    // expects.
    let key = "0123456789abcdef";
    insert_oldest_row(
        &f,
        run,
        rusqlite::types::Value::Text(key.to_owned()),
        "text-key",
    );
    let (lane, batches) = start_noticed(&f, Deliver);
    let deadline = Instant::now() + Duration::from_secs(20);
    let parked = loop {
        let (published, total, parked) = f
            .store
            .read(move |c| {
                let published = c.query_row(
                    "SELECT COUNT(*) FROM check_publications
                     WHERE run_id = ?1 AND scope != 'text-key' AND state = 1",
                    [run.as_bytes()],
                    |r| r.get::<_, i64>(0),
                )?;
                let total = c.query_row(
                    "SELECT COUNT(*) FROM check_publications
                     WHERE run_id = ?1 AND scope != 'text-key'",
                    [run.as_bytes()],
                    |r| r.get::<_, i64>(0),
                )?;
                let parked = c.query_row(
                    "SELECT next_attempt_ms FROM check_publications WHERE id = ?1",
                    [key],
                    |r| r.get::<_, Option<i64>>(0),
                )?;
                Ok((published, total, parked))
            })
            .unwrap();
        if total > 0
            && published == total
            && let Some(parked) = parked
        {
            break parked;
        }
        assert!(
            Instant::now() < deadline,
            "healthy rows published {published}/{total}; text-key row parked at {parked:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    drop(lane);
    assert!(parked > UnixMillis::now().0 + 30 * 60 * 1000, "{parked}");
    let reported: usize = batches.try_iter().map(|b| b.corrupt_parked).sum();
    assert_eq!(reported, 1, "the parked row is reported");
}

struct Deliver;

impl Publisher for Deliver {
    fn publish(&mut self, _publication: &checks::Publication) -> Publish {
        Publish::Published {
            check_run_id: 9,
            check_suite_id: None,
        }
    }
}

fn start_unpolled(f: &Fixture) -> Lane {
    Lane::start(
        Arc::clone(&f.store),
        Box::new(Deliver),
        Config {
            idle: Duration::from_secs(120),
            ..Config::default()
        },
        |_| {},
    )
}

fn all_published(rows: &[checks::Publication]) -> bool {
    !rows.is_empty() && rows.iter().all(|r| r.state == State::Published)
}

struct Keep(mpsc::Sender<checks::Publication>);

impl Publisher for Keep {
    fn publish(&mut self, publication: &checks::Publication) -> Publish {
        let _ = self.0.send(publication.clone());
        Publish::Published {
            check_run_id: 9,
            check_suite_id: None,
        }
    }
}

#[test]
fn the_check_of_a_job_no_worker_can_run_says_what_is_missing() {
    let f = fixture();
    event_run(&f);
    let (tx, sent) = mpsc::channel();
    let lane = start_with(&f, Keep(tx));
    let job = loop {
        let publication = sent.recv_timeout(Duration::from_secs(10)).unwrap();
        if publication.scope.parse::<sentinel_core::JobId>().is_ok() {
            break publication;
        }
    };
    assert_eq!(job.title, "No worker fits");
    assert_eq!(
        job.summary,
        "build is waiting: its organization has no worker"
    );
    drop(lane);
}

/// A worker in the organization's own pool, with what it reports of itself.
fn add_worker(store: &Store, tenant: TenantId, n: u8, labels: &'static str) {
    let worker = WorkerId::new();
    store
        .writer()
        .write(move |tx| {
            tx.execute(
                "INSERT OR IGNORE INTO pools(id, name, kind, owner_tenant_id, created_ms)
                 VALUES (?1, 'own', 0, ?2, 0)",
                (PoolId::new().as_bytes(), tenant.as_bytes()),
            )?;
            tx.execute(
                "INSERT INTO workers(id, pool_id, fingerprint, name, arch, capabilities, protocol, enrolled_ms)
                 VALUES (?1, (SELECT id FROM pools WHERE name = 'own'), ?2, 'w' || ?3, 'x86_64', 1023, 1, 0)",
                (worker.as_bytes(), [n; 32], n),
            )?;
            tx.execute(
                "UPDATE workers SET labels = CAST(?2 AS BLOB), cpu_millis = 64000,
                    memory_bytes = 1 << 40, disk_bytes = 1 << 50 WHERE id = ?1",
                (worker.as_bytes(), labels),
            )?;
            Ok(())
        })
        .unwrap();
}

fn next_of_job(sent: &mpsc::Receiver<checks::Publication>) -> checks::Publication {
    loop {
        let publication = sent.recv_timeout(Duration::from_secs(10)).unwrap();
        if publication.scope.parse::<sentinel_core::JobId>().is_ok() {
            break publication;
        }
    }
}

#[test]
fn words_a_new_worker_made_untrue_are_taken_back_with_one_request() {
    let f = fixture();
    let run = event_run(&f);
    let (tx, sent) = mpsc::channel();
    let lane = start_with(&f, Keep(tx));
    assert_eq!(next_of_job(&sent).title, checks::NO_WORKER_FITS);
    wait_for(&f, run, "the words are recorded", all_published);
    while sent.try_recv().is_ok() {}

    add_worker(&f.store, f.tenant, 2, "");
    let corrected = next_of_job(&sent);
    assert_ne!(corrected.title, checks::NO_WORKER_FITS);
    assert!(!corrected.summary.contains("no worker"), "{corrected:?}");
    wait_for(&f, run, "the correction is recorded", all_published);

    add_worker(&f.store, f.tenant, 3, "");
    std::thread::sleep(Duration::from_millis(500));
    assert!(sent.try_recv().is_err(), "one request a job at most");
    drop(lane);
}

#[test]
fn words_that_stay_true_when_the_workers_change_are_not_sent_again() {
    let f = fixture();
    add_worker(&f.store, f.tenant, 2, "");
    let run = event_run_on(&f, "    runs_on: { labels: [gpu] }\n");
    let (tx, sent) = mpsc::channel();
    let lane = start_with(&f, Keep(tx));
    assert_eq!(
        next_of_job(&sent).summary,
        "build is waiting: no worker has the label gpu"
    );
    wait_for(&f, run, "the words are recorded", all_published);
    while sent.try_recv().is_ok() {}
    let before = f.store.read(|c| checks::of_run(c, f.tenant, run)).unwrap();

    add_worker(&f.store, f.tenant, 3, "fast");
    wait_for(&f, run, "the check is looked at again", |rows| {
        all_published(rows)
            && rows
                .iter()
                .zip(&before)
                .any(|(now, then)| now.seq > then.seq)
    });
    assert!(sent.try_recv().is_err(), "nothing new to say");

    add_worker(&f.store, f.tenant, 4, "gpu");
    assert_ne!(next_of_job(&sent).title, checks::NO_WORKER_FITS);
    drop(lane);
}

/// GitHub answers for the check of the job only after a worker was added.
struct Overtaken(Arc<Store>, TenantId, mpsc::Sender<checks::Publication>);

impl Publisher for Overtaken {
    fn publish(&mut self, publication: &checks::Publication) -> Publish {
        if publication.title == checks::NO_WORKER_FITS {
            add_worker(&self.0, self.1, 2, "");
        }
        let _ = self.2.send(publication.clone());
        Publish::Published {
            check_run_id: 9,
            check_suite_id: None,
        }
    }
}

#[test]
fn a_worker_added_while_the_words_are_being_sent_is_noticed() {
    let f = fixture();
    event_run(&f);
    let (tx, sent) = mpsc::channel();
    let lane = start_with(&f, Overtaken(Arc::clone(&f.store), f.tenant, tx));
    assert_eq!(next_of_job(&sent).title, checks::NO_WORKER_FITS);
    assert_ne!(next_of_job(&sent).title, checks::NO_WORKER_FITS);
    drop(lane);
}

#[test]
fn a_publication_committed_to_an_idle_lane_is_delivered_without_polling() {
    let f = fixture();
    let lane = start_unpolled(&f);
    std::thread::sleep(Duration::from_millis(300));
    let run = event_run(&f);
    wait_for(&f, run, "the commit wakes the lane", all_published);
    drop(lane);
}

#[test]
fn a_backed_off_row_is_read_when_its_deadline_arrives_not_when_something_commits() {
    let f = fixture();
    let run = event_run(&f);
    let due = UnixMillis::now().0 + 400;
    f.store
        .writer()
        .write(move |tx| {
            tx.execute("UPDATE check_publications SET next_attempt_ms = ?1", [due])?;
            Ok(())
        })
        .unwrap();
    let lane = start_unpolled(&f);
    std::thread::sleep(Duration::from_millis(100));
    let rows = f.store.read(|c| checks::of_run(c, f.tenant, run)).unwrap();
    assert!(
        rows.iter().all(|r| r.state == State::Pending),
        "not due yet: {rows:?}"
    );
    wait_for(&f, run, "the deadline wakes the lane", all_published);
    drop(lane);
}

#[test]
fn dropping_an_idle_lane_stops_it_at_once() {
    let f = fixture();
    let lane = start_unpolled(&f);
    std::thread::sleep(Duration::from_millis(200));
    let started = Instant::now();
    drop(lane);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the lane slept through its shutdown"
    );
}
