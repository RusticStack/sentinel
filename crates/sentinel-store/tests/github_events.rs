use std::assert_matches;

use rusqlite::Connection;
use sentinel_auth::sealed::Key;
use sentinel_core::{
    FailureClass, Fence, InstallationId, JobId, RepoId, RunId, TenantId, UnixMillis, UserId,
    WorkerId,
    auth::{Namespace, Permissions, Principal},
    state::{Actor, Event as JobEvent, JobState},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::source::{Binding, Credential};
use sentinel_store::{
    Error,
    auth::{self, NamespaceKind, provisioning},
    checks, github_events,
    github_events::Event,
    intake::{self, Resolution::Ignored},
    on_github,
    provenance::{self, Provenance},
    registration::{self, Authority},
    runs, sources,
    sources_forge::{self, Snapshot},
    status,
};

const NOW: UnixMillis = UnixMillis(1_000_000);
const REF: &str = "refs/heads/main";
const RELEASE: &str = "refs/heads/release";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const GITHUB_REPO_ID: u64 = 91;
const INSTALLATION: u64 = 42;
const ACCOUNT: u64 = 73;
const REMOTE: &str = "https://github.com/account/app.git";
const IMAGE: &str = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";

struct Fixture {
    conn: Connection,
    _key: Key,
    _dir: tempfile::TempDir,
    alice: Principal,
    tenant: TenantId,
    repo: RepoId,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    Key::create(&path).unwrap();
    let key = Key::load(&path).unwrap();
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    sentinel_store::migrate(&mut conn).unwrap();
    let alice = Principal::new(UserId::new(), Permissions::ALL, None, None);
    let (tenant, repo) = (TenantId::new(), RepoId::new());
    let tx = conn.transaction().unwrap();
    provisioning::insert_human(&tx, alice.user, "alice", true, NOW).unwrap();
    auth::create_namespace(
        &tx,
        alice,
        tenant,
        Namespace::parse("acme").unwrap(),
        NamespaceKind::Personal(alice.user),
        NOW,
    )
    .unwrap();
    auth::create_repo(&tx, alice, tenant, repo, "app", NOW).unwrap();
    sentinel_store::github_app::stand_in(&tx).unwrap();
    let installation = sources_forge::refresh(
        &tx,
        Snapshot {
            app: sentinel_store::github_app::stand_in_id(),
            external_id: INSTALLATION,
            account_id: ACCOUNT,
            login: "account",
            personal: false,
            suspended: false,
            permissions_valid: true,
            runner: sentinel_core::RunnerPermissions::ALL,
            write: sentinel_core::WritePermissions::ALL,
            expected: 0,
        },
        NOW,
    )
    .unwrap();
    registration::bind_installation_trusted(&tx, installation, tenant, NOW).unwrap();
    sources::bind(
        &tx,
        Authority::HostLocal,
        Some(alice.user),
        sources::Update {
            repo,
            expected: 0,
            binding: &Binding {
                remote: REMOTE.into(),
                allowed_refs: vec![REF.into(), RELEASE.into()],
                pipeline_path: ".sentinel.yml".into(),
                trust: String::new(),
            },
            credential: &Credential::Public,
            forge: Some((installation, GITHUB_REPO_ID)),
        },
        &["https://github.com".into()],
        &key,
        NOW,
    )
    .unwrap();
    tx.commit().unwrap();
    Fixture {
        conn,
        _key: key,
        _dir: dir,
        alice,
        tenant,
        repo,
    }
}

fn spec_at(reference: &str) -> RunSpec {
    let yaml = format!(
        "schema: 1\non: [push]\njobs:\n  build:\n    image: {IMAGE}\n    steps: [{{ id: s, run: 'true' }}]\n  test:\n    image: {IMAGE}\n    needs: [build]\n    steps: [{{ id: s, run: 'true' }}]\n"
    );
    RunSpec::new(
        PinnedSource::new(REMOTE, SHA_B, Some(reference)).unwrap(),
        compile_str(&yaml).unwrap(),
    )
    .unwrap()
}

fn create_run(f: &mut Fixture, at: UnixMillis) -> (RunId, Vec<JobId>) {
    create_run_on(f, at, REF)
}

fn create_run_on(f: &mut Fixture, at: UnixMillis, reference: &str) -> (RunId, Vec<JobId>) {
    create_run_for(f, at, reference, None)
}

fn create_run_for(
    f: &mut Fixture,
    at: UnixMillis,
    reference: &str,
    pull: Option<u64>,
) -> (RunId, Vec<JobId>) {
    let (tenant, repo) = (f.tenant, f.repo);
    let run = RunId::new();
    let spec = spec_at(reference);
    let tx = f.conn.transaction().unwrap();
    let jobs = runs::create_run(&tx, tenant, repo, run, &spec, at).unwrap();
    provenance::insert(
        &tx,
        &Provenance {
            tenant,
            repo,
            trigger: pull.map_or("push", |_| "pull_request").into(),
            delivery: None,
            provider: None,
            ref_name: Some(reference.into()),
            old_sha: None,
            new_sha: Some(SHA_B.into()),
            head_sha: pull.map(|_| SHA_B.into()),
            base_sha: None,
            merge_sha: None,
            pipeline_sha: SHA_B.into(),
            pipeline_path: Some(".sentinel.yml".into()),
            pipeline_digest: spec.pipeline.digest.to_le_bytes(),
            pr_number: pull,
            group_ref: None,
        },
        run,
        at,
    )
    .unwrap();
    checks::record_run(&tx, tenant, run, at).unwrap();
    tx.commit().unwrap();
    (run, jobs)
}

fn finish(f: &mut Fixture, jobs: &[JobId]) {
    for job in jobs {
        let tx = f.conn.transaction().unwrap();
        sentinel_store::jobs::transition(
            &tx,
            f.tenant,
            *job,
            Actor::Controller,
            JobEvent::CancelBeforeStart,
            NOW,
        )
        .unwrap();
        tx.commit().unwrap();
    }
}

fn states(f: &Fixture, run: RunId, jobs: &[JobId]) -> Vec<JobState> {
    let all = runs::run_jobs(&f.conn, f.tenant, run).unwrap();
    jobs.iter()
        .map(|job| {
            all.iter()
                .find(|(id, _)| id == job)
                .map(|(_, state)| *state)
                .unwrap()
        })
        .collect()
}

fn accept(f: &mut Fixture, delivery: &str, digest: u8, event: &Event) -> (String, bool) {
    let tx = f.conn.transaction().unwrap();
    let out = github_events::accept(
        &tx,
        sentinel_store::github_app::stand_in_id(),
        delivery,
        &[digest; 32],
        event,
        NOW,
    );
    match out {
        Ok(done) => {
            tx.commit().unwrap();
            done
        }
        Err(error) => {
            tx.rollback().unwrap();
            panic!("accept failed: {error:?}");
        }
    }
}

/// The operator narrows the binding: only `main` is allowed from now on.
fn narrow_to_main(f: &Fixture) {
    let narrowed = Binding {
        remote: REMOTE.into(),
        allowed_refs: vec![REF.into()],
        pipeline_path: ".sentinel.yml".into(),
        trust: String::new(),
    };
    let changed = f
        .conn
        .execute(
            "UPDATE source_bindings SET binding = ?2 WHERE repo_id = ?1",
            rusqlite::params![f.repo.as_bytes(), serde_json::to_vec(&narrowed).unwrap()],
        )
        .unwrap();
    assert_eq!(changed, 1);
}

fn binding_state(f: &Fixture, repo: RepoId) -> (bool, Vec<u8>, i64) {
    f.conn
        .query_row(
            "SELECT revoked,credential,version FROM source_bindings WHERE repo_id=?1",
            [repo.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
}

fn installation_state(f: &Fixture) -> (bool, bool) {
    f.conn
        .query_row(
            "SELECT suspended,permissions_valid FROM installations WHERE external_id='42'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}

#[test]
fn a_receipt_replays_identically_and_a_changed_body_conflicts() {
    let mut f = fixture();
    let event = Event::Installation {
        installation: INSTALLATION,
        disable: true,
    };
    let (outcome, duplicate) = accept(&mut f, "d-1", 7, &event);
    assert_eq!(outcome, "installation_disabled");
    assert!(!duplicate);
    let replay = accept(&mut f, "d-1", 7, &event);
    assert_eq!(replay, (outcome, true));
    let tx = f.conn.transaction().unwrap();
    assert_matches!(
        github_events::accept(
            &tx,
            sentinel_store::github_app::stand_in_id(),
            "d-1",
            &[9; 32],
            &event,
            NOW
        ),
        Err(Error::Conflict)
    );
    tx.rollback().unwrap();
}

/// A run that passed, and a newer one that decides what its check says. Re-run starts what failed there only where that
/// is of a pull request as well, not a run of another branch.
#[test]
fn a_rerequest_of_a_check_that_another_run_decides_starts_only_one_of_its_kind() {
    for (number, outcome) in [(None, "decided_elsewhere"), (Some(8), "rerequested")] {
        let mut f = fixture();
        let (clicked, jobs) = match number {
            None => create_run(&mut f, NOW),
            some => create_run_for(&mut f, NOW, REF, some),
        };
        let other = match number {
            None => (RELEASE, None),
            Some(_) => (REF, Some(7)),
        };
        let (pull, pull_jobs) = create_run_for(&mut f, UnixMillis(NOW.0 + 1), other.0, other.1);
        let worker = Actor::Worker(Fence(1));
        for (actor, event) in [
            (Actor::Controller, JobEvent::Leased(Fence(1))),
            (worker, JobEvent::PreparationStarted),
            (worker, JobEvent::StepsStarted),
            (worker, JobEvent::FinalizationStarted),
            (worker, JobEvent::Passed),
        ] {
            let tx = f.conn.transaction().unwrap();
            sentinel_store::jobs::transition(&tx, f.tenant, jobs[0], actor, event, NOW).unwrap();
            tx.commit().unwrap();
        }
        finish(&mut f, &pull_jobs);
        let shown = checks::of_run(&f.conn, f.tenant, clicked)
            .unwrap()
            .into_iter()
            .find(|row| row.scope == jobs[0].to_string())
            .unwrap();
        assert!(
            shown.summary.starts_with(match number {
                None => "Decided by a newer run",
                Some(_) => "Decided by pull request #7",
            }),
            "{shown:?}"
        );
        let tx = f.conn.transaction().unwrap();
        checks::create_started(&tx, shown.id, shown.seq, NOW).unwrap();
        checks::published(
            &tx,
            shown.id,
            shown.seq,
            4242,
            Some(9001),
            NOW,
            shown.status,
        )
        .unwrap();
        tx.commit().unwrap();
        let before = states(&f, clicked, &jobs);
        let event = Event::Rerequest {
            installation: INSTALLATION,
            repository: GITHUB_REPO_ID,
            head: SHA_B.into(),
            check: Some((4242, checks::create_identity(&shown.external_id, shown.seq))),
            suite: 9001,
        };
        assert_eq!(accept(&mut f, "d-other", 1, &event).0, outcome);
        let started = states(&f, pull, &pull_jobs) == [JobState::Queued, JobState::Blocked];
        assert_eq!(started, number.is_some());
        assert_eq!(states(&f, clicked, &jobs), before);
    }
}

#[test]
fn a_check_run_rerequest_requeues_the_terminal_run() {
    let mut f = fixture();
    let (run, jobs) = create_run(&mut f, NOW);
    finish(&mut f, &jobs);
    let publication = checks::of_run(&f.conn, f.tenant, run)
        .unwrap()
        .into_iter()
        .find(|row| row.scope == jobs[0].to_string())
        .unwrap();
    let tx = f.conn.transaction().unwrap();
    checks::create_started(&tx, publication.id, publication.seq, NOW).unwrap();
    checks::published(
        &tx,
        publication.id,
        publication.seq,
        4242,
        Some(9001),
        NOW,
        publication.status,
    )
    .unwrap();
    tx.commit().unwrap();
    let (outcome, duplicate) = accept(
        &mut f,
        "d-rerequest",
        1,
        &Event::Rerequest {
            installation: INSTALLATION,
            repository: GITHUB_REPO_ID,
            head: SHA_B.into(),
            check: Some((
                4242,
                checks::create_identity(&publication.external_id, publication.seq),
            )),
            suite: 9001,
        },
    );
    assert_eq!(outcome, "rerequested");
    assert!(!duplicate);
    let states = states(&f, run, &jobs);
    assert_eq!(states, vec![JobState::Queued, JobState::Blocked]);
    // How each had ended is kept for the list of its attempts, and nobody here asked for the next one.
    let kept: i64 = f
        .conn
        .query_row(
            "SELECT COUNT(*) FROM job_reruns WHERE state_code >= 16 AND user_id IS NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(kept, jobs.len() as i64);
    let after = checks::of_run(&f.conn, f.tenant, run).unwrap();
    assert!(
        after
            .iter()
            .all(|row| row.seq > 1 && row.published_seq < row.seq),
        "{after:?}"
    );
    // Completed check runs are immutable on GitHub: a rerun creates fresh runs without a handle.
    assert!(
        after.iter().all(|row| row.check_run_id.is_none()),
        "{after:?}"
    );
    let replay = accept(
        &mut f,
        "d-rerequest",
        1,
        &Event::Rerequest {
            installation: INSTALLATION,
            repository: GITHUB_REPO_ID,
            head: SHA_B.into(),
            check: Some((4242, publication.external_id.clone())),
            suite: 9001,
        },
    );
    assert_eq!(replay, ("rerequested".to_owned(), true));
    let again = accept(
        &mut f,
        "d-rerequest-2",
        2,
        &Event::Rerequest {
            installation: INSTALLATION,
            repository: GITHUB_REPO_ID,
            head: SHA_B.into(),
            check: Some((4242, publication.external_id.clone())),
            suite: 9001,
        },
    );
    assert_eq!(again.0, "unknown_check");
}

#[test]
fn a_rerequest_resets_a_canceled_previously_leased_run_without_touching_attempts() {
    let mut f = fixture();
    let (run, jobs) = create_run(&mut f, NOW);
    let tenant = f.tenant;
    let first = jobs[0];
    let fence = {
        let tx = f.conn.transaction().unwrap();
        runs::resolve_image(
            &tx,
            tenant,
            first,
            "sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662",
            "linux/amd64",
        )
        .unwrap();
        let (_, fence) = sentinel_store::jobs::lease(
            &tx,
            tenant,
            first,
            WorkerId::new(),
            UnixMillis(NOW.0 + 60_000),
            NOW,
        )
        .unwrap();
        tx.commit().unwrap();
        fence
    };
    assert_eq!(fence, Fence(1));
    let tx = f.conn.transaction().unwrap();
    sentinel_store::dispatch::cancel_run(&tx, tenant, run, NOW).unwrap();
    sentinel_store::jobs::transition(
        &tx,
        tenant,
        first,
        Actor::Worker(fence),
        JobEvent::Failed(FailureClass::Canceled),
        NOW,
    )
    .unwrap();
    tx.commit().unwrap();

    let attempt_rows = |conn: &Connection| {
        let mut stmt = conn
            .prepare(
                "SELECT id, fence, worker_id, lease_until_ms, offered_ms, acked_ms, released_ms
                 FROM attempts ORDER BY id",
            )
            .unwrap();
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, Option<i64>>(5)?,
                row.get::<_, Option<i64>>(6)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
    };
    let before = attempt_rows(&f.conn);
    assert_eq!(before.len(), 1);
    let rows = checks::of_run(&f.conn, tenant, run).unwrap();
    let tx = f.conn.transaction().unwrap();
    for row in rows {
        checks::published(&tx, row.id, row.seq, 4242, Some(9001), NOW, row.status).unwrap();
    }
    tx.commit().unwrap();

    let (outcome, _) = accept(
        &mut f,
        "d-canceled-rerequest",
        9,
        &Event::Rerequest {
            installation: INSTALLATION,
            repository: GITHUB_REPO_ID,
            head: SHA_B.into(),
            check: None,
            suite: 9001,
        },
    );
    assert_eq!(outcome, "rerequested");
    assert_eq!(
        states(&f, run, &jobs),
        vec![JobState::Queued, JobState::Blocked]
    );
    assert_eq!(attempt_rows(&f.conn), before);
    for job in jobs {
        let row = sentinel_store::jobs::get_job(&f.conn, tenant, job).unwrap();
        assert!(!row.cancel_requested);
        assert_eq!(row.fence.0, i64::from(job == first) as u64);
    }
    assert!(
        !f.conn
            .query_row(
                "SELECT cancel_requested FROM runs WHERE id=?1",
                [run.as_bytes()],
                |row| row.get::<_, bool>(0),
            )
            .unwrap()
    );
    let tx = f.conn.transaction().unwrap();
    let (_, next_fence) = sentinel_store::jobs::lease(
        &tx,
        tenant,
        first,
        WorkerId::new(),
        UnixMillis(NOW.0 + 120_000),
        NOW,
    )
    .unwrap();
    tx.commit().unwrap();
    assert_eq!(next_fence, Fence(2));
}

#[test]
fn a_rerequest_names_the_run_by_its_create_identity() {
    let mut f = fixture();
    let (run, jobs) = create_run(&mut f, NOW);
    finish(&mut f, &jobs);
    let publication = checks::of_run(&f.conn, f.tenant, run)
        .unwrap()
        .into_iter()
        .find(|row| row.scope == jobs[0].to_string())
        .unwrap();
    let tx = f.conn.transaction().unwrap();
    checks::create_started(&tx, publication.id, publication.seq, NOW).unwrap();
    checks::published(
        &tx,
        publication.id,
        publication.seq,
        4242,
        Some(9001),
        NOW,
        publication.status,
    )
    .unwrap();
    tx.commit().unwrap();
    let identity = checks::create_identity(&publication.external_id, publication.seq);
    let (outcome, _) = accept(
        &mut f,
        "d-foreign",
        3,
        &Event::Rerequest {
            installation: INSTALLATION,
            repository: GITHUB_REPO_ID,
            head: SHA_B.into(),
            check: Some((4242, format!("{}:99", publication.external_id))),
            suite: 9001,
        },
    );
    assert_eq!(outcome, "unknown_check");
    let (outcome, _) = accept(
        &mut f,
        "d-identity",
        1,
        &Event::Rerequest {
            installation: INSTALLATION,
            repository: GITHUB_REPO_ID,
            head: SHA_B.into(),
            check: Some((4242, identity)),
            suite: 9001,
        },
    );
    assert_eq!(outcome, "rerequested");
}

#[test]
fn receipts_are_purged_by_age_but_never_inside_the_replay_window() {
    let mut f = fixture();
    let event = Event::Installation {
        installation: INSTALLATION,
        disable: false,
    };
    for n in 0..3 {
        accept(&mut f, &format!("d-{n}"), 7, &event);
    }
    let receipts = |f: &Fixture| -> i64 {
        f.conn
            .query_row("SELECT count(*) FROM github_events", [], |r| r.get(0))
            .unwrap()
    };
    let tx = f.conn.transaction().unwrap();
    let inside = UnixMillis(NOW.0 + 1_000);
    assert_eq!(
        github_events::purge_receipts(&tx, inside, inside, 100).unwrap(),
        0
    );
    tx.commit().unwrap();
    assert_eq!(receipts(&f), 3);
    let later = UnixMillis(NOW.0 + github_events::MIN_RECEIPT_RETENTION_MS + 1);
    let tx = f.conn.transaction().unwrap();
    assert_eq!(
        github_events::purge_receipts(&tx, later, later, 2).unwrap(),
        2
    );
    assert_eq!(
        github_events::purge_receipts(&tx, later, later, 2).unwrap(),
        1
    );
    tx.commit().unwrap();
    assert_eq!(receipts(&f), 0);
}

#[test]
fn a_check_suite_rerequest_also_reaches_checks_whose_suite_is_unknown() {
    let mut f = fixture();
    let (run, jobs) = create_run(&mut f, NOW);
    finish(&mut f, &jobs);
    let rows = checks::of_run(&f.conn, f.tenant, run).unwrap();
    let tx = f.conn.transaction().unwrap();
    for (i, row) in rows.iter().enumerate() {
        let suite = if i == 0 { Some(7001) } else { None };
        checks::published(
            &tx,
            row.id,
            row.seq,
            5000 + i as i64,
            suite,
            NOW,
            row.status,
        )
        .unwrap();
    }
    tx.commit().unwrap();
    let (outcome, _) = accept(
        &mut f,
        "d-suite",
        3,
        &Event::Rerequest {
            installation: INSTALLATION,
            repository: GITHUB_REPO_ID,
            head: SHA_B.into(),
            check: None,
            suite: 7001,
        },
    );
    assert_eq!(outcome, "rerequested");
    let states = states(&f, run, &jobs);
    assert_eq!(states, vec![JobState::Queued, JobState::Blocked]);
}

#[test]
fn a_rerequest_never_touches_a_superseded_run() {
    let mut f = fixture();
    let (old, old_jobs) = create_run(&mut f, NOW);
    let (_new, _new_jobs) = create_run(&mut f, UnixMillis(NOW.0 + 1));
    finish(&mut f, &old_jobs);
    let (outcome, _) = accept(
        &mut f,
        "d-stale",
        4,
        &Event::Rerequest {
            installation: INSTALLATION,
            repository: GITHUB_REPO_ID,
            head: SHA_B.into(),
            check: None,
            suite: 1,
        },
    );
    assert_eq!(outcome, "active_or_superseded");
    assert!(
        states(&f, old, &old_jobs)
            .iter()
            .all(|state| matches!(state, JobState::Terminal(_))),
        "the superseded run stayed terminal"
    );
    let _ = old;
}

#[test]
fn a_rerequest_skips_a_candidate_the_binding_no_longer_allows_and_reruns_the_rest() {
    let mut f = fixture();
    let (allowed, allowed_jobs) = create_run(&mut f, NOW);
    // The operator narrows the binding to `main`: the run of the other ref is no longer allowed.
    let (barred, barred_jobs) = create_run_on(&mut f, NOW, RELEASE);
    finish(&mut f, &allowed_jobs);
    finish(&mut f, &barred_jobs);
    narrow_to_main(&f);
    let event = Event::Rerequest {
        installation: INSTALLATION,
        repository: GITHUB_REPO_ID,
        head: SHA_B.into(),
        check: None,
        suite: 3,
    };
    let (outcome, duplicate) = accept(&mut f, "d-narrowed", 6, &event);
    assert_eq!(outcome, "rerequested");
    assert!(!duplicate);
    assert_eq!(
        states(&f, allowed, &allowed_jobs),
        vec![JobState::Queued, JobState::Blocked],
        "the allowed run reran"
    );
    assert!(
        states(&f, barred, &barred_jobs)
            .iter()
            .all(|state| matches!(state, JobState::Terminal(_))),
        "the disallowed run was left alone"
    );
    // The receipt was committed with the rerun, so a redelivery replays it.
    assert_eq!(
        accept(&mut f, "d-narrowed", 6, &event),
        ("rerequested".to_owned(), true)
    );
}

#[test]
fn a_rerequest_that_only_finds_forbidden_candidates_is_receipted_not_failed() {
    let mut f = fixture();
    let (barred, barred_jobs) = create_run_on(&mut f, NOW, RELEASE);
    finish(&mut f, &barred_jobs);
    narrow_to_main(&f);
    let event = Event::Rerequest {
        installation: INSTALLATION,
        repository: GITHUB_REPO_ID,
        head: SHA_B.into(),
        check: None,
        suite: 4,
    };
    let (outcome, duplicate) = accept(&mut f, "d-forbidden", 8, &event);
    assert_eq!(outcome, "source_not_allowed");
    assert!(!duplicate);
    assert!(
        states(&f, barred, &barred_jobs)
            .iter()
            .all(|state| matches!(state, JobState::Terminal(_)))
    );
    assert_eq!(
        accept(&mut f, "d-forbidden", 8, &event),
        ("source_not_allowed".to_owned(), true)
    );
}

#[test]
fn a_rerequest_refuses_unbound_and_revoked_targets() {
    let mut f = fixture();
    let (outcome, _) = accept(
        &mut f,
        "d-unknown-installation",
        5,
        &Event::Rerequest {
            installation: 999,
            repository: GITHUB_REPO_ID,
            head: SHA_B.into(),
            check: None,
            suite: 1,
        },
    );
    assert_eq!(outcome, "unbound_installation");
    let (outcome, _) = accept(
        &mut f,
        "d-unknown-repo",
        6,
        &Event::Rerequest {
            installation: INSTALLATION,
            repository: 555,
            head: SHA_B.into(),
            check: None,
            suite: 1,
        },
    );
    assert_eq!(outcome, "unbound_repository");
    let (run, jobs) = create_run(&mut f, NOW);
    finish(&mut f, &jobs);
    let tx = f.conn.transaction().unwrap();
    sources::revoke(
        &tx,
        Authority::HostLocal,
        Some(f.alice.user),
        f.repo,
        1,
        NOW,
    )
    .unwrap();
    tx.commit().unwrap();
    let (outcome, _) = accept(
        &mut f,
        "d-revoked",
        7,
        &Event::Rerequest {
            installation: INSTALLATION,
            repository: GITHUB_REPO_ID,
            head: SHA_B.into(),
            check: None,
            suite: 1,
        },
    );
    assert_eq!(outcome, "unbound_repository");
    assert!(
        states(&f, run, &jobs)
            .iter()
            .all(|state| matches!(state, JobState::Terminal(_)))
    );
}

#[test]
fn installation_events_disable_issuance_and_schedule_a_refresh() {
    let mut f = fixture();
    let (outcome, _) = accept(
        &mut f,
        "d-install",
        8,
        &Event::Installation {
            installation: INSTALLATION,
            disable: true,
        },
    );
    assert_eq!(outcome, "installation_disabled");
    assert_eq!(installation_state(&f), (true, false));
    assert!(github_events::due(&f.conn, NOW).unwrap().is_some());
    // A lifted suspension is untrusted until the authenticated refresh lands; a webhook alone cannot re-enable issuance.
    let (outcome, _) = accept(
        &mut f,
        "d-unsuspend",
        9,
        &Event::Installation {
            installation: INSTALLATION,
            disable: false,
        },
    );
    assert_eq!(outcome, "refresh_pending");
    assert_eq!(installation_state(&f), (true, false));
    let work = github_events::due(&f.conn, NOW)
        .unwrap()
        .expect("a refresh");
    assert_eq!(work.seq, 2);
}

#[test]
fn removed_repositories_revoke_bindings_and_clear_credentials() {
    let mut f = fixture();
    let before = binding_state(&f, f.repo);
    assert!(!before.0, "the binding starts active");
    let (outcome, _) = accept(
        &mut f,
        "d-repos",
        10,
        &Event::Repositories {
            installation: INSTALLATION,
            removed: vec![GITHUB_REPO_ID],
        },
    );
    assert_eq!(outcome, "repository_access_changed");
    let (revoked, credential, version) = binding_state(&f, f.repo);
    assert!(revoked, "the binding is revoked");
    assert!(credential.is_empty(), "the sealed credential is destroyed");
    assert!(version > before.2, "the version moved");
    assert!(github_events::due(&f.conn, NOW).unwrap().is_some());
}

#[test]
fn a_rename_asks_github_and_a_deletion_ends_access_at_once() {
    let mut f = fixture();
    let event = |gone| Event::Repository {
        installation: INSTALLATION,
        repository: GITHUB_REPO_ID,
        gone,
    };
    let (outcome, _) = accept(&mut f, "d-renamed", 1, &event(false));
    assert_eq!(outcome, "refresh_pending");
    assert!(!binding_state(&f, f.repo).0, "a rename takes nothing away");
    assert!(github_events::due(&f.conn, NOW).unwrap().is_some());
    let (outcome, _) = accept(&mut f, "d-deleted", 2, &event(true));
    assert_eq!(outcome, "refresh_pending");
    assert!(binding_state(&f, f.repo).0);
}

#[test]
fn refresh_rows_fence_stale_settlements_and_finish_gone_targets() {
    let mut f = fixture();
    let tx = f.conn.transaction().unwrap();
    github_events::seed(&tx, NOW).unwrap();
    tx.commit().unwrap();
    let first = github_events::due(&f.conn, NOW).unwrap().unwrap();
    let id = InstallationId::from_bytes(first.id).unwrap();
    let tx = f.conn.transaction().unwrap();
    github_events::schedule(&tx, id, NOW).unwrap();
    tx.commit().unwrap();
    let fresh = github_events::due(&f.conn, NOW).unwrap().unwrap();
    assert_eq!((fresh.id, fresh.seq), (first.id, first.seq + 1));
    let tx = f.conn.transaction().unwrap();
    github_events::settled(&tx, &first, NOW, false).unwrap();
    github_events::finished(&tx, &first).unwrap();
    tx.commit().unwrap();
    let still = github_events::due(&f.conn, NOW).unwrap().unwrap();
    assert_eq!(still.seq, fresh.seq, "an older pass settles nothing");
    let tx = f.conn.transaction().unwrap();
    github_events::settled(&tx, &fresh, NOW, false).unwrap();
    tx.commit().unwrap();
    assert!(github_events::due(&f.conn, NOW).unwrap().is_none());
    let later = UnixMillis(NOW.0 + 300_000);
    assert!(github_events::due(&f.conn, later).unwrap().is_some());
    let tx = f.conn.transaction().unwrap();
    github_events::finished(&tx, &fresh).unwrap();
    tx.commit().unwrap();
    assert!(github_events::due(&f.conn, later).unwrap().is_none());
}

#[test]
fn a_confirmed_gone_installation_revokes_everything() {
    let mut f = fixture();
    let tx = f.conn.transaction().unwrap();
    github_events::seed(&tx, NOW).unwrap();
    tx.commit().unwrap();
    let work = github_events::due(&f.conn, NOW).unwrap().unwrap();
    let tx = f.conn.transaction().unwrap();
    github_events::installation_gone(&tx, &work, NOW).unwrap();
    tx.commit().unwrap();
    assert_eq!(installation_state(&f), (true, false));
    let (revoked, credential, _) = binding_state(&f, f.repo);
    assert!(revoked && credential.is_empty());
    assert!(github_events::due(&f.conn, NOW).unwrap().is_none());
}

#[test]
fn a_row_that_keeps_failing_is_pushed_out_and_then_quarantined() {
    let mut f = fixture();
    let tx = f.conn.transaction().unwrap();
    github_events::seed(&tx, NOW).unwrap();
    tx.commit().unwrap();
    let mut work = github_events::due(&f.conn, NOW).unwrap().unwrap();
    let mut last = 0;
    for _ in 0..(github_events::QUARANTINE_AFTER + 2) {
        let tx = f.conn.transaction().unwrap();
        github_events::settled(&tx, &work, NOW, true).unwrap();
        tx.commit().unwrap();
        let (attempts, next): (u32, i64) = f
            .conn
            .query_row(
                "SELECT attempts,next_ms FROM github_refresh WHERE id=?1",
                [work.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(next > NOW.0, "a failed row is never left due");
        assert!(next >= last, "the back-off never shrinks");
        last = next;
        work.attempts = attempts;
    }
    assert!(
        last >= NOW.0 + 60 * 60 * 1000,
        "a row that failed {} times waits an hour: {}",
        work.attempts,
        last - NOW.0
    );
}

/// GitHub offers *Re-run* on every check of an App, also on one that no run stands behind.
#[test]
fn a_rerequest_of_a_pull_request_that_had_no_merge_looks_at_it_again() {
    let mut f = fixture();
    let base = "a".repeat(40);
    let tx = f.conn.transaction().unwrap();
    let first = intake::accept(
        &tx,
        f.repo,
        &intake::NewDelivery {
            authentication: intake::Authentication::SignedWebhook,
            provider: "github",
            external_id: "pushed",
            event: "pull_request",
            ref_name: REF,
            old_sha: &base,
            new_sha: SHA_B,
        },
        Some(&intake::PrTerms {
            number: 7,
            action: "synchronize",
            draft: false,
            head_ref: "feature",
            head_sha: SHA_B,
            head_repo: GITHUB_REPO_ID,
            base_ref: "main",
            base_sha: &base,
            merge_sha: None,
            updated: Some(UnixMillis(NOW.0 - 20_000)),
        }),
        UnixMillis(NOW.0 - 20_000),
    )
    .unwrap()
    .id();
    intake::settle(&tx, first, Ignored(intake::MERGE_UNANSWERED), NOW).unwrap();
    let check = checks::of_delivery(&tx, first).unwrap().unwrap();
    checks::create_started(&tx, check.id, check.seq, NOW).unwrap();
    checks::published(
        &tx,
        check.id,
        check.seq,
        4242,
        Some(9001),
        NOW,
        check.status,
    )
    .unwrap();
    tx.commit().unwrap();
    let event = Event::Rerequest {
        installation: INSTALLATION,
        repository: GITHUB_REPO_ID,
        head: SHA_B.into(),
        check: Some((4242, checks::create_identity(&check.external_id, check.seq))),
        suite: 9001,
    };
    assert_eq!(accept(&mut f, "d-again", 1, &event).0, "rerequested");
    let open = |f: &Fixture| {
        intake::list(&f.conn, f.tenant, f.repo, Some(intake::State::Pending), 10).unwrap()
    };
    let [again] = &open(&f)[..] else {
        panic!("one event is looked at again");
    };
    let (old, new) = (
        intake::pr_for(&f.conn, first).unwrap().unwrap(),
        intake::pr_for(&f.conn, again.id).unwrap().unwrap(),
    );
    assert_eq!(
        (new.number, &new.head_sha, &new.base_sha, &new.action),
        (7, &old.head_sha, &old.base_sha, &old.action)
    );
    // A push from before the request, of which GitHub tells after it, is still the newer one.
    let tx = f.conn.transaction().unwrap();
    let pushed = intake::accept(
        &tx,
        f.repo,
        &intake::NewDelivery {
            authentication: intake::Authentication::SignedWebhook,
            provider: "github",
            external_id: "pushed-since",
            event: "pull_request",
            ref_name: REF,
            old_sha: &base,
            new_sha: &"c".repeat(40),
        },
        Some(&intake::PrTerms {
            number: 7,
            action: "synchronize",
            draft: false,
            head_ref: "feature",
            head_sha: &"c".repeat(40),
            head_repo: GITHUB_REPO_ID,
            base_ref: "main",
            base_sha: &base,
            merge_sha: None,
            updated: Some(UnixMillis(NOW.0 - 5_000)),
        }),
        UnixMillis(NOW.0 + 5_000),
    )
    .unwrap()
    .id();
    intake::settle(&tx, again.id, Ignored("no_trigger"), NOW).unwrap();
    intake::settle(&tx, pushed, Ignored(intake::MERGE_UNANSWERED), NOW).unwrap();
    let counts: Vec<[u8; 16]> = tx
        .prepare("SELECT event FROM check_pulls WHERE number = 7")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(counts, [*pushed.as_bytes()]);
    tx.rollback().unwrap();
    // What the new one says takes the place of "not tested".
    let tx = f.conn.transaction().unwrap();
    intake::settle(&tx, again.id, Ignored("no_trigger"), NOW).unwrap();
    tx.commit().unwrap();
    let check = checks::of_delivery(&f.conn, again.id).unwrap().unwrap();
    assert_eq!(check.conclusion, Some(checks::Conclusion::Neutral));
    assert_eq!(accept(&mut f, "d-old", 2, &event).0, "unknown_check");
    assert!(open(&f).is_empty());
}

#[test]
fn the_candidate_limit_bounds_a_rerequest() {
    let mut f = fixture();
    for i in 0..66u32 {
        let (_run, jobs) = create_run(&mut f, UnixMillis(NOW.0 + i64::from(i) + 1));
        finish(&mut f, &jobs);
    }
    let (outcome, _) = accept(
        &mut f,
        "d-fanout",
        11,
        &Event::Rerequest {
            installation: INSTALLATION,
            repository: GITHUB_REPO_ID,
            head: SHA_B.into(),
            check: None,
            suite: 77,
        },
    );
    assert_eq!(outcome, "rerequest_limit");
}

#[test]
fn the_rerequest_lookups_are_index_ranges() {
    let f = fixture();
    let plan_of = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> String {
        let mut stmt = f
            .conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap();
        let rows: Vec<String> = stmt
            .query_map(params, |r| r.get(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        rows.join(" | ")
    };
    let id = [0u8; 16];
    let candidates = plan_of(
        github_events::RERUN_CANDIDATES_SQL,
        &[&id.as_slice(), &SHA_B, &Some(1i64), &"x", &1i64],
    );
    assert!(
        candidates.contains("check_publications_name"),
        "a rerequest finds a head's runs on its index: {candidates}"
    );
    assert!(
        !candidates.contains("SCAN check_publications"),
        "{candidates}"
    );
    let unmerged = plan_of(
        github_events::UNMERGED_SQL,
        &[&id.as_slice(), &SHA_B, &Some(1i64), &"x", &1i64],
    );
    assert!(!unmerged.contains("SCAN"), "{unmerged}");
    let stale = plan_of(github_events::RERUN_STALE_SQL, &[&id.as_slice()]);
    assert!(
        stale.contains("runs_by_repo"),
        "the newer-run check is a range of the repository's runs: {stale}"
    );
    assert!(!stale.contains("SCAN newer"), "{stale}");
}

#[test]
fn a_runs_recorded_actor_cannot_be_rewritten() {
    let mut f = fixture();
    let (run, _) = create_run(&mut f, NOW);
    let alice = [7u8; 16];
    f.conn
        .execute(
            "UPDATE run_provenance SET actor_user_id = ?2 WHERE run_id = ?1",
            rusqlite::params![run.as_bytes().as_slice(), alice.as_slice()],
        )
        .expect_err("provenance is written once");
}

fn github_check(id: i64, suite: i64, name: &str, conclusion: Option<&str>) -> on_github::Check {
    on_github::Check {
        id,
        suite,
        head: SHA_B.into(),
        name: name.into(),
        app: "GitHub Actions".into(),
        status: match conclusion {
            Some(_) => on_github::Status::Completed,
            None => on_github::Status::Queued,
        },
        conclusion: conclusion.map(Into::into),
        started: Some(NOW),
        completed: conclusion.map(|_| UnixMillis(NOW.0 + id)),
        url: Some("https://github.com/account/app/actions/runs/1/job/2".into()),
    }
}

fn tell(f: &mut Fixture, check: &on_github::Check, now: UnixMillis) -> bool {
    let tx = f.conn.transaction().unwrap();
    let kept = on_github::record(&tx, (f.tenant, f.repo), check, now).unwrap();
    tx.commit().unwrap();
    kept
}

fn shown(f: &Fixture, run: RunId) -> Vec<(String, Option<String>)> {
    status::run(&f.conn, f.tenant, run)
        .unwrap()
        .on_github
        .into_iter()
        .map(|check| (check.name, check.conclusion))
        .collect()
}

fn purge_checks(f: &mut Fixture, now: UnixMillis) -> usize {
    let tx = f.conn.transaction().unwrap();
    let dropped = on_github::purge(&tx, now, 1000).unwrap();
    tx.commit().unwrap();
    dropped
}

#[test]
fn a_run_shows_what_others_say_of_its_commit_and_keeps_its_own_state() {
    let mut f = fixture();
    // GitHub tells of its jobs before the push has become a run.
    assert!(tell(&mut f, &github_check(5, 1, "windows", None), NOW));
    let (run, _) = create_run(&mut f, NOW);
    assert_eq!(shown(&f, run), [("windows".into(), None)]);
    let before = status::run(&f.conn, f.tenant, run).unwrap().state;
    let version = status::run_version(&f.conn, f.tenant, run).unwrap();

    assert!(tell(
        &mut f,
        &github_check(5, 1, "windows", Some("failure")),
        NOW
    ));
    let failed = [("windows".to_owned(), Some("failure".to_owned()))];
    assert_eq!(shown(&f, run), failed);
    assert_eq!(status::run(&f.conn, f.tenant, run).unwrap().state, before);
    let now = status::run_version(&f.conn, f.tenant, run).unwrap();
    assert_ne!(
        now.version, version.version,
        "whoever watches the run is told"
    );
    assert_eq!(now.finished, version.finished);

    // An event that comes late or twice takes nothing back, a job that ran again replaces itself, and another
    // workflow's job of the same name stands beside it.
    assert!(!tell(&mut f, &github_check(5, 1, "windows", None), NOW));
    assert!(!tell(
        &mut f,
        &github_check(4, 1, "windows", Some("success")),
        NOW
    ));
    assert_eq!(shown(&f, run), failed);
    assert!(tell(&mut f, &github_check(9, 1, "windows", None), NOW));
    assert!(tell(
        &mut f,
        &github_check(6, 2, "windows", Some("success")),
        NOW
    ));
    assert_eq!(
        shown(&f, run),
        [
            ("windows".into(), None),
            ("windows".into(), Some("success".into()))
        ]
    );
}

#[test]
fn a_pull_requests_run_shows_the_checks_of_its_own_commit_and_not_of_the_merge() {
    let mut f = fixture();
    let (run, _) = create_run(&mut f, NOW);
    let head = "c".repeat(40);
    let pull = RunId::new();
    let spec = spec_at(REF);
    let tx = f.conn.transaction().unwrap();
    runs::create_run(&tx, f.tenant, f.repo, pull, &spec, NOW).unwrap();
    provenance::insert(
        &tx,
        &Provenance {
            tenant: f.tenant,
            repo: f.repo,
            trigger: "pull_request".into(),
            delivery: None,
            provider: None,
            ref_name: Some(REF.into()),
            old_sha: None,
            new_sha: Some(SHA_B.into()),
            head_sha: Some(head.clone()),
            base_sha: None,
            merge_sha: Some(SHA_B.into()),
            pipeline_sha: SHA_B.into(),
            pipeline_path: Some(".sentinel.yml".into()),
            pipeline_digest: spec.pipeline.digest.to_le_bytes(),
            pr_number: Some(7),
            group_ref: None,
        },
        pull,
        NOW,
    )
    .unwrap();
    checks::record_run(&tx, f.tenant, pull, NOW).unwrap();
    tx.commit().unwrap();
    let check = on_github::Check {
        head,
        ..github_check(5, 1, "windows", Some("success"))
    };
    assert!(tell(&mut f, &check, NOW));
    assert_eq!(shown(&f, pull).len(), 1);
    assert!(shown(&f, run).is_empty());
    assert_eq!(
        purge_checks(&mut f, UnixMillis(i64::MAX)),
        0,
        "it has a run"
    );
    assert_eq!(shown(&f, pull).len(), 1);
}

#[test]
fn the_checks_of_a_commit_are_bounded_and_go_when_it_gets_no_run() {
    let mut f = fixture();
    for n in 1..=on_github::MAX_PER_COMMIT {
        assert!(tell(
            &mut f,
            &github_check(n, 1, &format!("job {n}"), None),
            NOW
        ));
    }
    assert!(!tell(&mut f, &github_check(500, 1, "one more", None), NOW));
    assert!(
        tell(&mut f, &github_check(501, 1, "job 1", Some("failure")), NOW),
        "a known one is kept current"
    );

    let hour = 60 * 60 * 1000;
    assert_eq!(purge_checks(&mut f, UnixMillis(NOW.0 + hour - 1)), 0);
    assert_eq!(purge_checks(&mut f, UnixMillis(NOW.0 + hour)), 100);

    // Of a repository only so many stay, and the commits heard of first go whole.
    for commit in 0..60 {
        for n in 1..=on_github::MAX_PER_COMMIT {
            let check = on_github::Check {
                head: format!("{commit:040x}"),
                ..github_check(n, 1, &format!("job {n}"), None)
            };
            assert!(tell(&mut f, &check, UnixMillis(NOW.0 + commit)));
        }
    }
    let (rows, commits, oldest): (i64, i64, String) = f
        .conn
        .query_row(
            "SELECT COUNT(*), COUNT(DISTINCT head_sha), MIN(head_sha) FROM github_checks",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert!(rows <= 5_000, "{rows}");
    assert_eq!(rows, commits * on_github::MAX_PER_COMMIT);
    assert_eq!(oldest, format!("{:040x}", 60 - commits));
}

/// The default branch was pushed to, or pull request `pull` moved.
fn moved(f: &mut Fixture, pull: u64, closed: bool, head: &str, at: i64) {
    let tx = f.conn.transaction().unwrap();
    let ref_name = if pull == 0 { REF } else { "topic" };
    let now = on_github::At {
        pull,
        closed,
        head,
        ref_name,
        subject: Some("Sign the build"),
        author: Some("dana"),
        at: UnixMillis(at),
    };
    on_github::follow(&tx, f.repo, &now).unwrap();
    tx.commit().unwrap();
}

fn told_of(f: &mut Fixture, head: &str, conclusion: Option<&str>) {
    let check = on_github::Check {
        head: head.into(),
        ..github_check(5, 1, "macos", conclusion)
    };
    assert!(tell(f, &check, NOW));
}

/// The commits on the repository's page, by pull request and the first digit.
fn only_on_github(f: &Fixture) -> Vec<(Option<u64>, String)> {
    on_github::commits(&f.conn, f.tenant, f.repo)
        .unwrap()
        .into_iter()
        .inspect(|commit| assert_eq!(commit.checks.len(), 1))
        .map(|commit| (commit.pull, commit.head[..1].to_owned()))
        .collect()
}

fn default_branch(f: &Fixture, name: &str) {
    f.conn
        .execute("UPDATE repos SET default_branch = ?1", [name])
        .unwrap();
}

#[test]
fn a_followed_commit_keeps_its_checks_without_a_run_until_another_takes_its_place() {
    let mut f = fixture();
    default_branch(&f, "main");
    let [push, pull, newer, other] = ["1", "2", "3", "4"].map(|digit| digit.repeat(40));
    for head in [&push, &pull, &newer, &other] {
        told_of(&mut f, head, Some("success"));
    }
    moved(&mut f, 0, false, &push, 10);
    moved(&mut f, 7, false, &pull, 20);
    moved(&mut f, 0, false, &"0".repeat(40), 30);
    let kept = [(Some(7), "2".to_owned()), (None, "1".to_owned())];
    assert_eq!(only_on_github(&f), kept);

    let late = UnixMillis(NOW.0 + 2 * 60 * 60 * 1000);
    assert_eq!(purge_checks(&mut f, late), 2, "nobody follows those");
    assert_eq!(purge_checks(&mut f, UnixMillis(i64::MAX)), 0);
    assert_eq!(only_on_github(&f), kept);

    // Events come in any order: what is older changes nothing.
    told_of(&mut f, &newer, None);
    moved(&mut f, 7, false, &newer, 40);
    moved(&mut f, 7, false, &pull, 20);
    moved(&mut f, 7, true, &pull, 21);
    assert_eq!(only_on_github(&f)[0], (Some(7), "3".into()));
    assert_eq!(purge_checks(&mut f, late), 1, "it moved on");
    moved(&mut f, 7, true, &newer, 50);
    assert_eq!(only_on_github(&f), [(None, "1".into())]);
    assert_eq!(purge_checks(&mut f, late), 1, "it was closed");

    default_branch(&f, "trunk");
    assert_eq!(only_on_github(&f), []);
}

#[test]
fn a_commit_with_a_run_is_not_on_the_repositorys_page_and_other_tenants_see_none() {
    let mut f = fixture();
    default_branch(&f, "main");
    told_of(&mut f, SHA_B, Some("success"));
    moved(&mut f, 0, false, SHA_B, 10);
    assert_eq!(only_on_github(&f).len(), 1);
    let stranger = TenantId::new();
    assert_eq!(on_github::commits(&f.conn, stranger, f.repo).unwrap(), []);
    create_run(&mut f, NOW);
    assert_eq!(only_on_github(&f), []);
}

#[test]
fn only_so_many_commits_of_a_repository_are_followed() {
    let mut f = fixture();
    default_branch(&f, "main");
    for n in 1..=60i64 {
        moved(&mut f, 0, false, &format!("{n:040x}"), n);
        moved(&mut f, n.cast_unsigned(), false, &format!("{n:040x}"), n);
    }
    let count = |sql: &str| {
        f.conn
            .query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
    };
    let pushes: (i64, i64) =
        count("SELECT COUNT(*), MIN(at_ms) FROM github_commits WHERE pull = 0");
    let pulls: (i64, i64) = count("SELECT COUNT(*), MIN(at_ms) FROM github_commits WHERE pull > 0");
    assert_eq!((pushes, pulls), ((20, 41), (50, 11)));
}

#[test]
fn the_commits_of_a_repository_are_an_index_range() {
    let f = fixture();
    let id = [0u8; 16];
    let plan: Vec<String> = f
        .conn
        .prepare(&format!("EXPLAIN QUERY PLAN {}", on_github::COMMITS_SQL))
        .unwrap()
        .query_map([id.as_slice(), id.as_slice()], |r| r.get(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(!plan.iter().any(|step| step.contains("SCAN")), "{plan:?}");
}

#[test]
fn a_check_is_kept_for_the_tenant_of_the_app_that_heard_of_it_and_not_for_its_own() {
    let f = fixture();
    let app = sentinel_store::github_app::stand_in_id();
    let own: i64 = f
        .conn
        .query_row("SELECT app_id FROM github_apps", [], |r| r.get(0))
        .unwrap();
    let of = |app, installation: u64, repository: u64, reporter| {
        on_github::target(
            &f.conn,
            app,
            &installation.to_string(),
            repository as i64,
            reporter,
        )
        .unwrap()
    };
    assert_eq!(
        of(app, INSTALLATION, GITHUB_REPO_ID, own + 1),
        Some((f.tenant, f.repo))
    );
    assert_eq!(
        of(app, INSTALLATION, GITHUB_REPO_ID, own),
        None,
        "Sentinel's own check"
    );
    assert_eq!(of(app, INSTALLATION + 1, GITHUB_REPO_ID, own + 1), None);
    assert_eq!(of(app, INSTALLATION, GITHUB_REPO_ID + 1, own + 1), None);
    assert_eq!(
        of(
            sentinel_core::GithubAppId::new(),
            INSTALLATION,
            GITHUB_REPO_ID,
            own + 1
        ),
        None,
        "another App may name any installation"
    );
}

#[test]
fn the_checks_of_a_run_are_an_index_range() {
    let f = fixture();
    let id = [0u8; 16];
    let plan: Vec<String> = f
        .conn
        .prepare(&format!("EXPLAIN QUERY PLAN {}", on_github::OF_RUN_SQL))
        .unwrap()
        .query_map([id.as_slice(), id.as_slice()], |r| r.get(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(!plan.iter().any(|step| step.contains("SCAN")), "{plan:?}");
}

/// Both failed: the check that is clicked is as bad as the verdict, so its own run is the one to start.
#[test]
fn a_check_that_shows_its_own_failure_runs_its_own_run_again() {
    let mut f = fixture();
    let (_, push_jobs) = create_run(&mut f, NOW);
    let (pull, pull_jobs) = create_run_for(&mut f, UnixMillis(NOW.0 + 1), REF, Some(7));
    finish(&mut f, &push_jobs);
    finish(&mut f, &pull_jobs);
    let shown = checks::of_run(&f.conn, f.tenant, pull)
        .unwrap()
        .into_iter()
        .find(|row| row.scope == pull_jobs[0].to_string())
        .unwrap();
    let tx = f.conn.transaction().unwrap();
    checks::create_started(&tx, shown.id, shown.seq, NOW).unwrap();
    checks::published(
        &tx,
        shown.id,
        shown.seq,
        4242,
        Some(9001),
        NOW,
        shown.status,
    )
    .unwrap();
    tx.commit().unwrap();
    let event = Event::Rerequest {
        installation: INSTALLATION,
        repository: GITHUB_REPO_ID,
        head: SHA_B.into(),
        check: Some((4242, checks::create_identity(&shown.external_id, shown.seq))),
        suite: 9001,
    };
    accept(&mut f, "d-own", 1, &event);
    assert_eq!(states(&f, pull, &pull_jobs)[0], JobState::Queued);
}
