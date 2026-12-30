use rusqlite::Connection;
use sentinel_auth::sealed::Key;
use sentinel_core::{
    AttemptId, DeliveryId, Fence, JobId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions, Principal},
    state::{Actor, Event, FailureClass, JobState},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::source::{Binding, Credential};
use sentinel_protocol::summary::AttemptSummary;
use sentinel_store::{
    Error,
    auth::{self, NamespaceKind, provisioning},
    checks::{self, Conclusion, Status},
    dispatch,
    intake::{self, NewDelivery, PrTerms},
    provenance::{self, Provenance},
    registration::{self, Authority},
    runs, sources,
    sources_forge::{self, Snapshot},
};

const NOW: UnixMillis = UnixMillis(1_000);
const REF: &str = "refs/heads/main";
const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const GITHUB_REPO_ID: u64 = 91;
const IMAGE: &str = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";

struct Fixture {
    conn: Connection,
    _key: Key,
    _dir: tempfile::TempDir,
    alice: Principal,
    tenant: TenantId,
    repo: RepoId,
    generic: RepoId,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    Key::create(&path).unwrap();
    let key = Key::load(&path).unwrap();
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    // The store's own writer keeps leases beside the database; this connection has none.
    conn.create_scalar_function(
        "sentinel_lease",
        4,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8,
        |_| Ok(None::<i64>),
    )
    .unwrap();
    sentinel_store::migrate(&mut conn).unwrap();
    let alice = Principal::new(UserId::new(), Permissions::ALL, None, None);
    let (tenant, repo, generic) = (TenantId::new(), RepoId::new(), RepoId::new());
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
    auth::create_repo(&tx, alice, tenant, generic, "generic", NOW).unwrap();
    sentinel_store::github_app::stand_in(&tx).unwrap();
    let installation = sources_forge::refresh(
        &tx,
        Snapshot {
            app: sentinel_store::github_app::stand_in_id(),
            external_id: 42,
            account_id: 73,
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
    let mut binding = Binding {
        remote: "https://git.example:8443/team/repo.git".into(),
        allowed_refs: vec![REF.into(), "refs/tags/v1".into()],
        pipeline_path: ".sentinel.yml".into(),
        trust: String::new(),
    };
    sources::bind(
        &tx,
        Authority::HostLocal,
        Some(alice.user),
        sources::Update {
            repo: generic,
            expected: 0,
            binding: &binding,
            credential: &Credential::Https {
                username: "deploy".into(),
                secret: "deploy-token".into(),
            },
            forge: None,
        },
        &["https://git.example:8443".into()],
        &key,
        NOW,
    )
    .unwrap();
    binding.remote = "https://github.com/account/app.git".into();
    sources::bind(
        &tx,
        Authority::HostLocal,
        Some(alice.user),
        sources::Update {
            repo,
            expected: 0,
            binding: &binding,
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
        generic,
    }
}

fn spec(remote: &str) -> RunSpec {
    let yaml = format!(
        "schema: 1\non: [push]\njobs:\n  build:\n    image: {IMAGE}\n    steps: [{{ id: s, run: 'true' }}]\n  test:\n    image: {IMAGE}\n    needs: [build]\n    steps: [{{ id: s, run: 'true' }}]\n"
    );
    RunSpec::new(
        PinnedSource::new(remote, SHA_B, Some(REF)).unwrap(),
        compile_str(&yaml).unwrap(),
    )
    .unwrap()
}

fn create_run(f: &mut Fixture, repo: RepoId, event: bool) -> (RunId, Vec<JobId>) {
    create_run_for(f, repo, event.then_some(None))
}

/// `about`: a pull request with its number, or the push of the branch. Every run is about the same commit, and each came
/// after the one before.
fn create_run_for(
    f: &mut Fixture,
    repo: RepoId,
    about: Option<Option<u64>>,
) -> (RunId, Vec<JobId>) {
    let remote = sources::metadata_trusted(&f.conn, repo)
        .unwrap()
        .binding
        .remote;
    create_run_of(f, repo, about, &spec(&remote))
}

fn create_run_of(
    f: &mut Fixture,
    repo: RepoId,
    about: Option<Option<u64>>,
    spec: &RunSpec,
) -> (RunId, Vec<JobId>) {
    create_run_into(f, repo, about, (REF, SHA_A), spec)
}

/// `about`: nothing for a run by hand, then no number for a push, 0 for a merge group. `base`: the branch and its commit.
fn create_run_into(
    f: &mut Fixture,
    repo: RepoId,
    about: Option<Option<u64>>,
    base: (&str, &str),
    spec: &RunSpec,
) -> (RunId, Vec<JobId>) {
    let before: i64 = f
        .conn
        .query_row(
            "SELECT (SELECT count(*) FROM runs) + (SELECT count(*) FROM webhook_deliveries)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let run = RunId::new();
    let tx = f.conn.transaction().unwrap();
    let jobs = runs::create_run(&tx, f.tenant, repo, run, spec, NOW).unwrap();
    if let Some(pull) = about {
        provenance::insert(
            &tx,
            &Provenance {
                tenant: f.tenant,
                repo,
                trigger: match pull {
                    None => "push",
                    Some(0) => "merge_group",
                    Some(_) => "pull_request",
                }
                .into(),
                delivery: None,
                provider: None,
                ref_name: Some(base.0.into()),
                old_sha: Some(base.1.into()),
                new_sha: Some(SHA_B.into()),
                head_sha: pull.map(|_| SHA_B.into()),
                base_sha: pull.map(|_| base.1.into()),
                merge_sha: pull.filter(|n| *n > 0).map(|_| "c".repeat(40)),
                pipeline_sha: SHA_B.into(),
                pipeline_path: Some(".sentinel.yml".into()),
                pipeline_digest: spec.pipeline.digest.to_le_bytes(),
                pr_number: pull.filter(|n| *n > 0),
                group_ref: pull
                    .filter(|n| *n == 0)
                    .map(|_| "refs/heads/gh-readonly-queue/main/pr-7-aa".into()),
            },
            run,
            UnixMillis(NOW.0 + before),
        )
        .unwrap();
    }
    checks::record_run(&tx, f.tenant, run, NOW).unwrap();
    tx.commit().unwrap();
    (run, jobs)
}

fn step(f: &mut Fixture, job: JobId, event: Event, at: i64) -> JobState {
    step_as(f, job, Actor::Controller, event, at)
}

fn step_as(f: &mut Fixture, job: JobId, actor: Actor, event: Event, at: i64) -> JobState {
    let tx = f.conn.transaction().unwrap();
    let state =
        sentinel_store::jobs::transition(&tx, f.tenant, job, actor, event, UnixMillis(at)).unwrap();
    tx.commit().unwrap();
    state
}

fn publication(f: &Fixture, run: RunId, scope: &str) -> checks::Publication {
    checks::of_run(&f.conn, f.tenant, run)
        .unwrap()
        .into_iter()
        .find(|p| p.scope == scope)
        .unwrap_or_else(|| panic!("no publication for {scope}"))
}

fn accept(f: &mut Fixture, repo: RepoId, id: &str, ref_name: &str) -> DeliveryId {
    let tx = f.conn.transaction().unwrap();
    let accepted = intake::accept(
        &tx,
        repo,
        &NewDelivery {
            authentication: sentinel_store::intake::Authentication::HookToken,
            provider: "generic",
            external_id: id,
            event: "ref_update",
            ref_name,
            old_sha: SHA_A,
            new_sha: SHA_B,
        },
        None,
        NOW,
    )
    .unwrap()
    .id();
    tx.commit().unwrap();
    accepted
}

fn accept_pull(f: &mut Fixture, id: &str, head: &str) -> DeliveryId {
    accept_pull_as(f, id, "opened", 7, head, NOW)
}

fn accept_pull_as(
    f: &mut Fixture,
    id: &str,
    action: &str,
    number: u64,
    head: &str,
    at: UnixMillis,
) -> DeliveryId {
    let merge = "c".repeat(40);
    let tx = f.conn.transaction().unwrap();
    let accepted = intake::accept(
        &tx,
        f.repo,
        &NewDelivery {
            authentication: sentinel_store::intake::Authentication::SignedWebhook,
            provider: "github",
            external_id: id,
            event: "pull_request",
            ref_name: REF,
            old_sha: SHA_A,
            new_sha: &merge,
        },
        Some(&PrTerms {
            number,
            action,
            draft: false,
            head_ref: "feature",
            head_sha: head,
            // Anything but the repository itself is a fork.
            head_repo: if id.starts_with("fork") {
                999
            } else {
                GITHUB_REPO_ID
            },
            base_ref: "main",
            base_sha: SHA_A,
            merge_sha: Some(&merge),
            updated: Some(at),
        }),
        at,
    )
    .unwrap()
    .id();
    tx.commit().unwrap();
    accepted
}

fn settle(f: &mut Fixture, delivery: DeliveryId, resolution: intake::Resolution) {
    let tx = f.conn.transaction().unwrap();
    intake::settle(&tx, delivery, resolution, NOW).unwrap();
    tx.commit().unwrap();
}

// The job's transition and the checks row that accounts for it are one commit: a publication the outbox
// cannot take fails the caller's transaction, so no state change can be committed without it, and the same
// transition publishes once the fault is gone.
#[test]
fn a_transition_rolls_back_with_the_publication_it_could_not_write() {
    let mut f = fixture();
    let repo = f.repo;
    let (run, jobs) = create_run(&mut f, repo, true);
    let job = jobs[0];
    let scope = job.to_string();
    let before = publication(&f, run, &scope);
    f.conn
        .execute_batch(
            "CREATE TRIGGER refuse_publication BEFORE UPDATE ON check_publications
             BEGIN SELECT RAISE(ABORT, 'publication lane down'); END;",
        )
        .unwrap();
    let tx = f.conn.transaction().unwrap();
    let refused = sentinel_store::jobs::transition(
        &tx,
        f.tenant,
        job,
        Actor::Controller,
        Event::Leased(Fence(1)),
        UnixMillis(NOW.0 + 1),
    );
    assert!(refused.is_err());
    drop(tx);
    let row = sentinel_store::jobs::get_job(&f.conn, f.tenant, job).unwrap();
    assert_eq!(row.state, JobState::Queued, "the job did not move");
    assert_eq!(row.fence, Fence::NONE, "the fence did not advance");
    assert_eq!(row.timestamps.leased, None);
    assert_eq!(
        publication(&f, run, &scope),
        before,
        "the publication did not move with the refused transition"
    );

    f.conn
        .execute_batch("DROP TRIGGER refuse_publication")
        .unwrap();
    assert_eq!(
        step(&mut f, job, Event::Leased(Fence(1)), 2),
        JobState::Leased
    );
    assert_ne!(
        publication(&f, run, &scope),
        before,
        "the retried transition publishes"
    );
}

// A worker's duplicate completion is absorbed by the terminal state: the job keeps its outcome, the checks
// row keeps its sequence and nothing is published twice.
#[test]
fn a_duplicate_completion_publishes_once() {
    let mut f = fixture();
    let repo = f.repo;
    let (run, jobs) = create_run(&mut f, repo, true);
    let job = jobs[0];
    let worker = Actor::Worker(Fence(1));
    step(&mut f, job, Event::Leased(Fence(1)), 2);
    let mut last = JobState::Leased;
    for (ms, event) in [
        (3, Event::PreparationStarted),
        (4, Event::StepsStarted),
        (5, Event::FinalizationStarted),
        (6, Event::Passed),
    ] {
        last = step_as(&mut f, job, worker, event, ms);
    }
    assert_eq!(last, JobState::Terminal(sentinel_core::Outcome::Passed));
    let scope = job.to_string();
    let published = |f: &Fixture| -> checks::Publication {
        checks::of_run(&f.conn, f.tenant, run)
            .unwrap()
            .into_iter()
            .find(|p| p.scope == scope)
            .expect("one publication per job")
    };
    let once = published(&f);
    assert_eq!(once.conclusion, Some(Conclusion::Success));
    let tx = f.conn.transaction().unwrap();
    assert!(matches!(
        sentinel_store::jobs::transition(&tx, f.tenant, job, worker, Event::Passed, UnixMillis(7)),
        Err(Error::Transition(
            sentinel_core::TransitionError::AlreadyTerminal(_)
        ))
    ));
    drop(tx);
    let again = published(&f);
    assert_eq!(again.seq, once.seq, "no second revision was queued");
    assert_eq!(again.state, once.state);
    assert_eq!(again.published_seq, once.published_seq);
    assert_eq!(
        checks::of_run(&f.conn, f.tenant, run)
            .unwrap()
            .iter()
            .filter(|p| p.scope == scope)
            .count(),
        1
    );
}

/// Two named pipelines of one repository publish disjoint namespaces, so a required check under one
/// pipeline's name is never satisfied or overwritten by the other's run.
#[test]
fn named_pipelines_of_one_repository_publish_disjoint_check_names() {
    let mut f = fixture();
    let repo = f.repo;
    let remote = sources::metadata_trusted(&f.conn, repo)
        .unwrap()
        .binding
        .remote;
    let document = format!(
        "schema: 1
pipelines:
  acceptance:
    on: [pull_request]
    jobs:
      test:
        image: {IMAGE}
        steps: [{{ id: s, run: 'true' }}]
  release:
    on: [push]
    jobs:
      test:
        image: {IMAGE}
        steps: [{{ id: s, run: 'true' }}]
"
    );
    let mut names = Vec::new();
    for pipeline in sentinel_pipeline::compile_document(&document).unwrap() {
        let name = pipeline.name.clone().expect("a named pipeline");
        let spec = RunSpec::new(
            PinnedSource::new(&remote, SHA_B, Some(REF)).unwrap(),
            pipeline,
        )
        .unwrap();
        let run = RunId::new();
        let tx = f.conn.transaction().unwrap();
        let jobs = runs::create_run(&tx, f.tenant, repo, run, &spec, NOW).unwrap();
        provenance::insert(
            &tx,
            &Provenance {
                tenant: f.tenant,
                repo,
                trigger: "push".into(),
                delivery: None,
                provider: None,
                ref_name: Some(REF.into()),
                old_sha: Some(SHA_A.into()),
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
            NOW,
        )
        .unwrap();
        checks::record_run(&tx, f.tenant, run, NOW).unwrap();
        tx.commit().unwrap();

        let aggregate = publication(&f, run, checks::AGGREGATE_SCOPE);
        assert_eq!(aggregate.name, format!("sentinel (push) / {name}"));
        let job = publication(&f, run, &jobs[0].to_string());
        assert_eq!(job.name, format!("sentinel (push) / {name} / test"));
        assert_eq!(
            sentinel_store::status::run(&f.conn, f.tenant, run)
                .unwrap()
                .pipeline,
            Some(name.clone())
        );
        names.push((aggregate.name, job.name));
    }
    assert_eq!(
        names,
        [
            (
                "sentinel (push) / acceptance".to_owned(),
                "sentinel (push) / acceptance / test".to_owned()
            ),
            (
                "sentinel (push) / release".to_owned(),
                "sentinel (push) / release / test".to_owned()
            ),
        ]
    );
    assert_ne!(names[0].1, names[1].1);
}

#[test]
fn a_run_gets_a_stable_aggregate_and_one_check_per_job() {
    let mut f = fixture();
    let (run, jobs) = {
        let repo = f.repo;
        create_run(&mut f, repo, true)
    };
    let rows = checks::of_run(&f.conn, f.tenant, run).unwrap();
    assert_eq!(rows.len(), 3, "two jobs and the aggregate");
    let aggregate = publication(&f, run, checks::AGGREGATE_SCOPE);
    assert_eq!(aggregate.name, "sentinel (push) / ci");
    assert_eq!(aggregate.status, Status::Queued);
    assert!(aggregate.conclusion.is_none());
    assert_eq!(aggregate.head_sha, SHA_B);
    assert_eq!(aggregate.external_id, format!("sentinel:{run}:aggregate"));
    for (name, job) in [("build", jobs[0]), ("test", jobs[1])] {
        let row = publication(&f, run, &job.to_string());
        assert_eq!(row.name, format!("sentinel (push) / {name}"));
        assert_eq!(row.status, Status::Queued);
        assert_eq!(row.external_id, format!("sentinel:{run}:{job}"));
    }
    let (plain, _) = {
        let generic = f.generic;
        create_run(&mut f, generic, true)
    };
    assert!(
        checks::of_run(&f.conn, f.tenant, plain).unwrap().is_empty(),
        "a generic run publishes nothing"
    );
}

#[test]
fn job_transitions_move_their_check_and_the_aggregate() {
    let mut f = fixture();
    let (run, jobs) = {
        let repo = f.repo;
        create_run(&mut f, repo, true)
    };
    let (build, test) = (jobs[0], jobs[1]);

    assert_eq!(
        step(&mut f, build, Event::Leased(Fence(1)), NOW.0 + 1),
        JobState::Leased
    );
    assert_eq!(
        publication(&f, run, &build.to_string()).status,
        Status::InProgress
    );
    step_as(
        &mut f,
        build,
        Actor::Worker(Fence(1)),
        Event::PreparationStarted,
        NOW.0 + 2,
    );
    assert_eq!(
        publication(&f, run, &build.to_string()).status,
        Status::InProgress
    );
    assert_eq!(
        publication(&f, run, checks::AGGREGATE_SCOPE).status,
        Status::InProgress
    );
    step_as(
        &mut f,
        build,
        Actor::Worker(Fence(1)),
        Event::StepsStarted,
        NOW.0 + 3,
    );
    step_as(
        &mut f,
        build,
        Actor::Worker(Fence(1)),
        Event::FinalizationStarted,
        NOW.0 + 4,
    );
    step_as(
        &mut f,
        build,
        Actor::Worker(Fence(1)),
        Event::Passed,
        NOW.0 + 5,
    );
    let done = publication(&f, run, &build.to_string());
    assert_eq!(done.status, Status::Completed);
    assert_eq!(done.conclusion, Some(Conclusion::Success));
    assert_eq!(done.title, "Passed");
    assert_eq!(
        publication(&f, run, checks::AGGREGATE_SCOPE).status,
        Status::InProgress
    );
    step(&mut f, test, Event::DependenciesSatisfied, NOW.0 + 5);
    assert_eq!(
        publication(&f, run, &test.to_string()).status,
        Status::Queued
    );
    step(&mut f, test, Event::Leased(Fence(1)), NOW.0 + 6);
    step_as(
        &mut f,
        test,
        Actor::Worker(Fence(1)),
        Event::PreparationStarted,
        NOW.0 + 7,
    );
    step_as(
        &mut f,
        test,
        Actor::Worker(Fence(1)),
        Event::StepsStarted,
        NOW.0 + 8,
    );
    step_as(
        &mut f,
        test,
        Actor::Worker(Fence(1)),
        Event::Failed(FailureClass::CommandFailed),
        NOW.0 + 9,
    );
    let failed = publication(&f, run, &test.to_string());
    assert_eq!(failed.conclusion, Some(Conclusion::Failure));
    assert_eq!(failed.title, "Failed");
    assert!(
        failed.summary.contains("a command exited non-zero"),
        "{}",
        failed.summary
    );
    let aggregate = publication(&f, run, checks::AGGREGATE_SCOPE);
    assert_eq!(aggregate.status, Status::Completed);
    assert_eq!(aggregate.conclusion, Some(Conclusion::Failure));
    assert_eq!(aggregate.title, "Failed");
    assert!(
        aggregate.summary.contains("1/2 jobs passed"),
        "{}",
        aggregate.summary
    );
    assert!(
        aggregate.seq >= 3,
        "every change of content is a generation"
    );
    assert_eq!(aggregate.published_seq, 0);

    let (other, other_jobs) = {
        let repo = f.repo;
        create_run(&mut f, repo, true)
    };
    let job = other_jobs[0];
    step(&mut f, job, Event::Leased(Fence(1)), NOW.0 + 10);
    step_as(
        &mut f,
        job,
        Actor::Worker(Fence(1)),
        Event::PreparationStarted,
        NOW.0 + 11,
    );
    step_as(
        &mut f,
        job,
        Actor::Worker(Fence(1)),
        Event::Failed(FailureClass::ExecutionTimeout),
        NOW.0 + 12,
    );
    assert_eq!(
        publication(&f, other, &job.to_string()).conclusion,
        Some(Conclusion::TimedOut)
    );
    let (third, third_jobs) = {
        let repo = f.repo;
        create_run(&mut f, repo, true)
    };
    step(&mut f, third_jobs[0], Event::CancelBeforeStart, NOW.0 + 13);
    let cancelled = publication(&f, third, &third_jobs[0].to_string());
    assert_eq!(cancelled.conclusion, Some(Conclusion::Cancelled));
    let (fourth, fourth_jobs) = {
        let repo = f.repo;
        create_run(&mut f, repo, true)
    };
    step(&mut f, fourth_jobs[0], Event::Skip, NOW.0 + 14);
    step(&mut f, fourth_jobs[1], Event::Skip, NOW.0 + 15);
    assert_eq!(
        publication(&f, fourth, &fourth_jobs[0].to_string()).conclusion,
        Some(Conclusion::Skipped)
    );
    assert_eq!(
        publication(&f, fourth, checks::AGGREGATE_SCOPE).conclusion,
        Some(Conclusion::Skipped)
    );
}

#[test]
fn a_manual_run_never_satisfies_the_required_aggregate() {
    let mut f = fixture();
    let (run, _) = {
        let repo = f.repo;
        create_run(&mut f, repo, false)
    };
    let rows = checks::of_run(&f.conn, f.tenant, run).unwrap();
    assert!(
        rows.is_empty(),
        "a manual run publishes nothing at all: {rows:?}"
    );
    let (event, event_jobs) = {
        let repo = f.repo;
        create_run(&mut f, repo, true)
    };
    let rows = checks::of_run(&f.conn, f.tenant, event).unwrap();
    assert_eq!(rows.len(), 3);
    let build = publication(&f, event, &event_jobs[0].to_string());
    assert_eq!(build.name, "sentinel (push) / build");
    assert_eq!(build.scope, event_jobs[0].to_string());
}

#[test]
fn a_settled_event_owes_a_completed_check_unless_nothing_can_be_told() {
    let mut f = fixture();
    let accepted = accept_pull(&mut f, "pr-1", SHA_A);
    settle(&mut f, accepted, intake::Resolution::Ignored("fork_pr"));
    let row = checks::of_delivery(&f.conn, accepted).unwrap().unwrap();
    assert_eq!(row.name, checks::AGGREGATE_NAME);
    assert_eq!(row.status, Status::Completed);
    assert_eq!(row.conclusion, Some(Conclusion::ActionRequired));
    assert_eq!(row.head_sha, SHA_A);
    assert_eq!(row.external_id, format!("sentinel:dlv:{accepted}"));
    assert!(row.summary.contains("fork"), "{}", row.summary);
    assert!(row.run.is_none());
    let tx = f.conn.transaction().unwrap();
    assert_eq!(
        intake::purge_settled(&tx, UnixMillis(i64::MAX), 100).unwrap(),
        0
    );
    checks::published(&tx, row.id, row.seq, 42, None, NOW, row.status).unwrap();
    assert_eq!(
        intake::purge_settled(&tx, UnixMillis(i64::MAX), 100).unwrap(),
        0
    );
    tx.commit().unwrap();
    for sql in [
        "UPDATE check_publications SET head_sha = 'ffffffffffffffffffffffffffffffffffffffff'",
        "UPDATE check_publications SET name = 'rewritten'",
        "UPDATE check_publications SET external_id = 'rewritten'",
    ] {
        assert!(
            f.conn.execute(sql, []).is_err(),
            "raw SQL rewrote check identity: {sql}"
        );
    }

    let mut f2 = fixture();
    let failed = {
        let repo = f2.repo;
        accept(&mut f2, repo, "no-source", REF)
    };
    settle(
        &mut f2,
        failed,
        intake::Resolution::Failed("source_unavailable"),
    );
    let row = checks::of_delivery(&f2.conn, failed).unwrap().unwrap();
    assert_eq!(row.conclusion, Some(Conclusion::Failure));
    assert!(
        row.summary.contains("source_unavailable"),
        "{}",
        row.summary
    );
    let duplicate = {
        let repo = f2.repo;
        accept(&mut f2, repo, "duplicate", REF)
    };
    settle(&mut f2, duplicate, intake::Resolution::Ignored("duplicate"));
    assert!(
        checks::of_delivery(&f2.conn, duplicate).unwrap().is_none(),
        "a duplicate tells nobody anything"
    );
    let without = {
        let repo = f2.repo;
        accept(&mut f2, repo, "no-pipeline", REF)
    };
    settle(&mut f2, without, intake::Resolution::Ignored("no_pipeline"));
    assert!(
        checks::of_delivery(&f2.conn, without).unwrap().is_none(),
        "a repository without a pipeline asked for no check"
    );
    let no_trigger = {
        let repo = f2.repo;
        accept(&mut f2, repo, "no-trigger", "refs/heads/other")
    };
    settle(
        &mut f2,
        no_trigger,
        intake::Resolution::Ignored("no_trigger"),
    );
    assert!(
        checks::of_delivery(&f2.conn, no_trigger).unwrap().is_none(),
        "a pull request for the branch decides, not its push"
    );

    let plain = {
        let generic = f2.generic;
        accept(&mut f2, generic, "plain", REF)
    };
    settle(
        &mut f2,
        plain,
        intake::Resolution::Failed("source_unavailable"),
    );
    assert!(checks::of_delivery(&f2.conn, plain).unwrap().is_none());

    let mut f3 = fixture();
    let revoked = {
        let repo = f3.repo;
        accept(&mut f3, repo, "revoked", REF)
    };
    let repo = f3.repo;
    let actor = f3.alice.user;
    let tx = f3.conn.transaction().unwrap();
    sources::revoke(&tx, Authority::HostLocal, Some(actor), repo, 1, NOW).unwrap();
    tx.commit().unwrap();
    settle(
        &mut f3,
        revoked,
        intake::Resolution::Failed("source_unavailable"),
    );
    assert!(checks::of_delivery(&f3.conn, revoked).unwrap().is_none());
    let mut f4 = fixture();
    let tag = {
        let repo = f4.repo;
        accept(&mut f4, repo, "tag-1", "refs/tags/v1")
    };
    settle(
        &mut f4,
        tag,
        intake::Resolution::Failed("source_unavailable"),
    );
    assert!(
        checks::of_delivery(&f4.conn, tag).unwrap().is_none(),
        "a tag object is not a commit"
    );
}

/// "Successful check statuses are `success`, `skipped`, and `neutral`", says GitHub's page "Troubleshooting required
/// status checks". So what nothing tested gets none of them, except where the repository's own pipeline wants no run.
#[test]
fn a_required_check_is_not_satisfied_by_what_nothing_tested() {
    let mut f = fixture();
    let mut conclusion = |n: usize, reason: &'static str| {
        let accepted = accept_pull(&mut f, &format!("pr-{n}"), &format!("{n:040x}"));
        settle(&mut f, accepted, intake::Resolution::Ignored(reason));
        checks::of_delivery(&f.conn, accepted)
            .unwrap()
            .map(|row| (row.conclusion.unwrap().as_str(), row.title, row.summary))
    };
    for (n, reason, help) in [
        (1, "fork_pr", "push its branch to this repository"),
        (2, "merge_unavailable", "resolve the conflict"),
        (7, "merge_unanswered", "GitHub did not say in time"),
    ] {
        let (conclusion, title, summary) = conclusion(n, reason).unwrap();
        assert_eq!(
            (conclusion, title.as_str()),
            ("action_required", "Not tested")
        );
        assert!(summary.contains(help), "{summary}");
    }
    assert_eq!(
        conclusion(3, "merge_group_repository").unwrap().0,
        "failure"
    );
    assert_eq!(conclusion(4, "merge_group_merged"), None);
    assert_eq!(conclusion(5, "merge_group_destroyed"), None);
    assert_eq!(conclusion(6, "no_trigger").unwrap().0, "neutral");
}

/// GitHub's "Troubleshooting required status checks": "Successful check statuses are `success`, `skipped`, and
/// `neutral`".
#[test]
fn a_job_that_a_failure_kept_from_running_does_not_satisfy_a_required_check() {
    let mut f = fixture();
    let repo = f.repo;
    let (run, jobs) = create_run(&mut f, repo, true);
    let (build, test) = (jobs[0], jobs[1]);
    step(&mut f, build, Event::Leased(Fence(1)), NOW.0 + 1);
    for event in [
        Event::PreparationStarted,
        Event::Failed(FailureClass::ExecutionTimeout),
    ] {
        step_as(&mut f, build, Actor::Worker(Fence(1)), event, NOW.0 + 2);
    }
    let tx = f.conn.transaction().unwrap();
    sentinel_store::dispatch::release_dependents(&tx, f.tenant, run, NOW).unwrap();
    checks::record_run(&tx, f.tenant, run, NOW).unwrap();
    tx.commit().unwrap();
    let check = publication(&f, run, &test.to_string());
    assert_eq!(check.title, "Skipped");
    assert!(
        check.summary.contains("a job it needs did not pass"),
        "{}",
        check.summary
    );
    assert_eq!(check.conclusion, Some(Conclusion::Cancelled));
}

/// The run's check is about the merge into the branch the pull request had before.
#[test]
fn a_pull_request_that_cannot_be_merged_into_its_new_base_loses_the_check_of_the_old_one() {
    let mut f = fixture();
    let repo = f.repo;
    let (run, _) = create_run(&mut f, repo, true);
    let head = publication(&f, run, checks::AGGREGATE_SCOPE).head_sha;
    let moved = accept_pull_as(&mut f, "moved", "edited", 7, &head, NOW);
    settle(
        &mut f,
        moved,
        intake::Resolution::Ignored("merge_unavailable"),
    );
    let row = checks::of_delivery(&f.conn, moved).unwrap().unwrap();
    assert_eq!(row.conclusion, Some(Conclusion::ActionRequired));
    let unwanted = accept_pull_as(&mut f, "unwanted", "edited", 7, &head, NOW);
    settle(&mut f, unwanted, intake::Resolution::Ignored("no_trigger"));
    let row = checks::of_delivery(&f.conn, unwanted).unwrap().unwrap();
    // Of two events in one second nobody knows which was the last.
    assert_eq!(row.conclusion, Some(Conclusion::ActionRequired));
}

/// A branch rule has to be able to go by one of them, and neither may hold up or stand in for the other.
#[test]
fn a_push_a_tag_and_a_pull_request_of_one_commit_have_names_of_their_own() {
    let mut f = fixture();
    let repo = f.repo;
    let (pull, _) = create_run_for(&mut f, repo, Some(Some(7)));
    let (push, _) = create_run_for(&mut f, repo, Some(None));
    let name = |f: &Fixture, run| publication(f, run, checks::AGGREGATE_SCOPE).name;
    assert_eq!(name(&f, pull), "sentinel / ci");
    assert_eq!(name(&f, push), "sentinel (push) / ci");
    for (id, reference, expected) in [
        ("p", "refs/heads/feature", Some("sentinel (push) / ci")),
        ("t", "refs/tags/v1", None),
    ] {
        let refused = accept(&mut f, repo, id, reference);
        settle(&mut f, refused, Failed("ref_not_allowed"));
        let row = checks::of_delivery(&f.conn, refused).unwrap();
        assert_eq!(row.map(|row| row.name).as_deref(), expected);
    }
    let shown = publication(&f, pull, checks::AGGREGATE_SCOPE);
    assert_eq!(shown.conclusion, None, "{}", shown.summary);
}

#[test]
fn under_the_name_of_a_push_the_newest_run_of_the_commit_counts() {
    let mut f = fixture();
    let mut hub = Hub::default();
    let repo = f.repo;
    let pushed = "sentinel (push) / build";
    let (_, old) = create_run_for(&mut f, repo, Some(None));
    let (_, new) = create_run_for(&mut f, repo, Some(None));
    finish(&mut f, new[0], 1, FAILED);
    assert_eq!(hub.deliver(&mut f, pushed), (false, false));
    finish(&mut f, old[0], 1, Event::Passed);
    assert_eq!(hub.deliver(&mut f, pushed), (false, false));
}

/// A stranger chooses the head and the base of a pull request from a fork.
#[test]
fn whatever_a_fork_opens_with_a_commit_of_ours_changes_nothing() {
    let mut f = fixture();
    let mut hub = Hub::default();
    let repo = f.repo;
    let (_, pull) = create_run_for(&mut f, repo, Some(Some(7)));
    finish(&mut f, pull[0], 1, Event::Passed);
    for (id, resolution) in [
        ("fork-a", Ignored("fork_pr")),
        ("fork-b", Failed("ref_not_allowed")),
        ("fork-c", Ignored("own_token")),
        ("fork-d", Ignored("pr_closed")),
    ] {
        pull_event(&mut f, id, "opened", 900, 9, resolution);
        assert_eq!(hub.deliver(&mut f, BUILD), (true, true), "{id}");
    }
}

/// The check runs of one App as GitHub keeps them. "List check runs for a Git reference" says of its `filter`: "Filters
/// check runs by their `completed_at` timestamp. `latest` returns the most recent check runs." Which of several with one
/// name a branch rule takes is not written down, so both orders are asked. A required check is satisfied by `success`,
/// `skipped` and `neutral` ("Troubleshooting required status checks").
#[derive(Default)]
struct Hub {
    checks: Vec<(String, Option<Conclusion>, usize)>,
    clock: usize,
}

impl Hub {
    /// Sends what is due, and answers whether a branch that requires `name` can be merged into: by the check run created
    /// last, and by the one completed last.
    fn deliver(&mut self, f: &mut Fixture, name: &str) -> (bool, bool) {
        let due = checks::due(&f.conn, UnixMillis(i64::MAX), 100).unwrap();
        for row in due.publications {
            self.clock += 1;
            let at = match row.check_run_id {
                Some(id) => usize::try_from(id).unwrap() - 1,
                None => {
                    self.checks.push((row.name.clone(), None, 0));
                    self.checks.len() - 1
                }
            };
            assert_eq!(
                self.checks[at].1, None,
                "a completed check run stays completed"
            );
            self.checks[at].1 = row.conclusion;
            self.checks[at].2 = self.clock;
            let tx = f.conn.transaction().unwrap();
            let id = i64::try_from(at).unwrap() + 1;
            assert!(checks::published(&tx, row.id, row.seq, id, None, NOW, row.status).unwrap());
            tx.commit().unwrap();
        }
        let passes = |conclusion: Option<Conclusion>| {
            matches!(
                conclusion,
                Some(Conclusion::Success | Conclusion::Skipped | Conclusion::Neutral)
            )
        };
        let named = || self.checks.iter().filter(|check| check.0 == name);
        (
            named().next_back().is_some_and(|check| passes(check.1)),
            named()
                .filter(|check| check.1.is_some())
                .max_by_key(|check| check.2)
                .is_some_and(|check| passes(check.1)),
        )
    }
}

fn finish(f: &mut Fixture, job: JobId, fence: u64, event: Event) {
    step(f, job, Event::Leased(Fence(fence)), NOW.0 + 1);
    let worker = Actor::Worker(Fence(fence));
    for event in [
        Event::PreparationStarted,
        Event::StepsStarted,
        Event::FinalizationStarted,
        event,
    ] {
        step_as(f, job, worker, event, NOW.0 + 1);
    }
}

const FAILED: Event = Event::Failed(FailureClass::CommandFailed);
const BUILD: &str = "sentinel / build";

#[test]
fn of_two_runs_of_a_commit_a_failure_is_never_hidden_whichever_ends_or_is_sent_last() {
    for bits in 0..16 {
        let [push_fails, push_ends_first, sent_at_once, sent_between] =
            [1, 2, 4, 8].map(|bit| bits & bit != 0);
        let mut f = fixture();
        let repo = f.repo;
        let mut hub = Hub::default();
        let (_, push) = create_run_for(&mut f, repo, Some(Some(1)));
        if sent_at_once {
            hub.deliver(&mut f, BUILD);
        }
        let (_, pull) = create_run_for(&mut f, repo, Some(Some(7)));
        if sent_at_once {
            hub.deliver(&mut f, BUILD);
        }
        let (failed, passed) = if push_fails {
            (push[0], pull[0])
        } else {
            (pull[0], push[0])
        };
        let mut ends = [(failed, FAILED), (passed, Event::Passed)];
        if push_ends_first != push_fails {
            ends.reverse();
        }
        for (job, event) in ends {
            finish(&mut f, job, 1, event);
            if sent_between {
                assert_eq!(hub.deliver(&mut f, BUILD), (false, false), "{bits:04b}");
            }
        }
        assert_eq!(hub.deliver(&mut f, BUILD), (false, false), "{bits:04b}");

        // Whoever failed runs again and passes: now everything did.
        let tx = f.conn.transaction().unwrap();
        runs::rerun_job(&tx, f.tenant, failed, f.alice.user, NOW).unwrap();
        tx.commit().unwrap();
        assert!(!hub.deliver(&mut f, BUILD).0, "{bits:04b}");
        finish(&mut f, failed, 2, Event::Passed);
        assert_eq!(hub.deliver(&mut f, BUILD), (true, true), "{bits:04b}");
    }
}

#[test]
fn a_run_that_was_overtaken_or_whose_pull_request_is_closed_does_not_count() {
    let mut f = fixture();
    let repo = f.repo;
    let mut hub = Hub::default();
    // Its base branch changed: the old run fails late, after the new one passed.
    let (old, old_jobs) = create_run_for(&mut f, repo, Some(Some(7)));
    let (_, new_jobs) = create_run_for(&mut f, repo, Some(Some(7)));
    finish(&mut f, new_jobs[0], 1, Event::Passed);
    assert_eq!(hub.deliver(&mut f, BUILD), (true, true));
    finish(&mut f, old_jobs[0], 1, FAILED);
    assert_eq!(hub.deliver(&mut f, BUILD), (true, true));
    let shown = publication(&f, old, &old_jobs[0].to_string());
    assert_eq!(shown.conclusion, Some(Conclusion::Success));
    assert!(
        shown.summary.contains("This one: Failed"),
        "{}",
        shown.summary
    );

    // Another pull request of the same commit fails, until it is closed.
    let (_, other) = create_run_for(&mut f, repo, Some(Some(8)));
    assert!(!hub.deliver(&mut f, BUILD).0);
    finish(&mut f, other[0], 1, FAILED);
    assert_eq!(hub.deliver(&mut f, BUILD), (false, false));
    let at = UnixMillis(NOW.0 + 10);
    let closed = accept_pull_as(&mut f, "closed", "closed", 8, SHA_B, at);
    settle(&mut f, closed, intake::Resolution::Ignored("pr_closed"));
    assert_eq!(hub.deliver(&mut f, BUILD), (true, true));
    assert!(checks::of_delivery(&f.conn, closed).unwrap().is_none());

    // Opened again without a new commit, the same run counts again.
    let at = UnixMillis(NOW.0 + 11);
    let opened = accept_pull_as(&mut f, "again", "reopened", 8, SHA_B, at);
    settle(&mut f, opened, intake::Resolution::Ignored("duplicate"));
    assert_eq!(hub.deliver(&mut f, BUILD), (false, false));
}

/// The check of the unnamed pipeline is called `sentinel / ci`, and so is that of its job `ci`.
#[test]
fn a_job_with_the_name_of_the_runs_check_shares_its_verdict() {
    let mut f = fixture();
    let repo = f.repo;
    let (run, jobs) = create_run_for(&mut f, repo, Some(Some(7)));
    // Two checks of one run with one name, as a job called `ci` makes them.
    f.conn
        .execute_batch(
            "DROP TRIGGER check_identity_immutable;
             UPDATE check_publications SET name = 'sentinel / ci' WHERE name = 'sentinel / build';",
        )
        .unwrap();
    finish(&mut f, jobs[0], 1, Event::Passed);
    let job = publication(&f, run, &jobs[0].to_string());
    assert_eq!(job.conclusion, None, "{job:?}");
}

#[test]
fn a_commit_with_more_pull_requests_than_are_told_apart_is_not_let_through() {
    let mut f = fixture();
    let repo = f.repo;
    let (run, jobs) = create_run_for(&mut f, repo, Some(Some(100)));
    for number in 1..=32 {
        create_run_for(&mut f, repo, Some(Some(number)));
    }
    finish(&mut f, jobs[0], 1, Event::Passed);
    let shown = publication(&f, run, &jobs[0].to_string());
    assert_eq!(shown.conclusion, Some(Conclusion::ActionRequired));
    assert!(
        shown.summary.contains("push a new commit"),
        "{}",
        shown.summary
    );
}

/// One pull request can have any number of events, and a stranger can send them from a fork.
#[test]
fn neither_forks_nor_one_pull_request_over_and_over_fill_a_commit() {
    let mut f = fixture();
    let mut hub = Hub::default();
    let repo = f.repo;
    for n in 1..=300 {
        let number = 100 + u64::try_from(n).unwrap();
        pull_event(
            &mut f,
            &format!("fork{n}"),
            "opened",
            number,
            n,
            Ignored("fork_pr"),
        );
    }
    let checks = checks::due(&f.conn, UnixMillis(i64::MAX), 1000).unwrap();
    assert_eq!(checks.publications.len(), 1, "one for all of them");
    for _ in 0..60 {
        create_run_for(&mut f, repo, Some(Some(7)));
    }
    let (_, pull) = create_run_for(&mut f, repo, Some(Some(7)));
    finish(&mut f, pull[0], 1, Event::Passed);
    while !checks::due(&f.conn, UnixMillis(i64::MAX), 100)
        .unwrap()
        .publications
        .is_empty()
    {
        hub.deliver(&mut f, BUILD);
    }
    assert_eq!(hub.deliver(&mut f, BUILD), (true, true));
}

use intake::Resolution::{Failed, Ignored};

/// An event of a pull request that starts no run. `at` is when it happened.
fn pull_event(
    f: &mut Fixture,
    id: &str,
    action: &str,
    number: u64,
    at: i64,
    resolution: intake::Resolution,
) -> DeliveryId {
    let delivery = accept_pull_as(f, id, action, number, SHA_B, UnixMillis(NOW.0 + at));
    settle(f, delivery, resolution);
    delivery
}

/// Pull request #1 passed and #7 failed, with one head.
fn green_and_red(f: &mut Fixture, hub: &mut Hub) {
    let repo = f.repo;
    let (_, green) = create_run_for(f, repo, Some(Some(1)));
    finish(f, green[0], 1, Event::Passed);
    let (_, pull) = create_run_for(f, repo, Some(Some(7)));
    finish(f, pull[0], 1, FAILED);
    assert_eq!(hub.deliver(f, BUILD), (false, false));
}

#[test]
fn another_pull_request_of_the_commit_keeps_it_red_when_the_first_is_closed() {
    let mut f = fixture();
    let mut hub = Hub::default();
    let repo = f.repo;
    green_and_red(&mut f, &mut hub);
    let (_, twin) = create_run_for(&mut f, repo, Some(Some(8)));
    finish(&mut f, twin[0], 1, FAILED);
    pull_event(&mut f, "closed", "closed", 7, 11, Ignored("pr_closed"));
    assert_eq!(hub.deliver(&mut f, BUILD), (false, false));
}

#[test]
fn a_pull_request_that_comes_back_to_a_commit_counts_there_again() {
    let mut f = fixture();
    let mut hub = Hub::default();
    green_and_red(&mut f, &mut hub);
    pull_event(&mut f, "closed", "closed", 7, 11, Ignored("pr_closed"));
    assert_eq!(hub.deliver(&mut f, BUILD), (true, true));
    // Opened again elsewhere, and pushed back.
    pull_event(&mut f, "back", "synchronize", 7, 12, Ignored("duplicate"));
    assert_eq!(hub.deliver(&mut f, BUILD), (false, false));
}

/// "Troubleshooting webhooks": "GitHub may deliver webhooks in a different order than the order in which the events took
/// place", and "you should use the timestamps that are included in the delivery payload".
#[test]
fn a_closing_that_is_told_after_the_reopening_does_not_hide_a_failure() {
    let mut f = fixture();
    let mut hub = Hub::default();
    green_and_red(&mut f, &mut hub);
    pull_event(&mut f, "again", "reopened", 7, 12, Ignored("duplicate"));
    for (id, at) in [("closed", 11), ("same-second", 12)] {
        pull_event(&mut f, id, "closed", 7, at, Ignored("pr_closed"));
        assert_eq!(hub.deliver(&mut f, BUILD), (false, false), "{id}");
    }
}

#[test]
fn an_event_that_could_not_run_counts_for_every_name_of_the_commit() {
    for (resolution, id) in [
        (Failed("pipeline_invalid"), "invalid"),
        (Ignored("merge_unavailable"), "conflict"),
        (Ignored("pull_request_dropped"), "dropped"),
    ] {
        let mut f = fixture();
        let mut hub = Hub::default();
        let repo = f.repo;
        let (_, other) = create_run_for(&mut f, repo, Some(Some(1)));
        finish(&mut f, other[0], 1, Event::Passed);
        // The pull request passed before its base branch changed.
        let (_, pull) = create_run_for(&mut f, repo, Some(Some(7)));
        finish(&mut f, pull[0], 1, Event::Passed);
        assert_eq!(hub.deliver(&mut f, BUILD), (true, true));
        pull_event(&mut f, id, "edited", 7, 10, resolution);
        let ci = hub.deliver(&mut f, checks::AGGREGATE_NAME);
        assert_eq!(ci, (false, false), "{id}");
        assert_eq!(hub.deliver(&mut f, BUILD), (false, false), "{id}");
        pull_event(&mut f, "closed", "closed", 7, 11, Ignored("pr_closed"));
        assert_eq!(hub.deliver(&mut f, BUILD), (true, true), "{id}");
    }
}

#[test]
fn every_refused_pipeline_has_a_check_and_counts_for_its_jobs() {
    let mut f = fixture();
    let delivery = accept_pull_as(&mut f, "two", "opened", 7, SHA_B, NOW);
    let refusal = |name: &str| intake::Refusal {
        pipeline: Some(name.into()),
        reason: "pull_request_dropped",
        detail: "x".into(),
    };
    let tx = f.conn.transaction().unwrap();
    intake::settle_refused(&tx, delivery, &[refusal("lint"), refusal("test")], NOW).unwrap();
    tx.commit().unwrap();
    let mut rows = checks::due(&f.conn, UnixMillis(i64::MAX), 100)
        .unwrap()
        .publications;
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    let names: Vec<&str> = rows.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["sentinel / lint", "sentinel / test"]);
    assert_ne!(rows[0].external_id, rows[1].external_id);
    let repo = f.repo;
    let remote = sources::metadata_trusted(&f.conn, repo)
        .unwrap()
        .binding
        .remote;
    for (pipeline, expected) in [("lint", Some(Conclusion::ActionRequired)), ("lint2", None)] {
        let mut spec = spec(&remote);
        spec.pipeline.name = Some(pipeline.into());
        let (run, jobs) = create_run_of(&mut f, repo, Some(Some(1)), &spec);
        let shown = publication(&f, run, &jobs[0].to_string());
        assert_eq!(shown.conclusion, expected, "{}", shown.name);
    }
}

#[test]
fn a_pull_request_counts_only_where_it_is_unless_nothing_else_does() {
    let mut f = fixture();
    let mut hub = Hub::default();
    green_and_red(&mut f, &mut hub);
    let next = "d".repeat(40);
    let moved = accept_pull_as(
        &mut f,
        "moved",
        "synchronize",
        7,
        &next,
        UnixMillis(NOW.0 + 9),
    );
    settle(&mut f, moved, Ignored("duplicate"));
    assert_eq!(hub.deliver(&mut f, BUILD), (true, true));

    // Only a pull request, which moves on: its verdict stays.
    let mut f = fixture();
    let mut hub = Hub::default();
    let repo = f.repo;
    let (_, pull) = create_run_for(&mut f, repo, Some(Some(7)));
    finish(&mut f, pull[0], 1, FAILED);
    let moved = accept_pull_as(
        &mut f,
        "moved",
        "synchronize",
        7,
        &next,
        UnixMillis(NOW.0 + 9),
    );
    settle(&mut f, moved, Ignored("duplicate"));
    assert_eq!(hub.deliver(&mut f, BUILD), (false, false));
}

#[test]
fn a_run_that_another_took_the_place_of_does_not_count_and_one_that_a_person_canceled_does() {
    for replaced in [true, false] {
        let mut f = fixture();
        let mut hub = Hub::default();
        let repo = f.repo;
        let remote = sources::metadata_trusted(&f.conn, repo)
            .unwrap()
            .binding
            .remote;
        let group = if replaced {
            "concurrency: { group: one, cancel_in_progress: true }\n"
        } else {
            ""
        };
        let yaml = format!(
            "schema: 1\non: [push, pull_request]\n{group}jobs:\n  build:\n    image: {IMAGE}\n    steps: [{{ id: s, run: 'true' }}]\n"
        );
        let spec = RunSpec::new(
            PinnedSource::new(&remote, SHA_B, Some(REF)).unwrap(),
            compile_str(&yaml).unwrap(),
        )
        .unwrap();
        let (first, _) = create_run_of(&mut f, repo, Some(Some(1)), &spec);
        if !replaced {
            let tx = f.conn.transaction().unwrap();
            sentinel_store::dispatch::cancel_run(&tx, f.tenant, first, NOW).unwrap();
            tx.commit().unwrap();
        }
        let (_, pull) = create_run_of(&mut f, repo, Some(Some(7)), &spec);
        finish(&mut f, pull[0], 1, Event::Passed);
        let passes = hub.deliver(&mut f, BUILD);
        assert_eq!(passes, (replaced, replaced));
    }
}

/// Each run takes the place of the one before it.
fn one_job(f: &Fixture) -> RunSpec {
    let remote = sources::metadata_trusted(&f.conn, f.repo)
        .unwrap()
        .binding
        .remote;
    let yaml = format!(
        "schema: 1\non: [pull_request]\nconcurrency: {{ group: one, cancel_in_progress: true }}\njobs:\n  build:\n    image: {IMAGE}\n    steps: [{{ id: s, run: 'true' }}]\n"
    );
    RunSpec::new(
        PinnedSource::new(&remote, SHA_B, Some(REF)).unwrap(),
        compile_str(&yaml).unwrap(),
    )
    .unwrap()
}

/// Another commit, another base branch, or another commit of that branch: nothing tests what the first one was to test.
#[test]
fn a_run_that_a_run_of_something_else_took_the_place_of_counts_as_canceled() {
    let other = "d".repeat(40);
    for (base, same) in [
        ((REF, SHA_A), true),
        (("refs/heads/other", SHA_A), false),
        ((REF, other.as_str()), false),
    ] {
        let mut f = fixture();
        let mut hub = Hub::default();
        let repo = f.repo;
        let spec = one_job(&f);
        let (seven, jobs) = create_run_of(&mut f, repo, Some(Some(7)), &spec);
        let (eight, passes) = create_run_into(&mut f, repo, Some(Some(8)), base, &spec);
        finish(&mut f, passes[0], 1, Event::Passed);
        assert_eq!(hub.deliver(&mut f, BUILD), (same, same), "{base:?}");
        if same {
            // As if the run that took its place were of another commit.
            f.conn
                .execute_batch("DROP TRIGGER provenance_immutable")
                .unwrap();
            f.conn
                .execute(
                    "UPDATE run_provenance SET head_sha = ?2 WHERE run_id = ?1",
                    rusqlite::params![eight.as_bytes(), other],
                )
                .unwrap();
            let tx = f.conn.transaction().unwrap();
            checks::record_run(&tx, f.tenant, seven, NOW).unwrap();
            tx.commit().unwrap();
            assert_eq!(hub.deliver(&mut f, BUILD), (false, false));
        }
        let shown = publication(&f, seven, &jobs[0].to_string());
        assert_eq!(shown.conclusion, Some(Conclusion::Cancelled));
    }
}

fn accept_group(f: &mut Fixture, id: &str, at: i64) -> DeliveryId {
    let tx = f.conn.transaction().unwrap();
    let accepted = intake::accept_merge_group(
        &tx,
        f.repo,
        &NewDelivery {
            authentication: sentinel_store::intake::Authentication::SignedWebhook,
            provider: "github",
            external_id: id,
            event: "merge_group",
            ref_name: REF,
            old_sha: SHA_A,
            new_sha: SHA_B,
        },
        &intake::MergeTerms {
            action: "checks_requested",
            head_ref: "refs/heads/gh-readonly-queue/main/pr-7-aa",
            head_sha: SHA_B,
            base_ref: "main",
            base_sha: SHA_A,
            head_repo: GITHUB_REPO_ID,
            reason: None,
        },
        UnixMillis(NOW.0 + at),
    )
    .unwrap()
    .id();
    tx.commit().unwrap();
    accepted
}

/// Whoever can push a branch can open a pull request with the commit of a merge group into another one.
#[test]
fn a_pull_request_with_the_commit_of_a_merge_group_does_not_hide_that_it_failed() {
    for ran in [true, false] {
        let mut f = fixture();
        let mut hub = Hub::default();
        let repo = f.repo;
        let mut group = None;
        if ran {
            group = Some(create_run_for(&mut f, repo, Some(Some(0))).1);
        } else {
            let refused = accept_group(&mut f, "group", 0);
            settle(&mut f, refused, Failed("pipeline_invalid"));
        }
        hub.deliver(&mut f, BUILD);
        let (_, pull) = create_run_for(&mut f, repo, Some(Some(50)));
        finish(&mut f, pull[0], 1, Event::Passed);
        let (created, _) = hub.deliver(&mut f, BUILD);
        assert!(!created);
        if let Some(group) = group {
            finish(&mut f, group[0], 1, FAILED);
        }
        assert_eq!(hub.deliver(&mut f, BUILD), (false, false), "{ran}");
        let ci = hub.deliver(&mut f, checks::AGGREGATE_NAME);
        assert_eq!(ci, (false, false), "{ran}");
    }
}

#[test]
fn a_fork_that_was_told_of_first_holds_up_no_merge_group() {
    let mut f = fixture();
    let mut hub = Hub::default();
    let repo = f.repo;
    pull_event(&mut f, "fork", "opened", 900, 900, Ignored("fork_pr"));
    let ci = hub.deliver(&mut f, checks::AGGREGATE_NAME);
    assert_eq!(ci, (false, false), "nothing tested the fork");
    let spec = one_job(&f);
    let (_, group) = create_run_of(&mut f, repo, Some(Some(0)), &spec);
    finish(&mut f, group[0], 1, Event::Passed);
    let ci = hub.deliver(&mut f, checks::AGGREGATE_NAME);
    assert_eq!(ci, (true, true));
}

/// A job closes the pull request that failed and opens it again, or moves it to another branch and back.
#[test]
fn an_event_that_a_job_makes_with_its_token_hides_no_failure() {
    let mut f = fixture();
    let mut hub = Hub::default();
    green_and_red(&mut f, &mut hub);
    pull_event(&mut f, "closed", "closed", 7, 11, Ignored("pr_closed"));
    pull_event(&mut f, "again", "reopened", 7, 12, Ignored("own_token"));
    assert_eq!(hub.deliver(&mut f, BUILD), (false, false));
    pull_event(&mut f, "there", "edited", 7, 13, Ignored("own_token"));
    pull_event(&mut f, "older", "edited", 7, 14, Ignored("superseded"));
    assert_eq!(hub.deliver(&mut f, BUILD), (false, false));
}

/// GitHub's times are whole seconds.
#[test]
fn of_two_events_in_one_second_the_worse_counts() {
    let mut events = [
        ("bad", Failed("pipeline_invalid")),
        ("unwanted", Ignored("no_trigger")),
    ];
    for _ in 0..2 {
        let mut f = fixture();
        let mut hub = Hub::default();
        for (id, resolution) in events {
            pull_event(&mut f, id, "edited", 7, 5, resolution);
        }
        assert_eq!(hub.deliver(&mut f, checks::AGGREGATE_NAME), (false, false));
        events.reverse();
    }
}

#[test]
fn a_time_in_the_future_hides_nothing_that_comes_after_it() {
    let mut f = fixture();
    let mut hub = Hub::default();
    green_and_red(&mut f, &mut hub);
    let tx = f.conn.transaction().unwrap();
    let odd = intake::accept(
        &tx,
        f.repo,
        &NewDelivery {
            authentication: sentinel_store::intake::Authentication::SignedWebhook,
            provider: "github",
            external_id: "odd",
            event: "pull_request",
            ref_name: REF,
            old_sha: SHA_A,
            new_sha: SHA_B,
        },
        Some(&PrTerms {
            number: 7,
            action: "closed",
            draft: false,
            head_ref: "feature",
            head_sha: SHA_B,
            head_repo: GITHUB_REPO_ID,
            base_ref: "main",
            base_sha: SHA_A,
            merge_sha: None,
            updated: Some(UnixMillis(NOW.0 + 9_000_000)),
        }),
        UnixMillis(NOW.0 + 11),
    )
    .unwrap()
    .id();
    tx.commit().unwrap();
    settle(&mut f, odd, Ignored("pr_closed"));
    assert_eq!(hub.deliver(&mut f, BUILD), (true, true));
    pull_event(&mut f, "again", "reopened", 7, 12, Ignored("duplicate"));
    assert_eq!(hub.deliver(&mut f, BUILD), (false, false));
}

/// A push had the name of a pull request. Its run was under way when the server was updated.
#[test]
fn a_run_from_before_the_names_were_told_apart_keeps_its_name_and_hides_no_failure() {
    let mut f = fixture();
    let mut hub = Hub::default();
    let repo = f.repo;
    let (run, push) = create_run_for(&mut f, repo, Some(None));
    f.conn
        .execute_batch(
            "DROP TRIGGER check_identity_immutable;
             UPDATE check_publications SET name = replace(name, ' (push)', '');",
        )
        .unwrap();
    let (_, pull) = create_run_for(&mut f, repo, Some(Some(7)));
    finish(&mut f, pull[0], 1, FAILED);
    assert_eq!(hub.deliver(&mut f, BUILD), (false, false));
    finish(&mut f, push[0], 1, Event::Passed);
    assert_eq!(hub.deliver(&mut f, BUILD), (false, false));
    assert_eq!(publication(&f, run, &push[0].to_string()).name, BUILD);
}

#[test]
fn a_closing_is_still_known_when_its_event_is_deleted() {
    let mut f = fixture();
    let mut hub = Hub::default();
    green_and_red(&mut f, &mut hub);
    pull_event(&mut f, "closed", "closed", 7, 11, Ignored("pr_closed"));
    assert_eq!(hub.deliver(&mut f, BUILD), (true, true));
    let tx = f.conn.transaction().unwrap();
    assert_eq!(
        intake::purge_settled(&tx, UnixMillis(i64::MAX), 100).unwrap(),
        1
    );
    tx.commit().unwrap();
    let repo = f.repo;
    let (_, other) = create_run_for(&mut f, repo, Some(Some(9)));
    finish(&mut f, other[0], 1, Event::Passed);
    assert_eq!(hub.deliver(&mut f, BUILD), (true, true));
}

#[test]
fn publications_are_retried_and_never_overwrite_a_newer_generation() {
    let mut f = fixture();
    let (run, jobs) = {
        let repo = f.repo;
        create_run(&mut f, repo, true)
    };
    let build = publication(&f, run, &jobs[0].to_string());
    let due = checks::due(&f.conn, NOW, 10).unwrap().publications;
    assert_eq!(due.len(), 3);
    assert!(due.iter().any(|p| p.id == build.id));

    let tx = f.conn.transaction().unwrap();
    let retry = checks::retry(&tx, build.id, build.seq, NOW, 0).unwrap();
    tx.commit().unwrap();
    assert_eq!(
        retry,
        checks::Retry::Scheduled {
            attempts: 1,
            next_attempt_ms: NOW.0 + checks::backoff_ms(1)
        }
    );
    assert!(
        checks::due(&f.conn, NOW, 10)
            .unwrap()
            .publications
            .iter()
            .all(|p| p.id != build.id)
    );
    assert_eq!(
        checks::due(&f.conn, UnixMillis(NOW.0 + 10_000), 10)
            .unwrap()
            .publications
            .len(),
        3
    );

    let tx = f.conn.transaction().unwrap();
    assert!(checks::published(&tx, build.id, build.seq, 7, None, NOW, build.status).unwrap());
    tx.commit().unwrap();
    step(&mut f, jobs[0], Event::Leased(Fence(1)), NOW.0 + 20);
    let newer = publication(&f, run, &jobs[0].to_string());
    assert_eq!(newer.seq, build.seq + 1);
    assert_eq!(newer.check_run_id, Some(7));
    let tx = f.conn.transaction().unwrap();
    assert_eq!(
        checks::retry(&tx, newer.id, newer.seq, NOW, 0).unwrap(),
        checks::Retry::Scheduled {
            attempts: 1,
            next_attempt_ms: NOW.0 + checks::backoff_ms(1)
        },
        "a newer desired state receives a fresh retry budget"
    );
    tx.rollback().unwrap();
    let tx = f.conn.transaction().unwrap();
    assert!(
        !checks::published(&tx, newer.id, build.seq, 9, None, NOW, build.status).unwrap(),
        "an older generation cannot be marked published"
    );
    tx.commit().unwrap();
    // The handle is kept so the next attempt updates this run instead of creating a second check run.
    let raced = publication(&f, run, &jobs[0].to_string());
    assert_eq!(raced.check_run_id, Some(9));
    assert!(
        raced.published_seq < raced.seq,
        "the newer state is still due"
    );
    assert!(
        checks::due(&f.conn, UnixMillis(NOW.0 + 100_000), 10)
            .unwrap()
            .publications
            .iter()
            .any(|p| p.id == newer.id),
        "the newer generation is still publishable"
    );
    let tx = f.conn.transaction().unwrap();
    assert!(matches!(
        checks::retry(&tx, newer.id, build.seq, NOW, 0),
        Err(Error::Conflict)
    ));
    tx.rollback().unwrap();

    let tx = f.conn.transaction().unwrap();
    checks::refused(&tx, newer.id, newer.seq, "no permission", NOW).unwrap();
    tx.commit().unwrap();
    assert!(
        checks::due(&f.conn, UnixMillis(NOW.0 + 100_000), 10)
            .unwrap()
            .publications
            .iter()
            .all(|p| p.id != newer.id),
        "a refused generation is not due"
    );
    let tx = f.conn.transaction().unwrap();
    assert!(matches!(
        checks::refused(&tx, newer.id, newer.seq - 1, "stale refusal", NOW),
        Err(Error::Conflict)
    ));
    tx.rollback().unwrap();
    step_as(
        &mut f,
        jobs[0],
        Actor::Worker(Fence(1)),
        Event::PreparationStarted,
        NOW.0 + 30,
    );
    let fresh = publication(&f, run, &jobs[0].to_string());
    assert_eq!(fresh.seq, newer.seq + 1);
    assert!(
        checks::due(&f.conn, UnixMillis(NOW.0 + 100_000), 10)
            .unwrap()
            .publications
            .iter()
            .any(|p| p.id == fresh.id),
        "a new generation is publishable again"
    );
}

#[test]
fn attempts_exhaust_into_a_refusal_and_identity_belongs_to_the_target() {
    let mut f = fixture();
    let (run, jobs) = {
        let repo = f.repo;
        create_run(&mut f, repo, true)
    };
    let build = publication(&f, run, &jobs[0].to_string());
    let mut attempts = 0;
    loop {
        let tx = f.conn.transaction().unwrap();
        let outcome = checks::retry(&tx, build.id, build.seq, NOW, 0).unwrap();
        tx.commit().unwrap();
        attempts += 1;
        match outcome {
            checks::Retry::Scheduled { .. } => {
                assert!(attempts < checks::MAX_ATTEMPTS, "the budget is bounded");
            }
            checks::Retry::Exhausted => break,
        }
    }
    assert_eq!(attempts, checks::MAX_ATTEMPTS);
    let row = publication(&f, run, &jobs[0].to_string());
    assert_eq!(row.status, Status::Queued);
    assert!(
        checks::due(&f.conn, UnixMillis(NOW.0 + 3_600_000), 10)
            .unwrap()
            .publications
            .iter()
            .all(|p| p.id != build.id)
    );

    let accepted = {
        let repo = f.repo;
        accept(&mut f, repo, "owned", REF)
    };
    let other = RunId::new();
    f.conn
        .execute(
            "INSERT INTO runs(id, tenant_id, repo_id, source_sha, created_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                other.as_bytes(),
                f.tenant.as_bytes(),
                f.generic.as_bytes(),
                SHA_B,
                NOW.0
            ],
        )
        .unwrap();
    let tx = f.conn.transaction().unwrap();
    assert!(
        checks::record_job(&tx, f.tenant, jobs[0], NOW).is_ok(),
        "the legitimate write still succeeds"
    );
    let foreign_insert = tx.execute(
        "INSERT INTO check_publications(id, tenant_id, repo_id, run_id, scope, name, head_sha,
            external_id, status, title, summary, seq, state, created_ms, updated_ms)
         VALUES (?1, ?2, ?3, ?4, 'aggregate', 'sentinel / ci', ?5, 'x', 0, 't', 's', 1, 0, 1, 1)",
        rusqlite::params![
            sentinel_core::CheckId::new().as_bytes(),
            f.tenant.as_bytes(),
            f.repo.as_bytes(),
            other.as_bytes(),
            SHA_B
        ],
    );
    assert!(
        foreign_insert.is_err(),
        "a check must belong to its run's repository"
    );
    tx.rollback().unwrap();
    let _ = accepted;
}

#[test]
fn a_blank_refusal_reason_is_stored_as_a_non_empty_one() {
    let mut f = fixture();
    let (run, jobs) = {
        let repo = f.repo;
        create_run(&mut f, repo, true)
    };
    let build = publication(&f, run, &jobs[0].to_string());
    let tx = f.conn.transaction().unwrap();
    checks::refused(&tx, build.id, build.seq, " \u{7}\n ", NOW).unwrap();
    tx.commit().unwrap();
    let row = publication(&f, run, &jobs[0].to_string());
    assert_eq!(row.state, checks::State::Refused);
    assert_eq!(row.reason.as_deref(), Some("refused"));
}

#[test]
fn repeating_the_stored_content_keeps_the_generation_and_the_retry_schedule() {
    let mut f = fixture();
    let (run, jobs) = {
        let repo = f.repo;
        create_run(&mut f, repo, true)
    };
    let build = publication(&f, run, &jobs[0].to_string());
    let tx = f.conn.transaction().unwrap();
    checks::retry(&tx, build.id, build.seq, NOW, 0).unwrap();
    checks::record_job(&tx, f.tenant, jobs[0], UnixMillis(NOW.0 + 5)).unwrap();
    tx.commit().unwrap();
    let again = publication(&f, run, &jobs[0].to_string());
    assert_eq!(
        again.seq, build.seq,
        "identical content is not a generation"
    );
    assert!(
        checks::due(&f.conn, NOW, 10)
            .unwrap()
            .publications
            .iter()
            .all(|p| p.id != build.id),
        "the back-off survives a re-record"
    );
}

#[test]
fn the_remote_run_is_dropped_only_after_a_completed_state_was_delivered() {
    let mut f = fixture();
    let (run, jobs) = {
        let repo = f.repo;
        create_run(&mut f, repo, true)
    };
    let job = jobs[0];
    step(&mut f, job, Event::Leased(Fence(1)), NOW.0 + 1);
    let running = publication(&f, run, &job.to_string());
    let tx = f.conn.transaction().unwrap();
    checks::create_started(&tx, running.id, running.seq, NOW).unwrap();
    checks::published(&tx, running.id, running.seq, 77, None, NOW, running.status).unwrap();
    tx.commit().unwrap();
    for (event, at) in [
        (Event::PreparationStarted, 2),
        (Event::StepsStarted, 3),
        (Event::FinalizationStarted, 4),
        (Event::Passed, 5),
    ] {
        step_as(&mut f, job, Actor::Worker(Fence(1)), event, NOW.0 + at);
    }
    let done = publication(&f, run, &job.to_string());
    assert_eq!(done.status, Status::Completed);
    assert_eq!(done.check_run_id, Some(77));

    // The completed state never reached GitHub: new content must keep the live run instead of orphaning it.
    f.conn
        .execute(
            "UPDATE check_publications SET title = 'stale' WHERE id = ?1",
            [done.id.as_bytes()],
        )
        .unwrap();
    let tx = f.conn.transaction().unwrap();
    checks::record_job(&tx, f.tenant, job, UnixMillis(NOW.0 + 6)).unwrap();
    tx.commit().unwrap();
    let kept = publication(&f, run, &job.to_string());
    assert_eq!(kept.seq, done.seq + 1);
    assert_eq!(kept.check_run_id, Some(77));
    assert!(kept.create_seq.is_some());

    let tx = f.conn.transaction().unwrap();
    assert!(checks::published(&tx, kept.id, kept.seq, 77, None, NOW, kept.status).unwrap());
    tx.commit().unwrap();
    f.conn
        .execute(
            "UPDATE check_publications SET title = 'stale again' WHERE id = ?1",
            [kept.id.as_bytes()],
        )
        .unwrap();
    let tx = f.conn.transaction().unwrap();
    checks::record_job(&tx, f.tenant, job, UnixMillis(NOW.0 + 7)).unwrap();
    tx.commit().unwrap();
    let fresh = publication(&f, run, &job.to_string());
    assert_eq!(fresh.check_run_id, None);
    assert!(fresh.create_seq.is_none());
}

#[test]
fn a_completed_create_does_not_attach_to_a_newer_generation() {
    let mut f = fixture();
    let (run, jobs) = {
        let repo = f.repo;
        create_run(&mut f, repo, true)
    };
    let job = jobs[0];
    step(&mut f, job, Event::Leased(Fence(1)), NOW.0 + 1);
    for (event, at) in [
        (Event::PreparationStarted, 2),
        (Event::StepsStarted, 3),
        (Event::FinalizationStarted, 4),
        (Event::Passed, 5),
    ] {
        step_as(&mut f, job, Actor::Worker(Fence(1)), event, NOW.0 + at);
    }
    let done = publication(&f, run, &job.to_string());
    assert_eq!(done.status, Status::Completed);
    let tx = f.conn.transaction().unwrap();
    checks::create_started(&tx, done.id, done.seq, NOW).unwrap();
    tx.commit().unwrap();

    // Move the desired state before the completed create's answer is recorded.
    f.conn
        .execute(
            "UPDATE check_publications SET title = 'stale' WHERE id = ?1",
            [done.id.as_bytes()],
        )
        .unwrap();
    let tx = f.conn.transaction().unwrap();
    checks::record_job(&tx, f.tenant, job, UnixMillis(NOW.0 + 6)).unwrap();
    tx.commit().unwrap();
    let newer = publication(&f, run, &job.to_string());
    assert_eq!(newer.seq, done.seq + 1);

    let tx = f.conn.transaction().unwrap();
    assert!(
        !checks::published(&tx, done.id, done.seq, 88, None, NOW, Status::Completed).unwrap(),
        "the old generation is not marked published"
    );
    tx.commit().unwrap();
    let raced = publication(&f, run, &job.to_string());
    assert_eq!(
        raced.check_run_id, None,
        "GitHub does not reopen a completed check run, so the dead handle is not attached"
    );
    assert!(raced.published_seq < raced.seq);
}

#[test]
fn a_deferred_row_keeps_its_attempts_and_a_final_status_outlasts_a_long_outage() {
    let mut f = fixture();
    let (run, jobs) = {
        let repo = f.repo;
        create_run(&mut f, repo, true)
    };
    let build = publication(&f, run, &jobs[0].to_string());
    let tx = f.conn.transaction().unwrap();
    assert!(checks::defer(&tx, build.id, build.seq, NOW, NOW.0 + 120_000).unwrap());
    assert!(checks::defer(&tx, build.id, build.seq, NOW, i64::MAX).unwrap());
    assert!(!checks::defer(&tx, build.id, build.seq + 1, NOW, NOW.0 + 1).unwrap());
    tx.commit().unwrap();
    let parked: (i64, i64) = f
        .conn
        .query_row(
            "SELECT attempts, next_attempt_ms FROM check_publications WHERE id = ?1",
            [build.id.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(parked, (0, NOW.0 + checks::MAX_DEFER_MS));

    f.conn
        .execute(
            "UPDATE check_publications SET status = 'completed', conclusion = 'success'
             WHERE id = ?1",
            [build.id.as_bytes()],
        )
        .unwrap();
    let (mut total_ms, mut attempts) = (0, 0);
    loop {
        let tx = f.conn.transaction().unwrap();
        let outcome = checks::retry(&tx, build.id, build.seq, NOW, 0).unwrap();
        tx.commit().unwrap();
        attempts += 1;
        match outcome {
            checks::Retry::Scheduled {
                next_attempt_ms, ..
            } => total_ms += next_attempt_ms - NOW.0,
            checks::Retry::Exhausted => break,
        }
    }
    assert_eq!(attempts, checks::MAX_TERMINAL_ATTEMPTS);
    assert!(
        total_ms >= 6 * 3_600_000,
        "a final status must survive an outage of hours: {total_ms} ms"
    );
}

#[test]
fn a_final_status_refused_for_a_passing_reason_is_rearmed_only_within_the_window() {
    for reason in ["attempts", "forbidden", "lookup: forbidden"] {
        rearmed_within_the_window(reason);
    }
}

fn rearmed_within_the_window(reason: &str) {
    let mut f = fixture();
    let (run, jobs) = {
        let repo = f.repo;
        create_run(&mut f, repo, true)
    };
    let build = publication(&f, run, &jobs[0].to_string());
    f.conn
        .execute(
            "UPDATE check_publications SET state = 2, reason = 'forbidden', settled_ms = ?1",
            [NOW.0],
        )
        .unwrap();
    f.conn
        .execute(
            "UPDATE check_publications SET status = 'completed', conclusion = 'failure',
                reason = ?2, attempts = 39 WHERE id = ?1",
            rusqlite::params![build.id.as_bytes(), reason],
        )
        .unwrap();
    let tx = f.conn.transaction().unwrap();
    let old = UnixMillis(NOW.0 + checks::REARM_WINDOW_MS + 1);
    assert_eq!(
        checks::rearm_exhausted(&tx, old, checks::REARM_LIMIT).unwrap(),
        0,
        "a refusal older than the window stays refused"
    );
    assert_eq!(
        checks::rearm_exhausted(&tx, NOW, checks::REARM_LIMIT).unwrap(),
        1,
        "only the completed check returns: {reason}"
    );
    tx.commit().unwrap();
    let row = publication(&f, run, &jobs[0].to_string());
    assert_eq!(row.state, checks::State::Pending);
    assert!(row.reason.is_none());
    assert!(
        checks::due(&f.conn, NOW, 10)
            .unwrap()
            .publications
            .iter()
            .any(|p| p.id == build.id)
    );
    assert!(
        checks::of_run(&f.conn, f.tenant, run)
            .unwrap()
            .into_iter()
            .filter(|p| p.id != build.id)
            .all(|p| p.state == checks::State::Refused),
        "rows refused for other reasons are not re-armed"
    );
}

fn exhaust_final_status(f: &mut Fixture, check: &checks::Publication, at: i64) {
    f.conn
        .execute(
            "UPDATE check_publications SET status = 'completed', conclusion = 'failure',
                attempts = ?2 WHERE id = ?1",
            rusqlite::params![check.id.as_bytes(), checks::MAX_TERMINAL_ATTEMPTS - 1],
        )
        .unwrap();
    let tx = f.conn.transaction().unwrap();
    assert_eq!(
        checks::retry(&tx, check.id, check.seq, UnixMillis(at), 0).unwrap(),
        checks::Retry::Exhausted
    );
    tx.commit().unwrap();
}

fn rearm(f: &mut Fixture, at: i64) -> usize {
    let tx = f.conn.transaction().unwrap();
    let rearmed = checks::rearm_exhausted(&tx, UnixMillis(at), checks::REARM_LIMIT).unwrap();
    tx.commit().unwrap();
    rearmed
}

#[test]
fn a_final_status_that_exhausts_again_is_not_rearmed_beyond_the_window_of_its_run() {
    let mut f = fixture();
    let (run, jobs) = {
        let repo = f.repo;
        create_run(&mut f, repo, true)
    };
    let build = publication(&f, run, &jobs[0].to_string());
    let window = checks::REARM_WINDOW_MS;

    exhaust_final_status(&mut f, &build, NOW.0 + 3_600_000);
    assert_eq!(rearm(&mut f, NOW.0 + 7_200_000), 1, "inside the window");
    // Every exhaustion refreshes the row's settle time, but the window belongs to the run.
    exhaust_final_status(&mut f, &build, NOW.0 + window - 3_600_000);
    assert_eq!(rearm(&mut f, NOW.0 + window - 1_800_000), 1, "still inside");
    exhaust_final_status(&mut f, &build, NOW.0 + window - 60_000);
    assert_eq!(
        rearm(&mut f, NOW.0 + window + 3_600_000),
        0,
        "a row that keeps failing is given up on once its run is older than the window"
    );
    assert_eq!(
        publication(&f, run, &jobs[0].to_string()).state,
        checks::State::Refused
    );
}

#[test]
fn a_refused_delivery_says_what_is_wrong_within_the_summary_bound() {
    let mut f = fixture();
    let repo = f.repo;
    let refused = accept(&mut f, repo, "broken", REF);
    let long = accept(&mut f, repo, "long", REF);
    let tx = f.conn.transaction().unwrap();
    let failed = intake::Resolution::Failed("pipeline_invalid");
    let detail = "line 40: jobs.build: unknown key `stpes`";
    intake::settle_with(&tx, refused, failed, Some(detail), NOW).unwrap();
    let endless = "é\u{1b}".repeat(4_000);
    intake::settle_with(&tx, long, failed, Some(&endless), NOW).unwrap();
    tx.commit().unwrap();
    let row = checks::of_delivery(&f.conn, refused).unwrap().unwrap();
    assert_eq!(row.name, "sentinel (push) / ci");
    assert_eq!(row.conclusion, Some(Conclusion::Failure));
    assert!(row.summary.contains("did not compile"), "{}", row.summary);
    assert!(row.summary.ends_with(detail), "{}", row.summary);
    let row = checks::of_delivery(&f.conn, long).unwrap().unwrap();
    assert_eq!(row.summary.chars().count(), 1024);
    assert!(!row.summary.contains('\u{1b}'));
}

#[test]
fn a_refused_pipeline_publishes_its_own_check_beside_the_runs() {
    let mut f = fixture();
    let repo = f.repo;
    let delivery = accept(&mut f, repo, "partial", REF);
    settle(&mut f, delivery, intake::Resolution::Ready);
    let (run, _) = create_run(&mut f, repo, true);
    let tx = f.conn.transaction().unwrap();
    intake::settle_dispatched(&tx, delivery, run, NOW).unwrap();
    let refusal = intake::Refusal {
        pipeline: Some("release".into()),
        reason: "image_unresolved",
        detail: "jobs.publish.image: not pinned by digest".into(),
    };
    intake::refuse_pipelines(&tx, delivery, &[refusal], NOW).unwrap();
    tx.commit().unwrap();
    let row = checks::of_delivery(&f.conn, delivery).unwrap().unwrap();
    assert_eq!(row.name, "sentinel (push) / release");
    assert_eq!(row.conclusion, Some(Conclusion::Failure));
    assert!(
        row.summary
            .contains("pipelines.release: jobs.publish.image: not pinned"),
        "{}",
        row.summary
    );
    assert_eq!(
        publication(&f, run, checks::AGGREGATE_SCOPE).name,
        "sentinel (push) / ci",
        "the run's own check is untouched"
    );
    let stored = intake::get(&f.conn, delivery).unwrap();
    assert_eq!(stored.state, intake::State::Dispatched);
    assert_eq!(stored.reason.as_deref(), Some(intake::PIPELINES_REFUSED));
}

#[test]
fn a_job_that_runs_again_after_a_fault_keeps_its_checks_in_progress() {
    let mut f = fixture();
    let (run, jobs) = {
        let repo = f.repo;
        create_run(&mut f, repo, true)
    };
    let build = jobs[0];
    let seen = |f: &Fixture, title: &str| {
        for scope in [build.to_string(), checks::AGGREGATE_SCOPE.to_owned()] {
            let check = publication(f, run, &scope);
            assert_eq!((check.status, check.conclusion), (Status::InProgress, None));
            assert_eq!(check.title, title, "{scope}");
        }
    };
    step(&mut f, build, Event::Leased(Fence(1)), NOW.0 + 1);
    seen(&f, "Running");
    f.conn
        .execute(
            "UPDATE jobs SET lost_reruns = 1 WHERE id = ?1",
            [build.as_bytes()],
        )
        .unwrap();
    let lost = Event::Requeued(FailureClass::LeaseExpired);
    assert_eq!(step(&mut f, build, lost, NOW.0 + 2), JobState::Queued);
    seen(&f, checks::RUNNING_AGAIN);
    step(&mut f, build, Event::Leased(Fence(2)), NOW.0 + 3);
    let check = publication(&f, run, &build.to_string());
    assert_eq!(
        (check.status, check.title.as_str()),
        (Status::InProgress, checks::RUNNING_AGAIN)
    );
}

/// "Required status checks must have a successful, skipped, or neutral status":
/// <https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches>.
#[test]
fn a_failure_that_is_allowed_is_neutral_on_github_and_says_what_happened() {
    let mut f = fixture();
    let repo = f.repo;
    let (run, jobs) = create_run(&mut f, repo, true);
    let (build, test) = (jobs[0], jobs[1]);
    f.conn
        .execute(
            "UPDATE jobs SET may_fail = 1 WHERE id = ?1",
            [build.as_bytes()],
        )
        .unwrap();
    let worker = Actor::Worker(Fence(1));
    for (job, last, first) in [
        (build, Event::Failed(FailureClass::CommandFailed), false),
        (test, Event::AllowedFailure, true),
    ] {
        if first {
            step(&mut f, job, Event::DependenciesSatisfied, NOW.0 + 1);
        }
        step(&mut f, job, Event::Leased(Fence(1)), NOW.0 + 2);
        for event in [Event::StepsStarted, Event::FinalizationStarted, last] {
            step_as(&mut f, job, worker, event, NOW.0 + 3);
        }
    }
    for (scope, title, says) in [
        (
            build.to_string(),
            "Failed, and allowed to",
            "command_failed",
        ),
        (
            test.to_string(),
            "Passed, with allowed failures",
            "a step failed",
        ),
        (
            checks::AGGREGATE_SCOPE.to_owned(),
            "Passed, with allowed failures",
            "0/2 jobs passed",
        ),
    ] {
        let check = publication(&f, run, &scope);
        assert_eq!(check.conclusion, Some(Conclusion::Neutral));
        assert_eq!(check.title, title);
        assert!(check.summary.contains(says), "{}", check.summary);
    }
}

#[test]
fn the_check_of_a_passed_job_says_that_the_kernel_killed_processes_of_it() {
    let mut f = fixture();
    let repo = f.repo;
    let (run, jobs) = create_run(&mut f, repo, true);
    let build = jobs[0];
    let (worker, attempt) = (WorkerId::new(), AttemptId::new());
    // No pool: placing is not what this is about.
    f.conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
    f.conn
        .execute(
            "INSERT INTO workers(id, pool_id, fingerprint, name, arch, capabilities, protocol, enrolled_ms)
             VALUES(?1, ?1, zeroblob(32), 'worker', 'x86_64', 0, 1, 0)",
            [worker.as_bytes()],
        )
        .unwrap();
    f.conn
        .execute(
            "INSERT INTO attempts(id, tenant_id, job_id, fence, worker_id, lease_until_ms, acked_ms, repo_id)
             VALUES(?1, ?2, ?3, 1, ?4, 100000, 1, ?5)",
            [
                attempt.as_bytes(),
                f.tenant.as_bytes(),
                build.as_bytes(),
                worker.as_bytes(),
                repo.as_bytes(),
            ],
        )
        .unwrap();
    step(&mut f, build, Event::Leased(Fence(1)), NOW.0 + 1);
    for event in [Event::StepsStarted, Event::FinalizationStarted] {
        step_as(&mut f, build, Actor::Worker(Fence(1)), event, NOW.0 + 2);
    }
    let summary = AttemptSummary {
        oom_kills: 2,
        ..AttemptSummary::default()
    };
    let summary = summary.encode().unwrap();
    let tx = f.conn.transaction().unwrap();
    dispatch::report(
        &tx,
        worker,
        attempt,
        Fence(1),
        Event::Passed,
        Some(&summary),
        UnixMillis(NOW.0 + 3),
        None,
    )
    .unwrap();
    tx.commit().unwrap();
    let check = publication(&f, run, &build.to_string());
    assert_eq!(check.conclusion, Some(Conclusion::Success));
    assert_eq!(
        check.summary,
        "job build: passed, but the kernel killed 2 processes of it for lack of memory"
    );
}

#[test]
fn a_check_says_that_its_job_waits_for_an_approval_and_not_who_refused() {
    let mut f = fixture();
    let yaml = format!(
        "schema: 1\non: [push]\njobs:\n  ship:\n    image: {IMAGE}\n    approval: {{ ask: '[Deploy](https://a.example) to production?' }}\n    steps: [{{ id: s, run: 'true' }}]\n"
    );
    let remote = sources::metadata_trusted(&f.conn, f.repo)
        .unwrap()
        .binding
        .remote;
    let spec = RunSpec::new(
        PinnedSource::new(&remote, SHA_B, Some(REF)).unwrap(),
        compile_str(&yaml).unwrap(),
    )
    .unwrap();
    let repo = f.repo;
    for (approve, title) in [(Some(false), "Refused"), (None, "Not approved")] {
        let (run, jobs) = create_run_of(&mut f, repo, Some(None), &spec);
        let scope = jobs[0].to_string();
        for scope in [scope.as_str(), checks::AGGREGATE_SCOPE] {
            let check = publication(&f, run, scope);
            assert_eq!(check.status, checks::Status::Queued);
            assert_eq!(check.title, checks::WAITS_FOR_APPROVAL);
        }
        let check = publication(&f, run, &scope);
        assert!(
            check
                .summary
                .contains(r"\[Deploy\]\(https\://a\.example\) to production?"),
            "{check:?}"
        );
        assert_eq!(checks::why(&f.conn, &check).unwrap(), None);
        let tx = f.conn.transaction().unwrap();
        match approve {
            Some(approve) => {
                let answer = Some("the secret plan");
                let asked: i64 = tx
                    .query_row(
                        "SELECT asked_ms FROM approvals WHERE job_id = ?1",
                        [jobs[0].as_bytes()],
                        |r| r.get(0),
                    )
                    .unwrap();
                sentinel_store::approvals::answer(
                    &tx,
                    f.alice,
                    jobs[0],
                    UnixMillis(asked),
                    approve,
                    answer,
                    UnixMillis(asked + 1),
                )
                .unwrap()
                .unwrap();
            }
            None => {
                sentinel_store::approvals::sweep_due(&tx, UnixMillis(i64::MAX)).unwrap();
            }
        }
        tx.commit().unwrap();
        let check = publication(&f, run, &scope);
        assert_eq!(
            (check.title.as_str(), check.conclusion),
            (title, Some(Conclusion::Cancelled))
        );
        assert!(!check.summary.contains("alice") && !check.summary.contains("secret plan"));
    }
}

/// Sends with lost answers, sends overtaken by a change, and any order of rows.
#[derive(Default)]
struct Wild {
    runs: Vec<(String, String, Option<Conclusion>, usize)>,
    clock: usize,
}
impl Wild {
    fn send(
        &mut self,
        f: &mut Fixture,
        id: sentinel_core::CheckId,
        lose: bool,
        between: impl FnOnce(&mut Fixture),
    ) {
        let Some(row) = checks::get(&f.conn, id).unwrap() else {
            return;
        };
        let mut identity = row.forge_identity();
        let existing = row.check_run_id.map(|i| i as usize - 1).or_else(|| {
            row.create_seq
                .and_then(|_| self.runs.iter().position(|r| r.1 == identity))
        });
        let done = row.status == Status::Completed;
        if existing.is_none() || (done && row.create_seq != Some(row.seq)) {
            let tx = f.conn.transaction().unwrap();
            match existing {
                Some(r) => checks::completion_started(&tx, id, row.seq, r as i64 + 1, NOW).unwrap(),
                None => checks::create_started(&tx, id, row.seq, NOW).unwrap(),
            }
            tx.commit().unwrap();
            identity = checks::create_identity(&row.external_id, row.seq);
        }
        between(f);
        self.clock += 1;
        let at = match existing {
            Some(at) => {
                if self.runs[at].2.is_some() {
                    assert_eq!(self.runs[at].2, row.conclusion, "completed is reopened");
                }
                self.runs[at].1 = identity;
                self.runs[at].2 = row.conclusion;
                self.runs[at].3 = self.clock;
                at
            }
            None => {
                self.runs
                    .push((row.name.clone(), identity, row.conclusion, self.clock));
                self.runs.len() - 1
            }
        };
        if lose {
            return;
        }
        let tx = f.conn.transaction().unwrap();
        checks::published(&tx, id, row.seq, at as i64 + 1, None, NOW, row.status).unwrap();
        tx.commit().unwrap();
    }
    fn passes(&self, name: &str) -> (bool, bool) {
        let ok = |c: Option<Conclusion>| {
            matches!(
                c,
                Some(Conclusion::Success | Conclusion::Skipped | Conclusion::Neutral)
            )
        };
        let named = || self.runs.iter().filter(|r| r.0 == name);
        (
            named().next_back().is_some_and(|r| ok(r.2)),
            named()
                .filter(|r| r.2.is_some())
                .max_by_key(|r| r.3)
                .is_some_and(|r| ok(r.2)),
        )
    }
}

#[test]
fn no_order_of_sending_and_no_lost_answer_hides_a_failure() {
    let mut bad = std::collections::BTreeMap::<&str, (u64, u64)>::new();
    for seed in 0..60u64 {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut roll = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 11) % n
        };
        let mut f = fixture();
        let repo = f.repo;
        let mut hub = Wild::default();
        // source, job, state (0 waiting, 1 failed, 2 passed), fence
        let mut runs: Vec<(u64, JobId, u8, u64)> = Vec::new();
        // The last one is a merge group, which stays at its commit.
        let mut gone = [false; 4];
        let mut events = 0;
        for op in 0..25 {
            match roll(8) {
                0 | 1 if runs.len() < 6 => {
                    let s = roll(4);
                    if gone[s as usize] {
                        continue;
                    }
                    let (_, j) = create_run_for(&mut f, repo, Some(Some((s + 1) % 4)));
                    runs.push((s, j[0], 0, 1));
                }
                2 | 3 if !runs.is_empty() => {
                    let i = roll(runs.len() as u64) as usize;
                    let (_, j, state, fence) = runs[i];
                    if state == 0 {
                        let fails = roll(2) == 0;
                        finish(&mut f, j, fence, if fails { FAILED } else { Event::Passed });
                        runs[i].2 = if fails { 1 } else { 2 };
                    } else if state == 1 {
                        let tx = f.conn.transaction().unwrap();
                        sentinel_store::runs::rerun_job(&tx, f.tenant, j, f.alice.user, NOW)
                            .unwrap();
                        tx.commit().unwrap();
                        runs[i].2 = 0;
                        runs[i].3 += 1;
                    }
                }
                4 => {
                    let s = roll(3);
                    if !runs.iter().any(|r| r.0 == s) {
                        continue;
                    }
                    let was = gone[s as usize];
                    let at = i64::try_from(runs.len()).unwrap() + events;
                    events += 1;
                    let id = format!("e{op}");
                    if !was && roll(2) == 0 {
                        // It moves on to another commit.
                        let next = "d".repeat(40);
                        let at = UnixMillis(NOW.0 + at);
                        let moved = accept_pull_as(&mut f, &id, "synchronize", s + 1, &next, at);
                        settle(&mut f, moved, Ignored("duplicate"));
                    } else {
                        pull_event(
                            &mut f,
                            &id,
                            if was { "reopened" } else { "closed" },
                            s + 1,
                            at,
                            Ignored(if was { "duplicate" } else { "pr_closed" }),
                        );
                    }
                    gone[s as usize] = !was;
                }
                _ => {
                    let due = checks::due(&f.conn, UnixMillis(i64::MAX), 100)
                        .unwrap()
                        .publications;
                    if due.is_empty() {
                        continue;
                    }
                    let id = due[roll(due.len() as u64) as usize].id;
                    let lose = roll(3) == 0;
                    let waiting: Vec<usize> = (0..runs.len()).filter(|i| runs[*i].2 == 0).collect();
                    let during = (roll(3) == 0 && !waiting.is_empty())
                        .then(|| (waiting[roll(waiting.len() as u64) as usize], roll(2) == 0));
                    let picked = during.map(|(i, fails)| (runs[i].1, runs[i].3, fails));
                    hub.send(&mut f, id, lose, |f| {
                        if let Some((j, fence, fails)) = picked {
                            finish(f, j, fence, if fails { FAILED } else { Event::Passed })
                        }
                    });
                    if let Some((i, fails)) = during {
                        runs[i].2 = if fails { 1 } else { 2 };
                    }
                }
            }
        }
        loop {
            let due = checks::due(&f.conn, UnixMillis(i64::MAX), 100)
                .unwrap()
                .publications;
            if due.is_empty() {
                break;
            }
            let id = due[roll(due.len() as u64) as usize].id;
            hub.send(&mut f, id, false, |_| ());
        }
        let latest: Vec<u8> = (0..4u64)
            .filter(|s| !gone[*s as usize])
            .filter_map(|s| runs.iter().rev().find(|r| r.0 == s))
            .map(|r| r.2)
            .collect();
        if latest.is_empty() {
            continue;
        }
        let (created, completed) = hub.passes(BUILD);
        let (kind, wrong) = if latest.contains(&1) {
            ("failed", created || completed)
        } else if latest.contains(&0) {
            ("pending", created)
        } else {
            ("passed", !(created && completed))
        };
        let entry = bad.entry(kind).or_default();
        entry.0 += 1;
        if wrong {
            entry.1 += 1;
            if entry.1 < 4 {
                println!(
                    "{kind} seed {seed}: created {created} completed {completed} gone {gone:?} runs {:?} hub {:?}",
                    runs.iter().map(|r| (r.0, r.2)).collect::<Vec<_>>(),
                    hub.runs
                        .iter()
                        .filter(|r| r.0 == BUILD)
                        .map(|r| (r.2, r.3))
                        .collect::<Vec<_>>()
                );
            }
        }
    }
    println!("(cases, wrong) {bad:?}");
    assert!(bad.values().all(|v| v.1 == 0));
}
