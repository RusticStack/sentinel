use std::{assert_matches, sync::Arc};

use sentinel_auth::secret::Secret;
use sentinel_core::{
    Actor, AttemptId, Event, FailureClass, Fence, JobId, JobState, Outcome, PoolId, RepoId, RunId,
    TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions as P, Principal, Role},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::cache::Trust;
use sentinel_protocol::negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion};
use sentinel_protocol::summary::{AttemptSummary, SettlePhases, StepOutcome, StepRecord};
use sentinel_store::{
    Durability, Error, Store,
    artifacts::{self, State},
    auth::{self, Authority, NamespaceKind, provisioning},
    dispatch::{self, Capacity, Machine, Machines, WaitReason},
    failures,
    provenance::{self, Provenance},
    runs, status,
    tenancy::{self, PoolKind},
    views,
    workers::{self, Presentation},
};

const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const NOW: UnixMillis = UnixMillis(1_000);

fn at(ms: i64) -> UnixMillis {
    UnixMillis(ms)
}

struct Fixture {
    _dir: tempfile::TempDir,
    store: Store,
    root: UserId,
    tenant: TenantId,
    repo: RepoId,
    pool: PoolId,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap();
    let (root, tenant, repo, pool) = (UserId::new(), TenantId::new(), RepoId::new(), PoolId::new());
    store
        .writer()
        .write(move |tx| {
            provisioning::insert_human(tx, root, "Root", true, NOW)?;
            auth::create_namespace(
                tx,
                Principal::new(root, P::ALL, None, None),
                tenant,
                Namespace::parse("acme").unwrap(),
                NamespaceKind::Organization,
                NOW,
            )?;
            sentinel_store::jobs::insert_repo(tx, tenant, repo, "app", NOW)?;
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                pool,
                "builders",
                PoolKind::Dedicated(tenant),
                NOW,
            )
        })
        .unwrap();
    Fixture {
        _dir: dir,
        store,
        root,
        tenant,
        repo,
        pool,
    }
}

fn worker(f: &Fixture, pool: PoolId, capacity: Capacity) -> WorkerId {
    let id = WorkerId::new();
    let fp = Secret::generate().digest();
    f.store
        .writer()
        .write(move |tx| {
            let issued = workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, NOW)?;
            let mut text = String::new();
            issued.secret.expose(&mut text);
            workers::enroll(
                tx,
                &Secret::parse(&text).unwrap(),
                Presentation {
                    worker: id,
                    fingerprint: fp,
                    name: "w",
                    negotiated: Negotiated {
                        protocol: ProtocolVersion(1),
                        capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                        arch: Arch::X86_64,
                    },
                },
                NOW,
            )?;
            dispatch::report_capacity(tx, id, capacity)
        })
        .unwrap();
    id
}

fn spec(yaml: &str) -> RunSpec {
    RunSpec::new(
        PinnedSource::new("https://github.com/o/r.git", SHA, Some("main")).unwrap(),
        compile_str(yaml).unwrap(),
    )
    .unwrap()
}

fn run(f: &Fixture, yaml: &str, now: UnixMillis) -> (RunId, Vec<JobId>) {
    let (tenant, repo, run) = (f.tenant, f.repo, RunId::new());
    let spec = spec(yaml);
    let ids = f
        .store
        .writer()
        .write(move |tx| {
            let ids = runs::create_run(tx, tenant, repo, run, &spec, now)?;
            for (job, image) in ids.iter().zip(&spec.images) {
                let digest = image.digest.as_deref().unwrap_or(DIGEST);
                runs::resolve_image(tx, tenant, *job, digest, "linux/amd64")?;
            }
            Ok(ids)
        })
        .unwrap();
    (run, ids)
}

fn place(f: &Fixture, w: WorkerId, pool: PoolId, now: UnixMillis) -> Option<dispatch::Offer> {
    f.store
        .writer()
        .write(move |tx| dispatch::place(tx, w, pool, dispatch::DEFAULT_LEASE_MS, now))
        .unwrap()
}

fn state(f: &Fixture, job: JobId) -> JobState {
    let tenant = f.tenant;
    f.store
        .read(|c| sentinel_store::jobs::get_job(c, tenant, job))
        .unwrap()
        .state
}

#[test]
fn runs_that_were_queued_in_the_same_millisecond_are_placed_in_the_order_they_came() {
    let f = fixture();
    let w = worker(
        &f,
        f.pool,
        Capacity {
            cpu_millis: 64_000,
            memory_bytes: 64 << 30,
            disk_bytes: 640 << 30,
        },
    );
    let yaml = "schema: 1
on: [push]
jobs:
  one:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB, disk: 1GiB }
    steps: [{ id: s, run: 'true' }]
";
    // More than one page of candidates.
    let came: Vec<JobId> = (0..20).map(|_| run(&f, yaml, at(2_000)).1[0]).collect();
    let placed: Vec<JobId> = (0..20)
        .map(|_| place(&f, w, f.pool, at(2_100)).unwrap().job)
        .collect();
    assert_eq!(placed, came);
}

const TWO_JOBS: &str = "schema: 1
on: [push]
jobs:
  a-small:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB }
    steps: [{ id: s, run: 'true' }]
  b-big:
    image: alpine:3
    resources: { cpu: 4, memory: 8GiB }
    steps: [{ id: s, run: 'true' }]
";

#[test]
fn placement_is_pool_scoped_capacity_checked_and_reserves_with_the_lease() {
    let f = fixture();
    let cap = Capacity {
        cpu_millis: 4_000,
        memory_bytes: 8 << 30,
        disk_bytes: 64 << 30,
    };
    let w = worker(&f, f.pool, cap);
    assert_eq!(place(&f, w, f.pool, at(2_000)), None);
    assert_eq!(
        f.store.read(|c| dispatch::free_capacity(c, w)).unwrap(),
        cap
    );

    let (_, ids) = run(&f, TWO_JOBS, at(2_000));
    let (small, big) = (ids[0], ids[1]);
    let first = place(&f, w, f.pool, at(2_100)).unwrap();
    assert_eq!((first.job, first.fence), (small, Fence(1)));
    assert_eq!(first.cpu_millis, 1_000);
    assert_eq!(first.image.digest, DIGEST);
    assert_eq!(first.lease_until, at(2_100 + dispatch::DEFAULT_LEASE_MS));
    assert_eq!(state(&f, small), JobState::Leased);
    assert_eq!(
        f.store.read(|c| dispatch::free_capacity(c, w)).unwrap(),
        Capacity {
            cpu_millis: 3_000,
            memory_bytes: 7 << 30,
            disk_bytes: 54 << 30
        }
    );
    assert_eq!(place(&f, w, f.pool, at(2_200)), None);
    assert_eq!(
        f.store
            .read(|c| dispatch::wait_reason(c, f.tenant, big, &[w]))
            .unwrap(),
        WaitReason::Capacity
    );
    assert_eq!(
        f.store
            .read(|c| dispatch::wait_reason(c, f.tenant, big, &[]))
            .unwrap(),
        WaitReason::WorkerOffline(Machines {
            named: vec![Machine {
                id: w,
                name: "w".into()
            }],
            more: 0,
        })
    );

    let other = PoolId::new();
    f.store
        .writer()
        .write(move |tx| {
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                other,
                "shared",
                PoolKind::Shared,
                NOW,
            )
        })
        .unwrap();
    let outsider = worker(
        &f,
        other,
        Capacity {
            cpu_millis: 64_000,
            memory_bytes: 256 << 30,
            disk_bytes: 64 << 30,
        },
    );
    assert_eq!(place(&f, outsider, other, at(2_300)), None);
    let (tenant, pool) = (f.tenant, other);
    f.store
        .writer()
        .write(move |tx| tenancy::grant_pool(tx, Authority::HostLocal, pool, tenant, at(2_400)))
        .unwrap();
    let placed = place(&f, outsider, other, at(2_500)).unwrap();
    assert_eq!(placed.job, big);
    f.store
        .writer()
        .write(move |tx| {
            dispatch::lapse(tx, placed.attempt, at(2_600))?;
            tenancy::revoke_pool_grant(tx, Authority::HostLocal, pool, tenant, at(2_600))
        })
        .unwrap();
    assert_eq!(place(&f, outsider, other, at(2_700)), None);
    assert!(matches!(
        f.store
            .read(|c| dispatch::wait_reason(c, f.tenant, big, &[w, outsider]))
            .unwrap(),
        WaitReason::Capacity
    ));

    let (_, huge) = run(
        &f,
        "schema: 1
on: [push]
jobs:
  huge:
    image: alpine:3
    resources: { cpu: 32, memory: 64GiB }
    steps: [{ id: s, run: 'true' }]
",
        at(2_800),
    );
    assert_eq!(
        f.store
            .read(|c| dispatch::wait_reason(c, f.tenant, huge[0], &[w]))
            .unwrap(),
        WaitReason::NoMatchingWorker {
            cpu_millis: 32_000,
            memory_bytes: 64 << 30,
            closest: Some((
                Machine {
                    id: w,
                    name: "w".into()
                },
                4_000,
                8 << 30
            )),
        }
    );
    assert_eq!(place(&f, w, f.pool, at(2_900)), None);
}

#[test]
fn offers_lapse_back_to_the_queue_and_stale_acknowledgements_are_refused() {
    let f = fixture();
    let w = worker(
        &f,
        f.pool,
        Capacity {
            cpu_millis: 8_000,
            memory_bytes: 16 << 30,
            disk_bytes: 64 << 30,
        },
    );
    let (_, ids) = run(&f, TWO_JOBS, at(2_000));
    let small = ids[0];
    let offer = place(&f, w, f.pool, at(2_100)).unwrap();
    let (attempt, fence) = (offer.attempt, offer.fence);
    assert!(
        f.store
            .read(|c| dispatch::unacknowledged(c, at(2_100 + dispatch::OFFER_ACK_MS - 1)))
            .unwrap()
            .is_empty()
    );
    let due = f
        .store
        .read(|c| dispatch::unacknowledged(c, at(2_100 + dispatch::OFFER_ACK_MS)))
        .unwrap();
    assert_eq!(due, vec![attempt]);
    f.store
        .writer()
        .write(move |tx| dispatch::lapse(tx, attempt, at(7_200)))
        .unwrap();
    assert_eq!(state(&f, small), JobState::Queued);
    assert_eq!(
        f.store
            .read(|c| dispatch::free_capacity(c, w))
            .unwrap()
            .cpu_millis,
        8_000
    );
    assert!(matches!(
        f.store
            .writer()
            .write(move |tx| dispatch::acknowledge(tx, w, attempt, fence, at(7_300))),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        f.store
            .writer()
            .write(move |tx| dispatch::lapse(tx, attempt, at(7_300))),
        Err(Error::NotFound)
    ));
    let unrelease = f.store.writer().write(move |tx| {
        tx.execute("UPDATE attempts SET released_ms = NULL", [])?;
        Ok(())
    });
    assert!(matches!(unrelease, Err(Error::Sqlite(_))));

    let again = place(&f, w, f.pool, at(7_400)).unwrap();
    assert_eq!((again.job, again.fence), (small, Fence(2)));
    let (attempt2, fence2) = (again.attempt, again.fence);
    assert!(matches!(
        f.store
            .writer()
            .write(move |tx| dispatch::acknowledge(tx, w, attempt2, fence, at(7_500))),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        f.store.writer().write(move |tx| dispatch::acknowledge(
            tx,
            WorkerId::new(),
            attempt2,
            fence2,
            at(7_500)
        )),
        Err(Error::NotFound)
    ));
    let until = f
        .store
        .writer()
        .write(move |tx| dispatch::acknowledge(tx, w, attempt2, fence2, at(7_500)))
        .unwrap();
    assert_eq!(until, at(7_400 + dispatch::DEFAULT_LEASE_MS));
    assert_eq!(
        f.store
            .writer()
            .write(move |tx| dispatch::acknowledge(tx, w, attempt2, fence2, at(7_600)))
            .unwrap(),
        until
    );
    assert!(
        f.store
            .read(|c| dispatch::unacknowledged(c, at(1 << 40)))
            .unwrap()
            .is_empty()
    );
    let held = f.store.read(|c| dispatch::held_by(c, w)).unwrap();
    assert_eq!(held.len(), 1);
    assert!(held[0].acknowledged && held[0].attempt == attempt2);
}

#[test]
fn renewal_is_fenced_per_attempt_and_names_what_to_stop() {
    let f = fixture();
    let w = worker(
        &f,
        f.pool,
        Capacity {
            cpu_millis: 8_000,
            memory_bytes: 16 << 30,
            disk_bytes: 64 << 30,
        },
    );
    let (_, ids) = run(&f, TWO_JOBS, at(2_000));
    let a = place(&f, w, f.pool, at(2_100)).unwrap();
    let b = place(&f, w, f.pool, at(2_100)).unwrap();
    assert_eq!((a.job, b.job), (ids[0], ids[1]));
    let (aa, af, ba) = (a.attempt, a.fence, b.attempt);
    f.store
        .writer()
        .write(move |tx| dispatch::acknowledge(tx, w, aa, af, at(2_200)))
        .unwrap();
    let ghost = AttemptId::new();
    let dispatch::Renewed { until, stop, .. } = dispatch::renew(
        &f.store,
        w,
        &[aa, ba, ghost],
        &Default::default(),
        dispatch::DEFAULT_LEASE_MS,
        at(20_000),
    )
    .unwrap();
    assert_eq!(until, at(50_000));
    assert_eq!(stop, vec![ba, ghost]);
    let lease_of = |attempt| f.store.leases().until(w, attempt);
    assert_eq!(lease_of(aa), Some(at(50_000)));
    // Nobody has taken it: the offer has a time limit of its own.
    assert_eq!(lease_of(ba), None);
    let dispatch::Renewed { stop, .. } = dispatch::renew(
        &f.store,
        w,
        &[aa],
        &Default::default(),
        dispatch::DEFAULT_LEASE_MS,
        at(10_000),
    )
    .unwrap();
    assert!(stop.is_empty());
    assert_eq!(lease_of(aa), Some(at(50_000)));
    let dispatch::Renewed { stop, .. } = dispatch::renew(
        &f.store,
        WorkerId::new(),
        &[aa],
        &Default::default(),
        dispatch::DEFAULT_LEASE_MS,
        at(30_000),
    )
    .unwrap();
    assert_eq!(stop, vec![aa]);
    let many = vec![aa; dispatch::MAX_HELD_ATTEMPTS + 1];
    assert!(matches!(
        dispatch::renew(
            &f.store,
            w,
            &many,
            &Default::default(),
            dispatch::DEFAULT_LEASE_MS,
            at(30_000)
        ),
        Err(Error::InvalidInput("held attempts"))
    ));
}

#[test]
fn a_report_carries_the_job_context_and_writes_the_summary_once() {
    let f = fixture();
    let w = worker(
        &f,
        f.pool,
        Capacity {
            cpu_millis: 8_000,
            memory_bytes: 16 << 30,
            disk_bytes: 64 << 30,
        },
    );
    let (_, ids) = run(
        &f,
        "schema: 1
on: [push]
jobs:
  build:
    image: alpine:3
    steps: [{ id: s, run: 'true' }]
  test:
    image: alpine:3
    needs: [build]
    steps: [{ id: s, run: 'true' }]
",
        at(2_000),
    );
    let (build, test) = (ids[0], ids[1]);
    let offer = place(&f, w, f.pool, at(2_100)).unwrap();
    let (attempt, fence) = (offer.attempt, offer.fence);
    assert!(matches!(
        f.store.read(|c| dispatch::job_context(c, w, attempt)),
        Err(Error::NotFound)
    ));
    f.store
        .writer()
        .write(move |tx| dispatch::acknowledge(tx, w, attempt, fence, at(2_150)))
        .unwrap();
    assert!(matches!(
        f.store
            .read(|c| dispatch::job_context(c, WorkerId::new(), attempt)),
        Err(Error::NotFound)
    ));
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE jobs SET usual_ms = 170000 WHERE id = ?1",
                [build.as_bytes()],
            )?;
            Ok(())
        })
        .unwrap();
    let context = f
        .store
        .read(|c| dispatch::job_context(c, w, attempt))
        .unwrap();
    assert_eq!((context.job, context.job_name.as_str()), (build, "build"));
    assert_eq!(context.usual_ms, Some(170_000));
    assert_eq!(context.repo_name, "app");
    assert_eq!(context.sha, SHA);
    assert!(context.needs.is_empty() && !context.cancelled);
    let summary = vec![1u8, 2, 3];
    let stray = summary.clone();
    assert!(matches!(
        f.store.writer().write(move |tx| dispatch::report(
            tx,
            WorkerId::new(),
            attempt,
            fence,
            Event::Passed,
            Some(&stray),
            at(2_200),
            None,
        )),
        Err(Error::NotFound)
    ));
    let bytes = summary.clone();
    f.store
        .writer()
        .write(move |tx| {
            dispatch::acknowledge(tx, w, attempt, fence, at(2_200))?;
            dispatch::report(
                tx,
                w,
                attempt,
                fence,
                Event::StepsStarted,
                None,
                at(2_300),
                None,
            )?;
            dispatch::report(
                tx,
                w,
                attempt,
                fence,
                Event::FinalizationStarted,
                None,
                at(2_400),
                None,
            )?;
            dispatch::report(
                tx,
                w,
                attempt,
                fence,
                Event::Passed,
                Some(&bytes),
                at(2_500),
                None,
            )
        })
        .unwrap();
    assert_eq!(
        f.store
            .read(|c| dispatch::attempt_summary(c, f.tenant, attempt))
            .unwrap(),
        Some(summary)
    );
    assert_eq!(
        f.store
            .read(|c| dispatch::latest_attempt(c, f.tenant, build))
            .unwrap(),
        Some(attempt)
    );
    assert!(matches!(
        f.store.writer().write(move |tx| dispatch::report(
            tx,
            w,
            attempt,
            fence,
            Event::Passed,
            Some(&[9u8]),
            at(2_600),
            None,
        )),
        Err(Error::NotFound)
    ));
    let overwrite = f.store.writer().write(move |tx| {
        tx.execute("UPDATE attempts SET summary = X'00'", [])?;
        Ok(())
    });
    assert!(matches!(overwrite, Err(Error::Sqlite(_))));
    let next = place(&f, w, f.pool, at(2_700)).unwrap();
    assert_eq!(next.job, test);
    f.store
        .writer()
        .write(move |tx| dispatch::acknowledge(tx, w, next.attempt, next.fence, at(2_750)))
        .unwrap();
    let context = f
        .store
        .read(|c| dispatch::job_context(c, w, next.attempt))
        .unwrap();
    assert_eq!(context.needs, vec![("build".to_owned(), Outcome::Passed)]);
    assert_eq!(context.job_name, "test");
}

#[test]
fn declared_outputs_are_plain_text_in_the_run_record_and_reach_the_job_that_needs_them() {
    let f = fixture();
    let w = worker(
        &f,
        f.pool,
        Capacity {
            cpu_millis: 8_000,
            memory_bytes: 16 << 30,
            disk_bytes: 64 << 30,
        },
    );
    let (run, ids) = run(
        &f,
        "schema: 1
on: [push]
jobs:
  build:
    image: alpine:3
    steps: [{ id: version, run: 'true', outputs: [version] }]
    outputs: [version]
  test:
    image: alpine:3
    needs: [build]
    steps: [{ id: s, run: 'true' }]
",
        at(2_000),
    );
    let (build, test) = (ids[0], ids[1]);
    let offer = place(&f, w, f.pool, at(2_100)).unwrap();
    let (attempt, fence) = (offer.attempt, offer.fence);
    f.store
        .writer()
        .write(move |tx| dispatch::acknowledge(tx, w, attempt, fence, at(2_150)))
        .unwrap();
    let summary = AttemptSummary {
        steps: vec![StepRecord {
            index: 0,
            id: "version".into(),
            outcome: StepOutcome::Passed,
            allowed: false,
            duration_ns: Some(1),
        }],
        outputs: vec![("version".to_owned(), "1.4.0".to_owned())],
        ..AttemptSummary::default()
    }
    .encode()
    .unwrap();
    let bytes = summary.clone();
    f.store
        .writer()
        .write(move |tx| {
            dispatch::report(
                tx,
                w,
                attempt,
                fence,
                Event::StepsStarted,
                None,
                at(2_300),
                None,
            )?;
            dispatch::report(
                tx,
                w,
                attempt,
                fence,
                Event::FinalizationStarted,
                None,
                at(2_400),
                None,
            )?;
            dispatch::report(
                tx,
                w,
                attempt,
                fence,
                Event::Passed,
                Some(&bytes),
                at(2_500),
                None,
            )
        })
        .unwrap();

    // What the run's record holds is exactly what the step wrote, as plain text.
    let stored: Option<String> = f
        .store
        .read(move |c| {
            Ok(c.query_row(
                "SELECT outputs FROM jobs WHERE id = ?1",
                [build.as_bytes()],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(stored.as_deref(), Some("version=1.4.0\n"));
    let published = f
        .store
        .read(move |c| sentinel_store::outputs::of_job(c, f.tenant, build))
        .unwrap();
    assert_eq!(published, vec![("version".to_owned(), "1.4.0".to_owned())]);

    // The job that needs it reads it in its context, and nothing else does.
    let next = place(&f, w, f.pool, at(2_700)).unwrap();
    assert_eq!(next.job, test);
    f.store
        .writer()
        .write(move |tx| dispatch::acknowledge(tx, w, next.attempt, next.fence, at(2_750)))
        .unwrap();
    let context = f
        .store
        .read(|c| dispatch::job_context(c, w, next.attempt))
        .unwrap();
    assert_eq!(
        context.outputs,
        vec![("build".to_owned(), "version".to_owned(), "1.4.0".to_owned())],
        "an output is public within the tenant: the dependent job reads it as plain text"
    );
    assert_eq!(context.needs, vec![("build".to_owned(), Outcome::Passed)]);
    assert_eq!(
        f.store
            .read(move |c| dispatch::latest_attempt(c, f.tenant, build))
            .unwrap(),
        Some(attempt)
    );
    let _ = run;

    // A report from a fence the attempt no longer holds writes nothing.
    let late = AttemptSummary {
        outputs: vec![("version".to_owned(), "9.9.9".to_owned())],
        ..AttemptSummary::default()
    }
    .encode()
    .unwrap();
    assert!(matches!(
        f.store.writer().write(move |tx| dispatch::report(
            tx,
            WorkerId::new(),
            attempt,
            fence,
            Event::Passed,
            Some(&late),
            at(2_800),
            None,
        )),
        Err(Error::NotFound)
    ));
}

#[test]
fn job_context_derives_cache_trust_from_recorded_provenance() {
    let f = fixture();
    let w = worker(
        &f,
        f.pool,
        Capacity {
            cpu_millis: 8_000,
            memory_bytes: 16 << 30,
            disk_bytes: 64 << 30,
        },
    );
    let yaml = "schema: 1
on: [push]
jobs:
  only:
    image: alpine:3
    steps: [{ id: s, run: 'true' }]
";
    // Only a verified delivery earns protected cache trust; other triggers and missing provenance stay unprotected.
    for (trigger, trust) in [
        (Some("pull_request"), Trust::PullRequest),
        (Some("push"), Trust::Unprotected),
        (Some("manual"), Trust::Unprotected),
        (Some("merge_queue"), Trust::Unprotected),
        (None, Trust::Unprotected),
    ] {
        let (run_id, ids) = run(&f, yaml, at(2_000));
        if let Some(trigger) = trigger {
            let (tenant, repo) = (f.tenant, f.repo);
            f.store
                .writer()
                .write(move |tx| {
                    provenance::insert(
                        tx,
                        &Provenance {
                            tenant,
                            repo,
                            trigger: trigger.into(),
                            delivery: None,
                            provider: None,
                            ref_name: Some("refs/heads/main".into()),
                            old_sha: None,
                            new_sha: Some(SHA.into()),
                            head_sha: None,
                            base_sha: None,
                            merge_sha: None,
                            pipeline_sha: SHA.into(),
                            pipeline_path: Some(".sentinel.yml".into()),
                            pipeline_digest: [0; 16],
                            pr_number: (trigger == "pull_request").then_some(7),
                            group_ref: None,
                        },
                        run_id,
                        NOW,
                    )
                })
                .unwrap();
        }
        let offer = place(&f, w, f.pool, at(2_100)).unwrap();
        assert_eq!(offer.job, ids[0]);
        f.store
            .writer()
            .write(move |tx| dispatch::acknowledge(tx, w, offer.attempt, offer.fence, at(2_150)))
            .unwrap();
        let context = f
            .store
            .read(|c| dispatch::job_context(c, w, offer.attempt))
            .unwrap();
        assert_eq!(context.tenant, f.tenant);
        assert_eq!(context.trust, trust, "{trigger:?}");
        f.store
            .writer()
            .write(move |tx| {
                dispatch::acknowledge(tx, w, offer.attempt, offer.fence, at(2_200))?;
                for (ms, event) in [
                    (2_300, Event::PreparationStarted),
                    (2_400, Event::StepsStarted),
                    (2_500, Event::FinalizationStarted),
                    (2_600, Event::Passed),
                ] {
                    dispatch::report(tx, w, offer.attempt, offer.fence, event, None, at(ms), None)?;
                }
                Ok(())
            })
            .unwrap();
    }
}

#[test]
fn cancellation_is_desired_state_immediate_before_start_and_delivered_while_owned() {
    let f = fixture();
    let w = worker(
        &f,
        f.pool,
        Capacity {
            cpu_millis: 8_000,
            memory_bytes: 16 << 30,
            disk_bytes: 64 << 30,
        },
    );
    let (run_id, ids) = run(&f, TWO_JOBS, at(2_000));
    let (small, big) = (ids[0], ids[1]);
    let tenant = f.tenant;
    assert_eq!(
        f.store
            .writer()
            .write(move |tx| dispatch::cancel(tx, tenant, big, at(2_100)))
            .unwrap(),
        dispatch::Cancelled::Terminal
    );
    assert_eq!(state(&f, big), JobState::Terminal(Outcome::Canceled));
    assert_eq!(
        f.store
            .writer()
            .write(move |tx| dispatch::cancel(tx, tenant, big, at(2_150)))
            .unwrap(),
        dispatch::Cancelled::AlreadyTerminal
    );
    let offer = place(&f, w, f.pool, at(2_200)).unwrap();
    assert_eq!(offer.job, small);
    let (attempt, fence) = (offer.attempt, offer.fence);
    f.store
        .writer()
        .write(move |tx| dispatch::acknowledge(tx, w, attempt, fence, at(2_300)))
        .unwrap();
    assert!(
        f.store
            .read(|c| dispatch::cancel_requested(c, w, &[attempt]))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        f.store
            .writer()
            .write(move |tx| dispatch::cancel(tx, tenant, small, at(2_400)))
            .unwrap(),
        dispatch::Cancelled::Requested
    );
    assert_eq!(state(&f, small), JobState::Leased);
    assert_eq!(
        f.store
            .read(|c| dispatch::cancel_requested(c, w, &[attempt, AttemptId::new()]))
            .unwrap(),
        vec![attempt]
    );
    assert!(matches!(
        f.store
            .read(|c| dispatch::cancel_requested(c, WorkerId::new(), &[attempt]))
            .unwrap()
            .as_slice(),
        []
    ));
    f.store
        .writer()
        .write(move |tx| {
            dispatch::report(
                tx,
                w,
                attempt,
                fence,
                Event::Failed(FailureClass::Canceled),
                None,
                at(2_500),
                None,
            )
        })
        .unwrap();
    assert_eq!(state(&f, small), JobState::Terminal(Outcome::Canceled));
    assert_eq!(
        f.store
            .read(|c| dispatch::free_capacity(c, w))
            .unwrap()
            .cpu_millis,
        8_000
    );
    assert!(matches!(
        f.store.writer().write(move |tx| runs::rerun_job(
            tx,
            tenant,
            small,
            sentinel_core::UserId::new(),
            at(2_600)
        )),
        Err(Error::Transition(_))
    ));
    let (run2, ids2) = run(&f, TWO_JOBS, at(3_000));
    let placed = place(&f, w, f.pool, at(3_100)).unwrap();
    assert_eq!(placed.job, ids2[0]);
    assert_eq!(
        f.store
            .writer()
            .write(move |tx| dispatch::cancel_run(tx, tenant, run2, at(3_200)))
            .unwrap(),
        2
    );
    assert_eq!(state(&f, ids2[1]), JobState::Terminal(Outcome::Canceled));
    assert_eq!(state(&f, ids2[0]), JobState::Leased);
    assert_eq!(
        f.store
            .writer()
            .write(move |tx| dispatch::cancel_run(tx, tenant, run_id, at(3_300)))
            .unwrap(),
        0
    );
}

#[test]
fn expired_leases_and_overrun_attempts_are_infra_failures_that_are_never_replayed() {
    let f = fixture();
    let w = worker(
        &f,
        f.pool,
        Capacity {
            cpu_millis: 8_000,
            memory_bytes: 16 << 30,
            disk_bytes: 64 << 30,
        },
    );
    let (_, ids) = run(
        &f,
        "schema: 1
on: [push]
jobs:
  build:
    image: alpine:3
    timeout: 1m
    steps: [{ id: s, run: 'true' }]
  test:
    image: alpine:3
    needs: [build]
    steps: [{ id: s, run: 'true' }]
",
        at(2_000),
    );
    let (build, test) = (ids[0], ids[1]);
    let offer = place(&f, w, f.pool, at(2_100)).unwrap();
    let (attempt, fence) = (offer.attempt, offer.fence);
    f.store
        .writer()
        .write(move |tx| dispatch::acknowledge(tx, w, attempt, fence, at(2_200)))
        .unwrap();
    assert!(
        f.store
            .read(|c| dispatch::expired(
                c,
                f.store.leases(),
                at(2_100 + dispatch::DEFAULT_LEASE_MS)
            ))
            .unwrap()
            .is_empty()
    );
    dispatch::renew(
        &f.store,
        w,
        &[attempt],
        &Default::default(),
        dispatch::DEFAULT_LEASE_MS,
        at(20_000),
    )
    .unwrap();
    assert!(
        f.store
            .read(|c| dispatch::expired(
                c,
                f.store.leases(),
                at(2_101 + dispatch::DEFAULT_LEASE_MS)
            ))
            .unwrap()
            .is_empty()
    );
    let overrun = at(2_200 + 60_000 + dispatch::EXECUTION_GRACE_MS + 1);
    dispatch::renew(
        &f.store,
        w,
        &[attempt],
        &Default::default(),
        dispatch::DEFAULT_LEASE_MS,
        overrun,
    )
    .unwrap();
    assert_eq!(
        f.store
            .read(|c| dispatch::expired(c, f.store.leases(), overrun))
            .unwrap(),
        vec![attempt]
    );
    let next = f
        .store
        .writer()
        .write({
            let leases = Arc::clone(f.store.leases());
            move |tx| dispatch::expire(tx, &leases, attempt, overrun, None)
        })
        .unwrap();
    assert_eq!(next, JobState::Terminal(Outcome::InfraFailed));
    let row = f
        .store
        .read(|c| sentinel_store::jobs::get_job(c, f.tenant, build))
        .unwrap();
    assert_eq!(row.failure_class, Some(FailureClass::LeaseExpired));
    assert_eq!(
        f.store
            .read(|c| dispatch::free_capacity(c, w))
            .unwrap()
            .cpu_millis,
        8_000
    );
    assert_eq!(state(&f, test), JobState::Terminal(Outcome::Skipped));
    assert_eq!(place(&f, w, f.pool, overrun), None);
    assert!(matches!(
        f.store.writer().write(move |tx| dispatch::report(
            tx,
            w,
            attempt,
            fence,
            Event::Passed,
            None,
            overrun,
            None,
        )),
        Err(Error::NotFound)
    ));
    assert!(
        f.store
            .read(|c| dispatch::expired(c, f.store.leases(), overrun))
            .unwrap()
            .is_empty()
    );
    let dispatch::Renewed { stop, .. } = dispatch::renew(
        &f.store,
        w,
        &[attempt],
        &Default::default(),
        dispatch::DEFAULT_LEASE_MS,
        overrun,
    )
    .unwrap();
    assert_eq!(stop, vec![attempt]);

    let (_, ids) = run(&f, TWO_JOBS, at(100_000));
    let offer = place(&f, w, f.pool, at(100_100)).unwrap();
    let (a2, f2) = (offer.attempt, offer.fence);
    f.store
        .writer()
        .write(move |tx| dispatch::acknowledge(tx, w, a2, f2, at(100_200)))
        .unwrap();
    let lapsed = at(100_200 + dispatch::DEFAULT_LEASE_MS + 1);
    assert_eq!(
        f.store
            .read(|c| dispatch::expired(c, f.store.leases(), lapsed))
            .unwrap(),
        vec![a2]
    );
    f.store
        .writer()
        .write({
            let leases = Arc::clone(f.store.leases());
            move |tx| dispatch::expire(tx, &leases, a2, lapsed, None)
        })
        .unwrap();
    assert_eq!(state(&f, ids[0]), JobState::Terminal(Outcome::InfraFailed));
}

#[test]
fn a_controller_start_settles_what_the_last_one_left_and_abandonment_is_fenced() {
    let f = fixture();
    let w = worker(
        &f,
        f.pool,
        Capacity {
            cpu_millis: 8_000,
            memory_bytes: 16 << 30,
            disk_bytes: 64 << 30,
        },
    );
    let gone = worker(
        &f,
        f.pool,
        Capacity {
            cpu_millis: 8_000,
            memory_bytes: 16 << 30,
            disk_bytes: 64 << 30,
        },
    );
    let (first_run, ids) = run(
        &f,
        "schema: 1
on: [push]
jobs:
  a:
    image: alpine:3
    steps: [{ id: s, run: 'true' }]
  b:
    image: alpine:3
    steps: [{ id: s, run: 'true' }]
  c:
    image: alpine:3
    steps: [{ id: s, run: 'true' }]
  d:
    image: alpine:3
    steps: [{ id: s, run: 'true' }]
",
        at(2_000),
    );
    let a = place(&f, w, f.pool, at(2_100)).unwrap();
    let _b = place(&f, w, f.pool, at(2_100)).unwrap();
    let c = place(&f, gone, f.pool, at(2_100)).unwrap();
    let d = place(&f, w, f.pool, at(2_100)).unwrap();
    let (aa, af, ca, cf, da, df) = (a.attempt, a.fence, c.attempt, c.fence, d.attempt, d.fence);
    f.store
        .writer()
        .write(move |tx| {
            dispatch::acknowledge(tx, w, aa, af, at(2_200))?;
            dispatch::acknowledge(tx, gone, ca, cf, at(2_200))?;
            dispatch::acknowledge(tx, w, da, df, at(2_200))?;
            workers::revoke(tx, Authority::HostLocal, gone, at(2_300))
        })
        .unwrap();
    dispatch::renew(
        &f.store,
        w,
        &[da],
        &Default::default(),
        dispatch::DEFAULT_LEASE_MS,
        at(32_000),
    )
    .unwrap();
    let restart = at(2_200 + dispatch::DEFAULT_LEASE_MS + 1);
    let settled = f
        .store
        .writer()
        .write({
            let leases = Arc::clone(f.store.leases());
            move |tx| dispatch::reconcile_startup(tx, &leases, restart, None)
        })
        .unwrap();
    assert_eq!(
        settled,
        dispatch::Reconciled {
            expired: 2,
            lapsed: 1,
            orphaned: 0,
            ..dispatch::Reconciled::default()
        }
    );
    assert_eq!(state(&f, ids[0]), JobState::Terminal(Outcome::InfraFailed));
    assert_eq!(state(&f, ids[1]), JobState::Queued);
    assert_eq!(state(&f, ids[2]), JobState::Terminal(Outcome::InfraFailed));
    assert_eq!(state(&f, ids[3]), JobState::Leased);
    assert_eq!(
        f.store
            .read(|c| sentinel_store::jobs::get_job(c, f.tenant, ids[2]))
            .unwrap()
            .failure_class,
        Some(FailureClass::LeaseExpired)
    );

    let tenant = f.tenant;
    f.store
        .writer()
        .write(move |tx| dispatch::cancel_run(tx, tenant, first_run, at(49_000)))
        .unwrap();
    let (_, ids2) = run(&f, TWO_JOBS, at(50_000));
    let gone2 = worker(
        &f,
        f.pool,
        Capacity {
            cpu_millis: 8_000,
            memory_bytes: 16 << 30,
            disk_bytes: 64 << 30,
        },
    );
    let o1 = place(&f, gone2, f.pool, at(50_100)).unwrap();
    let o2 = place(&f, w, f.pool, at(50_100)).unwrap();
    let (o1a, o1f) = (o1.attempt, o1.fence);
    f.store
        .writer()
        .write(move |tx| {
            dispatch::acknowledge(tx, gone2, o1a, o1f, at(50_200))?;
            workers::revoke(tx, Authority::HostLocal, gone2, at(50_300))
        })
        .unwrap();
    let settled = f
        .store
        .writer()
        .write({
            let leases = Arc::clone(f.store.leases());
            move |tx| {
                dispatch::reconcile_startup(tx, &leases, at(50_100 + dispatch::OFFER_ACK_MS), None)
            }
        })
        .unwrap();
    assert_eq!(
        settled,
        dispatch::Reconciled {
            expired: 0,
            lapsed: 1,
            orphaned: 1,
            ..dispatch::Reconciled::default()
        }
    );
    assert_eq!(state(&f, ids2[0]), JobState::Terminal(Outcome::InfraFailed));
    assert_eq!(
        f.store
            .read(|c| sentinel_store::jobs::get_job(c, f.tenant, ids2[0]))
            .unwrap()
            .failure_class,
        Some(FailureClass::Reconciled)
    );
    assert_eq!(state(&f, ids2[1]), JobState::Queued);
    let _ = o2;

    assert!(matches!(
        f.store
            .writer()
            .write(move |tx| { dispatch::abandon(tx, w, da, Fence(df.0 + 1), at(60_000), None) }),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        f.store.writer().write(move |tx| dispatch::abandon(
            tx,
            WorkerId::new(),
            da,
            df,
            at(60_000),
            None,
        )),
        Err(Error::NotFound)
    ));
    assert_eq!(
        f.store
            .writer()
            .write(move |tx| dispatch::abandon(tx, w, da, df, at(60_000), None))
            .unwrap(),
        JobState::Terminal(Outcome::InfraFailed)
    );
    assert_eq!(
        f.store
            .read(|c| sentinel_store::jobs::get_job(c, f.tenant, ids[3]))
            .unwrap()
            .failure_class,
        Some(FailureClass::Reconciled)
    );
    let again = place(&f, w, f.pool, at(60_100)).unwrap();
    let (ga, gf) = (again.attempt, again.fence);
    assert_eq!(
        f.store
            .writer()
            .write(move |tx| dispatch::abandon(tx, w, ga, gf, at(60_200), None))
            .unwrap(),
        JobState::Queued
    );
    assert!(matches!(
        f.store.writer().write(move |tx| dispatch::report(
            tx,
            w,
            da,
            df,
            Event::Passed,
            None,
            at(60_300),
            None,
        )),
        Err(Error::NotFound)
    ));
}

#[test]
fn queued_jobs_time_out_and_their_dependents_are_skipped() {
    let f = fixture();
    let (_, ids) = run(
        &f,
        "schema: 1
on: [push]
jobs:
  build:
    image: alpine:3
    steps: [{ id: s, run: 'true' }]
  test:
    image: alpine:3
    needs: [build]
    steps: [{ id: s, run: 'true' }]
",
        at(2_000),
    );
    let (build, test) = (ids[0], ids[1]);
    let early = at(2_000 + dispatch::QUEUE_TIMEOUT_MS - 1);
    assert_eq!(
        f.store
            .writer()
            .write(move |tx| dispatch::sweep_queue_timeouts(tx, early))
            .unwrap()
            .done,
        0
    );
    let late = at(2_000 + dispatch::QUEUE_TIMEOUT_MS);
    assert_eq!(
        f.store
            .writer()
            .write(move |tx| dispatch::sweep_queue_timeouts(tx, late))
            .unwrap()
            .done,
        1
    );
    assert_eq!(state(&f, build), JobState::Terminal(Outcome::TimedOut));
    assert_eq!(
        f.store
            .read(|c| sentinel_store::jobs::get_job(c, f.tenant, build))
            .unwrap()
            .failure_class,
        Some(FailureClass::QueueTimeout)
    );
    assert_eq!(state(&f, test), JobState::Terminal(Outcome::Skipped));
    assert_eq!(
        f.store
            .writer()
            .write(move |tx| dispatch::sweep_queue_timeouts(tx, late))
            .unwrap()
            .done,
        0
    );
}

#[test]
fn condition_wait_is_policy_while_unfinished_needs_remain_a_dependency() {
    let f = fixture();
    let (_, ids) = run(
        &f,
        "schema: 1
on: [push]
jobs:
  base:
    image: alpine:3
    steps: [{ id: s, run: 'true' }]
  condition:
    if: ${{ true }}
    image: alpine:3
    steps: [{ id: s, run: 'true' }]
  dependent:
    needs: [base]
    if: ${{ true }}
    image: alpine:3
    steps: [{ id: s, run: 'true' }]
",
        at(2_000),
    );
    let (_, condition, dependent) = (ids[0], ids[1], ids[2]);
    assert_eq!(state(&f, condition), JobState::Blocked);
    assert_eq!(state(&f, dependent), JobState::Blocked);
    assert_eq!(
        f.store
            .read(|c| dispatch::wait_reason(c, f.tenant, condition, &[]))
            .unwrap(),
        WaitReason::Policy("condition")
    );
    assert_eq!(
        f.store
            .read(|c| dispatch::wait_reason(c, f.tenant, dependent, &[]))
            .unwrap(),
        WaitReason::Dependency
    );
}

#[test]
fn finishing_releases_capacity_and_decides_dependents_in_the_same_transaction() {
    let f = fixture();
    let w = worker(
        &f,
        f.pool,
        Capacity {
            cpu_millis: 8_000,
            memory_bytes: 16 << 30,
            disk_bytes: 64 << 30,
        },
    );
    let (_, ids) = run(
        &f,
        "schema: 1
on: [push]
jobs:
  build:
    image: alpine:3
    steps: [{ id: s, run: 'true' }]
  test:
    image: alpine:3
    needs: [build]
    steps: [{ id: s, run: 'true' }]
  deploy:
    image: alpine:3
    needs: [test]
    steps: [{ id: s, run: 'true' }]
",
        at(2_000),
    );
    let (build, test, deploy) = (ids[0], ids[1], ids[2]);
    assert_eq!(state(&f, test), JobState::Blocked);
    assert_eq!(
        f.store
            .read(|c| dispatch::wait_reason(c, f.tenant, test, &[w]))
            .unwrap(),
        WaitReason::Dependency
    );
    let offer = place(&f, w, f.pool, at(2_100)).unwrap();
    assert_eq!(offer.job, build);
    assert_eq!(place(&f, w, f.pool, at(2_100)), None);
    let (attempt, fence) = (offer.attempt, offer.fence);
    let worker_actor = Actor::Worker(fence);
    f.store
        .writer()
        .write(move |tx| {
            dispatch::acknowledge(tx, w, attempt, fence, at(2_200))?;
            dispatch::finish(
                tx,
                attempt,
                worker_actor,
                Event::StepsStarted,
                at(2_300),
                None,
            )?;
            dispatch::finish(
                tx,
                attempt,
                worker_actor,
                Event::FinalizationStarted,
                at(2_400),
                None,
            )
        })
        .unwrap();
    assert_eq!(
        f.store
            .read(|c| dispatch::free_capacity(c, w))
            .unwrap()
            .cpu_millis,
        6_000
    );
    assert!(matches!(
        f.store.writer().write(move |tx| dispatch::finish(
            tx,
            attempt,
            Actor::Worker(Fence(0)),
            Event::Passed,
            at(2_500),
            None,
        )),
        Err(Error::Transition(_))
    ));
    let next = f
        .store
        .writer()
        .write(move |tx| {
            dispatch::finish(tx, attempt, worker_actor, Event::Passed, at(2_500), None)
        })
        .unwrap();
    assert_eq!(next, JobState::Terminal(Outcome::Passed));
    assert_eq!(
        f.store
            .read(|c| dispatch::free_capacity(c, w))
            .unwrap()
            .cpu_millis,
        8_000
    );
    assert_eq!(state(&f, test), JobState::Queued);
    assert_eq!(state(&f, deploy), JobState::Blocked);
    assert!(matches!(
        f.store.writer().write(move |tx| dispatch::finish(
            tx,
            attempt,
            worker_actor,
            Event::Passed,
            at(2_600),
            None,
        )),
        Err(Error::NotFound)
    ));

    let offer = place(&f, w, f.pool, at(2_700)).unwrap();
    assert_eq!(offer.job, test);
    let (attempt, fence) = (offer.attempt, offer.fence);
    f.store
        .writer()
        .write(move |tx| {
            dispatch::acknowledge(tx, w, attempt, fence, at(2_800))?;
            dispatch::finish(
                tx,
                attempt,
                Actor::Worker(fence),
                Event::Failed(FailureClass::CommandFailed),
                at(2_900),
                None,
            )
        })
        .unwrap();
    assert_eq!(state(&f, test), JobState::Terminal(Outcome::Failed));
    assert_eq!(state(&f, deploy), JobState::Terminal(Outcome::Skipped));
    assert_eq!(place(&f, w, f.pool, at(3_000)), None);
}

// A lapsed attempt keeps its own verdict: a later outcome of the requeued job is never attributed to it.
#[test]
fn a_lapsed_attempt_never_inherits_the_queued_jobs_later_verdict() {
    let f = fixture();
    let tenant = f.tenant;
    let w = worker(
        &f,
        f.pool,
        Capacity {
            cpu_millis: 8_000,
            memory_bytes: 16 << 30,
            disk_bytes: 64 << 30,
        },
    );
    let (_, ids) = run(&f, TWO_JOBS, at(2_000));
    let status = |attempt| {
        f.store
            .read(|c| sentinel_store::status::attempt_job_status(c, tenant, attempt))
            .unwrap()
    };
    let leased_ms = |job: JobId| -> Option<i64> {
        f.store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT leased_ms FROM jobs WHERE id = ?1",
                    [job.as_bytes()],
                    |r| r.get(0),
                )?)
            })
            .unwrap()
    };

    let offer = place(&f, w, f.pool, at(2_100)).unwrap();
    assert!(status(offer.attempt).current);
    let (attempt, job) = (offer.attempt, offer.job);
    f.store
        .writer()
        .write(move |tx| dispatch::lapse(tx, attempt, at(7_200)))
        .unwrap();
    assert_eq!(leased_ms(job), None);
    assert!(!status(attempt).current);
    f.store
        .writer()
        .write(move |tx| dispatch::cancel(tx, tenant, job, at(7_300)))
        .unwrap();
    assert_eq!(state(&f, job), JobState::Terminal(Outcome::Canceled));
    let lapsed = status(attempt);
    assert!(!lapsed.current);
    assert_eq!((lapsed.state, lapsed.failure_class), (None, None));

    let offer = place(&f, w, f.pool, at(7_400)).unwrap();
    let (attempt, job) = (offer.attempt, offer.job);
    assert!(ids.contains(&job));
    f.store
        .writer()
        .write(move |tx| dispatch::lapse(tx, attempt, at(7_500)))
        .unwrap();
    let swept = f
        .store
        .writer()
        .write(|tx| dispatch::sweep_queue_timeouts(tx, at(2_000 + dispatch::QUEUE_TIMEOUT_MS)))
        .unwrap();
    assert_eq!(swept.done, 1);
    assert_eq!(state(&f, job), JobState::Terminal(Outcome::TimedOut));
    let lapsed = status(attempt);
    assert!(!lapsed.current);
    assert_eq!((lapsed.state, lapsed.failure_class), (None, None));

    let (_, ids) = run(&f, TWO_JOBS, at(8_000));
    let offer = place(&f, w, f.pool, at(8_100)).unwrap();
    let (attempt, job) = (offer.attempt, offer.job);
    assert!(ids.contains(&job));
    f.store
        .writer()
        .write(move |tx| dispatch::cancel(tx, tenant, job, at(8_200)))
        .unwrap();
    f.store
        .writer()
        .write(move |tx| dispatch::lapse(tx, attempt, at(8_300)))
        .unwrap();
    assert_eq!(state(&f, job), JobState::Terminal(Outcome::Canceled));
    assert!(!status(attempt).current);

    let other = ids.iter().copied().find(|id| *id != job).unwrap();
    let offer = place(&f, w, f.pool, at(8_400)).unwrap();
    assert_eq!(offer.job, other);
    assert!(leased_ms(other).is_some());
    let live = status(offer.attempt);
    assert!(live.current);
    assert_eq!(live.state, Some(JobState::Leased));
}

#[test]
fn a_finished_attempt_is_queued_for_the_test_outcome_pass_and_running_one_is_not() {
    let f = fixture();
    let w = worker(
        &f,
        f.pool,
        Capacity {
            cpu_millis: 8_000,
            memory_bytes: 16 << 30,
            disk_bytes: 64 << 30,
        },
    );
    let (run, ids) = run(
        &f,
        "schema: 1
on: [push]
jobs:
  build:
    image: alpine:3
    steps: [{ id: s, run: 'true' }]
",
        at(3_000),
    );
    let offer = place(&f, w, f.pool, at(3_100)).unwrap();
    let (attempt, fence) = (offer.attempt, offer.fence);
    f.store
        .writer()
        .write(move |tx| dispatch::acknowledge(tx, w, attempt, fence, at(3_150)))
        .unwrap();
    let summary = vec![1u8, 2, 3];
    let bytes = summary.clone();
    f.store
        .writer()
        .write(move |tx| {
            dispatch::report(
                tx,
                w,
                attempt,
                fence,
                Event::StepsStarted,
                None,
                at(3_200),
                None,
            )?;
            dispatch::report(
                tx,
                w,
                attempt,
                fence,
                Event::FinalizationStarted,
                None,
                at(3_300),
                None,
            )
        })
        .unwrap();
    assert!(
        f.store
            .read(|c| sentinel_store::outcomes::queued(c, 0, 8))
            .unwrap()
            .is_empty(),
        "an attempt still running has no outcome rows to read"
    );
    f.store
        .writer()
        .write(move |tx| {
            dispatch::report(
                tx,
                w,
                attempt,
                fence,
                Event::Passed,
                Some(&bytes),
                at(3_400),
                None,
            )
        })
        .unwrap();
    let queued = f
        .store
        .read(|c| sentinel_store::outcomes::queued(c, 0, 8))
        .unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].0.attempt, attempt);
    assert_eq!((queued[0].0.run, queued[0].0.job), (run, ids[0]));
}

#[test]
fn a_job_that_never_passed_says_how_long_it_took_lately() {
    let f = fixture();
    let capacity = Capacity {
        cpu_millis: 8_000,
        memory_bytes: 16 << 30,
        disk_bytes: 64 << 30,
    };
    let w = worker(&f, f.pool, capacity);
    let yaml = |name: &str| {
        format!(
            "schema: 1\non: [push]\njobs:\n  {name}: {{ image: 'alpine:3', steps: [{{ id: s, run: 'false' }}] }}\n"
        )
    };
    let took = |name: &str, now: i64| {
        run(&f, &yaml(name), at(now));
        let offer = hold(&f, w, at(now));
        let (attempt, fence) = (offer.attempt, offer.fence);
        let known = f
            .store
            .read(|c| dispatch::job_context(c, w, attempt))
            .unwrap()
            .usual_ms;
        f.store
            .writer()
            .write(move |tx| {
                let failed = Event::Failed(sentinel_core::FailureClass::CommandFailed);
                for (event, ms) in [
                    (Event::StepsStarted, 10),
                    (Event::FinalizationStarted, 159_000),
                    (failed, 160_000),
                ] {
                    dispatch::report(tx, w, attempt, fence, event, None, at(now + ms), None)?;
                }
                Ok(())
            })
            .unwrap();
        known
    };
    assert_eq!(took("audit", 10_000), None);
    assert_eq!(took("audit", 1_000_000), Some(160_000));
    assert_eq!(took("other", 2_000_000), None);
}

#[test]
fn a_forced_run_carries_its_fresh_request_into_every_job_context() {
    let f = fixture();
    let w = worker(
        &f,
        f.pool,
        Capacity {
            cpu_millis: 8_000,
            memory_bytes: 16 << 30,
            disk_bytes: 64 << 30,
        },
    );
    let yaml = "schema: 1
on: [push]
jobs:
  build:
    image: alpine:3
    steps: [{ id: s, run: 'true' }]
";
    let (run_id, _) = run(&f, yaml, at(4_000));
    // The default is that no task of the run is forced: every declared reuse may serve its result.
    let offer = place(&f, w, f.pool, at(4_100)).unwrap();
    let (attempt, fence) = (offer.attempt, offer.fence);
    f.store
        .writer()
        .write(move |tx| dispatch::acknowledge(tx, w, attempt, fence, at(4_150)))
        .unwrap();
    assert!(
        !f.store
            .read(|c| dispatch::job_context(c, w, attempt))
            .unwrap()
            .reuse_fresh
    );
    let (tenant, run_id2) = (f.tenant, run_id);
    f.store
        .writer()
        .write(move |tx| sentinel_store::runs::force_fresh(tx, tenant, run_id2))
        .unwrap();
    assert!(
        f.store
            .read(|c| dispatch::job_context(c, w, attempt))
            .unwrap()
            .reuse_fresh,
        "the flag is durable and reaches the job that is about to run"
    );
    f.store
        .writer()
        .write(move |tx| {
            dispatch::report(
                tx,
                w,
                attempt,
                fence,
                Event::StepsStarted,
                None,
                at(4_200),
                None,
            )?;
            dispatch::report(
                tx,
                w,
                attempt,
                fence,
                Event::FinalizationStarted,
                None,
                at(4_300),
                None,
            )?;
            dispatch::report(
                tx,
                w,
                attempt,
                fence,
                Event::Passed,
                Some(&[]),
                at(4_400),
                None,
            )
        })
        .unwrap();
    // A rerun exists to execute again, so it forces a fresh run of its own without anyone asking.
    let (tenant, job) = (f.tenant, offer.job);
    f.store
        .writer()
        .write(move |tx| {
            sentinel_store::runs::rerun_job(
                tx,
                tenant,
                job,
                sentinel_core::UserId::new(),
                at(4_500),
            )
        })
        .map(|_| ())
        .unwrap();
    let next = place(&f, w, f.pool, at(4_600)).unwrap();
    let (attempt, fence) = (next.attempt, next.fence);
    f.store
        .writer()
        .write(move |tx| dispatch::acknowledge(tx, w, attempt, fence, at(4_650)))
        .unwrap();
    assert!(
        f.store
            .read(|c| dispatch::job_context(c, w, attempt))
            .unwrap()
            .reuse_fresh,
        "a rerun never serves a result sealed by an earlier attempt"
    );
}

const ONE_JOB: &str = "schema: 1
on: [push]
jobs:
  build:
    image: alpine:3
    steps: [{ id: s, run: 'true' }]
";

const NEEDS: &str = "schema: 1
on: [push]
jobs:
  build:
    image: alpine:3
    steps: [{ id: s, run: 'true' }]
  test:
    image: alpine:3
    needs: [build]
    steps: [{ id: s, run: 'true' }]
";

/// Damages the stored specification of `run`, which every decision about the run's end reads.
fn damage(f: &Fixture, run: RunId) {
    f.store
        .writer()
        .write(move |tx| {
            tx.execute_batch("DROP TRIGGER IF EXISTS run_spec_immutable")?;
            tx.execute(
                "UPDATE run_specs SET spec = x'ff' WHERE run_id = ?1",
                [run.as_bytes()],
            )?;
            Ok(())
        })
        .unwrap();
}

const ROOMY: Capacity = Capacity {
    cpu_millis: 8_000,
    memory_bytes: 16 << 30,
    disk_bytes: 64 << 30,
};

/// Places the only waiting job and acknowledges it at once.
fn hold(f: &Fixture, w: WorkerId, now: UnixMillis) -> dispatch::Offer {
    let offer = place(f, w, f.pool, now).unwrap();
    let (attempt, fence) = (offer.attempt, offer.fence);
    f.store
        .writer()
        .write(move |tx| dispatch::acknowledge(tx, w, attempt, fence, now))
        .unwrap();
    offer
}

#[test]
fn a_damaged_run_neither_stops_the_controller_starting_nor_holds_the_others() {
    let f = fixture();
    let w = worker(&f, f.pool, ROOMY);
    let (bad_run, bad) = run(&f, ONE_JOB, at(2_000));
    hold(&f, w, at(2_100));
    let (_, good) = run(&f, ONE_JOB, at(2_200));
    hold(&f, w, at(2_300));
    let (_, offered) = run(&f, ONE_JOB, at(2_400));
    place(&f, w, f.pool, at(2_500)).unwrap();
    damage(&f, bad_run);

    let restart = at(2_300 + dispatch::DEFAULT_LEASE_MS + 1);
    let settled = f
        .store
        .writer()
        .write({
            let leases = Arc::clone(f.store.leases());
            move |tx| dispatch::reconcile_startup(tx, &leases, restart, None)
        })
        .expect("one unreadable run does not fail the start");
    assert_eq!(
        settled,
        dispatch::Reconciled {
            expired: 1,
            lapsed: 1,
            orphaned: 0,
            failed: 1,
            error: Some("corrupt"),
        }
    );
    assert_eq!(state(&f, good[0]), JobState::Terminal(Outcome::InfraFailed));
    assert_eq!(state(&f, offered[0]), JobState::Queued);
    assert_eq!(
        state(&f, bad[0]),
        JobState::Leased,
        "the attempt that could not be settled is left as it was"
    );
}

#[test]
fn a_damaged_run_does_not_hold_the_queue_timeout_of_the_others() {
    let f = fixture();
    let (bad_run, bad) = run(&f, NEEDS, at(2_000));
    let (_, good) = run(&f, NEEDS, at(2_001));
    damage(&f, bad_run);
    let late = at(2_001 + dispatch::QUEUE_TIMEOUT_MS);
    let swept = f
        .store
        .writer()
        .write(move |tx| dispatch::sweep_queue_timeouts(tx, late))
        .unwrap();
    assert_eq!((swept.done, swept.failed), (1, 1));
    assert_eq!(swept.error.map(|e| e.kind()), Some("corrupt"));
    assert_eq!(state(&f, good[0]), JobState::Terminal(Outcome::TimedOut));
    assert_eq!(state(&f, good[1]), JobState::Terminal(Outcome::Skipped));
    assert_eq!(
        state(&f, bad[0]),
        JobState::Queued,
        "a job whose dependents cannot be decided is not half ended"
    );
}

#[test]
fn a_damaged_run_does_not_hold_the_other_attempts_of_a_revoked_worker() {
    let f = fixture();
    let w = worker(&f, f.pool, ROOMY);
    let (bad_run, bad) = run(&f, ONE_JOB, at(2_000));
    hold(&f, w, at(2_100));
    let (_, good) = run(&f, ONE_JOB, at(2_200));
    hold(&f, w, at(2_300));
    damage(&f, bad_run);
    let swept = f
        .store
        .writer()
        .write(move |tx| {
            workers::revoke(tx, Authority::HostLocal, w, at(2_400))?;
            dispatch::reconcile_revoked(tx, at(2_500), None)
        })
        .unwrap();
    assert_eq!((swept.done, swept.failed), (1, 1));
    assert_eq!(state(&f, good[0]), JobState::Terminal(Outcome::InfraFailed));
    assert_eq!(state(&f, bad[0]), JobState::Leased);
}

#[test]
fn a_rerun_that_writes_no_output_does_not_serve_the_earlier_attempts() {
    let f = fixture();
    let w = worker(&f, f.pool, ROOMY);
    let (_, ids) = run(
        &f,
        "schema: 1
on: [push]
jobs:
  build:
    image: alpine:3
    steps: [{ id: version, run: 'true', outputs: [version] }]
    outputs: [version]
  deploy:
    image: alpine:3
    needs: [build]
    steps: [{ id: s, run: 'true' }]
",
        at(2_000),
    );
    let (tenant, build) = (f.tenant, ids[0]);
    let pass = |now: i64, outputs: Vec<(String, String)>| {
        let offer = hold(&f, w, at(now));
        assert_eq!(offer.job, build);
        let (attempt, fence) = (offer.attempt, offer.fence);
        let summary = AttemptSummary {
            outputs,
            ..AttemptSummary::default()
        }
        .encode()
        .unwrap();
        f.store
            .writer()
            .write(move |tx| {
                for event in [Event::StepsStarted, Event::FinalizationStarted] {
                    dispatch::report(tx, w, attempt, fence, event, None, at(now + 1), None)?;
                }
                dispatch::report(
                    tx,
                    w,
                    attempt,
                    fence,
                    Event::Passed,
                    Some(&summary),
                    at(now + 2),
                    None,
                )
            })
            .unwrap();
    };
    let published = || {
        f.store
            .read(|c| sentinel_store::outputs::of_job(c, tenant, build))
            .unwrap()
    };
    let wrote = vec![("version".to_owned(), "1.4.0".to_owned())];
    pass(2_100, wrote.clone());
    assert_eq!(published(), wrote);

    f.store
        .writer()
        .write(move |tx| {
            runs::rerun_job(tx, tenant, build, sentinel_core::UserId::new(), at(3_000))
        })
        .unwrap();
    assert!(
        published().is_empty(),
        "a job that is to run again has published nothing yet"
    );
    // The dependent became ready behind the first pass and would be placed first: it waits for the rerun here.
    let deploy = ids[1];
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE jobs SET created_seq = 99, queued_ms = 9000 WHERE id = ?1",
                [deploy.as_bytes()],
            )?;
            Ok(())
        })
        .unwrap();
    pass(3_100, Vec::new());
    assert!(published().is_empty(), "the second attempt wrote no output");
    let context = {
        let offer = hold(&f, w, at(9_100));
        assert_eq!(offer.job, deploy);
        f.store
            .read(|c| dispatch::job_context(c, w, offer.attempt))
            .unwrap()
    };
    assert_eq!(context.needs, vec![("build".to_owned(), Outcome::Passed)]);
    assert!(context.outputs.is_empty(), "{:?}", context.outputs);
}

/// `deploy` takes `dist` from `build`, which may do without publishing it.
struct Handoff<'a> {
    f: &'a Fixture,
    worker: WorkerId,
    run: RunId,
    build: JobId,
    deploy: JobId,
}

impl<'a> Handoff<'a> {
    fn start(f: &'a Fixture, worker: WorkerId) -> Self {
        let (run, ids) = run(
            f,
            "schema: 1
on: [push]
jobs:
  build:
    image: alpine:3
    steps: [{ id: s, run: 'true' }]
    artifacts: [{ name: dist, paths: [out/**], retain: 1d }]
  deploy:
    image: alpine:3
    needs: [build]
    handoff: [{ from: build, artifact: dist, into: dist }]
    steps: [{ id: s, run: 'true' }]
",
            at(2_000),
        );
        Handoff {
            f,
            worker,
            run,
            build: ids[0],
            deploy: ids[1],
        }
    }

    /// `build` passes, having published `version` of the artifact or none.
    fn pass(&self, now: i64, artifact: State, version: u64) {
        let offer = hold(self.f, self.worker, at(now));
        assert_eq!(offer.job, self.build);
        let (attempt, fence) = (offer.attempt, offer.fence);
        let (tenant, run, build, w) = (self.f.tenant, self.run, self.build, self.worker);
        self.f
            .store
            .writer()
            .write(move |tx| {
                for event in [Event::StepsStarted, Event::FinalizationStarted] {
                    dispatch::report(tx, w, attempt, fence, event, None, at(now + 1), None)?;
                }
                let version = (artifact == State::Captured).then_some(version);
                let (keep, now) = (at(1 << 40), at(now + 2));
                artifacts::record(
                    tx, tenant, run, build, attempt, "dist", artifact, version, 1, 1, keep, now,
                )?;
                dispatch::report(tx, w, attempt, fence, Event::Passed, None, now, None)
            })
            .unwrap();
    }

    fn rerun(&self, now: i64) {
        let (tenant, build, deploy) = (self.f.tenant, self.build, self.deploy);
        self.f
            .store
            .writer()
            .write(move |tx| {
                runs::rerun_job(tx, tenant, build, sentinel_core::UserId::new(), at(now))?;
                // Ready behind the first pass, the dependent would be placed before the rerun.
                tx.execute(
                    "UPDATE jobs SET created_seq = 99, queued_ms = ?2 WHERE id = ?1",
                    rusqlite::params![deploy.as_bytes(), now + 500],
                )?;
                Ok(())
            })
            .unwrap();
    }

    /// The version `deploy` is given.
    fn handed(&self, now: i64) -> Result<u64, Error> {
        let offer = hold(self.f, self.worker, at(now));
        assert_eq!(offer.job, self.deploy);
        self.f.store.read(|c| {
            dispatch::handoff_source(c, self.worker, offer.attempt, "build", "dist", at(now))
                .map(|source| source.version)
        })
    }
}

#[test]
fn a_rerun_that_publishes_no_artifact_does_not_hand_off_the_earlier_attempts() {
    let f = fixture();
    let w = worker(&f, f.pool, ROOMY);
    let handoff = Handoff::start(&f, w);
    handoff.pass(2_100, State::Captured, 1);
    handoff.rerun(3_000);
    handoff.pass(3_100, State::Absent, 0);
    assert!(
        matches!(handoff.handed(3_600), Err(Error::NotFound)),
        "the attempt that passed published nothing"
    );
}

#[test]
fn a_rerun_hands_off_what_it_published_itself() {
    let f = fixture();
    let w = worker(&f, f.pool, ROOMY);
    let handoff = Handoff::start(&f, w);
    handoff.pass(2_100, State::Captured, 1);
    handoff.rerun(3_000);
    handoff.pass(3_100, State::Captured, 2);
    assert_eq!(handoff.handed(3_600).unwrap(), 2);
}

#[test]
fn waiting_jobs_are_counted_by_what_they_wait_for() {
    let f = fixture();
    let waiting = || f.store.read(sentinel_store::status::waiting).unwrap();
    assert_eq!(
        waiting(),
        sentinel_store::status::Waiting {
            queued: 0,
            blocked: 0,
            oldest_queued_ms: None,
        }
    );
    run(&f, NEEDS, at(2_000));
    run(&f, NEEDS, at(3_000));
    run(&f, ONE_JOB, at(4_000));
    let seen = waiting();
    assert_eq!((seen.queued, seen.blocked), (3, 2));
    assert_eq!(seen.oldest_queued_ms, Some(at(2_000).0));
    // A held job waits for nothing.
    let w = worker(&f, f.pool, ROOMY);
    place(&f, w, f.pool, at(5_000)).unwrap();
    let seen = waiting();
    assert_eq!((seen.queued, seen.blocked), (2, 2));
    assert_eq!(seen.oldest_queued_ms, Some(at(3_000).0));
}

/// A machine with room for one of the two jobs a chain needs, the first of which has its verdict and is still being
/// put away.
struct Settling {
    f: Fixture,
    worker: WorkerId,
    jobs: Vec<JobId>,
    offer: dispatch::Offer,
}

const SUMMARY_STEPS: u64 = 42;

fn settling() -> Settling {
    let f = fixture();
    let room = Capacity {
        cpu_millis: 1_000,
        memory_bytes: 1 << 30,
        disk_bytes: 64 << 30,
    };
    let w = worker(&f, f.pool, room);
    let yaml = "schema: 1\non: {push: {}}\njobs:\n  first:\n    image: a@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    resources: {cpu: 1, memory: 1GiB}\n    steps: [{id: a, run: ./a}]\n  second:\n    needs: [first]\n    image: a@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    resources: {cpu: 1, memory: 1GiB}\n    steps: [{id: b, run: ./b}]\n";
    let (_, jobs) = run(&f, yaml, at(1_100));
    let offer = hold(&f, w, at(1_200));
    let (attempt, fence) = (offer.attempt, offer.fence);
    f.store
        .writer()
        .write(move |tx| {
            for event in [
                Event::PreparationStarted,
                Event::StepsStarted,
                Event::FinalizationStarted,
            ] {
                dispatch::report(tx, w, attempt, fence, event, None, at(1_300), None)?;
            }
            let summary = AttemptSummary {
                steps_ns: Some(SUMMARY_STEPS),
                ..Default::default()
            }
            .encode()
            .unwrap();
            dispatch::verdict(
                tx,
                w,
                attempt,
                fence,
                Event::Passed,
                Some(&summary),
                at(1_400),
            )
        })
        .unwrap();
    Settling {
        f,
        worker: w,
        jobs,
        offer,
    }
}

impl Settling {
    fn free(&self) -> i64 {
        let worker = self.worker;
        self.f
            .store
            .read(|c| dispatch::free_capacity(c, worker))
            .unwrap()
            .memory_bytes
    }

    fn passed(&self) -> bool {
        state(&self.f, self.jobs[0]) == JobState::Terminal(Outcome::Passed)
    }
}

#[test]
fn a_verdict_frees_the_cores_and_the_worker_being_done_frees_the_rest() {
    let s = settling();
    assert!(s.passed());
    assert_eq!(state(&s.f, s.jobs[1]), JobState::Queued);
    let (worker, tenant) = (s.worker, s.f.tenant);
    let held = || {
        s.f.store
            .read(|c| {
                Ok((
                    dispatch::free_capacity(c, worker)?,
                    dispatch::held_by_tenant(c, worker, tenant)?,
                    dispatch::reserved_on_host(c, worker)?,
                    dispatch::held_by_worker(c)?.get(&worker).copied(),
                ))
            })
            .unwrap()
    };
    let (free, tenants, host, ranked) = held();
    let putting_away = Capacity {
        cpu_millis: 0,
        memory_bytes: 1 << 30,
        disk_bytes: tenants.disk_bytes,
    };
    assert_eq!((free.cpu_millis, free.memory_bytes), (1_000, 0));
    assert_eq!((tenants, host), (putting_away, putting_away));
    assert_eq!(ranked, None);
    assert!(place(&s.f, s.worker, s.f.pool, at(1_500)).is_none());

    let (w, attempt, fence) = (s.worker, s.offer.attempt, s.offer.fence);
    let settlement = sentinel_protocol::summary::Settlement {
        caches: Vec::new(),
        settle_ns: Some(7),
        phases: SettlePhases {
            store_ns: Some(5),
            ..SettlePhases::default()
        },
    }
    .encode()
    .unwrap();
    let settled = |fence: Fence| {
        let settlement = settlement.clone();
        s.f.store
            .writer()
            .write(move |tx| dispatch::settled(tx, w, attempt, fence, Some(&settlement), at(1_600)))
            .unwrap()
    };
    assert!(
        !settled(Fence(fence.0 + 1)),
        "another attempt's fence frees nothing"
    );
    assert_eq!(s.free(), 0);
    assert!(settled(fence));
    assert!(!settled(fence), "once");
    assert_eq!(s.free(), 1 << 30);
    let tenant = s.f.tenant;
    let summary =
        s.f.store
            .read(|c| dispatch::attempt_summary(c, tenant, attempt))
            .unwrap()
            .unwrap();
    let summary = AttemptSummary::decode(&summary).unwrap();
    assert_eq!(
        (summary.steps_ns, summary.settle_ns),
        (Some(SUMMARY_STEPS), Some(7))
    );
    assert_eq!(summary.settle_phases.store_ns, Some(5));
    assert!(place(&s.f, s.worker, s.f.pool, at(1_700)).is_some());
}

#[test]
fn nothing_after_a_verdict_changes_it() {
    let s = settling();
    let (w, attempt, fence) = (s.worker, s.offer.attempt, s.offer.fence);
    let failed = Event::Failed(FailureClass::Runtime);
    for again in [Event::Passed, failed] {
        let refused =
            s.f.store
                .writer()
                .write(move |tx| dispatch::verdict(tx, w, attempt, fence, again, None, at(1_500)));
        assert_matches!(refused, Err(Error::NotFound), "{again:?}");
        let refused =
            s.f.store.writer().write(move |tx| {
                dispatch::report(tx, w, attempt, fence, again, None, at(1_500), None)
            });
        assert_matches!(refused, Err(Error::NotFound), "{again:?}");
    }
    let (tenant, job) = (s.f.tenant, s.jobs[0]);
    let cancelled =
        s.f.store
            .writer()
            .write(move |tx| dispatch::cancel(tx, tenant, job, at(1_500)))
            .unwrap();
    assert_eq!(cancelled, dispatch::Cancelled::AlreadyTerminal);
    let cancels = s.f.store.read(|c| dispatch::cancel_pending(c, w)).unwrap();
    assert!(
        cancels.is_empty(),
        "a worker is not told to cancel what ended"
    );
    assert!(s.passed());
    assert_eq!(s.free(), 0);
}

#[test]
fn a_worker_that_goes_silent_after_a_verdict_loses_the_machine_and_not_the_verdict() {
    type End = fn(&sentinel_store::Transaction<'_>, &dispatch::Leases, WorkerId, &dispatch::Offer);
    let ends: [(&str, End); 4] = [
        ("its lease ran out", |tx, leases, _, offer| {
            let late = at(1_400 + 2 * dispatch::DEFAULT_LEASE_MS);
            assert_eq!(
                dispatch::expired(tx, leases, late).unwrap(),
                [offer.attempt]
            );
            let swept =
                dispatch::expire_batch(tx, leases, &[(offer.attempt, false)], late).unwrap();
            assert_eq!((swept.done, swept.failed), (1, 0));
        }),
        ("a beat no longer names it", |tx, _, w, offer| {
            assert_eq!(dispatch::settling(tx, w).unwrap(), [offer.attempt]);
            let freed = dispatch::free_unnamed(tx, &[offer.attempt], at(1_500)).unwrap();
            assert_eq!(freed, 1);
        }),
        (
            "it was restarted and gave the attempt up",
            |tx, _, w, offer| {
                let state =
                    dispatch::abandon(tx, w, offer.attempt, offer.fence, at(1_500), None).unwrap();
                assert_eq!(state, JobState::Terminal(Outcome::Passed));
            },
        ),
        ("it was revoked", |tx, _, w, _| {
            workers::revoke(tx, Authority::HostLocal, w, at(1_500)).unwrap();
            let swept = dispatch::reconcile_revoked(tx, at(1_500), None).unwrap();
            assert_eq!((swept.done, swept.failed), (1, 0));
        }),
    ];
    for (why, end) in ends {
        let s = settling();
        let (w, offer) = (s.worker, s.offer.clone());
        let leases = Arc::clone(s.f.store.leases());
        s.f.store
            .writer()
            .write(move |tx| {
                end(tx, &leases, w, &offer);
                Ok(())
            })
            .unwrap();
        assert!(s.passed(), "{why}");
        let left = s.f.store.read(|c| dispatch::settling(c, w)).unwrap();
        assert!(left.is_empty(), "{why}");
        let held: i64 =
            s.f.store
                .read(|c| {
                    Ok(c.query_row(
                        "SELECT COUNT(*) FROM attempts WHERE freed_ms IS NULL",
                        [],
                        |r| r.get(0),
                    )?)
                })
                .unwrap();
        assert_eq!(held, 0, "{why}");
    }
}

#[test]
fn a_beat_that_names_a_settling_attempt_confirms_its_verdict_and_keeps_its_lease() {
    let s = settling();
    let (w, attempt) = (s.worker, s.offer.attempt);
    let mut now = 1_400;
    for _ in 0..4 {
        now += dispatch::DEFAULT_LEASE_MS / 2;
        let dispatch::Renewed { stop, .. } = dispatch::renew(
            &s.f.store,
            w,
            &[attempt],
            &Default::default(),
            dispatch::DEFAULT_LEASE_MS,
            at(now),
        )
        .unwrap();
        assert_eq!(stop, [attempt]);
    }
    let expired =
        s.f.store
            .read(|c| dispatch::expired(c, s.f.store.leases(), at(now + 1)))
            .unwrap();
    assert!(expired.is_empty());
    assert_eq!(s.free(), 0);
}

const CHAIN: &str = "schema: 1\non: {push: {}}\njobs:\n  first:\n    image: a@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    resources: {cpu: 1, memory: 1GiB}\n    steps: [{id: a, run: ./a}]\n  second:\n    needs: [first]\n    image: a@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    resources: {cpu: 1, memory: 1GiB}\n    steps: [{id: b, run: ./b}]\n";

/// Takes the job as far as `phases` say and ends the attempt with `end`.
fn end_with(
    f: &Fixture,
    w: WorkerId,
    offer: &dispatch::Offer,
    phases: &[Event],
    end: Event,
    now: UnixMillis,
) -> JobState {
    let (attempt, fence, phases) = (offer.attempt, offer.fence, phases.to_vec());
    f.store
        .writer()
        .write(move |tx| {
            for event in phases {
                dispatch::report(tx, w, attempt, fence, event, None, now, None)?;
            }
            match end {
                Event::Failed(_) | Event::Passed | Event::AllowedFailure => {
                    let summary = AttemptSummary::default().encode().unwrap();
                    dispatch::report(tx, w, attempt, fence, end, Some(&summary), now, None)
                }
                _ => dispatch::finish(tx, attempt, Actor::Reconciler, end, now, None),
            }
        })
        .unwrap()
}

const INFRA: JobState = JobState::Terminal(Outcome::InfraFailed);
const UNPREPARED: Event = Event::Failed(FailureClass::Preparation);

#[test]
fn a_job_that_never_began_runs_again_elsewhere_first_and_at_most_twice() {
    let f = fixture();
    let (broken, other) = (worker(&f, f.pool, ROOMY), worker(&f, f.pool, ROOMY));
    let (run_id, jobs) = run(&f, CHAIN, at(1_000));
    let preparing = [Event::PreparationStarted];

    let first = hold(&f, broken, at(2_000));
    let next = end_with(&f, broken, &first, &preparing, UNPREPARED, at(3_000));
    assert_eq!(next, JobState::Queued);
    assert_eq!(
        state(&f, jobs[1]),
        JobState::Blocked,
        "its need has no outcome yet"
    );
    let tenant = f.tenant;
    let summary = f
        .store
        .read(|c| dispatch::attempt_summary(c, tenant, first.attempt))
        .unwrap();
    assert!(summary.is_some(), "why it was lost can still be read");
    let rests = |now: i64| {
        assert_eq!(place(&f, broken, f.pool, at(now)), None);
        assert_eq!(place(&f, other, f.pool, at(now)), None);
    };
    let rested = 3_000 + dispatch::LOST_PAUSE_MS;
    rests(rested - 1);
    assert_eq!(place(&f, broken, f.pool, at(rested)), None);

    let second = hold(&f, other, at(rested));
    assert!(second.fence > first.fence);
    let next = end_with(&f, other, &second, &preparing, UNPREPARED, at(7_000));
    assert_eq!(next, JobState::Queued);
    let told = || {
        let run = f.store.read(|c| status::run(c, tenant, run_id)).unwrap();
        run.jobs.into_iter().next().unwrap()
    };
    let earlier = |job: &status::JobStatus| -> Vec<_> {
        let all = job.earlier.iter();
        all.map(|e| (e.attempt, e.number, e.started_by.as_ref().map(|by| by.user)))
            .collect()
    };
    let job = told();
    assert_eq!((job.attempt, job.attempt_number), (None, 3), "it waits");
    assert_eq!(
        earlier(&job),
        [(second.attempt, 2, None), (first.attempt, 1, None)]
    );
    assert_eq!(job.earlier[1].state, INFRA);
    // Its reason is read a moment after it ended, and whoever watches the run hears of it.
    let version = || {
        let read = f.store.read(|c| status::run_version(c, tenant, run_id));
        read.unwrap().version
    };
    let before = version();
    let fault = |job: &status::JobStatus| -> Vec<_> {
        let all = job.earlier.iter();
        all.map(|e| e.failure.clone()).collect()
    };
    assert_eq!(fault(&job), [None, None]);
    for (attempt, body) in [(first.attempt, "{\"a\":1}"), (second.attempt, "{\"a\":2}")] {
        let writer = f.store.writer();
        writer
            .write(move |tx| failures::record(tx, tenant, run_id, attempt, body))
            .unwrap();
    }
    assert_ne!(version(), before);
    let both = [2, 1].map(|n| Some(format!("{{\"a\":{n}}}")));
    assert_eq!(fault(&told()), both);
    let reader = Principal::new(f.root, P::ALL, None, None);
    let root = f.root;
    f.store
        .writer()
        .write(move |tx| auth::set_membership(tx, reader, tenant, root, Role::TenantAdmin))
        .unwrap();
    let queue = f
        .store
        .read(|c| dispatch::list_queue(c, reader, tenant, &[], 10))
        .unwrap();
    let faults: Vec<_> = queue.jobs.iter().map(|job| job.fault.clone()).collect();
    let newest = dispatch::Fault {
        class: Some(FailureClass::Preparation),
        failure: Some("{\"a\":2}".into()),
    };
    assert_eq!(
        faults,
        [Some(newest), None],
        "the other job waits for the first"
    );
    assert_eq!(
        (job.earlier[1].started, job.earlier[1].finished),
        (at(2_000), at(3_000))
    );

    // The second pause is longer, and the worker that lost it last gets it when nobody else has taken it.
    rests(7_000 + 4 * dispatch::LOST_PAUSE_MS - 1);
    let later = 7_000 + 4 * dispatch::LOST_PAUSE_MS + dispatch::LOST_ELSEWHERE_MS;
    assert_eq!(place(&f, other, f.pool, at(later - 1)), None);
    let third = hold(&f, other, at(later));
    let next = end_with(&f, other, &third, &preparing, UNPREPARED, at(later + 1));
    assert_eq!(next, INFRA);
    assert_eq!(state(&f, jobs[1]), JobState::Terminal(Outcome::Skipped));
    let ended = told();
    assert_eq!(
        (ended.attempt, ended.attempt_number, ended.earlier.len()),
        (Some(third.attempt), 3, 2)
    );
    assert_eq!(fault(&ended), both, "beside the job's own failure");

    // Somebody who asks for a rerun starts the count over.
    let (job, who) = (jobs[0], sentinel_core::UserId::new());
    let writer = f.store.writer();
    writer
        .write(move |tx| runs::rerun_job(tx, tenant, job, who, at(later + 2)))
        .unwrap();
    let asked = |job: &status::JobStatus| job.started_by.as_ref().map(|by| by.user);
    let waits = told();
    assert_eq!((waits.attempt, asked(&waits)), (None, Some(who)));
    let fourth = hold(&f, other, at(later + 2));
    let holds = told();
    assert_eq!(
        (holds.attempt, holds.attempt_number, asked(&holds)),
        (Some(fourth.attempt), 4, Some(who))
    );
    let next = end_with(&f, other, &fourth, &preparing, UNPREPARED, at(later + 3));
    assert_eq!(next, JobState::Queued);
    let lost = told();
    assert_eq!(
        asked(&lost),
        None,
        "a fault asked for the fifth, not a person"
    );
    assert_eq!(
        earlier(&lost)[..2],
        [(fourth.attempt, 4, Some(who)), (third.attempt, 3, None)]
    );
}

#[test]
fn a_job_that_was_run_again_many_times_tells_the_newest_attempts_and_counts_all() {
    let f = fixture();
    let w = worker(&f, f.pool, ROOMY);
    let (run_id, jobs) = run(&f, CHAIN, at(1_000));
    let (tenant, job) = (f.tenant, jobs[0]);
    let running = [Event::PreparationStarted, Event::StepsStarted];
    let mut last = (0, sentinel_core::UserId::new());
    for round in 0..status::EARLIER_ATTEMPTS as i64 + 3 {
        let now = 2_000 + round * 10;
        if round == 1 {
            // An offer that nobody took is no attempt, and does not hide who asked for the next one.
            let offer = place(&f, w, f.pool, at(now)).unwrap();
            f.store
                .writer()
                .write(move |tx| dispatch::lapse(tx, offer.attempt, at(now)))
                .unwrap();
        }
        let offer = hold(&f, w, at(now));
        let end = Event::Failed(FailureClass::CommandFailed);
        end_with(&f, w, &offer, &running, end, at(now + 1));
        last = (now, sentinel_core::UserId::new());
        let who = last.1;
        f.store
            .writer()
            .write(move |tx| runs::rerun_job(tx, tenant, job, who, at(now + 2)))
            .unwrap();
    }
    let told = f.store.read(|c| status::run(c, tenant, run_id)).unwrap();
    let told = &told.jobs[0];
    assert_eq!(told.attempt_number, status::EARLIER_ATTEMPTS as u64 + 4);
    assert_eq!(told.started_by.as_ref().map(|by| by.user), Some(last.1));
    assert_eq!(told.earlier.len(), status::EARLIER_ATTEMPTS);
    assert_eq!(told.earlier[0].number, told.attempt_number - 1);
    assert!(told.earlier.iter().all(|e| e.started_by.is_some()));
    assert_eq!(told.earlier[0].started, at(last.0));
}

#[test]
fn an_earlier_attempt_keeps_the_state_its_job_ended_in() {
    let f = fixture();
    let w = worker(&f, f.pool, ROOMY);
    let alone = CHAIN.split_once("  second:").unwrap().0;
    let (run_id, jobs) = run(&f, alone, at(1_000));
    let (tenant, job, who) = (f.tenant, jobs[0], sentinel_core::UserId::new());
    let done = [
        Event::PreparationStarted,
        Event::StepsStarted,
        Event::FinalizationStarted,
    ];
    for (now, end) in [(2_000, Event::AllowedFailure), (3_000, Event::Passed)] {
        let offer = hold(&f, w, at(now));
        end_with(&f, w, &offer, &done, end, at(now + 1));
        f.store
            .writer()
            .write(move |tx| runs::rerun_job(tx, tenant, job, who, at(now + 2)))
            .unwrap();
    }
    let told = f.store.read(|c| status::run(c, tenant, run_id)).unwrap();
    let states: Vec<_> = told.jobs[0].earlier.iter().map(|e| e.state).collect();
    assert_eq!(
        states,
        [
            JobState::Terminal(Outcome::Passed),
            JobState::Terminal(Outcome::AllowedFailure)
        ]
    );
}

#[test]
fn a_job_whose_steps_may_have_run_runs_again_only_when_the_pipeline_says_they_may() {
    let repeatable = CHAIN.replacen("    steps:", "    repeatable: true\n    steps:", 1);
    let running = [Event::PreparationStarted, Event::StepsStarted];
    let finalizing = [
        Event::PreparationStarted,
        Event::StepsStarted,
        Event::FinalizationStarted,
    ];
    // What a worker reports of a job whose steps ran, a step may have brought about.
    let cases: [(&str, &[Event], Event, JobState); 7] = [
        // The word that the steps started may be what was lost.
        (
            "silent before it said more",
            &[],
            Event::LeaseExpired,
            JobState::Queued,
        ),
        (
            "silent while preparing",
            &running[..1],
            Event::LeaseExpired,
            JobState::Queued,
        ),
        (
            "lost at a step",
            &running,
            Event::WorkerLost,
            JobState::Queued,
        ),
        (
            "restarted at a step",
            &running,
            Event::Reconciled,
            JobState::Queued,
        ),
        (
            "runtime fault",
            &running,
            Event::Failed(FailureClass::Runtime),
            INFRA,
        ),
        (
            "a later step could not be prepared",
            &running,
            UNPREPARED,
            INFRA,
        ),
        (
            "result lost",
            &finalizing,
            Event::Failed(FailureClass::Publication),
            INFRA,
        ),
    ];
    for (why, phases, end, allowed) in cases {
        for (yaml, expected) in [(CHAIN, INFRA), (&repeatable, allowed)] {
            let f = fixture();
            let w = worker(&f, f.pool, ROOMY);
            run(&f, yaml, at(1_000));
            let offer = hold(&f, w, at(2_000));
            assert_eq!(
                end_with(&f, w, &offer, phases, end, at(3_000)),
                expected,
                "{why}"
            );
            let free = f.store.read(|c| dispatch::free_capacity(c, w)).unwrap();
            assert_eq!(free, ROOMY, "{why}");
        }
    }
}

#[test]
fn a_job_whose_machine_was_ended_around_it_runs_again_only_when_the_pipeline_says_it_may() {
    let repeatable = CHAIN.replacen("    steps:", "    repeatable: true\n    steps:", 1);
    for (yaml, class, expected) in [
        (CHAIN, FailureClass::Runtime, INFRA),
        (&repeatable, FailureClass::Runtime, JobState::Queued),
        // The word that the machine was lost makes nothing of another failure.
        (
            &repeatable,
            FailureClass::CommandFailed,
            JobState::Terminal(Outcome::Failed),
        ),
    ] {
        let f = fixture();
        let w = worker(&f, f.pool, ROOMY);
        run(&f, yaml, at(1_000));
        let offer = hold(&f, w, at(2_000));
        let (attempt, fence) = (offer.attempt, offer.fence);
        let summary = AttemptSummary {
            machine_lost: true,
            ..AttemptSummary::default()
        };
        let summary = summary.encode().unwrap();
        let next = f
            .store
            .writer()
            .write(move |tx| {
                for event in [Event::PreparationStarted, Event::StepsStarted] {
                    dispatch::report(tx, w, attempt, fence, event, None, at(3_000), None)?;
                }
                let end = Event::Failed(class);
                dispatch::report(tx, w, attempt, fence, end, Some(&summary), at(3_000), None)
            })
            .unwrap();
        assert_eq!(next, expected, "{class:?}");
    }
}

#[test]
fn a_job_in_a_microvm_is_counted_with_all_its_vm_takes() {
    let vm = sentinel_protocol::microvm::reserved_bytes(1 << 30) as i64;
    let stated = |isolation: &str| {
        CHAIN.replace(
            "    steps:",
            &format!("    runs_on: {{isolation: {isolation}}}\n    steps:"),
        )
    };
    let microvms = Capabilities::OS_LINUX
        .union(Capabilities::ISOLATION_CONTAINER)
        .union(Capabilities::ISOLATION_MICROVM);
    let by_default = microvms.union(Capabilities::MICROVM_DEFAULT);
    let windows = microvms.union(Capabilities::OS_WINDOWS);
    let on_windows =
        sentinel_protocol::microvm::reserved_bytes((1 << 30) + sentinel_protocol::microvm::WINDOWS)
            as i64;
    // Windows jobs name no image.
    let for_windows: String = (stated("microvm").split_inclusive('\n'))
        .filter(|line| !line.starts_with("    image:"))
        .collect();
    let for_windows = for_windows.replace("{isolation:", "{os: windows, isolation:");
    for (yaml, offers, takes) in [
        (for_windows, windows, on_windows),
        (CHAIN.to_owned(), by_default, vm),
        (CHAIN.to_owned(), microvms, 1 << 30),
        (stated("microvm"), microvms, vm),
        (stated("container"), by_default, 1 << 30),
    ] {
        let f = fixture();
        let size = Capacity {
            memory_bytes: 2 * takes - 1,
            ..ROOMY
        };
        let w = worker(&f, f.pool, size);
        f.store
            .writer()
            .write(move |tx| {
                tx.execute(
                    "UPDATE workers SET capabilities = capabilities | ?1",
                    [offers.0 as i64],
                )?;
                Ok(())
            })
            .unwrap();
        for _ in 0..2 {
            run(&f, &yaml, at(1_000));
        }
        let first = hold(&f, w, at(2_000));
        let free = f.store.read(|c| dispatch::free_capacity(c, w)).unwrap();
        assert_eq!(free.memory_bytes, takes - 1);
        assert!(place(&f, w, f.pool, at(2_001)).is_none(), "{takes}");
        f.store
            .writer()
            .write(move |tx| {
                dispatch::report_capacity(
                    tx,
                    w,
                    Capacity {
                        memory_bytes: 2 * takes,
                        ..size
                    },
                )
            })
            .unwrap();
        assert!(place(&f, w, f.pool, at(2_002)).is_some(), "{takes}");

        // The verdict gives back the cores alone: the VM is there until what the job left is put away.
        let free = || f.store.read(|c| dispatch::free_capacity(c, w)).unwrap();
        let busy = free();
        let (attempt, fence) = (first.attempt, first.fence);
        f.store
            .writer()
            .write(move |tx| {
                for event in [
                    Event::PreparationStarted,
                    Event::StepsStarted,
                    Event::FinalizationStarted,
                ] {
                    dispatch::report(tx, w, attempt, fence, event, None, at(2_100), None)?;
                }
                dispatch::verdict(tx, w, attempt, fence, Event::Passed, None, at(2_200))
            })
            .unwrap();
        assert!(free().cpu_millis > busy.cpu_millis);
        assert_eq!((busy.memory_bytes, free().memory_bytes), (0, 0));
        f.store
            .writer()
            .write(move |tx| dispatch::settled(tx, w, attempt, fence, None, at(2_300)))
            .unwrap();
        assert_eq!(free().memory_bytes, takes);
    }
}

#[test]
fn a_failure_of_the_job_a_cancel_and_a_refusal_are_not_run_again() {
    let repeatable = CHAIN.replacen("    steps:", "    repeatable: true\n    steps:", 1);
    let running = [Event::PreparationStarted, Event::StepsStarted];
    let setup = || {
        let f = fixture();
        let w = worker(&f, f.pool, ROOMY);
        let (_, jobs) = run(&f, &repeatable, at(1_000));
        let offer = hold(&f, w, at(2_000));
        (f, w, jobs[0], offer)
    };
    for class in [
        FailureClass::CommandFailed,
        FailureClass::OutOfMemory,
        FailureClass::ExecutionTimeout,
    ] {
        let (f, w, _, offer) = setup();
        let next = end_with(&f, w, &offer, &running, Event::Failed(class), at(3_000));
        assert_eq!(next, JobState::Terminal(class.outcome()));
    }
    let (f, w, job, offer) = setup();
    let tenant = f.tenant;
    f.store
        .writer()
        .write(move |tx| dispatch::cancel(tx, tenant, job, at(2_500)))
        .unwrap();
    assert_eq!(
        end_with(&f, w, &offer, &running, Event::LeaseExpired, at(3_000)),
        INFRA
    );

    // A worker that lets a job run far past its time limit is at fault, but the job may have seen to that.
    let (f, w, _, offer) = setup();
    let overdue = at(2_000 + 366 * 86_400_000);
    assert_eq!(
        end_with(&f, w, &offer, &running, Event::LeaseExpired, overdue),
        INFRA
    );

    let (f, w, _, offer) = setup();
    let (attempt, fence) = (offer.attempt, offer.fence);
    let summary = AttemptSummary::default().encode().unwrap();
    let refused = f.store.writer().write(move |tx| {
        let class = FailureClass::Preparation;
        dispatch::refuse(tx, w, attempt, fence, class, &summary, at(3_000))
    });
    assert_eq!(refused.unwrap(), INFRA);
}

const ONE: &str = "schema: 1\non: {push: {}}\njobs:\n  one:\n    image: a@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    resources: {cpu: 1, memory: 1GiB}\n    steps: [{id: a, run: ./a}]\n";

fn phase(f: &Fixture, w: WorkerId, offer: &dispatch::Offer, event: Event, now: UnixMillis) {
    let (attempt, fence) = (offer.attempt, offer.fence);
    f.store
        .writer()
        .write(move |tx| dispatch::report(tx, w, attempt, fence, event, None, now, None))
        .unwrap();
}

fn pass(f: &Fixture, w: WorkerId, offer: &dispatch::Offer, now: UnixMillis) {
    for event in [
        Event::PreparationStarted,
        Event::StepsStarted,
        Event::FinalizationStarted,
        Event::Passed,
    ] {
        phase(f, w, offer, event, now);
    }
}

fn held_off(f: &Fixture, w: WorkerId) -> Option<i64> {
    f.store
        .read(|c| views::worker_load(c, w, None))
        .unwrap()
        .held_off_until
}

/// `broken` loses a new job; with `proven`, `sound` then starts and finishes it. Returns the time it was all over.
fn lose_one(f: &Fixture, broken: WorkerId, sound: WorkerId, proven: bool, now: i64) -> i64 {
    run(f, ONE, at(now));
    let offer = hold(f, broken, at(now));
    end_with(
        f,
        broken,
        &offer,
        &[Event::PreparationStarted],
        UNPREPARED,
        at(now + 1),
    );
    let next = now + 1 + dispatch::LOST_PAUSE_MS;
    if proven {
        let offer = hold(f, sound, at(next));
        pass(f, sound, &offer, at(next));
    }
    next
}

#[test]
fn a_worker_that_loses_jobs_others_run_is_held_off_until_one_starts_there() {
    use dispatch::health::{FAULTS, HOLD_MS};
    let f = fixture();
    let (broken, sound) = (worker(&f, f.pool, ROOMY), worker(&f, f.pool, ROOMY));
    let mut now = 1_000;
    for _ in 0..FAULTS {
        assert_eq!(held_off(&f, broken), None);
        now = lose_one(&f, broken, sound, true, now);
    }
    let until = now + HOLD_MS;
    assert_eq!(held_off(&f, broken), Some(until));
    assert_eq!(held_off(&f, sound), None);

    let (_, first) = run(&f, ONE, at(now));
    run(&f, ONE, at(now + 1));
    assert_eq!(place(&f, broken, f.pool, at(until - 1)), None);
    // Its time is over: one job, and no second beside it.
    let trial = hold(&f, broken, at(until));
    assert_eq!(trial.job, first[0]);
    assert_eq!(place(&f, broken, f.pool, at(until)), None);
    // Lost as well: it waits again, although nobody has run that job yet.
    end_with(
        &f,
        broken,
        &trial,
        &[Event::PreparationStarted],
        UNPREPARED,
        at(until + 1),
    );
    assert_eq!(place(&f, broken, f.pool, at(until + HOLD_MS)), None);

    let later = at(until + 1 + HOLD_MS);
    let trial = hold(&f, broken, later);
    phase(&f, broken, &trial, Event::PreparationStarted, later);
    assert!(held_off(&f, broken).is_some());
    phase(&f, broken, &trial, Event::StepsStarted, later);
    assert_eq!(held_off(&f, broken), None);
    assert!(place(&f, broken, f.pool, later).is_some());
}

#[test]
fn a_lost_job_is_no_fault_of_its_worker_until_another_one_runs_it() {
    let f = fixture();
    let (w, other) = (worker(&f, f.pool, ROOMY), worker(&f, f.pool, ROOMY));
    let mut now = 1_000;
    // An image nobody has, say: the job is lost wherever it runs.
    for _ in 0..5 {
        run(&f, ONE, at(now));
        for (w, wait) in [(w, 1), (other, 20_000), (w, 40_000)] {
            let offer = hold(&f, w, at(now + wait));
            end_with(
                &f,
                w,
                &offer,
                &[Event::PreparationStarted],
                UNPREPARED,
                at(now + wait + 1),
            );
        }
        now += 100_000;
    }
    assert_eq!((held_off(&f, w), held_off(&f, other)), (None, None));

    // Jobs lost in one moment are one fault.
    let lost: Vec<_> = (0..4)
        .map(|_| {
            run(&f, ONE, at(now));
            hold(&f, w, at(now))
        })
        .collect();
    for offer in &lost {
        end_with(
            &f,
            w,
            offer,
            &[Event::PreparationStarted],
            UNPREPARED,
            at(now + 1),
        );
    }
    for _ in &lost {
        let at = at(now + 1 + dispatch::LOST_PAUSE_MS);
        let offer = hold(&f, other, at);
        pass(&f, other, &offer, at);
    }
    assert_eq!(held_off(&f, w), None);
}

#[test]
fn an_organization_alone_cannot_have_a_worker_held_off_that_is_not_its_own() {
    let f = fixture();
    let (pool, tenant) = (PoolId::new(), f.tenant);
    f.store
        .writer()
        .write(move |tx| {
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                pool,
                "shared",
                PoolKind::Shared,
                NOW,
            )?;
            tenancy::grant_pool(tx, Authority::HostLocal, pool, tenant, NOW)
        })
        .unwrap();
    let (w, other) = (worker(&f, pool, ROOMY), worker(&f, f.pool, ROOMY));
    let mut now = 1_000;
    for _ in 0..6 {
        run(&f, ONE, at(now));
        let offer = place(&f, w, pool, at(now)).unwrap();
        now += 1;
        let (attempt, fence) = (offer.attempt, offer.fence);
        f.store
            .writer()
            .write(move |tx| dispatch::acknowledge(tx, w, attempt, fence, at(now)))
            .unwrap();
        end_with(
            &f,
            w,
            &offer,
            &[Event::PreparationStarted],
            UNPREPARED,
            at(now),
        );
        now += dispatch::LOST_PAUSE_MS;
        let offer = hold(&f, other, at(now));
        pass(&f, other, &offer, at(now));
    }
    assert_eq!(held_off(&f, w), None);
}

#[test]
fn a_waiting_job_says_that_it_runs_again_or_that_its_workers_are_held_off() {
    let f = fixture();
    let w = worker(&f, f.pool, ROOMY);
    let tenant = f.tenant;
    let now = UnixMillis::steady();
    let (_, jobs) = run(&f, ONE, now);
    let offer = hold(&f, w, now);
    end_with(&f, w, &offer, &[Event::PreparationStarted], UNPREPARED, now);
    let reason = |job: JobId| {
        f.store
            .read(|c| dispatch::wait_reason(c, tenant, job, &[w]))
            .unwrap()
    };
    assert_eq!(reason(jobs[0]), WaitReason::RunsAgain);
    // Rested, but the only worker is the one that lost it.
    let set = |sql: &'static str, value: i64| {
        f.store
            .writer()
            .write(move |tx| Ok(tx.execute(sql, [value])?))
            .unwrap()
    };
    let queued = "UPDATE jobs SET queued_ms = ?1 WHERE lost_reruns > 0";
    set(queued, now.0 - dispatch::LOST_PAUSE_MS);
    assert_eq!(reason(jobs[0]), WaitReason::RunsAgain);
    set(queued, now.0 - 60_000);
    assert_eq!(reason(jobs[0]), WaitReason::Ready);
    set(
        "UPDATE workers SET faults = 3, held_off_until_ms = ?1",
        now.0 + 60_000,
    );
    assert_eq!(
        reason(jobs[0]),
        WaitReason::HeldOff(Machines {
            named: vec![Machine {
                id: w,
                name: "w".into()
            }],
            more: 0,
        })
    );
    f.store
        .writer()
        .write(move |tx| workers::undrain(tx, Authority::HostLocal, w))
        .unwrap();
    assert_eq!(reason(jobs[0]), WaitReason::Ready);
}

/// Asks for more time for `attempt`, as a heartbeat that names it does.
fn beat(store: &Store, w: WorkerId, attempt: AttemptId, now: i64) -> Result<bool, Error> {
    let (lease, none) = (dispatch::DEFAULT_LEASE_MS, Default::default());
    let renewed = dispatch::renew(store, w, &[attempt], &none, lease, at(now))?;
    Ok(!renewed.stop.contains(&attempt))
}

#[test]
fn no_heartbeat_renews_what_a_committed_transaction_has_ended() {
    type End = fn(&Fixture, WorkerId, &dispatch::Offer);
    fn revoke(f: &Fixture, w: WorkerId, _: &dispatch::Offer) {
        let host = Authority::HostLocal;
        let ended = f
            .store
            .writer()
            .write(move |tx| workers::revoke(tx, host, w, at(3_000)));
        ended.unwrap();
    }
    fn abandon(f: &Fixture, w: WorkerId, offer: &dispatch::Offer) {
        let (attempt, fence) = (offer.attempt, offer.fence);
        let ended = f
            .store
            .writer()
            .write(move |tx| dispatch::abandon(tx, w, attempt, fence, at(3_000), None));
        ended.unwrap();
    }
    fn expire(f: &Fixture, _: WorkerId, offer: &dispatch::Offer) {
        let (attempt, leases) = (offer.attempt, Arc::clone(f.store.leases()));
        f.store
            .writer()
            .write(move |tx| dispatch::expire(tx, &leases, attempt, at(1_000_000_000), None))
            .unwrap();
    }
    fn passed(f: &Fixture, w: WorkerId, offer: &dispatch::Offer) {
        pass(f, w, offer, at(3_000));
    }
    let ends: [(&str, End); 4] = [
        ("a verdict", passed),
        ("an abandoned attempt", abandon),
        ("a revoked worker", revoke),
        ("a lease that ran out", expire),
    ];
    for (what, end) in ends {
        for _ in 0..10 {
            let f = fixture();
            let w = worker(&f, f.pool, ROOMY);
            run(&f, ONE_JOB, at(2_000));
            let offer = hold(&f, w, at(2_100));
            assert!(beat(&f.store, w, offer.attempt, 2_200).unwrap(), "{what}");
            let ended = std::sync::atomic::AtomicBool::new(false);
            std::thread::scope(|scope| {
                let beats = scope.spawn(|| {
                    loop {
                        // Read first: only a beat that began after the end is certain to see it.
                        let over = ended.load(std::sync::atomic::Ordering::Acquire);
                        let goes_on = beat(&f.store, w, offer.attempt, 3_000).unwrap_or(false);
                        assert!(!(over && goes_on), "renewed after {what}");
                        if over {
                            return;
                        }
                    }
                });
                end(&f, w, &offer);
                ended.store(true, std::sync::atomic::Ordering::Release);
                beats.join().unwrap();
            });
            let left = f.store.leases().until(w, offer.attempt);
            // A revoked worker's rows end in the sweep that follows, and nothing renews them until then.
            assert!(left.is_none() || what == "a revoked worker", "{what}");
        }
    }
}

#[test]
fn what_a_stopping_worker_gives_back_before_the_first_step_starts_elsewhere_at_once() {
    let f = fixture();
    let (stopping, other) = (worker(&f, f.pool, ROOMY), worker(&f, f.pool, ROOMY));
    let give_back = |offer: &dispatch::Offer, now| {
        let (attempt, fence) = (offer.attempt, offer.fence);
        f.store
            .writer()
            .write(move |tx| dispatch::decline(tx, stopping, attempt, fence, at(now)))
    };
    // More often than a job that was lost runs again.
    for phases in [&[][..], &[Event::PreparationStarted]] {
        let (_, ids) = run(&f, ONE_JOB, at(2_000));
        for turn in 0..=dispatch::MAX_LOST_RERUNS {
            let offer = hold(&f, stopping, at(2_100 + turn));
            for event in phases {
                phase(&f, stopping, &offer, *event, at(2_110 + turn));
            }
            assert_eq!(give_back(&offer, 2_120 + turn).unwrap(), JobState::Queued);
            assert_eq!(f.store.leases().until(stopping, offer.attempt), None);
        }
        let offer = hold(&f, other, at(2_130));
        assert_eq!(offer.job, ids[0]);
        pass(&f, other, &offer, at(2_140));
        assert_eq!(state(&f, ids[0]), JobState::Terminal(Outcome::Passed));
    }

    let (_, ids) = run(&f, ONE_JOB, at(3_000));
    let offer = hold(&f, stopping, at(3_100));
    phase(&f, stopping, &offer, Event::StepsStarted, at(3_200));
    assert_matches!(give_back(&offer, 3_300), Err(Error::Conflict));
    assert_eq!(state(&f, ids[0]), JobState::Running);
}

#[test]
fn a_transaction_that_fails_ends_no_lease() {
    let f = fixture();
    let w = worker(&f, f.pool, ROOMY);
    run(&f, ONE_JOB, at(2_000));
    let offer = hold(&f, w, at(2_100));
    let (attempt, fence) = (offer.attempt, offer.fence);
    let failed = f.store.writer().write(move |tx| {
        dispatch::abandon(tx, w, attempt, fence, at(2_200), None)?;
        workers::revoke(tx, Authority::HostLocal, w, at(2_200))?;
        Err::<(), _>(Error::NotFound)
    });
    assert_matches!(failed, Err(Error::NotFound));
    assert!(beat(&f.store, w, attempt, 2_300).unwrap());
    assert_eq!(
        f.store.leases().until(w, attempt),
        Some(at(2_300 + dispatch::DEFAULT_LEASE_MS))
    );
}

#[test]
fn a_restored_backup_gives_no_worker_back_what_it_does_not_know_of() {
    let f = fixture();
    let w = worker(&f, f.pool, ROOMY);
    let (_, old) = run(&f, ONE_JOB, at(2_000));
    let before = hold(&f, w, at(2_100));
    let copy = f._dir.path().join("copy.sqlite");
    f.store.snapshot_into(&copy).unwrap();
    // After the backup one attempt ends and another begins.
    pass(&f, w, &before, at(2_200));
    run(&f, ONE_JOB, at(2_300));
    let after = hold(&f, w, at(2_400));

    let restored = Store::open(copy, Durability::Normal).unwrap();
    let start = 9_000;
    restored.leases().resume(at(start));
    assert!(
        !beat(&restored, w, after.attempt, start + 1).unwrap(),
        "an attempt the backup does not know is stopped"
    );
    let report = |offer: &dispatch::Offer| {
        let (attempt, fence) = (offer.attempt, offer.fence);
        restored.writer().write(move |tx| {
            dispatch::report(
                tx,
                w,
                attempt,
                fence,
                Event::Passed,
                None,
                at(start + 2),
                None,
            )
        })
    };
    assert_matches!(report(&after), Err(Error::NotFound));

    // The one it still knows was put away long ago, so nobody names it, and its time runs out.
    let over = at(start + dispatch::DEFAULT_LEASE_MS + 1);
    let due = |now| {
        let leases = restored.leases();
        restored
            .read(|c| dispatch::expired(c, leases, now))
            .unwrap()
    };
    assert_eq!(due(at(start + dispatch::DEFAULT_LEASE_MS)), []);
    assert_eq!(due(over), [before.attempt]);
    let leases = Arc::clone(restored.leases());
    restored
        .writer()
        .write(move |tx| dispatch::expire(tx, &leases, before.attempt, over, None))
        .unwrap();
    assert_matches!(report(&before), Err(Error::NotFound));
    let (tenant, job) = (f.tenant, old[0]);
    let job = restored.read(|c| sentinel_store::jobs::get_job(c, tenant, job));
    assert_ne!(job.unwrap().state, JobState::Terminal(Outcome::Passed));
}

/// `dispatch::Leases` hears of the end of an attempt from `attempts::end`, and only there. Another statement that ended
/// one would leave a worker that goes on being renewed for it.
#[test]
fn one_statement_ends_attempts() {
    fn sources(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                found.push(path);
            }
        }
    }
    let mut files = Vec::new();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    sources(&root.join("src"), &mut files);
    let mut ends = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        for statement in text.split("UPDATE attempts").skip(1) {
            let set = statement
                .split_once("WHERE")
                .map_or(statement, |(set, _)| set);
            if ["released_ms =", "freed_ms ="]
                .iter()
                .any(|c| set.contains(c))
            {
                ends.push(file.file_name().unwrap().to_owned());
            }
        }
    }
    assert_eq!(ends, ["attempts.rs"]);
}
