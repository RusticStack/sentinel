use std::{assert_matches, collections::VecDeque, sync::Arc};

use sentinel_auth::secret::Secret;
use sentinel_core::{
    Event, JobId, JobState, Outcome, PoolId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions as P, Principal, Role},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion};
use sentinel_store::{
    Durability, Error, Store,
    auth::{self, Authority, NamespaceKind, provisioning},
    dispatch::{self, Bound, Capacity, First, Machine, Machines, WaitReason},
    jobs,
    provenance::{self, Provenance},
    runs,
    tenancy::{self, PoolKind},
    views,
    workers::{self, Presentation},
};

const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const NOW: UnixMillis = UnixMillis(1_000);
const HOST: [u8; 16] = [7u8; 16];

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
            auth::set_membership(
                tx,
                Principal::new(root, P::ALL, None, None),
                tenant,
                root,
                Role::TenantAdmin,
            )?;
            jobs::insert_repo(tx, tenant, repo, "app", NOW)?;
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                pool,
                "builders",
                PoolKind::Shared,
                NOW,
            )?;
            // What one repository may hold together is asked by tests of its own.
            tenancy::bound_pool(tx, Authority::HostLocal, pool, 100)?;
            tenancy::grant_pool(tx, Authority::HostLocal, pool, tenant, NOW)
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

fn other_tenant(f: &Fixture, slug: &str) -> (TenantId, RepoId) {
    let (root, tenant, repo, pool) = (f.root, TenantId::new(), RepoId::new(), f.pool);
    let slug = slug.to_owned();
    f.store
        .writer()
        .write(move |tx| {
            auth::create_namespace(
                tx,
                Principal::new(root, P::ALL, None, None),
                tenant,
                Namespace::parse(&slug).unwrap(),
                NamespaceKind::Organization,
                NOW,
            )?;
            jobs::insert_repo(tx, tenant, repo, "app", NOW)?;
            tenancy::grant_pool(tx, Authority::HostLocal, pool, tenant, NOW)
        })
        .unwrap();
    (tenant, repo)
}

#[allow(clippy::too_many_arguments)]
fn worker(
    f: &Fixture,
    pool: PoolId,
    cpu_millis: i64,
    memory_bytes: i64,
    disk_bytes: i64,
    labels: &[&str],
    host_id: Option<[u8; 16]>,
    avail_images: &[[u8; 8]],
) -> WorkerId {
    worker_with(
        f,
        pool,
        (cpu_millis, memory_bytes, disk_bytes),
        labels,
        host_id,
        avail_images,
        Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
    )
}

/// A worker stating `capabilities` besides what every worker must.
fn runtime_worker(f: &Fixture, capabilities: Capabilities) -> WorkerId {
    worker_with(
        f,
        f.pool,
        (8_000, 16 << 30, 20 << 30),
        &[],
        None,
        &[],
        Capabilities::REQUIRED.union(capabilities),
    )
}

fn worker_with(
    f: &Fixture,
    pool: PoolId,
    size: (i64, i64, i64),
    labels: &[&str],
    host_id: Option<[u8; 16]>,
    avail_images: &[[u8; 8]],
    capabilities: Capabilities,
) -> WorkerId {
    worker_on(
        f,
        pool,
        size,
        labels,
        host_id,
        avail_images,
        capabilities,
        Arch::X86_64,
    )
}

#[allow(clippy::too_many_arguments)]
fn worker_on(
    f: &Fixture,
    pool: PoolId,
    (cpu_millis, memory_bytes, disk_bytes): (i64, i64, i64),
    labels: &[&str],
    host_id: Option<[u8; 16]>,
    avail_images: &[[u8; 8]],
    capabilities: Capabilities,
    arch: Arch,
) -> WorkerId {
    let id = WorkerId::new();
    let fp = Secret::generate().digest();
    let labels: Vec<String> = labels.iter().map(|l| (*l).to_owned()).collect();
    let images = avail_images.to_vec();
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
                        capabilities,
                        arch,
                    },
                },
                NOW,
            )?;
            dispatch::report_capacity(
                tx,
                id,
                Capacity {
                    cpu_millis,
                    memory_bytes,
                    disk_bytes,
                },
            )?;
            dispatch::report_profile(
                tx,
                id,
                &dispatch::ReportedProfile {
                    labels: labels.as_slice(),
                    host_id,
                    avail_images: images.as_slice(),
                    cache_bytes: Some(0),
                    load_ns: Some(0),
                },
            )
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

/// One named pipeline of a document, pinned the way the controller pins every pipeline it runs.
fn named_spec(yaml: &str, name: &str) -> RunSpec {
    let pipeline = sentinel_pipeline::compile_document(yaml)
        .unwrap()
        .into_iter()
        .find(|p| p.name.as_deref() == Some(name))
        .unwrap_or_else(|| panic!("no pipeline {name}"));
    RunSpec::new(
        PinnedSource::new("https://github.com/o/r.git", SHA, Some("main")).unwrap(),
        pipeline,
    )
    .unwrap()
}

fn run_spec(
    f: &Fixture,
    tenant: TenantId,
    repo: RepoId,
    spec: RunSpec,
    now: UnixMillis,
) -> (RunId, Vec<JobId>) {
    let run = RunId::new();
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

fn group_of(f: &Fixture, run: RunId) -> String {
    f.store
        .read(move |c| {
            Ok(
                c.prepare("SELECT concurrency_group FROM jobs WHERE run_id = ?1")?
                    .query_map([run.as_bytes()], |r| r.get::<_, String>(0))?
                    .next()
                    .transpose()?
                    .unwrap_or_default(),
            )
        })
        .unwrap()
}

fn run(
    f: &Fixture,
    tenant: TenantId,
    repo: RepoId,
    yaml: &str,
    now: UnixMillis,
) -> (RunId, Vec<JobId>) {
    let spec = spec(yaml);
    let run = RunId::new();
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

fn record_event(f: &Fixture, tenant: TenantId, repo: RepoId, run: RunId, trigger: &str) {
    let provenance = Provenance {
        tenant,
        repo,
        trigger: trigger.to_owned(),
        delivery: None,
        provider: None,
        ref_name: Some("refs/pull/7/merge".to_owned()),
        old_sha: None,
        new_sha: None,
        head_sha: None,
        base_sha: None,
        merge_sha: None,
        pipeline_sha: SHA.to_owned(),
        pipeline_path: None,
        pipeline_digest: [0u8; 16],
        pr_number: Some(7),
        group_ref: None,
    };
    f.store
        .writer()
        .write(move |tx| {
            provenance::insert(tx, &provenance, run, NOW)?;
            runs::apply_concurrency(tx, tenant, run, NOW)
        })
        .unwrap();
}

fn place(f: &Fixture, w: WorkerId, pool: PoolId, now: UnixMillis) -> Option<dispatch::Offer> {
    f.store
        .writer()
        .write(move |tx| dispatch::place(tx, w, pool, dispatch::DEFAULT_LEASE_MS, now))
        .unwrap()
}

fn reason(f: &Fixture, job: JobId, connected: &[WorkerId]) -> WaitReason {
    let tenant = f.tenant;
    let connected = connected.to_vec();
    f.store
        .read(move |c| dispatch::wait_reason(c, tenant, job, &connected))
        .unwrap()
}

/// Every worker of these tests is named `w`.
fn machine(id: WorkerId) -> Machine {
    Machine {
        id,
        name: "w".into(),
    }
}

fn state(f: &Fixture, job: JobId) -> JobState {
    let tenant = f.tenant;
    f.store
        .read(|c| jobs::get_job(c, tenant, job))
        .unwrap()
        .state
}

fn named(f: &Fixture, run: RunId, name: &str) -> JobId {
    let (tenant, name) = (f.tenant, name.to_owned());
    f.store
        .read(move |c| {
            let bytes: [u8; 16] = c.query_row(
                "SELECT id FROM jobs WHERE run_id = ?1 AND tenant_id = ?2 AND name = ?3",
                rusqlite::params![run.as_bytes(), tenant.as_bytes(), name],
                |r| r.get(0),
            )?;
            JobId::from_bytes(bytes).map_err(|_| Error::Corrupt("job_id"))
        })
        .unwrap()
}

fn cancel_job(f: &Fixture, tenant: TenantId, job: JobId, now: UnixMillis) {
    f.store
        .writer()
        .write(move |tx| dispatch::cancel(tx, tenant, job, now).map(|_| ()))
        .unwrap();
}

fn finish(f: &Fixture, w: WorkerId, offer: &dispatch::Offer, now: UnixMillis) {
    let (attempt, fence) = (offer.attempt, offer.fence);
    f.store
        .writer()
        .write(move |tx| {
            dispatch::acknowledge(tx, w, attempt, fence, now)?;
            for (offset, event) in [
                Event::PreparationStarted,
                Event::StepsStarted,
                Event::FinalizationStarted,
                Event::Passed,
            ]
            .into_iter()
            .enumerate()
            {
                dispatch::report(
                    tx,
                    w,
                    attempt,
                    fence,
                    event,
                    None,
                    at(now.0 + offset as i64 + 1),
                    None,
                )?;
            }
            Ok(())
        })
        .unwrap();
}

fn single_job(cpu: u32, memory: &str, disk: &str) -> String {
    format!(
        "schema: 1
on: [push]
jobs:
  one:
    image: alpine:3
    resources: {{ cpu: {cpu}, memory: {memory}, disk: {disk} }}
    steps: [{{ id: s, run: 'true' }}]
"
    )
}

#[test]
fn unsatisfiable_jobs_name_the_constraint_that_blocks_them() {
    let f = fixture();
    let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &["linux"], None, &[]);
    let (root, tenant, repo, pool) = (f.root, f.tenant, f.repo, f.pool);
    let (run_id, all) = run(
        &f,
        tenant,
        repo,
        "schema: 1
on: [push]
jobs:
  arm:
    image: alpine:3
    runs_on: { arch: arm64 }
    steps: [{ id: s, run: 'true' }]
  gpu:
    image: alpine:3
    runs_on: { labels: [gpu] }
    steps: [{ id: s, run: 'true' }]
  huge:
    image: alpine:3
    resources: { cpu: 32, memory: 64GiB }
    steps: [{ id: s, run: 'true' }]
  scratch:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB, disk: 40GiB }
    steps: [{ id: s, run: 'true' }]
  fits:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB, disk: 1GiB }
    steps: [{ id: s, run: 'true' }]
",
        at(2_000),
    );
    assert_eq!(all.len(), 5);
    let (arm, gpu) = (named(&f, run_id, "arm"), named(&f, run_id, "gpu"));
    let (huge, scratch) = (named(&f, run_id, "huge"), named(&f, run_id, "scratch"));
    let fits = named(&f, run_id, "fits");
    let no_arm = WaitReason::ArchMismatch {
        arch: Arch::Aarch64.as_str().into(),
        have: vec![Arch::X86_64.as_str().into()],
    };
    assert_eq!(reason(&f, arm, &[w]), no_arm);
    assert_eq!(
        reason(&f, gpu, &[w]),
        WaitReason::LabelMissing {
            arch: None,
            labels: vec!["gpu".into()],
            nowhere: vec!["gpu".into()],
            closest: None,
        }
    );
    assert_eq!(
        reason(&f, huge, &[w]),
        WaitReason::NoMatchingWorker {
            cpu_millis: 32_000,
            memory_bytes: 64 << 30,
            closest: Some((machine(w), 8_000, 16 << 30)),
        }
    );
    assert_eq!(
        reason(&f, scratch, &[w]),
        WaitReason::DiskShort {
            disk_bytes: 40 << 30,
            closest: Some((machine(w), 20 << 30)),
        }
    );
    let page = f
        .store
        .read(move |c| {
            dispatch::list_queue(
                c,
                Principal::new(root, P::ALL, None, None),
                tenant,
                &[w],
                100,
            )
        })
        .unwrap();
    assert_eq!(page.total, 5);
    let queue = page.jobs;
    assert_eq!(queue.len(), 5);
    assert_eq!(queue[0].job, arm);
    assert_eq!(queue[0].reason, no_arm);
    assert_eq!(queue[1].job, fits);
    assert_eq!(queue[1].reason, WaitReason::Ready);
    assert_eq!(queue[3].job, huge);
    assert_eq!(queue[4].job, scratch);
    assert!(queue.iter().all(|entry| entry.age_ms > 0));
    let two = f
        .store
        .read(move |c| {
            dispatch::list_queue(c, Principal::new(root, P::ALL, None, None), tenant, &[w], 2)
        })
        .unwrap();
    assert_eq!(two.total, 5);
    assert_eq!(
        two.jobs.iter().map(|j| j.job).collect::<Vec<_>>(),
        vec![arm, fits]
    );
    let offer = place(&f, w, pool, at(2_100)).unwrap();
    assert_eq!(offer.job, fits);
}

#[test]
fn the_queue_applies_repository_grants_before_counting_and_paging() {
    let f = fixture();
    let (root, tenant, repo, hidden_repo, reader, platform) = (
        f.root,
        f.tenant,
        f.repo,
        RepoId::new(),
        UserId::new(),
        UserId::new(),
    );
    f.store
        .writer()
        .write(move |tx| {
            provisioning::insert_human(tx, reader, "Reader", false, NOW)?;
            provisioning::insert_human(tx, platform, "Platform", true, NOW)?;
            let admin = Principal::new(root, P::ALL, None, None);
            auth::set_membership(tx, admin, tenant, reader, Role::Reader)?;
            auth::create_repo(tx, admin, tenant, hidden_repo, "hidden", NOW)?;
            auth::set_repo_grant(tx, admin, repo, reader, P::READ)
        })
        .unwrap();
    let pipeline = single_job(1, "1GiB", "1GiB");
    let mut visible = Vec::new();
    for index in 0..5 {
        let (_, jobs) = run(
            &f,
            tenant,
            if index % 2 == 0 { hidden_repo } else { repo },
            &pipeline,
            at(2_000 + index),
        );
        if index % 2 == 1 {
            visible.push(jobs[0]);
        }
    }
    let first = f
        .store
        .read(move |c| {
            dispatch::list_queue(
                c,
                Principal::new(reader, P::READ, Some(tenant), None),
                tenant,
                &[],
                1,
            )
        })
        .unwrap();
    assert_eq!(first.total, 2);
    assert_eq!(first.jobs.len(), 1);
    assert_eq!(first.jobs[0].job, visible[0]);
    let all = f
        .store
        .read(move |c| {
            dispatch::list_queue(
                c,
                Principal::new(reader, P::READ, Some(tenant), Some(repo)),
                tenant,
                &[],
                100,
            )
        })
        .unwrap();
    assert_eq!(all.total, 2);
    assert_eq!(
        all.jobs.iter().map(|job| job.job).collect::<Vec<_>>(),
        visible
    );
    let admin = f
        .store
        .read(move |c| {
            dispatch::list_queue(
                c,
                Principal::new(root, P::ALL, None, None),
                tenant,
                &[],
                100,
            )
        })
        .unwrap();
    assert_eq!(admin.total, 5);
    let no_ambient_access = f
        .store
        .read(move |c| {
            dispatch::list_queue(
                c,
                Principal::new(platform, P::ALL, None, None),
                tenant,
                &[],
                100,
            )
        })
        .unwrap();
    assert_eq!(no_ambient_access.total, 0);
    assert!(no_ambient_access.jobs.is_empty());
}

#[test]
fn the_fair_queue_serves_the_tenant_time_favours() {
    let f = fixture();
    let (other, other_repo) = other_tenant(&f, "beta");
    let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let (tenant, repo, pool) = (f.tenant, f.repo, f.pool);
    let backlog = "schema: 1
on: [push]
jobs:
  a:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB, disk: 1GiB }
    steps: [{ id: s, run: 'true' }]
  b:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB, disk: 1GiB }
    steps: [{ id: s, run: 'true' }]
";
    let (mine, _) = run(&f, tenant, repo, backlog, at(2_000));
    let (_, theirs) = run(
        &f,
        other,
        other_repo,
        single_job(1, "1GiB", "1GiB").as_str(),
        at(2_100),
    );
    let (first_job, second_job) = (named(&f, mine, "a"), named(&f, mine, "b"));
    let first = place(&f, w, pool, at(2_200)).unwrap();
    assert_eq!(first.tenant, tenant);
    assert_eq!(first.job, first_job);
    let second = place(&f, w, pool, at(2_300)).unwrap();
    assert_eq!(second.tenant, other);
    assert_eq!(second.job, theirs[0]);
    let third = place(&f, w, pool, at(2_400)).unwrap();
    assert_eq!(third.tenant, tenant);
    assert_eq!(third.job, second_job);
}

#[test]
fn a_waiting_large_job_keeps_its_path() {
    let (f, start) = (fixture(), UnixMillis::steady().0);
    let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let (tenant, repo, pool) = (f.tenant, f.repo, f.pool);
    let (_, first) = run(
        &f,
        tenant,
        repo,
        single_job(2, "2GiB", "2GiB").as_str(),
        at(start),
    );
    let (_, large) = run(
        &f,
        tenant,
        repo,
        single_job(8, "8GiB", "8GiB").as_str(),
        at(start + 100),
    );
    let (_, small) = run(
        &f,
        tenant,
        repo,
        single_job(1, "1GiB", "1GiB").as_str(),
        at(start + 200),
    );
    let offer = place(&f, w, pool, at(start + 300)).unwrap();
    assert_eq!(offer.job, first[0]);
    assert_eq!(place(&f, w, pool, at(start + 400)), None);
    assert_eq!(
        reason(&f, small[0], &[w]),
        WaitReason::FairnessHold(First::Larger)
    );
    finish(&f, w, &offer, at(start + 500));
    let placed = place(&f, w, pool, at(start + 1000)).unwrap();
    assert_eq!(placed.job, large[0]);
    assert_eq!(placed.cpu_millis, 8_000);
}

#[test]
fn pull_request_feedback_keeps_a_quarter_of_the_host() {
    let (f, start) = (fixture(), UnixMillis::steady().0);
    let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let (tenant, repo, pool) = (f.tenant, f.repo, f.pool);
    let (_, manual) = run(
        &f,
        tenant,
        repo,
        single_job(7, "7GiB", "7GiB").as_str(),
        at(start),
    );
    let (pr, pr_jobs) = run(
        &f,
        tenant,
        repo,
        single_job(4, "4GiB", "4GiB").as_str(),
        at(start + 100),
    );
    record_event(&f, tenant, repo, pr, "pull_request");
    let first = First::PullRequest;
    assert_eq!(reason(&f, manual[0], &[w]), WaitReason::FairnessHold(first));
    assert_eq!(
        told(&f, &[w]),
        [WaitReason::OwnFirst(first), WaitReason::FreeWorker]
    );
    let offer = place(&f, w, pool, at(start + 200)).unwrap();
    assert_eq!(offer.job, pr_jobs[0]);
}

/// A job that waits for a resource another job holds, maybe for hours, cannot start in the room kept for it.
#[test]
fn no_room_is_kept_for_a_job_that_waits_for_a_held_resource() {
    let locked = |cpu| {
        single_job(cpu, "2GiB", "2GiB").replace("    steps:", "    locks: [\"db\"]\n    steps:")
    };
    for (waiting, pull_request, other_cpu) in [(8, false, 1), (4, true, 6)] {
        let f = fixture();
        let (other, other_repo) = other_tenant(&f, "beta");
        let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
        let (tenant, repo, pool) = (f.tenant, f.repo, f.pool);
        let (_, holder) = run(&f, tenant, repo, &locked(1), at(2_000));
        assert_eq!(place(&f, w, pool, at(2_050)).unwrap().job, holder[0]);
        let (waiter, _) = run(&f, tenant, repo, &locked(waiting), at(2_100));
        if pull_request {
            record_event(&f, tenant, repo, waiter, "pull_request");
        }
        let (_, theirs) = run(
            &f,
            other,
            other_repo,
            &single_job(other_cpu, "2GiB", "2GiB"),
            at(2_200),
        );
        let offer = place(&f, w, pool, at(2_300));
        assert_eq!(offer.map(|offer| offer.job), Some(theirs[0]), "{waiting}");
    }
}

const MINUTE: i64 = 60_000;

fn another_repo(f: &Fixture, tenant: TenantId, name: &str) -> RepoId {
    let (repo, name) = (RepoId::new(), name.to_owned());
    f.store
        .writer()
        .write(move |tx| jobs::insert_repo(tx, tenant, repo, &name, NOW))
        .unwrap();
    repo
}

/// One worker of 12 cores with three jobs of 4 on it, of which one ends every minute, and always more of them waiting.
/// Says after how many minutes `job`, queued at the start, is offered.
fn minutes_in_the_stream(job: &str, others: &str, pull_requests: bool) -> Option<i64> {
    let f = fixture();
    let w = worker(&f, f.pool, 12_000, 40 << 30, 200 << 30, &[], None, &[]);
    let repos = ["a", "b", "c", "d"].map(|name| another_repo(&f, f.tenant, name));
    let arrives = |index: usize, now: i64| {
        let (id, _) = run(&f, f.tenant, repos[index % repos.len()], others, at(now));
        if pull_requests {
            record_event(&f, f.tenant, repos[index % repos.len()], id, "pull_request");
        }
    };
    let mut held = VecDeque::new();
    for index in 0..3 {
        arrives(index, 1_000);
        held.push_back(place(&f, w, f.pool, at(1_100)).unwrap());
    }
    let (_, wanted) = run(&f, f.tenant, f.repo, job, at(2_000));
    arrives(3, 2_100);
    arrives(4, 2_200);
    for minute in 1..60 {
        let now = 2_000 + minute * MINUTE;
        arrives(4 + minute as usize, now - 100);
        if let Some(ended) = held.pop_front() {
            finish(&f, w, &ended, at(now));
        }
        while let Some(offer) = place(&f, w, f.pool, at(now + 10)) {
            if offer.job == wanted[0] {
                return Some(minute);
            }
            held.push_back(offer);
        }
    }
    None
}

#[test]
fn a_push_starts_although_pull_requests_keep_coming() {
    let others = single_job(4, "8GiB", "2GiB");
    assert_eq!(minutes_in_the_stream(&others, &others, true), Some(3));
}

#[test]
fn a_job_of_any_size_starts_although_smaller_ones_keep_coming() {
    let others = single_job(4, "8GiB", "20GiB");
    for (what, job) in [
        ("memory", single_job(4, "34GiB", "2GiB")),
        ("disk", single_job(1, "1GiB", "190GiB")),
        ("cores", single_job(7, "1GiB", "2GiB")),
        ("a whole machine", single_job(12, "40GiB", "200GiB")),
    ] {
        for pull_requests in [false, true] {
            let minutes = minutes_in_the_stream(&job, &others, pull_requests);
            assert!(
                minutes.is_some_and(|m| m <= 9),
                "{what}, {pull_requests}: {minutes:?}"
            );
        }
    }
}

/// The path of a job that waits for one that takes hours is not kept all the time, nor is it when a second one came later
/// and would keep room in the pauses of the first.
#[test]
fn old_jobs_hold_a_worker_up_for_half_of_the_time() {
    for second in [false, true] {
        old_jobs_hold_a_worker_up(second);
    }
}

fn old_jobs_hold_a_worker_up(second: bool) {
    let f = fixture();
    let (other, other_repo) = other_tenant(&f, "beta");
    let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let (_, long) = run(
        &f,
        f.tenant,
        f.repo,
        &single_job(2, "2GiB", "2GiB"),
        at(1_000),
    );
    let held = place(&f, w, f.pool, at(1_100)).unwrap();
    assert_eq!(held.job, long[0]);
    let (third, third_repo) = other_tenant(&f, "gamma");
    run(
        &f,
        third,
        third_repo,
        &single_job(7, "2GiB", "2GiB"),
        at(2_000),
    );
    if second {
        let repo = another_repo(&f, third, "second");
        let job = single_job(7, "2GiB", "2GiB");
        run(&f, third, repo, &job, at(2_000 + 2 * MINUTE - 1));
    }
    let small = single_job(1, "1GiB", "1GiB");
    for (minute, starts) in [(3, false), (4, false), (5, true), (7, false), (10, true)] {
        let now = 2_000 + minute * MINUTE;
        let (_, job) = run(&f, other, other_repo, &small, at(now - 1_000));
        let offer = place(&f, w, f.pool, at(now));
        assert_eq!(offer.is_some(), starts, "after {minute} minutes, {second}");
        match offer {
            Some(offer) => finish(&f, w, &offer, at(now + 100)),
            None => cancel_job(&f, other, job[0], at(now + 100)),
        }
    }
}

/// The virtual machine around a job takes memory too, of the room that is kept and of the job that is to leave it.
#[test]
fn the_room_kept_for_an_old_job_holds_its_microvm() {
    use sentinel_protocol::negotiate::Capabilities as C;
    let f = fixture();
    let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let vms = C::OS_LINUX
        .union(C::ISOLATION_MICROVM)
        .union(C::MICROVM_DEFAULT);
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE workers SET capabilities = capabilities | ?1",
                [vms.0 as i64],
            )?;
            Ok(())
        })
        .unwrap();
    let job =
        |memory: &str, now| run(&f, f.tenant, f.repo, &single_job(1, memory, "1GiB"), now).1[0];
    let long = job("2650MiB", at(1_000));
    let held = place(&f, w, f.pool, at(1_100)).unwrap();
    assert_eq!(held.job, long);
    // Without the machine around it, there would be room for the small one beside both.
    let old = job("12GiB", at(2_000));
    let small = job("256MiB", at(3_000));
    assert_eq!(place(&f, w, f.pool, at(2_000 + 4 * MINUTE)), None);
    finish(&f, w, &held, at(2_000 + 4 * MINUTE + 100));
    let now = at(2_000 + 4 * MINUTE + 200);
    assert_eq!(place(&f, w, f.pool, now).unwrap().job, old);
    assert_eq!(place(&f, w, f.pool, now).unwrap().job, small);
}

#[test]
fn an_old_backlog_does_not_take_the_turn_of_a_quiet_organization() {
    let f = fixture();
    let (other, other_repo) = other_tenant(&f, "beta");
    let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    for index in 0..6 {
        run(
            &f,
            f.tenant,
            f.repo,
            &single_job(4, "2GiB", "2GiB"),
            at(1_000 + index),
        );
    }
    let mut held = VecDeque::new();
    for _ in 0..2 {
        held.push_back(place(&f, w, f.pool, at(2_000)).unwrap());
    }
    let now = 2_000 + 7 * MINUTE / 2;
    let (_, quiet) = run(
        &f,
        other,
        other_repo,
        &single_job(1, "1GiB", "1GiB"),
        at(now),
    );
    finish(&f, w, &held.pop_front().unwrap(), at(now + 100));
    assert_eq!(place(&f, w, f.pool, at(now + 200)).unwrap().job, quiet[0]);
}

#[test]
fn the_turn_goes_round_when_there_are_fewer_places_than_organizations() {
    for places in [1, 2] {
        let f = fixture();
        let w = worker(
            &f,
            f.pool,
            places * 4_000,
            16 << 30,
            20 << 30,
            &[],
            None,
            &[],
        );
        let (beta, gamma) = (other_tenant(&f, "beta"), other_tenant(&f, "gamma"));
        let another = another_repo(&f, f.tenant, "another");
        let job = single_job(4, "2GiB", "2GiB");
        for index in 0..6 {
            run(&f, f.tenant, f.repo, &job, at(1_000 + index));
            run(&f, beta.0, beta.1, &job, at(1_100 + index));
        }
        let (_, second) = run(&f, f.tenant, another, &job, at(1_900));
        run(&f, gamma.0, gamma.1, &job, at(2_000));
        let mut held = VecDeque::new();
        let mut served = Vec::new();
        for round in 0..8 {
            let now = 10_000 + round * 1_000;
            while let Some(offer) = place(&f, w, f.pool, at(now)) {
                served.push((offer.tenant, offer.job));
                held.push_back(offer);
            }
            finish(&f, w, &held.pop_front().unwrap(), at(now + 100));
        }
        let turn = |found: &dyn Fn(&(TenantId, JobId)) -> bool| served.iter().position(found);
        assert_eq!(turn(&|(tenant, _)| *tenant == gamma.0), Some(2), "{places}");
        // Its repositories take turns as well.
        assert!(
            turn(&|(_, job)| *job == second[0]).is_some_and(|at| at <= 4),
            "{places}"
        );
    }
}

#[test]
fn what_an_old_job_holds_up_is_told_so() {
    let f = fixture();
    let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let start = UnixMillis::steady().0 - 7 * MINUTE / 2;
    let of = |cpu, now| run(&f, f.tenant, f.repo, &single_job(cpu, "1GiB", "1GiB"), now).1[0];
    of(3, at(start));
    let held = place(&f, w, f.pool, at(start + 10)).unwrap();
    let old = of(6, at(start + 20));
    let young = of(1, at(start + 3 * MINUTE));
    let now = UnixMillis::steady();
    assert_eq!(place(&f, w, f.pool, now), None);
    assert_eq!(reason(&f, old, &[w]), WaitReason::Capacity);
    assert_eq!(
        reason(&f, young, &[w]),
        WaitReason::FairnessHold(First::Older)
    );
    assert_eq!(
        told(&f, &[w]),
        [WaitReason::OwnJobs, WaitReason::OwnFirst(First::Older)]
    );
    finish(&f, w, &held, now);
    assert_eq!(place(&f, w, f.pool, now).unwrap().job, old);
    assert_eq!(place(&f, w, f.pool, now).unwrap().job, young);
}

fn bound(f: &Fixture, pool: PoolId, percent: i64) {
    f.store
        .writer()
        .write(move |tx| tenancy::bound_pool(tx, Authority::HostLocal, pool, percent))
        .unwrap();
}

fn bound_repo(f: &Fixture, repo: RepoId, percent: Option<i64>) {
    f.store
        .writer()
        .write(move |tx| tenancy::bound_repository(tx, Authority::HostLocal, repo, percent, NOW))
        .unwrap();
}

fn cores_of(offers: &[dispatch::Offer]) -> i64 {
    offers.iter().map(|offer| offer.cpu_millis).sum()
}

#[test]
fn one_repository_leaves_room_for_whoever_comes_next() {
    let f = fixture();
    bound(&f, f.pool, 67);
    let w = worker(&f, f.pool, 12_000, 40 << 30, 200 << 30, &[], None, &[]);
    let (_, jobs) = run(&f, f.tenant, f.repo, &n_jobs(3, "4", ""), at(1_000));
    let held = fill_all(&f, w, f.pool, at(1_010));
    assert_eq!(cores_of(&held), 8_000, "while nobody else waits, too");
    assert_eq!(
        reason(&f, jobs[2], &[w]),
        WaitReason::Bound(Bound::Cpu {
            organization: false,
            held: 8_000,
            most: 8_040
        })
    );
    assert_eq!(
        reason(&f, jobs[2], &[w]).text(),
        "this repository already uses 8 of its 8 cores on a worker"
    );
    assert_eq!(told(&f, &[w]), [reason(&f, jobs[2], &[w])]);
    let (other, repo) = other_tenant(&f, "quiet");
    let (_, next) = run(&f, other, repo, &single_job(4, "4GiB", "2GiB"), at(2_000));
    assert_eq!(place(&f, w, f.pool, at(2_010)).unwrap().job, next[0]);
    finish(&f, w, &held[0], at(3_000));
    assert_eq!(place(&f, w, f.pool, at(3_010)).unwrap().job, jobs[2]);
}

#[test]
fn memory_is_bounded_like_cores_and_a_repository_can_have_its_own_bound() {
    let f = fixture();
    bound_repo(&f, f.repo, Some(50));
    let w = worker(&f, f.pool, 12_000, 40 << 30, 200 << 30, &[], None, &[]);
    let jobs: Vec<JobId> = (0..4)
        .map(|n| {
            run(
                &f,
                f.tenant,
                f.repo,
                &single_job(1, "12GiB", "2GiB"),
                at(1_000 + n),
            )
            .1[0]
        })
        .collect();
    assert_eq!(fill_all(&f, w, f.pool, at(1_010)).len(), 1);
    assert!(
        reason(&f, jobs[1], &[w])
            .text()
            .starts_with("this repository already uses 12 GiB of its 19.99 GiB of memory"),
        "{}",
        reason(&f, jobs[1], &[w]).text()
    );
    bound_repo(&f, f.repo, None);
    assert_eq!(fill_all(&f, w, f.pool, at(1_020)).len(), 2);
}

/// Judged by what they ask for, both would be within the bound.
#[test]
fn a_repository_holds_what_its_microvms_take_and_not_what_its_jobs_ask_for() {
    use Capabilities as C;
    let f = fixture();
    bound(&f, f.pool, 67);
    let w = worker(&f, f.pool, 12_000, 40 << 30, 200 << 30, &[], None, &[]);
    let vms = C::OS_LINUX
        .union(C::ISOLATION_MICROVM)
        .union(C::MICROVM_DEFAULT);
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE workers SET capabilities = capabilities | ?1",
                [vms.0 as i64],
            )?;
            Ok(())
        })
        .unwrap();
    let jobs: Vec<JobId> = (0..2)
        .map(|n| {
            run(
                &f,
                f.tenant,
                f.repo,
                &single_job(1, "13GiB", "2GiB"),
                at(1_000 + n),
            )
            .1[0]
        })
        .collect();
    assert_eq!(fill_all(&f, w, f.pool, at(1_010)).len(), 1);
    assert_matches!(
        reason(&f, jobs[1], &[w]),
        WaitReason::Bound(Bound::Memory { organization: false, held, .. }) if held > 13 << 30
    );
}

#[test]
fn a_job_larger_than_the_bound_runs_when_nothing_else_of_its_repository_does() {
    let f = fixture();
    bound(&f, f.pool, 67);
    let w = worker(&f, f.pool, 12_000, 40 << 30, 200 << 30, &[], None, &[]);
    let (_, small) = run(
        &f,
        f.tenant,
        f.repo,
        &single_job(1, "1GiB", "2GiB"),
        at(1_000),
    );
    let first = place(&f, w, f.pool, at(1_010)).unwrap();
    assert_eq!(first.job, small[0]);
    let (_, large) = run(
        &f,
        f.tenant,
        f.repo,
        &single_job(11, "30GiB", "2GiB"),
        at(1_020),
    );
    assert_eq!(place(&f, w, f.pool, at(1_030)), None);
    finish(&f, w, &first, at(2_000));
    assert_eq!(place(&f, w, f.pool, at(2_010)).unwrap().job, large[0]);
}

/// Otherwise something small of the repository would always run, and the large job never.
#[test]
fn small_jobs_of_a_repository_do_not_keep_its_large_one_out_for_ever() {
    for organization in [false, true] {
        let f = fixture();
        bound(&f, f.pool, 67);
        let w = worker(&f, f.pool, 12_000, 40 << 30, 200 << 30, &[], None, &[]);
        let small = if organization {
            let repo = another_repo(&f, f.tenant, "small");
            bound_repo(&f, f.repo, Some(100));
            repo
        } else {
            f.repo
        };
        let mut held = VecDeque::new();
        let arrives = |now| run(&f, f.tenant, small, &single_job(2, "1GiB", "2GiB"), at(now));
        for n in 0..3 {
            arrives(1_000 + n);
            held.push_back(place(&f, w, f.pool, at(1_100)).unwrap());
        }
        let (_, large) = run(
            &f,
            f.tenant,
            f.repo,
            &single_job(11, "30GiB", "2GiB"),
            at(2_000),
        );
        let started = (1..60).find(|minute| {
            let now = 2_000 + minute * MINUTE;
            arrives(now - 100);
            if let Some(ended) = held.pop_front() {
                finish(&f, w, &ended, at(now));
            }
            while let Some(offer) = place(&f, w, f.pool, at(now + 10)) {
                if offer.job == large[0] {
                    return true;
                }
                held.push_back(offer);
            }
            false
        });
        assert!(
            started.is_some_and(|m| m <= 12),
            "{organization}: {started:?}"
        );
    }
}

#[test]
fn a_repository_alone_in_its_organizations_pool_has_all_of_it() {
    let f = fixture();
    let (tenant, repo, pool) = isolated_tenant(&f, "alone");
    let w = worker(&f, pool, 12_000, 40 << 30, 200 << 30, &[], None, &[]);
    bound(&f, pool, 67);
    let quiet = another_repo(&f, tenant, "quiet");
    let day = 24 * 60 * MINUTE;
    let now = 100 * day;
    run(
        &f,
        tenant,
        quiet,
        &single_job(1, "1GiB", "2GiB"),
        at(now - 8 * day),
    );
    let once = place(&f, w, pool, at(now - 8 * day)).unwrap();
    finish(&f, w, &once, at(now - 8 * day + 10));
    run(&f, tenant, repo, &n_jobs(3, "4", ""), at(now));
    let held = fill_all(&f, w, pool, at(now + 10));
    assert_eq!(cores_of(&held), 12_000, "the other ran nothing for a week");
    run(
        &f,
        tenant,
        quiet,
        &single_job(1, "1GiB", "2GiB"),
        at(now + 20),
    );
    run(&f, tenant, repo, &n_jobs(3, "4", ""), at(now + 30));
    for offer in &held {
        finish(&f, w, offer, at(now + 40));
    }
    assert_eq!(cores_of(&fill_all(&f, w, pool, at(now + 60))), 9_000);
}

#[test]
fn an_organization_is_bounded_in_a_pool_it_shares_and_not_within_its_share() {
    let f = fixture();
    bound(&f, f.pool, 67);
    let w = worker(&f, f.pool, 12_000, 40 << 30, 200 << 30, &[], None, &[]);
    let repos = ["a", "b", "c"].map(|name| another_repo(&f, f.tenant, name));
    let jobs = repos.map(|repo| {
        run(
            &f,
            f.tenant,
            repo,
            &single_job(4, "4GiB", "2GiB"),
            at(1_000),
        )
        .1[0]
    });
    let held = fill_all(&f, w, f.pool, at(1_010));
    assert_eq!(cores_of(&held), 8_000);
    let left = jobs
        .into_iter()
        .find(|job| held.iter().all(|offer| offer.job != *job))
        .unwrap();
    assert_eq!(
        reason(&f, left, &[w]).text(),
        "this organization already uses 8 of its 8 cores on a worker"
    );
    let (other, theirs) = other_tenant(&f, "other");
    let (_, next) = run(&f, other, theirs, &single_job(4, "4GiB", "2GiB"), at(1_020));
    assert_eq!(place(&f, w, f.pool, at(1_030)).unwrap().job, next[0]);

    let f = fixture();
    bound(&f, f.pool, 50);
    let w = worker(&f, f.pool, 12_000, 40 << 30, 200 << 30, &[], None, &[]);
    grant_share(&f, f.tenant, Some(share(8, 20, 100))).unwrap();
    let second = another_repo(&f, f.tenant, "second");
    run(&f, f.tenant, f.repo, &n_jobs(6, "1", ""), at(1_000));
    let held = fill_all(&f, w, f.pool, at(1_010));
    assert_eq!(cores_of(&held), 6_000, "alone in its share");
    for offer in &held {
        finish(&f, w, offer, at(1_020));
    }
    for repo in [f.repo, second] {
        run(&f, f.tenant, repo, &n_jobs(6, "1", ""), at(1_100));
    }
    let held = fill_all(&f, w, f.pool, at(1_110));
    assert_eq!(cores_of(&held), 8_000, "half of the share for each");
    assert_eq!(cores_of(&held[..4]) + cores_of(&held[4..]), 8_000);
}

/// Cores kept free for a pull request that its own repository keeps out would serve nobody.
#[test]
fn nobody_makes_room_for_what_the_bound_keeps_out() {
    let f = fixture();
    bound(&f, f.pool, 67);
    let w = worker(&f, f.pool, 12_000, 40 << 30, 200 << 30, &[], None, &[]);
    let (other, theirs) = other_tenant(&f, "other");
    for pull_request in [true, false] {
        let cpu = if pull_request { 4 } else { 8 };
        let mut held = Vec::new();
        for n in 0..3 {
            let (id, _) = run(
                &f,
                f.tenant,
                f.repo,
                &single_job(cpu, "4GiB", "2GiB"),
                at(1_000 + n),
            );
            if pull_request {
                record_event(&f, f.tenant, f.repo, id, "pull_request");
            }
        }
        held.extend(fill_all(&f, w, f.pool, at(1_010)));
        assert_eq!(cores_of(&held), 8_000);
        let (_, push) = run(&f, other, theirs, &single_job(3, "4GiB", "2GiB"), at(1_020));
        let started = place(&f, w, f.pool, at(1_030)).unwrap();
        assert_eq!(started.job, push[0], "{pull_request}");
        held.push(started);
        while !held.is_empty() {
            for offer in std::mem::take(&mut held) {
                finish(&f, w, &offer, at(1_040));
            }
            held = fill_all(&f, w, f.pool, at(1_050));
        }
    }
}

/// The most a repository holds, for pushes and for pull requests, beside a pull request of somebody else that waits.
#[test]
fn a_job_that_would_fit_alone_starts_on_a_machine_of_any_size() {
    for (cores, memory, most) in [(12, 40, 8), (6, 10, 4), (1, 4, 1)] {
        for pull_request in [false, true] {
            for asked in 1..=cores {
                let f = fixture();
                bound(&f, f.pool, 67);
                let w = worker(
                    &f,
                    f.pool,
                    i64::from(cores) * 1_000,
                    memory << 30,
                    200 << 30,
                    &[],
                    None,
                    &[],
                );
                let (other, theirs) = other_tenant(&f, "other");
                let waits = |tenant, repo, cpu, now, pull: bool| {
                    let (id, jobs) =
                        run(&f, tenant, repo, &single_job(cpu, "1GiB", "2GiB"), at(now));
                    if pull {
                        record_event(&f, tenant, repo, id, "pull_request");
                    }
                    jobs[0]
                };
                // As many of one core as start, then the one in question, and a stream of somebody else's.
                let mut held = VecDeque::new();
                for n in 0..cores {
                    waits(f.tenant, f.repo, 1, 1_000 + i64::from(n), pull_request);
                }
                held.extend(fill_all(&f, w, f.pool, at(1_100)));
                assert_eq!(held.len(), most, "{cores} cores, {pull_request}");
                let wanted = waits(f.tenant, f.repo, asked, 1_200, pull_request);
                let started = (1..60).find(|minute| {
                    let now = 2_000 + minute * MINUTE;
                    waits(other, theirs, 1, now - 100, true);
                    if let Some(ended) = held.pop_front() {
                        finish(&f, w, &ended, at(now));
                    }
                    while let Some(offer) = place(&f, w, f.pool, at(now + 10)) {
                        if offer.job == wanted {
                            return true;
                        }
                        held.push_back(offer);
                    }
                    false
                });
                assert!(
                    started.is_some_and(|m| m <= 35),
                    "{asked} of {cores} cores, {pull_request}: {started:?}"
                );
            }
        }
    }
}

#[test]
fn a_shared_host_is_not_oversubscribed_by_two_identities() {
    let f = fixture();
    let w1 = worker(&f, f.pool, 4_000, 8 << 30, 20 << 30, &[], Some(HOST), &[]);
    let w2 = worker(&f, f.pool, 4_000, 8 << 30, 20 << 30, &[], Some(HOST), &[]);
    let (tenant, repo, pool) = (f.tenant, f.repo, f.pool);
    let (run_id, _) = run(
        &f,
        tenant,
        repo,
        "schema: 1
on: [push]
jobs:
  a:
    image: alpine:3
    resources: { cpu: 3, memory: 4GiB }
    steps: [{ id: s, run: 'true' }]
  b:
    image: alpine:3
    resources: { cpu: 2, memory: 4GiB }
    steps: [{ id: s, run: 'true' }]
",
        at(2_000),
    );
    let (job_a, job_b) = (named(&f, run_id, "a"), named(&f, run_id, "b"));
    let first = place(&f, w1, pool, at(2_100)).unwrap();
    assert_eq!(first.job, job_a);
    let free1 = f
        .store
        .read(move |c| dispatch::free_capacity(c, w1))
        .unwrap();
    let free2 = f
        .store
        .read(move |c| dispatch::free_capacity(c, w2))
        .unwrap();
    assert_eq!(free1.cpu_millis, 1_000);
    assert_eq!(free2.cpu_millis, 1_000);
    assert_eq!(free1.memory_bytes, 4 << 30);
    assert_eq!(place(&f, w2, pool, at(2_200)), None);
    assert_eq!(reason(&f, job_b, &[w2]), WaitReason::Capacity);
}

const GIB: i64 = 1 << 30;

fn share(cores: i64, memory: i64, disk: i64) -> Capacity {
    Capacity {
        cpu_millis: cores * 1_000,
        memory_bytes: memory * GIB,
        disk_bytes: disk * GIB,
    }
}

fn grant_share(f: &Fixture, tenant: TenantId, share: Option<Capacity>) -> Result<(), Error> {
    let pool = f.pool;
    f.store.writer().write(move |tx| {
        tenancy::grant_pool_share(tx, Authority::HostLocal, pool, tenant, share, NOW)
    })
}

/// What a member who does not administer the platform is told, in the order of the queue.
fn told(f: &Fixture, connected: &[WorkerId]) -> Vec<WaitReason> {
    let (root, tenant, member) = (f.root, f.tenant, UserId::new());
    f.store
        .writer()
        .write(move |tx| {
            provisioning::insert_human(tx, member, "Member", false, NOW)?;
            let admin = Principal::new(root, P::ALL, None, None);
            auth::set_membership(tx, admin, tenant, member, Role::TenantAdmin)
        })
        .unwrap();
    let page = f
        .store
        .read(|c| {
            let member = Principal::new(member, P::ALL, None, None);
            dispatch::list_queue(c, member, tenant, connected, 100)
        })
        .unwrap();
    page.jobs.into_iter().map(|job| job.reason).collect()
}

#[test]
fn a_member_is_told_the_same_of_a_wait_whatever_another_organization_does() {
    let told_beside = |theirs: &[(u32, &str)]| {
        let (f, start) = (fixture(), UnixMillis::steady().0);
        let (other, other_repo) = other_tenant(&f, "beta");
        let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
        for (cpu, memory) in theirs {
            let job = single_job(*cpu, memory, "1GiB");
            run(&f, other, other_repo, &job, at(start + 500));
            place(&f, w, f.pool, at(start + 600));
        }
        for cpu in [2, 7, 9] {
            let job = single_job(cpu, "1GiB", "1GiB");
            run(&f, f.tenant, f.repo, &job, at(start + i64::from(cpu)));
        }
        // The workers of two fixtures have other identifiers.
        let words = |reasons: Vec<WaitReason>| -> Vec<String> {
            reasons.iter().map(WaitReason::text).collect()
        };
        (words(told(&f, &[w])), words(told(&f, &[])))
    };
    let alone = told_beside(&[]);
    assert_eq!(alone.0[..2], ["waiting for a free worker"; 2]);
    assert!(alone.0[2].contains("no worker is large enough"));
    // The machine is full; a large job of theirs goes first; both.
    for theirs in [
        &[(8, "8GiB")][..],
        &[(1, "1GiB"), (8, "8GiB")],
        &[(8, "8GiB"), (8, "8GiB")],
    ] {
        assert_eq!(told_beside(theirs), alone, "{theirs:?}");
    }
}

#[test]
fn a_member_is_told_that_a_worker_is_held_off_only_if_nobody_else_uses_it() {
    let f = fixture();
    let (pool, tenant) = (PoolId::new(), f.tenant);
    f.store
        .writer()
        .write(move |tx| {
            let kind = PoolKind::Dedicated(tenant);
            tenancy::create_pool(tx, Authority::HostLocal, pool, "own", kind, NOW)
        })
        .unwrap();
    let of = |pool| worker(&f, pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let (shared, own) = (of(f.pool), of(pool));
    run(
        &f,
        f.tenant,
        f.repo,
        &single_job(1, "1GiB", "1GiB"),
        at(2_000),
    );
    let until = UnixMillis::steady().0 + 60_000;
    f.store
        .writer()
        .write(move |tx| Ok(tx.execute("UPDATE workers SET held_off_until_ms = ?1", [until])?))
        .unwrap();
    assert_eq!(told(&f, &[shared]), [WaitReason::FreeWorker]);
    assert_matches!(&told(&f, &[own])[..], [WaitReason::HeldOff(on)] if on.named[0].id == own && on.named.len() == 1);
    let seen = |worker, member| {
        f.store
            .read(|c| views::worker_load(c, worker, member))
            .unwrap()
            .held_off_until
    };
    let member = Some((tenant, None));
    assert_eq!(
        (seen(shared, member), seen(own, member)),
        (None, Some(until))
    );
    assert_eq!(seen(shared, None), Some(until));
}

#[test]
fn a_member_is_told_when_its_own_jobs_use_the_workers() {
    let f = fixture();
    let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    for ms in [2_000, 2_100] {
        run(&f, f.tenant, f.repo, &single_job(6, "1GiB", "1GiB"), at(ms));
    }
    place(&f, w, f.pool, at(2_200)).unwrap();
    assert_eq!(told(&f, &[w]), [WaitReason::OwnJobs]);
}

#[test]
fn a_share_is_there_whatever_the_others_run_and_is_never_exceeded() {
    let f = fixture();
    let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let (other, other_repo) = other_tenant(&f, "beta");
    assert_matches!(
        grant_share(&f, f.tenant, Some(share(3, 6, 8))),
        Err(Error::InvalidInput(tenancy::SHARE_FOR_ALL))
    );
    let (pool, tenant) = (f.pool, f.tenant);
    f.store
        .writer()
        .write(move |tx| tenancy::revoke_pool_grant(tx, Authority::HostLocal, pool, tenant, NOW))
        .unwrap();
    grant_share(&f, other, Some(share(5, 10, 12))).unwrap();
    assert_matches!(
        grant_share(&f, f.tenant, None),
        Err(Error::InvalidInput(tenancy::SHARE_FOR_ALL))
    );
    assert_matches!(
        grant_share(&f, f.tenant, Some(share(4, 6, 8))),
        Err(Error::InvalidInput(tenancy::SHARES_TOO_LARGE))
    );
    grant_share(&f, f.tenant, Some(share(3, 6, 8))).unwrap();

    let one = single_job(1, "1GiB", "1GiB");
    for ms in 0..8 {
        run(&f, other, other_repo, &one, at(2_000 + ms));
        run(&f, f.tenant, f.repo, &one, at(3_000 + ms));
    }
    let mut placed = (0, 0);
    while let Some(offer) = place(&f, w, f.pool, at(4_000)) {
        if offer.tenant == f.tenant {
            placed.0 += 1;
        } else {
            assert_eq!(offer.tenant, other);
            placed.1 += 1;
        }
    }
    assert_eq!(placed, (3, 5));
    assert_eq!(told(&f, &[w]), vec![WaitReason::OwnJobs; 5]);

    // The worker is as large as the share, to the pipeline and to the reader.
    run(
        &f,
        f.tenant,
        f.repo,
        &single_job(4, "1GiB", "1GiB"),
        at(5_000),
    );
    assert_matches!(
        told(&f, &[w]).last(),
        Some(WaitReason::NoMatchingWorker { closest: Some((_, 3_000, memory)), .. }) if *memory == 6 * GIB
    );
    let seen = f
        .store
        .read(|c| sentinel_store::views::worker_load(c, w, Some((f.tenant, Some(share(3, 6, 8))))))
        .unwrap();
    assert_eq!(seen.capacity, share(3, 6, 8));
    assert_eq!(seen.free, share(0, 3, 5));
    assert_eq!((seen.held_attempts, seen.held.cpu_millis), (3, 3_000));
}

#[test]
fn a_pool_is_shared_out_at_once_or_not_at_all() {
    let f = fixture();
    let (other, _) = other_tenant(&f, "beta");
    worker(&f, f.pool, 12_000, 32 << 30, 40 << 30, &[], None, &[]);
    let pool = f.pool;
    let out = |shares: Vec<(TenantId, Capacity)>| {
        f.store
            .writer()
            .write(move |tx| tenancy::share_pool_out(tx, Authority::HostLocal, pool, &shares, NOW))
    };
    let share_of = |tenant| {
        f.store
            .read(|c| tenancy::pools_for_tenant(c, Authority::HostLocal, tenant))
            .unwrap()
            .into_iter()
            .find(|p| p.id == pool)
            .unwrap()
            .share
    };
    let (half, quarter) = (share(6, 16, 20), share(3, 8, 10));
    out(vec![(f.tenant, half), (other, quarter)]).unwrap();
    assert_eq!(
        (share_of(f.tenant), share_of(other)),
        (Some(half), Some(quarter))
    );

    // Left out, a stranger, twice the same, and more than there is: nothing changes.
    let stranger = TenantId::new();
    for (wrong, said) in [
        (vec![(f.tenant, half)], tenancy::SHARE_FOR_ALL),
        (
            vec![(f.tenant, half), (stranger, half)],
            tenancy::SHARE_FOR_ALL,
        ),
        (
            vec![(f.tenant, half), (f.tenant, half)],
            tenancy::SHARE_FOR_ALL,
        ),
        (
            vec![(f.tenant, half), (other, share(7, 16, 20))],
            tenancy::SHARES_TOO_LARGE,
        ),
    ] {
        assert_matches!(out(wrong), Err(Error::InvalidInput(why)) if why == said);
    }
    assert_eq!(
        (share_of(f.tenant), share_of(other)),
        (Some(half), Some(quarter))
    );

    out(Vec::new()).unwrap();
    assert_eq!((share_of(f.tenant), share_of(other)), (None, None));
}

#[test]
fn a_share_is_one_of_the_machine_however_many_workers_run_on_it() {
    let f = fixture();
    let on_host = || worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], Some(HOST), &[]);
    let (w1, w2) = (on_host(), on_host());
    let (other, other_repo) = other_tenant(&f, "beta");
    let (pool, tenant) = (f.pool, f.tenant);
    f.store
        .writer()
        .write(move |tx| tenancy::revoke_pool_grant(tx, Authority::HostLocal, pool, tenant, NOW))
        .unwrap();
    for tenant in [other, tenant] {
        grant_share(&f, tenant, Some(share(4, 8, 10))).unwrap();
    }
    let one = single_job(1, "1GiB", "1GiB");
    for ms in 0..8 {
        run(&f, other, other_repo, &one, at(2_000 + ms));
    }
    let fill = || {
        [w1, w2]
            .iter()
            .flat_map(|w| std::iter::from_fn(|| place(&f, *w, f.pool, at(4_000))))
            .count()
    };
    assert_eq!(fill(), 4, "one share, not one for each worker");
    for ms in 0..8 {
        run(&f, f.tenant, f.repo, &one, at(3_000 + ms));
    }
    assert_eq!(fill(), 4, "the other half is still there");
}

#[test]
fn that_a_machine_is_shared_is_said_only_to_who_has_two_shares_of_it() {
    let f = fixture();
    let (other, _) = other_tenant(&f, "beta");
    let (pool, tenant, root) = (f.pool, f.tenant, f.root);
    let (one, both) = (UserId::new(), UserId::new());
    f.store
        .writer()
        .write(move |tx| {
            tenancy::revoke_pool_grant(tx, Authority::HostLocal, pool, tenant, NOW)?;
            let admin = Principal::new(root, P::ALL, None, None);
            for (user, name) in [(one, "One"), (both, "Both")] {
                provisioning::insert_human(tx, user, name, false, NOW)?;
                auth::set_membership(tx, admin, tenant, user, Role::Reader)?;
            }
            auth::set_membership(tx, admin, other, both, Role::Reader)
        })
        .unwrap();
    for tenant in [other, tenant] {
        grant_share(&f, tenant, Some(share(4, 8, 10))).unwrap();
    }
    let knows = |user, only| {
        let reader = Principal::new(user, P::ALL, only, None);
        f.store
            .read(|c| tenancy::has_another_share(c, reader, pool, tenant))
            .unwrap()
    };
    assert!(knows(both, None));
    assert!(!knows(one, None));
    assert!(
        !knows(both, Some(tenant)),
        "a credential of one organization"
    );
}

/// A large job of one organization reserves a path in its own share only.
#[test]
fn a_large_job_holds_back_nobody_with_a_share_of_their_own() {
    let f = fixture();
    grant_share(&f, f.tenant, Some(share(2, 4, 8))).unwrap();
    let w = worker(&f, f.pool, 12_000, 32 << 30, 40 << 30, &[], None, &[]);
    let pool = f.pool;
    let (root, other, repo) = (f.root, TenantId::new(), RepoId::new());
    f.store
        .writer()
        .write(move |tx| {
            let admin = Principal::new(root, P::ALL, None, None);
            let slug = Namespace::parse("beta").unwrap();
            auth::create_namespace(tx, admin, other, slug, NamespaceKind::Organization, NOW)?;
            jobs::insert_repo(tx, other, repo, "app", NOW)?;
            let share = Some(share(10, 28, 32));
            tenancy::grant_pool_share(tx, Authority::HostLocal, pool, other, share, NOW)
        })
        .unwrap();
    run(&f, other, repo, &single_job(4, "1GiB", "1GiB"), at(2_000));
    assert_eq!(place(&f, w, pool, at(2_100)).unwrap().tenant, other);
    run(&f, other, repo, &single_job(10, "1GiB", "1GiB"), at(2_200));
    let (_, small) = run(
        &f,
        f.tenant,
        f.repo,
        &single_job(1, "1GiB", "1GiB"),
        at(2_300),
    );
    assert_eq!(place(&f, w, pool, at(2_400)).unwrap().job, small[0]);
}

fn free(f: &Fixture, w: WorkerId) -> Capacity {
    f.store
        .read(move |c| dispatch::free_capacity(c, w))
        .unwrap()
}

/// A worker states its size again, as a heartbeat does after its caches, mirrors and images changed what is free.
fn restate(f: &Fixture, w: WorkerId, size: Capacity) {
    f.store
        .writer()
        .write(move |tx| dispatch::report_capacity(tx, w, size))
        .unwrap();
}

fn state_host(f: &Fixture, w: WorkerId, host: [u8; 16]) {
    f.store
        .writer()
        .write(move |tx| {
            dispatch::report_profile(
                tx,
                w,
                &dispatch::ReportedProfile {
                    labels: &[],
                    host_id: Some(host),
                    avail_images: &[],
                    cache_bytes: Some(0),
                    load_ns: Some(0),
                },
            )
        })
        .unwrap();
}

#[test]
fn a_shared_hosts_disk_is_reserved_once_across_identities_and_follows_its_measurement() {
    const GIB: i64 = 1 << 30;
    let size = |disk: i64| Capacity {
        cpu_millis: 8_000,
        memory_bytes: 16 << 30,
        disk_bytes: disk,
    };
    let f = fixture();
    let w1 = worker(&f, f.pool, 8_000, 16 << 30, 20 * GIB, &[], Some(HOST), &[]);
    let w2 = worker(&f, f.pool, 8_000, 16 << 30, 20 * GIB, &[], Some(HOST), &[]);
    let (run_id, _) = run(
        &f,
        f.tenant,
        f.repo,
        "schema: 1
on: [push]
jobs:
  a:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB, disk: 12GiB }
    steps: [{ id: s, run: 'true' }]
  b:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB, disk: 12GiB }
    steps: [{ id: s, run: 'true' }]
",
        at(2_000),
    );
    let (job_a, job_b) = (named(&f, run_id, "a"), named(&f, run_id, "b"));
    assert_eq!(place(&f, w1, f.pool, at(2_100)).unwrap().job, job_a);
    // The second identity measures the same disk: the first one's reservation is already taken from it.
    assert_eq!(free(&f, w2).disk_bytes, 8 * GIB);
    assert_eq!(place(&f, w2, f.pool, at(2_200)), None);
    assert_eq!(reason(&f, job_b, &[w2]), WaitReason::Capacity);
    // Caches, mirrors and images grow and a heartbeat reports less room: the host has less, for both identities.
    restate(&f, w1, size(16 * GIB));
    restate(&f, w2, size(16 * GIB));
    assert_eq!(free(&f, w1).disk_bytes, 4 * GIB);
    assert_eq!(free(&f, w2).disk_bytes, 4 * GIB);
    assert_eq!(place(&f, w2, f.pool, at(2_300)), None);
    // Space returns; the second identity places the job without any other change.
    restate(&f, w2, size(30 * GIB));
    assert_eq!(free(&f, w2).disk_bytes, 18 * GIB);
    assert_eq!(place(&f, w2, f.pool, at(2_400)).unwrap().job, job_b);
    // The first identity's figure is smaller than what the host now holds, so it offers nothing more.
    assert_eq!(free(&f, w1).disk_bytes, 16 * GIB - 24 * GIB);
}

#[test]
fn identities_stating_one_machine_on_different_architectures_are_different_hosts() {
    let f = fixture();
    let size = (4_000, 8 << 30, 20 << 30);
    let intel = worker_on(
        &f,
        f.pool,
        size,
        &[],
        Some(HOST),
        &[],
        Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
        Arch::X86_64,
    );
    let arm = worker_on(
        &f,
        f.pool,
        size,
        &[],
        Some(HOST),
        &[],
        Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
        Arch::Aarch64,
    );
    // The same machine id on both is a cloned image or a claim, not one machine: neither pays for the other.
    let (run_id, _) = run(
        &f,
        f.tenant,
        f.repo,
        &single_job(3, "4GiB", "1GiB"),
        at(2_000),
    );
    let job = named(&f, run_id, "one");
    assert_eq!(place(&f, intel, f.pool, at(2_100)).unwrap().job, job);
    assert_eq!(free(&f, intel).cpu_millis, 1_000);
    assert_eq!(free(&f, arm).cpu_millis, 4_000);
    assert_eq!(free(&f, arm).disk_bytes, 20 << 30);
    // Another identity on the first machine still shares it.
    let sibling = worker(&f, f.pool, 4_000, 8 << 30, 20 << 30, &[], Some(HOST), &[]);
    assert_eq!(free(&f, sibling).cpu_millis, 1_000);
}

#[test]
fn an_identity_whose_machine_key_changed_is_no_longer_charged_for_the_old_one() {
    let f = fixture();
    let w1 = worker(&f, f.pool, 4_000, 8 << 30, 20 << 30, &[], Some(HOST), &[]);
    let w2 = worker(&f, f.pool, 4_000, 8 << 30, 20 << 30, &[], Some(HOST), &[]);
    let (run_id, _) = run(
        &f,
        f.tenant,
        f.repo,
        &single_job(3, "4GiB", "1GiB"),
        at(2_000),
    );
    assert_eq!(
        place(&f, w1, f.pool, at(2_100)).unwrap().job,
        named(&f, run_id, "one")
    );
    assert_eq!(free(&f, w2).cpu_millis, 1_000);
    // The second identity restarts on a rebooted or cloned machine and states its new key.
    state_host(&f, w2, [9u8; 16]);
    assert_eq!(free(&f, w2).cpu_millis, 4_000);
    assert_eq!(free(&f, w1).cpu_millis, 1_000);
    // Stating the old key again joins the old machine's identities again.
    state_host(&f, w2, HOST);
    assert_eq!(free(&f, w2).cpu_millis, 1_000);
}

#[test]
fn identities_that_state_no_machine_are_each_accounted_alone() {
    let f = fixture();
    let w1 = worker(&f, f.pool, 4_000, 8 << 30, 20 << 30, &[], None, &[]);
    let w2 = worker(&f, f.pool, 4_000, 8 << 30, 20 << 30, &[], None, &[]);
    let (run_id, _) = run(
        &f,
        f.tenant,
        f.repo,
        &single_job(3, "4GiB", "1GiB"),
        at(2_000),
    );
    assert_eq!(
        place(&f, w1, f.pool, at(2_100)).unwrap().job,
        named(&f, run_id, "one")
    );
    assert_eq!(free(&f, w2).cpu_millis, 4_000);
}

#[test]
fn drain_stops_new_offers_until_undrained() {
    let f = fixture();
    let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let (tenant, repo, pool) = (f.tenant, f.repo, f.pool);
    let (_, ids) = run(
        &f,
        tenant,
        repo,
        single_job(1, "1GiB", "1GiB").as_str(),
        at(2_000),
    );
    f.store
        .writer()
        .write(move |tx| workers::drain(tx, Authority::HostLocal, w, at(2_100)))
        .unwrap();
    f.store
        .writer()
        .write(move |tx| workers::drain(tx, Authority::HostLocal, w, at(2_200)))
        .unwrap();
    assert_eq!(place(&f, w, pool, at(2_300)), None);
    assert_eq!(
        reason(&f, ids[0], &[w]),
        WaitReason::Drain(Machines {
            named: vec![machine(w)],
            more: 0,
        })
    );
    f.store
        .writer()
        .write(move |tx| workers::undrain(tx, Authority::HostLocal, w))
        .unwrap();
    assert_eq!(place(&f, w, pool, at(2_400)).unwrap().job, ids[0]);
    f.store
        .writer()
        .write(move |tx| workers::undrain(tx, Authority::HostLocal, w))
        .unwrap();
    f.store
        .writer()
        .write(move |tx| workers::revoke(tx, Authority::HostLocal, w, at(2_500)))
        .unwrap();
    assert_matches!(
        f.store
            .writer()
            .write(move |tx| workers::drain(tx, Authority::HostLocal, w, at(2_500))),
        Err(Error::NotFound)
    );
    assert_matches!(
        f.store
            .writer()
            .write(move |tx| workers::undrain(tx, Authority::HostLocal, w)),
        Err(Error::NotFound)
    );
}

#[test]
fn a_warm_worker_is_waited_for_only_inside_the_bound() {
    let f = fixture();
    let key = [0xaa_u8; 8];
    let cold = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let warm = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[key]);
    let (tenant, repo, pool) = (f.tenant, f.repo, f.pool);
    let (_, filler) = run(
        &f,
        tenant,
        repo,
        "schema: 1
on: [push]
jobs:
  one:
    image: alpine:3
    timeout: 20s
    resources: { cpu: 1, memory: 1GiB, disk: 1GiB }
    steps: [{ id: s, run: 'true' }]
",
        at(2_000),
    );
    let (_, target) = run(
        &f,
        tenant,
        repo,
        single_job(4, "4GiB", "4GiB").as_str(),
        at(2_100),
    );
    let held = place(&f, warm, pool, at(2_200)).unwrap();
    assert_eq!(held.job, filler[0]);
    assert_eq!(place(&f, cold, pool, at(2_300)), None);
    let late = at(2_100 + dispatch::LOCALITY_WAIT_MS);
    assert_eq!(place(&f, cold, pool, late).unwrap().job, target[0]);
}

#[test]
fn a_warm_worker_that_cannot_hold_the_jobs_microvm_is_not_waited_for() {
    use sentinel_protocol::negotiate::Capabilities as C;
    let f = fixture();
    let key = [0xaa_u8; 8];
    let cold = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    worker(&f, f.pool, 8_000, 4 << 30, 20 << 30, &[], None, &[key]);
    let vms = C::OS_LINUX
        .union(C::ISOLATION_MICROVM)
        .union(C::MICROVM_DEFAULT);
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE workers SET capabilities = capabilities | ?1",
                [vms.0 as i64],
            )?;
            Ok(())
        })
        .unwrap();
    let job = single_job(4, "4GiB", "4GiB");
    let (_, target) = run(&f, f.tenant, f.repo, &job, at(2_000));
    let placed = place(&f, cold, f.pool, at(2_100));
    assert_eq!(placed.unwrap().job, target[0]);
}

#[test]
fn a_new_run_supersedes_the_live_run_it_replaces() {
    let f = fixture();
    let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let (tenant, repo, pool) = (f.tenant, f.repo, f.pool);
    let deploy = "schema: 1
on: [push]
concurrency: { group: deploy, cancel_in_progress: true }
jobs:
  a:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB }
    steps: [{ id: s, run: 'true' }]
  b:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB }
    steps: [{ id: s, run: 'true' }]
";
    let (_, old) = run(&f, tenant, repo, deploy, at(2_000));
    let (new_run, new) = run(&f, tenant, repo, deploy, at(2_100));
    for job in &old {
        assert_eq!(state(&f, *job), JobState::Terminal(Outcome::Canceled));
    }
    for job in &new {
        assert_eq!(state(&f, *job), JobState::Queued);
    }
    let replacement = named(&f, new_run, "a");
    assert_eq!(place(&f, w, pool, at(2_200)).unwrap().job, replacement);
    let serial = "schema: 1
on: [push]
concurrency: { group: serial }
jobs:
  a:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB }
    steps: [{ id: s, run: 'true' }]
";
    let (_, earlier) = run(&f, tenant, repo, serial, at(2_300));
    let (_, later) = run(&f, tenant, repo, serial, at(2_400));
    assert_eq!(state(&f, earlier[0]), JobState::Queued);
    assert_eq!(state(&f, later[0]), JobState::Queued);
    assert_eq!(reason(&f, later[0], &[w]), WaitReason::ConcurrencyLimit);
}

/// Two pipelines of one repository never share a concurrency group, whatever their templates render
/// to: one pipeline's cancel_in_progress replaces its own previous run and never another's.
#[test]
fn named_pipelines_of_one_repository_do_not_share_a_concurrency_group() {
    let f = fixture();
    let (tenant, repo) = (f.tenant, f.repo);
    let document = "schema: 1
pipelines:
  alpha:
    on: [push]
    concurrency: { group: deploy, cancel_in_progress: true }
    jobs:
      a:
        image: alpine:3
        resources: { cpu: 1, memory: 1GiB }
        steps: [{ id: s, run: 'true' }]
  beta:
    on: [push]
    concurrency: { group: deploy, cancel_in_progress: true }
    jobs:
      a:
        image: alpine:3
        resources: { cpu: 1, memory: 1GiB }
        steps: [{ id: s, run: 'true' }]
";
    let (alpha, alpha_jobs) = run_spec(&f, tenant, repo, named_spec(document, "alpha"), at(2_000));
    let (beta, beta_jobs) = run_spec(&f, tenant, repo, named_spec(document, "beta"), at(2_100));
    assert_eq!(state(&f, alpha_jobs[0]), JobState::Queued);
    assert_eq!(state(&f, beta_jobs[0]), JobState::Queued);
    assert_ne!(group_of(&f, alpha), group_of(&f, beta));

    // The next run of alpha replaces alpha's live run, and leaves beta's alone.
    let (_, alpha2) = run_spec(&f, tenant, repo, named_spec(document, "alpha"), at(2_200));
    assert_eq!(
        state(&f, alpha_jobs[0]),
        JobState::Terminal(Outcome::Canceled)
    );
    assert_eq!(state(&f, beta_jobs[0]), JobState::Queued);
    assert_eq!(state(&f, alpha2[0]), JobState::Queued);

    // The unnamed pipeline's group is the declared one, byte for byte.
    let plain = "schema: 1
on: [push]
concurrency: { group: deploy, cancel_in_progress: true }
jobs:
  a:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB }
    steps: [{ id: s, run: 'true' }]
";
    let (unnamed, _) = run_spec(&f, tenant, repo, spec(plain), at(2_300));
    assert_eq!(group_of(&f, unnamed), "deploy");
}

fn job_of(cpu: &str, memory: &str) -> String {
    format!(
        "schema: 1
on: [push]
jobs:
  one:
    image: alpine:3
    resources: {{ cpu: \"{cpu}\", memory: {memory}, disk: 1GiB }}
    steps: [{{ id: s, run: 'true' }}]
"
    )
}

fn fill(f: &Fixture, w: WorkerId, elsewhere: Capacity, now: UnixMillis) -> Vec<dispatch::Offer> {
    let pool = f.pool;
    f.store
        .writer()
        .write(move |tx| {
            let mut placed = Vec::new();
            while let Some(offer) = dispatch::place_in_fleet(
                tx,
                w,
                pool,
                Some(elsewhere),
                dispatch::DEFAULT_LEASE_MS,
                now,
            )? {
                placed.push(offer);
            }
            Ok(placed)
        })
        .unwrap()
}

#[test]
fn a_job_only_the_largest_worker_fits_is_not_stranded_by_small_work() {
    let f = fixture();
    let (other, other_repo) = other_tenant(&f, "beta");
    let (tenant, repo, pool) = (f.tenant, f.repo, f.pool);
    let edge = worker(&f, pool, 2_500, 2 << 30, 64 << 30, &[], None, &[]);
    let standard = worker(&f, pool, 5_000, 8 << 30, 128 << 30, &[], None, &[]);
    let large = worker(&f, pool, 7_000, 16 << 30, 256 << 30, &[], None, &[]);
    for i in 0..8 {
        run(&f, tenant, repo, &job_of("0.25", "128MiB"), at(2_000 + i));
    }
    run(&f, other, other_repo, &job_of("0.25", "128MiB"), at(2_010));
    run(&f, other, other_repo, &job_of("1", "512MiB"), at(2_020));
    run(&f, tenant, repo, &job_of("1", "512MiB"), at(2_030));
    let heavy = run(&f, tenant, repo, &job_of("6", "2GiB"), at(2_100)).1[0];
    let cap = |cpu_millis: i64, memory_bytes: i64, disk_bytes: i64| Capacity {
        cpu_millis,
        memory_bytes,
        disk_bytes,
    };
    let (small, mid, big) = (
        cap(2_500, 2 << 30, 64 << 30),
        cap(5_000, 8 << 30, 128 << 30),
        cap(7_000, 16 << 30, 256 << 30),
    );

    let on_large = fill(&f, large, mid, at(3_000));
    let on_edge = fill(&f, edge, big, at(3_000));
    let on_standard = fill(&f, standard, big, at(3_000));
    assert_eq!(
        state(&f, heavy),
        JobState::Leased,
        "the six-core job is placed"
    );
    assert_eq!(on_large[0].job, heavy, "the exclusive job goes first");
    assert_eq!(
        on_large.len() + on_edge.len() + on_standard.len(),
        12,
        "every job of the burst is leased"
    );
    for (offers, room) in [(&on_large, big), (&on_edge, small), (&on_standard, mid)] {
        let used: i64 = offers.iter().map(|o| o.cpu_millis).sum();
        assert!(used <= room.cpu_millis);
    }
}

fn fill_all(f: &Fixture, w: WorkerId, pool: PoolId, now: UnixMillis) -> Vec<dispatch::Offer> {
    let mut out = Vec::new();
    while let Some(offer) = place(f, w, pool, now) {
        out.push(offer);
        assert!(
            out.len() <= dispatch::MAX_HELD_ATTEMPTS,
            "runaway placement"
        );
    }
    out
}

fn n_jobs(n: usize, cpu: &str, extra: &str) -> String {
    let mut yaml = String::from("schema: 1\non: [push]\njobs:\n");
    for i in 0..n {
        yaml.push_str(&format!(
            "  j{i:03}:\n    image: alpine:3\n{extra}    resources: {{ cpu: \"{cpu}\", memory: 128MiB, disk: 1GiB }}\n    steps: [{{ id: s, run: 'true' }}]\n"
        ));
    }
    yaml
}

fn isolated_tenant(f: &Fixture, slug: &str) -> (TenantId, RepoId, PoolId) {
    let (root, tenant, repo, pool) = (f.root, TenantId::new(), RepoId::new(), PoolId::new());
    let slug = slug.to_owned();
    f.store
        .writer()
        .write(move |tx| {
            auth::create_namespace(
                tx,
                Principal::new(root, P::ALL, None, None),
                tenant,
                Namespace::parse(&slug).unwrap(),
                NamespaceKind::Organization,
                NOW,
            )?;
            jobs::insert_repo(tx, tenant, repo, "app", NOW)?;
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                pool,
                "private",
                PoolKind::Dedicated(tenant),
                NOW,
            )
        })
        .unwrap();
    (tenant, repo, pool)
}

const SERIAL: &str = "schema: 1
on: [push]
concurrency: { group: serial }
jobs:
  a:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB }
    steps: [{ id: s, run: 'true' }]
";

#[test]
fn two_queued_runs_of_a_serial_group_both_run_in_order() {
    let f = fixture();
    let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let (tenant, repo, pool) = (f.tenant, f.repo, f.pool);
    let (_, earlier) = run(&f, tenant, repo, SERIAL, at(2_300));
    let (_, later) = run(&f, tenant, repo, SERIAL, at(2_400));
    assert_eq!(reason(&f, earlier[0], &[w]), WaitReason::Ready);
    assert_eq!(reason(&f, later[0], &[w]), WaitReason::ConcurrencyLimit);
    let first = place(&f, w, pool, at(2_500)).expect("the older run places");
    assert_eq!(first.job, earlier[0]);
    assert_eq!(place(&f, w, pool, at(2_600)), None);
    assert_eq!(reason(&f, later[0], &[w]), WaitReason::ConcurrencyLimit);
    finish(&f, w, &first, at(2_700));
    let second = place(&f, w, pool, at(3_000)).expect("then the newer run places");
    assert_eq!(second.job, later[0]);
}

#[test]
fn a_concurrency_group_is_held_per_repository() {
    let f = fixture();
    let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let (tenant, repo, pool) = (f.tenant, f.repo, f.pool);
    let sibling = RepoId::new();
    f.store
        .writer()
        .write(move |tx| jobs::insert_repo(tx, tenant, sibling, "lib", NOW))
        .unwrap();
    let (_, mine) = run(&f, tenant, repo, SERIAL, at(2_300));
    let (_, theirs) = run(&f, tenant, sibling, SERIAL, at(2_400));
    let placed: Vec<JobId> = fill_all(&f, w, pool, at(2_500))
        .iter()
        .map(|o| o.job)
        .collect();
    assert_eq!(placed.len(), 2, "{placed:?}");
    assert!(placed.contains(&mine[0]) && placed.contains(&theirs[0]));
}

#[test]
fn same_millisecond_superseding_runs_leave_exactly_one() {
    let f = fixture();
    let (tenant, repo) = (f.tenant, f.repo);
    let deploy = "schema: 1
on: [push]
concurrency: { group: deploy, cancel_in_progress: true }
jobs:
  a:
    image: alpine:3
    steps: [{ id: s, run: 'true' }]
";
    let (_, first) = run(&f, tenant, repo, deploy, at(2_000));
    let (_, second) = run(&f, tenant, repo, deploy, at(2_000));
    assert_eq!(
        state(&f, first[0]),
        JobState::Terminal(Outcome::Canceled),
        "the run applied first is superseded"
    );
    assert_eq!(state(&f, second[0]), JobState::Queued);
}

#[test]
fn a_large_job_in_another_pool_reserves_nothing_here() {
    let f = fixture();
    let w = worker(&f, f.pool, 16_000, 64 << 30, 100 << 30, &[], None, &[]);
    let (y, y_repo, _) = isolated_tenant(&f, "other");
    run(&f, y, y_repo, &single_job(8, "8GiB", "8GiB"), at(2_000));
    run(&f, f.tenant, f.repo, &n_jobs(16, "1", ""), at(2_100));
    assert_eq!(fill_all(&f, w, f.pool, at(2_200)).len(), 16);
}

#[test]
fn an_unrunnable_large_job_reserves_nothing() {
    let f = fixture();
    let w = worker(&f, f.pool, 16_000, 64 << 30, 100 << 30, &[], None, &[]);
    run(
        &f,
        f.tenant,
        f.repo,
        &n_jobs(1, "8", "    runs_on: { arch: arm64 }\n"),
        at(2_000),
    );
    run(&f, f.tenant, f.repo, &n_jobs(16, "1", ""), at(2_100));
    assert_eq!(fill_all(&f, w, f.pool, at(2_200)).len(), 16);
}

#[test]
fn an_unrunnable_pull_request_job_reserves_nothing() {
    let f = fixture();
    let w = worker(&f, f.pool, 8_000, 64 << 30, 100 << 30, &[], None, &[]);
    let (pr, _) = run(
        &f,
        f.tenant,
        f.repo,
        &n_jobs(1, "1", "    runs_on: { labels: [gpu] }\n"),
        at(2_000),
    );
    record_event(&f, f.tenant, f.repo, pr, "pull_request");
    run(&f, f.tenant, f.repo, &n_jobs(8, "1", ""), at(2_100));
    assert_eq!(fill_all(&f, w, f.pool, at(2_200)).len(), 8);
}

#[test]
fn the_pull_request_reserve_counts_the_host_once() {
    let f = fixture();
    let w1 = worker(&f, f.pool, 8_000, 64 << 30, 100 << 30, &[], Some(HOST), &[]);
    let _w2 = worker(&f, f.pool, 8_000, 64 << 30, 100 << 30, &[], Some(HOST), &[]);
    run(&f, f.tenant, f.repo, &n_jobs(8, "1", ""), at(2_000));
    let (pr, _) = run(&f, f.tenant, f.repo, &n_jobs(1, "1", ""), at(2_100));
    record_event(&f, f.tenant, f.repo, pr, "pull_request");
    let placed = fill_all(&f, w1, f.pool, at(2_200));
    let before_pr = placed.iter().take_while(|o| o.run != pr).count();
    assert_eq!(before_pr, 6, "{} placed in all", placed.len());
    assert!(placed.iter().any(|o| o.run == pr));
}

// The explanation weighs every worker of the pool (`connected` only says which are online), so each refusal
// is checked before a worker that could take the job exists.
#[test]
fn a_stated_runtime_needs_a_worker_that_states_it() {
    let f = fixture();
    let windows = runtime_worker(
        &f,
        Capabilities::OS_WINDOWS.union(Capabilities::ISOLATION_NATIVE),
    );
    let (run_id, _) = run(
        &f,
        f.tenant,
        f.repo,
        "schema: 1
on: [push]
jobs:
  plain:
    image: alpine:3
    resources: { cpu: 1, memory: 1GiB, disk: 1GiB }
    steps: [{ id: s, run: 'true' }]
  vm:
    image: alpine:3
    runs_on: { isolation: microvm }
    resources: { cpu: 1, memory: 1GiB, disk: 1GiB }
    steps: [{ id: s, run: 'true' }]
  linux:
    image: alpine:3
    runs_on: { os: linux }
    resources: { cpu: 1, memory: 1GiB, disk: 1GiB }
    steps: [{ id: s, run: 'true' }]
  win:
    runs_on: { os: windows, isolation: microvm }
    resources: { cpu: 1, memory: 1GiB, disk: 1GiB }
    steps: [{ id: s, run: 'true' }]
",
        at(2_000),
    );
    let job = |name| named(&f, run_id, name);
    let linux = Capabilities::OS_LINUX.0 as i64;
    let microvm = Capabilities::OS_LINUX
        .union(Capabilities::ISOLATION_MICROVM)
        .0 as i64;
    let windows_microvm = Capabilities::OS_WINDOWS
        .union(Capabilities::ISOLATION_MICROVM)
        .0 as i64;
    let has = |worker: Capabilities| worker.0 as i64;
    let native = has(Capabilities::OS_WINDOWS.union(Capabilities::ISOLATION_NATIVE));
    let container = has(Capabilities::OS_LINUX.union(Capabilities::ISOLATION_CONTAINER));
    let missing = |runtime: i64, have: &[i64]| {
        let mut have = have.to_vec();
        have.sort_unstable();
        WaitReason::RuntimeMissing { runtime, have }
    };
    // A Windows-only pool runs no Linux job, stated or not.
    assert_eq!(reason(&f, job("plain"), &[windows]), missing(0, &[native]));
    assert_eq!(
        reason(&f, job("linux"), &[windows]),
        missing(linux, &[native])
    );
    // A worker that names no system is offered nothing.
    let silent = runtime_worker(&f, Capabilities::NONE);
    assert_eq!(reason(&f, job("plain"), &[silent]), missing(0, &[native]));
    assert_eq!(
        reason(&f, job("linux"), &[silent]),
        missing(linux, &[native])
    );
    let podman = runtime_worker(
        &f,
        Capabilities::OS_LINUX.union(Capabilities::ISOLATION_CONTAINER),
    );
    assert_eq!(reason(&f, job("plain"), &[podman]), WaitReason::Ready);
    assert_eq!(reason(&f, job("linux"), &[podman]), WaitReason::Ready);
    assert_eq!(
        reason(&f, job("vm"), &[silent, podman, windows]),
        missing(microvm, &[native, container])
    );
    // Placement agrees: none of these takes the microVM or the Windows job.
    for w in [silent, podman, windows] {
        while let Some(offer) = place(&f, w, f.pool, at(3_000)) {
            assert!(w == podman, "a worker without Linux took a Linux job");
            assert_ne!(offer.job, job("vm"));
            assert_ne!(offer.job, job("win"));
        }
    }
    let kvm = runtime_worker(
        &f,
        Capabilities::OS_LINUX
            .union(Capabilities::ISOLATION_CONTAINER)
            .union(Capabilities::ISOLATION_MICROVM)
            .union(Capabilities::KVM),
    );
    assert_eq!(reason(&f, job("vm"), &[kvm]), WaitReason::Ready);
    assert_eq!(
        reason(&f, job("win"), &[kvm, windows]),
        missing(
            windows_microvm,
            &[
                native,
                container,
                container | Capabilities::ISOLATION_MICROVM.0 as i64
            ]
        )
    );
    let offer =
        place(&f, kvm, f.pool, at(3_100)).expect("the microVM job places on the KVM worker");
    assert_eq!(offer.job, job("vm"));
    assert!(
        place(&f, kvm, f.pool, at(3_200)).is_none(),
        "the Windows job waits"
    );
}

#[test]
fn a_linux_worker_with_windows_machines_takes_the_jobs_of_both_and_no_native_one() {
    let f = fixture();
    let both = Capabilities::OS_LINUX
        .union(Capabilities::OS_WINDOWS)
        .union(Capabilities::ISOLATION_CONTAINER)
        .union(Capabilities::ISOLATION_MICROVM);
    let w = runtime_worker(&f, both);
    let job = |runs_on: &str| {
        let line = format!("    runs_on: {{ {runs_on} }}\n");
        let mut text = n_jobs(1, "1", &line);
        if runs_on.contains("windows") {
            text = text.replace("    image: alpine:3\n", "");
        }
        run(&f, f.tenant, f.repo, &text, at(2_000)).1[0]
    };
    let taken = [
        "os: windows",
        "os: windows, isolation: microvm",
        "os: linux, isolation: microvm",
        "isolation: container",
    ];
    for runs_on in taken {
        let job = job(runs_on);
        assert_eq!(reason(&f, job, &[w]), WaitReason::Ready, "{runs_on}");
        assert_eq!(place(&f, w, f.pool, at(3_000)).unwrap().job, job);
    }
    let native = job("os: windows, isolation: native");
    assert!(place(&f, w, f.pool, at(3_000)).is_none());
    assert_eq!(
        reason(&f, native, &[w]).text(),
        "no worker runs Windows without isolation; there is Linux in a container, Linux in a microVM and Windows in a microVM"
    );
}

#[test]
fn a_docker_job_waits_for_a_worker_that_can_give_it_an_engine_and_says_so() {
    let f = fixture();
    let docker = "    docker: true\n";
    let (_, jobs) = run(&f, f.tenant, f.repo, &n_jobs(1, "1", docker), at(2_000));
    let container = Capabilities::OS_LINUX.union(Capabilities::ISOLATION_CONTAINER);
    let microvm = container
        .union(Capabilities::ISOLATION_MICROVM)
        .union(Capabilities::KVM);
    let on = |capabilities, arch| {
        worker_on(
            &f,
            f.pool,
            (8_000, 16 << 30, 20 << 30),
            &[],
            None,
            &[],
            Capabilities::REQUIRED.union(capabilities),
            arch,
        )
    };
    // What each states is what `sentinel_worker::host::capabilities` gives such a machine.
    let without = [
        on(container, Arch::X86_64),
        on(container, Arch::Aarch64),
        on(microvm, Arch::Aarch64),
    ];
    for w in without {
        assert!(place(&f, w, f.pool, at(3_000)).is_none());
    }
    let why = reason(&f, jobs[0], &without).public_text();
    assert!(
        why.starts_with("no worker can give a job a Docker engine"),
        "{why}"
    );
    let with = on(microvm.union(Capabilities::DOCKER), Arch::X86_64);
    assert_eq!(reason(&f, jobs[0], &[with]), WaitReason::Ready);
    assert_eq!(place(&f, with, f.pool, at(3_100)).unwrap().job, jobs[0]);
}

// Labels filter the candidate scan, not a per-tenant LIMIT after it, or forty gpu jobs hide a plain job.
#[test]
fn label_mismatched_jobs_never_hide_a_fitting_one() {
    let f = fixture();
    let w = worker(&f, f.pool, 8_000, 64 << 30, 100 << 30, &[], None, &[]);
    run(
        &f,
        f.tenant,
        f.repo,
        &n_jobs(40, "0.25", "    runs_on: { labels: [gpu] }\n"),
        at(2_000),
    );
    let (_, plain) = run(&f, f.tenant, f.repo, &n_jobs(1, "0.25", ""), at(2_100));
    assert_eq!(reason(&f, plain[0], &[w]), WaitReason::Ready);
    let offer = place(&f, w, f.pool, at(2_200)).expect("the plain job places");
    assert_eq!(offer.job, plain[0]);
}

#[test]
fn locality_held_jobs_never_hide_a_placeable_one() {
    let f = fixture();
    let key = [0xaa_u8; 8];
    let cold = worker(&f, f.pool, 8_000, 64 << 30, 100 << 30, &[], None, &[]);
    let _warm = worker(&f, f.pool, 8_000, 64 << 30, 100 << 30, &[], None, &[key]);
    let (tenant, repo) = (f.tenant, f.repo);
    run(&f, tenant, repo, &n_jobs(40, "0.25", ""), at(2_000));
    let spec = spec(&n_jobs(1, "0.25", ""));
    let other = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let fresh = f
        .store
        .writer()
        .write(move |tx| {
            let ids = runs::create_run(tx, tenant, repo, RunId::new(), &spec, at(2_100))?;
            runs::resolve_image(tx, tenant, ids[0], other, "linux/amd64")?;
            Ok(ids[0])
        })
        .unwrap();
    let offer = place(&f, cold, f.pool, at(2_200)).expect("the fresh-image job places");
    assert_eq!(offer.job, fresh);
}

/// A worker that has an image gets its jobs, but not one that is kept for what only it can run.
#[test]
fn a_job_does_not_wait_for_a_warm_worker_that_can_do_more() {
    let linux = Capabilities::OS_LINUX.union(Capabilities::ISOLATION_CONTAINER);
    let windows = linux
        .union(Capabilities::OS_WINDOWS)
        .union(Capabilities::ISOLATION_MICROVM);
    for (warm, waits) in [(linux, true), (windows, false)] {
        let f = fixture();
        let on = |capabilities, images: &[[u8; 8]]| {
            worker_with(
                &f,
                f.pool,
                (8_000, 16 << 30, 20 << 30),
                &[],
                None,
                images,
                Capabilities::REQUIRED.union(capabilities),
            )
        };
        let cold = on(linux, &[]);
        let _warm = on(warm, &[[0xaa; 8]]);
        run(&f, f.tenant, f.repo, &n_jobs(1, "1", ""), at(2_000));
        let placed = place(&f, cold, f.pool, at(2_100));
        assert_eq!(placed.is_none(), waits);
    }
}

#[test]
fn a_repository_backlog_does_not_starve_its_siblings() {
    let f = fixture();
    let w = worker(&f, f.pool, 64_000, 64 << 30, 100 << 30, &[], None, &[]);
    let (tenant, repo) = (f.tenant, f.repo);
    let sibling = RepoId::new();
    f.store
        .writer()
        .write(move |tx| jobs::insert_repo(tx, tenant, sibling, "lib", NOW))
        .unwrap();
    run(&f, tenant, repo, &n_jobs(20, "1", ""), at(2_000));
    let (_, theirs) = run(&f, tenant, sibling, &n_jobs(1, "1", ""), at(2_500));
    let first = place(&f, w, f.pool, at(3_000)).unwrap();
    let second = place(&f, w, f.pool, at(3_000)).unwrap();
    assert_ne!(first.job, theirs[0], "the oldest head goes first");
    assert_eq!(second.job, theirs[0], "then the idle repository");
}

#[test]
fn a_noisy_tenant_does_not_crowd_out_a_quiet_one() {
    let f = fixture();
    let (quiet, quiet_repo) = other_tenant(&f, "quiet");
    let w = worker(&f, f.pool, 8_000, 64 << 30, 100 << 30, &[], None, &[]);
    run(&f, f.tenant, f.repo, &n_jobs(40, "1", ""), at(2_000));
    run(&f, quiet, quiet_repo, &n_jobs(4, "1", ""), at(2_500));
    let placed = fill_all(&f, w, f.pool, at(3_000));
    assert_eq!(placed.len(), 8);
    assert_eq!(placed.iter().filter(|o| o.tenant == quiet).count(), 4);
}

#[test]
fn a_busy_warm_worker_with_long_work_does_not_hold_a_cold_job() {
    let f = fixture();
    let key = [0xaa_u8; 8];
    let cold = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let warm = worker(&f, f.pool, 4_000, 16 << 30, 20 << 30, &[], None, &[key]);
    let (tenant, repo, pool) = (f.tenant, f.repo, f.pool);
    let (_, long) = run(&f, tenant, repo, &single_job(4, "4GiB", "4GiB"), at(2_000));
    assert_eq!(place(&f, warm, pool, at(2_100)).unwrap().job, long[0]);
    let (_, target) = run(&f, tenant, repo, &single_job(4, "4GiB", "4GiB"), at(2_200));
    assert_eq!(reason(&f, target[0], &[cold, warm]), WaitReason::Ready);
    assert_eq!(place(&f, cold, pool, at(2_300)).unwrap().job, target[0]);
}

#[test]
fn a_revoked_worker_holds_nothing_and_its_attempts_are_settled() {
    let f = fixture();
    let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let (tenant, repo, pool) = (f.tenant, f.repo, f.pool);
    run(&f, tenant, repo, &n_jobs(2, "1", ""), at(2_000));
    let acked = place(&f, w, pool, at(2_100)).unwrap();
    let offered = place(&f, w, pool, at(2_100)).unwrap();
    let (aa, af, oa, of) = (acked.attempt, acked.fence, offered.attempt, offered.fence);
    f.store
        .writer()
        .write(move |tx| {
            dispatch::acknowledge(tx, w, aa, af, at(2_200))?;
            dispatch::report(
                tx,
                w,
                aa,
                af,
                Event::PreparationStarted,
                None,
                at(2_250),
                None,
            )?;
            workers::revoke(tx, Authority::HostLocal, w, at(2_300))
        })
        .unwrap();
    let store = &f.store;
    assert!(!store.read(|c| dispatch::is_held(c, w, aa)).unwrap());
    assert_matches!(
        dispatch::renew(
            store,
            w,
            &[aa],
            &Default::default(),
            dispatch::DEFAULT_LEASE_MS,
            at(2_400)
        ),
        Err(Error::Forbidden)
    );
    assert_matches!(
        store
            .writer()
            .write(move |tx| dispatch::acknowledge(tx, w, oa, of, at(2_400))),
        Err(Error::NotFound)
    );
    assert_matches!(
        store.writer().write(move |tx| dispatch::report(
            tx,
            w,
            aa,
            af,
            Event::StepsStarted,
            None,
            at(2_400),
            None
        )),
        Err(Error::NotFound)
    );
    assert!(store.read(|c| dispatch::attempt_scope(c, w, aa)).is_err());
    let settled = store
        .writer()
        .write(|tx| dispatch::reconcile_revoked(tx, at(2_500), None))
        .unwrap()
        .done;
    assert_eq!(settled, 2);
    assert_eq!(
        state(&f, acked.job),
        JobState::Terminal(Outcome::InfraFailed)
    );
    assert_eq!(state(&f, offered.job), JobState::Queued);
    assert_eq!(
        store
            .writer()
            .write(|tx| dispatch::reconcile_revoked(tx, at(2_600), None))
            .unwrap()
            .done,
        0
    );
}

#[test]
fn a_revoked_worker_gets_no_spec_hand_back_or_cache_boundary() {
    let f = fixture();
    let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let (tenant, repo, pool) = (f.tenant, f.repo, f.pool);
    run(&f, tenant, repo, &n_jobs(1, "1", ""), at(2_000));
    let offer = place(&f, w, pool, at(2_100)).unwrap();
    let (a, fence) = (offer.attempt, offer.fence);
    f.store
        .writer()
        .write(move |tx| dispatch::acknowledge(tx, w, a, fence, at(2_200)).map(|_| ()))
        .unwrap();
    let store = &f.store;
    assert_eq!(
        store.read(|c| dispatch::spec_gate(c, w, a)).unwrap(),
        dispatch::SpecGate::Ready
    );
    assert!(store.read(|c| dispatch::spec_bytes(c, w, a)).is_ok());
    assert!(store.read(|c| dispatch::job_context(c, w, a)).is_ok());
    assert!(store.read(|c| dispatch::cache_scope(c, w, a, None)).is_ok());
    store
        .writer()
        .write(move |tx| workers::revoke(tx, Authority::HostLocal, w, at(2_300)))
        .unwrap();
    assert_eq!(
        store.read(|c| dispatch::spec_gate(c, w, a)).unwrap(),
        dispatch::SpecGate::NotHeld
    );
    assert_matches!(
        store.read(|c| dispatch::spec_bytes(c, w, a)),
        Err(Error::NotFound)
    );
    assert_matches!(
        store.read(|c| dispatch::job_context(c, w, a)),
        Err(Error::NotFound)
    );
    assert_matches!(
        store.read(|c| dispatch::cache_scope(c, w, a, Some(at(0)))),
        Err(Error::NotFound)
    );
    assert_matches!(
        store
            .writer()
            .write(move |tx| dispatch::decline(tx, w, a, fence, at(2_400))),
        Err(Error::NotFound)
    );
    assert_eq!(state(&f, offer.job), JobState::Leased);
    assert_eq!(
        store
            .writer()
            .write(|tx| dispatch::reconcile_revoked(tx, at(2_500), None))
            .unwrap()
            .done,
        1
    );
}

#[test]
fn a_passed_lease_stays_expired_and_a_renewed_one_is_not_expired() {
    let f = fixture();
    let w = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let (tenant, repo, pool) = (f.tenant, f.repo, f.pool);
    run(&f, tenant, repo, &n_jobs(2, "1", ""), at(2_000));
    let a = place(&f, w, pool, at(2_100)).unwrap();
    let b = place(&f, w, pool, at(2_100)).unwrap();
    let (aa, af, ba, bf) = (a.attempt, a.fence, b.attempt, b.fence);
    f.store
        .writer()
        .write(move |tx| {
            dispatch::acknowledge(tx, w, aa, af, at(2_200))?;
            dispatch::acknowledge(tx, w, ba, bf, at(2_200)).map(|_| ())
        })
        .unwrap();
    let lapsed = at(2_200 + dispatch::DEFAULT_LEASE_MS + 1);
    let dispatch::Renewed { stop, .. } = dispatch::renew(
        &f.store,
        w,
        &[aa],
        &Default::default(),
        dispatch::DEFAULT_LEASE_MS,
        lapsed,
    )
    .unwrap();
    assert_eq!(stop, vec![aa]);
    dispatch::renew(
        &f.store,
        w,
        &[ba],
        &Default::default(),
        dispatch::DEFAULT_LEASE_MS,
        at(20_000),
    )
    .unwrap();
    assert_matches!(
        f.store.writer().write({
            let leases = Arc::clone(f.store.leases());
            move |tx| dispatch::expire(tx, &leases, ba, lapsed, None)
        }),
        Err(Error::Conflict)
    );
    assert_eq!(state(&f, b.job), JobState::Leased);
    f.store
        .writer()
        .write({
            let leases = Arc::clone(f.store.leases());
            move |tx| dispatch::expire(tx, &leases, aa, lapsed, None)
        })
        .unwrap();
    assert_eq!(state(&f, a.job), JobState::Terminal(Outcome::InfraFailed));
}

fn hints(f: &Fixture, workers: &[WorkerId]) -> Vec<(WorkerId, Vec<String>)> {
    let workers = workers.to_vec();
    f.store
        .read(move |c| dispatch::prefetch_hints(c, &workers))
        .unwrap()
}

fn digest_of(nibble: char) -> String {
    format!("sha256:{}", nibble.to_string().repeat(64))
}

fn pinned_run(
    f: &Fixture,
    tenant: TenantId,
    repo: RepoId,
    images: &[(&str, String, &str)],
    now: UnixMillis,
) -> Vec<JobId> {
    let mut yaml = String::from("schema: 1\non: [push]\njobs:\n");
    for (i, (name, digest, extra)) in images.iter().enumerate() {
        yaml.push_str(&format!(
            "  j{i:03}:\n    image: {name}@{digest}\n{extra}    resources: {{ cpu: 1, memory: 128MiB, disk: 1GiB }}\n    steps: [{{ id: s, run: 'true' }}]\n"
        ));
    }
    let spec = spec(&yaml);
    let digests: Vec<String> = images.iter().map(|(_, d, _)| d.clone()).collect();
    f.store
        .writer()
        .write(move |tx| {
            let ids = runs::create_run(tx, tenant, repo, RunId::new(), &spec, now)?;
            for (job, digest) in ids.iter().zip(&digests) {
                runs::resolve_image(tx, tenant, *job, digest, "linux/amd64")?;
            }
            Ok(ids)
        })
        .unwrap()
}

#[test]
fn a_prefetch_hint_warms_the_idle_worker_a_locality_hold_passed_over() {
    let f = fixture();
    let key = [0xaa_u8; 8];
    let cold = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let warm = worker(&f, f.pool, 8_000, 16 << 30, 20 << 30, &[], None, &[key]);
    let (tenant, repo, pool) = (f.tenant, f.repo, f.pool);
    let (_, filler) = run(
        &f,
        tenant,
        repo,
        "schema: 1
on: [push]
jobs:
  one:
    image: alpine:3
    timeout: 20s
    resources: { cpu: 1, memory: 1GiB, disk: 1GiB }
    steps: [{ id: s, run: 'true' }]
",
        at(2_000),
    );
    let (_, target) = run(
        &f,
        tenant,
        repo,
        single_job(4, "4GiB", "4GiB").as_str(),
        at(2_100),
    );
    assert_eq!(place(&f, warm, pool, at(2_200)).unwrap().job, filler[0]);
    assert_eq!(place(&f, cold, pool, at(2_300)), None, "held for locality");

    let reference = format!("docker.io/library/alpine@{DIGEST}");
    assert_eq!(
        hints(&f, &[warm, cold]),
        vec![(warm, vec![]), (cold, vec![reference])],
        "only the worker without the image is told to pull it"
    );
    f.store
        .writer()
        .write(move |tx| {
            dispatch::report_profile(
                tx,
                cold,
                &dispatch::ReportedProfile {
                    labels: &[],
                    host_id: None,
                    avail_images: &[key],
                    cache_bytes: Some(0),
                    load_ns: Some(0),
                },
            )
        })
        .unwrap();
    assert_eq!(
        place(&f, cold, pool, at(2_400)).unwrap().job,
        target[0],
        "placed well inside the locality window"
    );
    const { assert!(2_400 - 2_100 < dispatch::LOCALITY_WAIT_MS) };
    assert_eq!(
        hints(&f, &[warm, cold]),
        vec![(warm, vec![]), (cold, vec![])]
    );
}

#[test]
fn prefetch_hints_follow_placement_eligibility_and_stay_bounded() {
    let f = fixture();
    let (tenant, repo, pool) = (f.tenant, f.repo, f.pool);
    let (other, other_repo, private) = isolated_tenant(&f, "private");
    let small = worker(&f, pool, 2_000, 4 << 30, 20 << 30, &[], None, &[]);
    let big = worker(&f, pool, 8_000, 16 << 30, 20 << 30, &[], None, &[]);
    let gpu = worker(&f, pool, 4_000, 8 << 30, 20 << 30, &["gpu"], None, &[]);
    let stranger = worker(&f, private, 8_000, 16 << 30, 20 << 30, &[], None, &[]);

    let arm = digest_of('1');
    let labeled = digest_of('2');
    pinned_run(
        &f,
        tenant,
        repo,
        &[
            (
                "docker.io/library/arm",
                arm.clone(),
                "    runs_on: { arch: arm64 }\n",
            ),
            (
                "docker.io/library/gpu",
                labeled.clone(),
                "    runs_on: { labels: [gpu] }\n",
            ),
        ],
        at(2_000),
    );
    let plain: Vec<String> = ('3'..='8').map(digest_of).collect();
    let listed: Vec<(&str, String, &str)> = plain
        .iter()
        .map(|d| ("docker.io/library/plain", d.clone(), ""))
        .collect();
    pinned_run(&f, tenant, repo, &listed, at(2_100));
    let secret = digest_of('9');
    pinned_run(
        &f,
        other,
        other_repo,
        &[("registry.example/secret", secret.clone(), "")],
        at(2_200),
    );

    let got = hints(&f, &[small, big, gpu, stranger]);
    let of = |w: WorkerId| got.iter().find(|(id, _)| *id == w).unwrap().1.clone();
    for (w, hinted) in &got {
        assert!(
            hinted.len() <= dispatch::MAX_PREFETCH_HINTS,
            "{w:?}: {hinted:?}"
        );
        assert!(
            !hinted.iter().any(|h| h.ends_with(&arm)),
            "no worker is arm64"
        );
    }
    assert_eq!(
        of(stranger),
        vec![format!("registry.example/secret@{secret}")]
    );
    for w in [small, big, gpu] {
        assert!(!of(w).iter().any(|h| h.ends_with(&secret)));
    }
    assert_eq!(
        of(gpu).first(),
        Some(&format!("docker.io/library/gpu@{labeled}")),
        "the labeled job goes to the labeled worker: {got:?}"
    );
    assert!(!of(big).iter().any(|h| h.ends_with(&labeled)));
    for digest in &plain {
        let reached = [small, big, gpu]
            .iter()
            .filter(|w| of(**w).iter().any(|h| h.ends_with(digest)))
            .count();
        assert!(reached <= dispatch::PREFETCH_FANOUT, "{digest}: {reached}");
    }
    assert_eq!(of(big).len(), dispatch::MAX_PREFETCH_HINTS);
    assert!(
        of(big)[0].ends_with(&plain[0]),
        "queue order: {:?}",
        of(big)
    );

    f.store
        .writer()
        .write(move |tx| workers::drain(tx, Authority::HostLocal, big, NOW))
        .unwrap();
    let tiny = worker(&f, pool, 1_000, 4 << 30, 20 << 30, &[], None, &[]);
    assert!(!hints(&f, &[tiny])[0].1.is_empty(), "idle, it is hinted");
    let busy = place(&f, tiny, pool, at(3_000)).unwrap();
    assert_eq!(busy.cpu_millis, 1_000);
    let got = hints(&f, &[tiny, big, gpu]);
    assert_eq!(got[0], (tiny, vec![]), "a full worker");
    assert_eq!(got[1], (big, vec![]), "a draining worker");
    assert!(!got[2].1.is_empty());
}

/// One job with this under `runs_on` and `resources`.
fn asking(f: &Fixture, tenant: TenantId, repo: RepoId, runs_on: &str, resources: &str) -> JobId {
    run(
        f,
        tenant,
        repo,
        &format!(
            "schema: 1\non: [push]\njobs:\n  only:\n    image: alpine:3\n    runs_on: {runs_on}\n    resources: {resources}\n    steps: [{{ id: s, run: 'true' }}]\n"
        ),
        at(2_000),
    )
    .1[0]
}

const SMALL: &str = "{ cpu: 1, memory: 1GiB, disk: 1GiB }";

fn labelled(f: &Fixture, labels: &[&str]) -> WorkerId {
    worker(f, f.pool, 8_000, 16 << 30, 20 << 30, labels, None, &[])
}

#[test]
fn an_organization_without_workers_is_told_so() {
    let f = fixture();
    let job = asking(&f, f.tenant, f.repo, "{ labels: [gpu] }", SMALL);
    let WaitReason::NoWorker { pools } = reason(&f, job, &[]) else {
        panic!("there is no worker");
    };
    assert_eq!(pools, 1);
}

#[test]
fn labels_that_exist_only_apart_name_the_worker_that_lacks_the_fewest() {
    let f = fixture();
    let far = labelled(&f, &["gpu"]);
    let near = labelled(&f, &["gpu", "ssd"]);
    labelled(&f, &["fast"]);
    let job = asking(&f, f.tenant, f.repo, "{ labels: [gpu, ssd, fast] }", SMALL);
    let words = |labels: &[&str]| labels.iter().map(|l| (*l).to_owned()).collect::<Vec<_>>();
    assert_eq!(
        reason(&f, job, &[far]),
        WaitReason::LabelMissing {
            arch: None,
            labels: words(&["fast", "gpu", "ssd"]),
            nowhere: vec![],
            closest: Some((machine(near), words(&["fast"]))),
        }
    );
}

#[test]
fn a_label_no_worker_has_is_told_from_one_that_is_only_elsewhere() {
    let f = fixture();
    let w = labelled(&f, &["gpu"]);
    let job = asking(&f, f.tenant, f.repo, "{ labels: [gpu, egress] }", SMALL);
    let why = reason(&f, job, &[w]);
    assert_eq!(
        why,
        WaitReason::LabelMissing {
            arch: None,
            labels: vec!["egress".into(), "gpu".into()],
            nowhere: vec!["egress".into()],
            closest: Some((machine(w), vec!["egress".into()])),
        }
    );
    assert_eq!(
        why.text(),
        "no worker has the label egress (egress gives jobs the network)"
    );
}

#[test]
fn among_workers_equally_close_a_connected_one_is_named() {
    let f = fixture();
    let (one, two) = (labelled(&f, &["gpu"]), labelled(&f, &["gpu"]));
    let job = asking(&f, f.tenant, f.repo, "{ labels: [gpu, ssd] }", SMALL);
    for there in [one, two] {
        let WaitReason::LabelMissing { closest, .. } = reason(&f, job, &[there]) else {
            panic!("no worker has both labels");
        };
        assert_eq!(closest.unwrap().0, machine(there));
    }
}

#[test]
fn the_closest_in_size_is_one_worker_and_not_the_best_of_several() {
    let f = fixture();
    let cores = worker(&f, f.pool, 32_000, 4 << 30, 20 << 30, &[], None, &[]);
    let memory = worker(&f, f.pool, 24_000, 64 << 30, 20 << 30, &[], None, &[]);
    let job = asking(
        &f,
        f.tenant,
        f.repo,
        "{ os: linux }",
        "{ cpu: 32, memory: 64GiB, disk: 1GiB }",
    );
    assert_eq!(
        reason(&f, job, &[cores, memory]),
        WaitReason::NoMatchingWorker {
            cpu_millis: 32_000,
            memory_bytes: 64 << 30,
            closest: Some((machine(memory), 24_000, 64 << 30)),
        }
    );
}

#[test]
fn offline_workers_that_fit_are_named_and_the_rest_counted() {
    let f = fixture();
    let job = asking(&f, f.tenant, f.repo, "{ labels: [gpu] }", SMALL);
    let unfit = labelled(&f, &[]);
    let mut fit: Vec<WorkerId> = (0..10).map(|_| labelled(&f, &["gpu"])).collect();
    fit.sort_unstable();
    assert_eq!(
        reason(&f, job, &[unfit]),
        WaitReason::WorkerOffline(Machines {
            named: fit[..8].iter().copied().map(machine).collect(),
            more: 2,
        })
    );
}

#[test]
fn a_reason_says_nothing_of_workers_in_pools_the_organization_may_not_use() {
    let f = fixture();
    let (tenant, repo, pool) = isolated_tenant(&f, "elsewhere");
    let theirs = worker(&f, pool, 64_000, 256 << 30, 99 << 30, &["gpu"], None, &[]);
    let job = asking(&f, f.tenant, f.repo, "{ labels: [gpu] }", SMALL);
    assert_matches!(reason(&f, job, &[theirs]), WaitReason::NoWorker { .. });
    let w = labelled(&f, &["ssd"]);
    assert_eq!(
        reason(&f, job, &[w, theirs]),
        WaitReason::LabelMissing {
            arch: None,
            labels: vec!["gpu".into()],
            nowhere: vec!["gpu".into()],
            closest: None,
        }
    );
    let own = asking(&f, tenant, repo, "{ labels: [ssd] }", SMALL);
    let why = f
        .store
        .read(|c| dispatch::wait_reason(c, tenant, own, &[w, theirs]))
        .unwrap();
    assert_eq!(why.text(), "no worker has the label ssd");
}
