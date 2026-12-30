//! Runner-mode leases: one per queued job, held until the worker says the sandbox is gone, and what GitHub's facts
//! do to them.

use rusqlite::Connection;
use sentinel_auth::secret::Secret;
use sentinel_core::{
    PoolId, RepoId, RunId, RunnerClass, RunnerLeaseId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions, Principal},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion};
use sentinel_store::{
    auth::{self, NamespaceKind, provisioning},
    dispatch::{self, Capacity},
    registration::Authority,
    runner::{self, JobState, Observed},
    runner_lease::{self, Compared, Lease, Placed},
    runs,
    tenancy::{self, PoolKind},
    workers::{self, Presentation},
};

const NOW: UnixMillis = UnixMillis(1_000);
const CLASS: &str = "sentinel-4vcpu-ubuntu-2404";

fn at(ms: i64) -> UnixMillis {
    UnixMillis(ms)
}

struct Fixture {
    conn: Connection,
    tenant: TenantId,
    repo: RepoId,
    pool: PoolId,
}

fn fixture() -> Fixture {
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
    sentinel_store::register_functions(&conn).unwrap();
    let owner = Principal::new(UserId::new(), Permissions::ALL, None, None);
    let (tenant, repo, pool) = (TenantId::new(), RepoId::new(), PoolId::new());
    let tx = conn.transaction().unwrap();
    provisioning::insert_human(&tx, owner.user, "owner", true, NOW).unwrap();
    auth::create_namespace(
        &tx,
        owner,
        tenant,
        Namespace::parse("acme").unwrap(),
        NamespaceKind::Organization,
        NOW,
    )
    .unwrap();
    auth::create_repo(&tx, owner, tenant, repo, "app", NOW).unwrap();
    tenancy::create_pool(
        &tx,
        Authority::HostLocal,
        pool,
        "builders",
        PoolKind::Shared,
        NOW,
    )
    .unwrap();
    tenancy::grant_pool(&tx, Authority::HostLocal, pool, tenant, NOW).unwrap();
    tenancy::bound_pool(&tx, Authority::HostLocal, pool, 100).unwrap();
    tx.execute(
        "UPDATE tenants SET runner_mode = 1 WHERE id = ?1",
        [tenant.as_bytes()],
    )
    .unwrap();
    tx.commit().unwrap();
    Fixture {
        conn,
        tenant,
        repo,
        pool,
    }
}

fn worker(f: &Fixture, cpu_millis: i64, memory_bytes: i64, labels: &[&str]) -> WorkerId {
    worker_on_host(f, cpu_millis, memory_bytes, labels, None)
}

fn worker_on_host(
    f: &Fixture,
    cpu_millis: i64,
    memory_bytes: i64,
    labels: &[&str],
    host: Option<[u8; 16]>,
) -> WorkerId {
    worker_with(
        f,
        cpu_millis,
        memory_bytes,
        labels,
        host,
        Capabilities::NONE,
    )
}

fn worker_with(
    f: &Fixture,
    cpu_millis: i64,
    memory_bytes: i64,
    labels: &[&str],
    host: Option<[u8; 16]>,
    also: Capabilities,
) -> WorkerId {
    let id = WorkerId::new();
    let fingerprint = Secret::generate().digest();
    let labels: Vec<String> = labels.iter().map(|l| (*l).to_owned()).collect();
    let tx = f.conn.unchecked_transaction().unwrap();
    let issued = workers::issue_enrollment(&tx, Authority::HostLocal, f.pool, 60_000, NOW).unwrap();
    let mut text = String::new();
    issued.secret.expose(&mut text);
    workers::enroll(
        &tx,
        &Secret::parse(&text).unwrap(),
        Presentation {
            worker: id,
            fingerprint,
            name: "w",
            negotiated: Negotiated {
                protocol: ProtocolVersion(1),
                capabilities: Capabilities::REQUIRED
                    .union(Capabilities::OS_LINUX)
                    .union(also),
                arch: Arch::X86_64,
            },
        },
        NOW,
    )
    .unwrap();
    dispatch::report_capacity(
        &tx,
        id,
        Capacity {
            cpu_millis,
            memory_bytes,
            disk_bytes: 100 << 30,
        },
    )
    .unwrap();
    dispatch::report_profile(
        &tx,
        id,
        &dispatch::ReportedProfile {
            labels: labels.as_slice(),
            host_id: host,
            avail_images: &[],
            cache_bytes: Some(0),
            load_ns: Some(0),
        },
    )
    .unwrap();
    tx.commit().unwrap();
    id
}

/// What GitHub says about a job, as a delivery or a reconciliation records it.
fn job(f: &Fixture, repo: RepoId, id: u64, state: JobState, runner: Option<&str>) {
    job_at(f, repo, id, state, runner, NOW);
}

fn job_at(
    f: &Fixture,
    repo: RepoId,
    id: u64,
    state: JobState,
    runner: Option<&str>,
    now: UnixMillis,
) {
    let tx = f.conn.unchecked_transaction().unwrap();
    runner::observe(
        &tx,
        f.tenant,
        repo,
        &Observed {
            job: id,
            run: id + 1_000,
            class: RunnerClass::parse(CLASS).unwrap(),
            state,
            runner,
            conclusion: (state == JobState::Completed).then_some("success"),
        },
        now,
    )
    .unwrap();
    tx.commit().unwrap();
}

fn queued(f: &Fixture, id: u64) {
    job(f, f.repo, id, JobState::Queued, None);
}

fn write<T>(
    f: &Fixture,
    change: impl FnOnce(&sentinel_store::Transaction<'_>) -> sentinel_store::Result<T>,
) -> T {
    let tx = f.conn.unchecked_transaction().unwrap();
    let out = change(&tx).unwrap();
    tx.commit().unwrap();
    out
}

fn place(f: &Fixture, worker: WorkerId) -> Option<Placed> {
    write(f, |tx| runner_lease::place(tx, worker, &[], NOW))
}

/// A lease its worker accepted and GitHub registered as `runner`.
fn registered(f: &Fixture, worker: WorkerId, runner: u64) -> RunnerLeaseId {
    let id = place(f, worker).expect("demand").id;
    write(f, |tx| {
        assert!(runner_lease::accept(tx, worker, id, NOW)?);
        assert!(runner_lease::asking(tx, id, NOW)?);
        assert!(runner_lease::registered(tx, id, runner)?);
        Ok(())
    });
    id
}

fn lease(f: &Fixture, id: RunnerLeaseId) -> Lease {
    runner_lease::list(&f.conn, f.tenant)
        .unwrap()
        .into_iter()
        .find(|lease| lease.id == id)
        .unwrap()
}

fn free_cpu(f: &Fixture, worker: WorkerId) -> i64 {
    dispatch::free_capacity(&f.conn, worker).unwrap().cpu_millis
}

#[test]
fn each_queued_job_gets_one_lease_with_a_name_of_its_own() {
    let f = fixture();
    let host = Some([3u8; 16]);
    let workers: Vec<WorkerId> = (0..3)
        .map(|_| worker_on_host(&f, 16_000, 64 << 30, &[CLASS], host))
        .collect();
    for id in 1..=3 {
        queued(&f, id);
    }
    let placed: Vec<Placed> = workers.iter().map(|w| place(&f, *w).unwrap()).collect();
    let mut names: Vec<String> = placed
        .iter()
        .map(|p| runner_lease::runner_name(p.id))
        .collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), 3);
    for worker in workers {
        assert!(place(&f, worker).is_none(), "a fourth runner");
        assert_eq!(free_cpu(&f, worker), 4_000, "one host holds all three");
    }
}

#[test]
fn a_running_job_does_not_keep_the_next_one_waiting() {
    let f = fixture();
    let w = worker(&f, 16_000, 64 << 30, &[CLASS]);
    queued(&f, 1);
    let first = registered(&f, w, 91);
    queued(&f, 2);
    job(
        &f,
        f.repo,
        1,
        JobState::InProgress,
        Some(&runner_lease::runner_name(first)),
    );
    let second = place(&f, w).expect("the first runner is taken");
    assert_ne!(second.id, first);
    assert!(place(&f, w).is_none());
}

#[test]
fn a_worker_is_offered_only_what_it_names_and_has_room_for() {
    let f = fixture();
    queued(&f, 1);
    let plain = worker(&f, 16_000, 64 << 30, &["linux", "egress"]);
    let small = worker(&f, 2_000, 4 << 30, &[CLASS]);
    assert!(place(&f, plain).is_none());
    assert!(place(&f, small).is_none());
    let fitting = worker(&f, 4_000, 8 << 30, &[CLASS]);
    let failing = write(&f, |tx| runner_lease::place(tx, fitting, &[f.repo], NOW));
    assert!(failing.is_none(), "its registrations are failing");
    assert!(place(&f, fitting).is_some());
}

#[test]
fn a_runner_in_a_microvm_holds_what_its_vm_takes_and_an_older_worker_is_counted_as_before() {
    let f = fixture();
    queued(&f, 1);
    let class = 8_000 << 20;
    let vm = sentinel_protocol::microvm::reserved_bytes(8_000 << 20) as i64;
    let in_vms = |memory| {
        let bit = Capabilities::MICROVM_RUNNERS;
        worker_with(&f, 4_000, memory, &[CLASS], None, bit)
    };
    assert!(place(&f, in_vms(vm - 1)).is_none());
    let fitting = in_vms(vm + 5);
    let placed = place(&f, fitting).unwrap();
    // The runner is offered what its class says, whatever is held for it.
    assert_eq!(placed.memory_bytes, class);
    let free = |worker| {
        dispatch::free_capacity(&f.conn, worker)
            .unwrap()
            .memory_bytes
    };
    assert_eq!(free(fitting), 5);

    // It does not say how its runners run.
    queued(&f, 2);
    let older = worker(&f, 4_000, class, &[CLASS]);
    assert_eq!(place(&f, older).unwrap().memory_bytes, class);
    assert_eq!(free(older), 0);
}

#[test]
fn the_runners_of_a_repository_leave_room_for_whoever_comes_next() {
    let f = fixture();
    let bound = |percent| {
        write(&f, |tx| {
            tenancy::bound_pool(tx, Authority::HostLocal, f.pool, percent)
        });
    };
    bound(67);
    let w = worker(&f, 12_000, 64 << 30, &[CLASS]);
    for id in 1..=3 {
        queued(&f, id);
    }
    assert!(place(&f, w).is_some());
    assert!(place(&f, w).is_some());
    assert!(place(&f, w).is_none(), "8 of its 8 cores");
    bound(100);
    assert!(place(&f, w).is_some());
    let small = worker(&f, 4_000, 8 << 30, &[CLASS]);
    bound(67);
    queued(&f, 4);
    assert!(place(&f, small).is_some(), "it holds nothing there");
}

/// A job of a pipeline that asks for `cpu` cores and is queued at `now`.
fn pipeline_job(f: &Fixture, tenant: TenantId, repo: RepoId, cpu: u32, now: UnixMillis) {
    let yaml = format!(
        "schema: 1
on: [push]
jobs:
  one:
    image: alpine:3
    resources: {{ cpu: {cpu}, memory: 1GiB, disk: 1GiB }}
    steps: [{{ id: s, run: 'true' }}]
"
    );
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let spec = RunSpec::new(
        PinnedSource::new("https://github.com/o/r.git", sha, Some("main")).unwrap(),
        compile_str(&yaml).unwrap(),
    )
    .unwrap();
    let digest = format!("sha256:{}", "a".repeat(64));
    write(f, |tx| {
        for job in runs::create_run(tx, tenant, repo, RunId::new(), &spec, now)? {
            runs::resolve_image(tx, tenant, job, &digest, "linux/amd64")?;
        }
        Ok(())
    });
}

const MINUTE: i64 = 60_000;

#[test]
fn runners_leave_the_room_kept_for_an_older_job() {
    let f = fixture();
    let other = RepoId::new();
    write(&f, |tx| {
        sentinel_store::jobs::insert_repo(tx, f.tenant, other, "other", NOW)
    });
    let w = worker(&f, 12_000, 64 << 30, &[CLASS]);
    let place = |minutes| {
        write(&f, |tx| {
            runner_lease::place(tx, w, &[], at(NOW.0 + minutes * MINUTE))
        })
        .is_some()
    };
    pipeline_job(&f, f.tenant, other, 8, NOW);
    for id in 1..=4 {
        job_at(&f, f.repo, id, JobState::Queued, None, at(NOW.0 + 1));
    }
    assert!(place(4), "beside it there is room for one");
    assert!(!place(4), "the older job needs the other 8 cores");
    assert!(place(5), "between two spells nothing is kept");
    assert!(!place(7));
}

#[test]
fn a_runner_whose_job_is_older_leaves_no_room() {
    let f = fixture();
    let w = worker(&f, 12_000, 64 << 30, &[CLASS]);
    for id in 1..=2 {
        queued(&f, id);
    }
    pipeline_job(&f, f.tenant, f.repo, 12, at(NOW.0 + 1));
    job_at(&f, f.repo, 3, JobState::Queued, None, at(NOW.0 + 2));
    let place = || {
        write(&f, |tx| {
            runner_lease::place(tx, w, &[], at(NOW.0 + 4 * MINUTE))
        })
        .is_some()
    };
    assert!(place());
    assert!(place());
    assert!(!place(), "the third came after the job");
}

#[test]
fn runners_leave_room_for_an_organization_that_holds_no_more_than_theirs() {
    let f = fixture();
    let (tenant, repo) = (TenantId::new(), RepoId::new());
    let user = Principal::new(UserId::new(), Permissions::ALL, None, None);
    write(&f, |tx| {
        provisioning::insert_human(tx, user.user, "second", true, NOW)?;
        auth::create_namespace(
            tx,
            user,
            tenant,
            Namespace::parse("umbrella").unwrap(),
            NamespaceKind::Organization,
            NOW,
        )?;
        auth::create_repo(tx, user, tenant, repo, "app", NOW)?;
        tenancy::grant_pool(tx, Authority::HostLocal, f.pool, tenant, NOW)
    });
    let w = worker(&f, 12_000, 64 << 30, &[CLASS]);
    let elsewhere = worker(&f, 8_000, 64 << 30, &[]);
    pipeline_job(&f, tenant, repo, 8, NOW);
    let offered = write(&f, |tx| dispatch::place(tx, elsewhere, f.pool, 60_000, NOW));
    assert!(offered.is_some(), "it holds 8 cores");
    pipeline_job(&f, tenant, repo, 12, NOW);
    for id in 1..=4 {
        job_at(&f, f.repo, id, JobState::Queued, None, at(NOW.0 + 1));
    }
    let place = || {
        write(&f, |tx| {
            runner_lease::place(tx, w, &[], at(NOW.0 + 4 * MINUTE))
        })
        .is_some()
    };
    assert!(place(), "they hold nothing");
    assert!(place(), "they hold 4 cores");
    assert!(!place(), "they hold 8 cores, too");
}

#[test]
fn jobs_leave_the_room_kept_for_an_older_runner() {
    let f = fixture();
    let other = RepoId::new();
    write(&f, |tx| {
        sentinel_store::jobs::insert_repo(tx, f.tenant, other, "other", NOW)
    });
    let w = worker(&f, 6_000, 64 << 30, &[CLASS]);
    let runner = |minutes| {
        write(&f, |tx| {
            runner_lease::place(tx, w, &[], at(NOW.0 + minutes * MINUTE))
        })
        .is_some()
    };
    let job = |minutes| {
        write(&f, |tx| {
            dispatch::place(tx, w, f.pool, 60_000, at(NOW.0 + minutes * MINUTE))
        })
        .map(|offer| offer.attempt)
    };
    pipeline_job(&f, f.tenant, other, 4, NOW);
    assert!(job(0).is_some(), "it holds 4 of 6 cores");
    queued(&f, 1);
    for _ in 0..6 {
        pipeline_job(&f, f.tenant, other, 1, at(NOW.0 + 1));
    }
    assert!(!runner(1));
    assert!(job(1).is_some(), "the runner has not waited for 3 minutes");
    assert!(!runner(4));
    assert!(job(4).is_none(), "the last core is part of its room");
    assert!(!runner(5));
    assert!(job(5).is_some(), "between two spells nothing is kept");
}

#[test]
fn jobs_leave_no_room_for_a_runner_that_came_later_or_cannot_start() {
    let f = fixture();
    let w = worker(&f, 6_000, 64 << 30, &[CLASS]);
    let small = worker(&f, 2_000, 64 << 30, &[CLASS]);
    let runner = |w, minutes, skip: &[RepoId]| {
        write(&f, |tx| {
            runner_lease::place(tx, w, skip, at(NOW.0 + minutes * MINUTE))
        })
        .is_some()
    };
    let job = |w, minutes| {
        write(&f, |tx| {
            dispatch::place(tx, w, f.pool, 60_000, at(NOW.0 + minutes * MINUTE))
        })
        .is_some()
    };
    pipeline_job(&f, f.tenant, f.repo, 4, NOW);
    assert!(job(w, 0));
    pipeline_job(&f, f.tenant, f.repo, 1, NOW);
    job_at(&f, f.repo, 1, JobState::Queued, None, at(NOW.0 + 1));
    assert!(!runner(w, 4, &[]));
    assert!(job(w, 4), "the job is older");
    pipeline_job(&f, f.tenant, f.repo, 1, at(NOW.0 + 2));
    assert!(!runner(small, 4, &[]));
    assert!(job(small, 4), "it is larger than the machine");
    pipeline_job(&f, f.tenant, f.repo, 1, at(NOW.0 + 2));
    assert!(!runner(w, 4, &[f.repo]));
    assert!(job(w, 4), "its registration fails");
}

#[test]
fn an_organization_that_holds_less_leaves_no_room_for_the_runner_of_another() {
    let f = fixture();
    let (tenant, repo) = (TenantId::new(), RepoId::new());
    let user = Principal::new(UserId::new(), Permissions::ALL, None, None);
    write(&f, |tx| {
        provisioning::insert_human(tx, user.user, "second", true, NOW)?;
        auth::create_namespace(
            tx,
            user,
            tenant,
            Namespace::parse("umbrella").unwrap(),
            NamespaceKind::Organization,
            NOW,
        )?;
        auth::create_repo(tx, user, tenant, repo, "app", NOW)?;
        tenancy::grant_pool(tx, Authority::HostLocal, f.pool, tenant, NOW)
    });
    let w = worker(&f, 6_000, 64 << 30, &[CLASS]);
    let job = |minutes| {
        write(&f, |tx| {
            dispatch::place(tx, w, f.pool, 60_000, at(NOW.0 + minutes * MINUTE))
        })
        .is_some()
    };
    pipeline_job(&f, f.tenant, f.repo, 4, NOW);
    assert!(job(0));
    queued(&f, 1);
    for _ in 0..2 {
        pipeline_job(&f, tenant, repo, 1, at(NOW.0 + 1));
    }
    let waits = write(&f, |tx| {
        runner_lease::place(tx, w, &[], at(NOW.0 + 4 * MINUTE))
    });
    assert!(waits.is_none());
    assert!(
        job(4),
        "the runner's organization holds 4 cores, this one none"
    );
}

#[test]
fn an_organization_with_many_waiting_runners_does_not_hide_the_one_of_another() {
    let f = fixture();
    let (tenant, repo) = (TenantId::new(), RepoId::new());
    let user = Principal::new(UserId::new(), Permissions::ALL, None, None);
    write(&f, |tx| {
        provisioning::insert_human(tx, user.user, "second", true, NOW)?;
        auth::create_namespace(
            tx,
            user,
            tenant,
            Namespace::parse("umbrella").unwrap(),
            NamespaceKind::Organization,
            NOW,
        )?;
        auth::create_repo(tx, user, tenant, repo, "app", NOW)?;
        tenancy::grant_pool(tx, Authority::HostLocal, f.pool, tenant, NOW)?;
        tx.execute("UPDATE tenants SET runner_mode = 1", [])?;
        Ok(())
    });
    let w = worker(&f, 6_000, 64 << 30, &[CLASS]);
    pipeline_job(&f, f.tenant, f.repo, 4, NOW);
    let starts = |minutes| {
        write(&f, |tx| {
            dispatch::place(tx, w, f.pool, 60_000, at(NOW.0 + minutes * MINUTE))
        })
        .is_some()
    };
    assert!(starts(0));
    for id in 1..=12 {
        let many = RepoId::new();
        write(&f, |tx| {
            sentinel_store::jobs::insert_repo(tx, f.tenant, many, &format!("r{id}"), NOW)
        });
        job(&f, many, id, JobState::Queued, None);
    }
    write(&f, |tx| {
        let class = RunnerClass::parse(CLASS).unwrap();
        let seen = Observed {
            job: 99,
            run: 1_099,
            class,
            state: JobState::Queued,
            runner: None,
            conclusion: None,
        };
        runner::observe(tx, tenant, repo, &seen, at(NOW.0 + 1))
    });
    pipeline_job(&f, tenant, repo, 1, at(NOW.0 + 2));
    let waits = write(&f, |tx| {
        runner_lease::place(tx, w, &[], at(NOW.0 + 4 * MINUTE))
    });
    assert!(waits.is_none());
    assert!(!starts(4), "its organization's own runner is older");
}

#[test]
fn a_repository_that_runs_only_at_github_counts_as_one_that_needs_a_place() {
    let f = fixture();
    let owned = PoolId::new();
    let busy = RepoId::new();
    write(&f, |tx| {
        let host = Authority::HostLocal;
        tenancy::create_pool(tx, host, owned, "own", PoolKind::Dedicated(f.tenant), NOW)?;
        sentinel_store::jobs::insert_repo(tx, f.tenant, busy, "busy", NOW)
    });
    let f = Fixture { pool: owned, ..f };
    let w = worker(&f, 12_000, 64 << 30, &[CLASS]);
    for id in 2..=4 {
        job(&f, busy, id, JobState::Queued, None);
    }
    assert!(place(&f, w).is_some());
    assert!(place(&f, w).is_some());
    let alone = write(&f, |tx| runner_lease::place(tx, w, &[], NOW));
    assert!(alone.is_some(), "no other repository had work");
    job(&f, f.repo, 1, JobState::Queued, None);
    let second = worker(&f, 12_000, 64 << 30, &[CLASS]);
    for id in 5..=7 {
        job(&f, busy, id, JobState::Queued, None);
    }
    let held = (0..4)
        .filter_map(|_| write(&f, |tx| runner_lease::place(tx, second, &[], NOW)))
        .collect::<Vec<_>>();
    assert_eq!(held.iter().filter(|p| p.repo == busy).count(), 2);
}

#[test]
fn runners_are_placed_within_the_share_of_the_organization() {
    let f = fixture();
    let w = worker(&f, 16_000, 64 << 30, &[CLASS]);
    let share = |cpu_millis| Capacity {
        cpu_millis,
        memory_bytes: 24 << 30,
        disk_bytes: 50 << 30,
    };
    queued(&f, 1);
    queued(&f, 2);
    let grant = |cpu_millis| {
        let (pool, tenant) = (f.pool, f.tenant);
        write(&f, |tx| {
            let host = Authority::HostLocal;
            tenancy::grant_pool_share(tx, host, pool, tenant, Some(share(cpu_millis)), NOW)
        });
    };
    grant(6_000);
    assert!(place(&f, w).is_some());
    assert!(place(&f, w).is_none(), "the second runner needs 4 cores");
    grant(8_000);
    assert!(place(&f, w).is_some());
}

#[test]
fn capacity_returns_when_the_worker_says_the_sandbox_is_gone_and_not_before() {
    let f = fixture();
    let w = worker(&f, 4_000, 8 << 30, &[CLASS]);
    queued(&f, 1);
    let id = registered(&f, w, 91);
    let name = runner_lease::runner_name(id);
    job(&f, f.repo, 1, JobState::InProgress, Some(&name));
    assert_eq!(lease(&f, id).job, Some(1));
    job(&f, f.repo, 1, JobState::Completed, Some(&name));
    let over = lease(&f, id);
    assert_eq!(over.reason.as_deref(), Some(runner_lease::JOB_COMPLETED));
    assert!(!over.released);
    assert_eq!(free_cpu(&f, w), 0);
    assert_eq!(runner_lease::ending(&f.conn).unwrap(), [(w, id)]);

    let stranger = worker(&f, 4_000, 8 << 30, &[CLASS]);
    assert!(!write(&f, |tx| {
        runner_lease::release(tx, stranger, id, runner_lease::SANDBOX_GONE, at(5_000))
    }));
    assert!(write(&f, |tx| {
        runner_lease::release(tx, w, id, runner_lease::SANDBOX_GONE, at(5_000))
    }));
    assert_eq!(free_cpu(&f, w), 4_000);
    assert_eq!(
        lease(&f, id).reason.as_deref(),
        Some(runner_lease::JOB_COMPLETED),
        "why it ended is not overwritten"
    );
}

#[test]
fn a_registration_is_removed_only_once_its_lease_is_over() {
    let f = fixture();
    let w = worker(&f, 16_000, 64 << 30, &[CLASS]);
    queued(&f, 1);
    let id = registered(&f, w, 91);
    assert!(runner_lease::to_unregister(&f.conn, 16).unwrap().is_empty());
    assert!(write(&f, |tx| runner_lease::end(
        tx,
        id,
        runner_lease::IDLE
    )));
    let due = runner_lease::to_unregister(&f.conn, 16).unwrap();
    assert_eq!((due.len(), due[0].lease, due[0].runner), (1, id, 91));
    assert!(write(&f, |tx| runner_lease::unregistered(
        tx,
        id,
        at(9_000)
    )));
    assert!(runner_lease::to_unregister(&f.conn, 16).unwrap().is_empty());
}

#[test]
fn a_registration_whose_answer_was_lost_is_known_to_be_missing() {
    let f = fixture();
    let w = worker(&f, 16_000, 64 << 30, &[CLASS]);
    queued(&f, 1);
    let id = place(&f, w).unwrap().id;
    write(&f, |tx| runner_lease::accept(tx, w, id, NOW));
    let asked = |f: &Fixture| runner_lease::registering(&f.conn, 8).unwrap()[0].asked;
    assert!(!asked(&f));
    assert!(write(&f, |tx| runner_lease::asking(tx, id, NOW)));
    assert!(asked(&f));
    assert!(
        !write(&f, |tx| runner_lease::asking(tx, id, NOW)),
        "GitHub is asked once for one name"
    );
}

#[test]
fn an_unanswered_offer_lapses_and_a_late_answer_does_not_revive_it() {
    let f = fixture();
    let w = worker(&f, 4_000, 8 << 30, &[CLASS]);
    queued(&f, 1);
    let id = place(&f, w).unwrap().id;
    let due = at(NOW.0 + dispatch::OFFER_ACK_MS);
    assert!(!runner_lease::sweep_due(&f.conn, at(due.0 - 1)).unwrap());
    assert!(runner_lease::sweep_due(&f.conn, due).unwrap());
    assert_eq!(write(&f, |tx| runner_lease::sweep(tx, due)), 1);
    assert_eq!(free_cpu(&f, w), 4_000);
    assert!(!write(&f, |tx| runner_lease::accept(tx, w, id, due)));
    // The worker that took it anyway is told to stop as soon as it says so.
    let compared = runner_lease::compare(&f.conn, w, &[id]).unwrap();
    assert_eq!(compared.stop, [id]);
}

#[test]
fn a_lease_ends_at_its_lifetime_whatever_its_job_does() {
    let f = fixture();
    let w = worker(&f, 4_000, 8 << 30, &[CLASS]);
    queued(&f, 1);
    let id = registered(&f, w, 91);
    let name = runner_lease::runner_name(id);
    job(&f, f.repo, 1, JobState::InProgress, Some(&name));
    let last = at(NOW.0 + runner_lease::LIFETIME_MS);
    assert_eq!(write(&f, |tx| runner_lease::sweep(tx, at(last.0 - 1))), 0);
    assert_eq!(write(&f, |tx| runner_lease::sweep(tx, last)), 1);
    let over = lease(&f, id);
    assert_eq!(over.reason.as_deref(), Some(runner_lease::LIFETIME));
    assert!(!over.released, "its sandbox still has to go");
}

#[test]
fn a_workers_own_list_settles_what_a_lost_link_left_open() {
    let f = fixture();
    let w = worker(&f, 32_000, 64 << 30, &[CLASS]);
    for id in 1..=4 {
        queued(&f, id);
    }
    let kept = registered(&f, w, 91);
    let gone = registered(&f, w, 92);
    let over = registered(&f, w, 93);
    write(&f, |tx| runner_lease::end(tx, over, runner_lease::IDLE));
    let answered = place(&f, w).unwrap().id;
    let unknown = RunnerLeaseId::new();
    assert_eq!(
        runner_lease::compare(&f.conn, w, &[kept, over, answered, unknown]).unwrap(),
        Compared {
            gone: vec![gone],
            taken: vec![answered],
            stop: vec![over, unknown],
        }
    );
    // An offer still on its way is not a lease the worker lost.
    let early = runner_lease::compare(&f.conn, w, &[kept, gone, over]).unwrap();
    assert_eq!((early.gone.len(), early.taken.len()), (0, 0));
}

#[test]
fn a_runner_takes_a_job_of_any_repository_of_its_tenant() {
    let f = fixture();
    let other = RepoId::new();
    write(&f, |tx| {
        sentinel_store::jobs::insert_repo(tx, f.tenant, other, "other", NOW)
    });
    let w = worker(&f, 16_000, 64 << 30, &[CLASS]);
    queued(&f, 1);
    let id = registered(&f, w, 91);
    let name = runner_lease::runner_name(id);
    job(&f, other, 2, JobState::InProgress, Some(&name));
    assert_eq!(lease(&f, id).job, Some(2));
    assert!(
        runner_lease::idle(&f.conn, at(1 << 40), 1, 16)
            .unwrap()
            .is_empty(),
        "it has a job"
    );
    assert_eq!(
        runner_lease::unsettled(&f.conn, f.tenant, other, 16).unwrap(),
        [2]
    );
    // The job it was placed for still needs one.
    assert!(place(&f, w).is_some());
    job(&f, other, 2, JobState::Completed, Some(&name));
    assert!(lease(&f, id).reason.is_some());
}

#[test]
fn a_job_only_moves_forward_whatever_order_its_facts_arrive_in() {
    let f = fixture();
    let w = worker(&f, 16_000, 64 << 30, &[CLASS]);
    queued(&f, 1);
    let id = registered(&f, w, 91);
    let name = runner_lease::runner_name(id);
    // The start was never delivered: the end alone says which runner had the job.
    job(&f, f.repo, 1, JobState::Completed, Some(&name));
    assert_eq!(lease(&f, id).job, Some(1));
    assert!(lease(&f, id).reason.is_some());
    job(&f, f.repo, 1, JobState::InProgress, Some(&name));
    queued(&f, 1);
    let seen = runner::job(&f.conn, f.tenant, f.repo, 1).unwrap().unwrap();
    assert_eq!(seen.state, JobState::Completed);
    assert!(!runner_lease::demand(&f.conn).unwrap());
}

#[test]
fn a_repository_made_public_keeps_only_the_jobs_already_running() {
    let f = fixture();
    let w = worker(&f, 32_000, 64 << 30, &[CLASS]);
    for id in 1..=3 {
        queued(&f, id);
    }
    let running = registered(&f, w, 91);
    job(
        &f,
        f.repo,
        1,
        JobState::InProgress,
        Some(&runner_lease::runner_name(running)),
    );
    let waiting = registered(&f, w, 92);
    assert!(write(&f, |tx| {
        runner_lease::withdraw(tx, f.tenant, Some(f.repo), runner_lease::PUBLIC)
    }));
    assert_eq!(lease(&f, running).reason, None);
    assert_eq!(
        lease(&f, waiting).reason.as_deref(),
        Some(runner_lease::PUBLIC)
    );
    assert!(!runner_lease::demand(&f.conn).unwrap());
    assert!(!write(&f, |tx| {
        runner_lease::withdraw(tx, f.tenant, Some(f.repo), runner_lease::PUBLIC)
    }));
}

#[test]
fn a_revoked_worker_holds_nothing_and_its_registrations_go() {
    let f = fixture();
    let w = worker(&f, 16_000, 64 << 30, &[CLASS]);
    queued(&f, 1);
    let id = registered(&f, w, 91);
    write(&f, |tx| {
        workers::revoke(tx, Authority::HostLocal, w, at(9_000))
    });
    let over = lease(&f, id);
    assert!(over.released);
    assert_eq!(over.reason.as_deref(), Some(runner_lease::REVOKED));
    assert_eq!(runner_lease::to_unregister(&f.conn, 16).unwrap().len(), 1);
}

#[test]
fn a_worker_with_a_runner_is_not_uninstalled_under_it() {
    let f = fixture();
    let w = worker(&f, 16_000, 64 << 30, &[CLASS]);
    queued(&f, 1);
    let id = registered(&f, w, 91);
    write(&f, |tx| {
        workers::request_uninstall(tx, Authority::HostLocal, w, NOW)
    });
    let settle = |f: &Fixture| write(f, |tx| workers::settle_uninstalls(tx, at(9_000)));
    assert!(settle(&f).is_empty());
    write(&f, |tx| {
        runner_lease::release(tx, w, id, runner_lease::SANDBOX_GONE, at(9_000))
    });
    assert_eq!(settle(&f), [w]);
}
