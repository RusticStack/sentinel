//! Authoritative host policy: what a worker reports about itself never exceeds what the controller approved, and a
//! policy change recomputes the offered size in both directions at once.

use std::assert_matches;

use sentinel_auth::secret::Secret;
use sentinel_core::{
    PoolId, UnixMillis, UserId, WorkerId,
    auth::{Permissions as P, Principal},
};
use sentinel_protocol::negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion};
use sentinel_store::{
    Durability, Error, Store,
    auth::Authority,
    dispatch::{self, Capacity},
    local_auth::{self, Event},
    tenancy::{self, PoolKind},
    workers::{self, EnrollmentTerms, HostPolicy, Presentation},
};

const NOW: UnixMillis = UnixMillis(1_000);
const GIB: i64 = 1 << 30;

fn at(ms: i64) -> UnixMillis {
    UnixMillis(ms)
}

struct Fixture {
    _dir: tempfile::TempDir,
    store: Store,
    pool: PoolId,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap();
    let pool = PoolId::new();
    store
        .writer()
        .write(move |tx| {
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                pool,
                "builders",
                PoolKind::Shared,
                NOW,
            )
        })
        .unwrap();
    Fixture {
        _dir: dir,
        store,
        pool,
    }
}

fn policy() -> HostPolicy {
    HostPolicy {
        cpu_millis: Some(4_000),
        memory_bytes: Some(8 * GIB),
        disk_bytes: Some(50 * GIB),
        priority: 25,
    }
}

fn enroll(f: &Fixture, policy: HostPolicy) -> WorkerId {
    enroll_on(f, policy, false)
}

fn enroll_on(f: &Fixture, policy: HostPolicy, exposed: bool) -> WorkerId {
    let terms = EnrollmentTerms {
        pool: f.pool,
        lifetime_ms: 60_000,
        policy,
        exposed,
    };
    let worker = WorkerId::new();
    f.store
        .writer()
        .write(move |tx| {
            let issued = workers::issue_enrollment_with(tx, Authority::HostLocal, terms, NOW)?;
            workers::enroll(
                tx,
                &issued.secret,
                Presentation {
                    worker,
                    fingerprint: Secret::generate().digest(),
                    name: "builder",
                    negotiated: Negotiated {
                        protocol: ProtocolVersion(1),
                        capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                        arch: Arch::X86_64,
                    },
                },
                at(2_000),
            )
        })
        .unwrap();
    worker
}

fn report(f: &Fixture, worker: WorkerId, cpu: i64, memory: i64, disk: i64) {
    f.store
        .writer()
        .write(move |tx| {
            dispatch::report_capacity(
                tx,
                worker,
                Capacity {
                    cpu_millis: cpu,
                    memory_bytes: memory,
                    disk_bytes: disk,
                },
            )
        })
        .unwrap();
}

fn set(f: &Fixture, worker: WorkerId, policy: HostPolicy) {
    f.store
        .writer()
        .write(move |tx| workers::set_policy(tx, Authority::HostLocal, worker, policy))
        .unwrap();
}

fn view(f: &Fixture, worker: WorkerId) -> workers::HostView {
    f.store
        .read(|c| workers::host_view(c, Authority::HostLocal, worker))
        .unwrap()
}

fn offered(f: &Fixture, worker: WorkerId) -> Capacity {
    f.store
        .read(|c| dispatch::free_capacity(c, worker))
        .unwrap()
}

#[test]
fn a_worker_that_reports_more_than_approved_is_capped_however_often_it_says_so() {
    let f = fixture();
    let worker = enroll(&f, policy());

    // The first hello and every later one claim a far larger host than the controller approved.
    for claim in [16_000, 64_000, 256_000] {
        report(&f, worker, claim, 512 * GIB, 4_000 * GIB);
        assert_eq!(
            offered(&f, worker),
            Capacity {
                cpu_millis: 4_000,
                memory_bytes: 8 * GIB,
                disk_bytes: 50 * GIB
            }
        );
    }
    let v = view(&f, worker);
    assert_eq!(v.policy, policy(), "a report never rewrites the approval");
    assert_eq!(v.reported_cpu_millis, 256_000, "the report is kept apart");
    assert_eq!(v.effective_cpu_millis, 4_000);

    // A host smaller than its approval keeps its own size, and an unreported disk takes the ceiling.
    report(&f, worker, 2_000, 4 * GIB, 0);
    assert_eq!(
        offered(&f, worker),
        Capacity {
            cpu_millis: 2_000,
            memory_bytes: 4 * GIB,
            disk_bytes: 50 * GIB
        }
    );
}

#[test]
fn approved_ceilings_and_priority_survive_a_controller_restart() {
    let f = fixture();
    let worker = enroll(&f, policy());
    report(&f, worker, 16_000, 64 * GIB, 500 * GIB);
    let lowered = HostPolicy {
        cpu_millis: Some(3_000),
        memory_bytes: Some(6 * GIB),
        disk_bytes: Some(40 * GIB),
        priority: -7,
    };
    set(&f, worker, lowered);
    let before = view(&f, worker);
    assert_eq!(before.policy, lowered);

    // Close the database and open the same file again, as a restarted controller does.
    let Fixture { _dir, store, pool } = f;
    drop(store);
    let store = Store::open(_dir.path().join("metadata.sqlite"), Durability::Normal).unwrap();
    let f = Fixture { _dir, store, pool };

    let after = view(&f, worker);
    assert_eq!(
        after.policy, lowered,
        "the approval is stored, not remembered by a session"
    );
    assert_eq!(after.effective_cpu_millis, 3_000);
    assert_eq!(after.reported_cpu_millis, 16_000);
    let approved = f.store.read(dispatch::approved_by_worker).unwrap();
    assert_eq!(approved[&worker].priority, -7);
    assert!(
        !approved[&worker]
            .abilities()
            .outdo(approved[&worker].abilities())
    );
    assert_eq!(
        offered(&f, worker),
        Capacity {
            cpu_millis: 3_000,
            memory_bytes: 6 * GIB,
            disk_bytes: 40 * GIB
        }
    );

    // The reconnecting worker states its whole machine again: still capped by the stored approval.
    report(&f, worker, 64_000, 512 * GIB, 4_000 * GIB);
    assert_eq!(
        offered(&f, worker),
        Capacity {
            cpu_millis: 3_000,
            memory_bytes: 6 * GIB,
            disk_bytes: 40 * GIB
        }
    );
    assert_eq!(view(&f, worker).policy, lowered);
}

#[test]
fn a_policy_change_recomputes_the_offered_size_both_ways_without_a_new_report() {
    let f = fixture();
    let worker = enroll(&f, policy());
    report(&f, worker, 16_000, 64 * GIB, 500 * GIB);

    // Raising the ceilings takes effect at once, up to the host's own report.
    set(
        &f,
        worker,
        HostPolicy {
            cpu_millis: Some(8_000),
            memory_bytes: Some(128 * GIB),
            disk_bytes: Some(200 * GIB),
            priority: 25,
        },
    );
    assert_eq!(
        offered(&f, worker),
        Capacity {
            cpu_millis: 8_000,
            memory_bytes: 64 * GIB,
            disk_bytes: 200 * GIB
        },
        "never above what the host itself reported"
    );

    // Removing the ceilings offers the whole report, and no more.
    set(&f, worker, HostPolicy::default());
    assert_eq!(
        offered(&f, worker),
        Capacity {
            cpu_millis: 16_000,
            memory_bytes: 64 * GIB,
            disk_bytes: 500 * GIB
        }
    );

    // Reducing them again stops new oversubscription at once.
    set(
        &f,
        worker,
        HostPolicy {
            cpu_millis: Some(1_000),
            memory_bytes: Some(GIB),
            disk_bytes: Some(10 * GIB),
            priority: 0,
        },
    );
    assert_eq!(
        offered(&f, worker),
        Capacity {
            cpu_millis: 1_000,
            memory_bytes: GIB,
            disk_bytes: 10 * GIB
        }
    );
}

#[test]
fn a_size_the_worker_never_stated_is_reduced_but_never_invented() {
    let f = fixture();
    let worker = enroll(&f, HostPolicy::default());
    // No capacity report yet: the controller offers nothing, whatever the policy says.
    set(&f, worker, policy());
    let v = view(&f, worker);
    assert_eq!((v.reported_cpu_millis, v.reported_memory_bytes), (0, 0));
    assert_eq!((v.effective_cpu_millis, v.effective_memory_bytes), (0, 0));
    set(
        &f,
        worker,
        HostPolicy {
            cpu_millis: Some(64_000),
            ..policy()
        },
    );
    assert_eq!(
        view(&f, worker).effective_cpu_millis,
        0,
        "a ceiling is a limit, not a grant"
    );

    // A disk that was never reported is not enforced once its ceiling goes away.
    assert_eq!(view(&f, worker).effective_disk_bytes, 50 * GIB);
    set(&f, worker, HostPolicy::default());
    assert_eq!(view(&f, worker).effective_disk_bytes, 0);
}

#[test]
fn priority_is_the_controllers_alone_and_every_change_is_audited() {
    let f = fixture();
    let worker = enroll(&f, policy());
    assert_eq!(view(&f, worker).policy.priority, 25);

    // Nothing the worker sends reaches the priority or the ceilings.
    report(&f, worker, 99_000, 999 * GIB, 9_999 * GIB);
    assert_eq!(view(&f, worker).policy, policy());

    // Only platform administration sets policy, and the range is checked.
    let member = Principal::new(UserId::new(), P::ALL, None, None);
    let refused = f.store.writer().write(move |tx| {
        workers::set_policy(
            tx,
            Authority::credential(member),
            worker,
            HostPolicy::default(),
        )
    });
    assert_matches!(refused, Err(Error::Forbidden));
    let shown = f
        .store
        .read(move |c| workers::host_view(c, Authority::credential(member), worker));
    assert_matches!(shown, Err(Error::Forbidden));
    for bad in [
        HostPolicy {
            priority: 101,
            ..policy()
        },
        HostPolicy {
            cpu_millis: Some(0),
            ..policy()
        },
        HostPolicy {
            memory_bytes: Some(-1),
            ..policy()
        },
    ] {
        let rejected = f
            .store
            .writer()
            .write(move |tx| workers::set_policy(tx, Authority::HostLocal, worker, bad));
        assert_matches!(rejected, Err(Error::InvalidInput(_)), "{bad:?}");
    }
    assert_eq!(view(&f, worker).policy, policy());

    set(
        &f,
        worker,
        HostPolicy {
            priority: -40,
            ..policy()
        },
    );
    assert_eq!(view(&f, worker).policy.priority, -40);
    let changes: Vec<_> = f
        .store
        .read(|c| local_auth::recent_audit(c, 50))
        .unwrap()
        .into_iter()
        .filter(|row| row.event == Event::WorkerPolicyChanged)
        .collect();
    assert_eq!(changes.len(), 1);
    assert!(changes[0].host_local);
    let detail = changes[0].detail.as_deref().unwrap();
    assert!(detail.contains("priority=-40"));
    assert_eq!(changes[0].about, Some(local_auth::About::Worker(worker)));

    // A revoked worker has no policy to read or change.
    f.store
        .writer()
        .write(move |tx| workers::revoke(tx, Authority::HostLocal, worker, at(9_000)))
        .unwrap();
    assert_matches!(
        f.store
            .read(|c| workers::host_view(c, Authority::HostLocal, worker)),
        Err(Error::NotFound)
    );
}

#[test]
fn a_machine_where_others_have_root_is_known_from_its_enrollment_until_somebody_changes_it() {
    let f = fixture();
    let own = enroll(&f, policy());
    let shared = enroll_on(&f, policy(), true);
    let marked = || f.store.read(workers::exposed).unwrap();
    assert!(!view(&f, own).exposed && view(&f, shared).exposed);
    assert_eq!(marked(), [shared].into());

    let say = |worker, exposed| {
        f.store
            .writer()
            .write(move |tx| workers::set_exposed(tx, Authority::HostLocal, worker, exposed))
    };
    say(own, true).unwrap();
    say(shared, false).unwrap();
    assert_eq!(marked(), [own].into());
    assert_matches!(say(WorkerId::new(), true), Err(Error::NotFound));

    let mut told: Vec<_> = f
        .store
        .read(|c| local_auth::recent_audit(c, 50))
        .unwrap()
        .into_iter()
        .filter(|row| row.event == Event::WorkerPolicyChanged)
        .map(|row| (row.about, row.detail.unwrap()))
        .collect();
    told.sort_by(|a, b| a.1.cmp(&b.1));
    assert_eq!(
        told,
        [
            (
                Some(local_auth::About::Worker(shared)),
                "others-have-root=no".to_owned()
            ),
            (
                Some(local_auth::About::Worker(own)),
                "others-have-root=yes".to_owned()
            ),
        ]
    );
}
