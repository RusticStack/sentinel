//! Redeeming an enrollment: the secret authorizes the TLS fingerprint the machine presents, bound to the pool in
//! the one transaction that spends it.

use sentinel_auth::secret::{Digest, Secret};
use sentinel_core::{PoolId, UnixMillis, WorkerId};
use sentinel_protocol::negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion};
use sentinel_store::{
    Durability, Error, Store,
    auth::Authority,
    local_auth,
    tenancy::{self, PoolKind},
    workers::{self, EnrollmentTerms, HostPolicy, Presentation},
};

const NOW: UnixMillis = UnixMillis(1_000);
const LIFETIME_MS: i64 = 60_000;

fn at(ms: i64) -> UnixMillis {
    UnixMillis(ms)
}

fn negotiated() -> Negotiated {
    Negotiated {
        protocol: ProtocolVersion(1),
        capabilities: Capabilities::REQUIRED,
        arch: Arch::X86_64,
    }
}

fn fingerprint() -> Digest {
    Secret::generate().digest()
}

struct Fixture {
    dir: tempfile::TempDir,
    store: Store,
    pool: PoolId,
}

fn create_pool(store: &Store, name: &'static str) -> PoolId {
    let pool = PoolId::new();
    store
        .writer()
        .write(move |tx| {
            tenancy::create_pool(tx, Authority::HostLocal, pool, name, PoolKind::Shared, NOW)
        })
        .unwrap();
    pool
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap();
    let pool = create_pool(&store, "builders");
    Fixture { dir, store, pool }
}

fn issue(store: &Store, pool: PoolId) -> workers::Enrollment {
    let terms = EnrollmentTerms {
        pool,
        lifetime_ms: LIFETIME_MS,
        policy: HostPolicy {
            cpu_millis: Some(4_000),
            memory_bytes: None,
            disk_bytes: None,
            priority: 3,
        },
    };
    store
        .writer()
        .write(move |tx| workers::issue_enrollment_with(tx, Authority::HostLocal, terms, NOW))
        .unwrap()
}

fn secret_of(enrollment: &workers::Enrollment) -> Secret {
    let mut text = String::new();
    enrollment.secret.expose(&mut text);
    Secret::parse(&text).unwrap()
}

fn present(
    store: &Store,
    secret: Secret,
    worker: WorkerId,
    fp: Digest,
    now: i64,
) -> Result<Option<workers::Worker>, Error> {
    store.writer().write(move |tx| {
        workers::redeem(
            tx,
            &secret,
            Presentation {
                worker,
                fingerprint: fp,
                name: "builder",
                negotiated: negotiated(),
            },
            at(now),
            workers::UNATTRIBUTED,
        )
    })
}

fn refusals(store: &Store) -> usize {
    store
        .read(|c| local_auth::recent_audit(c, 100))
        .unwrap()
        .iter()
        .filter(|row| row.event == local_auth::Event::WorkerEnrollmentRefused)
        .count()
}

fn status(f: &Fixture, enrollment: &workers::Enrollment) -> workers::EnrollmentState {
    let id = enrollment.id;
    f.store
        .read(|c| workers::enrollment_status(c, Authority::HostLocal, id, at(2_000)))
        .unwrap()
        .state
}

#[test]
fn one_redemption_binds_the_fingerprint_to_the_enrollments_pool() {
    let f = fixture();
    let other = create_pool(&f.store, "elsewhere");
    let enrollment = issue(&f.store, f.pool);
    let (worker, fp) = (WorkerId::new(), fingerprint());

    let enrolled = present(&f.store, secret_of(&enrollment), worker, fp, 2_000)
        .unwrap()
        .unwrap();
    assert_eq!((enrolled.id, enrolled.pool), (worker, f.pool));
    assert_eq!(enrolled.policy.cpu_millis, Some(4_000));
    assert_eq!(enrolled.policy.priority, 3);

    let known = f.store.read(|c| workers::authenticate(c, &fp)).unwrap();
    assert_eq!((known.id, known.pool), (worker, f.pool));
    assert_eq!(status(&f, &enrollment), workers::EnrollmentState::Redeemed);
    // The worker belongs to the enrollment's pool only.
    let in_pool = |pool| {
        f.store
            .read(|c| workers::in_pool(c, Authority::HostLocal, pool))
            .unwrap()
    };
    assert_eq!(in_pool(f.pool).len(), 1);
    assert!(in_pool(other).is_empty());
}

#[test]
fn a_secret_is_single_use_for_every_other_machine() {
    let f = fixture();
    let enrollment = issue(&f.store, f.pool);
    let secret = || secret_of(&enrollment);
    let (worker, fp) = (WorkerId::new(), fingerprint());
    present(&f.store, secret(), worker, fp, 2_000)
        .unwrap()
        .unwrap();

    // A second machine, the same identifier with another certificate, and the reverse.
    for (id, print) in [
        (WorkerId::new(), fingerprint()),
        (worker, fingerprint()),
        (WorkerId::new(), fp),
    ] {
        assert!(
            present(&f.store, secret(), id, print, 2_500)
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        f.store
            .read(|c| workers::in_pool(c, Authority::HostLocal, f.pool))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn the_same_machine_may_repeat_the_call_whose_answer_was_lost_but_only_for_a_while() {
    let f = fixture();
    let enrollment = issue(&f.store, f.pool);
    let secret = || secret_of(&enrollment);
    let (worker, fp) = (WorkerId::new(), fingerprint());
    let first = present(&f.store, secret(), worker, fp, 2_000)
        .unwrap()
        .unwrap();

    let again = present(&f.store, secret(), worker, fp, 3_000)
        .unwrap()
        .unwrap();
    assert_eq!((again.id, again.pool), (first.id, first.pool));
    assert_eq!(
        f.store
            .read(|c| workers::in_pool(c, Authority::HostLocal, f.pool))
            .unwrap()
            .len(),
        1,
        "a replay creates nothing"
    );

    let late = 2_000 + workers::REPLAY_WINDOW_MS + 1;
    assert!(
        present(&f.store, secret(), worker, fp, late)
            .unwrap()
            .is_none()
    );

    // A revoked machine is not answered either.
    f.store
        .writer()
        .write(move |tx| workers::revoke(tx, Authority::HostLocal, worker, at(3_500)))
        .unwrap();
    assert!(
        present(&f.store, secret(), worker, fp, 4_000)
            .unwrap()
            .is_none()
    );
}

#[test]
fn an_expired_withdrawn_or_wrong_secret_is_refused_and_leaves_nothing_behind() {
    let f = fixture();
    let expired = issue(&f.store, f.pool);
    let withdrawn = issue(&f.store, f.pool);
    let id = withdrawn.id;
    f.store
        .writer()
        .write(move |tx| workers::revoke_enrollment(tx, Authority::HostLocal, id, at(1_500)))
        .unwrap();

    let after_expiry = NOW.0 + LIFETIME_MS;
    for (secret, when) in [
        (secret_of(&expired), after_expiry),
        (secret_of(&withdrawn), 2_000),
        (Secret::generate(), 2_000),
    ] {
        assert!(
            present(&f.store, secret, WorkerId::new(), fingerprint(), when)
                .unwrap()
                .is_none()
        );
    }
    assert!(
        present(
            &f.store,
            secret_of(&expired),
            WorkerId::new(),
            fingerprint(),
            after_expiry - 1
        )
        .unwrap()
        .is_some(),
        "the last millisecond still redeems"
    );
    assert_eq!(status(&f, &withdrawn), workers::EnrollmentState::Revoked);
}

#[test]
fn an_enrollment_of_a_deactivated_pool_is_refused() {
    let f = fixture();
    let enrollment = issue(&f.store, f.pool);
    let pool = f.pool;
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE pools SET active = 0 WHERE id = ?1",
                [pool.as_bytes()],
            )?;
            Ok(())
        })
        .unwrap();
    assert!(
        present(
            &f.store,
            secret_of(&enrollment),
            WorkerId::new(),
            fingerprint(),
            2_000
        )
        .unwrap()
        .is_none()
    );
    assert_eq!(status(&f, &enrollment), workers::EnrollmentState::Pending);
}

#[test]
fn a_taken_identity_leaves_the_enrollment_for_the_real_machine() {
    let f = fixture();
    let first = issue(&f.store, f.pool);
    let (worker, fp) = (WorkerId::new(), fingerprint());
    present(&f.store, secret_of(&first), worker, fp, 2_000)
        .unwrap()
        .unwrap();

    let second = issue(&f.store, f.pool);
    // The fingerprint and the worker identifier of a bound machine are each taken.
    for (id, print) in [(WorkerId::new(), fp), (worker, fingerprint())] {
        assert!(matches!(
            present(&f.store, secret_of(&second), id, print, 2_500),
            Err(Error::Conflict)
        ));
        assert_eq!(status(&f, &second), workers::EnrollmentState::Pending);
    }
    assert!(
        present(
            &f.store,
            secret_of(&second),
            WorkerId::new(),
            fingerprint(),
            2_600
        )
        .unwrap()
        .is_some()
    );
}

#[test]
fn a_failure_between_the_steps_spends_nothing_and_survives_a_restart() {
    let f = fixture();
    let enrollment = issue(&f.store, f.pool);
    let (worker, fp) = (WorkerId::new(), fingerprint());
    let secret = secret_of(&enrollment);

    // The redemption is applied and then the transaction fails before it commits, as a crash would.
    let attempt = f.store.writer().write(move |tx| {
        let enrolled = workers::redeem(
            tx,
            &secret,
            Presentation {
                worker,
                fingerprint: fp,
                name: "builder",
                negotiated: negotiated(),
            },
            at(2_000),
            workers::UNATTRIBUTED,
        )?;
        assert!(enrolled.is_some());
        Err::<(), _>(Error::Conflict)
    });
    assert!(attempt.is_err());
    assert_eq!(status(&f, &enrollment), workers::EnrollmentState::Pending);
    assert!(matches!(
        f.store.read(|c| workers::authenticate(c, &fp)),
        Err(Error::NotFound)
    ));

    // The same state after the controller restarts: the enrollment is still redeemable, exactly once.
    let Fixture { dir, store, pool } = f;
    drop(store);
    let store = Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap();
    assert!(
        present(&store, secret_of(&enrollment), worker, fp, 3_000)
            .unwrap()
            .is_some()
    );
    drop(store);
    let store = Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap();
    assert_eq!(
        store
            .read(|c| workers::in_pool(c, Authority::HostLocal, pool))
            .unwrap()
            .len(),
        1
    );
    assert!(
        present(
            &store,
            secret_of(&enrollment),
            WorkerId::new(),
            fingerprint(),
            3_100
        )
        .unwrap()
        .is_none()
    );
}

#[test]
fn refused_secrets_write_a_bounded_number_of_audit_rows() {
    let f = fixture();
    for _ in 0..(workers::REFUSAL_ROWS_PER_PEER * 5) {
        assert!(
            present(
                &f.store,
                Secret::generate(),
                WorkerId::new(),
                fingerprint(),
                2_000
            )
            .unwrap()
            .is_none()
        );
    }
    assert_eq!(refusals(&f.store), workers::REFUSAL_ROWS_PER_PEER as usize);

    // A legitimate redemption still audits itself after the flood.
    let enrollment = issue(&f.store, f.pool);
    present(
        &f.store,
        secret_of(&enrollment),
        WorkerId::new(),
        fingerprint(),
        2_100,
    )
    .unwrap()
    .unwrap();
    let rows = f.store.read(|c| local_auth::recent_audit(c, 5)).unwrap();
    assert_eq!(rows[0].event, local_auth::Event::WorkerEnrolled);
}
