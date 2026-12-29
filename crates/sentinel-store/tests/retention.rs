use std::{assert_matches, sync::Arc};

use sentinel_auth::secret::Secret;
use sentinel_core::{
    AttemptId, JobId, PoolId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions as P, Principal, Role},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion};
use sentinel_store::{
    Durability, Error, Store, artifacts,
    auth::{self, Authority, NamespaceKind, provisioning},
    cleanup,
    dispatch::{self, Capacity},
    jobs,
    logs::LogStore,
    objects::{Expect, Objects},
    retention::{self, Deployment, Policy, State},
    runs, settings,
    shorter::{self, DELAY_MS, Level, Shorten},
    tenancy::{self, PoolKind},
    workers::{self, Presentation},
};

const NOW: UnixMillis = UnixMillis(1_000_000_000);
const DAY: i64 = 86_400_000;
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct Fixture {
    dir: tempfile::TempDir,
    store: Arc<Store>,
    objects: Arc<Objects>,
    root: UserId,
    dev: UserId,
    admin: UserId,
    tenant: TenantId,
    repo: RepoId,
    pool: PoolId,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let objects = Arc::new(Objects::open(dir.path()).unwrap());
    let (root, dev, admin) = (UserId::new(), UserId::new(), UserId::new());
    let (tenant, repo, pool) = (TenantId::new(), RepoId::new(), PoolId::new());
    store
        .writer()
        .write(move |tx| {
            provisioning::insert_human(tx, root, "Root", true, NOW)?;
            provisioning::insert_human(tx, dev, "Dev", false, NOW)?;
            provisioning::insert_human(tx, admin, "Admin", false, NOW)?;
            let platform = Principal::new(root, P::ALL, None, None);
            auth::create_namespace(
                tx,
                platform,
                tenant,
                Namespace::parse("acme").unwrap(),
                NamespaceKind::Organization,
                NOW,
            )?;
            auth::set_membership(tx, platform, tenant, admin, Role::TenantAdmin)?;
            auth::set_membership(tx, platform, tenant, dev, Role::Operator)?;
            jobs::insert_repo(tx, tenant, repo, "app", NOW)?;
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
        dir,
        store,
        objects,
        root,
        dev,
        admin,
        tenant,
        repo,
        pool,
    }
}

fn credential(user: UserId) -> Authority {
    Authority::credential(Principal::new(user, P::ALL, None, None))
}

impl Fixture {
    fn set(&self, authority: Authority, repo: Option<RepoId>, policy: Policy) -> Result<(), Error> {
        let tenant = self.tenant;
        let d = Deployment::default();
        let rest = self
            .store
            .writer()
            .write(move |tx| retention::set(tx, &authority, &d, tenant, repo, policy, NOW))?;
        retention::finish_reapply(&self.store, &d, tenant, repo, rest)
    }

    fn set_with(&self, d: Deployment, policy: Policy, repo: Option<RepoId>) -> Result<(), Error> {
        let tenant = self.tenant;
        let rest = self.store.writer().write(move |tx| {
            retention::set(tx, &Authority::HostLocal, &d, tenant, repo, policy, NOW)
        })?;
        retention::finish_reapply(&self.store, &d, tenant, repo, rest)
    }

    fn upload(&self, len: u64) -> Result<(), Error> {
        let (tenant, objects) = (self.tenant, Arc::clone(&self.objects));
        self.store.writer().write(move |tx| {
            objects
                .begin_upload(tx, tenant, len, None, 60_000, UnixMillis::now())
                .map(|_| ())
        })
    }

    fn standing(&self, d: Deployment) -> retention::Standing {
        let tenant = self.tenant;
        self.store
            .read(|c| retention::standing(c, &d, tenant))
            .unwrap()
    }

    fn released_attempt(&self, released: UnixMillis) -> (RunId, JobId, AttemptId) {
        let (tenant, repo, run) = (self.tenant, self.repo, RunId::new());
        let spec = RunSpec::new(
            PinnedSource::new("https://github.com/o/r.git", SHA, Some("main")).unwrap(),
            compile_str(
                "schema: 1\non: [push]\njobs:\n  build:\n    image: alpine:3\n    steps: [{ id: s, run: 'true' }]\n",
            )
            .unwrap(),
        )
        .unwrap();
        let (worker, pool) = (WorkerId::new(), self.pool);
        let (job, attempt) = self
            .store
            .writer()
            .write(move |tx| {
                let ids = runs::create_run(tx, tenant, repo, run, &spec, NOW)?;
                runs::resolve_image(tx, tenant, ids[0], DIGEST, "linux/amd64")?;
                let issued =
                    workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, NOW)?;
                let mut text = String::new();
                issued.secret.expose(&mut text);
                workers::enroll(
                    tx,
                    &Secret::parse(&text).unwrap(),
                    Presentation {
                        worker,
                        fingerprint: Secret::generate().digest(),
                        name: "w",
                        negotiated: Negotiated {
                            protocol: ProtocolVersion(1),
                            capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                            arch: Arch::X86_64,
                        },
                    },
                    NOW,
                )?;
                dispatch::report_capacity(
                    tx,
                    worker,
                    Capacity {
                        cpu_millis: 4_000,
                        memory_bytes: 8 << 30,
                        disk_bytes: 64 << 30,
                    },
                )?;
                let offer = dispatch::place(tx, worker, pool, dispatch::DEFAULT_LEASE_MS, NOW)?
                    .expect("a queued job was placed");
                tx.execute(
                    "UPDATE attempts SET released_ms = ?2 WHERE id = ?1",
                    rusqlite::params![offer.attempt.as_bytes().as_slice(), released.0],
                )?;
                Ok((ids[0], offer.attempt))
            })
            .unwrap();
        (run, job, attempt)
    }

    fn stamp(&self, d: Deployment, bytes: u64) -> u32 {
        let rows = self
            .store
            .read(|c| retention::unstamped(c, 256))
            .unwrap()
            .into_iter()
            .map(|r| (r, bytes))
            .collect::<Vec<_>>();
        self.store
            .writer()
            .write(move |tx| retention::stamp(tx, &d, &rows))
            .unwrap()
    }

    fn expires(&self, attempt: AttemptId) -> Option<i64> {
        self.store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT log_expires_ms FROM attempts WHERE id = ?1",
                    [attempt.as_bytes().as_slice()],
                    |r| r.get(0),
                )?)
            })
            .unwrap()
    }
}

#[test]
fn a_tenant_policy_is_platform_administration_and_a_repository_only_narrows_it() {
    let f = fixture();
    let tenant_policy = Policy {
        quota_bytes: Some(1_000),
        log_retention_ms: Some(10 * DAY),
        artifact_retention_ms: Some(20 * DAY),
        soft_percent: None,
        hard_percent: None,
    };
    for user in [f.dev, f.admin] {
        assert_matches!(
            f.set(credential(user), None, tenant_policy),
            Err(Error::Forbidden)
        );
    }
    f.set(credential(f.root), None, tenant_policy).unwrap();

    let narrow = Policy {
        quota_bytes: Some(400),
        log_retention_ms: Some(5 * DAY),
        artifact_retention_ms: None,
        soft_percent: None,
        hard_percent: None,
    };
    assert_matches!(
        f.set(credential(f.dev), Some(f.repo), narrow),
        Err(Error::Forbidden)
    );
    f.set(credential(f.admin), Some(f.repo), narrow).unwrap();
    let e = f
        .store
        .read(|c| retention::effective(c, &Deployment::default(), f.tenant, Some(f.repo)))
        .unwrap();
    assert_eq!(e.tenant_quota_bytes, 1_000);
    assert_eq!(e.repo_quota_bytes, 400);
    assert_eq!(e.log_retention_ms, 5 * DAY);
    assert_eq!(
        e.artifact_retention_ms,
        20 * DAY,
        "inherited from the tenant"
    );

    for wider in [
        Policy {
            log_retention_ms: Some(11 * DAY),
            ..Policy::default()
        },
        Policy {
            artifact_retention_ms: Some(21 * DAY),
            ..Policy::default()
        },
        Policy {
            quota_bytes: Some(1_001),
            ..Policy::default()
        },
        Policy {
            log_retention_ms: Some(1_000),
            ..Policy::default()
        },
    ] {
        assert_matches!(
            f.set(credential(f.admin), Some(f.repo), wider),
            Err(Error::InvalidInput(_))
        );
    }

    f.set(
        Authority::HostLocal,
        None,
        Policy {
            log_retention_ms: Some(2 * DAY),
            ..tenant_policy
        },
    )
    .unwrap();
    let e = f
        .store
        .read(|c| retention::effective(c, &Deployment::default(), f.tenant, Some(f.repo)))
        .unwrap();
    assert_eq!(e.log_retention_ms, 2 * DAY);

    f.set(Authority::HostLocal, Some(f.repo), Policy::default())
        .unwrap();
    f.set(Authority::HostLocal, None, Policy::default())
        .unwrap();
    let e = f
        .store
        .read(|c| retention::effective(c, &Deployment::default(), f.tenant, Some(f.repo)))
        .unwrap();
    let d = Deployment::default();
    assert_eq!(
        (e.tenant_quota_bytes, e.repo_quota_bytes, e.log_retention_ms),
        (d.tenant_quota_bytes, 0, d.log_retention_ms)
    );
}

impl Fixture {
    /// A personal namespace in the same deployment, owned by somebody who administers nothing else.
    fn personal(&self, slug: &str) -> TenantId {
        let tenant = TenantId::new();
        let owner = UserId::new();
        let slug = slug.to_owned();
        let platform = Principal::new(self.root, P::ALL, None, None);
        self.store
            .writer()
            .write(move |tx| {
                provisioning::insert_human(tx, owner, "Owner", false, NOW)?;
                auth::create_namespace(
                    tx,
                    platform,
                    tenant,
                    sentinel_core::auth::Namespace::parse(&slug).unwrap(),
                    NamespaceKind::Personal(owner),
                    NOW,
                )
            })
            .unwrap();
        tenant
    }

    fn effective(
        &self,
        d: Deployment,
        tenant: TenantId,
        repo: Option<RepoId>,
    ) -> retention::Effective {
        self.store
            .read(|c| retention::effective(c, &d, tenant, repo))
            .unwrap()
    }
}

#[test]
fn the_default_limit_is_the_deployments_and_a_personal_namespace_has_its_own() {
    let f = fixture();
    let d = Deployment {
        tenant_quota_bytes: 1_000,
        personal_quota_bytes: 200,
        ..Deployment::default()
    };
    // An organization that states no quota inherits the deployment's per-tenant one.
    assert_eq!(f.effective(d, f.tenant, None).tenant_quota_bytes, 1_000);
    // A personal namespace inherits its own, which is the deployment's other default.
    let personal = f.personal("alice");
    assert_eq!(f.effective(d, personal, None).tenant_quota_bytes, 200);

    // Precedence is deployment, then tenant, then repository: the tenant's own value wins over the default
    // it would have inherited, and a repository narrows the tenant's and never widens it.
    f.set(
        credential(f.root),
        None,
        Policy {
            quota_bytes: Some(400),
            ..Policy::default()
        },
    )
    .unwrap();
    assert_eq!(f.effective(d, f.tenant, None).tenant_quota_bytes, 400);
    f.set(
        credential(f.admin),
        Some(f.repo),
        Policy {
            quota_bytes: Some(100),
            ..Policy::default()
        },
    )
    .unwrap();
    let narrow = f.effective(d, f.tenant, Some(f.repo));
    assert_eq!(
        (narrow.tenant_quota_bytes, narrow.repo_quota_bytes),
        (400, 100)
    );

    // The tenant's limit is what a refusal is measured against, above or below the default.
    let capped = Deployment {
        tenant_quota_bytes: 1_000_000,
        ..d
    };
    assert_matches!(
        f.store
            .read(|c| retention::check_tenant(c, &capped, f.tenant, 400, 1)),
        Err(Error::QuotaExceeded)
    );
    assert!(
        f.store
            .read(|c| retention::check_tenant(c, &capped, personal, 200, 0))
            .is_ok(),
        "a personal namespace answers to its own default"
    );
    assert_matches!(
        f.store
            .read(|c| retention::check_tenant(c, &capped, personal, 200, 1)),
        Err(Error::QuotaExceeded)
    );
}

#[test]
fn a_tenants_unlimited_is_an_explicit_zero_only_a_platform_administrator_can_state() {
    let f = fixture();
    let d = Deployment {
        tenant_quota_bytes: 1_000,
        personal_quota_bytes: 200,
        ..Deployment::default()
    };
    // A tenant administrator may not lift its own tenant's limit, and a repository row is never unlimited.
    for user in [f.dev, f.admin] {
        assert_matches!(
            f.set(
                credential(user),
                None,
                Policy {
                    quota_bytes: Some(0),
                    ..Policy::default()
                }
            ),
            Err(Error::Forbidden)
        );
    }
    assert_matches!(
        f.set(
            credential(f.admin),
            Some(f.repo),
            Policy {
                quota_bytes: Some(0),
                ..Policy::default()
            }
        ),
        Err(Error::InvalidInput(_))
    );
    // The platform administrator may, and 0 is then a tenant with no ceiling at all.
    f.set(
        credential(f.root),
        None,
        Policy {
            quota_bytes: Some(0),
            ..Policy::default()
        },
    )
    .unwrap();
    let unlimited = f.effective(d, f.tenant, None);
    assert_eq!(unlimited.tenant_quota_bytes, 0);
    assert_eq!(f.standing(d).state, State::Ok);
    assert_eq!(f.standing(d).soft_bytes, 0);
    f.upload(1_000).unwrap();
    assert_eq!(
        f.standing(d).state,
        State::Ok,
        "an unlimited tenant has no line"
    );
    assert!(
        f.store
            .read(|c| retention::check_tenant(c, &d, f.tenant, u64::MAX / 2, 0))
            .is_ok()
    );
    // Clearing it puts the deployment's default back in force.
    f.set(Authority::HostLocal, None, Policy::default())
        .unwrap();
    assert_eq!(f.effective(d, f.tenant, None).tenant_quota_bytes, 1_000);
}

#[test]
fn a_tenant_at_its_limit_stays_there_when_the_default_takes_effect() {
    let f = fixture();
    // Before the change the deployment stated no limit, so nothing was refused.
    let unlimited = Deployment {
        tenant_quota_bytes: 0,
        personal_quota_bytes: 0,
        ..Deployment::default()
    };
    f.upload(900).unwrap();
    assert_eq!(f.standing(unlimited).state, State::Ok);

    // The same 900 bytes against the new default, with no policy row written: the tenant is past its hard
    // threshold, and it stays there through an unrelated policy write.
    let sized = Deployment {
        tenant_quota_bytes: 500,
        ..Deployment::default()
    };
    let standing = f.standing(sized);
    assert_eq!((standing.quota_bytes, standing.hard_bytes), (500, 500));
    assert_eq!(standing.state, State::Hard);
    assert_matches!(
        f.store
            .read(|c| retention::check_tenant(c, &sized, f.tenant, 900, 1)),
        Err(Error::QuotaExceeded)
    );
    f.set(
        Authority::HostLocal,
        None,
        Policy {
            log_retention_ms: Some(2 * DAY),
            ..Policy::default()
        },
    )
    .unwrap();
    assert_eq!(f.standing(sized).state, State::Hard, "still capped");
    assert_matches!(
        f.store
            .read(|c| retention::check_tenant(c, &sized, f.tenant, 900, 1)),
        Err(Error::QuotaExceeded)
    );
    // The one way out is the platform administrator's explicit unlimited.
    f.set(
        Authority::HostLocal,
        None,
        Policy {
            quota_bytes: Some(0),
            ..Policy::default()
        },
    )
    .unwrap();
    assert_eq!(f.standing(sized).state, State::Ok);
}

#[test]
fn the_default_limit_is_sized_from_the_data_file_system() {
    // A file system of 1 TB: a twentieth for a tenant and a hundredth for a personal namespace land on their ceilings.
    assert_eq!(
        retention::sized_quota(1_080_795_422_720),
        (50 << 30, 10 << 30)
    );
    // A small disk gets a workable limit rather than a twentieth of nothing, and a large one is bounded.
    let tiny = retention::sized_quota(8 << 30);
    assert_eq!(
        tiny,
        (
            retention::MIN_TENANT_QUOTA_BYTES,
            retention::MIN_PERSONAL_QUOTA_BYTES
        )
    );
    let large = retention::sized_quota(64 << 40);
    assert_eq!(large, (50 << 30, 10 << 30));
    assert_eq!(retention::sized_quota(u64::MAX), (50 << 30, 10 << 30));
    assert_eq!(
        retention::sized_quota(64 << 30),
        (8 << 30, 2 << 30),
        "a 64 GiB disk"
    );
    // The deployment's own default is the reference host's, so a store opened without a configuration
    // states a limit rather than none.
    let d = Deployment::default();
    assert_eq!(
        (d.tenant_quota_bytes, d.personal_quota_bytes),
        (
            retention::DEFAULT_TENANT_QUOTA_BYTES,
            retention::DEFAULT_PERSONAL_QUOTA_BYTES
        )
    );
}

#[test]
fn released_logs_are_stamped_counted_and_expired_from_the_database() {
    let f = fixture();
    let d = Deployment::default();
    let (_, _, attempt) = f.released_attempt(NOW);
    assert_eq!(f.stamp(d, 500), 1);
    assert_eq!(f.stamp(d, 999), 0, "a stamped log is left alone");
    assert_eq!(f.expires(attempt), Some(NOW.0 + d.log_retention_ms));
    let (usage, repo) = f
        .store
        .read(|c| {
            Ok((
                retention::tenant_usage(c, f.tenant)?,
                retention::repo_usage(c, f.tenant, f.repo)?,
            ))
        })
        .unwrap();
    assert_eq!((usage.log_bytes, repo.log_bytes), (500, 500));

    let due = |at: i64| {
        f.store
            .read(|c| retention::expiring(c, UnixMillis(at), 256))
            .unwrap()
    };
    assert!(due(NOW.0 + d.log_retention_ms - 1).is_empty());
    let expiring = due(NOW.0 + d.log_retention_ms);
    assert_eq!(expiring.len(), 1);
    let at = UnixMillis(NOW.0 + d.log_retention_ms);
    let expired = f
        .store
        .writer()
        .write(move |tx| retention::expire(tx, &expiring, at))
        .unwrap();
    assert_eq!(expired.len(), 1);
    let (usage, repo, gone, when) = f
        .store
        .read(|c| {
            Ok((
                retention::tenant_usage(c, f.tenant)?,
                retention::repo_usage(c, f.tenant, f.repo)?,
                retention::log_gone(c, attempt)?,
                retention::log_expired(c, attempt)?.map(|gone| (gone.at, gone.by)),
            ))
        })
        .unwrap();
    assert_eq!((usage.log_bytes, repo.log_bytes), (0, 0));
    assert!(gone);
    assert_eq!(when, Some((at, None)));
    assert!(
        due(at.0 + DAY).is_empty(),
        "an expired log is not due again"
    );
    // The record is closed: an expired log cannot be un-expired.
    let reopened = f.store.writer().write(move |tx| {
        tx.execute(
            "UPDATE attempts SET log_expired_ms = NULL WHERE id = ?1",
            [attempt.as_bytes().as_slice()],
        )?;
        Ok(())
    });
    assert!(reopened.is_err());
    assert!(
        f.store
            .read(|c| retention::log_gone(c, AttemptId::new()))
            .unwrap()
    );
}

#[test]
fn lowered_retention_applies_to_logs_and_artifacts_already_stored() {
    let f = fixture();
    let d = Deployment::default();
    f.store
        .writer()
        .write(move |tx| retention::install(tx, &d))
        .unwrap();
    let (run, job, attempt) = f.released_attempt(NOW);
    f.stamp(d, 100);
    // Capped at the deployment limit on insert, whatever path writes the row.
    let tenant = f.tenant;
    let artifact = f
        .store
        .writer()
        .write(move |tx| {
            artifacts::record(
                tx,
                tenant,
                run,
                job,
                attempt,
                "out",
                artifacts::State::Failed,
                None,
                0,
                0,
                UnixMillis(NOW.0 + 365 * DAY),
                NOW,
            )
        })
        .unwrap();
    let retained = || {
        f.store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT retain_until_ms FROM artifacts WHERE id = ?1",
                    [artifact.as_bytes().as_slice()],
                    |r| r.get::<_, i64>(0),
                )?)
            })
            .unwrap()
    };
    // Two ceilings apply at insert: the deployment's artifact retention and the class's maximum
    // age. A declaration that names no class takes the deployment's default (`standard`, 30 days).
    assert_eq!(retained(), NOW.0 + 30 * DAY);
    assert!(NOW.0 + 30 * DAY < NOW.0 + d.artifact_retention_ms);

    f.set(
        Authority::HostLocal,
        None,
        Policy {
            log_retention_ms: Some(DAY),
            artifact_retention_ms: Some(7 * DAY),
            ..Policy::default()
        },
    )
    .unwrap();
    assert_eq!(f.expires(attempt), Some(NOW.0 + DAY));
    assert_eq!(retained(), NOW.0 + 7 * DAY);

    f.set(
        Authority::HostLocal,
        Some(f.repo),
        Policy {
            log_retention_ms: Some(3_600_000),
            artifact_retention_ms: Some(DAY),
            ..Policy::default()
        },
    )
    .unwrap();
    assert_eq!(f.expires(attempt), Some(NOW.0 + 3_600_000));
    assert_eq!(retained(), NOW.0 + DAY);
    f.set(Authority::HostLocal, Some(f.repo), Policy::default())
        .unwrap();
    f.set(Authority::HostLocal, None, Policy::default())
        .unwrap();
    assert_eq!(f.expires(attempt), Some(NOW.0 + d.log_retention_ms));
    assert_eq!(retained(), NOW.0 + DAY);
}

#[test]
fn reapplying_a_policy_is_bounded_per_write_and_resumes_to_the_same_result() {
    let f = fixture();
    let d = Deployment::default();
    f.store
        .writer()
        .write(move |tx| retention::install(tx, &d))
        .unwrap();
    let attempts: Vec<AttemptId> = (0..5).map(|_| f.released_attempt(NOW).2).collect();
    f.stamp(d, 10);
    for attempt in &attempts {
        assert_eq!(f.expires(*attempt), Some(NOW.0 + d.log_retention_ms));
    }
    let tenant = f.tenant;
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO storage_policies(tenant_id, repo_id, log_retention_ms, updated_ms)
                 VALUES (?1, X'', ?2, ?3)
                 ON CONFLICT(tenant_id, repo_id) DO UPDATE SET
                     log_retention_ms = excluded.log_retention_ms",
                rusqlite::params![tenant.as_bytes().as_slice(), DAY, NOW.0],
            )?;
            Ok(())
        })
        .unwrap();
    let narrowed = |f: &Fixture| {
        attempts
            .iter()
            .filter(|a| f.expires(**a) == Some(NOW.0 + DAY))
            .count()
    };
    assert_eq!(narrowed(&f), 0);
    let step = |f: &Fixture, at: retention::Reapply| {
        f.store
            .writer()
            .write(move |tx| retention::reapply_step(tx, &d, tenant, None, at, 2))
            .unwrap()
    };
    let first = step(&f, retention::Reapply::default());
    assert!(!first.done());
    assert_eq!(narrowed(&f), 2, "one batch touches at most its size");
    let mut at = first;
    let mut steps = 1;
    while !at.done() {
        at = step(&f, at);
        steps += 1;
        assert!(steps < 20, "the cursor must advance");
    }
    assert_eq!(narrowed(&f), 5);
    assert!(
        steps >= 3,
        "five rows in batches of two take several writes"
    );
    let mut again = retention::Reapply::default();
    while !again.done() {
        again = step(&f, again);
    }
    assert_eq!(narrowed(&f), 5);
}

#[test]
fn quotas_count_logs_and_hold_at_the_deployment_tenant_and_repository() {
    let f = fixture();
    let tenant = f.tenant;
    let (_, _, _) = f.released_attempt(NOW);
    f.stamp(Deployment::default(), 80);
    let commit = |bytes: &[u8]| -> Result<bool, Error> {
        let staged = f
            .objects
            .stage(tenant, bytes, u64::MAX, Expect::default())
            .unwrap();
        let objects = Arc::clone(&f.objects);
        f.store
            .writer()
            .write(move |tx| objects.commit(tx, &staged))
    };

    f.set(
        Authority::HostLocal,
        None,
        Policy {
            quota_bytes: Some(100),
            ..Policy::default()
        },
    )
    .unwrap();
    f.objects.set_deployment(Deployment::default());
    let marks = sentinel_store::space::Watermarks {
        reserve: 1 << 30,
        low: 2 << 30,
        high: 4 << 30,
        floor: 1 << 27,
    };
    f.objects.set_admission(Arc::new(
        sentinel_store::space::Admission::with_probe(marks, || Ok(1 << 50)).unwrap(),
    ));
    assert!(commit(&[1; 20]).unwrap());
    assert_matches!(commit(&[2; 1]), Err(Error::QuotaExceeded));
    let objects = Arc::clone(&f.objects);
    let upload = f
        .store
        .writer()
        .write(move |tx| objects.begin_upload(tx, tenant, 1, None, 60_000, UnixMillis::now()));
    assert_matches!(upload, Err(Error::QuotaExceeded));

    f.set(Authority::HostLocal, None, Policy::default())
        .unwrap();
    f.objects.set_deployment(Deployment {
        quota_bytes: 110,
        ..Deployment::default()
    });
    assert!(commit(&[3; 10]).unwrap());
    assert_matches!(commit(&[4; 1]), Err(Error::QuotaExceeded));

    let d = Deployment::default();
    let (repo, run) = (f.repo, RunId::new());
    f.set(
        Authority::HostLocal,
        Some(f.repo),
        Policy {
            quota_bytes: Some(80),
            ..Policy::default()
        },
    )
    .unwrap();
    let full = f
        .store
        .read(move |c| Ok(retention::check_repo(c, &d, tenant, repo, 1)))
        .unwrap();
    assert_matches!(full, Err(Error::QuotaExceeded));
    let fits = f
        .store
        .read(move |c| Ok(retention::check_repo(c, &d, tenant, repo, 0)))
        .unwrap();
    assert!(fits.is_ok());
    assert!(
        f.store
            .read(move |c| retention::check_run_repo(c, &d, tenant, run, 1_000))
            .is_ok()
    );
}

#[test]
fn aborted_uploads_are_purged_after_a_week_and_committed_ones_stay() {
    let f = fixture();
    let tenant = f.tenant;
    let objects = Arc::clone(&f.objects);
    let start = UnixMillis::now();
    let (aborted, sealed) = f
        .store
        .writer()
        .write(move |tx| {
            let aborted = objects.begin_upload(tx, tenant, 3, None, 60_000, start)?;
            let sealed = objects.begin_upload(tx, tenant, 3, None, 60_000, start)?;
            objects.abort_upload(tx, tenant, aborted)?;
            Ok((aborted, sealed))
        })
        .unwrap();
    let objects = Arc::clone(&f.objects);
    f.store
        .writer()
        .write(move |tx| objects.put_chunk(tx, tenant, sealed, 0, b"abc", start))
        .unwrap();
    let objects = Arc::clone(&f.objects);
    f.store
        .writer()
        .write(move |tx| objects.seal_upload(tx, tenant, sealed, start))
        .unwrap();
    let purge = |at: i64| {
        f.store
            .writer()
            .write(move |tx| retention::purge_aborted_uploads(tx, UnixMillis(at), 256))
            .unwrap()
    };
    assert_eq!(purge(start.0 + DAY), 0, "kept a week for explanation");
    assert_eq!(purge(start.0 + 8 * DAY), 1);
    let left: Vec<Vec<u8>> = f
        .store
        .read(|c| {
            let mut stmt = c.prepare("SELECT id FROM uploads")?;
            let ids = stmt
                .query_map([], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            Ok(ids)
        })
        .unwrap();
    assert_eq!(left, vec![sealed.as_bytes().to_vec()]);
    assert_ne!(aborted, sealed);
}

#[test]
fn the_log_sweep_removes_only_what_the_database_released() {
    let f = fixture();
    let logs = LogStore::open(f.dir.path().join("logs")).unwrap();
    let frame = sentinel_protocol::logs::Frame {
        seq: 1,
        step: 0,
        stream: sentinel_protocol::logs::Stream::Stdout,
        bytes: b"x\n".to_vec(),
    };
    let (kept_run, kept_job, kept) = f.released_attempt(NOW);
    let (old_run, old_job, old) = f.released_attempt(NOW);
    let (stray_run, stray_job, stray) = (RunId::new(), JobId::new(), AttemptId::new());
    for (run, job, attempt) in [
        (kept_run, kept_job, kept),
        (old_run, old_job, old),
        (stray_run, stray_job, stray),
    ] {
        logs.append(run, job, attempt, &frame).unwrap();
        logs.finish(run, job, attempt, 1, &[]).unwrap();
        logs.forget(attempt);
    }
    assert!(logs.stored_bytes(kept_run, kept_job, kept) > 0);
    let d = Deployment::default();
    f.stamp(d, 10);
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE attempts SET log_expires_ms = ?2 WHERE id = ?1",
                rusqlite::params![old.as_bytes().as_slice(), NOW.0],
            )?;
            Ok(())
        })
        .unwrap();
    let due = f.store.read(|c| retention::expiring(c, NOW, 256)).unwrap();
    let expired = f
        .store
        .writer()
        .write(move |tx| retention::expire(tx, &due, NOW))
        .unwrap();
    assert_eq!(expired.len(), 1);
    let swept = logs
        .sweep_dirs(256, |attempt| {
            f.store.read(|c| retention::log_gone(c, attempt)).unwrap()
        })
        .unwrap();
    assert_eq!(swept, 2);
    assert!(logs.attempt_dir(kept_run, kept_job, kept).exists());
    assert!(!logs.attempt_dir(old_run, old_job, old).exists());
    assert!(!logs.attempt_dir(stray_run, stray_job, stray).exists());
    logs.remove(old_run, old_job, old).unwrap();
}

#[test]
fn reapplying_for_a_repository_with_no_rows_finishes_and_touches_nothing() {
    let f = fixture();
    let d = Deployment::default();
    f.store
        .writer()
        .write(move |tx| retention::install(tx, &d))
        .unwrap();
    let attempts: Vec<AttemptId> = (0..3).map(|_| f.released_attempt(NOW).2).collect();
    f.stamp(d, 10);
    let (tenant, other) = (f.tenant, RepoId::new());
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO storage_policies(tenant_id, repo_id, log_retention_ms, updated_ms)
                 VALUES (?1, X'', ?2, ?3)",
                rusqlite::params![tenant.as_bytes().as_slice(), DAY, NOW.0],
            )?;
            Ok(())
        })
        .unwrap();
    let mut at = retention::Reapply::default();
    let mut steps = 0;
    while !at.done() {
        at = f
            .store
            .writer()
            .write(move |tx| retention::reapply_step(tx, &d, tenant, Some(other), at, 1))
            .unwrap();
        steps += 1;
        assert!(steps < 20, "the cursor must advance");
    }
    for a in attempts {
        assert_eq!(f.expires(a), Some(NOW.0 + d.log_retention_ms));
    }
}

fn plan(conn: &rusqlite::Connection, sql: &str) -> Vec<String> {
    let mut stmt = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
        .unwrap_or_else(|e| panic!("SQLite refused {sql}: {e}"));
    let values = vec![rusqlite::types::Value::Null; stmt.parameter_count()];
    stmt.query_map(rusqlite::params_from_iter(values), |r| r.get(3))
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
}

fn expires_column(logs: bool) -> &'static str {
    if logs {
        "log_retention_ms"
    } else {
        "artifact_retention_ms"
    }
}

#[test]
fn reapply_statements_seek_the_tenants_keyed_index_and_probe_runs_by_key() {
    let f = fixture();
    for logs in [true, false] {
        let (table, index) = if logs {
            ("attempts", "attempts_log_reapply")
        } else {
            ("artifacts", "artifacts_reapply")
        };
        for scoped in [false, true] {
            let (bound, update) = retention::reapply_sql(
                logs,
                scoped,
                expires_column(logs),
                retention::REAPPLY_BATCH,
            );
            for (is_update, sql) in [(false, bound), (true, update)] {
                // `plan` also proves SQLite accepts INDEXED BY, including on the partial index.
                let plan = f.store.read(|c| Ok(plan(c, &sql))).unwrap();
                assert!(
                    plan.iter()
                        .any(|p| p.starts_with(&format!("SEARCH {table} USING "))
                            && p.contains(&format!("INDEX {index} (tenant_id=? AND id>?"))),
                    "{sql} does not range-seek {index} from the cursor: {plan:?}"
                );
                for scanned in ["attempts", "artifacts", "runs"] {
                    assert!(
                        plan.iter()
                            .all(|p| !p.starts_with(&format!("SCAN {scanned}"))),
                        "{sql} scans {scanned}: {plan:?}"
                    );
                }
                assert!(
                    plan.iter()
                        .all(|p| !p.contains("TEMP B-TREE") && !p.contains("LIST SUBQUERY")),
                    "{sql} sorts or builds a set per batch: {plan:?}"
                );
                if is_update && !logs {
                    // Each artifact reads its run by primary key for the retention it inherits;
                    // a repository scope adds one more such probe, and never a set of runs.
                    let probes = plan
                        .iter()
                        .filter(|p| p.starts_with("SEARCH runs USING PRIMARY KEY (id=?"))
                        .count();
                    assert_eq!(probes, 1 + usize::from(scoped), "{sql}: {plan:?}");
                }
            }
        }
    }
}

impl Fixture {
    /// `n` more released attempts, each with an artifact, all in this repository.
    fn add_rows(&self, n: usize) {
        for i in 0..n {
            let (run, job, attempt) = self.released_attempt(NOW);
            let tenant = self.tenant;
            let name = format!("out{i}");
            self.store
                .writer()
                .write(move |tx| {
                    artifacts::record(
                        tx,
                        tenant,
                        run,
                        job,
                        attempt,
                        &name,
                        artifacts::State::Failed,
                        None,
                        0,
                        0,
                        UnixMillis(NOW.0 + DAY),
                        NOW,
                    )
                })
                .unwrap();
        }
    }

    /// SQLite virtual-machine steps the cursor bound and the update take for the first batch.
    fn first_batch_steps(&self, d: Deployment, logs: bool, scoped: bool, batch: i64) -> (i32, i32) {
        use rusqlite::{params, types::ValueRef};
        let (tenant, repo) = (self.tenant, self.repo);
        self.store
            .writer()
            .write(move |tx| {
                let (bound_sql, update_sql) =
                    retention::reapply_sql(logs, scoped, expires_column(logs), batch);
                let retention = if logs {
                    d.log_retention_ms
                } else {
                    d.artifact_retention_ms
                };
                let t = tenant.as_bytes().as_slice();
                let r = scoped.then(|| repo.as_bytes().as_slice());
                let after = [0u8; 16];
                let mut bound_stmt = tx.prepare(&bound_sql)?;
                let mut rows = bound_stmt.query(params![t, retention, r, after.as_slice()])?;
                let upper: [u8; 16] = match rows.next()? {
                    Some(row) => match row.get_ref(0)? {
                        ValueRef::Blob(b) => b.try_into().expect("a 16-byte id"),
                        other => panic!("not an id: {other:?}"),
                    },
                    None => panic!("the first batch has a bound"),
                };
                drop(rows);
                let bound_steps = bound_stmt.get_status(rusqlite::StatementStatus::VmStep);
                let mut update = tx.prepare(&update_sql)?;
                let changed =
                    update.execute(params![t, retention, r, after.as_slice(), upper.as_slice()])?;
                assert!(changed >= 1 && changed as i64 <= batch, "{changed} rows");
                Ok((
                    bound_steps,
                    update.get_status(rusqlite::StatementStatus::VmStep),
                ))
            })
            .unwrap()
    }
}

#[test]
fn a_reapply_batch_scans_rows_in_proportion_to_the_batch_not_to_the_table() {
    let f = fixture();
    let d = Deployment::default();
    f.store
        .writer()
        .write(move |tx| retention::install(tx, &d))
        .unwrap();
    f.add_rows(4);
    f.stamp(d, 10);
    let cases = [(true, false), (true, true), (false, false), (false, true)];
    let small: Vec<_> = cases
        .iter()
        .map(|&(logs, scoped)| f.first_batch_steps(d, logs, scoped, 2))
        .collect();
    f.add_rows(56);
    f.stamp(d, 10);
    for (&(logs, scoped), (bound, update)) in cases.iter().zip(small) {
        let (big_bound, big_update) = f.first_batch_steps(d, logs, scoped, 2);
        // Fifteen times the rows (and runs) must not move the work of a two-row batch: a scan
        // of the tenant's rows, or a set built from the repository's runs, would multiply it.
        assert!(
            big_bound <= bound + bound / 4 && big_update <= update + update / 4,
            "logs={logs} scoped={scoped}: bound {bound} -> {big_bound}, update {update} -> {big_update}"
        );
    }
}

/// Each maintenance read names a partial index with `INDEXED BY`; SQLite refuses to prepare the statement when
/// that index cannot answer the query, so running them against the migrated schema proves the index still serves
/// its predicate.
#[test]
fn maintenance_reads_are_served_by_their_partial_indexes() {
    let f = fixture();
    f.store
        .read(|c| {
            assert!(retention::unstamped(c, 256).unwrap().is_empty());
            assert!(
                retention::expiring(c, UnixMillis(i64::MAX), 256)
                    .unwrap()
                    .is_empty()
            );
            Ok(())
        })
        .unwrap();
    f.store
        .writer()
        .write(|tx| {
            assert_eq!(
                retention::purge_aborted_uploads(tx, UnixMillis(i64::MAX), 256).unwrap(),
                0
            );
            Ok(())
        })
        .unwrap();
}

/// Outside damage to a row's id, as a disk fault or a hand-edit would leave it: still 16 bytes, so the schema's check accepts it,
/// but no UUID version 4. The immutability trigger is dropped on this separate connection only to let the test write it.
fn damage_attempt_id(f: &Fixture, attempt: AttemptId) {
    let db = rusqlite::Connection::open(f.dir.path().join("metadata.sqlite")).unwrap();
    db.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
    db.execute_batch("PRAGMA foreign_keys = OFF; DROP TRIGGER attempt_update;")
        .unwrap();
    let changed = db
        .execute(
            "UPDATE attempts SET id = ?2 WHERE id = ?1",
            rusqlite::params![attempt.as_bytes().as_slice(), [0u8; 16].as_slice()],
        )
        .unwrap();
    assert_eq!(changed, 1);
}

/// A row that cannot be decoded sits at the head of both queries for good: failing the batch on it would stop every log behind it,
/// at every pass, and say nothing.
#[test]
fn a_malformed_attempt_row_does_not_stop_stamping_or_expiry() {
    let f = fixture();
    let (_, _, bad) = f.released_attempt(UnixMillis(100));
    let (_, _, first) = f.released_attempt(UnixMillis(200));
    let (_, _, second) = f.released_attempt(UnixMillis(300));
    damage_attempt_id(&f, bad);

    let skipped_before = sentinel_store::skipped::total();
    assert_eq!(f.stamp(Deployment::default(), 10), 2);
    assert!(f.expires(first).is_some() && f.expires(second).is_some());
    assert!(
        sentinel_store::skipped::total() > skipped_before,
        "the passed-over row is counted"
    );
    let row = sentinel_store::skipped::last().unwrap();
    assert_eq!(row.table, "attempts");
    assert_eq!(
        row.key,
        "00".repeat(16),
        "named by its key, nothing else of it"
    );

    // The damaged row is due as well, and still first in line.
    f.store
        .writer()
        .write(|tx| {
            tx.execute("UPDATE attempts SET log_expires_ms = 1", [])?;
            Ok(())
        })
        .unwrap();
    let skipped_before = sentinel_store::skipped::total();
    let due = f.store.read(|c| retention::expiring(c, NOW, 256)).unwrap();
    assert_eq!(
        due.iter()
            .map(|d| d.attempt)
            .collect::<std::collections::HashSet<_>>(),
        [first, second].into_iter().collect()
    );
    assert!(sentinel_store::skipped::total() > skipped_before);
    let expired = f
        .store
        .writer()
        .write(move |tx| retention::expire(tx, &due, NOW))
        .unwrap();
    assert_eq!(expired.len(), 2);
}

/// A captured artifact of this repository, with `bytes` staged content, due at `retain_until`.
fn capture(
    f: &Fixture,
    name: &str,
    class: Option<&str>,
    bytes: u64,
    retain_until: UnixMillis,
) -> Result<sentinel_core::ArtifactId, Error> {
    let (run, job, attempt) = f.released_attempt(NOW);
    let (tenant, name, class) = (f.tenant, name.to_owned(), class.map(str::to_owned));
    f.store.writer().write(move |tx| {
        artifacts::record_class(
            tx,
            tenant,
            run,
            job,
            attempt,
            &name,
            class.as_deref(),
            artifacts::State::Captured,
            Some(1),
            bytes,
            bytes,
            retain_until,
            NOW,
        )
    })
}

impl Fixture {
    fn retained(&self, artifact: sentinel_core::ArtifactId) -> (String, u64, i64, Option<i64>) {
        self.store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT class, charged_bytes, retain_until_ms, pinned_ms FROM artifacts
                     WHERE id = ?1",
                    [artifact.as_bytes().as_slice()],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, i64>(1)?.max(0) as u64,
                            r.get(2)?,
                            r.get(3)?,
                        ))
                    },
                )?)
            })
            .unwrap()
    }

    fn swept(&self, now: UnixMillis) -> usize {
        let objects = Arc::clone(&self.objects);
        self.store
            .writer()
            .write(move |tx| Ok(artifacts::sweep_expired_counted(tx, &objects, now, 64)?.1))
            .unwrap()
    }
}

fn thresholds(soft: Option<u8>, hard: Option<u8>) -> Policy {
    Policy {
        soft_percent: soft,
        hard_percent: hard,
        ..Policy::default()
    }
}

#[test]
fn a_class_maximum_age_shortens_a_longer_retain_at_insert() {
    let f = fixture();
    let d = Deployment::default();
    f.store
        .writer()
        .write(move |tx| retention::install(tx, &d))
        .unwrap();
    let year = UnixMillis(NOW.0 + 365 * DAY);
    // A pipeline's `retain` is only a request: the class's maximum age caps it.
    let debug = capture(&f, "debug-out", Some("debug"), 10, year).unwrap();
    assert_eq!(f.retained(debug).0, "debug");
    assert_eq!(f.retained(debug).2, NOW.0 + 7 * DAY);
    // A declaration that names no class takes the deployment's default class.
    let plain = capture(&f, "plain", None, 10, year).unwrap();
    assert_eq!(f.retained(plain).0, "standard");
    assert_eq!(f.retained(plain).2, NOW.0 + 30 * DAY);
    // A class cannot outlive what the deployment keeps artifacts for.
    let evidence = capture(&f, "evidence", Some("evidence"), 10, year).unwrap();
    assert_eq!(f.retained(evidence).2, NOW.0 + d.artifact_retention_ms);
    // The class weight counts the artifact's bytes against its repository quota.
    let release = capture(&f, "release", Some("release"), 10, year).unwrap();
    assert_eq!(f.retained(release).1, 2 * 10);
    assert_eq!(
        f.store
            .read(|c| retention::repo_usage(c, f.tenant, f.repo))
            .unwrap()
            .total(),
        10 + 10 + 10 + 20
    );
    // A class the deployment does not define is refused, whatever the pipeline asked for.
    assert_matches!(
        capture(&f, "unknown", Some("gold"), 10, year),
        Err(Error::InvalidInput("artifact class"))
    );
}

#[test]
fn a_pin_survives_the_sweep_counts_against_the_quota_and_unpinning_restores_the_deadline() {
    let f = fixture();
    let tenant = f.tenant;
    let artifact = capture(&f, "kept", Some("debug"), 500, UnixMillis(NOW.0 + DAY)).unwrap();
    let (run, _, _) = f.released_attempt(NOW);
    let _ = run;
    let (run, artifact_id) = f
        .store
        .read(|c| {
            let (run,): (Vec<u8>,) = c.query_row(
                "SELECT run_id FROM artifacts WHERE id = ?1",
                [artifact.as_bytes().as_slice()],
                |r| Ok((r.get(0)?,)),
            )?;
            Ok((
                sentinel_core::RunId::from_bytes(<[u8; 16]>::try_from(run.as_slice()).unwrap())
                    .unwrap(),
                artifact,
            ))
        })
        .unwrap();
    // Retention is the tenant administrator's decision, never an operator's.
    assert_matches!(
        f.store.writer().write(move |tx| retention::pin(
            tx,
            &credential(f.dev),
            tenant,
            run,
            artifact_id,
            NOW
        )),
        Err(Error::Forbidden)
    );
    let first = f
        .store
        .writer()
        .write(move |tx| retention::pin(tx, &credential(f.admin), tenant, run, artifact_id, NOW))
        .unwrap();
    assert_eq!(first, NOW);
    let again = f
        .store
        .writer()
        .write(move |tx| {
            retention::pin(
                tx,
                &credential(f.admin),
                tenant,
                run,
                artifact_id,
                UnixMillis(NOW.0 + DAY),
            )
        })
        .unwrap();
    assert_eq!(again, NOW, "a second pin keeps the first pin's time");
    assert_eq!(f.retained(artifact).3, Some(NOW.0));
    // Past its deadline the pinned artifact is still there, and so are its bytes.
    assert_eq!(f.swept(UnixMillis(NOW.0 + 2 * DAY)), 0);
    assert_eq!(f.retained(artifact).3, Some(NOW.0));
    assert_eq!(
        f.store
            .read(|c| retention::repo_usage(c, tenant, f.repo))
            .unwrap()
            .total(),
        500
    );
    // Unpinning puts the stored deadline back into effect: the next sweep collects it.
    f.store
        .writer()
        .write(move |tx| retention::unpin(tx, &credential(f.admin), tenant, run, artifact_id))
        .unwrap();
    assert_eq!(f.retained(artifact).3, None);
    assert_eq!(f.swept(UnixMillis(NOW.0 + 2 * DAY)), 1);
    assert_eq!(
        f.store
            .read(|c| retention::repo_usage(c, tenant, f.repo))
            .unwrap()
            .total(),
        0,
        "the quota gets the bytes back with the row"
    );
    assert_matches!(
        f.store.writer().write(move |tx| retention::unpin(
            tx,
            &credential(f.admin),
            tenant,
            run,
            artifact_id
        )),
        Err(Error::NotFound)
    );
}

#[test]
fn a_class_change_reapplies_only_its_rows_and_keeps_its_plan_keyed() {
    let f = fixture();
    let d = Deployment::default();
    f.store
        .writer()
        .write(move |tx| retention::install(tx, &d))
        .unwrap();
    let long = UnixMillis(NOW.0 + 365 * DAY);
    let (one, two) = (
        capture(&f, "one", Some("debug"), 100, long).unwrap(),
        capture(&f, "two", Some("debug"), 100, long).unwrap(),
    );
    let other = capture(&f, "three", Some("release"), 100, long).unwrap();
    let release_before = f.retained(other);
    assert_eq!(f.retained(one).2, NOW.0 + 7 * DAY);

    // The deployment shortens `debug` to a day and doubles its weight.
    let classes = retention::Classes {
        default_class: "standard".into(),
        classes: vec![
            retention::Class {
                name: "debug".into(),
                max_age_ms: DAY,
                weight: 2,
            },
            retention::Class {
                name: "standard".into(),
                max_age_ms: 30 * DAY,
                weight: 1,
            },
            retention::Class {
                name: "evidence".into(),
                max_age_ms: 90 * DAY,
                weight: 1,
            },
            retention::Class {
                name: "release".into(),
                max_age_ms: 90 * DAY,
                weight: 2,
            },
        ],
    };
    let changed = f
        .store
        .writer()
        .write(move |tx| retention::install_classes(tx, &d, &classes))
        .unwrap();
    assert_eq!(changed, ["debug"]);
    let debug = retention::Class {
        name: "debug".into(),
        max_age_ms: DAY,
        weight: 2,
    };

    // The statements seek the class's own keyed index: no scan, no sort, one run probe a row.
    let (bound, update) = retention::class_reapply_sql(retention::REAPPLY_BATCH);
    for sql in [&bound, &update] {
        let plan = f.store.read(|c| Ok(plan(c, sql))).unwrap();
        assert!(
            plan.iter().any(|p| p
                .starts_with("SEARCH artifacts USING INDEX artifacts_class_reapply")
                && p.contains("(class=? AND id>?")),
            "{sql} does not range-seek the class index: {plan:?}"
        );
        for scanned in ["attempts", "artifacts", "runs"] {
            assert!(
                plan.iter()
                    .all(|p| !p.starts_with(&format!("SCAN {scanned}"))),
                "{sql} scans {scanned}: {plan:?}"
            );
        }
        assert!(
            plan.iter()
                .all(|p| !p.contains("TEMP B-TREE") && !p.contains("LIST SUBQUERY")),
            "{sql} sorts or builds a set per batch: {plan:?}"
        );
    }
    let plan = f.store.read(|c| Ok(plan(c, &update))).unwrap();
    assert_eq!(
        plan.iter()
            .filter(|p| p.starts_with("SEARCH runs USING PRIMARY KEY (id=?"))
            .count(),
        1,
        "each re-applied artifact reads its own run by key: {plan:?}"
    );

    // One row per write: a two-row class takes two bounded steps.
    let step = |at: retention::ClassReapply, batch: i64| {
        let class = debug.clone();
        f.store
            .writer()
            .write(move |tx| retention::class_reapply_step(tx, &class, &d, at, batch))
            .unwrap()
    };
    let first = step(retention::ClassReapply::default(), 1);
    assert!(!first.done());
    let restamped = |f: &Fixture| {
        [one, two]
            .iter()
            .filter(|a| f.retained(**a).2 == NOW.0 + DAY)
            .count()
    };
    assert_eq!(restamped(&f), 1, "one row a step, in its own class");
    assert_eq!(f.retained(one).2.max(f.retained(two).2), NOW.0 + 7 * DAY);
    let mut at = first;
    let mut steps = 1;
    while !at.done() {
        at = step(at, 1);
        steps += 1;
        assert!(steps < 8, "the cursor must advance");
    }
    assert!(steps >= 3, "two rows in batches of one take several writes");
    for artifact in [one, two] {
        assert_eq!(f.retained(artifact).2, NOW.0 + DAY);
        assert_eq!(f.retained(artifact).1, 200, "the new weight is charged");
    }
    assert_eq!(
        f.retained(other),
        release_before,
        "another class is untouched"
    );
}

#[test]
fn a_repository_narrowing_below_its_class_still_wins() {
    let f = fixture();
    let d = Deployment::default();
    f.store
        .writer()
        .write(move |tx| retention::install(tx, &d))
        .unwrap();
    let artifact = capture(
        &f,
        "kept",
        Some("evidence"),
        10,
        UnixMillis(NOW.0 + 365 * DAY),
    )
    .unwrap();
    assert_eq!(f.retained(artifact).2, NOW.0 + d.artifact_retention_ms);
    f.set(
        Authority::HostLocal,
        Some(f.repo),
        Policy {
            artifact_retention_ms: Some(3 * DAY),
            ..Policy::default()
        },
    )
    .unwrap();
    assert_eq!(f.retained(artifact).2, NOW.0 + 3 * DAY);
    // Raising the repository back under the class's ceiling extends it again; the class still caps.
    f.set(
        Authority::HostLocal,
        Some(f.repo),
        Policy {
            artifact_retention_ms: Some(200 * DAY),
            ..Policy::default()
        },
    )
    .expect_err("above the tenant's");
    f.set(Authority::HostLocal, Some(f.repo), Policy::default())
        .unwrap();
    assert_eq!(
        f.retained(artifact).2,
        NOW.0 + 3 * DAY,
        "an artifact's deadline never extends"
    );
}

#[test]
fn a_pipeline_class_is_checked_against_what_the_deployment_defines() {
    let f = fixture();
    let d = Deployment::default();
    let classes = retention::Classes {
        default_class: "standard".into(),
        classes: vec![retention::Class {
            name: "standard".into(),
            max_age_ms: 30 * DAY,
            weight: 1,
        }],
    };
    f.store
        .writer()
        .write(move |tx| retention::install_classes(tx, &d, &classes))
        .unwrap();
    let defined = f.store.read(retention::artifact_classes).unwrap();
    assert_eq!(
        defined,
        ["standard"],
        "only the class the deployment defines"
    );
    assert_eq!(
        retention::unknown_class(&defined, ["standard", "debug"].into_iter()),
        Some("debug"),
        "a pipeline naming a class the deployment does not define"
    );
    assert_eq!(
        retention::unknown_class(&defined, ["standard"].into_iter()),
        None
    );
    assert_eq!(
        retention::unknown_class(&defined, std::iter::empty()),
        None,
        "a pipeline that names no class takes the default"
    );
}

#[test]
fn a_tenant_narrows_the_deployment_thresholds_and_never_widens_them() {
    let f = fixture();
    let d = Deployment {
        tenant_quota_bytes: 1_000_000,
        soft_percent: 70,
        hard_percent: 90,
        ..Deployment::default()
    };
    assert_eq!(Deployment::default().soft_percent, 80);
    assert_eq!(Deployment::default().hard_percent, 100);

    // Exactly the deployment's own values are allowed; anything above them is refused.
    f.set_with(d, thresholds(Some(70), Some(90)), None).unwrap();
    assert_matches!(
        f.set_with(d, thresholds(Some(71), None), None),
        Err(Error::InvalidInput("threshold above the deployment's"))
    );
    assert_matches!(
        f.set_with(d, thresholds(None, Some(91)), None),
        Err(Error::InvalidInput("threshold above the deployment's"))
    );
    for bad in [thresholds(Some(0), None), thresholds(None, Some(101))] {
        assert_matches!(
            f.set_with(d, bad, None),
            Err(Error::InvalidInput("threshold"))
        );
    }
    assert_matches!(
        f.set_with(d, thresholds(Some(80), Some(70)), None),
        Err(Error::InvalidInput("threshold")),
        "soft above hard is not a threshold pair"
    );
    // A threshold is the tenant's: a repository row never carries one.
    assert_matches!(
        f.set_with(d, thresholds(Some(40), None), Some(f.repo)),
        Err(Error::InvalidInput("a threshold is the tenant's"))
    );

    // An unset pair inherits the deployment's, a narrowed one replaces it.
    f.set_with(d, Policy::default(), None).unwrap();
    let own = f
        .store
        .read(|c| retention::policy(c, f.tenant, None))
        .unwrap();
    assert_eq!((own.soft_percent, own.hard_percent), (None, None));
    let e = f
        .store
        .read(|c| retention::effective(c, &d, f.tenant, None))
        .unwrap();
    assert_eq!((e.soft_percent, e.hard_percent), (70, 90));
    f.set_with(d, thresholds(Some(60), Some(80)), None).unwrap();
    let narrowed = f.standing(d);
    assert_eq!((narrowed.soft_percent, narrowed.hard_percent), (60, 80));
    assert_eq!(narrowed.soft_bytes, 600_000);
    assert_eq!(narrowed.hard_bytes, 800_000);
    assert_eq!(narrowed.quota_bytes, 1_000_000);
    assert_eq!(narrowed.state, retention::State::Ok);

    // Lowering the deployment's later tightens a tenant that never set its own.
    let tighter = Deployment {
        soft_percent: 40,
        hard_percent: 50,
        ..d
    };
    f.set_with(tighter, Policy::default(), None).unwrap();
    let e = f
        .store
        .read(|c| retention::effective(c, &tighter, f.tenant, None))
        .unwrap();
    assert_eq!((e.soft_percent, e.hard_percent), (40, 50));
}

#[test]
fn the_hard_threshold_refuses_an_upload_and_the_soft_one_only_reports() {
    let f = fixture();
    let d = Deployment {
        tenant_quota_bytes: 1_000_000,
        soft_percent: 50,
        hard_percent: 80,
        ..Deployment::default()
    };
    f.objects.set_deployment(d);
    f.upload(400_000).unwrap();
    assert_eq!(f.standing(d).state, retention::State::Ok);

    // Over the soft threshold nothing is refused: it is a state, not a gate.
    f.upload(200_000).unwrap();
    let soft = f.standing(d);
    assert_eq!(soft.state, retention::State::Soft);
    assert_eq!(soft.used, 600_000);
    assert_eq!(soft.soft_bytes, 500_000);
    assert_eq!(soft.hard_bytes, 800_000);
    f.upload(199_999).unwrap();

    // The hard threshold is the enforced bound: 800 000 bytes, not the quota itself.
    f.upload(1).unwrap();
    let held = f.standing(d);
    assert_eq!(held.state, retention::State::Hard);
    assert_eq!(held.used, held.hard_bytes);
    assert_matches!(f.upload(1), Err(Error::QuotaExceeded));

    // A log is counted, never refused: the evidence of what ran is not held back at the limit.
    let (_, _, attempt) = f.released_attempt(NOW);
    assert_eq!(f.stamp(d, 5_000), 1);
    let after = f.standing(d);
    assert_eq!(after.state, retention::State::Hard);
    assert_eq!(after.used, held.used + 5_000);
    assert!(after.used > after.hard_bytes);
    assert!(f.expires(attempt).is_some());
}

#[test]
fn concurrent_uploads_at_the_boundary_exceed_the_limit_by_at_most_one_charge() {
    let f = fixture();
    let d = Deployment {
        tenant_quota_bytes: 1_000_000,
        ..Deployment::default()
    };
    f.objects.set_deployment(d);
    let charge = 300_000;
    let start = Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let (store, objects, tenant, start) = (
            Arc::clone(&f.store),
            Arc::clone(&f.objects),
            f.tenant,
            Arc::clone(&start),
        );
        handles.push(std::thread::spawn(move || {
            start.wait();
            store
                .writer()
                .write(move |tx| {
                    objects
                        .begin_upload(tx, tenant, charge, None, 60_000, UnixMillis::now())
                        .map(|_| ())
                })
                .is_ok()
        }));
    }
    let accepted = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|ok| *ok)
        .count();
    // Three charges fit in the quota and the fourth would not, whatever order the writer served them in.
    assert_eq!(accepted, 3);
    let used = f.standing(d).used;
    assert!(used <= d.tenant_quota_bytes, "{used}");
    assert!(
        used + charge > d.tenant_quota_bytes,
        "the boundary was reached, not passed: {used}"
    );
}

#[test]
fn a_clean_up_reads_what_the_organization_has_and_no_whole_table() {
    let f = fixture();
    for (name, sql) in sentinel_store::cleanup::statements() {
        let plan = f
            .store
            .read(|c| {
                let mut stmt = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
                let count = stmt.parameter_count();
                for at in 1..=count {
                    stmt.raw_bind_parameter(at, rusqlite::types::Null)?;
                }
                let mut rows = stmt.raw_query();
                let mut out = Vec::new();
                while let Some(row) = rows.next()? {
                    out.push(row.get::<_, String>(3)?);
                }
                Ok(out)
            })
            .unwrap();
        assert!(
            plan.iter().all(|step| !step.starts_with("SCAN")),
            "{name}: {plan:#?}"
        );
    }
}

#[test]
fn an_organization_with_many_clean_ups_does_not_keep_anothers_waiting() {
    let f = fixture();
    let (root, acme, beta) = (f.root, f.tenant, TenantId::new());
    let due = f
        .store
        .writer()
        .write(move |tx| {
            let platform = Principal::new(root, P::ALL, None, None);
            let slug = Namespace::parse("beta").unwrap();
            auth::create_namespace(tx, platform, beta, slug, NamespaceKind::Organization, NOW)?;
            for (at, tenant) in [acme, acme, acme, beta].into_iter().enumerate() {
                ask(tx, tenant, UnixMillis(NOW.0 + at as i64))?;
            }
            cleanup::due(tx, UnixMillis(NOW.0 + DAY), 2)
        })
        .unwrap();
    let tenants: Vec<_> = due.iter().map(|(_, scope)| scope.tenant).collect();
    assert_eq!(tenants, [acme, beta]);
}

#[test]
fn an_artifact_that_cannot_be_read_does_not_keep_a_clean_up_from_the_others() {
    let f = fixture();
    let (tenant, repo, root) = (f.tenant, f.repo, f.root);
    let objects = Arc::clone(&f.objects);
    let (gone, left, open) = f
        .store
        .writer()
        .write(move |tx| {
            // No run of ours has the identifier zero.
            for (at, run) in [[0; 16], *RunId::new().as_bytes()].into_iter().enumerate() {
                tx.execute(
                    "INSERT INTO runs(id, tenant_id, repo_id, source_sha, created_ms, state) VALUES(?1, ?2, ?3, ?4, 1, 16)",
                    rusqlite::params![run, tenant.as_bytes(), repo.as_bytes(), SHA],
                )?;
                tx.execute(
                    "INSERT INTO artifacts(id, tenant_id, origin_code, run_id, uploader_id, name, state_code,
                        manifest_version, entries, bytes, retain_until_ms, created_ms)
                     VALUES(?1, ?2, 1, ?3, ?4, 'dist', 0, 1, 1, 7, ?5, 1)",
                    rusqlite::params![[at as u8 + 1; 16], tenant.as_bytes(), run, root.as_bytes(), NOW.0],
                )?;
            }
            let id = ask(tx, tenant, NOW)?;
            let (_, scope) = cleanup::due(tx, UnixMillis(NOW.0 + DAY), 1)?.remove(0);
            let batch = cleanup::batch(tx, &scope, [0; 16], 9)?;
            let first = cleanup::take(tx, &objects, id, &batch, NOW)?.unwrap();
            let left = tx.query_row("SELECT COUNT(*) FROM artifacts", [], |r| r.get::<_, i64>(0))?;
            let open = cleanup::due(tx, UnixMillis(NOW.0 + DAY), 1)?.len();
            Ok((first.artifacts, left, open))
        })
        .unwrap();
    assert_eq!((gone, left, open), (1, 1, 0));
}

fn ask(
    tx: &rusqlite::Transaction<'_>,
    tenant: TenantId,
    now: UnixMillis,
) -> Result<sentinel_core::CleanupId, Error> {
    let scope = cleanup::Scope {
        tenant,
        repo: None,
        kind: cleanup::Kind::Artifacts,
        before: UnixMillis(now.0 - DAY),
    };
    let asker = cleanup::Asker {
        user: None,
        platform: true,
    };
    cleanup::request(tx, &Authority::HostLocal, asker, &scope, now)
}

fn logs_for(ms: i64) -> Policy {
    Policy {
        log_retention_ms: Some(ms),
        ..Policy::default()
    }
}

impl Fixture {
    fn shorten(
        &self,
        d: Deployment,
        repo: Option<RepoId>,
        policy: Policy,
        how: Shorten,
    ) -> Result<(), Error> {
        let tenant = self.tenant;
        let rest = self.store.writer().write(move |tx| {
            retention::set_with(
                tx,
                &Authority::HostLocal,
                &d,
                (tenant, repo),
                policy,
                how,
                NOW,
            )
        })?;
        retention::finish_reapply(&self.store, &d, tenant, repo, rest)
    }

    fn waiting(&self, level: Level) -> Vec<Option<i64>> {
        let waiting = self.store.read(|c| shorter::waiting(c, level)).unwrap();
        waiting.into_iter().map(|one| one.retention_ms).collect()
    }

    fn call_off(&self, level: Level, now: UnixMillis) -> Result<(), Error> {
        self.store
            .writer()
            .write(move |tx| shorter::call_off(tx, &Authority::HostLocal, level, None, now))
    }
}

#[test]
fn a_shorter_time_waits_and_can_be_called_off_until_it_reaches_what_is_stored() {
    let f = fixture();
    let d = Deployment::default();
    let (_, _, attempt) = f.released_attempt(NOW);
    assert_eq!(f.stamp(d, 10), 1);
    let start = UnixMillis(NOW.0 + DELAY_MS);
    let early = UnixMillis(start.0 - 1);
    let expires = |ms: i64| Some(NOW.0 + ms);

    for (repo, ms) in [(Some(f.repo), 3 * DAY), (None, 2 * DAY)] {
        let level = Level::of(f.tenant, repo);
        let was = f.expires(attempt);
        assert_matches!(
            f.shorten(d, repo, logs_for(ms), Shorten::Refused),
            Err(Error::InvalidInput(_))
        );
        assert_eq!(f.waiting(level), []);

        let old = UnixMillis(NOW.0 + ms + 1);
        let goes = f
            .store
            .read(|c| shorter::preview(c, &d, level, cleanup::Kind::Logs, Some(ms), old))
            .unwrap();
        assert_eq!(goes.1.items, 1, "the run has not ended, its log has");

        f.shorten(d, repo, logs_for(ms), Shorten::Later).unwrap();
        assert_eq!(f.waiting(level), [Some(ms)]);
        assert_matches!(shorter::put_in_force(&f.store, &d, early), (None, Ok(())));
        assert_eq!(
            f.expires(attempt),
            was,
            "nothing is stamped before its time"
        );
        f.call_off(level, early).unwrap();
        assert_matches!(f.call_off(level, early), Err(Error::NotFound));
        shorter::put_in_force(&f.store, &d, start).1.unwrap();
        assert_eq!(f.expires(attempt), was, "it was called off");

        f.shorten(d, repo, logs_for(ms), Shorten::Later).unwrap();
        let quota = Policy {
            quota_bytes: Some(1 << 30),
            ..Policy::default()
        };
        f.shorten(d, repo, quota, Shorten::Refused).unwrap();
        assert_eq!(
            f.waiting(level),
            [Some(ms)],
            "another limit leaves it alone"
        );
        assert_matches!(f.call_off(level, start), Err(Error::Conflict));
        shorter::put_in_force(&f.store, &d, start).1.unwrap();
        assert_eq!(f.waiting(level), []);
        assert_eq!(f.expires(attempt), expires(ms));
        shorter::put_in_force(&f.store, &d, start).1.unwrap();
        let policy = f.store.read(|c| retention::policy(c, f.tenant, repo));
        let policy = policy.unwrap();
        assert_eq!(
            (policy.log_retention_ms, policy.quota_bytes),
            (Some(ms), Some(1 << 30))
        );
    }

    f.shorten(d, None, logs_for(DAY), Shorten::Later).unwrap();
    f.shorten(d, None, logs_for(4 * DAY), Shorten::Refused)
        .unwrap();
    assert_eq!(
        f.waiting(Level::Tenant(f.tenant)),
        [],
        "a longer time takes its place"
    );
    assert_eq!(
        f.expires(attempt),
        expires(3 * DAY),
        "the repository's own holds"
    );
}

#[test]
fn a_changed_time_of_the_platform_reaches_the_logs_that_are_stored() {
    let f = fixture();
    let d = settings::start(&f.store).unwrap();
    let (_, _, attempt) = f.released_attempt(NOW);
    assert_eq!(f.stamp(d, 10), 1);
    let days =
        |days: i64| serde_json::json!({ "storage": { "log_retention_secs": days * 86_400 } });
    let change = |to: i64, how: Shorten| {
        settings::change_with(&f.store, Authority::HostLocal, days(to), how, NOW)
    };

    change(20, Shorten::Refused).unwrap();
    assert_eq!(f.expires(attempt), Some(NOW.0 + 20 * DAY));
    assert_matches!(change(2, Shorten::Refused), Err(Error::InvalidInput(_)));
    let d = change(2, Shorten::Later).unwrap();
    assert_eq!(d.log_retention_ms, 20 * DAY);
    assert_eq!(f.waiting(Level::Platform), [Some(2 * DAY)]);
    let now = UnixMillis(NOW.0 + DELAY_MS);
    let limits = shorter::put_in_force(&f.store, &d, now).0.unwrap();
    assert_eq!(limits.log_retention_ms, 2 * DAY);
    assert_eq!(f.store.settings().storage.log_retention_secs, 2 * 86_400);
    assert_eq!(f.expires(attempt), Some(NOW.0 + 2 * DAY));
    assert_eq!(f.waiting(Level::Platform), []);
}
