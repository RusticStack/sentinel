use std::sync::Arc;

use sentinel_auth::{sealed::Key, secret::Secret};
use sentinel_core::{
    DeliveryId, Event, FailureClass, Fence, JobId, JobState, Outcome, RepoId, RunId, TenantId,
    UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions, Principal, Role},
};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::negotiate::{Arch, Capabilities, Negotiated, ProtocolVersion};
use sentinel_store::{
    Durability, Error, Store, approvals,
    auth::{self, Authority, NamespaceKind, provisioning},
    dispatch::{self, Capacity},
    intake::Authentication,
    job_tokens,
    provenance::{self, Provenance},
    runs,
    secrets::{self, Binding, Guard, Scope},
    tenancy::{self, PoolKind},
    workers::{self, Presentation},
};

const NOW: UnixMillis = UnixMillis(1_000);
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const YAML: &str = "schema: 1\non: [push]\njobs:\n  build:\n    image: busybox@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    resources: { cpu: 1, memory: 128MiB }\n    secrets: [TOKEN, CERT, OCI_AUTH]\n    registry_auth: OCI_AUTH\n    steps:\n      - id: test\n        run: 'test -n \"$TOKEN\"'\n        secrets: [TOKEN]\n        secret_files: { CERT: tls/client.pem }\n";

struct Fixture {
    dir: tempfile::TempDir,
    store: Store,
    key: Arc<Key>,
    root: UserId,
    tenant: TenantId,
    repo: RepoId,
    pool: sentinel_core::PoolId,
    worker: WorkerId,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("master.key");
    Key::create(&key_path).unwrap();
    let key = Arc::new(Key::load(&key_path).unwrap());
    let store = Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap();
    let (root, tenant, repo, pool, worker) = (
        UserId::new(),
        TenantId::new(),
        RepoId::new(),
        sentinel_core::PoolId::new(),
        WorkerId::new(),
    );
    let admin = Principal::new(root, Permissions::ALL, None, None);
    let fingerprint = Secret::generate().digest();
    store
        .writer()
        .write({
            let key = key.clone();
            move |tx| {
                provisioning::insert_human(tx, root, "root", true, NOW)?;
                auth::create_namespace(
                    tx,
                    admin,
                    tenant,
                    Namespace::parse("acme").unwrap(),
                    NamespaceKind::Organization,
                    NOW,
                )?;
                auth::set_membership(tx, admin, tenant, root, Role::TenantAdmin)?;
                auth::create_repo(tx, admin, tenant, repo, "app", NOW)?;
                tenancy::create_pool(
                    tx,
                    Authority::HostLocal,
                    pool,
                    "builders",
                    PoolKind::Dedicated(tenant),
                    NOW,
                )?;
                let issued =
                    workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, NOW)?;
                let mut enrollment = String::new();
                issued.secret.expose(&mut enrollment);
                workers::enroll(
                    tx,
                    &Secret::parse(&enrollment).unwrap(),
                    Presentation {
                        worker,
                        fingerprint,
                        name: "secret-test-worker",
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
                        disk_bytes: 1 << 40,
                    },
                )?;

                let put = |name, expected, value| {
                    secrets::put(
                        tx,
                        admin,
                        secrets::Update {
                            scope: Scope::Repo(repo),
                            name,
                            expected,
                            value,
                        },
                        &key,
                        NOW,
                    )
                };
                let token = put("TOKEN", 0, b"token-v1")?;
                let cert = put("CERT", 0, b"certificate-v1")?;
                let registry = put(
                    "OCI_AUTH",
                    0,
                    br#"{"auths":{"ghcr.io":{"auth":"dG9rZW4tdjE="}}}"#,
                )?;
                for (name, secret) in [
                    ("TOKEN", token.id),
                    ("CERT", cert.id),
                    ("OCI_AUTH", registry.id),
                ] {
                    secrets::bind(
                        tx,
                        admin,
                        &Binding {
                            repo,
                            job: "build".into(),
                            step: "".into(),
                            name: name.into(),
                            secret,
                            override_tenant: false,
                        },
                        NOW,
                    )?;
                }
                Ok(())
            }
        })
        .unwrap();
    Fixture {
        dir,
        store,
        key,
        root,
        tenant,
        repo,
        pool,
        worker,
    }
}

fn create_run(f: &Fixture, now: UnixMillis) -> (RunId, sentinel_core::JobId) {
    create_run_as(f, now, Some("push"), Some(Authentication::SignedWebhook))
}

/// `trigger` is the provenance's own text; `delivery` is the authentication the intake adapter recorded on the stored
/// delivery the provenance names (`None`: no delivery, as for a manual run or a forged provenance row).
fn create_run_as(
    f: &Fixture,
    now: UnixMillis,
    trigger: Option<&'static str>,
    delivery: Option<Authentication>,
) -> (RunId, sentinel_core::JobId) {
    create_run_of(f, now, trigger, delivery, YAML, "refs/heads/main")
}

fn create_run_of(
    f: &Fixture,
    now: UnixMillis,
    trigger: Option<&'static str>,
    delivery: Option<Authentication>,
    yaml: &str,
    reference: &'static str,
) -> (RunId, sentinel_core::JobId) {
    let spec = RunSpec::new(
        PinnedSource::new("https://example.test/acme/app.git", SHA, Some("main")).unwrap(),
        compile_str(yaml).unwrap(),
    )
    .unwrap();
    let (run, tenant, repo) = (RunId::new(), f.tenant, f.repo);
    let jobs = f
        .store
        .writer()
        .write(move |tx| {
            let jobs = runs::create_run(tx, tenant, repo, run, &spec, now)?;
            for job in &jobs {
                runs::resolve_image(tx, tenant, *job, DIGEST, "linux/amd64")?;
            }
            let delivery = delivery.map(|authentication| {
                let id = DeliveryId::new();
                tx.execute(
                    "INSERT INTO webhook_deliveries(id, tenant_id, repo_id, provider, external_id,
                        event, ref_name, old_sha, new_sha, state, received_ms, settled_ms, authentication)
                     VALUES (?1, ?2, ?3, 'github', ?4, 'push', 'refs/heads/main', ?5, ?5, 2, ?6, ?6, ?7)",
                    rusqlite::params![
                        id.as_bytes(),
                        tenant.as_bytes(),
                        repo.as_bytes(),
                        id.to_string(),
                        SHA,
                        now.0,
                        authentication as i64
                    ],
                )?;
                Ok::<_, Error>(id)
            });
            if let Some(trigger) = trigger {
                let delivery = delivery.transpose()?;
                provenance::insert(
                    tx,
                    &Provenance {
                        tenant,
                        repo,
                        trigger: trigger.into(),
                        provider: delivery.map(|_| "github".to_owned()),
                        delivery,
                        ref_name: Some(reference.into()),
                        old_sha: None,
                        new_sha: Some(SHA.into()),
                        head_sha: None,
                        base_sha: None,
                        merge_sha: None,
                        pipeline_sha: SHA.into(),
                        pipeline_path: (trigger != "manual").then(|| ".sentinel.yml".into()),
                        pipeline_digest: [0; 16],
                        pr_number: (trigger == "pull_request").then_some(7),
                        group_ref: None,
                    },
                    run,
                    now,
                )?;
            }
            Ok(jobs)
        })
        .unwrap();
    (run, jobs[0])
}

fn next_offer(f: &Fixture, now: UnixMillis) -> dispatch::Offer {
    let (worker, pool) = (f.worker, f.pool);
    f.store
        .writer()
        .write(move |tx| dispatch::place(tx, worker, pool, dispatch::DEFAULT_LEASE_MS, now))
        .unwrap()
        .unwrap()
}

fn acknowledge(f: &Fixture, offer: &dispatch::Offer, now: UnixMillis) {
    let worker = f.worker;
    let (attempt, fence) = (offer.attempt, offer.fence);
    f.store
        .writer()
        .write(move |tx| dispatch::acknowledge(tx, worker, attempt, fence, now))
        .unwrap();
}

fn finish(f: &Fixture, offer: &dispatch::Offer) {
    let worker = f.worker;
    let (attempt, fence) = (offer.attempt, offer.fence);
    f.store
        .writer()
        .write(move |tx| {
            for (ms, event) in [
                (2_200, Event::PreparationStarted),
                (2_300, Event::StepsStarted),
                (2_400, Event::FinalizationStarted),
                (2_500, Event::Passed),
            ] {
                dispatch::report(
                    tx,
                    worker,
                    attempt,
                    fence,
                    event,
                    None,
                    UnixMillis(ms),
                    None,
                )?;
            }
            Ok(())
        })
        .unwrap();
}

fn delivery(
    f: &Fixture,
    offer: &dispatch::Offer,
    now: UnixMillis,
) -> (Fence, sentinel_protocol::secrets::DeliveryBundle) {
    let worker = f.worker;
    let attempt = offer.attempt;
    let prepared = f
        .store
        .writer()
        .write({
            let key = f.key.clone();
            move |tx| secrets::prepare_delivery(tx, &key, worker, attempt, now)
        })
        .unwrap();
    let bundle =
        sentinel_protocol::secrets::DeliveryBundle::decode(prepared.encoded.as_slice()).unwrap();
    (prepared.fence, bundle)
}

#[test]
fn preparation_is_acknowledgement_fenced_and_reruns_use_current_versions() {
    let f = fixture();
    let last_used = || {
        let reader = Principal::new(f.root, Permissions::ALL, None, None);
        f.store
            .read(|conn| {
                let meta = secrets::describe(conn, reader, Scope::Repo(f.repo), "TOKEN")?;
                Ok(secrets::recorded(conn, &meta)?.last_used_ms)
            })
            .unwrap()
    };
    assert_eq!(last_used(), None);
    let (_, job) = create_run(&f, UnixMillis(2_000));
    let first = next_offer(&f, UnixMillis(2_100));
    assert_eq!(first.job, job);

    // A worker cannot fetch any secret until its lease acknowledgement is durable.
    assert!(matches!(
        f.store.writer().write({
            let key = f.key.clone();
            let worker = f.worker;
            let attempt = first.attempt;
            move |tx| secrets::prepare_delivery(tx, &key, worker, attempt, UnixMillis(2_110))
        }),
        Err(Error::NotFound)
    ));
    acknowledge(&f, &first, UnixMillis(2_120));
    let (first_fence, first_bundle) = delivery(&f, &first, UnixMillis(2_130));
    assert_eq!(last_used(), Some(2_130));
    assert_eq!(first_fence, Fence(first.fence.0));
    assert_eq!(first_bundle.targets.len(), 3);
    assert_eq!(
        first_bundle.values[0].expose(),
        br#"{"auths":{"ghcr.io":{"auth":"dG9rZW4tdjE="}}}"#
    );
    assert_eq!(first_bundle.values[1].expose(), b"token-v1");
    assert_eq!(first_bundle.values[2].expose(), b"certificate-v1");
    finish(&f, &first);

    let admin = Principal::new(f.root, Permissions::ALL, None, None);
    let (tenant, repo) = (f.tenant, f.repo);
    f.store
        .writer()
        .write({
            let key = f.key.clone();
            move |tx| {
                secrets::put(
                    tx,
                    admin,
                    secrets::Update {
                        scope: Scope::Repo(repo),
                        name: "TOKEN",
                        expected: 1,
                        value: b"token-v2",
                    },
                    &key,
                    UnixMillis(2_600),
                )?;
                secrets::put(
                    tx,
                    admin,
                    secrets::Update {
                        scope: Scope::Repo(repo),
                        name: "CERT",
                        expected: 1,
                        value: b"certificate-v2",
                    },
                    &key,
                    UnixMillis(2_600),
                )?;
                secrets::put(
                    tx,
                    admin,
                    secrets::Update {
                        scope: Scope::Repo(repo),
                        name: "OCI_AUTH",
                        expected: 1,
                        value: br#"{"auths":{"ghcr.io":{"auth":"dG9rZW4tdjI="}}}"#,
                    },
                    &key,
                    UnixMillis(2_600),
                )?;
                runs::rerun_job(
                    tx,
                    tenant,
                    job,
                    sentinel_core::UserId::new(),
                    UnixMillis(2_700),
                )?;
                Ok(())
            }
        })
        .unwrap();
    let second = next_offer(&f, UnixMillis(2_800));
    assert_eq!(second.job, job);
    assert_ne!(second.attempt, first.attempt);
    acknowledge(&f, &second, UnixMillis(2_810));
    let (_, second_bundle) = delivery(&f, &second, UnixMillis(2_820));
    assert_eq!(
        second_bundle.values[0].expose(),
        br#"{"auths":{"ghcr.io":{"auth":"dG9rZW4tdjI="}}}"#
    );
    assert_eq!(second_bundle.values[1].expose(), b"token-v2");
    assert_eq!(second_bundle.values[2].expose(), b"certificate-v2");

    let repo = f.repo;
    f.store
        .writer()
        .write(move |tx| {
            secrets::revoke_version(tx, admin, Scope::Repo(repo), "TOKEN", 2, UnixMillis(2_830))
        })
        .unwrap();
    assert!(matches!(
        f.store.writer().write({
            let key = f.key.clone();
            let worker = f.worker;
            let attempt = second.attempt;
            move |tx| secrets::prepare_delivery(tx, &key, worker, attempt, UnixMillis(2_840))
        }),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        secrets::deliver(
            &f.store,
            f.key.clone(),
            f.worker,
            second.attempt,
            None,
            UnixMillis(2_850)
        ),
        Err(Error::NotFound)
    ));
    let refusals: Vec<(Option<String>, String, i64, String, String)> = f
        .store
        .read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT a.step, a.name, a.version, a.result, s.name FROM secret_audit a
                 JOIN secrets s ON s.id=a.secret_id
                 WHERE a.action='use' AND a.result!='ok' AND a.attempt_id=?1",
            )?;
            Ok(stmt
                .query_map([second.attempt.as_bytes()], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .unwrap();
    assert_eq!(
        refusals,
        [(
            Some("test".into()),
            "TOKEN".into(),
            2,
            "missing".into(),
            "TOKEN".into()
        )]
    );
    assert_eq!(last_used(), Some(2_820), "a refused delivery is no use");
    let ok_uses: i64 = f
        .store
        .read(|conn| {
            Ok(conn.query_row(
                "SELECT count(*) FROM secret_audit WHERE action='use' AND result='ok' AND attempt_id=?1",
                [second.attempt.as_bytes()],
                |row| row.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(ok_uses, 3, "a refused preparation leaves no use row");
    for sql in [
        "UPDATE secret_audit SET result='ok'",
        "DELETE FROM secret_audit",
    ] {
        assert!(
            f.store
                .writer()
                .write(move |tx| Ok(tx.execute(sql, [])?))
                .is_err()
        );
    }

    let audit_versions: Vec<(String, i64)> = f
        .store
        .read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT s.name, a.version FROM secret_audit a
                 JOIN secrets s ON s.id=a.secret_id
                 WHERE a.action='use' AND a.result='ok' AND a.attempt_id=?1 ORDER BY s.name",
            )?;
            Ok(stmt
                .query_map([first.attempt.as_bytes()], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .unwrap();
    assert_eq!(
        audit_versions,
        [
            ("CERT".into(), 1),
            ("OCI_AUTH".into(), 1),
            ("TOKEN".into(), 1)
        ]
    );
    let retry_versions: Vec<(String, i64)> = f
        .store
        .read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT s.name, a.version FROM secret_audit a
                 JOIN secrets s ON s.id=a.secret_id
                 WHERE a.action='use' AND a.result='ok' AND a.attempt_id=?1 ORDER BY s.name",
            )?;
            Ok(stmt
                .query_map([second.attempt.as_bytes()], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .unwrap();
    assert_eq!(
        retry_versions,
        [
            ("CERT".into(), 2),
            ("OCI_AUTH".into(), 2),
            ("TOKEN".into(), 2)
        ]
    );
}

fn use_audit(f: &Fixture, attempt: sentinel_core::AttemptId) -> Vec<(String, String)> {
    f.store
        .read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT COALESCE(s.name,a.name), a.result FROM secret_audit a
                 LEFT JOIN secrets s ON s.id=a.secret_id
                 WHERE a.action='use' AND a.attempt_id=?1 ORDER BY a.seq",
            )?;
            Ok(stmt
                .query_map([attempt.as_bytes()], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .unwrap()
}

fn refuse(f: &Fixture, offer: &dispatch::Offer) -> Option<secrets::Refusal> {
    let (worker, attempt) = (f.worker, offer.attempt);
    let delivered = secrets::deliver(
        &f.store,
        f.key.clone(),
        worker,
        attempt,
        None,
        UnixMillis(2_135),
    );
    let refusal = f
        .store
        .writer()
        .write(move |tx| secrets::refuse_delivery(tx, worker, attempt, None))
        .unwrap();
    assert_eq!(delivered.is_err(), refusal.is_some());
    refusal
}

#[test]
fn a_refused_delivery_is_explained_and_audited() {
    let f = fixture();
    let admin = Principal::new(f.root, Permissions::ALL, None, None);
    create_run(&f, UnixMillis(2_000));
    let offer = next_offer(&f, UnixMillis(2_100));
    acknowledge(&f, &offer, UnixMillis(2_120));
    let repo = f.repo;
    f.store
        .writer()
        .write(move |tx| {
            secrets::revoke_version(tx, admin, Scope::Repo(repo), "TOKEN", 1, UnixMillis(2_130))
        })
        .unwrap();
    let refusal = refuse(&f, &offer).expect("a refusal");
    assert_eq!(refusal.detail, "secret TOKEN: revoked");
    assert_eq!(refusal.fence, Fence(offer.fence.0));
    assert_eq!(
        use_audit(&f, offer.attempt),
        [("TOKEN".to_owned(), "missing".to_owned())]
    );

    let f = fixture();
    let admin = Principal::new(f.root, Permissions::ALL, None, None);
    create_run(&f, UnixMillis(2_000));
    let offer = next_offer(&f, UnixMillis(2_100));
    acknowledge(&f, &offer, UnixMillis(2_120));
    let repo = f.repo;
    f.store
        .writer()
        .write(move |tx| secrets::unbind(tx, admin, repo, "build", "", "CERT", UnixMillis(2_130)))
        .unwrap();
    let refusal = refuse(&f, &offer).expect("a refusal");
    assert_eq!(refusal.detail, "secret CERT: not set for this job");
    assert_eq!(
        use_audit(&f, offer.attempt),
        [("CERT".to_owned(), "missing".to_owned())]
    );

    let f = fixture();
    create_run(&f, UnixMillis(2_000));
    let offer = next_offer(&f, UnixMillis(2_100));
    acknowledge(&f, &offer, UnixMillis(2_120));
    assert!(refuse(&f, &offer).is_none());
    let audit = use_audit(&f, offer.attempt);
    assert!(!audit.is_empty());
    assert!(audit.iter().all(|(_, result)| result == "ok"), "{audit:?}");
}

fn guard(f: &Fixture, name: &'static str, guard: Guard) {
    let (root, repo) = (f.root, f.repo);
    f.store
        .writer()
        .write(move |tx| {
            let root = Authority::credential(Principal::new(root, Permissions::ALL, None, None));
            secrets::require_approval(tx, &root, Scope::Repo(repo), name, guard, NOW)
        })
        .unwrap();
}

/// The pipeline of the fixture with an `approval` in it.
fn asking(approval: &str) -> String {
    let line = "    registry_auth: OCI_AUTH\n";
    YAML.replace(line, &format!("{line}    approval: {approval}\n"))
}

fn approve(
    f: &Fixture,
    who: UserId,
    job: JobId,
    now: UnixMillis,
) -> Result<JobState, approvals::Denied> {
    f.store
        .writer()
        .write(move |tx| {
            let asked: i64 = tx.query_row(
                "SELECT asked_ms FROM approvals WHERE job_id = ?1",
                [job.as_bytes()],
                |r| r.get(0),
            )?;
            let who = Principal::new(who, Permissions::ALL, None, None);
            approvals::answer(tx, who, job, UnixMillis(asked), true, None, now)
        })
        .unwrap()
        .map(|(_, state)| state)
}

fn offered(f: &Fixture, now: UnixMillis) -> Option<dispatch::Offer> {
    let (worker, pool) = (f.worker, f.pool);
    f.store
        .writer()
        .write(move |tx| dispatch::place(tx, worker, pool, dispatch::DEFAULT_LEASE_MS, now))
        .unwrap()
}

fn state(f: &Fixture, job: JobId) -> JobState {
    f.store
        .read(|c| Ok(sentinel_store::jobs::get_job(c, f.tenant, job)?.state))
        .unwrap()
}

const PUSH: Option<Authentication> = Some(Authentication::SignedWebhook);

fn second_admin(f: &Fixture) -> UserId {
    let (root, tenant, second) = (f.root, f.tenant, UserId::new());
    f.store
        .writer()
        .write(move |tx| {
            provisioning::insert_human(tx, second, "second", false, NOW)?;
            let root = Principal::new(root, Permissions::ALL, None, None);
            auth::set_membership(tx, root, tenant, second, Role::TenantAdmin)
        })
        .unwrap();
    second
}

/// As intake records a run that somebody started with the file of the commit.
fn started_by(f: &Fixture, run: RunId, who: UserId) {
    f.store
        .writer()
        .write(move |tx| {
            tx.execute_batch("DROP TRIGGER IF EXISTS provenance_immutable")?;
            tx.execute(
                "UPDATE run_provenance SET pipeline_path = '.sentinel.yml', actor_user_id = ?2
                 WHERE run_id = ?1",
                rusqlite::params![run.as_bytes(), who.as_bytes()],
            )?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn a_run_of_a_schedule_opens_no_secret_that_wants_somebody_else_than_its_author() {
    let f = fixture();
    guard(&f, "TOKEN", Guard::NotAuthor);
    let (_, job) = create_run_of(
        &f,
        UnixMillis(2_000),
        Some("schedule"),
        None,
        &asking("{ ask: 'Deploy?', not_author: true }"),
        "refs/heads/main",
    );
    assert_eq!(
        approve(&f, f.root, job, UnixMillis(2_020)),
        Err(approvals::Denied::AuthorUnknown)
    );
    // An answer that was let through some other way opens it no more than that.
    let root = f.root;
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE approvals SET due_ms = NULL, answered_ms = 2030, user_id = ?1",
                [root.as_bytes()],
            )?;
            tx.execute(
                "UPDATE jobs SET approval = 3, state_code = 1, queued_ms = 2030",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let offer = next_offer(&f, UnixMillis(2_100));
    acknowledge(&f, &offer, UnixMillis(2_120));
    let refusal = refuse(&f, &offer).expect("a refusal");
    assert!(
        refusal.detail.contains("no person is known"),
        "{}",
        refusal.detail
    );
}

#[test]
fn whoever_may_answer_sees_the_guarded_secrets_and_the_inputs_of_the_run() {
    let f = fixture();
    guard(&f, "TOKEN", Guard::NotAuthor);
    guard(&f, "OCI_AUTH", Guard::Admins);
    let spec_of = asking("{ ask: 'Deploy?' }");
    let (tenant, repo, run) = (f.tenant, f.repo, RunId::new());
    let mut spec = RunSpec::new(
        PinnedSource::new("https://example.test/acme/app.git", SHA, Some("main")).unwrap(),
        compile_str(&spec_of).unwrap(),
    )
    .unwrap();
    spec.inputs = vec![
        (
            "target".into(),
            sentinel_pipeline::InputValue::Str("eu\u{202e}\nx".into()),
        ),
        ("dry".into(), sentinel_pipeline::InputValue::Bool(false)),
    ];
    f.store
        .writer()
        .write(move |tx| runs::create_run(tx, tenant, repo, run, &spec, UnixMillis(2_000)))
        .unwrap();
    let listed = |who: UserId, run| {
        let who = Principal::new(who, Permissions::ALL, None, None);
        f.store
            .read(|c| approvals::open_to(c, who, run, 50))
            .unwrap()
    };
    let open = listed(f.root, Some(run));
    let stakes = open[0].stakes.as_ref().unwrap();
    assert_eq!(
        stakes.secrets,
        [
            ("OCI_AUTH".to_owned(), Guard::Admins),
            ("TOKEN".to_owned(), Guard::NotAuthor)
        ]
    );
    assert_eq!(
        stakes.inputs,
        [
            ("target".to_owned(), r"eu\u{202e}\nx".to_owned()),
            ("dry".to_owned(), "false".to_owned())
        ]
    );
    assert_eq!(listed(f.root, None)[0].stakes, None);
    assert_eq!(listed(UserId::new(), Some(run)), []);
}

#[test]
fn a_secret_for_approved_jobs_is_withheld_from_a_job_whose_file_asks_for_less() {
    let cases = [
        (Guard::Admins, None, Some("this one has no `approval`")),
        (
            Guard::Admins,
            Some("{ ask: 'Deploy?', by: members, not_author: true }"),
            Some("`by: members`"),
        ),
        (Guard::Admins, Some("{ ask: 'Deploy?' }"), None),
        (
            Guard::NotAuthor,
            Some("{ ask: 'Deploy?' }"),
            Some("lacks `not_author: true`"),
        ),
        (
            Guard::NotAuthor,
            Some("{ ask: 'Deploy?', not_author: true }"),
            None,
        ),
    ];
    // The one for the registry goes the same way, though no step names it.
    for name in ["TOKEN", "OCI_AUTH"] {
        for (rule, approval, why) in cases {
            let label = format!("{name} {rule:?} {approval:?}");
            let f = fixture();
            guard(&f, name, rule);
            let yaml = approval.map_or_else(|| YAML.to_owned(), asking);
            let (run, job) = create_run_of(
                &f,
                UnixMillis(2_000),
                Some("manual"),
                None,
                &yaml,
                "refs/heads/main",
            );
            started_by(&f, run, second_admin(&f));
            if approval.is_some() {
                assert!(offered(&f, UnixMillis(2_010)).is_none(), "{label}");
                let given = approve(&f, f.root, job, UnixMillis(2_020));
                assert_eq!(given, Ok(JobState::Queued), "{label}");
            }
            let offer = next_offer(&f, UnixMillis(2_100));
            acknowledge(&f, &offer, UnixMillis(2_120));
            let refusal = refuse(&f, &offer);
            let audit = use_audit(&f, offer.attempt);
            let Some(why) = why else {
                assert!(refusal.is_none(), "{label}");
                assert!(audit.iter().all(|(_, result)| result == "ok"), "{label}");
                continue;
            };
            let refusal = refusal.expect("a refusal");
            assert!(
                refusal
                    .detail
                    .starts_with(&format!("secret {name}: given only")),
                "{}",
                refusal.detail
            );
            assert!(refusal.detail.contains(why), "{label}: {}", refusal.detail);
            assert_eq!(audit, [(name.to_owned(), "denied".to_owned())], "{label}");
            let (worker, attempt) = (f.worker, offer.attempt);
            let ended = f
                .store
                .writer()
                .write(move |tx| {
                    let now = UnixMillis(2_140);
                    dispatch::refuse(tx, worker, attempt, refusal.fence, refusal.class, b"", now)
                })
                .unwrap();
            assert_eq!(ended, JobState::Terminal(Outcome::Failed), "{label}");
        }
    }
}

#[test]
fn an_approval_opens_a_secret_for_one_job_of_one_run_until_it_is_run_again() {
    let f = fixture();
    guard(&f, "TOKEN", Guard::Admins);
    let yaml = asking("{ ask: 'Deploy?' }");
    let run = |now| {
        create_run_of(
            &f,
            UnixMillis(now),
            Some("push"),
            PUSH,
            &yaml,
            "refs/heads/main",
        )
        .1
    };
    let (job, other) = (run(2_000), run(2_001));
    assert!(offered(&f, UnixMillis(2_010)).is_none());
    approve(&f, f.root, job, UnixMillis(2_020)).unwrap();
    let first = next_offer(&f, UnixMillis(2_100));
    assert_eq!(first.job, job);
    assert_eq!(state(&f, other), JobState::Blocked);
    assert!(offered(&f, UnixMillis(2_110)).is_none());

    // A fault before the first step: the same job goes on with the answer it has.
    acknowledge(&f, &first, UnixMillis(2_120));
    assert!(refuse(&f, &first).is_none());
    let (worker, attempt, fence) = (f.worker, first.attempt, first.fence);
    f.store
        .writer()
        .write(move |tx| {
            for event in [
                Event::PreparationStarted,
                Event::Failed(FailureClass::Preparation),
            ] {
                let now = UnixMillis(2_200);
                dispatch::report(tx, worker, attempt, fence, event, None, now, None)?;
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(state(&f, job), JobState::Queued);
    let again = next_offer(&f, UnixMillis(60_000));
    assert_eq!(again.job, job);
    acknowledge(&f, &again, UnixMillis(60_010));
    assert!(refuse(&f, &again).is_none());
    let (attempt, fence) = (again.attempt, again.fence);
    f.store
        .writer()
        .write(move |tx| {
            for event in [
                Event::PreparationStarted,
                Event::StepsStarted,
                Event::FinalizationStarted,
                Event::Passed,
            ] {
                let now = UnixMillis(60_100);
                dispatch::report(tx, worker, attempt, fence, event, None, now, None)?;
            }
            Ok(())
        })
        .unwrap();

    let (tenant, root) = (f.tenant, f.root);
    f.store
        .writer()
        .write(move |tx| runs::rerun_job(tx, tenant, job, root, UnixMillis(61_000)))
        .unwrap();
    assert_eq!(state(&f, job), JobState::Blocked);
    assert!(offered(&f, UnixMillis(62_000)).is_none());
    approve(&f, f.root, job, UnixMillis(63_000)).unwrap();
    let third = next_offer(&f, UnixMillis(64_000));
    acknowledge(&f, &third, UnixMillis(64_010));
    assert!(refuse(&f, &third).is_none());
}

/// Takes the offered attempt to its end, or to a fault before its first step.
fn run_through(f: &Fixture, offer: &dispatch::Offer, fault: bool, now: UnixMillis) {
    acknowledge(f, offer, now);
    let (worker, attempt, fence) = (f.worker, offer.attempt, offer.fence);
    let events: &[Event] = if fault {
        &[
            Event::PreparationStarted,
            Event::Failed(FailureClass::Preparation),
        ]
    } else {
        &[
            Event::PreparationStarted,
            Event::StepsStarted,
            Event::FinalizationStarted,
            Event::Passed,
        ]
    };
    f.store
        .writer()
        .write(move |tx| {
            for event in events {
                dispatch::report(tx, worker, attempt, fence, *event, None, now, None)?;
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn an_approval_nobody_used_yet_ends_when_a_job_before_it_runs_again() {
    for begun in [false, true] {
        let f = fixture();
        guard(&f, "TOKEN", Guard::Admins);
        let first = format!(
            "jobs:\n  test: {{ image: 'busybox@{DIGEST}', resources: {{ cpu: 1, memory: 128MiB }}, steps: [{{ id: s, run: 'true' }}] }}\n"
        );
        let yaml = asking("{ ask: 'Deploy?' }")
            .replace("jobs:\n", &first)
            .replace(
                "    registry_auth: OCI_AUTH\n",
                "    registry_auth: OCI_AUTH\n    needs: [test]\n",
            );
        let (run, test) = create_run_of(
            &f,
            UnixMillis(2_000),
            Some("push"),
            PUSH,
            &yaml,
            "refs/heads/main",
        );
        let build = f
            .store
            .read(|c| sentinel_store::jobs::for_run(c, f.tenant, run))
            .unwrap()[1]
            .0;
        run_through(
            &f,
            &next_offer(&f, UnixMillis(2_100)),
            false,
            UnixMillis(2_200),
        );
        approve(&f, f.root, build, UnixMillis(2_300)).unwrap();
        if begun {
            let lost = next_offer(&f, UnixMillis(2_400));
            assert_eq!(lost.job, build);
            run_through(&f, &lost, true, UnixMillis(2_500));
        }
        assert_eq!(state(&f, build), JobState::Queued);

        let (tenant, root) = (f.tenant, f.root);
        f.store
            .writer()
            .write(move |tx| runs::rerun_job(tx, tenant, test, root, UnixMillis(3_000)))
            .unwrap();
        let question = || {
            let run = f
                .store
                .read(|c| sentinel_store::status::run(c, f.tenant, run))
                .unwrap();
            run.jobs[1].approval.clone().unwrap()
        };
        if begun {
            assert_eq!(state(&f, build), JobState::Queued);
            assert_eq!(question().standing, approvals::Standing::Approved);
            continue;
        }
        assert_eq!(state(&f, build), JobState::Blocked);
        assert_eq!(question().standing, approvals::Standing::Unasked);
        assert_eq!(question().answered_by, None);
        let again = next_offer(&f, UnixMillis(3_100));
        assert_eq!(again.job, test);
        assert!(offered(&f, UnixMillis(3_110)).is_none());
        run_through(&f, &again, false, UnixMillis(3_200));
        assert_eq!(question().standing, approvals::Standing::Waiting);
        assert!(offered(&f, UnixMillis(3_300)).is_none());
        approve(&f, f.root, build, UnixMillis(3_400)).unwrap();
        let offer = next_offer(&f, UnixMillis(3_500));
        assert_eq!(offer.job, build);
        acknowledge(&f, &offer, UnixMillis(3_510));
        assert!(refuse(&f, &offer).is_none());
    }
}

#[test]
fn an_approval_ends_with_the_offer_that_lapsed_after_a_job_before_it_ran_again() {
    // How far the job before it had come when the offer lapsed, and whether the worker took the offer after all.
    for (ended, taken) in [(false, false), (true, false), (false, true)] {
        let label = format!("ended {ended}, taken {taken}");
        let f = fixture();
        let first = format!(
            "jobs:\n  test: {{ image: 'busybox@{DIGEST}', resources: {{ cpu: 1, memory: 128MiB }}, steps: [{{ id: s, run: 'true' }}] }}\n"
        );
        let yaml = asking("{ ask: 'Deploy?' }")
            .replace("jobs:\n", &first)
            .replace(
                "    registry_auth: OCI_AUTH\n",
                "    registry_auth: OCI_AUTH\n    needs: [test]\n",
            );
        let (run, test) = create_run_of(
            &f,
            UnixMillis(2_000),
            Some("push"),
            PUSH,
            &yaml,
            "refs/heads/main",
        );
        let build = f
            .store
            .read(|c| sentinel_store::jobs::for_run(c, f.tenant, run))
            .unwrap()[1]
            .0;
        let standing = || {
            let run = f
                .store
                .read(|c| sentinel_store::status::run(c, f.tenant, run))
                .unwrap();
            run.jobs[1].approval.as_ref().unwrap().standing
        };
        let first = next_offer(&f, UnixMillis(2_100));
        run_through(&f, &first, false, UnixMillis(2_200));
        approve(&f, f.root, build, UnixMillis(2_300)).unwrap();
        let out = next_offer(&f, UnixMillis(2_400));
        assert_eq!(out.job, build);
        if ended {
            acknowledge(&f, &out, UnixMillis(2_500));
        }

        let (tenant, root) = (f.tenant, f.root);
        f.store
            .writer()
            .write(move |tx| runs::rerun_job(tx, tenant, test, root, UnixMillis(3_000)))
            .unwrap();
        assert_eq!(state(&f, build), JobState::Leased, "{label}");
        let again = next_offer(&f, UnixMillis(3_100));
        assert_eq!(again.job, test);
        if taken {
            // The attempt began, so the answer stays, also when a fault puts the job back and the next offer lapses.
            run_through(&f, &out, true, UnixMillis(3_200));
            assert_eq!(state(&f, build), JobState::Queued);
            let next = next_offer(&f, UnixMillis(60_000));
            assert_eq!(next.job, build);
            f.store
                .writer()
                .write(move |tx| dispatch::lapse(tx, next.attempt, UnixMillis(60_100)))
                .unwrap();
            assert_eq!(state(&f, build), JobState::Queued);
            assert_eq!(standing(), approvals::Standing::Approved);
            continue;
        }
        if ended {
            run_through(&f, &again, false, UnixMillis(3_200));
            assert_eq!(state(&f, build), JobState::Leased);
        }
        // A worker that declines gives the offer back as its lapsing does.
        let worker = f.worker;
        f.store
            .writer()
            .write(move |tx| {
                if ended {
                    dispatch::decline(tx, worker, out.attempt, out.fence, UnixMillis(3_300))
                        .map(drop)
                } else {
                    dispatch::lapse(tx, out.attempt, UnixMillis(3_300))
                }
            })
            .unwrap();
        assert_eq!(state(&f, build), JobState::Blocked, "{label}");
        if !ended {
            assert_eq!(standing(), approvals::Standing::Unasked);
            run_through(&f, &again, false, UnixMillis(3_400));
        }
        assert_eq!(standing(), approvals::Standing::Waiting, "{label}");
        assert!(offered(&f, UnixMillis(3_500)).is_none());

        // The new answer is as good as any: an offer that lapses takes nothing from it.
        approve(&f, f.root, build, UnixMillis(3_600)).unwrap();
        let next = next_offer(&f, UnixMillis(3_700));
        assert_eq!(next.job, build);
        f.store
            .writer()
            .write(move |tx| dispatch::lapse(tx, next.attempt, UnixMillis(3_800)))
            .unwrap();
        assert_eq!(state(&f, build), JobState::Queued, "{label}");
        assert_eq!(standing(), approvals::Standing::Approved);
    }
}

#[test]
fn each_job_of_a_matrix_needs_an_answer_of_its_own_for_a_guarded_secret() {
    let f = fixture();
    guard(&f, "TOKEN", Guard::Admins);
    let yaml = asking("{ ask: 'Deploy to ${{ matrix.to }}?' }").replace(
        "    resources:",
        "    matrix: { to: [eu, us] }\n    resources:",
    );
    let (run, _) = create_run_of(
        &f,
        UnixMillis(2_000),
        Some("push"),
        PUSH,
        &yaml,
        "refs/heads/main",
    );
    let jobs = f
        .store
        .read(|c| sentinel_store::jobs::for_run(c, f.tenant, run))
        .unwrap();
    assert_eq!(jobs.len(), 2);
    let (eu, us) = (jobs[0].0, jobs[1].0);
    approve(&f, f.root, eu, UnixMillis(2_020)).unwrap();
    let offer = next_offer(&f, UnixMillis(2_100));
    assert_eq!(offer.job, eu);
    acknowledge(&f, &offer, UnixMillis(2_120));
    assert!(refuse(&f, &offer).is_none());
    assert_eq!(state(&f, us), JobState::Blocked);
    assert!(offered(&f, UnixMillis(2_200)).is_none());
}

#[test]
fn whoever_starts_a_run_by_hand_cannot_open_a_secret_that_wants_another_person() {
    let f = fixture();
    guard(&f, "TOKEN", Guard::NotAuthor);
    let (run, job) = create_run_of(
        &f,
        UnixMillis(2_000),
        Some("manual"),
        None,
        &asking("{ ask: 'Deploy?', not_author: true }"),
        "refs/heads/main",
    );
    let second = second_admin(&f);
    started_by(&f, run, f.root);
    assert_eq!(
        approve(&f, f.root, job, UnixMillis(2_020)),
        Err(approvals::Denied::Author)
    );
    assert!(offered(&f, UnixMillis(2_030)).is_none());
    approve(&f, second, job, UnixMillis(2_040)).unwrap();
    let offer = next_offer(&f, UnixMillis(2_100));
    acknowledge(&f, &offer, UnixMillis(2_120));
    assert!(refuse(&f, &offer).is_none());
}

#[test]
fn only_a_run_of_the_repositorys_own_pipeline_receives_secrets() {
    // (provenance trigger, authentication of the delivery it names, expected to receive)
    let cases = [
        (Some("push"), Some(Authentication::SignedWebhook), true),
        (Some("push"), Some(Authentication::HookToken), true),
        // The controller read these from the Git server itself.
        (Some("push"), Some(Authentication::Observed), true),
        (Some("schedule"), None, true),
        // The pipeline came from whoever started the run.
        (Some("manual"), None, false),
        (None, None, false),
    ];
    for (trigger, authentication, receives) in cases {
        let f = fixture();
        create_run_as(&f, UnixMillis(2_000), trigger, authentication);
        let offer = next_offer(&f, UnixMillis(2_100));
        acknowledge(&f, &offer, UnixMillis(2_120));
        let (worker, attempt) = (f.worker, offer.attempt);
        let refusal = f
            .store
            .writer()
            .write(move |tx| secrets::refuse_delivery(tx, worker, attempt, None))
            .unwrap();
        let delivered = secrets::deliver(
            &f.store,
            f.key.clone(),
            worker,
            attempt,
            None,
            UnixMillis(2_135),
        );
        let label = format!("{trigger:?} {authentication:?}");
        if receives {
            assert!(delivered.is_ok(), "{label}: {:?}", delivered.as_ref().err());
            assert!(refusal.is_none(), "{label}");
            continue;
        }
        assert!(
            matches!(delivered, Err(Error::Forbidden)),
            "{label}: delivered to a pipeline of the caller's"
        );
        assert_eq!(
            refusal.expect("an explanation").detail,
            "secret OCI_AUTH: withheld from a run whose pipeline was sent along with it; start the run without one, \
             and it takes the file of the commit",
            "{label}"
        );
        assert_eq!(
            use_audit(&f, attempt),
            [("OCI_AUTH".to_owned(), "denied".to_owned())],
            "{label}"
        );
    }
}

#[test]
fn a_delivery_authentication_never_changes_after_it_is_recorded() {
    let f = fixture();
    create_run(&f, UnixMillis(2_000));
    let promoted = f
        .store
        .writer()
        .write(|tx| Ok(tx.execute("UPDATE webhook_deliveries SET authentication = 0", [])?));
    assert!(promoted.is_err(), "authentication moved: {promoted:?}");
    let forged = f
        .store
        .writer()
        .write(|tx| Ok(tx.execute("UPDATE webhook_deliveries SET authentication = 3", [])?));
    assert!(
        forged.is_err(),
        "an unknown authentication level was stored"
    );
}

/// The evidence bundle's second pass reads what an attempt was delivered, never what is
/// current: a rotation or a revocation since cannot change the values a stored log may still hold.
#[test]
fn an_attempt_keeps_the_values_it_was_delivered_across_a_rotation_and_a_revocation() {
    let f = fixture();
    let (_, job) = create_run(&f, UnixMillis(2_000));
    let first = next_offer(&f, UnixMillis(2_100));
    assert_eq!(first.job, job);
    acknowledge(&f, &first, UnixMillis(2_120));
    let (_, delivered) = delivery(&f, &first, UnixMillis(2_130));
    finish(&f, &first);

    let admin = Principal::new(f.root, Permissions::ALL, None, None);
    let (tenant, repo) = (f.tenant, f.repo);
    f.store
        .writer()
        .write({
            let key = f.key.clone();
            move |tx| {
                secrets::put(
                    tx,
                    admin,
                    secrets::Update {
                        scope: Scope::Repo(repo),
                        name: "TOKEN",
                        expected: 1,
                        value: b"token-v2",
                    },
                    &key,
                    UnixMillis(2_600),
                )?;
                secrets::revoke_version(
                    tx,
                    admin,
                    Scope::Repo(repo),
                    "CERT",
                    1,
                    UnixMillis(2_610),
                )?;
                runs::rerun_job(
                    tx,
                    tenant,
                    job,
                    sentinel_core::UserId::new(),
                    UnixMillis(2_700),
                )?;
                Ok(())
            }
        })
        .unwrap();

    let values = f
        .store
        .read(|c| secrets::attempt_values(c, &f.key, first.attempt))
        .unwrap();
    // The rotated value is still this attempt's; the revoked one no longer exists to be read.
    assert_eq!(values.len(), delivered.values.len() - 1);
    let mut found: Vec<Vec<u8>> = values.iter().map(<[u8]>::to_vec).collect();
    found.sort_unstable();
    let mut expected: Vec<Vec<u8>> = delivered
        .values
        .iter()
        .map(|value| value.expose().to_vec())
        .filter(|value| value != b"certificate-v1")
        .collect();
    expected.sort_unstable();
    assert_eq!(found, expected);

    // An attempt that was never delivered a secret has nothing to scan for.
    let none = f
        .store
        .read(|c| secrets::attempt_values(c, &f.key, sentinel_core::AttemptId::new()))
        .unwrap();
    assert!(none.is_empty());
}

const PUBLISHES: &str = "schema: 1\non: [push]\njobs:\n  build:\n    image: busybox@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    resources: { cpu: 1, memory: 128MiB }\n    permissions: { contents: ACCESS }\n    steps: [{ id: s, run: 'true' }]\n";
const GITHUB_TOKEN: &[u8] = b"ghs_0123456789abcdefghij";

fn issued(expires_ms: i64) -> job_tokens::Issued {
    job_tokens::Issued {
        app: sentinel_store::github_app::stand_in_id(),
        secret: sentinel_protocol::secrets::SecretBytes::copy_from(GITHUB_TOKEN),
        expires_ms,
    }
}

/// Why the run's job gets no token, or `None` when it gets one.
fn withheld(
    f: &Fixture,
    trigger: &'static str,
    delivery: Option<Authentication>,
    access: &str,
    reference: &'static str,
) -> Option<String> {
    let yaml = PUBLISHES.replace("ACCESS", access);
    let (run, _) = create_run_of(
        f,
        UnixMillis(2_000),
        Some(trigger),
        delivery,
        &yaml,
        reference,
    );
    let permissions = compile_str(&yaml).unwrap().jobs[0].spec.permissions.clone();
    f.store
        .read(|conn| job_tokens::withheld(conn, run, f.repo, &permissions))
        .unwrap()
}

#[test]
fn a_token_follows_the_rule_for_secrets_and_writes_only_on_the_refs_an_administrator_allows() {
    let f = fixture();
    let (signed, hook, polled) = (
        Some(Authentication::SignedWebhook),
        Some(Authentication::HookToken),
        Some(Authentication::Observed),
    );
    let repo = f.repo;
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE repos SET default_branch = 'main' WHERE id = ?1",
                [repo.as_bytes()],
            )?;
            Ok(())
        })
        .unwrap();
    let (main, topic, tag) = ("refs/heads/main", "refs/heads/topic", "refs/tags/v1");
    for reference in [main, topic, tag] {
        assert_eq!(withheld(&f, "push", signed, "read", reference), None);
        assert_eq!(withheld(&f, "push", hook, "read", reference), None);
        // The controller read these from the Git server itself.
        for (trigger, delivery) in [("push", polled), ("schedule", None)] {
            assert_eq!(withheld(&f, trigger, delivery, "read", reference), None);
            assert_eq!(
                withheld(&f, trigger, delivery, "write", reference).is_some(),
                reference == topic,
                "{trigger} {reference}"
            );
        }
        // Here the pipeline came from whoever started the run.
        for access in ["read", "write"] {
            let told = withheld(&f, "manual", None, access, reference).unwrap();
            assert!(told.contains("start the run without one"), "{told}");
        }
        // Whoever holds the hook secret can name any ref with it.
        assert!(withheld(&f, "push", hook, "write", reference).is_some());
    }
    assert_eq!(withheld(&f, "push", signed, "write", main), None);
    assert_eq!(withheld(&f, "tag", signed, "write", tag), None);
    let told = withheld(&f, "push", signed, "write", topic).unwrap();
    assert_eq!(
        told,
        "permissions: contents: write is not given to a run of refs/heads/topic; \
         the repository allows it for refs/heads/main, refs/tags/*"
    );
    // The base branch of a pull request is not where its code is.
    let told = withheld(&f, "pull_request", signed, "write", main).unwrap();
    assert!(told.contains("refs/pull/7/merge"), "{told}");

    let admin = Authority::credential(Principal::new(f.root, Permissions::ALL, None, None));
    let choose = |refs: Option<Vec<String>>| {
        f.store.writer().write(move |tx| {
            job_tokens::set_write_refs(tx, admin, repo, refs.as_deref(), UnixMillis(2_100))
        })
    };
    choose(Some(vec!["refs/pull/*".into(), "refs/heads/rel/*".into()])).unwrap();
    assert_eq!(withheld(&f, "pull_request", signed, "write", main), None);
    assert_eq!(
        withheld(&f, "push", signed, "write", "refs/heads/rel/2"),
        None
    );
    assert!(withheld(&f, "push", signed, "write", main).is_some());
    choose(Some(Vec::new())).unwrap();
    assert!(withheld(&f, "push", signed, "write", main).is_some());
    choose(None).unwrap();
    assert_eq!(withheld(&f, "push", signed, "write", main), None);
    for bad in ["main", "refs/heads/*x", "refs/pull/7/merge"] {
        assert!(choose(Some(vec![bad.into()])).is_err(), "{bad}");
    }
}

#[test]
fn a_run_started_by_hand_writes_only_for_somebody_who_may_publish() {
    let f = fixture();
    let (tenant, repo) = (f.tenant, f.repo);
    let admin = Principal::new(f.root, Permissions::ALL, None, None);
    let (person, service) = (UserId::new(), UserId::new());
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE repos SET default_branch = 'main' WHERE id = ?1",
                [repo.as_bytes()],
            )?;
            provisioning::insert_human(tx, person, "Ada", false, NOW)?;
            auth::set_membership(tx, admin, tenant, person, Role::Operator)?;
            auth::create_service_account(
                tx,
                auth::Authority::Credential {
                    principal: admin,
                    stepped_up: true,
                },
                tenant,
                service,
                "nightly",
                Role::Operator,
                None,
                NOW,
            )
        })
        .unwrap();
    let grant = |user, permissions| {
        f.store
            .writer()
            .write(move |tx| auth::set_repo_grant(tx, admin, repo, user, permissions))
            .unwrap();
    };
    let started = |user: Option<UserId>, access: &str, reference: &'static str| {
        let yaml = PUBLISHES.replace("ACCESS", access);
        let (run, _) = create_run_of(&f, UnixMillis(2_000), None, None, &yaml, reference);
        f.store
            .writer()
            .write(move |tx| {
                provenance::insert_with_actor(
                    tx,
                    &Provenance {
                        tenant,
                        repo,
                        trigger: "manual".into(),
                        provider: None,
                        delivery: None,
                        ref_name: Some(reference.into()),
                        old_sha: None,
                        new_sha: Some(SHA.into()),
                        head_sha: None,
                        base_sha: None,
                        merge_sha: None,
                        pipeline_sha: SHA.into(),
                        pipeline_path: Some(".sentinel.yml".into()),
                        pipeline_digest: [0; 16],
                        pr_number: None,
                        group_ref: None,
                    },
                    run,
                    NOW,
                    user,
                )
            })
            .unwrap();
        let permissions = compile_str(&yaml).unwrap().jobs[0].spec.permissions.clone();
        f.store
            .read(|conn| job_tokens::withheld(conn, run, repo, &permissions))
            .unwrap()
    };
    let main = "refs/heads/main";
    let runs = Permissions::READ.union(Permissions::RUN);
    for user in [person, service] {
        grant(user, runs);
        assert_eq!(started(Some(user), "read", main), None);
        let told = started(Some(user), "write", main).unwrap();
        assert!(told.contains("`publish`"), "{told}");
        // Without the right to start runs it is worth nothing.
        grant(user, Permissions::READ.union(Permissions::PUBLISH));
        assert!(started(Some(user), "write", main).is_some());
        grant(user, runs.union(Permissions::PUBLISH));
        assert_eq!(started(Some(user), "write", main), None);
        assert!(started(Some(user), "write", "refs/heads/topic").is_some());
    }
    f.store
        .writer()
        .write(move |tx| auth::set_membership(tx, admin, tenant, person, Role::Reader))
        .unwrap();
    assert!(started(Some(person), "write", main).is_some());
    assert_eq!(started(Some(f.root), "write", main), None);
    assert!(started(None, "write", main).is_some());
}

#[test]
fn a_token_is_sealed_while_its_job_runs_and_due_when_it_has_ended() {
    let f = fixture();
    let yaml = PUBLISHES.replace("ACCESS", "read");
    create_run_of(
        &f,
        UnixMillis(2_000),
        Some("push"),
        Some(Authentication::SignedWebhook),
        &yaml,
        "refs/heads/main",
    );
    let offer = next_offer(&f, UnixMillis(2_100));
    acknowledge(&f, &offer, UnixMillis(2_120));
    let deliver = |token| {
        secrets::deliver(
            &f.store,
            f.key.clone(),
            f.worker,
            offer.attempt,
            token,
            UnixMillis(2_130),
        )
    };
    // A job that declares one never starts without it.
    assert!(matches!(deliver(None), Err(Error::Forbidden)));
    let prepared = deliver(Some(issued(50_000))).unwrap();
    let bundle =
        sentinel_protocol::secrets::DeliveryBundle::decode(prepared.encoded.as_slice()).unwrap();
    assert_eq!(bundle.targets.len(), 1);
    assert_eq!(
        bundle.targets[0].target,
        sentinel_protocol::secrets::TargetKind::Token
    );
    assert_eq!(bundle.values[0].expose(), GITHUB_TOKEN);

    let sealed: Vec<u8> = f
        .store
        .read(|conn| Ok(conn.query_row("SELECT sealed FROM job_tokens", [], |r| r.get(0))?))
        .unwrap();
    assert!(!sealed.windows(8).any(|part| part == &GITHUB_TOKEN[..8]));

    // The key it is sealed with can be retired while the job runs.
    let path = f.dir.path().join("master.key");
    let backup = f.dir.path().join("before.key");
    Key::rotate(
        &path,
        sentinel_auth::sealed::KeyBackup::create(&backup).unwrap(),
    )
    .unwrap();
    let key = Arc::new(Key::load(&path).unwrap());
    let stale = || {
        f.store
            .read(|conn| sentinel_store::reseal::stale(conn, &key))
            .unwrap()
    };
    let before = stale();
    let moved = sentinel_store::reseal::reseal_all(&f.store, Arc::clone(&key)).unwrap();
    assert_eq!((moved.resealed, stale()), (before, 0));
    let resealed: Vec<u8> = f
        .store
        .read(|conn| Ok(conn.query_row("SELECT sealed FROM job_tokens", [], |r| r.get(0))?))
        .unwrap();
    assert_ne!(sealed, resealed);

    let due = |now| {
        f.store
            .read(|conn| job_tokens::due(conn, &key, UnixMillis(now), 8))
            .unwrap()
    };
    let next = || f.store.read(job_tokens::next_due_ms).unwrap();
    assert!(due(2_140).is_empty());
    assert_eq!(next(), Some(50_000));
    finish(&f, &offer);
    let ended = due(2_600);
    let (app, secret) = ended[0].token.as_ref().unwrap();
    assert_eq!(*app, sentinel_store::github_app::stand_in_id());
    assert_eq!(secret.as_slice(), GITHUB_TOKEN);

    // One GitHub did not answer for waits; one that has expired needs nobody any more.
    let seq = ended[0].seq;
    f.store
        .writer()
        .write(move |tx| job_tokens::postpone(tx, seq, UnixMillis(2_600)))
        .unwrap();
    assert!(due(2_700).is_empty());
    assert_eq!(due(next().unwrap()).len(), 1);
    assert!(due(50_000)[0].token.is_none());
    f.store
        .writer()
        .write(move |tx| job_tokens::ended(tx, seq))
        .unwrap();
    assert!(due(60_000).is_empty());
    assert_eq!(next(), None);
}

#[test]
fn a_token_is_not_recorded_for_a_run_that_may_not_have_it() {
    let f = fixture();
    create_run_of(
        &f,
        UnixMillis(2_000),
        Some("push"),
        Some(Authentication::SignedWebhook),
        &PUBLISHES.replace("ACCESS", "write"),
        "refs/heads/topic",
    );
    let offer = next_offer(&f, UnixMillis(2_100));
    acknowledge(&f, &offer, UnixMillis(2_120));
    let (worker, attempt) = (f.worker, offer.attempt);
    let refused = secrets::deliver(
        &f.store,
        f.key.clone(),
        worker,
        attempt,
        Some(issued(50_000)),
        UnixMillis(2_130),
    );
    assert!(matches!(refused, Err(Error::Forbidden)));
    let refusal = f
        .store
        .writer()
        .write(move |tx| secrets::refuse_delivery(tx, worker, attempt, None))
        .unwrap()
        .unwrap();
    assert!(refusal.detail.contains("refs/heads/topic"));
    assert_eq!(f.store.read(job_tokens::next_due_ms).unwrap(), None);
}
