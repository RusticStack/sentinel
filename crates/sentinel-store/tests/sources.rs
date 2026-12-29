use rusqlite::Connection;
use sentinel_auth::sealed::Key;
use sentinel_core::{
    RepoId, TenantId, UnixMillis, UserId,
    auth::{Namespace, Permissions, Principal},
};
use sentinel_protocol::source::{Binding, Credential};
use sentinel_store::{
    Error,
    auth::{self, NamespaceKind, provisioning},
    registration::{self, Authority},
    sources::{self, Update},
    sources_forge,
};

const NOW: UnixMillis = UnixMillis(1000);
struct Fixture {
    conn: Connection,
    key: Key,
    _dir: tempfile::TempDir,
    alice: Principal,
    bob: Principal,
    tenant: TenantId,
    other: TenantId,
    repo: RepoId,
    other_repo: RepoId,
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
    let bob = Principal::new(UserId::new(), Permissions::ALL, None, None);
    let (tenant, other, repo, other_repo) = (
        TenantId::new(),
        TenantId::new(),
        RepoId::new(),
        RepoId::new(),
    );
    let tx = conn.transaction().unwrap();
    for (p, name) in [(alice, "alice"), (bob, "bob")] {
        provisioning::insert_human(&tx, p.user, name, true, NOW).unwrap();
    }
    for (t, r, p, name) in [
        (tenant, repo, alice, "alice"),
        (other, other_repo, bob, "bob"),
    ] {
        auth::create_namespace(
            &tx,
            p,
            t,
            Namespace::parse(name).unwrap(),
            NamespaceKind::Personal(p.user),
            NOW,
        )
        .unwrap();
        auth::create_repo(&tx, p, t, r, "project", NOW).unwrap();
    }
    tx.commit().unwrap();
    Fixture {
        conn,
        key,
        _dir: dir,
        alice,
        bob,
        tenant,
        other,
        repo,
        other_repo,
    }
}
fn binding() -> Binding {
    Binding {
        remote: "https://git.example:8443/team/repo.git".into(),
        allowed_refs: vec!["refs/heads/main".into(), "refs/tags/v*".into()],
        pipeline_path: ".sentinel.yml".into(),
        trust: String::new(),
    }
}
fn credential() -> Credential {
    Credential::Https {
        username: "deploy".into(),
        secret: "private-deploy-token".into(),
    }
}
fn with(
    f: &mut Fixture,
    authority: Authority,
    actor: Option<UserId>,
    repo: RepoId,
    expected: u64,
) -> sentinel_store::Result<u64> {
    let tx = f.conn.transaction()?;
    let v = sources::bind(
        &tx,
        authority,
        actor,
        Update {
            repo,
            expected,
            binding: &binding(),
            credential: &credential(),
            forge: None,
        },
        &["https://git.example:8443".into()],
        &f.key,
        NOW,
    )?;
    tx.commit()?;
    Ok(v)
}
fn bind(f: &mut Fixture, expected: u64) -> sentinel_store::Result<u64> {
    with(f, Authority::credential(f.alice), None, f.repo, expected)
}

#[test]
fn generic_binding_needs_no_forge_and_credentials_are_tenant_sealed() {
    let mut f = fixture();
    assert_eq!(bind(&mut f, 0).unwrap(), 1);
    let installations: i64 = f
        .conn
        .query_row("SELECT count(*) FROM installations", [], |r| r.get(0))
        .unwrap();
    assert_eq!(installations, 0);
    let sealed: Vec<u8> = f
        .conn
        .query_row("SELECT credential FROM source_bindings", [], |r| r.get(0))
        .unwrap();
    assert!(!sealed.windows(7).any(|b| b == b"private"));
    let access = sources::issue(&f.conn, f.tenant, f.repo, &f.key, NOW).unwrap();
    assert_eq!(access.credential, credential());
    assert!(!format!("{access:?}").contains("private-deploy-token"));
    assert!(sources::issue(&f.conn, f.other, f.repo, &f.key, NOW).is_err());
    assert!(matches!(
        sources::metadata(&f.conn, f.bob, f.repo),
        Err(Error::NotFound)
    ));
    let tx = f.conn.transaction().unwrap();
    assert!(
        sources::bind(
            &tx,
            Authority::credential(f.bob),
            None,
            Update {
                repo: f.repo,
                expected: 1,
                binding: &binding(),
                credential: &credential(),
                forge: None
            },
            &["https://git.example:8443".into()],
            &f.key,
            NOW
        )
        .is_err()
    );
    tx.rollback().unwrap();
    let (actor_id, repo) = (f.alice.user, f.repo);
    assert_eq!(
        with(&mut f, Authority::HostLocal, Some(actor_id), repo, 1).unwrap(),
        2
    );
    let (actor, action): (Option<[u8; 16]>, String) = f
        .conn
        .query_row(
            "SELECT actor, action FROM source_audit ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(actor, Some(*f.alice.user.as_bytes()));
    assert_eq!(action, "bind");
    let (bob, other_repo) = (f.bob, f.other_repo);
    with(&mut f, Authority::credential(bob), None, other_repo, 0).unwrap();
    f.conn
        .execute(
            "UPDATE source_bindings SET credential=?1 WHERE repo_id=?2",
            rusqlite::params![sealed, f.other_repo.as_bytes()],
        )
        .unwrap();
    assert!(sources::issue(&f.conn, f.other, f.other_repo, &f.key, NOW).is_err());
}

#[test]
fn rotation_revocation_ref_policy_and_stale_updates() {
    let mut f = fixture();
    bind(&mut f, 0).unwrap();
    assert_eq!(bind(&mut f, 1).unwrap(), 2);
    assert!(matches!(bind(&mut f, 1), Err(Error::Conflict)));
    let source = |remote: &str, r: &str| {
        sentinel_pipeline::PinnedSource::new(remote, &"a".repeat(40), Some(r)).unwrap()
    };
    assert!(
        sources::validate_source(
            &f.conn,
            f.repo,
            &source(&binding().remote, "refs/heads/main")
        )
        .is_ok()
    );
    assert!(
        sources::validate_source(&f.conn, f.repo, &source(&binding().remote, "refs/tags/v1"))
            .is_ok()
    );
    assert!(
        sources::validate_source(
            &f.conn,
            f.repo,
            &source(&binding().remote, "refs/heads/other")
        )
        .is_err()
    );
    assert!(
        sources::validate_source(
            &f.conn,
            f.repo,
            &source("https://evil.example/r.git", "refs/heads/main")
        )
        .is_err()
    );
    let tx = f.conn.transaction().unwrap();
    sources::revoke(&tx, Authority::credential(f.alice), None, f.repo, 2, NOW).unwrap();
    tx.commit().unwrap();
    assert!(sources::issue(&f.conn, f.tenant, f.repo, &f.key, NOW).is_err());
    assert!(sources::metadata(&f.conn, f.alice, f.repo).unwrap().revoked);
    assert_eq!(bind(&mut f, 3).unwrap(), 4);
    f.conn
        .execute(
            "UPDATE tenants SET active=0 WHERE id=?1",
            [f.tenant.as_bytes()],
        )
        .unwrap();
    assert!(sources::issue(&f.conn, f.tenant, f.repo, &f.key, NOW).is_err());
    assert!(matches!(
        sources::metadata_trusted(&f.conn, f.repo),
        Err(Error::NotFound)
    ));
}

#[test]
fn destination_policy_and_credential_transport_cannot_be_bypassed() {
    let mut f = fixture();
    let tx = f.conn.transaction().unwrap();
    assert!(
        sources::bind(
            &tx,
            Authority::credential(f.alice),
            None,
            Update {
                repo: f.repo,
                expected: 0,
                binding: &binding(),
                credential: &credential(),
                forge: None
            },
            &["https://other.example".into()],
            &f.key,
            NOW
        )
        .is_err()
    );
    assert!(
        sources::bind(
            &tx,
            Authority::credential(f.alice),
            None,
            Update {
                repo: f.repo,
                expected: 0,
                binding: &binding(),
                credential: &Credential::Ssh {
                    private_key: "key".into()
                },
                forge: None
            },
            &["https://git.example:8443".into()],
            &f.key,
            NOW
        )
        .is_err()
    );
    tx.rollback().unwrap();
}

#[test]
fn a_manual_remote_cannot_name_an_internal_destination() {
    // The worker fetches manual remotes from inside the deployment network, so a client may name only
    // a public DNS name: no IP literal in any notation, bare hostname or private-use suffix.
    for allowed in [
        "https://git.example.com/team/repo.git",
        "https://git.example.com:8443/team/repo.git",
    ] {
        assert!(sources::manual_remote_allowed(allowed), "{allowed}");
    }
    for refused in [
        "https://169.254.169.254/latest/meta-data",
        "https://127.0.0.1:8443/repo.git",
        "https://2130706433/repo.git",
        "https://0x7f.0.0.1/repo.git",
        "https://metadata/computeMetadata/v1",
        "https://localhost/repo.git",
        "https://printer.local/repo.git",
        "https://svc.cluster.internal/repo.git",
        "http://git.example.com/repo.git",
        "ssh://git@git.example.com/repo.git",
        "/srv/other-repo",
    ] {
        assert!(!sources::manual_remote_allowed(refused), "{refused}");
    }
}

#[test]
fn installation_lifecycle_requires_binding_and_fresh_permissions() {
    let mut f = fixture();
    let snapshot = |expected, personal, suspended| sources_forge::Snapshot {
        app: sentinel_store::github_app::stand_in_id(),
        external_id: 42,
        account_id: 73,
        login: "account",
        personal,
        suspended,
        permissions_valid: true,
        runner: sentinel_core::RunnerPermissions::ALL,
        write: sentinel_core::WritePermissions::ALL,
        expected,
    };
    let tx = f.conn.transaction().unwrap();
    sentinel_store::github_app::stand_in(&tx).unwrap();
    let id = sources_forge::refresh(&tx, snapshot(0, true, false), NOW).unwrap();
    let mut b = binding();
    b.remote = "https://github.com/account/repo.git".into();
    let update = |expected| Update {
        repo: f.repo,
        expected,
        binding: &b,
        credential: &Credential::Public,
        forge: Some((id, 91)),
    };
    assert!(
        sources::bind(
            &tx,
            Authority::credential(f.alice),
            None,
            update(0),
            &["https://github.com".into()],
            &f.key,
            NOW
        )
        .is_err()
    );
    registration::bind_installation(&tx, f.alice, id, f.tenant, NOW).unwrap();
    sources::bind(
        &tx,
        Authority::credential(f.alice),
        None,
        update(0),
        &["https://github.com".into()],
        &f.key,
        NOW,
    )
    .unwrap();
    tx.commit().unwrap();
    assert_eq!(
        sources_forge::grant(&f.conn, f.tenant, f.repo)
            .unwrap()
            .account,
        73
    );
    assert!(sources_forge::grant(&f.conn, f.other, f.repo).is_err());
    let tx = f.conn.transaction().unwrap();
    sentinel_store::github_app::stand_in(&tx).unwrap();
    sources_forge::refresh(&tx, snapshot(1, true, true), NOW).unwrap();
    tx.commit().unwrap();
    assert!(sources_forge::grant(&f.conn, f.tenant, f.repo).is_err());
    let tx = f.conn.transaction().unwrap();
    sentinel_store::github_app::stand_in(&tx).unwrap();
    assert!(matches!(
        sources_forge::refresh(&tx, snapshot(1, true, false), NOW),
        Err(Error::Conflict)
    ));
    tx.rollback().unwrap();
    let tx = f.conn.transaction().unwrap();
    sentinel_store::github_app::stand_in(&tx).unwrap();
    sources_forge::refresh(&tx, snapshot(2, false, false), NOW).unwrap();
    sources_forge::remove(&tx, id).unwrap();
    tx.commit().unwrap();
    assert!(sources_forge::grant(&f.conn, f.tenant, f.repo).is_err());
}

#[test]
fn a_transfer_never_reauthorizes_the_old_accounts_bindings() {
    let mut f = fixture();
    let snapshot = |account_id, expected| sources_forge::Snapshot {
        app: sentinel_store::github_app::stand_in_id(),
        external_id: 7,
        account_id,
        login: "account",
        personal: false,
        suspended: false,
        permissions_valid: true,
        runner: sentinel_core::RunnerPermissions::ALL,
        write: sentinel_core::WritePermissions::ALL,
        expected,
    };
    let tx = f.conn.transaction().unwrap();
    sentinel_store::github_app::stand_in(&tx).unwrap();
    let id = sources_forge::refresh(&tx, snapshot(73, 0), NOW).unwrap();
    registration::bind_installation_trusted(&tx, id, f.tenant, NOW).unwrap();
    let mut b = binding();
    b.remote = "https://github.com/account/repo.git".into();
    sources::bind(
        &tx,
        Authority::HostLocal,
        Some(f.alice.user),
        Update {
            repo: f.repo,
            expected: 0,
            binding: &b,
            credential: &Credential::Public,
            forge: Some((id, 91)),
        },
        &["https://github.com".into()],
        &f.key,
        NOW,
    )
    .unwrap();
    tx.commit().unwrap();
    assert!(sources_forge::grant(&f.conn, f.tenant, f.repo).is_ok());
    let tx = f.conn.transaction().unwrap();
    sentinel_store::github_app::stand_in(&tx).unwrap();
    sources_forge::refresh(&tx, snapshot(99, 1), NOW).unwrap();
    tx.commit().unwrap();
    assert!(sources_forge::grant(&f.conn, f.tenant, f.repo).is_err());
    assert!(sources::metadata_trusted(&f.conn, f.repo).unwrap().revoked);
    let tx = f.conn.transaction().unwrap();
    assert!(matches!(
        registration::bind_installation_trusted(&tx, id, f.other, NOW),
        Err(Error::Conflict)
    ));
    tx.rollback().unwrap();
}

fn manifest_run(f: &mut Fixture) -> sentinel_core::RunId {
    let run = sentinel_core::RunId::new();
    let (tenant, repo) = (f.tenant, f.repo);
    let tx = f.conn.transaction().unwrap();
    sentinel_store::jobs::insert_run(&tx, tenant, repo, run, &"a".repeat(40), NOW).unwrap();
    tx.commit().unwrap();
    run
}

fn resolved(
    run_repo: RepoId,
    job_index: u32,
    checkout_index: u32,
    revision: &str,
) -> sources::ResolvedSource {
    sources::ResolvedSource {
        job_index,
        checkout_index,
        repo: run_repo,
        name: "shared".into(),
        path: if checkout_index == 0 {
            String::new()
        } else {
            "vendor/shared".into()
        },
        ref_name: Some("refs/heads/main".into()),
        revision: revision.into(),
        history: "shallow".into(),
        resolved: NOW,
    }
}

#[test]
fn the_source_manifest_lists_every_checkout_and_keeps_the_first_revision() {
    let mut f = fixture();
    let run = manifest_run(&mut f);
    let (tenant, repo, other, other_repo) = (f.tenant, f.repo, f.other, f.other_repo);
    let first = "1".repeat(40);
    let extra = "2".repeat(40);
    let changed = "3".repeat(40);
    let tx = f.conn.transaction().unwrap();
    // The run's own checkout is row 0 of the job's manifest; the declared one follows it.
    assert!(sources::record_resolution(&tx, tenant, run, &resolved(repo, 0, 0, &first)).unwrap());
    assert!(
        sources::record_resolution(&tx, tenant, run, &resolved(other_repo, 0, 1, &extra)).unwrap()
    );
    tx.commit().unwrap();

    let manifest = sources::manifest(&f.conn, tenant, run).unwrap();
    assert_eq!(manifest.len(), 2, "{manifest:?}");
    assert_eq!(
        (
            manifest[0].checkout_index,
            manifest[0].path.as_str(),
            manifest[0].revision.as_str()
        ),
        (0, "", first.as_str())
    );
    assert_eq!(
        (
            manifest[1].checkout_index,
            manifest[1].repo,
            manifest[1].path.as_str(),
            manifest[1].revision.as_str()
        ),
        (1, other_repo, "vendor/shared", extra.as_str())
    );
    let job = sources::job_manifest(&f.conn, tenant, run, 0).unwrap();
    assert_eq!(job.len(), 2);

    // A rerun resolves the recorded revision: the second attempt's different tip is not stored.
    let tx = f.conn.transaction().unwrap();
    assert!(
        !sources::record_resolution(&tx, tenant, run, &resolved(other_repo, 0, 1, &changed))
            .unwrap()
    );
    tx.commit().unwrap();
    assert_eq!(
        sources::job_manifest(&f.conn, tenant, run, 0).unwrap()[1].revision,
        extra
    );

    // Another tenant reads no rows of this run, and an edit is refused outright.
    assert!(sources::manifest(&f.conn, other, run).unwrap().is_empty());
    assert!(
        f.conn
            .execute(
                "UPDATE run_sources SET revision = ?1 WHERE run_id = ?2",
                rusqlite::params![changed, run.as_bytes()]
            )
            .is_err(),
        "a recorded revision must not be editable"
    );
}

#[test]
fn a_source_manifest_row_is_bounded_and_names_a_commit() {
    let mut f = fixture();
    let run = manifest_run(&mut f);
    let (tenant, repo) = (f.tenant, f.repo);
    let tx = f.conn.transaction().unwrap();
    for bad in [
        resolved(repo, 0, 0, "not-a-commit"),
        resolved(repo, 0, 0, "A".repeat(40).as_str()),
    ] {
        assert!(
            matches!(
                sources::record_resolution(&tx, tenant, run, &bad),
                Err(Error::InvalidInput("source manifest"))
            ),
            "{bad:?}"
        );
    }
    let mut long = resolved(repo, 0, 0, &"a".repeat(40));
    long.name = "x".repeat(257);
    assert!(matches!(
        sources::record_resolution(&tx, tenant, run, &long),
        Err(Error::InvalidInput("source manifest"))
    ));
    tx.commit().unwrap();
    assert!(sources::manifest(&f.conn, tenant, run).unwrap().is_empty());
}

#[test]
fn a_repository_has_a_page_only_where_the_server_is_known() {
    use sources::{Forge, WebPage};
    let page = |remote| WebPage::of(remote).map(|page| (page.forge, page.url));
    let at = |forge, url: &str| Some((forge, url.to_owned()));
    assert_eq!(
        page("https://github.com/acme/app.git"),
        at(Forge::GitHub, "https://github.com/acme/app")
    );
    assert_eq!(
        page("ssh://git@github.com/acme/app.git"),
        at(Forge::GitHub, "https://github.com/acme/app")
    );
    assert_eq!(
        page("https://gitlab.com/acme/tools/app"),
        at(Forge::GitLab, "https://gitlab.com/acme/tools/app")
    );
    assert_eq!(
        page("https://codeberg.org/acme/app.git"),
        at(Forge::Gitea, "https://codeberg.org/acme/app")
    );
    for unknown in [
        "https://git.example/acme/app.git",
        "https://github.com.example/acme/app.git",
        "https://github.com:8443/acme/app.git",
        "https://github.com/acme/app/more",
        "https://github.com/app.git",
    ] {
        assert_eq!(page(unknown), None, "{unknown}");
    }
}

#[test]
fn a_run_names_the_page_of_its_source_as_it_is_bound() {
    let mut f = fixture();
    assert_eq!(sources::web_page(&f.conn, f.repo).unwrap(), None);
    bind(&mut f, 0).unwrap();
    assert_eq!(
        sources::web_page(&f.conn, f.repo).unwrap(),
        None,
        "a server of one's own does not say what it runs"
    );
}
