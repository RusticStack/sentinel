use std::{assert_matches, sync::Arc};

use sentinel_auth::sealed::{Key, key_id};
use sentinel_core::{
    RepoId, TenantId, UnixMillis, UserId,
    auth::{Namespace, Permissions as P, Principal, Role},
};
use sentinel_store::{
    Durability, Error, Store,
    auth::{self, Authority, NamespaceKind, provisioning},
    reseal,
    secrets::{self, Scope},
    sources,
};

const NOW: UnixMillis = UnixMillis(100);

fn principal(user: UserId, permissions: P) -> Principal {
    Principal::new(user, permissions, None, None)
}

struct Scoped {
    dir: tempfile::TempDir,
    store: Store,
    key: Arc<Key>,
    tenant: TenantId,
    root: UserId,
    admin: UserId,
    writer: UserId,
    repo_a: RepoId,
    repo_b: RepoId,
}

impl Scoped {
    fn key_path(&self) -> std::path::PathBuf {
        self.dir.path().join("master.key")
    }
}

fn scoped() -> Scoped {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("master.key");
    Key::create(&key_path).unwrap();
    let key = Arc::new(Key::load(&key_path).unwrap());
    let store = Store::open(dir.path().join("db.sqlite"), Durability::Full).unwrap();
    let (root, admin, writer) = (UserId::new(), UserId::new(), UserId::new());
    let (tenant, repo_a, repo_b) = (TenantId::new(), RepoId::new(), RepoId::new());
    store
        .writer()
        .write(move |tx| {
            for (id, name, super_admin) in [
                (root, "root", true),
                (admin, "admin", false),
                (writer, "writer", false),
            ] {
                provisioning::insert_human(tx, id, name, super_admin, NOW)?;
            }
            auth::create_namespace(
                tx,
                principal(root, P::ALL),
                tenant,
                Namespace::parse("one").unwrap(),
                NamespaceKind::Organization,
                NOW,
            )?;
            auth::set_membership(
                tx,
                principal(root, P::ALL),
                tenant,
                admin,
                Role::TenantAdmin,
            )?;
            auth::set_membership(tx, principal(admin, P::ALL), tenant, writer, Role::Reader)?;
            auth::create_repo(tx, principal(admin, P::ALL), tenant, repo_a, "a", NOW)?;
            auth::create_repo(tx, principal(admin, P::ALL), tenant, repo_b, "b", NOW)?;
            auth::set_repo_grant(
                tx,
                principal(admin, P::ALL),
                repo_a,
                writer,
                P::WRITE_SECRETS,
            )
        })
        .unwrap();
    Scoped {
        dir,
        store,
        key,
        tenant,
        root,
        admin,
        writer,
        repo_a,
        repo_b,
    }
}

fn put_as(
    s: &Scoped,
    who: Principal,
    scope: Scope,
    name: &'static str,
) -> sentinel_store::Result<secrets::Metadata> {
    put_with(&s.store, s.key.clone(), who, scope, name, 0, b"value")
}

fn put_with(
    store: &Store,
    key: Arc<Key>,
    who: Principal,
    scope: Scope,
    name: &'static str,
    expected: u64,
    value: &'static [u8],
) -> sentinel_store::Result<secrets::Metadata> {
    store.writer().write(move |tx| {
        secrets::put(
            tx,
            who,
            secrets::Update {
                scope,
                name,
                expected,
                value,
            },
            &key,
            NOW,
        )
    })
}

#[test]
fn a_delegated_writer_stays_inside_its_repository_and_narrowing() {
    let s = scoped();
    let writer = principal(s.writer, P::WRITE_SECRETS);
    assert!(put_as(&s, writer, Scope::Repo(s.repo_a), "A_TOKEN").is_ok());
    assert_matches!(
        put_as(&s, writer, Scope::Repo(s.repo_b), "B_TOKEN"),
        Err(Error::NotFound)
    );
    assert_matches!(
        put_as(&s, writer, Scope::Tenant(s.tenant), "T_TOKEN"),
        Err(Error::NotFound)
    );
    let admin = principal(s.admin, P::ALL);
    put_as(&s, admin, Scope::Tenant(s.tenant), "T_TOKEN").unwrap();
    let (tenant, repo_a, repo_b) = (s.tenant, s.repo_a, s.repo_b);
    assert_matches!(
        s.store
            .writer()
            .write(move |tx| secrets::allow_repo(tx, writer, tenant, "T_TOKEN", repo_a, true, NOW)),
        Err(Error::NotFound)
    );
    assert_matches!(
        s.store.writer().write(move |tx| secrets::bind_named(
            tx, writer, repo_b, "", "", "A_TOKEN", false, false, NOW
        )),
        Err(Error::NotFound)
    );

    let narrowed = Principal::new(s.admin, P::ALL, Some(s.tenant), Some(s.repo_a));
    assert!(put_as(&s, narrowed, Scope::Repo(s.repo_a), "N_TOKEN").is_ok());
    assert_matches!(
        put_as(&s, narrowed, Scope::Repo(s.repo_b), "N_TOKEN"),
        Err(Error::NotFound)
    );
    assert_matches!(
        put_as(&s, narrowed, Scope::Tenant(s.tenant), "N2_TOKEN"),
        Err(Error::NotFound)
    );
}

#[test]
fn bindings_allowlists_and_revocations_are_idempotent_by_name() {
    let s = scoped();
    let writer = principal(s.writer, P::WRITE_SECRETS);
    let admin = principal(s.admin, P::ALL);
    put_as(&s, writer, Scope::Repo(s.repo_a), "REPO_TOKEN").unwrap();
    put_as(&s, admin, Scope::Tenant(s.tenant), "SHARED").unwrap();
    let (tenant, repo_a) = (s.tenant, s.repo_a);
    assert_matches!(
        s.store.writer().write(move |tx| secrets::bind_named(
            tx, writer, repo_a, "build", "", "SHARED", true, false, NOW
        )),
        Err(Error::NotFound)
    );
    for _ in 0..2 {
        s.store
            .writer()
            .write(move |tx| secrets::allow_repo(tx, admin, tenant, "SHARED", repo_a, true, NOW))
            .unwrap();
    }
    let allowed = s
        .store
        .read(|c| secrets::list_allowed(c, admin, tenant, "SHARED", None, 100))
        .unwrap();
    assert_eq!(allowed, vec![(s.repo_a, "a".to_owned())]);
    let shared = s
        .store
        .writer()
        .write(move |tx| {
            secrets::bind_named(tx, writer, repo_a, "build", "", "SHARED", true, false, NOW)
        })
        .unwrap();
    let own = s
        .store
        .writer()
        .write(move |tx| {
            secrets::bind_named(tx, writer, repo_a, "", "", "REPO_TOKEN", false, false, NOW)
        })
        .unwrap();
    assert_eq!(
        s.store
            .read(|c| secrets::list_bindings(c, writer, repo_a, None, 100))
            .unwrap(),
        vec![own.clone(), shared]
    );
    assert_eq!(
        s.store
            .read(|c| secrets::resolve(c, repo_a, "build", "x", "SHARED"))
            .unwrap()
            .version,
        1
    );
    for _ in 0..2 {
        s.store
            .writer()
            .write(move |tx| secrets::unbind(tx, writer, repo_a, "build", "", "SHARED", NOW))
            .unwrap();
    }
    assert_eq!(
        s.store
            .read(|c| secrets::list_bindings(c, writer, repo_a, None, 100))
            .unwrap(),
        vec![own]
    );
    for _ in 0..2 {
        s.store
            .writer()
            .write(move |tx| {
                secrets::revoke_version(tx, writer, Scope::Repo(repo_a), "REPO_TOKEN", 1, NOW)
            })
            .unwrap();
    }
    assert_matches!(
        s.store.writer().write(move |tx| secrets::revoke_version(
            tx,
            writer,
            Scope::Repo(repo_a),
            "REPO_TOKEN",
            2,
            NOW
        )),
        Err(Error::NotFound)
    );
    let actions: Vec<String> = s
        .store
        .read(|c| {
            let mut stmt = c.prepare("SELECT action FROM secret_audit ORDER BY seq")?;
            Ok(stmt
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?)
        })
        .unwrap();
    assert_eq!(
        actions,
        [
            "create", "create", "allow", "bind", "bind", "unbind", "revoke"
        ]
    );
}

#[test]
fn each_listing_scope_walks_only_its_own_index() {
    let s = scoped();
    let admin = principal(s.admin, P::ALL);
    put_as(&s, admin, Scope::Tenant(s.tenant), "T_ONE").unwrap();
    put_as(&s, admin, Scope::Repo(s.repo_a), "A_ONE").unwrap();
    put_as(&s, admin, Scope::Repo(s.repo_b), "B_ONE").unwrap();
    let names = |scope| {
        s.store
            .read(|c| secrets::list(c, admin, scope, "", 100))
            .unwrap()
            .into_iter()
            .map(|m| m.name)
            .collect::<Vec<_>>()
    };
    assert_eq!(names(Scope::Tenant(s.tenant)), ["T_ONE"]);
    assert_eq!(names(Scope::Repo(s.repo_a)), ["A_ONE"]);
    let plans: Vec<String> = s
        .store
        .read(|c| {
            let mut out = Vec::new();
            for sql in [
                "EXPLAIN QUERY PLAN SELECT id,tenant_id,scope_repo_id,name,current_version,active,created_ms,updated_ms
                 FROM secrets WHERE tenant_id=?1 AND scope_repo_id IS NULL AND name>?2
                 ORDER BY name LIMIT ?3",
                "EXPLAIN QUERY PLAN SELECT id,tenant_id,scope_repo_id,name,current_version,active,created_ms,updated_ms
                 FROM secrets WHERE scope_repo_id=?1 AND name>?2 ORDER BY name LIMIT ?3",
            ] {
                let mut stmt = c.prepare(sql)?;
                let detail = stmt
                    .query_map(rusqlite::params![[0u8; 16], "", 1], |r| {
                        r.get::<_, String>(3)
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?
                    .join("; ");
                out.push(detail);
            }
            Ok(out)
        })
        .unwrap();
    assert!(plans[0].contains("secrets_tenant_name"), "{}", plans[0]);
    assert!(plans[1].contains("secrets_repo_name"), "{}", plans[1]);
    assert!(
        !plans.iter().any(|p| p.contains("TEMP B-TREE")),
        "{plans:?}"
    );
}

#[test]
fn a_reused_idempotency_key_is_a_mismatch_not_a_conflict() {
    let s = scoped();
    let tenant = s.tenant;
    let key = sentinel_protocol::idempotency::IdempotencyKey::parse("k-1").unwrap();
    let save = move |fingerprint: u128| {
        move |tx: &rusqlite::Transaction<'_>| {
            let idempotency = secrets::Idempotency {
                tenant,
                principal: "p",
                route: "secret.put",
                key,
                fingerprint: sentinel_protocol::idempotency::Fingerprint(fingerprint),
            };
            if let Some(saved) = secrets::idempotency_replay(tx, idempotency, NOW)? {
                return Ok(Some(saved));
            }
            secrets::idempotency_save(tx, idempotency, b"{}", NOW)?;
            Ok(None)
        }
    };
    assert_eq!(s.store.writer().write(save(1)).unwrap(), None);
    assert_eq!(
        s.store.writer().write(save(1)).unwrap(),
        Some(b"{}".to_vec())
    );
    assert_matches!(
        s.store.writer().write(save(2)),
        Err(Error::IdempotencyMismatch)
    );
}

#[test]
fn every_sealed_row_is_resealed_so_old_keys_can_be_retired() {
    let s = scoped();
    let admin = principal(s.admin, P::ALL);
    let repo = s.repo_a;
    put_as(&s, admin, Scope::Repo(repo), "OLD").unwrap();
    put_with(
        &s.store,
        s.key.clone(),
        admin,
        Scope::Repo(repo),
        "OLD",
        1,
        b"second",
    )
    .unwrap();
    s.store
        .writer()
        .write(move |tx| secrets::revoke_version(tx, admin, Scope::Repo(repo), "OLD", 1, NOW))
        .unwrap();
    let root = s.root;
    let seed = s.key.seal(
        &{
            let mut c = b"totp:".to_vec();
            c.extend_from_slice(root.as_bytes());
            c
        },
        b"0123456789abcdef0123",
    );
    s.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO mfa_totp(user_id,sealed_seed,created_ms,confirmed_ms) VALUES(?1,?2,1,2)",
                rusqlite::params![root.as_bytes(), seed],
            )?;
            Ok(())
        })
        .unwrap();
    let key = s.key.clone();
    s.store
        .writer()
        .write(move |tx| {
            sources::bind(
                tx,
                Authority::HostLocal,
                Some(root),
                sources::Update {
                    repo,
                    expected: 0,
                    binding: &sentinel_protocol::source::Binding {
                        remote: "https://git.example:443/team/repo.git".into(),
                        allowed_refs: vec!["refs/heads/main".into()],
                        pipeline_path: ".sentinel.yml".into(),
                        trust: String::new(),
                    },
                    credential: &sentinel_protocol::source::Credential::Https {
                        username: "deploy".into(),
                        secret: "deploy-token".into(),
                    },
                    forge: None,
                },
                &["https://git.example:443".into()],
                &key,
                NOW,
            )
        })
        .unwrap();

    Key::rotate(
        &s.key_path(),
        sentinel_auth::sealed::KeyBackup::create(&s.dir.path().join("pre-rotation.key")).unwrap(),
    )
    .unwrap();
    let rotated = Arc::new(Key::load(&s.key_path()).unwrap());
    put_with(
        &s.store,
        rotated.clone(),
        admin,
        Scope::Repo(repo),
        "NEW",
        0,
        b"renewed",
    )
    .unwrap();
    // The revoked version holds nothing to reseal.
    assert_eq!(s.store.read(|c| reseal::stale(c, &rotated)).unwrap(), 3);
    let progress = reseal::reseal_all(&s.store, rotated.clone()).unwrap();
    assert_eq!((progress.examined, progress.resealed), (4, 3));
    assert_eq!(s.store.read(|c| reseal::stale(c, &rotated)).unwrap(), 0);
    assert_eq!(
        reseal::reseal_all(&s.store, rotated.clone())
            .unwrap()
            .resealed,
        0
    );

    assert_eq!(
        Key::retire(
            &s.key_path(),
            sentinel_auth::sealed::KeyBackup::create(&s.dir.path().join("pre-retire.key")).unwrap()
        )
        .unwrap(),
        1
    );
    let retired = Key::load(&s.key_path()).unwrap();
    assert_eq!(retired.len(), 1);
    s.store.read(|c| reseal::verify_key(c, &retired)).unwrap();
    let original = Key::load(&s.dir.path().join("pre-rotation.key")).unwrap();
    assert!(s.store.read(|c| reseal::verify_key(c, &original)).is_err());

    let rows: Vec<Vec<u8>> = s
        .store
        .read(|c| {
            let mut stmt = c.prepare("SELECT sealed FROM secret_versions WHERE revoked=0")?;
            Ok(stmt
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .unwrap();
    assert!(rows.iter().all(|r| key_id(r) == Some(retired.active_id())));
    for sql in [
        "UPDATE secret_versions SET sealed=sealed||x'00'",
        "UPDATE secret_versions SET revoked=1",
        "UPDATE secrets SET active=0,current_version=current_version-1",
        "UPDATE secret_versions SET sealed=x'02'||x'00000001'||substr(sealed,6)",
        "UPDATE mfa_totp SET sealed_seed=x'02'||x'00000001'||substr(sealed_seed,6)",
    ] {
        assert!(
            s.store
                .writer()
                .write(move |tx| Ok(tx.execute(sql, [])?))
                .is_err(),
            "{sql}"
        );
    }
}

fn revoked_values(store: &Store) -> Vec<Vec<u8>> {
    store
        .read(|c| {
            let mut stmt = c.prepare("SELECT sealed FROM secret_versions WHERE revoked=1")?;
            Ok(stmt
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .unwrap()
}

#[test]
fn revoking_or_deleting_a_secret_erases_its_ciphertext_from_the_database_file() {
    let s = scoped();
    let admin = principal(s.admin, P::ALL);
    let scope = Scope::Repo(s.repo_a);
    // One value that fits a page and one that spills over many.
    for (name, value) in [("SMALL", &b"small value"[..]), ("LARGE", &[b'x'; 40_000])] {
        for expected in [0, 1] {
            put_with(&s.store, s.key.clone(), admin, scope, name, expected, value).unwrap();
        }
    }
    let ciphertexts: Vec<Vec<u8>> = s
        .store
        .read(|c| {
            let mut stmt = c.prepare("SELECT sealed FROM secret_versions")?;
            Ok(stmt
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .unwrap();
    assert_eq!(ciphertexts.len(), 4);
    for name in ["SMALL", "LARGE"] {
        s.store
            .writer()
            .write(move |tx| secrets::revoke_version(tx, admin, scope, name, 1, NOW))
            .unwrap();
        s.store
            .writer()
            .write(move |tx| secrets::delete(tx, admin, scope, name, 2, NOW))
            .unwrap();
    }
    assert_eq!(revoked_values(&s.store).len(), 4);
    let path = s.dir.path().to_owned();
    let Scoped { store, dir, .. } = s;
    drop(store);
    let database = std::fs::read_dir(&path)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "sqlite"))
        .unwrap();
    let conn = rusqlite::Connection::open(&database).unwrap();
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    let bytes = std::fs::read(&database).unwrap();
    for sealed in &ciphertexts {
        // A long value is stored in page-sized pieces, so look for pieces well inside one.
        for piece in sealed[5..].as_chunks::<16>().0.iter().step_by(16) {
            assert!(
                !bytes.windows(piece.len()).any(|w| w == piece),
                "ciphertext is left in the database file"
            );
        }
    }
    drop(dir);
}

#[test]
fn a_deleted_name_is_set_again_with_the_next_version_and_no_old_access() {
    let s = scoped();
    let admin = principal(s.admin, P::ALL);
    let (tenant, repo) = (s.tenant, s.repo_a);
    let scope = Scope::Tenant(tenant);
    put_as(&s, admin, scope, "TOKEN").unwrap();
    s.store
        .writer()
        .write(move |tx| {
            secrets::allow_repo(tx, admin, tenant, "TOKEN", repo, true, NOW)?;
            secrets::bind_named(tx, admin, repo, "", "", "TOKEN", true, false, NOW)
        })
        .unwrap();
    s.store
        .writer()
        .write(move |tx| secrets::delete(tx, admin, scope, "TOKEN", 1, NOW))
        .unwrap();
    // A writer that last saw version 1 must not undo the deletion.
    let set = |expected| {
        put_with(
            &s.store,
            s.key.clone(),
            admin,
            scope,
            "TOKEN",
            expected,
            b"new value",
        )
    };
    assert_matches!(set(1), Err(Error::Conflict));
    let again = set(0).unwrap();
    assert_eq!((again.version, again.active), (2, true));
    assert_matches!(set(0), Err(Error::Conflict));
    let allowed = s
        .store
        .read(|c| secrets::list_allowed(c, admin, tenant, "TOKEN", None, 10))
        .unwrap();
    assert!(allowed.is_empty());
    assert_matches!(
        s.store
            .read(|c| secrets::resolve(c, repo, "build", "test", "TOKEN")),
        Err(Error::NotFound)
    );
    s.store
        .writer()
        .write(move |tx| {
            secrets::allow_repo(tx, admin, tenant, "TOKEN", repo, true, NOW)?;
            secrets::bind_named(tx, admin, repo, "", "", "TOKEN", true, false, NOW)
        })
        .unwrap();
    let resolved = s
        .store
        .read(|c| secrets::resolve(c, repo, "build", "test", "TOKEN"))
        .unwrap();
    assert_eq!(resolved.version, 2);
}

#[test]
fn who_must_approve_is_kept_by_the_secret_and_only_an_administrator_asks_for_less() {
    use secrets::Guard;
    let s = scoped();
    let admin = principal(s.admin, P::ALL);
    let writer = principal(s.writer, P::WRITE_SECRETS);
    let own = Scope::Repo(s.repo_a);
    let with = |authority: Authority, guard: Guard| {
        s.store
            .writer()
            .write(move |tx| secrets::require_approval(tx, &authority, own, "OWN", guard, NOW))
            .map(|meta| meta.guard)
    };
    let ask = |principal: Principal, guard: Guard| {
        let stepped_up = true;
        with(
            Authority::Credential {
                principal,
                stepped_up,
            },
            guard,
        )
    };
    assert!(matches!(ask(writer, Guard::Admins), Err(Error::NotFound)));
    put_as(&s, writer, own, "OWN").unwrap();
    for guard in [Guard::Admins, Guard::NotAuthor, Guard::NotAuthor] {
        assert_eq!(ask(writer, guard).unwrap(), guard);
    }
    for less in [Guard::Admins, Guard::None] {
        assert!(matches!(ask(writer, less), Err(Error::Forbidden)));
    }
    let put = |expected| {
        put_with(
            &s.store,
            s.key.clone(),
            writer,
            own,
            "OWN",
            expected,
            b"next",
        )
        .unwrap()
    };
    assert_eq!(put(1).guard, Guard::NotAuthor, "a new value keeps the rule");
    for less in [Guard::Admins, Guard::None] {
        assert_matches!(
            with(Authority::credential(admin), less),
            Err(Error::StepUpRequired)
        );
    }
    assert_eq!(ask(admin, Guard::None).unwrap(), Guard::None);
    let more = with(Authority::credential(writer), Guard::Admins);
    assert_eq!(more.unwrap(), Guard::Admins);
    s.store
        .writer()
        .write(move |tx| secrets::delete(tx, writer, own, "OWN", 2, NOW))
        .unwrap();
    assert!(matches!(ask(admin, Guard::None), Err(Error::NotFound)));
    assert_eq!(put(0).guard, Guard::None, "it is another secret");
    let said = s
        .store
        .read(|c| secrets::describe(c, admin, own, "OWN"))
        .unwrap();
    assert_eq!(said.guard, Guard::None);
    let actions: Vec<String> = s
        .store
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT action FROM secret_audit WHERE action LIKE 'approval-%' ORDER BY seq",
            )?;
            Ok(stmt
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?)
        })
        .unwrap();
    assert_eq!(
        actions,
        [
            "approval-admins",
            "approval-not-author",
            "approval-none",
            "approval-admins"
        ]
    );
}

#[test]
fn a_secret_for_all_repositories_reaches_those_added_later_and_no_other_organization() {
    let s = scoped();
    let admin = principal(s.admin, P::ALL);
    let writer = principal(s.writer, P::WRITE_SECRETS);
    let (tenant, repo_a, repo_b, root) = (s.tenant, s.repo_a, s.repo_b, s.root);
    put_as(&s, admin, Scope::Tenant(tenant), "SHARED").unwrap();
    let reach = |who: Principal, all: bool, keep: bool| {
        s.store
            .writer()
            .write(move |tx| secrets::allow_all(tx, who, tenant, "SHARED", all, keep, NOW))
    };
    let gets = |repo: RepoId| {
        s.store
            .read(|c| secrets::resolve(c, repo, "build", "x", "SHARED"))
            .map(|got| got.scope)
    };
    let bind = |from_tenant: bool, override_tenant: bool| {
        s.store.writer().write(move |tx| {
            secrets::bind_named(
                tx,
                writer,
                repo_a,
                "",
                "",
                "SHARED",
                from_tenant,
                override_tenant,
                NOW,
            )
        })
    };
    let allow = |allowed: bool| {
        s.store
            .writer()
            .write(move |tx| secrets::allow_repo(tx, admin, tenant, "SHARED", repo_a, allowed, NOW))
    };
    let given = |repo: RepoId| {
        s.store
            .read(|c| secrets::given_to_all(c, admin, repo))
            .unwrap()
    };
    assert!(gets(repo_a).is_err());
    let narrowed = Principal::new(s.admin, P::ALL, Some(tenant), Some(repo_a));
    for who in [writer, narrowed] {
        assert_matches!(reach(who, true, false), Err(Error::NotFound));
    }
    allow(true).unwrap();
    bind(true, false).unwrap();

    assert!(reach(admin, true, false).unwrap().all_repos);
    assert!(reach(admin, true, false).unwrap().all_repos, "said twice");
    let later = RepoId::new();
    let (other, elsewhere) = (TenantId::new(), RepoId::new());
    let other_admin = s.writer;
    s.store
        .writer()
        .write(move |tx| {
            auth::create_repo(tx, admin, tenant, later, "later", NOW)?;
            let root = principal(root, P::ALL);
            auth::create_namespace(
                tx,
                root,
                other,
                Namespace::parse("two").unwrap(),
                NamespaceKind::Organization,
                NOW,
            )?;
            auth::set_membership(tx, root, other, other_admin, Role::TenantAdmin)?;
            let theirs = principal(other_admin, P::ALL);
            auth::create_repo(tx, theirs, other, elsewhere, "a", NOW)
        })
        .unwrap();
    for repo in [repo_a, repo_b, later] {
        assert_eq!(gets(repo).unwrap(), Scope::Tenant(tenant));
        assert_eq!(given(repo), ["SHARED"]);
    }
    assert_matches!(gets(elsewhere), Err(Error::NotFound));
    let theirs = principal(s.writer, P::ALL);
    assert!(
        s.store
            .read(|c| secrets::given_to_all(c, theirs, elsewhere))
            .unwrap()
            .is_empty()
    );
    assert!(
        s.store
            .read(|c| secrets::given_to_all(c, theirs, repo_b))
            .is_err()
    );
    // It has no list of repositories, and a binding to one job would look as if the others did not get it.
    for allowed in [true, false] {
        assert_matches!(allow(allowed), Err(Error::Conflict));
    }
    assert_matches!(bind(true, false), Err(Error::Conflict));

    // A repository's own secret of the name is never replaced by it, whether or not a job gets that one.
    put_as(&s, writer, Scope::Repo(repo_a), "SHARED").unwrap();
    assert!(gets(repo_a).is_err());
    assert!(given(repo_a).is_empty());
    bind(false, false).unwrap();
    assert_eq!(gets(repo_a).unwrap(), Scope::Repo(repo_a));

    // Back to chosen ones, the present repositories keep what they have; one added later does not get it.
    assert!(!reach(admin, false, true).unwrap().all_repos);
    assert_eq!(gets(repo_a).unwrap(), Scope::Repo(repo_a));
    assert_eq!(gets(repo_b).unwrap(), Scope::Tenant(tenant));
    let allowed = s
        .store
        .read(|c| secrets::list_allowed(c, admin, tenant, "SHARED", None, 100))
        .unwrap();
    assert_eq!(allowed.len(), 2, "without the one that has its own");
    let last = RepoId::new();
    s.store
        .writer()
        .write(move |tx| auth::create_repo(tx, admin, tenant, last, "last", NOW))
        .unwrap();
    assert!(gets(last).is_err());
    reach(admin, true, false).unwrap();
    reach(admin, false, false).unwrap();
    assert!(gets(repo_b).is_err(), "without keep nobody is on the list");

    reach(admin, true, false).unwrap();
    s.store
        .writer()
        .write(move |tx| {
            secrets::revoke_version(tx, admin, Scope::Tenant(tenant), "SHARED", 1, NOW)
        })
        .unwrap();
    assert!(gets(repo_b).is_err());
    let next = put_with(
        &s.store,
        s.key.clone(),
        admin,
        Scope::Tenant(tenant),
        "SHARED",
        1,
        b"later",
    )
    .unwrap();
    assert!(next.all_repos, "a new value goes to the same repositories");
    assert_eq!(gets(repo_b).unwrap(), Scope::Tenant(tenant));
    s.store
        .writer()
        .write(move |tx| secrets::delete(tx, admin, Scope::Tenant(tenant), "SHARED", 2, NOW))
        .unwrap();
    assert!(gets(repo_b).is_err());
    let again = put_with(
        &s.store,
        s.key.clone(),
        admin,
        Scope::Tenant(tenant),
        "SHARED",
        0,
        b"again",
    )
    .unwrap();
    assert!(!again.all_repos, "a name used again starts with nobody");
    let kinds: Vec<String> = s
        .store
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT action FROM secret_audit WHERE action LIKE 'allow-%' ORDER BY seq",
            )?;
            Ok(stmt
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?)
        })
        .unwrap();
    assert_eq!(
        kinds,
        [
            "allow-all",
            "allow-chosen",
            "allow-all",
            "allow-chosen",
            "allow-all"
        ]
    );
}
