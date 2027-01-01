//! Secrets that a workflow run of GitHub Actions brings: only the run somebody asked for, once, and nothing of a value is
//! kept anywhere but sealed.

use std::{assert_matches, sync::Arc};

use sentinel_auth::sealed::Key;
use sentinel_core::{
    InstallationId, RepoId, RunnerPermissions, TenantId, UnixMillis, UserId, WritePermissions,
    auth::{Namespace, Permissions as P, Principal, Role},
};
use sentinel_store::{
    Durability, Error, Store,
    actions_imports::{self as imports, Claims, Fate, Import, LIFETIME_MS, Opening, Refusal},
    auth::{self, Authority, NamespaceKind, provisioning},
    forge_repos::{self, Seen},
    github_app,
    operations::{self, Action, Actor},
    registration,
    secrets::{self, Binding, Scope},
    sources_forge::{self, Snapshot},
};

const NOW: UnixMillis = UnixMillis(1_000_000);
/// GitHub's numbers of the account and of the repository.
const OWNER: u64 = 65;
const REPOSITORY: u64 = 74;
const OTHER: &str = "89abcdef0123456789abcdef0123456789abcdef";
/// The commit that has the workflow.
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

fn whole(user: UserId) -> Principal {
    Principal::new(user, P::ALL, None, None)
}

struct World {
    _dir: tempfile::TempDir,
    store: Store,
    key: Arc<Key>,
    tenant: TenantId,
    installation: InstallationId,
    admin: UserId,
    writer: UserId,
    stranger: UserId,
    repo: RepoId,
    /// Of the same organization, and not of GitHub.
    plain: RepoId,
}

fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("master.key");
    Key::create(&path).unwrap();
    let key = Arc::new(Key::load(&path).unwrap());
    let store = Store::open(dir.path().join("db.sqlite"), Durability::Normal).unwrap();
    let [admin, writer, stranger] = [UserId::new(), UserId::new(), UserId::new()];
    let (tenant, other, plain) = (TenantId::new(), TenantId::new(), RepoId::new());
    let (installation, repo) = store
        .writer()
        .write(move |tx| {
            for (id, name) in [(admin, "admin"), (writer, "writer"), (stranger, "stranger")] {
                provisioning::insert_human(tx, id, name, id == admin, NOW)?;
            }
            for (id, slug) in [(tenant, "one"), (other, "two")] {
                let slug = Namespace::parse(slug).unwrap();
                let kind = NamespaceKind::Organization;
                auth::create_namespace(tx, whole(admin), id, slug, kind, NOW)?;
            }
            auth::set_membership(tx, whole(admin), tenant, admin, Role::TenantAdmin)?;
            auth::set_membership(tx, whole(admin), tenant, writer, Role::Reader)?;
            auth::set_membership(tx, whole(admin), other, stranger, Role::TenantAdmin)?;
            auth::create_repo(tx, whole(admin), tenant, plain, "plain", NOW)?;
            let installation = sources_forge::refresh(
                tx,
                Snapshot {
                    app: github_app::stand_in(tx)?,
                    external_id: 42,
                    account_id: OWNER,
                    login: "octo-org",
                    personal: false,
                    suspended: false,
                    permissions_valid: true,
                    runner: RunnerPermissions::NONE,
                    write: WritePermissions::NONE,
                    expected: 0,
                },
                NOW,
            )?;
            registration::bind_installation_trusted(tx, installation, tenant, NOW)?;
            let seen = Seen {
                id: REPOSITORY,
                name: "octo-repo".into(),
                remote: "https://github.com/octo-org/octo-repo.git".into(),
                default_branch: Some("main".into()),
                archived: false,
            };
            let authority = Authority::credential(whole(admin));
            let repo = forge_repos::add(tx, authority, tenant, installation, &[seen], NOW)?[0].repo;
            auth::set_repo_grant(tx, whole(admin), repo, writer, P::WRITE_SECRETS)?;
            Ok((installation, repo))
        })
        .unwrap();
    World {
        _dir: dir,
        store,
        key,
        tenant,
        installation,
        admin,
        writer,
        stranger,
        repo,
        plain,
    }
}

fn token() -> Opening {
    Opening {
        names: vec!["TOKEN".into()],
        environment: None,
        runner: None,
        replace: false,
        bind: true,
    }
}

fn named(names: &[&str]) -> Opening {
    Opening {
        names: names.iter().map(|n| (*n).to_owned()).collect(),
        ..token()
    }
}

/// The run that answers `import`.
struct Run {
    audience: String,
    git_ref: String,
}

impl Run {
    fn of(import: &Import) -> Run {
        Run {
            audience: import.audience.clone(),
            git_ref: format!("refs/heads/{}", import.branch),
        }
    }

    fn claims(&self) -> Claims<'_> {
        Claims {
            audience: &self.audience,
            git_ref: &self.git_ref,
            commit: COMMIT,
            workflow_commit: COMMIT,
            repository: REPOSITORY,
            owner: OWNER,
            run: 9_001,
            attempt: 2,
        }
    }
}

type Fates = Vec<(String, Fate)>;

impl World {
    fn open_as(
        &self,
        who: Principal,
        repo: RepoId,
        opening: Opening,
        now: UnixMillis,
    ) -> Result<Result<Import, Refusal>, Error> {
        self.store
            .writer()
            .write(move |tx| imports::open(tx, who, Actor::Session(who.user), repo, &opening, now))
    }

    fn open(&self, opening: Opening) -> Import {
        let who = Principal::new(self.writer, P::WRITE_SECRETS, None, None);
        let import = self.open_as(who, self.repo, opening, NOW).unwrap().unwrap();
        self.pin(who, &import, COMMIT, NOW).unwrap()
    }

    fn pin(
        &self,
        who: Principal,
        import: &Import,
        commit: &'static str,
        now: UnixMillis,
    ) -> Result<Import, Error> {
        let (repo, id) = (import.repo, import.id);
        self.store
            .writer()
            .write(move |tx| imports::pin(tx, who, repo, id, commit, now))
    }

    /// What the organization's administrators read, oldest first: what was done, by whom, and the details.
    fn told(&self) -> Vec<(Action, Actor, String)> {
        let page = |c: &_| operations::page(c, self.tenant, None, 100);
        let mut told = self.store.read(page).unwrap();
        told.reverse();
        let row = |(_, r): (i64, operations::Record)| (r.action, r.actor, r.details.unwrap());
        told.into_iter().map(row).collect()
    }

    fn deliver(&self, run: &Run, values: &[(&'static str, &'static [u8])]) -> Option<Fates> {
        let (key, values) = (Arc::clone(&self.key), values.to_vec());
        let run = Run {
            audience: run.audience.clone(),
            git_ref: run.git_ref.clone(),
        };
        self.store
            .writer()
            .write(move |tx| imports::deliver(tx, &run.claims(), &values, &key, NOW))
            .unwrap()
    }

    fn put(&self, scope: Scope, name: &'static str, expected: u64) {
        let (admin, key) = (whole(self.admin), Arc::clone(&self.key));
        self.store
            .writer()
            .write(move |tx| {
                let value = b"written by hand";
                let update = secrets::Update {
                    scope,
                    name,
                    expected,
                    value,
                };
                secrets::put(tx, admin, update, &key, NOW)
            })
            .unwrap();
    }

    fn sql(&self, sql: &'static str) {
        self.store
            .writer()
            .write(move |tx| Ok(tx.execute_batch(sql)?))
            .unwrap();
    }

    /// An App keeps its server for good, so one of another server is made by taking away what guards that.
    fn server(&self, change: &'static str) {
        self.sql("DROP TRIGGER IF EXISTS github_app_update");
        self.sql(change);
    }

    fn bindings(&self) -> Vec<Binding> {
        self.store
            .read(|c| secrets::list_bindings(c, whole(self.admin), self.repo, None, 100))
            .unwrap()
    }

    /// The value a job of the repository gets, opened the way a delivery opens it.
    fn value(&self, job: &'static str, name: &'static str) -> Result<Vec<u8>, Error> {
        let (key, repo) = (Arc::clone(&self.key), self.repo);
        self.store.writer().write(move |tx| {
            match secrets::registry_auth(tx, &key, repo, job, name, NOW)? {
                secrets::Login::Given(value) => Ok(value.to_vec()),
                _ => Err(Error::NotFound),
            }
        })
    }
}

fn fates(of: &[(&str, Fate)]) -> Fates {
    of.iter().map(|(n, f)| ((*n).to_owned(), *f)).collect()
}

#[test]
fn a_run_brings_secrets_once_and_every_job_gets_them() {
    let w = world();
    let import = w.open(named(&["DEPLOY_KEY", "EMPTY", "SHORT", "GONE"]));
    assert!(import.is_open(NOW));
    assert!(import.branch.starts_with(imports::BRANCH_PREFIX));
    let run = Run::of(&import);
    let brought = w.deliver(
        &run,
        &[
            ("github_token", b"ghs_of_the_run"),
            ("DEPLOY_KEY", b"first line\nsecond line"),
            ("EMPTY", b""),
            ("SHORT", b"abc"),
            ("NOT_ASKED_FOR", b"a good value"),
        ],
    );
    let expected = fates(&[
        ("DEPLOY_KEY", Fate::Stored),
        ("EMPTY", Fate::BadValue),
        ("SHORT", Fate::BadValue),
        ("GONE", Fate::BadValue),
    ]);
    assert_eq!(brought, Some(expected.clone()));
    assert_eq!(
        w.value("build", "DEPLOY_KEY").unwrap(),
        b"first line\nsecond line"
    );
    assert_eq!(
        w.deliver(&run, &[("SECOND", b"another value")]),
        None,
        "used up"
    );

    let admin = whole(w.admin);
    let listed = w.store.read(|c| imports::list(c, admin, w.repo)).unwrap();
    let delivered = listed[0].delivered.as_ref().unwrap();
    assert_eq!((delivered.run, delivered.attempt), (9_001, 2));
    assert_eq!(delivered.names, expected);
    assert_eq!(listed[0].opened_by, "writer");
    let recorded = w
        .store
        .read(|c| {
            let meta = secrets::describe(c, admin, Scope::Repo(w.repo), "DEPLOY_KEY")?;
            secrets::recorded(c, &meta)
        })
        .unwrap();
    assert_eq!(recorded.actions_run, Some(9_001));
    assert_eq!(recorded.updated_by.as_deref(), Some("writer"));

    // A version somebody writes afterwards came from nobody's run.
    w.put(Scope::Repo(w.repo), "DEPLOY_KEY", 1);
    let meta = |c: &_| secrets::describe(c, admin, Scope::Repo(w.repo), "DEPLOY_KEY");
    let recorded = w.store.read(|c| secrets::recorded(c, &meta(c)?)).unwrap();
    assert_eq!(recorded.actions_run, None);
}

#[test]
fn no_other_run_brings_anything() {
    let w = world();
    let import = w.open(token());
    let run = Run::of(&import);
    let good = run.claims();
    let tag = format!("refs/tags/{}", import.branch);
    let expected = |claims: &Claims<'_>, now| {
        w.store
            .read(|c| imports::expected(c, claims, now))
            .unwrap()
            .is_some()
    };
    assert!(expected(&good, NOW));
    for (what, claims) in [
        (
            "audience",
            Claims {
                audience: "https://github.com/octo-org",
                ..good
            },
        ),
        (
            "branch",
            Claims {
                git_ref: "refs/heads/main",
                ..good
            },
        ),
        (
            "tag",
            Claims {
                git_ref: &tag,
                ..good
            },
        ),
        (
            "branch without its place",
            Claims {
                git_ref: &import.branch,
                ..good
            },
        ),
        (
            "repository",
            Claims {
                repository: REPOSITORY + 1,
                ..good
            },
        ),
        (
            "owner",
            Claims {
                owner: OWNER + 1,
                ..good
            },
        ),
        (
            "commit",
            Claims {
                commit: OTHER,
                workflow_commit: OTHER,
                ..good
            },
        ),
        (
            "commit that was pushed",
            Claims {
                commit: OTHER,
                ..good
            },
        ),
        (
            "commit of the workflow",
            Claims {
                workflow_commit: OTHER,
                ..good
            },
        ),
    ] {
        assert!(!expected(&claims, NOW), "another {what}");
    }
    let last = NOW.0 + LIFETIME_MS;
    assert!(expected(&good, UnixMillis(last - 1)));
    assert!(!expected(&good, UnixMillis(last)), "expired");

    for (what, change, back) in [
        (
            "the repository is no longer connected",
            "UPDATE source_bindings SET revoked = 1, version = version + 1",
            "UPDATE source_bindings SET revoked = 0, version = version + 1",
        ),
        (
            "the opener may no longer write its secrets",
            "UPDATE repo_grants SET permissions = 1",
            "UPDATE repo_grants SET permissions = 39",
        ),
        (
            "the organization is suspended",
            "UPDATE tenants SET active = 0",
            "UPDATE tenants SET active = 1",
        ),
        (
            "the repository is on a server of its own",
            "UPDATE github_apps SET web_url = 'https://git.example'",
            "UPDATE github_apps SET web_url = 'https://github.com'",
        ),
    ] {
        w.server(change);
        assert!(!expected(&good, NOW), "{what}");
        assert_eq!(w.deliver(&run, &[("LATE", b"a value")]), None, "{what}");
        w.sql(back);
    }
    assert!(expected(&good, NOW));
    let (admin, repo) = (whole(w.admin), w.repo);
    let closed = w
        .store
        .writer()
        .write(move |tx| {
            imports::close(tx, admin, Actor::Session(admin.user), repo, import.id, NOW)
        })
        .unwrap();
    assert_eq!(closed.closed_ms, Some(NOW.0));
    assert!(!expected(&good, NOW), "ended");
}

#[test]
fn what_there_is_stays_unless_it_is_to_be_replaced() {
    let w = world();
    w.put(Scope::Repo(w.repo), "OWN", 0);
    w.put(Scope::Tenant(w.tenant), "CHOSEN", 0);
    w.put(Scope::Tenant(w.tenant), "FOR_ALL", 0);
    w.put(Scope::Tenant(w.tenant), "ELSEWHERE", 0);
    let (admin, tenant, repo) = (whole(w.admin), w.tenant, w.repo);
    w.store
        .writer()
        .write(move |tx| {
            secrets::allow_repo(tx, admin, tenant, "CHOSEN", repo, true, NOW)?;
            secrets::bind_named(tx, admin, repo, "ship", "", "CHOSEN", true, false, NOW)?;
            secrets::allow_all(tx, admin, tenant, "FOR_ALL", true, false, NOW)?;
            secrets::bind_named(tx, admin, repo, "ship", "", "OWN", false, false, NOW).map(drop)
        })
        .unwrap();
    let names = ["OWN", "CHOSEN", "FOR_ALL", "ELSEWHERE", "NEVER_CAME"];
    let values: [(&str, &[u8]); 5] = [
        ("OWN", b"from github"),
        ("CHOSEN", b"from github"),
        ("FOR_ALL", b"from github"),
        ("ELSEWHERE", b"from github"),
        ("NOT_ASKED_FOR", b"from github"),
    ];
    let first = w.deliver(&Run::of(&w.open(named(&names))), &values);
    assert_eq!(
        first,
        Some(fates(&[
            ("OWN", Fate::Kept),
            ("CHOSEN", Fate::KeptOrganization),
            ("FOR_ALL", Fate::KeptOrganization),
            ("ELSEWHERE", Fate::Stored),
            ("NEVER_CAME", Fate::BadValue),
        ]))
    );
    assert_eq!(w.value("ship", "OWN").unwrap(), b"written by hand");
    assert_eq!(w.value("any", "ELSEWHERE").unwrap(), b"from github");

    let replace = Opening {
        replace: true,
        ..named(&names[..3])
    };
    let second = w.deliver(&Run::of(&w.open(replace)), &values);
    assert_eq!(
        second,
        Some(fates(&[
            ("OWN", Fate::Replaced),
            ("CHOSEN", Fate::Stored),
            ("FOR_ALL", Fate::Stored),
        ]))
    );
    for name in ["OWN", "CHOSEN", "FOR_ALL"] {
        assert_eq!(w.value("ship", name).unwrap(), b"from github", "{name}");
    }
    // One that a single job gets goes to no other by an import.
    assert_matches!(w.value("any", "OWN"), Err(Error::NotFound));
    assert_matches!(w.value("any", "CHOSEN"), Err(Error::NotFound));
    assert_eq!(w.value("any", "FOR_ALL").unwrap(), b"from github");
}

#[test]
fn without_binding_no_job_gets_what_came() {
    let w = world();
    let import = w.open(Opening {
        bind: false,
        ..token()
    });
    let brought = w.deliver(&Run::of(&import), &[("TOKEN", b"a good value")]);
    assert_eq!(brought, Some(fates(&[("TOKEN", Fate::Stored)])));
    assert!(w.bindings().is_empty());
}

#[test]
fn a_write_that_fails_leaves_the_import_open_and_nothing_stored() {
    let w = world();
    let import = w.open(token());
    let run = Run::of(&import);
    let key = Arc::clone(&w.key);
    let (audience, git_ref) = (run.audience.clone(), run.git_ref.clone());
    let failed: Result<(), Error> = w.store.writer().write(move |tx| {
        let run = Run { audience, git_ref };
        let values: [(&str, &[u8]); 1] = [("TOKEN", b"a good value")];
        imports::deliver(tx, &run.claims(), &values, &key, NOW)?.unwrap();
        Err(Error::StorageFull)
    });
    assert_matches!(failed, Err(Error::StorageFull));
    assert_matches!(w.value("build", "TOKEN"), Err(Error::NotFound));
    assert!(w.deliver(&run, &[("TOKEN", b"a good value")]).is_some());
}

#[test]
fn a_repository_has_one_open_import() {
    let w = world();
    let first = w.open(token());
    let second = w.open(token());
    assert_ne!(first.audience, second.audience);
    assert_eq!(
        w.deliver(&Run::of(&first), &[("TOKEN", b"a good value")]),
        None
    );

    let admin = whole(w.admin);
    let other = w.open_as(admin, w.repo, token(), NOW).unwrap();
    let expires_ms = NOW.0 + LIFETIME_MS;
    assert_eq!(other, Err(Refusal::Open { expires_ms }));
    let later = w.open_as(admin, w.repo, token(), UnixMillis(expires_ms));
    assert!(later.unwrap().is_ok(), "one that is over holds up nobody");
    let rows = |sql: &str| {
        w.store
            .read(|c| Ok(c.query_row(sql, [], |r| r.get::<_, i64>(0))?))
    };
    assert_eq!(rows("SELECT count(*) FROM actions_imports").unwrap(), 1);
}

#[test]
fn it_is_refused_where_github_cannot_prove_the_repository() {
    let w = world();
    let admin = whole(w.admin);
    let plain = w.open_as(admin, w.plain, token(), NOW).unwrap();
    assert_eq!(plain, Err(Refusal::NotConnected));
    w.server("UPDATE github_apps SET web_url = 'https://git.example'");
    let elsewhere = w.open_as(admin, w.repo, token(), NOW).unwrap();
    assert_eq!(elsewhere, Err(Refusal::OtherServer));
    w.sql("UPDATE github_apps SET web_url = 'https://github.com'");
    for opening in [
        named(&[]),
        named(&["lower"]),
        named(&["TWICE", "TWICE"]),
        named(&["GITHUB_TOKEN"]),
        Opening {
            names: (0..=imports::MAX_NAMES).map(|n| format!("S{n}")).collect(),
            ..token()
        },
        Opening {
            environment: Some("${{ github.token }}".into()),
            ..token()
        },
        Opening {
            runner: Some("a\nb".into()),
            ..token()
        },
    ] {
        assert_matches!(
            w.open_as(admin, w.repo, opening, NOW),
            Err(Error::InvalidInput(_))
        );
    }
}

#[test]
fn another_organization_finds_no_import() {
    let w = world();
    let import = w.open(token());
    let (stranger, repo, id) = (whole(w.stranger), w.repo, import.id);
    assert_matches!(
        w.open_as(stranger, repo, token(), NOW),
        Err(Error::NotFound)
    );
    assert_matches!(
        w.store.read(|c| imports::get(c, stranger, repo, id)),
        Err(Error::NotFound)
    );
    assert_matches!(
        w.store.read(|c| imports::list(c, stranger, repo)),
        Err(Error::NotFound)
    );
    let closed = w.store.writer().write(move |tx| {
        imports::close(tx, stranger, Actor::Session(stranger.user), repo, id, NOW)
    });
    assert_matches!(closed, Err(Error::NotFound));
    // Nor one of a repository of its own under this number.
    let (admin, plain) = (whole(w.admin), w.plain);
    assert_matches!(
        w.store.read(|c| imports::get(c, admin, plain, id)),
        Err(Error::NotFound)
    );
}

#[test]
fn a_delivered_import_is_a_record() {
    let w = world();
    let import = w.open(token());
    w.deliver(&Run::of(&import), &[("TOKEN", b"a good value")])
        .unwrap();
    for sql in [
        "UPDATE actions_imports SET delivered_ms = 1",
        "DELETE FROM actions_imports",
        "UPDATE secret_versions SET import_id = NULL",
    ] {
        let changed = w.store.writer().write(move |tx| Ok(tx.execute(sql, [])?));
        assert_matches!(changed, Err(Error::Sqlite(_)), "{sql}");
    }
    // The next one leaves it where it is.
    w.open(token());
    let kept = w
        .store
        .read(|c| imports::list(c, whole(w.admin), w.repo))
        .unwrap();
    assert_eq!(kept.len(), 2);
    let _ = w.installation;
}

/// Whoever may push reads the audience on the branch and can push a commit of their own to it.
#[test]
fn a_run_is_taken_only_for_the_commit_its_opener_told_of() {
    let w = world();
    let writer = Principal::new(w.writer, P::WRITE_SECRETS, None, None);
    let import = w.open_as(writer, w.repo, token(), NOW).unwrap().unwrap();
    let run = Run::of(&import);
    let values: [(&str, &[u8]); 1] = [("TOKEN", b"a good value")];
    assert_eq!(w.deliver(&run, &values), None, "no commit is known yet");
    for commit in ["", "0123", &COMMIT.to_uppercase().leak()[..]] {
        let refused = w.pin(writer, &import, commit, NOW);
        assert_matches!(refused, Err(Error::InvalidInput(_)), "{commit}");
    }
    // Not even an administrator: what comes is stored in the name of who opened it.
    let refused = w.pin(whole(w.admin), &import, COMMIT, NOW);
    assert_matches!(refused, Err(Error::Conflict));
    w.pin(writer, &import, OTHER, NOW).unwrap();
    assert_eq!(w.deliver(&run, &values), None, "another commit");
    w.pin(writer, &import, COMMIT, NOW).unwrap();
    assert!(w.deliver(&run, &values).is_some());
    let over = w.pin(writer, &import, OTHER, NOW);
    assert_matches!(over, Err(Error::Conflict));
    let next = w.open(token());
    let late = w.pin(writer, &next, OTHER, UnixMillis(next.expires_ms));
    assert_matches!(late, Err(Error::Conflict));
}

#[test]
fn the_organization_reads_who_opened_and_ended_an_import_and_what_a_run_brought() {
    let w = world();
    let writer = Actor::Session(w.writer);
    w.open(token());
    let import = w.open(named(&["DEPLOY_KEY", "SHORT"]));
    let brought = [("DEPLOY_KEY", &b"a good value"[..]), ("SHORT", b"abc")];
    w.deliver(&Run::of(&import), &brought).unwrap();
    let (admin, repo, last) = (whole(w.admin), w.repo, w.open(token()).id);
    for _ in 0..2 {
        // The second time there is nothing to end, and nothing to tell of.
        w.store
            .writer()
            .write(move |tx| {
                imports::close(tx, admin, Actor::Credential(admin.user), repo, last, NOW)
            })
            .unwrap();
    }
    let names = |names: &str| format!(r#"{{"names":{names},"repository":"octo-repo","run":null}}"#);
    assert_eq!(
        w.told(),
        [
            (Action::OpenImport, writer, names(r#"["TOKEN"]"#)),
            (Action::EndImport, writer, names("null")),
            (
                Action::OpenImport,
                writer,
                names(r#"["DEPLOY_KEY","SHORT"]"#)
            ),
            (
                Action::DeliverImport,
                Actor::ActionsRun(w.writer),
                r#"{"names":["DEPLOY_KEY"],"repository":"octo-repo","run":"9001"}"#.to_owned()
            ),
            (Action::OpenImport, writer, names(r#"["TOKEN"]"#)),
            (Action::EndImport, Actor::Credential(w.admin), names("null")),
        ]
    );
}

#[test]
fn an_old_import_goes_unless_a_secret_has_its_value_from_it() {
    let w = world();
    let bring = |replace| {
        let import = w.open(Opening { replace, ..token() });
        w.deliver(&Run::of(&import), &[("TOKEN", b"a good value")])
            .unwrap();
        import.id
    };
    let (_first, second) = (bring(false), bring(true));
    let purge = |before| imports::purge(&w.store, UnixMillis(before), 10).unwrap();
    assert_eq!(purge(NOW.0 - 1), 0, "not old enough");
    assert_eq!(purge(NOW.0), 1);
    let left = |w: &World| {
        let admin = whole(w.admin);
        let list = w.store.read(|c| imports::list(c, admin, w.repo)).unwrap();
        list.into_iter().map(|import| import.id).collect::<Vec<_>>()
    };
    assert_eq!(left(&w), [second]);
    w.put(Scope::Repo(w.repo), "TOKEN", 2);
    assert_eq!(purge(NOW.0), 1);
    assert!(left(&w).is_empty());
}
