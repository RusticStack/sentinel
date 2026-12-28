//! A tenant's repositories follow what GitHub lists for its installation, and only what a person asked for is added.

use std::assert_matches;

use rusqlite::Connection;
use sentinel_core::{
    InstallationId, RepoId, RunnerPermissions, TenantId, UnixMillis, UserId, WritePermissions,
    auth::{Namespace, Permissions, Principal},
};
use sentinel_pipeline::PinnedSource;
use sentinel_store::{
    Error,
    auth::{self, Authority, NamespaceKind, provisioning},
    forge_repos::{self, Change, Seen},
    github_events, intake, registration, sources,
    sources_forge::{self, Snapshot},
};

const NOW: UnixMillis = UnixMillis(1_000_000);
const SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct Fixture {
    conn: Connection,
    owner: Principal,
    tenant: TenantId,
    installation: InstallationId,
}

fn installed(tx: &rusqlite::Transaction<'_>, external: u64, tenant: TenantId) -> InstallationId {
    sentinel_store::github_app::stand_in(tx).unwrap();
    let id = sources_forge::refresh(
        tx,
        Snapshot {
            app: sentinel_store::github_app::stand_in_id(),
            external_id: external,
            account_id: 73,
            login: "acme-inc",
            personal: false,
            suspended: false,
            permissions_valid: true,
            runner: RunnerPermissions::NONE,
            write: WritePermissions::grants(true, true, false),
            expected: 0,
        },
        NOW,
    )
    .unwrap();
    registration::bind_installation_trusted(tx, id, tenant, NOW).unwrap();
    id
}

fn person(tx: &rusqlite::Transaction<'_>, name: &str) -> (Principal, TenantId) {
    let user = UserId::new();
    provisioning::insert_human(tx, user, name, true, NOW).unwrap();
    let who = Principal::new(user, Permissions::ALL, None, None);
    let tenant = TenantId::new();
    let slug = Namespace::parse(name).unwrap();
    auth::create_namespace(tx, who, tenant, slug, NamespaceKind::Personal(user), NOW).unwrap();
    (who, tenant)
}

fn fixture() -> Fixture {
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    sentinel_store::migrate(&mut conn).unwrap();
    let tx = conn.transaction().unwrap();
    let (owner, tenant) = person(&tx, "acme");
    let installation = installed(&tx, 42, tenant);
    tx.commit().unwrap();
    Fixture {
        conn,
        owner,
        tenant,
        installation,
    }
}

fn seen(id: u64, name: &str) -> Seen {
    Seen {
        id,
        name: name.into(),
        remote: format!("https://github.com/acme-inc/{name}.git"),
        default_branch: Some("trunk".into()),
        archived: false,
    }
}

impl Fixture {
    fn write<T>(
        &mut self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let tx = self.conn.transaction().unwrap();
        let out = f(&tx)?;
        tx.commit().unwrap();
        Ok(out)
    }

    fn add(&mut self, repos: &[Seen]) -> Result<Vec<forge_repos::Added>, Error> {
        let (who, tenant, installation) = (self.owner, self.tenant, self.installation);
        self.write(|tx| {
            forge_repos::add(
                tx,
                Authority::credential(who),
                tenant,
                installation,
                repos,
                NOW,
            )
        })
    }

    fn follow(&mut self) {
        let (who, tenant, installation) = (self.owner, self.tenant, self.installation);
        self.write(|tx| {
            forge_repos::set_follow(
                tx,
                Authority::credential(who),
                tenant,
                installation,
                true,
                NOW,
            )
        })
        .unwrap();
    }

    fn plan(&self, repos: &[Seen], complete: bool) -> Vec<Change> {
        forge_repos::plan(&self.conn, self.installation.as_bytes(), repos, complete).unwrap()
    }

    /// One pass of the reconciliation over what GitHub lists now.
    fn pass(&mut self, repos: &[Seen]) {
        let changes = self.plan(repos, true);
        self.apply(&changes);
    }

    fn apply(&mut self, changes: &[Change]) {
        let installation = self.installation;
        self.write(|tx| {
            github_events::schedule(tx, installation, NOW)?;
            let work = github_events::due(tx, NOW)?.unwrap();
            let expected = github_events::install_target(tx, &work.id)?
                .unwrap()
                .expected;
            github_events::apply_installation(
                tx,
                &work,
                Snapshot {
                    app: sentinel_store::github_app::stand_in_id(),
                    external_id: 42,
                    account_id: 73,
                    login: "acme-inc",
                    personal: false,
                    suspended: false,
                    permissions_valid: true,
                    runner: RunnerPermissions::NONE,
                    write: WritePermissions::grants(true, true, false),
                    expected,
                },
                changes,
                false,
                NOW,
            )
        })
        .unwrap();
    }

    fn names(&self) -> Vec<String> {
        let mut held: Vec<String> = forge_repos::held(&self.conn, self.tenant)
            .unwrap()
            .into_values()
            .filter(|held| !held.revoked)
            .map(|held| held.name)
            .collect();
        held.sort();
        held
    }

    fn remove(&mut self, repo: RepoId) {
        let who = self.owner;
        self.write(|tx| {
            let version = sources::load_metadata(tx, repo)?.version;
            sources::revoke(tx, Authority::credential(who), None, repo, version, NOW)
        })
        .unwrap();
    }
}

#[test]
fn only_chosen_repositories_are_added_until_the_installation_is_followed() {
    let mut f = fixture();
    let listed = [seen(1, "api"), seen(2, "web"), seen(3, "docs")];
    f.pass(&listed);
    assert!(f.names().is_empty(), "seeing is not adding");

    let added = f.add(&listed[..1]).unwrap();
    assert_eq!((added[0].name.as_str(), added[0].already), ("api", false));
    assert!(f.add(&listed[..1]).unwrap()[0].already);
    f.pass(&listed);
    assert_eq!(f.names(), ["api"]);

    f.follow();
    let mut old = seen(4, "attic");
    old.archived = true;
    f.pass(&[listed[0].clone(), listed[1].clone(), listed[2].clone(), old]);
    assert_eq!(f.names(), ["api", "docs", "web"]);
    f.pass(&[
        listed[0].clone(),
        listed[1].clone(),
        listed[2].clone(),
        seen(5, "new"),
    ]);
    assert_eq!(f.names(), ["api", "docs", "new", "web"]);

    let target =
        intake::github_target(&f.conn, sentinel_store::github_app::stand_in_id(), "42", 5).unwrap();
    let branch: String = f
        .conn
        .query_row(
            "SELECT default_branch FROM repos WHERE id = ?1",
            [target.1.as_bytes()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(branch, "trunk", "known before the first webhook");
    let meta = sources::load_metadata(&f.conn, target.1).unwrap();
    assert_eq!(meta.binding.pipeline_path, ".sentinel.yml");
    assert!(meta.binding.allows("refs/heads/any") && meta.binding.allows("refs/tags/v1"));
}

#[test]
fn a_person_s_removal_stays_and_github_s_withdrawal_heals() {
    let mut f = fixture();
    let listed = [seen(1, "api"), seen(2, "web")];
    let added = f.add(&listed).unwrap();
    f.follow();
    f.remove(added[0].repo);
    f.pass(&listed);
    assert_eq!(f.names(), ["web"], "following does not undo a person");

    f.pass(&[]);
    assert!(f.names().is_empty());
    f.pass(&listed);
    assert_eq!(f.names(), ["web"]);
    let again = f.add(&listed).unwrap();
    assert_eq!(
        again.iter().map(|a| a.repo).collect::<Vec<_>>(),
        added.iter().map(|a| a.repo).collect::<Vec<_>>(),
        "the same repositories, with their runs"
    );

    // Someone removes a repository that GitHub had taken away: it does not come back by itself either.
    f.pass(&[]);
    f.remove(added[1].repo);
    f.pass(&listed);
    assert_eq!(f.names(), ["api"]);
}

#[test]
fn an_incomplete_list_proves_no_absence() {
    let mut f = fixture();
    f.add(&[seen(1, "api"), seen(2, "web")]).unwrap();
    assert!(f.plan(&[seen(1, "api")], false).is_empty());
    assert_matches!(f.plan(&[seen(1, "api")], true)[..], [Change::Lose { .. }]);
}

#[test]
fn a_run_from_before_a_rename_is_still_a_run_of_the_repository() {
    let mut f = fixture();
    let repo = f.add(&[seen(1, "api")]).unwrap()[0].repo;
    let source = |name: &str| {
        let remote = format!("https://github.com/acme-inc/{name}.git");
        PinnedSource::new(&remote, SHA, Some("refs/heads/main")).unwrap()
    };
    f.pass(&[seen(1, "service")]);
    assert_eq!(f.names(), ["service"]);
    for known in ["service", "api"] {
        sources::validate_source(&f.conn, repo, &source(known)).unwrap();
    }
    assert_matches!(
        sources::validate_source(&f.conn, repo, &source("other")),
        Err(Error::Forbidden)
    );

    // A name a person gave stays, and so does one whose new name is taken.
    f.conn
        .execute(
            "UPDATE repos SET name = 'mine' WHERE id = ?1",
            [repo.as_bytes()],
        )
        .unwrap();
    f.pass(&[seen(1, "third")]);
    assert_eq!(f.names(), ["mine"]);
}

#[test]
fn a_change_read_before_another_one_is_left_for_the_next_pass() {
    let mut f = fixture();
    let repo = f.add(&[seen(1, "api")]).unwrap()[0].repo;
    let stale = f.plan(&[], true);
    f.conn
        .execute(
            "UPDATE source_bindings SET version = version + 1 WHERE repo_id = ?1",
            [repo.as_bytes()],
        )
        .unwrap();
    f.apply(&stale);
    assert_eq!(f.names(), ["api"]);
}

#[test]
fn one_unreadable_row_and_one_unusable_repository_stop_nobody() {
    let mut f = fixture();
    let repo = f.add(&[seen(1, "api")]).unwrap()[0].repo;
    f.conn
        .execute(
            "UPDATE source_bindings SET binding = x'00ff' WHERE repo_id = ?1",
            [repo.as_bytes()],
        )
        .unwrap();
    f.follow();
    let mut elsewhere = seen(2, "moved");
    elsewhere.remote = "https://evil.example/acme-inc/moved.git".into();
    f.pass(&[seen(1, "api"), elsewhere, seen(3, "web")]);
    assert_eq!(f.names(), ["web"]);
}

#[test]
fn a_taken_name_gets_a_number() {
    let mut f = fixture();
    let (who, tenant) = (f.owner, f.tenant);
    f.write(|tx| auth::create_repo(tx, who, tenant, RepoId::new(), "api", NOW))
        .unwrap();
    assert_eq!(f.add(&[seen(1, "api")]).unwrap()[0].name, "api-2");
}

#[test]
fn a_released_installation_can_serve_another_tenant_and_returns_what_it_had() {
    let mut f = fixture();
    let repo = f.add(&[seen(1, "api")]).unwrap()[0].repo;
    let (who, tenant, installation) = (f.owner, f.tenant, f.installation);
    let release = |tx: &rusqlite::Transaction<'_>, authority| {
        forge_repos::release(tx, authority, tenant, installation, NOW)
    };
    assert_matches!(
        f.write(|tx| release(tx, Authority::credential(who))),
        Err(Error::StepUpRequired)
    );
    let fresh = Authority::Credential {
        principal: who,
        stepped_up: true,
    };
    f.write(|tx| release(tx, fresh)).unwrap();
    assert!(sources::load_metadata(&f.conn, repo).unwrap().lost);
    assert_matches!(
        intake::github_target(&f.conn, sentinel_store::github_app::stand_in_id(), "42", 1),
        Err(Error::NotFound)
    );

    let (other, theirs) = f
        .write(|tx| {
            let (other, theirs) = person(tx, "globex");
            registration::bind_installation_trusted(tx, installation, theirs, NOW)?;
            forge_repos::add(
                tx,
                Authority::credential(other),
                theirs,
                installation,
                &[seen(1, "api")],
                NOW,
            )?;
            Ok((other, theirs))
        })
        .unwrap();
    assert_eq!(
        intake::github_target(&f.conn, sentinel_store::github_app::stand_in_id(), "42", 1)
            .unwrap()
            .0,
        theirs
    );
    // The first tenant's administrator has no word in it any more.
    assert!(f.add(&[seen(1, "api")]).is_err());

    f.write(|tx| {
        forge_repos::release(
            tx,
            Authority::Credential {
                principal: other,
                stepped_up: true,
            },
            theirs,
            installation,
            NOW,
        )?;
        registration::bind_installation_trusted(tx, installation, tenant, NOW)
    })
    .unwrap();
    f.pass(&[seen(1, "api")]);
    assert_eq!(
        intake::github_target(&f.conn, sentinel_store::github_app::stand_in_id(), "42", 1).unwrap(),
        (tenant, repo)
    );
}

#[test]
fn a_repository_that_moves_to_the_tenant_s_other_account_stays_the_same_one() {
    let mut f = fixture();
    let repo = f.add(&[seen(1, "api")]).unwrap()[0].repo;
    f.pass(&[]);
    let tenant = f.tenant;
    f.installation = f.write(|tx| Ok(installed(tx, 43, tenant))).unwrap();
    let changes = f.plan(&[seen(1, "api")], true);
    assert_matches!(changes[..], [Change::Restore { repo: known, .. }] if known == repo);
}

#[test]
fn nobody_but_an_administrator_adds_follows_or_releases() {
    let mut f = fixture();
    let user = UserId::new();
    f.write(|tx| provisioning::insert_human(tx, user, "mallory", false, NOW))
        .unwrap();
    let stranger = Principal::new(user, Permissions::ALL, None, None);
    let (tenant, installation) = (f.tenant, f.installation);
    let authority = Authority::Credential {
        principal: stranger,
        stepped_up: true,
    };
    for refused in [
        f.write(|tx| forge_repos::add(tx, authority, tenant, installation, &[seen(1, "api")], NOW))
            .err(),
        f.write(|tx| forge_repos::set_follow(tx, authority, tenant, installation, true, NOW))
            .err(),
        f.write(|tx| forge_repos::release(tx, authority, tenant, installation, NOW))
            .err(),
    ] {
        assert_matches!(refused, Some(Error::Forbidden), "{refused:?}");
    }
}

#[test]
fn what_the_pages_read_is_an_index_range() {
    let f = fixture();
    for (sql, index) in [
        (forge_repos::HELD_SQL, "source_bindings_by_forge"),
        (&*intake::records_sql(), "deliveries_by_repo"),
    ] {
        let mut stmt = f
            .conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap();
        let unbound = vec![rusqlite::types::Value::Null; stmt.parameter_count()];
        let plan: Vec<String> = stmt
            .query_map(rusqlite::params_from_iter(unbound), |r| r.get(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(plan.iter().any(|step| step.contains(index)), "{plan:?}");
        assert!(
            !plan.iter().any(|step| step.starts_with("SCAN")),
            "{plan:?}"
        );
    }
}
