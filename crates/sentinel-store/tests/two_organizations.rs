//! Two organizations on one deployment, each with a GitHub App of its own: nothing one does shows on the other side.

use sentinel_auth::{sealed::Key, secret::Secret};
use sentinel_core::{
    GithubAppId, TenantId, UnixMillis, UserId,
    auth::{Audience, Namespace, Permissions as P, Principal, Role, Scopes},
};
use sentinel_store::{
    Durability, Error, Store,
    auth::{self, Authority, NamespaceKind},
    github_app::{self, Bound, Observed},
    github_events::{self, Event as Control},
    intake,
    local_auth::{self, Policy, Session},
    oauth, organizations,
    registration::{
        self, Accepted, DeploymentPolicy, InstallationBinding, Registration, TenantCreation, Terms,
    },
    reseal, runner_lease,
    sign_in::{self, Outcome},
};

const GITHUB: &str = "github";
/// GitHub account ids of a person in both organizations, and of one in A alone.
const BOTH: &str = "7001";
const ONLY_A: &str = "7002";

fn at(ms: i64) -> UnixMillis {
    UnixMillis(ms)
}

struct Side {
    tenant: TenantId,
    app: GithubAppId,
}

struct World {
    _dir: tempfile::TempDir,
    store: Store,
    key: Key,
    root: UserId,
    a: Side,
    b: Side,
}

fn root(user: UserId) -> Principal {
    Principal::new(user, P::ALL, None, None)
}

fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap();
    let user =
        local_auth::bootstrap(&store, "root", "Root", b"an operator password", at(0)).unwrap();
    let path = dir.path().join("master.key");
    Key::create(&path).unwrap();
    let key = Key::load(&path).unwrap();
    let side = |slug: &'static str, app_id: u64| {
        let (tenant, app) = (TenantId::new(), GithubAppId::new());
        store
            .writer()
            .write(move |tx| {
                auth::create_namespace(
                    tx,
                    root(user),
                    tenant,
                    Namespace::parse(slug).unwrap(),
                    NamespaceKind::Organization,
                    at(1),
                )
            })
            .unwrap();
        register(&store, &key, app, Some(tenant), app_id).unwrap();
        Side { tenant, app }
    };
    let (a, b) = (side("org-a", 11), side("org-b", 22));
    World {
        _dir: dir,
        store,
        key,
        root: user,
        a,
        b,
    }
}

fn register(
    store: &Store,
    key: &Key,
    id: GithubAppId,
    tenant: Option<TenantId>,
    app_id: u64,
) -> Result<(), Error> {
    let sealed = github_app::seal(key, id, app_id, "pem", Some("client secret"), Some("hook"));
    let public = github_app::Public {
        web_url: "https://github.com".into(),
        api_url: "https://api.github.com".into(),
        app_id,
        slug: format!("ci-{app_id}"),
        name: format!("CI {app_id}"),
        owner: format!("owner-{app_id}"),
        owner_id: app_id,
        html_url: format!("https://github.com/apps/ci-{app_id}"),
        client_id: Some(format!("Iv1.{app_id}")),
    };
    store
        .writer()
        .write(move |tx| github_app::store(tx, id, tenant, &public, &sealed, None, at(2)))
}

/// The same installation number under both Apps: GitHub never gives one twice, but whoever holds an App's webhook secret
/// can write any number into a delivery.
fn observed(external: u64) -> Observed<'static> {
    Observed {
        external_id: external,
        account_id: 500,
        login: "somebody",
        personal: false,
        suspended: false,
        permissions_valid: true,
        runner: sentinel_core::RunnerPermissions::ALL,
        write: sentinel_core::WritePermissions::ALL,
    }
}

impl World {
    fn bind(&self, app: GithubAppId, tenant: TenantId, external: u64) -> Result<Bound, Error> {
        let principal = root(self.root);
        self.store.writer().write(move |tx| {
            github_app::bind(tx, principal, app, tenant, &observed(external), at(10))
        })
    }

    fn invite(&self, tenant: TenantId, subject: &'static str) -> Secret {
        let principal = root(self.root);
        self.store
            .writer()
            .write(move |tx| {
                registration::invite(
                    tx,
                    Authority::Credential {
                        principal,
                        stepped_up: true,
                    },
                    Terms {
                        tenant: Some(tenant),
                        role: Some(Role::Reader),
                        identity: Some((GITHUB, subject)),
                        lifetime_ms: 1_000_000,
                    },
                    at(20),
                )
            })
            .unwrap()
            .secret
    }

    fn enter(&self, tenant: TenantId, subject: &str, now: i64) -> Option<UserId> {
        sign_in::resolve(
            &self.store,
            GITHUB,
            subject,
            "Person",
            Some(tenant),
            at(now),
        )
        .unwrap()
    }

    fn session(&self, tenant: TenantId, user: UserId, now: i64) -> Session {
        let policy = Policy::default();
        let Outcome::SignedIn(issued) = sign_in::finish(
            &self.store,
            GITHUB,
            user,
            Some(tenant),
            sign_in::Browser::default(),
            policy,
            at(now),
        )
        .unwrap() else {
            panic!("expected a session")
        };
        self.store
            .read(|c| local_auth::authenticate(c, &issued.session, at(now)))
            .unwrap()
    }
}

#[test]
fn an_organizations_app_serves_that_organization_and_no_other() {
    let w = world();
    assert!(
        matches!(w.bind(w.a.app, w.b.tenant, 1), Err(Error::Forbidden)),
        "not even a platform administrator lends an App to another organization"
    );
    assert!(matches!(
        w.bind(w.a.app, w.a.tenant, 1),
        Ok(Bound::Bound(_))
    ));
    assert!(
        matches!(w.bind(w.b.app, w.b.tenant, 1), Ok(Bound::Bound(_))),
        "an installation of another App is another installation, whatever its number"
    );
    for (side, tenant) in [(&w.a, w.a.tenant), (&w.b, w.b.tenant)] {
        assert_eq!(
            w.store
                .read(|c| registration::installation_tenant(c, side.app, "1"))
                .unwrap(),
            Some(tenant)
        );
    }
    let second = GithubAppId::new();
    assert!(matches!(
        register(&w.store, &w.key, second, Some(w.a.tenant), 33),
        Err(Error::Conflict)
    ));
    assert!(
        matches!(
            register(&w.store, &w.key, second, None, 11),
            Err(Error::Conflict)
        ),
        "one GitHub App is one organization's"
    );
}

#[test]
fn a_delivery_of_one_app_touches_nothing_of_the_other() {
    let w = world();
    w.bind(w.a.app, w.a.tenant, 1).unwrap();
    let deliver = |app: GithubAppId, delivery: &'static str| {
        w.store
            .writer()
            .write(move |tx| {
                let event = Control::Installation {
                    installation: 1,
                    disable: true,
                };
                github_events::accept(tx, app, delivery, &[7; 32], &event, at(30))
            })
            .unwrap()
    };
    let suspended = || -> bool {
        w.store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT suspended FROM installations WHERE app_id = ?1",
                    [w.a.app.as_bytes()],
                    |r| r.get(0),
                )?)
            })
            .unwrap()
    };
    assert_eq!(
        deliver(w.b.app, "same-id"),
        ("unbound_installation".into(), false)
    );
    assert!(!suspended(), "the App of B disabled an installation of A");
    assert!(matches!(
        w.store.read(|c| intake::github_target(c, w.b.app, "1", 5)),
        Err(Error::NotFound)
    ));
    // The delivery id B used says nothing about A's.
    assert_eq!(
        deliver(w.a.app, "same-id"),
        ("installation_disabled".into(), false)
    );
    assert!(suspended());
}

#[test]
fn one_lost_key_costs_one_app() {
    let w = world();
    let dir = tempfile::tempdir().unwrap();
    let lost = dir.path().join("lost.key");
    Key::create(&lost).unwrap();
    let lost = Key::load(&lost).unwrap();
    let broken = w.a.app;
    let sealed = github_app::seal(&lost, broken, 11, "pem", Some("client secret"), None);
    w.store
        .writer()
        .write(move |tx| {
            let facts = github_app::facts(tx, broken)?.unwrap();
            let public = github_app::Public {
                web_url: facts.web_url,
                api_url: facts.api_url,
                app_id: facts.app_id,
                slug: facts.slug,
                name: facts.name,
                owner: facts.owner,
                owner_id: facts.owner_id,
                html_url: facts.html_url,
                client_id: facts.client_id,
            };
            github_app::replace(tx, broken, &public, &sealed, None)
        })
        .unwrap();
    w.store.read(|c| reseal::verify_key(c, &w.key)).unwrap();
    let opened: Vec<(GithubAppId, bool, u32)> = w
        .store
        .read(|c| {
            github_app::all(c)?
                .into_iter()
                .map(|facts| {
                    let id = facts.id;
                    let app = github_app::load(c, &w.key, facts)?;
                    Ok((id, app.pem.is_some(), app.unopened))
                })
                .collect()
        })
        .unwrap();
    assert_eq!(opened.len(), 2);
    assert!(opened.contains(&(w.a.app, false, 2)));
    assert!(opened.contains(&(w.b.app, true, 0)));
    let key = std::sync::Arc::new(w.key);
    let progress = reseal::reseal_all(&w.store, key).unwrap();
    assert_eq!(progress.examined, 5, "the lost one stops no reseal");
}

#[test]
fn a_person_in_both_organizations_is_one_account_and_neither_side_sees_the_other() {
    let w = world();
    w.invite(w.a.tenant, BOTH);
    assert_eq!(
        w.enter(w.b.tenant, BOTH, 30),
        None,
        "the App of B knows nothing of an invitation to A"
    );
    let user = w.enter(w.a.tenant, BOTH, 31).expect("invited to A");
    assert_eq!(
        w.enter(w.b.tenant, BOTH, 32),
        None,
        "an account that is no member of B is answered like no account"
    );
    w.invite(w.b.tenant, BOTH);
    assert_eq!(w.enter(w.b.tenant, BOTH, 33), Some(user), "one account");
    assert_eq!(w.enter(w.a.tenant, BOTH, 34), Some(user));

    let (in_a, in_b) = (
        w.session(w.a.tenant, user, 40),
        w.session(w.b.tenant, user, 41),
    );
    for (session, own, other) in [
        (&in_a, w.a.tenant, w.b.tenant),
        (&in_b, w.b.tenant, w.a.tenant),
    ] {
        let principal = session.principal();
        assert_eq!(principal.tenant, Some(own));
        let authority = Authority::credential(principal);
        let visible = |tenant| {
            w.store
                .read(|c| {
                    Ok(oauth::code::consent_choices(c, principal)?
                        .iter()
                        .any(|t| t.tenant == tenant))
                })
                .unwrap()
        };
        assert!(visible(own));
        assert!(!visible(other));
        let identities = w
            .store
            .read(|c| sign_in::identities(c, authority, user))
            .unwrap();
        assert_eq!(
            identities.len(),
            1,
            "the link the other App made is not shown"
        );
        let sessions = w
            .store
            .read(|c| local_auth::sessions(c, authority, user, 100))
            .unwrap();
        assert_eq!(sessions.len(), 1, "nor the session it opened");
        assert_eq!(sessions[0].id, session.id);
        assert!(
            session.stepped_up_within(Policy::default(), at(42)),
            "without a password or a second factor, signing in is the proof of presence"
        );
    }
    let (foreign, authority) = (in_b.id, Authority::credential(in_a.principal()));
    assert!(matches!(
        w.store.writer().write(move |tx| local_auth::revoke_session(
            tx,
            authority,
            user,
            foreign,
            at(43)
        )),
        Err(Error::NotFound)
    ));
    assert_eq!(local_auth::logout_all(&w.store, &in_a, at(44)).unwrap(), 1);
    assert_eq!(
        w.store
            .read(|c| local_auth::sessions(c, Authority::credential(in_b.principal()), user, 100))
            .unwrap()
            .iter()
            .filter(|s| !s.revoked)
            .count(),
        1,
        "signing out everywhere in A leaves B alone"
    );
}

#[test]
fn an_identity_one_organizations_app_proved_opens_nothing_elsewhere() {
    let w = world();
    w.invite(w.a.tenant, ONLY_A);
    let user = w.enter(w.a.tenant, ONLY_A, 30).unwrap();
    // The person gives the account a password, so holding the link is no longer the only way in.
    let phc = sentinel_auth::password::hash(b"a password of their own").unwrap();
    w.store
        .writer()
        .write(move |tx| {
            local_auth::provision_credential(tx, Authority::HostLocal, user, "person", &phc, at(31))
        })
        .unwrap();
    let to_b = w.invite(w.b.tenant, ONLY_A);
    assert_eq!(
        registration::accept_invitation(&w.store, user, None, &to_b, None, at(32)).unwrap(),
        Accepted::Unusable,
        "what the App of A vouches for is no proof to B"
    );
    let theirs = w
        .enter(w.b.tenant, ONLY_A, 33)
        .expect("the invitation to B stands");
    assert_ne!(theirs, user);
    assert_eq!(w.enter(w.a.tenant, ONLY_A, 34), Some(user));
    assert!(
        !w.session(w.a.tenant, user, 35)
            .stepped_up_within(Policy::default(), at(35)),
        "an account with a password proves its presence with it"
    );
}

#[test]
fn a_confined_session_joins_no_other_organization_and_links_nothing() {
    let w = world();
    w.invite(w.a.tenant, BOTH);
    let user = w.enter(w.a.tenant, BOTH, 30).unwrap();
    let session = w.session(w.a.tenant, user, 31);
    let to_b = w.invite(w.b.tenant, BOTH);
    assert_eq!(
        registration::accept_invitation(
            &w.store,
            user,
            session.principal().tenant,
            &to_b,
            None,
            at(32)
        )
        .unwrap(),
        Accepted::Unusable
    );
    let authority = Authority::session(&session, Policy::default(), at(32));
    let approve = |tenant| {
        oauth::code::approve(
            &w.store,
            &oauth::code::Approval {
                client_id: "sentinel-cli",
                redirect_uri: "http://127.0.0.1:49152/callback",
                code_challenge: &sentinel_auth::oauth::pkce::challenge(&"v".repeat(43)),
                authority,
                scopes: Scopes::RUNS_READ,
                tenant,
                repo: None,
                audience: Audience::Api,
            },
            at(33),
        )
    };
    assert!(matches!(approve(Some(w.b.tenant)), Err(Error::Forbidden)));
    let code = approve(None).unwrap();
    let narrowed: Option<[u8; 16]> = w
        .store
        .read(|c| {
            Ok(c.query_row(
                "SELECT tenant_id FROM oauth_codes WHERE code_digest = ?1",
                [code.digest().0],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(
        narrowed.as_ref(),
        Some(w.a.tenant.as_bytes()),
        "an application it admits sees that organization alone"
    );
    assert!(matches!(
        sign_in::link(&w.store, authority, GITHUB, "9", None, at(33)),
        Err(Error::Forbidden)
    ));
}

#[test]
fn a_platform_administrator_is_an_ordinary_member_through_an_organizations_app() {
    let w = world();
    let (root_user, tenant) = (w.root, w.a.tenant);
    let session = w.session(tenant, root_user, 30);
    assert!(!session.super_admin);
    assert!(matches!(
        w.store
            .read(|c| auth::require_platform_admin(c, session.principal())),
        Err(Error::Forbidden)
    ));
}

#[test]
fn removing_an_app_gives_back_its_installations_and_leaves_the_other_app_alone() {
    let w = world();
    w.bind(w.a.app, w.a.tenant, 1).unwrap();
    w.bind(w.b.app, w.b.tenant, 2).unwrap();
    let app = w.a.app;
    w.store
        .writer()
        .write(move |tx| github_app::remove(tx, app, None, at(50)))
        .unwrap();
    assert_eq!(w.store.read(|c| github_app::facts(c, app)).unwrap(), None);
    assert_eq!(
        w.store
            .read(|c| github_app::for_tenant(c, w.a.tenant))
            .unwrap(),
        None,
        "and nothing offers the App of B instead"
    );
    let kept: i64 = w
        .store
        .read(|c| {
            Ok(c.query_row(
                "SELECT count(*) FROM github_apps WHERE id = ?1 AND (sealed_key IS NOT NULL
                    OR sealed_client_secret IS NOT NULL OR sealed_webhook_secret IS NOT NULL)",
                [app.as_bytes()],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(kept, 0, "no credential of it is kept");
    assert_eq!(
        w.store
            .read(|c| registration::installation_tenant(c, w.b.app, "2"))
            .unwrap(),
        Some(w.b.tenant)
    );
    assert!(
        w.store
            .read(|c| runner_lease::tenant_bindings(c, w.a.tenant))
            .unwrap()
            .is_empty()
    );
    register(&w.store, &w.key, GithubAppId::new(), Some(w.a.tenant), 11)
        .expect("the organization can start over with the same App");
}

#[test]
fn an_installation_of_an_organizations_app_keeps_no_name_from_anybody() {
    let w = world();
    let app = w.a.app;
    w.store
        .writer()
        .write(move |tx| {
            registration::set_policy(
                tx,
                Authority::HostLocal,
                DeploymentPolicy {
                    registration: Registration::InviteOnly,
                    tenant_creation: TenantCreation::ApprovedUsers,
                    installation_binding: InstallationBinding::SuperAdminOnly,
                },
                at(5),
            )?;
            registration::record_installation(tx, app, "77", "wanted", at(5)).map(|_| ())
        })
        .unwrap();
    w.invite(w.b.tenant, BOTH);
    let user = w.enter(w.b.tenant, BOTH, 30).unwrap();
    let person = Principal::new(user, P::REPOSITORY.union(P::TENANT_ADMIN), None, None);
    w.store
        .writer()
        .write(move |tx| {
            organizations::create_self_service(tx, person, TenantId::new(), "wanted", at(31))
        })
        .expect("the refusal would say that the name exists elsewhere");
}
