use sentinel_auth::secret::Secret;
use sentinel_core::{
    InstallationId, RepoId, TenantId, UnixMillis, UserId,
    auth::{Namespace, Permissions as P, Principal, Role},
};
use sentinel_store::{
    Durability, Error, Store,
    auth::{self, NamespaceKind},
    local_auth::{self, Event, Login, Policy},
    registration::{
        self, Admission, Applicant, Authority, DeploymentPolicy, InstallationBinding, Opened,
        Opens, Refusal, Registration, Terms,
    },
    sign_in, views,
};

const PASSWORD: &[u8] = b"an acceptable member password";

fn at(ms: i64) -> UnixMillis {
    UnixMillis(ms)
}

struct Fixture {
    _dir: tempfile::TempDir,
    store: Store,
    root: UserId,
    admin: Principal,
    tenant: TenantId,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap();
    let root =
        local_auth::bootstrap(&store, "root", "Root", b"an operator password", at(0)).unwrap();
    let admin = Principal::new(root, P::ALL, None, None);
    let tenant = TenantId::new();
    store
        .writer()
        .write(move |tx| {
            auth::create_namespace(
                tx,
                admin,
                tenant,
                Namespace::parse("acme").unwrap(),
                NamespaceKind::Organization,
                at(1),
            )
        })
        .unwrap();
    Fixture {
        _dir: dir,
        store,
        root,
        admin,
        tenant,
    }
}

impl Fixture {
    fn second_admin(&self) {
        let (admin, tenant, root) = (self.admin, self.tenant, self.root);
        self.store
            .writer()
            .write(move |tx| auth::set_membership(tx, admin, tenant, root, Role::TenantAdmin))
            .unwrap();
    }

    fn set_registration(&self, registration: Registration) {
        let admin = self.admin;
        let policy = DeploymentPolicy {
            registration,
            ..self.store.read(registration::policy).unwrap()
        };
        self.store
            .writer()
            .write(move |tx| registration::set_policy(tx, stepped(admin), policy, at(2)))
            .unwrap();
    }

    fn invite(&self, terms: Terms<'static>) -> registration::Invitation {
        let admin = self.admin;
        self.store
            .writer()
            .write(move |tx| registration::invite(tx, Authority::credential(admin), terms, at(3)))
            .unwrap()
    }

    fn apply_local(&self, username: &'static str, invitation: Option<&Secret>) -> Admission {
        registration::register(
            &self.store,
            Applicant::Local {
                display_name: "A Member",
                username,
                password: PASSWORD,
            },
            invitation,
            at(10),
        )
        .unwrap()
    }

    fn events(&self) -> Vec<Event> {
        self.store
            .read(|conn| local_auth::recent_audit(conn, 100))
            .unwrap()
            .into_iter()
            .map(|r| r.event)
            .collect()
    }
}

fn stepped(principal: Principal) -> Authority {
    Authority::Credential {
        principal,
        stepped_up: true,
    }
}

fn admitted(admission: Admission) -> UserId {
    match admission {
        Admission::Admitted(user) => user,
        other => panic!("expected admission, got {other:?}"),
    }
}

#[test]
fn the_default_policy_is_invite_only_and_an_uninvited_application_is_refused() {
    let f = fixture();
    let policy = f.store.read(registration::policy).unwrap();
    assert_eq!(policy.registration, Registration::InviteOnly);
    assert_eq!(
        policy.installation_binding,
        InstallationBinding::TenantAdmins
    );

    assert!(matches!(
        f.apply_local("member", None),
        Admission::Refused(Refusal::InvitationRequired)
    ));
    let accounts: i64 = f
        .store
        .read(|conn| {
            conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
                .map_err(Error::from)
        })
        .unwrap();
    assert_eq!(accounts, 1, "only the bootstrapped admin exists");
    assert!(f.events().contains(&Event::RegistrationRefused));
}

#[test]
fn an_invitation_admits_once_and_only_once() {
    let f = fixture();
    let invitation = f.invite(Terms::default());
    let user = admitted(f.apply_local("member", Some(&invitation.secret)));

    assert!(matches!(
        local_auth::login(&f.store, "member", PASSWORD, Policy::default(), at(20)).unwrap(),
        Login::Accepted(_)
    ));

    assert!(matches!(
        f.apply_local("second", Some(&invitation.secret)),
        Admission::Refused(Refusal::InvitationUnusable)
    ));
    assert!(matches!(
        f.apply_local("third", Some(&Secret::generate())),
        Admission::Refused(Refusal::InvitationUnusable)
    ));
    let records = f
        .store
        .read(|conn| registration::invitations(conn, Authority::credential(f.admin), None, 10))
        .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].id, invitation.id);
    assert!(records[0].redeemed && !records[0].revoked);
    let _ = user;
}

#[test]
fn invitations_expire_are_revocable_and_are_bounded_at_creation() {
    let f = fixture();
    let expiring = f.invite(Terms {
        lifetime_ms: 1_000,
        ..Terms::default()
    });
    assert_eq!(expiring.expires.0, 1_003);
    assert!(matches!(
        registration::register(
            &f.store,
            Applicant::Local {
                display_name: "Late",
                username: "late",
                password: PASSWORD,
            },
            Some(&expiring.secret),
            at(1_003),
        )
        .unwrap(),
        Admission::Refused(Refusal::InvitationUnusable)
    ));

    let revoked = f.invite(Terms::default());
    let admin = f.admin;
    let id = revoked.id;
    f.store
        .writer()
        .write(move |tx| {
            registration::revoke_invitation(tx, Authority::credential(admin), id, at(5))
        })
        .unwrap();
    assert!(matches!(
        f.apply_local("member", Some(&revoked.secret)),
        Admission::Refused(Refusal::InvitationUnusable)
    ));

    for lifetime in [0, -1, registration::MAX_INVITATION_MS + 1] {
        let refused = f.store.writer().write(move |tx| {
            registration::invite(
                tx,
                Authority::credential(admin),
                Terms {
                    lifetime_ms: lifetime,
                    ..Terms::default()
                },
                at(6),
            )
            .map(|_| ())
        });
        assert!(matches!(
            refused,
            Err(Error::InvalidInput("invitation lifetime"))
        ));
    }
}

#[test]
fn an_invitation_can_bind_a_tenant_role_and_a_verified_identity() {
    let f = fixture();
    let bound = f.invite(Terms {
        tenant: Some(f.tenant),
        role: Some(Role::Operator),
        identity: Some(("github", "4242")),
        lifetime_ms: registration::DEFAULT_INVITATION_MS,
    });

    assert!(matches!(
        f.apply_local("member", Some(&bound.secret)),
        Admission::Refused(Refusal::InvitationUnusable)
    ));
    let wrong = registration::register(
        &f.store,
        Applicant::External {
            tenant: None,
            display_name: "Impostor",
            provider: "github",
            subject: "9999",
        },
        Some(&bound.secret),
        at(10),
    )
    .unwrap();
    assert!(matches!(
        wrong,
        Admission::Refused(Refusal::InvitationUnusable)
    ));

    let user = admitted(
        registration::register(
            &f.store,
            Applicant::External {
                tenant: None,
                display_name: "The Octocat",
                provider: "github",
                subject: "4242",
            },
            Some(&bound.secret),
            at(11),
        )
        .unwrap(),
    );
    let role: i64 = f
        .store
        .read(move |conn| {
            conn.query_row(
                "SELECT role FROM memberships WHERE tenant_id = ?1 AND user_id = ?2",
                rusqlite::params![f.tenant.as_bytes(), user.as_bytes()],
                |r| r.get(0),
            )
            .map_err(Error::from)
        })
        .unwrap();
    assert_eq!(role, Role::Operator as i64);
    assert!(matches!(
        sign_in::complete(&f.store, "github", "4242", None, Policy::default(), at(12)).unwrap(),
        sign_in::Outcome::SignedIn(_)
    ));
}

#[test]
fn approval_required_creates_a_pending_account_that_holds_nothing() {
    let f = fixture();
    f.set_registration(Registration::ApprovalRequired);
    let user = match f.apply_local("member", None) {
        Admission::Pending(user) => user,
        other => panic!("expected pending, got {other:?}"),
    };

    assert!(matches!(
        local_auth::login(&f.store, "member", PASSWORD, Policy::default(), at(20)).unwrap(),
        Login::Rejected
    ));
    let refused = f.store.writer().write(move |tx| {
        local_auth::issue_session(tx, user, Policy::default(), at(21)).map(|_| ())
    });
    assert!(matches!(refused, Err(Error::Sqlite(_))));

    let pending = f
        .store
        .read(|conn| registration::pending(conn, Authority::credential(f.admin), 10))
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].user, user);
    assert_eq!(pending[0].display_name, "A Member");
    assert_eq!(pending[0].email, None);

    let admin = f.admin;
    f.store
        .writer()
        .write(move |tx| registration::approve(tx, Authority::credential(admin), user, at(22)))
        .unwrap();
    assert!(matches!(
        local_auth::login(&f.store, "member", PASSWORD, Policy::default(), at(23)).unwrap(),
        Login::Accepted(_)
    ));
    assert!(
        f.store
            .read(|conn| registration::pending(conn, Authority::credential(f.admin), 10))
            .unwrap()
            .is_empty()
    );
    let again = f
        .store
        .writer()
        .write(move |tx| registration::approve(tx, Authority::credential(admin), user, at(24)));
    assert!(matches!(again, Err(Error::NotFound)));
}

#[test]
fn rejection_ends_access_and_keeps_the_identity_claimed() {
    let f = fixture();
    f.set_registration(Registration::ApprovalRequired);
    let user = match f.apply_local("member", None) {
        Admission::Pending(user) => user,
        other => panic!("expected pending, got {other:?}"),
    };
    let admin = f.admin;
    f.store
        .writer()
        .write(move |tx| registration::approve(tx, Authority::credential(admin), user, at(20)))
        .unwrap();
    let issued =
        match local_auth::login(&f.store, "member", PASSWORD, Policy::default(), at(21)).unwrap() {
            Login::Accepted(issued) => issued,
            _ => panic!("login"),
        };

    f.store
        .writer()
        .write(move |tx| registration::reject(tx, stepped(admin), user, at(22)))
        .unwrap();
    assert!(matches!(
        f.store
            .read(|conn| local_auth::authenticate(conn, &issued.session, at(23))),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        local_auth::login(&f.store, "member", PASSWORD, Policy::default(), at(24)).unwrap(),
        Login::Rejected
    ));
    assert!(matches!(
        f.apply_local("member", None),
        Admission::Refused(Refusal::AlreadyRegistered)
    ));
    let revive = f.store.writer().write(move |tx| {
        tx.execute(
            "UPDATE users SET active = 1 WHERE id = ?1",
            [user.as_bytes()],
        )?;
        Ok(())
    });
    assert!(matches!(revive, Err(Error::Sqlite(_))));
}

#[test]
fn closing_registration_refuses_everyone_new_and_locks_nobody_out() {
    let f = fixture();
    let invitation = f.invite(Terms::default());
    let member = admitted(f.apply_local("member", Some(&invitation.secret)));

    f.set_registration(Registration::Closed);
    let spare = f.invite(Terms::default());
    assert!(matches!(
        f.apply_local("second", Some(&spare.secret)),
        Admission::Refused(Refusal::RegistrationClosed)
    ));
    assert!(matches!(
        f.apply_local("third", None),
        Admission::Refused(Refusal::RegistrationClosed)
    ));

    assert!(matches!(
        local_auth::login(&f.store, "member", PASSWORD, Policy::default(), at(30)).unwrap(),
        Login::Accepted(_)
    ));
    let session = f
        .store
        .writer()
        .write(move |tx| local_auth::issue_session(tx, member, Policy::default(), at(31)))
        .unwrap();
    let session = f
        .store
        .read(|conn| local_auth::authenticate(conn, &session.session, at(32)))
        .unwrap();
    let session = local_auth::Session {
        stepped_up: Some(at(33)),
        ..session
    };
    let stepped = sentinel_store::auth::Authority::Credential {
        principal: session.principal(),
        stepped_up: true,
    };
    sign_in::link(&f.store, stepped, "github", "4242", None, at(33)).unwrap();
    assert!(matches!(
        sign_in::complete(&f.store, "github", "4242", None, Policy::default(), at(34)).unwrap(),
        sign_in::Outcome::SignedIn(_)
    ));
}

#[test]
fn only_a_platform_admin_sets_policy_approves_or_rejects() {
    let f = fixture();
    let invitation = f.invite(Terms::default());
    let member = admitted(f.apply_local("member", Some(&invitation.secret)));
    let theirs = Principal::new(member, P::ALL, None, None);

    let refused = f.store.writer().write(move |tx| {
        registration::set_policy(
            tx,
            stepped(theirs),
            DeploymentPolicy {
                registration: Registration::ApprovalRequired,
                installation_binding: InstallationBinding::TenantAdmins,
            },
            at(20),
        )
    });
    assert!(matches!(refused, Err(Error::Forbidden)));
    assert_eq!(
        f.store.read(registration::policy).unwrap().registration,
        Registration::InviteOnly
    );

    let refused = f
        .store
        .writer()
        .write(move |tx| registration::approve(tx, Authority::credential(theirs), member, at(21)));
    assert!(matches!(refused, Err(Error::Forbidden)));
    let refused = f
        .store
        .writer()
        .write(move |tx| registration::reject(tx, Authority::credential(theirs), member, at(22)));
    assert!(matches!(refused, Err(Error::Forbidden)));
    assert!(matches!(
        f.store
            .read(move |conn| registration::pending(conn, Authority::credential(theirs), 10)),
        Err(Error::Forbidden)
    ));

    let narrowed = Principal::new(f.root, P::REPOSITORY, None, None);
    let refused = f.store.writer().write(move |tx| {
        registration::approve(tx, Authority::credential(narrowed), member, at(23))
    });
    assert!(matches!(refused, Err(Error::Forbidden)));
}

#[test]
fn a_tenant_admin_may_invite_only_into_the_tenant_they_administer() {
    let f = fixture();
    let invitation = f.invite(Terms {
        tenant: Some(f.tenant),
        role: Some(Role::TenantAdmin),
        ..Terms::default()
    });
    let member = admitted(f.apply_local("member", Some(&invitation.secret)));
    let theirs = Principal::new(member, P::ALL, None, None);

    let their_invite = f
        .store
        .writer()
        .write(move |tx| {
            registration::invite(
                tx,
                Authority::credential(theirs),
                Terms {
                    tenant: Some(f.tenant),
                    role: Some(Role::Reader),
                    ..Terms::default()
                },
                at(20),
            )
        })
        .unwrap();
    assert!(matches!(
        f.apply_local("reader", Some(&their_invite.secret)),
        Admission::Admitted(_)
    ));

    let refused = f.store.writer().write(move |tx| {
        registration::invite(tx, Authority::credential(theirs), Terms::default(), at(21))
            .map(|_| ())
    });
    assert!(matches!(refused, Err(Error::Forbidden)));
    let other = TenantId::new();
    let admin = f.admin;
    f.store
        .writer()
        .write(move |tx| {
            auth::create_namespace(
                tx,
                admin,
                other,
                Namespace::parse("other").unwrap(),
                NamespaceKind::Organization,
                at(22),
            )
        })
        .unwrap();
    let refused = f.store.writer().write(move |tx| {
        registration::invite(
            tx,
            Authority::credential(theirs),
            Terms {
                tenant: Some(other),
                role: Some(Role::Reader),
                ..Terms::default()
            },
            at(23),
        )
        .map(|_| ())
    });
    assert!(matches!(refused, Err(Error::Forbidden)));
}

#[test]
fn an_installation_is_known_but_inactive_until_an_authorized_binding_exists() {
    let f = fixture();
    let admin = f.admin;
    let installation = f
        .store
        .writer()
        .write(move |tx| {
            registration::record_installation(
                tx,
                sentinel_store::github_app::stand_in(tx)?,
                "12345",
                "acme",
                at(20),
            )
        })
        .unwrap();

    assert_eq!(
        f.store
            .read(|conn| registration::installation_tenant(
                conn,
                sentinel_store::github_app::stand_in_id(),
                "12345"
            ))
            .unwrap(),
        None
    );
    let again = f
        .store
        .writer()
        .write(move |tx| {
            registration::record_installation(
                tx,
                sentinel_store::github_app::stand_in(tx)?,
                "12345",
                "acme",
                at(21),
            )
        })
        .unwrap();
    assert_eq!(again, installation);
    assert!(matches!(
        f.store.read(|conn| registration::installation_tenant(
            conn,
            sentinel_store::github_app::stand_in_id(),
            "99999"
        )),
        Err(Error::NotFound)
    ));

    f.store
        .writer()
        .write(move |tx| registration::bind_installation(tx, admin, installation, f.tenant, at(22)))
        .unwrap();
    assert_eq!(
        f.store
            .read(|conn| registration::installation_tenant(
                conn,
                sentinel_store::github_app::stand_in_id(),
                "12345"
            ))
            .unwrap(),
        Some(f.tenant)
    );

    let other = TenantId::new();
    f.store
        .writer()
        .write(move |tx| {
            auth::create_namespace(
                tx,
                admin,
                other,
                Namespace::parse("other").unwrap(),
                NamespaceKind::Organization,
                at(23),
            )
        })
        .unwrap();
    let refused = f
        .store
        .writer()
        .write(move |tx| registration::bind_installation(tx, admin, installation, other, at(24)));
    assert!(matches!(refused, Err(Error::Conflict)));
    f.store
        .writer()
        .write(move |tx| registration::unbind_installation_trusted(tx, installation, at(25)))
        .unwrap();
    assert_eq!(
        f.store
            .read(|conn| registration::installation_tenant(
                conn,
                sentinel_store::github_app::stand_in_id(),
                "12345"
            ))
            .unwrap(),
        None
    );
    f.store
        .writer()
        .write(move |tx| registration::bind_installation(tx, admin, installation, other, at(26)))
        .unwrap();
    assert!(f.events().contains(&Event::InstallationBound));
    assert!(f.events().contains(&Event::InstallationUnbound));
}

#[test]
fn binding_requires_administering_that_tenant_and_the_policy_to_allow_it() {
    let f = fixture();
    let admin = f.admin;
    let invitation = f.invite(Terms {
        tenant: Some(f.tenant),
        role: Some(Role::TenantAdmin),
        ..Terms::default()
    });
    let member = admitted(f.apply_local("member", Some(&invitation.secret)));
    let theirs = Principal::new(member, P::ALL, None, None);
    let outsider = admitted({
        let invitation = f.invite(Terms::default());
        f.apply_local("outsider", Some(&invitation.secret))
    });
    let outsiders = Principal::new(outsider, P::ALL, None, None);
    let installation = f
        .store
        .writer()
        .write(move |tx| {
            registration::record_installation(
                tx,
                sentinel_store::github_app::stand_in(tx)?,
                "12345",
                "acme",
                at(20),
            )
        })
        .unwrap();

    let refused = f.store.writer().write(move |tx| {
        registration::bind_installation(tx, outsiders, installation, f.tenant, at(21))
    });
    assert!(matches!(refused, Err(Error::Forbidden)));

    f.store
        .writer()
        .write(move |tx| {
            registration::bind_installation(tx, theirs, installation, f.tenant, at(22))
        })
        .unwrap();
    f.store
        .writer()
        .write(move |tx| registration::unbind_installation_trusted(tx, installation, at(23)))
        .unwrap();

    let policy = DeploymentPolicy {
        installation_binding: InstallationBinding::SuperAdminOnly,
        ..f.store.read(registration::policy).unwrap()
    };
    f.store
        .writer()
        .write(move |tx| registration::set_policy(tx, stepped(admin), policy, at(24)))
        .unwrap();
    let refused = f.store.writer().write(move |tx| {
        registration::bind_installation(tx, theirs, installation, f.tenant, at(25))
    });
    assert!(matches!(refused, Err(Error::Forbidden)));
    f.store
        .writer()
        .write(move |tx| registration::bind_installation(tx, admin, installation, f.tenant, at(26)))
        .unwrap();
    // A guessed installation identifier is not a discovery channel.
    let refused = f.store.writer().write(move |tx| {
        registration::bind_installation(tx, admin, InstallationId::new(), f.tenant, at(27))
    });
    assert!(matches!(refused, Err(Error::Conflict)));
}

#[test]
fn admission_decisions_are_audited_and_spent_invitations_are_purged() {
    let f = fixture();
    let invitation = f.invite(Terms::default());
    f.apply_local("member", Some(&invitation.secret));
    f.apply_local("member", Some(&invitation.secret));

    let events = f.events();
    for expected in [
        Event::PolicyChanged,
        Event::InvitationCreated,
        Event::InvitationRedeemed,
        Event::RegistrationAdmitted,
        Event::RegistrationRefused,
    ] {
        if expected == Event::PolicyChanged {
            continue;
        }
        assert!(events.contains(&expected), "{expected:?} missing");
    }
    let records = f
        .store
        .read(|conn| local_auth::recent_audit(conn, 100))
        .unwrap();
    let refused = records
        .iter()
        .find(|r| r.event == Event::RegistrationRefused)
        .unwrap();
    assert_eq!(refused.detail.as_deref(), Some("InvitationUnusable"));

    let live = f.invite(Terms::default());
    let purge = |now: i64| registration::purge_expired_invitations(&f.store, at(now), 10).unwrap();
    let forgotten = 3 + registration::DEFAULT_INVITATION_MS + registration::INVITATION_RETAIN_MS;
    assert_eq!(purge(forgotten - 1), 0);
    assert!(matches!(
        f.apply_local("second", Some(&live.secret)),
        Admission::Admitted(_)
    ));
    assert_eq!(purge(forgotten), 2, "nothing about either one is kept");
}

#[test]
fn a_stranger_refused_by_policy_costs_no_hash_and_cannot_grow_the_audit_trail() {
    let f = fixture();
    let refused = || {
        // Too short to be hashed: only a refusal that comes first answers with the policy.
        registration::register(
            &f.store,
            Applicant::Local {
                display_name: "Stranger",
                username: "stranger",
                password: b"short",
            },
            None,
            at(10),
        )
        .unwrap()
    };
    for _ in 0..40 {
        assert!(matches!(
            refused(),
            Admission::Refused(Refusal::InvitationRequired)
        ));
    }
    let rows = f
        .events()
        .iter()
        .filter(|event| **event == Event::RegistrationRefused)
        .count();
    assert!((1..=10).contains(&rows), "{rows} rows for 40 attempts");
}

fn delegated_invitation(f: &Fixture) -> (UserId, Principal, registration::Invitation) {
    let invitation = f.invite(Terms {
        tenant: Some(f.tenant),
        role: Some(Role::TenantAdmin),
        ..Terms::default()
    });
    let dev = admitted(f.apply_local("dev", Some(&invitation.secret)));
    let theirs = Principal::new(dev, P::REPOSITORY.union(P::TENANT_ADMIN), None, None);
    let tenant = f.tenant;
    let backdoor = f
        .store
        .writer()
        .write(move |tx| {
            registration::invite(
                tx,
                Authority::credential(theirs),
                Terms {
                    tenant: Some(tenant),
                    role: Some(Role::TenantAdmin),
                    ..Terms::default()
                },
                at(11),
            )
        })
        .unwrap();
    (dev, theirs, backdoor)
}

fn redeems(f: &Fixture, username: &'static str, invitation: &registration::Invitation) -> bool {
    match f.apply_local(username, Some(&invitation.secret)) {
        Admission::Admitted(_) => true,
        Admission::Refused(Refusal::InvitationUnusable) => false,
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn an_invitation_dies_with_its_inviters_membership() {
    let f = fixture();
    let (dev, _, backdoor) = delegated_invitation(&f);
    let (admin, tenant) = (f.admin, f.tenant);
    f.second_admin();
    f.store
        .writer()
        .write(move |tx| auth::remove_membership(tx, admin, tenant, dev, at(12)))
        .unwrap();
    assert!(!redeems(&f, "mallory", &backdoor));
}

#[test]
fn an_invitation_dies_with_its_inviters_suspension() {
    let f = fixture();
    let (dev, _, backdoor) = delegated_invitation(&f);
    let admin = f.admin;
    f.store
        .writer()
        .write(move |tx| local_auth::set_active(tx, stepped(admin), dev, false, at(12)))
        .unwrap();
    assert!(!redeems(&f, "mallory", &backdoor));
    f.store
        .writer()
        .write(move |tx| local_auth::set_active(tx, stepped(admin), dev, true, at(13)))
        .unwrap();
    assert!(redeems(&f, "mallory", &backdoor));
}

#[test]
fn an_invitation_dies_with_its_inviters_downgrade_to_reader() {
    let f = fixture();
    let (dev, _, backdoor) = delegated_invitation(&f);
    let (admin, tenant) = (f.admin, f.tenant);
    f.second_admin();
    f.store
        .writer()
        .write(move |tx| auth::set_membership(tx, admin, tenant, dev, Role::Reader))
        .unwrap();
    assert!(!redeems(&f, "mallory", &backdoor));
    let still_admin = fixture();
    let (_, _, kept) = delegated_invitation(&still_admin);
    assert!(redeems(&still_admin, "friend", &kept));
}

#[test]
fn a_tenantless_invitation_dies_with_super_admin_demotion() {
    let f = fixture();
    let invitation = f.invite(Terms::default());
    let other = admitted(f.apply_local("other-admin", Some(&invitation.secret)));
    f.store
        .writer()
        .write(move |tx| local_auth::set_super_admin(tx, Authority::HostLocal, other, true, at(11)))
        .unwrap();
    let theirs = Principal::new(other, P::ALL, None, None);
    let minted = f
        .store
        .writer()
        .write(move |tx| {
            registration::invite(tx, Authority::credential(theirs), Terms::default(), at(12))
        })
        .unwrap();
    f.store
        .writer()
        .write(move |tx| {
            local_auth::set_super_admin(tx, Authority::HostLocal, other, false, at(13))
        })
        .unwrap();
    assert!(!redeems(&f, "mallory", &minted));
    let host = f
        .store
        .writer()
        .write(move |tx| registration::invite(tx, Authority::HostLocal, Terms::default(), at(14)))
        .unwrap();
    assert!(redeems(&f, "operator", &host));
}

/// Rejecting an approved account needs the same step-up as suspending it; a pending one does not.
#[test]
fn rejecting_an_approved_account_needs_step_up() {
    let f = fixture();
    let invitation = f.invite(Terms::default());
    let member = admitted(f.apply_local("member", Some(&invitation.secret)));
    let admin = f.admin;
    let refused = f
        .store
        .writer()
        .write(move |tx| registration::reject(tx, Authority::credential(admin), member, at(20)));
    assert!(matches!(refused, Err(Error::StepUpRequired)), "{refused:?}");
    assert!(matches!(
        local_auth::login(&f.store, "member", PASSWORD, Policy::default(), at(21)).unwrap(),
        Login::Accepted(_)
    ));
    f.store
        .writer()
        .write(move |tx| registration::reject(tx, stepped(admin), member, at(22)))
        .unwrap();

    f.set_registration(Registration::ApprovalRequired);
    let pending = match f.apply_local("applicant", None) {
        Admission::Pending(user) => user,
        other => panic!("expected pending, got {other:?}"),
    };
    f.store
        .writer()
        .write(move |tx| registration::reject(tx, Authority::credential(admin), pending, at(23)))
        .unwrap();
}

fn host_local_invitation(f: &Fixture, role: Role) -> registration::Invitation {
    let tenant = f.tenant;
    f.store
        .writer()
        .write(move |tx| {
            registration::invite(
                tx,
                Authority::HostLocal,
                Terms {
                    tenant: Some(tenant),
                    role: Some(role),
                    ..Terms::default()
                },
                at(3),
            )
        })
        .unwrap()
}

fn memberships_of(f: &Fixture, user: UserId) -> i64 {
    f.store
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM memberships WHERE user_id = ?1",
                [user.as_bytes()],
                |r| r.get(0),
            )?)
        })
        .unwrap()
}

// A host-local command must not be a way for a platform administrator to join a tenant without the
// step-up and audited reason that `set_membership_as` demands.
#[test]
fn a_host_local_invitation_is_not_a_way_for_a_platform_administrator_to_join_a_tenant() {
    let f = fixture();
    let invitation = host_local_invitation(&f, Role::TenantAdmin);
    let outcome =
        registration::accept_invitation(&f.store, f.root, None, &invitation.secret, None, at(20))
            .unwrap();
    assert_eq!(outcome, registration::Accepted::Unusable);
    assert_eq!(memberships_of(&f, f.root), 0);
    assert!(
        !f.events().contains(&Event::InvitationRedeemed),
        "a refused acceptance spends nothing"
    );

    // The invitation is still there for the person it was issued for.
    let dev = admitted(f.apply_local("dev", Some(&f.invite(Terms::default()).secret)));
    let outcome =
        registration::accept_invitation(&f.store, dev, None, &invitation.secret, None, at(21))
            .unwrap();
    assert_eq!(outcome, registration::Accepted::Joined(f.tenant));
    assert_eq!(memberships_of(&f, dev), 1);
}

// The audited route stays open: an invitation issued under a credential (the API applies the override rules
// a tenant administrator's, is delegated authority and is honoured for any account.
#[test]
fn an_invitation_issued_through_a_credential_still_admits_a_platform_administrator() {
    let f = fixture();
    let invitation = f.invite(Terms {
        tenant: Some(f.tenant),
        role: Some(Role::Reader),
        ..Terms::default()
    });
    let outcome =
        registration::accept_invitation(&f.store, f.root, None, &invitation.secret, None, at(20))
            .unwrap();
    assert_eq!(outcome, registration::Accepted::Joined(f.tenant));
}

#[test]
fn redeeming_an_invitation_moves_the_tenants_authorization_epoch() {
    let f = fixture();
    f.second_admin();
    let epoch = || {
        f.store
            .read(|c| sentinel_store::tenancy::epoch(c, f.tenant))
            .unwrap()
    };
    let start = epoch();

    // An invitation to no tenant grants no membership, so it moves nothing.
    let unwelcome = f.invite(Terms::default());
    admitted(f.apply_local("nobody", Some(&unwelcome.secret)));
    assert_eq!(epoch(), start, "a tenantless invitation changed no access");

    let tenant = f.tenant;
    let invitation = f.invite(Terms {
        tenant: Some(tenant),
        role: Some(Role::Reader),
        ..Terms::default()
    });
    let member = admitted(f.apply_local("member", Some(&invitation.secret)));
    assert!(
        epoch() > start,
        "a membership granted by redemption moves the epoch, as an administrator's grant does"
    );

    // Presenting another invitation while already a member joins nothing, so it moves nothing.
    let joined = epoch();
    let spare = f.invite(Terms {
        tenant: Some(tenant),
        role: Some(Role::Operator),
        ..Terms::default()
    });
    assert_eq!(
        registration::accept_invitation(&f.store, member, None, &spare.secret, None, at(30))
            .unwrap(),
        registration::Accepted::AlreadyMember
    );
    assert_eq!(epoch(), joined);
}

#[test]
fn an_invitation_opens_repositories_with_the_membership_and_never_later() {
    let f = fixture();
    f.second_admin();
    let (admin, tenant) = (f.admin, f.tenant);
    let (one, two) = (RepoId::new(), RepoId::new());
    f.store
        .writer()
        .write(move |tx| {
            auth::create_repo(tx, admin, tenant, one, "one", at(2))?;
            auth::create_repo(tx, admin, tenant, two, "two", at(2))
        })
        .unwrap();
    let open = |role: Role, names: Option<&'static [&'static str]>, access: P| {
        f.store.writer().write(move |tx| {
            let terms = Terms {
                tenant: Some(tenant),
                role: Some(role),
                ..Terms::default()
            };
            let authority = Authority::credential(admin);
            let invitation = registration::invite(tx, authority, terms, at(3))?;
            let names: Option<Vec<String>> =
                names.map(|names| names.iter().map(|name| (*name).to_owned()).collect());
            let opens = names.as_deref().map_or(Opens::All, Opens::Named);
            registration::open_with_invitation(
                tx,
                authority,
                tenant,
                invitation.id,
                opens,
                access,
            )?;
            Ok(invitation)
        })
    };
    let sees = |user: UserId| -> Vec<(String, P)> {
        let who = Principal::new(user, P::ALL, None, None);
        f.store
            .read(|c| views::member_repos(c, who, tenant, user, None, 100))
            .unwrap()
            .1
            .into_iter()
            .map(|(name, access)| (name, access.granted))
            .collect()
    };
    let named = open(Role::Reader, Some(&["two", "two"]), P::READ).unwrap();
    let all = open(Role::Operator, None, P::READ.union(P::RUN)).unwrap();
    assert!(matches!(
        open(Role::Reader, Some(&["two", "three"]), P::READ),
        Err(Error::NotFound)
    ));
    for refused in [
        open(Role::TenantAdmin, None, P::READ),
        open(Role::Reader, Some(&[]), P::READ),
        open(Role::Reader, None, P::NONE),
        open(Role::Reader, None, P::ALL),
    ] {
        assert!(matches!(refused, Err(Error::InvalidInput(_))));
    }
    let records = f
        .store
        .read(|c| registration::invitations(c, Authority::credential(admin), Some(tenant), 10))
        .unwrap();
    assert_eq!(records.len(), 2, "a refused one leaves nothing");
    let opened = |id| {
        let record = records.iter().find(|record| record.id == id).unwrap();
        record.opened.clone().unwrap()
    };
    assert_eq!(
        opened(named.id),
        Opened {
            all: false,
            count: 1,
            names: vec!["two".into()],
            permissions: P::READ
        }
    );
    assert!(opened(all.id).all);

    let reader = admitted(f.apply_local("reader", Some(&named.secret)));
    assert_eq!(sees(reader), [("two".to_owned(), P::READ)]);
    // One that is there by the time of joining is among all of them; a later one is given by hand.
    let (three, four) = (RepoId::new(), RepoId::new());
    let add = |repo: RepoId, name: &'static str| {
        f.store
            .writer()
            .write(move |tx| auth::create_repo(tx, admin, tenant, repo, name, at(9)))
            .unwrap()
    };
    add(three, "three");
    let operator = admitted(f.apply_local("operator", Some(&all.secret)));
    add(four, "four");
    let run = P::READ.union(P::RUN);
    assert_eq!(
        sees(operator),
        ["one", "three", "two"].map(|name| (name.to_owned(), run))
    );

    f.store
        .writer()
        .write(|tx| {
            let changed = tx.execute("UPDATE invitation_repos SET permissions = 7", []);
            assert!(changed.is_err(), "terms do not change");
            Ok(())
        })
        .unwrap();
    let late =
        UnixMillis(3 + registration::DEFAULT_INVITATION_MS + registration::INVITATION_RETAIN_MS);
    registration::purge_expired_invitations(&f.store, late, 10).unwrap();
    let left: i64 = f
        .store
        .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM invitation_repos", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(left, 0);
    assert_eq!(sees(reader).len(), 1);
}

// A commit waits for the disk, which whoever asked can measure from outside.
#[test]
fn an_application_waits_for_the_disk_whether_or_not_its_address_is_taken() {
    let f = fixture();
    f.set_registration(Registration::ApprovalRequired);
    let root = f.root;
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE users SET email = 'taken@example.com', email_verified_ms = 1 WHERE id = ?1",
                [root.as_bytes()],
            )?;
            Ok(())
        })
        .unwrap();
    let file = rusqlite::Connection::open(f._dir.path().join("metadata.sqlite")).unwrap();
    let version = || -> i64 {
        file.pragma_query_value(None, "data_version", |r| r.get(0))
            .unwrap()
    };
    // More than the audit trail keeps in one window.
    for attempt in 0..9 {
        let before = version();
        let answer = registration::register_with(
            &f.store,
            Applicant::Email {
                display_name: "A Member",
                email: "taken@example.com",
                password: PASSWORD,
            },
            None,
            None,
            at(30 + attempt),
        )
        .unwrap();
        std::assert_matches!(answer, Admission::Refused(Refusal::AlreadyRegistered));
        assert_ne!(version(), before, "attempt {attempt}");
    }
}
