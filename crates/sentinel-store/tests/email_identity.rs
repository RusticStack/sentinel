use std::sync::Arc;

use rusqlite::params;
use sentinel_auth::{sealed::Key, secret::Secret};
use sentinel_core::{
    InstallationId, TenantId, UnixMillis, UserId,
    auth::{Namespace, Permissions as P, Principal, Role},
};
use sentinel_store::{
    Durability, Error, Store,
    auth::{self, NamespaceKind},
    email::{self, Claimant, Confirmation, Requested},
    local_auth::{self, Event, Login, Policy},
    registration::{self, Accepted, Admission, Applicant, Authority, Refusal, Terms},
    reseal,
};

const PASSWORD: &[u8] = b"an acceptable member password";
const TTL: i64 = email::VERIFICATION_TTL_MS;

fn at(ms: i64) -> UnixMillis {
    UnixMillis(ms)
}

struct Fixture {
    dir: tempfile::TempDir,
    store: Store,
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
        dir,
        store,
        admin,
        tenant,
    }
}

impl Fixture {
    fn key(&self) -> Arc<Key> {
        let path = self.dir.path().join("master.key");
        if !path.exists() {
            Key::create(&path).unwrap();
        }
        Arc::new(Key::load(&path).unwrap())
    }

    fn admission(&self) -> Secret {
        let admin = self.admin;
        self.store
            .writer()
            .write(move |tx| {
                registration::invite(tx, Authority::credential(admin), Terms::default(), at(2))
            })
            .unwrap()
            .secret
    }

    fn sign_up(&self, address: &str, invitation: &Secret, key: Option<Arc<Key>>) -> Admission {
        registration::register_with(
            &self.store,
            Applicant::Email {
                display_name: "New Person",
                email: address,
                password: PASSWORD,
            },
            Some(invitation),
            key,
            at(10),
        )
        .unwrap()
    }

    fn user_of(&self, admission: Admission) -> UserId {
        match admission {
            Admission::Admitted(user) => user,
            other => panic!("expected admission, got {other:?}"),
        }
    }

    fn link(&self, user: UserId, address: Option<&'static str>, now: i64) -> Secret {
        self.store
            .writer()
            .write(move |tx| email::issue_link(tx, Authority::HostLocal, user, address, at(now)))
            .unwrap()
            .secret
    }

    fn confirm(&self, secret: &Secret, now: i64) -> Confirmation {
        self.confirm_with(secret, PASSWORD, now)
    }

    fn confirm_with(&self, secret: &Secret, password: &[u8], now: i64) -> Confirmation {
        let claimant = Claimant {
            password: Some(password),
            ..Claimant::default()
        };
        email::confirm(&self.store, secret, claimant, Policy::default(), at(now)).unwrap()
    }

    fn sign_in(&self, identifier: &str) -> bool {
        matches!(
            local_auth::login(&self.store, identifier, PASSWORD, Policy::default(), at(50))
                .unwrap(),
            Login::Accepted(_)
        )
    }

    fn role_in(&self, tenant: TenantId, user: UserId) -> i64 {
        self.store
            .read(|conn| {
                conn.query_row(
                    "SELECT COALESCE((SELECT role FROM memberships
                      WHERE tenant_id = ?1 AND user_id = ?2), 0)",
                    params![tenant.as_bytes(), user.as_bytes()],
                    |r| r.get(0),
                )
                .map_err(Error::from)
            })
            .unwrap()
    }

    fn address_of(&self, user: UserId) -> Option<(String, bool)> {
        self.store
            .read(|conn| email::account_email(conn, user))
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

    fn email_invitation(&self, address: &'static str) -> registration::Invited {
        let (admin, tenant) = (self.admin, self.tenant);
        self.store
            .writer()
            .write(move |tx| {
                registration::invite_by_email(
                    tx,
                    Authority::credential(admin),
                    Terms {
                        tenant: Some(tenant),
                        role: Some(Role::Reader),
                        ..Terms::default()
                    },
                    address,
                    None,
                    at(3),
                )
            })
            .unwrap()
    }
}

#[test]
fn an_address_signs_in_only_after_it_is_verified_and_in_any_spelling() {
    let f = fixture();
    let invitation = f.admission();
    let user = f.user_of(f.sign_up("Ana.Lima@Example.COM", &invitation, None));

    assert_eq!(
        f.address_of(user),
        Some(("ana.lima@example.com".to_owned(), false))
    );
    assert!(!f.sign_in("ana.lima@example.com"));

    let link = f.link(user, None, 20);
    assert!(matches!(
        f.confirm(&link, 21),
        Confirmation::Verified { joined: None, .. }
    ));
    assert_eq!(
        f.address_of(user),
        Some(("ana.lima@example.com".to_owned(), true))
    );
    assert!(f.sign_in("ana.lima@example.com"));
    assert!(f.sign_in("  ANA.LIMA@example.com"));
    assert!(!f.sign_in("someone.else@example.com"));
    let username = f
        .store
        .read(|conn| local_auth::username_of(conn, user))
        .unwrap()
        .unwrap();
    assert!(username.starts_with("user-") && !username.contains('@'));
    assert!(f.sign_in(&username));
    assert!(f.events().contains(&Event::EmailVerified));
}

#[test]
fn an_existing_username_account_adds_and_verifies_an_address() {
    let f = fixture();
    let invitation = f.admission();
    let user = f.user_of(
        match registration::register(
            &f.store,
            Applicant::Local {
                display_name: "Old Timer",
                username: "oldtimer",
                password: PASSWORD,
            },
            Some(&invitation),
            at(5),
        )
        .unwrap()
        {
            admitted @ Admission::Admitted(_) => admitted,
            other => panic!("{other:?}"),
        },
    );
    assert_eq!(f.address_of(user), None);
    assert!(f.sign_in("oldtimer"));

    let requested = f
        .store
        .writer()
        .write(move |tx| email::request(tx, None, user, "Old@Example.com", None, at(10)))
        .unwrap();
    assert_eq!(requested, Requested::Undelivered, "no Resend key, no queue");
    assert!(!f.sign_in("old@example.com"), "a claim is not an identity");

    let link = f.link(user, None, 11);
    assert!(matches!(
        f.confirm(&link, 12),
        Confirmation::Verified { .. }
    ));
    assert!(f.sign_in("old@example.com"));
    assert!(f.sign_in("oldtimer"), "the username account keeps working");
}

#[test]
fn a_verification_link_is_single_use_and_expires() {
    let f = fixture();
    let user = f.user_of(f.sign_up("one@example.com", &f.admission(), None));

    let first = f.link(user, None, 20);
    let second = f.link(user, None, 30);
    assert_eq!(f.confirm(&first, 31), Confirmation::Refused);
    assert!(matches!(
        f.confirm(&second, 32),
        Confirmation::Verified { .. }
    ));
    assert_eq!(f.confirm(&second, 33), Confirmation::Refused);

    let other = f.user_of(f.sign_up("two@example.com", &f.admission(), None));
    let link = f.link(other, None, 100);
    assert_eq!(f.confirm(&link, 100 + TTL), Confirmation::Refused);
    assert_eq!(f.confirm(&Secret::generate(), 101), Confirmation::Refused);
    assert_eq!(
        f.address_of(other),
        Some(("two@example.com".to_owned(), false))
    );
}

#[test]
fn only_the_digest_of_a_token_is_stored() {
    let f = fixture();
    let user = f.user_of(f.sign_up("digest@example.com", &f.admission(), None));
    let link = f.link(user, None, 20);
    let mut text = String::new();
    link.expose(&mut text);
    let stored: Vec<Vec<u8>> = f
        .store
        .read(|conn| {
            let mut stmt = conn.prepare("SELECT token_digest FROM email_verifications")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            Ok(rows.collect::<Result<Vec<Vec<u8>>, rusqlite::Error>>()?)
        })
        .unwrap();
    assert!(stored.contains(&link.digest().0.to_vec()));
    assert!(
        stored
            .iter()
            .all(|digest| digest.len() == 32 && digest != text.as_bytes()),
        "the secret itself is never stored"
    );
}

#[test]
fn the_first_account_to_verify_an_address_owns_it_and_a_claim_alone_blocks_nobody() {
    let f = fixture();
    let squatter = f.user_of(f.sign_up("victim@example.com", &f.admission(), None));
    let owner = f.user_of(f.sign_up("victim@example.com", &f.admission(), None));
    assert_ne!(squatter, owner);

    let owners_link = f.link(owner, None, 20);
    let squatters_link = f.link(squatter, None, 21);
    assert!(matches!(
        f.confirm(&owners_link, 22),
        Confirmation::Verified { .. }
    ));
    assert_eq!(f.confirm(&squatters_link, 23), Confirmation::Refused);
    assert_eq!(f.address_of(squatter), None);
    assert_eq!(
        f.address_of(owner),
        Some(("victim@example.com".to_owned(), true))
    );

    let again = f.sign_up("VICTIM@example.com", &f.admission(), None);
    assert!(matches!(
        again,
        Admission::Refused(Refusal::AlreadyRegistered)
    ));
    let third = f.user_of(f.sign_up("third@example.com", &f.admission(), None));
    let refused = f
        .store
        .writer()
        .write(move |tx| {
            email::issue_link(
                tx,
                Authority::HostLocal,
                third,
                Some("victim@example.com"),
                at(30),
            )
        })
        .map(|_| ());
    assert!(matches!(refused, Err(Error::Conflict)));
}

impl Fixture {
    fn sign_up_with(
        &self,
        address: &str,
        password: &[u8],
        key: Option<Arc<Key>>,
        now: i64,
    ) -> UserId {
        let admission = registration::register_with(
            &self.store,
            Applicant::Email {
                display_name: "New Person",
                email: address,
                password,
            },
            Some(&self.admission()),
            key,
            at(now),
        )
        .unwrap();
        self.user_of(admission)
    }
}

const STRANGERS: &[u8] = b"a password only the stranger knows";

#[test]
fn a_link_for_a_strangers_account_gives_it_nothing_when_the_mailbox_owner_opens_it() {
    let f = fixture();
    let owner = f.user_of(f.sign_up("victim@example.com", &f.admission(), None));
    let stranger = f.sign_up_with("victim@example.com", STRANGERS, None, 11);
    let strangers_link = f.link(stranger, None, 20);
    let owners_link = f.link(owner, None, 20);

    let open = |claimant: Claimant<'_>| {
        email::confirm(
            &f.store,
            &strangers_link,
            claimant,
            Policy::default(),
            at(21),
        )
        .unwrap()
    };
    assert_eq!(open(Claimant::default()), Confirmation::NotOwner);
    assert_eq!(
        open(Claimant {
            password: Some(PASSWORD),
            signed_in: None
        }),
        Confirmation::NotOwner
    );
    assert_eq!(
        open(Claimant {
            password: None,
            signed_in: Some(owner)
        }),
        Confirmation::NotOwner
    );
    assert_eq!(
        f.address_of(stranger),
        Some(("victim@example.com".to_owned(), false))
    );

    assert!(matches!(
        f.confirm(&owners_link, 22),
        Confirmation::Verified { user, .. } if user == owner
    ));
    assert_eq!(
        f.address_of(owner),
        Some(("victim@example.com".to_owned(), true))
    );
    assert_eq!(
        f.confirm_with(&strangers_link, STRANGERS, 23),
        Confirmation::Refused
    );
}

#[test]
fn a_signed_in_account_confirms_its_own_link_without_a_password() {
    let f = fixture();
    let user = f.user_of(f.sign_up("own@example.com", &f.admission(), None));
    let link = f.link(user, None, 20);
    let claimant = Claimant {
        signed_in: Some(user),
        password: None,
    };
    assert!(matches!(
        email::confirm(&f.store, &link, claimant, Policy::default(), at(21)).unwrap(),
        Confirmation::Verified { .. }
    ));
}

#[test]
fn wrong_passwords_on_a_link_count_towards_the_accounts_lock() {
    let f = fixture();
    let user = f.user_of(f.sign_up("guess@example.com", &f.admission(), None));
    let link = f.link(user, None, 20);
    let policy = Policy::default();
    for _ in 0..policy.max_failures {
        assert_eq!(
            f.confirm_with(&link, b"not the password", 21),
            Confirmation::NotOwner
        );
    }
    assert!(matches!(
        f.confirm(&link, 22),
        Confirmation::Locked { until } if until == at(21 + policy.lockout_ms)
    ));
    assert!(matches!(
        f.confirm(&link, 21 + policy.lockout_ms),
        Confirmation::Verified { .. }
    ));
}

#[test]
fn a_resend_reaches_the_claimant_whose_password_it_carries() {
    let f = fixture();
    let key = f.key();
    email::set_delivery(&f.store, true, Some("https://ci.example.com"), at(1)).unwrap();
    let owner = f.user_of(f.sign_up("shared@example.com", &f.admission(), Some(Arc::clone(&key))));
    f.sign_up_with(
        "shared@example.com",
        STRANGERS,
        Some(Arc::clone(&key)),
        20 + email::RECIPIENT_COOLDOWN_MS,
    );
    let later = 30 + 2 * email::RECIPIENT_COOLDOWN_MS;
    let resend = |password: &[u8]| {
        email::resend_for_address(
            &f.store,
            Some(Arc::clone(&key)),
            "Shared@example.com",
            password,
            at(later),
        )
        .unwrap()
    };
    assert_eq!(resend(b"nobody's password"), Requested::Suppressed);
    assert_eq!(resend(PASSWORD), Requested::Queued);
    let due = f.store.read(|c| email::due(c, at(later), 10)).unwrap();
    let newest = due.last().expect("the resent message");
    assert!(matches!(
        f.confirm(&link_in(newest, &key), later),
        Confirmation::Verified { user, .. } if user == owner
    ));
}

#[test]
fn changing_an_address_keeps_the_old_one_until_the_new_one_is_proved() {
    let f = fixture();
    let user = f.user_of(f.sign_up("old@example.com", &f.admission(), None));
    let first = f.link(user, None, 20);
    assert!(matches!(
        f.confirm(&first, 21),
        Confirmation::Verified { .. }
    ));

    let proof = f.link(user, Some("new@example.com"), 30);
    assert_eq!(
        f.address_of(user),
        Some(("old@example.com".to_owned(), true))
    );
    assert!(f.sign_in("old@example.com"));
    assert!(!f.sign_in("new@example.com"), "trust does not transfer");

    assert!(matches!(
        f.confirm(&proof, 31),
        Confirmation::Verified { .. }
    ));
    assert_eq!(
        f.address_of(user),
        Some(("new@example.com".to_owned(), true))
    );
    assert!(f.sign_in("new@example.com"));
    assert!(
        !f.sign_in("old@example.com"),
        "the old address no longer identifies it"
    );
}

#[test]
fn resends_are_throttled_per_account_and_never_tell_an_address_apart() {
    let f = fixture();
    let user = f.user_of(f.sign_up("busy@example.com", &f.admission(), None));
    let resend = |now: i64| {
        f.store
            .writer()
            .write(move |tx| email::resend(tx, None, user, at(now)))
            .unwrap()
    };
    for second in 0..(email::RESENDS_PER_WINDOW - 1) {
        assert_eq!(resend(100 + second), Requested::Undelivered);
    }
    assert_eq!(resend(200), Requested::Throttled);
    assert_eq!(
        resend(200 + email::RESEND_WINDOW_MS + 1),
        Requested::Undelivered
    );

    // The store never refuses on the address, so the API answers the same way for every address.
    for address in ["busy@example.com", "ghost@example.com", "Ghost@Example.COM"] {
        email::resend_for_address(&f.store, None, address, PASSWORD, at(10_000_000)).unwrap();
    }
    let error = email::resend_for_address(&f.store, None, "not an address", PASSWORD, at(1));
    assert!(matches!(error, Err(Error::InvalidInput(_))));
}

#[test]
fn a_queued_message_is_sealed_delivered_once_and_its_body_deleted() {
    let f = fixture();
    let key = f.key();
    email::set_delivery(&f.store, true, Some("https://ci.example.com"), at(1)).unwrap();
    let user = f.user_of(f.sign_up("queued@example.com", &f.admission(), Some(Arc::clone(&key))));

    let due = f.store.read(|c| email::due(c, at(10), 10)).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].recipient, "queued@example.com");
    let message = due[0].open(&key).expect("the lane holds the key");
    assert!(
        message
            .body()
            .contains("https://ci.example.com/verify-email#token=")
    );

    // The readable link is never in the database, only its sealed form.
    let stored: Vec<u8> = f
        .store
        .read(|conn| {
            conn.query_row("SELECT body FROM mail_outbox", [], |r| r.get(0))
                .map_err(Error::from)
        })
        .unwrap();
    assert!(!stored.windows(10).any(|w| w == b"verify-ema"));
    let other_dir = tempfile::tempdir().unwrap();
    let other_path = other_dir.path().join("master.key");
    Key::create(&other_path).unwrap();
    assert!(due[0].open(&Key::load(&other_path).unwrap()).is_none());

    let token = message
        .body()
        .split("#token=")
        .nth(1)
        .unwrap()
        .lines()
        .next()
        .unwrap();
    let secret = Secret::parse(token).unwrap();
    assert!(matches!(
        f.confirm(&secret, 11),
        Confirmation::Verified { .. }
    ));
    let _ = user;

    let id = due[0].id;
    f.store
        .writer()
        .write(move |tx| email::delivered(tx, id, at(12)))
        .unwrap();
    assert!(
        f.store
            .read(|c| email::due(c, at(1_000_000), 10))
            .unwrap()
            .is_empty()
    );
    let body_left: Option<Vec<u8>> = f
        .store
        .read(|conn| {
            conn.query_row("SELECT body FROM mail_outbox", [], |r| r.get(0))
                .map_err(Error::from)
        })
        .unwrap();
    assert!(body_left.is_none(), "a delivered message keeps no link");
    let again = f
        .store
        .writer()
        .write(move |tx| email::delivered(tx, id, at(13)));
    assert!(matches!(again, Err(Error::Conflict)));
}

#[test]
fn a_queued_message_is_sent_after_the_key_it_was_sealed_under_is_retired() {
    let f = fixture();
    let key = f.key();
    email::set_delivery(&f.store, true, Some("https://ci.example.com"), at(1)).unwrap();
    f.sign_up("queued@example.com", &f.admission(), Some(key));
    let (path, backup) = (f.dir.path().join("master.key"), |name: &str| {
        f.dir.path().join(name)
    });
    Key::rotate(
        &path,
        sentinel_auth::sealed::KeyBackup::create(&backup("pre-rotate.key")).unwrap(),
    )
    .unwrap();
    let key = f.key();
    assert_eq!(f.store.read(reseal::key_ids).unwrap(), [1].into());
    assert_eq!(f.store.read(|c| reseal::stale(c, &key)).unwrap(), 1);

    let moved = reseal::reseal_all(&f.store, Arc::clone(&key)).unwrap();
    assert_eq!((moved.examined, moved.resealed), (1, 1));
    assert_eq!(f.store.read(|c| reseal::stale(c, &key)).unwrap(), 0);
    Key::retire(
        &path,
        sentinel_auth::sealed::KeyBackup::create(&backup("pre-retire.key")).unwrap(),
    )
    .unwrap();
    let due = f.store.read(|c| email::due(c, at(10), 10)).unwrap();
    let message = due[0]
        .open(&f.key())
        .expect("the retired key is not needed");
    assert!(message.body().contains("/verify-email#token="));
}

#[test]
fn without_delivery_or_a_key_nothing_is_queued() {
    let f = fixture();
    email::set_delivery(&f.store, true, Some("https://ci.example.com"), at(1)).unwrap();
    f.user_of(f.sign_up("nokey@example.com", &f.admission(), None));
    assert!(
        f.store
            .read(|c| email::due(c, at(10), 10))
            .unwrap()
            .is_empty()
    );
    email::set_delivery(&f.store, false, Some("https://ci.example.com"), at(2)).unwrap();
    f.user_of(f.sign_up("off@example.com", &f.admission(), Some(f.key())));
    assert!(
        f.store
            .read(|c| email::due(c, at(10), 10))
            .unwrap()
            .is_empty()
    );
    assert!(!f.store.read(email::delivery_enabled).unwrap());
    assert!(email::set_delivery(&f.store, true, None, at(3)).is_err());
}

#[test]
fn failed_delivery_backs_off_and_gives_up_without_keeping_the_link() {
    let f = fixture();
    let key = f.key();
    email::set_delivery(&f.store, true, Some("https://ci.example.com"), at(1)).unwrap();
    f.user_of(f.sign_up("flaky@example.com", &f.admission(), Some(Arc::clone(&key))));
    let id = f.store.read(|c| email::due(c, at(10), 10)).unwrap()[0].id;

    let mut now = 100;
    let mut last_wait = 0;
    for attempt in 1..email::MAX_ATTEMPTS {
        let outcome = f
            .store
            .writer()
            .write(move |tx| email::retry(tx, id, at(now), "service unreachable", 0))
            .unwrap();
        match outcome {
            email::Retry::Scheduled {
                attempts,
                next_attempt_ms,
            } => {
                assert_eq!(attempts, attempt);
                let wait = next_attempt_ms - now;
                assert!(wait >= last_wait, "backoff never shrinks");
                last_wait = wait;
                assert!(
                    f.store
                        .read(|c| email::due(c, at(now), 10))
                        .unwrap()
                        .is_empty()
                );
                now = next_attempt_ms;
                assert_eq!(
                    f.store.read(|c| email::due(c, at(now), 10)).unwrap().len(),
                    1
                );
            }
            email::Retry::GaveUp => break,
        }
    }
    let last = f
        .store
        .writer()
        .write(move |tx| email::retry(tx, id, at(now), "service unreachable", 0))
        .unwrap();
    assert_eq!(last, email::Retry::GaveUp);
    assert!(
        f.store
            .read(|c| email::due(c, at(i64::MAX / 2), 10))
            .unwrap()
            .is_empty()
    );
    assert!(f.events().contains(&Event::MailAbandoned));
    let (pending, delivered, abandoned) = f.store.read(email::counts).unwrap();
    assert_eq!((pending, delivered, abandoned), (0, 0, 1));
}

#[test]
fn a_retry_after_pushes_the_next_attempt_out_but_is_bounded() {
    let f = fixture();
    let key = f.key();
    email::set_delivery(&f.store, true, Some("https://ci.example.com"), at(1)).unwrap();
    f.user_of(f.sign_up("slow@example.com", &f.admission(), Some(Arc::clone(&key))));
    let id = f.store.read(|c| email::due(c, at(10), 10)).unwrap()[0].id;
    let wait = |retry_after_ms: i64, now: i64| match f
        .store
        .writer()
        .write(move |tx| email::retry(tx, id, at(now), "throttled", retry_after_ms))
        .unwrap()
    {
        email::Retry::Scheduled {
            next_attempt_ms, ..
        } => next_attempt_ms - now,
        email::Retry::GaveUp => panic!("gave up"),
    };
    assert_eq!(wait(120_000, 100), 120_000);
    assert!(wait(1, 200) >= email::backoff_ms(2));
    assert_eq!(wait(i64::MAX, 300), email::MAX_RETRY_AFTER_MS);
}

#[test]
fn a_mailbox_cannot_be_buried_in_messages_and_no_requester_learns_of_the_others() {
    let f = fixture();
    let key = f.key();
    email::set_delivery(&f.store, true, Some("https://ci.example.com"), at(1)).unwrap();
    for n in 0..(email::RECIPIENT_PER_WINDOW + 3) {
        let invitation = f.admission();
        let admission = registration::register_with(
            &f.store,
            Applicant::Email {
                display_name: "Spam",
                email: "victim@example.com",
                password: PASSWORD,
            },
            Some(&invitation),
            Some(Arc::clone(&key)),
            at(10 + n * (email::RECIPIENT_COOLDOWN_MS + 1)),
        )
        .unwrap();
        assert!(matches!(admission, Admission::Admitted(_)));
    }
    let queued = f.store.read(email::counts).unwrap().0;
    assert_eq!(queued, email::RECIPIENT_PER_WINDOW + 3);
    let within = |ms: i64| {
        let due = f.store.read(|c| email::due(c, at(ms), 100)).unwrap();
        due.len() as i64
    };
    let window = email::RESEND_WINDOW_MS;
    assert_eq!(within(9 + window), email::RECIPIENT_PER_WINDOW);
    assert_eq!(within(9 + 2 * window), email::RECIPIENT_PER_WINDOW + 3);
}

fn link_in(message: &email::Pending, key: &Key) -> Secret {
    let message = message.open(key).unwrap();
    let body = message.body();
    let token = body
        .split("#token=")
        .nth(1)
        .unwrap()
        .lines()
        .next()
        .unwrap();
    Secret::parse(token).unwrap()
}

#[test]
fn a_mailbox_gets_one_message_a_minute_whoever_asks_and_a_refusal_keeps_the_mailed_link() {
    let f = fixture();
    let key = f.key();
    email::set_delivery(&f.store, true, Some("https://ci.example.com"), at(1)).unwrap();
    // A stranger registers the victim's address; the sign-up queues the first message.
    let stranger =
        f.user_of(f.sign_up("victim@example.com", &f.admission(), Some(Arc::clone(&key))));
    let due = f.store.read(|c| email::due(c, at(10), 10)).unwrap();
    assert_eq!(due.len(), 1);
    let mailed = link_in(&due[0], &key);

    // Another account's message waits its turn, and asking again inside the minute adds nothing.
    let other = f.user_of(f.sign_up("victim@example.com", &f.admission(), Some(Arc::clone(&key))));
    let again = |user: UserId, now: i64| {
        let key = Arc::clone(&key);
        f.store
            .writer()
            .write(move |tx| email::resend(tx, Some(&key), user, at(now)))
            .unwrap()
    };
    let soon = 10 + email::RECIPIENT_COOLDOWN_MS - 1;
    assert_eq!(again(stranger, soon), Requested::Throttled);
    assert_eq!(again(other, soon), Requested::Throttled);
    let due = |now| f.store.read(|c| email::due(c, at(now), 10)).unwrap().len();
    assert_eq!((due(soon), due(soon + 1)), (1, 2));

    // The refused requests did not void the link already mailed.
    assert!(matches!(
        f.confirm(&mailed, soon),
        Confirmation::Verified { user, .. } if user == stranger
    ));

    // A different kind of message is not delayed by it: an invitation to the same mailbox queues.
    let invited = {
        let (admin, tenant, key) = (f.admin, f.tenant, Arc::clone(&key));
        f.store
            .writer()
            .write(move |tx| {
                registration::invite_by_email(
                    tx,
                    Authority::credential(admin),
                    Terms {
                        tenant: Some(tenant),
                        role: Some(Role::Reader),
                        ..Terms::default()
                    },
                    "victim@example.com",
                    Some(&*key),
                    at(soon),
                )
            })
            .unwrap()
    };
    assert!(invited.queued);
    assert_eq!(due(soon), 2);
}

#[test]
fn a_mailbox_may_be_written_to_again_once_the_cooldown_passes() {
    let f = fixture();
    let key = f.key();
    email::set_delivery(&f.store, true, Some("https://ci.example.com"), at(1)).unwrap();
    let user = f.user_of(f.sign_up("holder@example.com", &f.admission(), Some(Arc::clone(&key))));
    let resend = |now: i64| {
        let key = Arc::clone(&key);
        f.store
            .writer()
            .write(move |tx| email::resend(tx, Some(&key), user, at(now)))
            .unwrap()
    };
    let step = email::RECIPIENT_COOLDOWN_MS;
    assert_eq!(resend(10 + step), Requested::Queued);
    assert_eq!(resend(10 + step + 1), Requested::Throttled);
    assert_eq!(resend(10 + 2 * step + 1), Requested::Queued);
    assert_eq!(f.store.read(email::counts).unwrap().0, 3);
}

impl Fixture {
    /// Registers with an invitation issued at the same moment, so a late registration is not refused as expired.
    fn register_at(&self, address: &str, now: i64) -> UserId {
        let admin = self.admin;
        let invitation = self
            .store
            .writer()
            .write(move |tx| {
                registration::invite(tx, Authority::credential(admin), Terms::default(), at(now))
            })
            .unwrap()
            .secret;
        match registration::register_with(
            &self.store,
            Applicant::Email {
                display_name: "Late Person",
                email: address,
                password: PASSWORD,
            },
            Some(&invitation),
            None,
            at(now),
        )
        .unwrap()
        {
            Admission::Admitted(user) => user,
            other => panic!("expected admission, got {other:?}"),
        }
    }

    fn purge_unverified(&self, now: i64) -> usize {
        email::purge_unverified(&self.store, at(now), 100).unwrap()
    }

    fn row(&self, user: UserId) -> (i64, bool, Option<String>, String, bool, i64) {
        self.store
            .read(|conn| {
                conn.query_row(
                    "SELECT status, active, email, display_name,
                        EXISTS(SELECT 1 FROM local_credentials WHERE user_id = ?1),
                        (SELECT COUNT(*) FROM email_verifications WHERE user_id = ?1)
                     FROM users WHERE id = ?1",
                    [user.as_bytes()],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
                .map_err(Error::from)
            })
            .unwrap()
    }
}

#[test]
fn an_account_that_never_verified_its_address_is_retired_after_the_ttl() {
    let f = fixture();
    let stale = f.user_of(f.sign_up("stale@example.com", &f.admission(), None));
    let pending_row = f.row(stale);
    assert_eq!(pending_row.0, 1);
    assert!(pending_row.4 && pending_row.5 == 1);

    assert_eq!(f.purge_unverified(10 + email::UNVERIFIED_TTL_MS - 1), 0);
    assert_eq!(f.row(stale).2.as_deref(), Some("stale@example.com"));

    assert_eq!(f.purge_unverified(10 + email::UNVERIFIED_TTL_MS), 1);
    let (status, active, address, name, has_credential, links) = f.row(stale);
    assert_eq!((status, active), (2, false));
    assert_eq!(address, None, "the unverified address is released");
    assert_eq!(name, "expired registration");
    assert!(!has_credential && links == 0, "no password or link remains");
    assert!(!f.sign_in("stale@example.com"));

    let record = f
        .store
        .read(|c| local_auth::recent_audit(c, 100))
        .unwrap()
        .into_iter()
        .find(|r| r.event == Event::UnverifiedAccountPurged)
        .expect("the purge is audited");
    assert_eq!(record.subject, Some(stale));
    assert!(!record.host_local);
    assert!(
        !record.detail.unwrap_or_default().contains('@'),
        "the audit row never names the address"
    );

    // Once retired the row is not selected again, and the address is free to be registered.
    assert_eq!(f.purge_unverified(i64::MAX / 2), 0);
    let fresh = f.register_at("stale@example.com", 20);
    assert_eq!(f.row(fresh).2.as_deref(), Some("stale@example.com"));
}

#[test]
fn the_purge_keeps_every_account_that_verified_joined_signed_in_or_is_young() {
    let f = fixture();
    let admission = |f: &Fixture| f.admission();
    let verified = f.user_of(f.sign_up("verified@example.com", &admission(&f), None));
    let link = f.link(verified, None, 20);
    f.confirm(&link, 21);

    let (admin, tenant) = (f.admin, f.tenant);
    let team = f
        .store
        .writer()
        .write(move |tx| {
            registration::invite(
                tx,
                Authority::credential(admin),
                Terms {
                    tenant: Some(tenant),
                    role: Some(Role::Reader),
                    ..Terms::default()
                },
                at(2),
            )
        })
        .unwrap()
        .secret;
    let member = f.user_of(f.sign_up("member@example.com", &team, None));
    assert_ne!(f.role_in(f.tenant, member), 0);

    let signed_in = f.user_of(f.sign_up("session@example.com", &admission(&f), None));
    f.store
        .writer()
        .write(move |tx| local_auth::issue_session(tx, signed_in, Policy::default(), at(30)))
        .unwrap();

    let local = match registration::register(
        &f.store,
        Applicant::Local {
            display_name: "Local",
            username: "localuser",
            password: PASSWORD,
        },
        Some(&admission(&f)),
        at(10),
    )
    .unwrap()
    {
        Admission::Admitted(user) => user,
        other => panic!("{other:?}"),
    };
    // An operator's pending address claim on an ordinary account is not a never-verified registration.
    f.link(local, Some("claim@example.com"), 11);

    let young = f.register_at("young@example.com", 10 + email::UNVERIFIED_TTL_MS);

    assert_eq!(f.purge_unverified(10 + email::UNVERIFIED_TTL_MS + 1_000), 0);
    for user in [verified, member, signed_in, local, young] {
        assert_ne!(f.row(user).0, 2, "{user:?} was kept");
    }
    assert_eq!(f.row(local).2.as_deref(), Some("claim@example.com"));
    assert!(f.sign_in("verified@example.com"));
}

#[test]
fn the_purge_is_bounded_per_call_and_covers_accounts_awaiting_approval() {
    let f = fixture();
    f.store
        .writer()
        .write(move |tx| {
            registration::set_policy(
                tx,
                Authority::HostLocal,
                registration::DeploymentPolicy {
                    registration: registration::Registration::ApprovalRequired,
                    ..registration::policy(tx)?
                },
                at(3),
            )
        })
        .unwrap();
    let mut waiting = Vec::new();
    for n in 0..3 {
        let applied = registration::register_with(
            &f.store,
            Applicant::Email {
                display_name: "Waiting",
                email: &format!("waiting{n}@example.com"),
                password: PASSWORD,
            },
            None,
            None,
            at(10 + n),
        )
        .unwrap();
        match applied {
            Admission::Pending(user) => waiting.push(user),
            other => panic!("{other:?}"),
        }
    }
    let later = 10 + email::UNVERIFIED_TTL_MS + 10;
    assert_eq!(email::purge_unverified(&f.store, at(later), 2).unwrap(), 2);
    assert_eq!(email::purge_unverified(&f.store, at(later), 2).unwrap(), 1);
    assert_eq!(email::purge_unverified(&f.store, at(later), 2).unwrap(), 0);
    for user in waiting {
        assert_eq!(f.row(user).0, 2);
    }
}

#[test]
fn an_email_invitation_joins_only_when_its_mailbox_is_verified() {
    let f = fixture();
    let invited = f.email_invitation("Guest@Example.com");
    assert!(
        !invited.queued,
        "no delivery: the inviter passes the link on"
    );
    let secret = &invited.invitation.secret;

    assert!(matches!(
        f.sign_up("other@example.com", secret, None),
        Admission::Refused(Refusal::InvitationUnusable)
    ));
    let wrong_kind = registration::register(
        &f.store,
        Applicant::Local {
            display_name: "Local",
            username: "localguest",
            password: PASSWORD,
        },
        Some(secret),
        at(10),
    )
    .unwrap();
    assert!(matches!(
        wrong_kind,
        Admission::Refused(Refusal::InvitationUnusable)
    ));

    let user = match f.sign_up("guest@example.com", secret, None) {
        Admission::Pending(user) => user,
        other => panic!("an address-bound invitation admits only on proof: {other:?}"),
    };
    assert_eq!(f.role_in(f.tenant, user), 0);
    assert!(!f.sign_in("guest@example.com"));
    let link = f.link(user, None, 20);
    match f.confirm(&link, 21) {
        Confirmation::Verified { joined, .. } => assert_eq!(joined, Some(f.tenant)),
        other => panic!("{other:?}"),
    }
    assert_eq!(f.role_in(f.tenant, user), Role::Reader as i64);
    assert!(f.sign_in("guest@example.com"));
    assert!(f.events().contains(&Event::RegistrationAdmitted));

    assert!(matches!(
        f.sign_up("guest@example.com", secret, None),
        Admission::Refused(Refusal::InvitationUnusable)
    ));
    let events = f.events();
    assert!(events.contains(&Event::InvitationRedeemed));
    assert!(events.contains(&Event::InvitationCreated));
}

#[test]
fn suspending_an_account_before_confirmation_verifies_nothing_and_redeems_no_invitation() {
    let f = fixture();
    let invited = f.email_invitation("held@example.com");
    let user = match f.sign_up("held@example.com", &invited.invitation.secret, None) {
        Admission::Pending(user) => user,
        other => panic!("{other:?}"),
    };
    let link = f.link(user, None, 20);
    f.store
        .writer()
        .write(move |tx| {
            registration::approve(tx, Authority::HostLocal, user, at(21))?;
            local_auth::set_active(tx, Authority::HostLocal, user, false, at(22))
        })
        .unwrap();
    assert_eq!(f.confirm(&link, 23), Confirmation::Refused);
    assert_eq!(
        f.address_of(user),
        Some(("held@example.com".to_owned(), false))
    );
    assert_eq!(f.role_in(f.tenant, user), 0);
    assert!(!f.sign_in("held@example.com"));
    assert!(!f.events().contains(&Event::InvitationRedeemed));
    let vouched = f
        .store
        .writer()
        .write(move |tx| email::verify_host_local(tx, Authority::HostLocal, user, at(24)));
    assert!(matches!(vouched, Err(Error::NotFound)));
}

#[test]
fn an_existing_account_accepts_an_invitation_by_proving_the_mailbox() {
    let f = fixture();
    let user = f.user_of(f.sign_up("member@example.com", &f.admission(), None));
    let link = f.link(user, None, 20);
    assert!(matches!(
        f.confirm(&link, 21),
        Confirmation::Verified { .. }
    ));

    let own = f.email_invitation("member@example.com");
    let accepted =
        registration::accept_invitation(&f.store, user, None, &own.invitation.secret, None, at(30))
            .unwrap();
    assert_eq!(accepted, Accepted::Joined(f.tenant));
    assert_eq!(f.role_in(f.tenant, user), Role::Reader as i64);
    let again =
        registration::accept_invitation(&f.store, user, None, &own.invitation.secret, None, at(31))
            .unwrap();
    assert!(matches!(
        again,
        Accepted::AlreadyMember | Accepted::Unusable
    ));

    let other_invitation = f.admission();
    let old = f.user_of(
        match registration::register(
            &f.store,
            Applicant::Local {
                display_name: "Old",
                username: "oldhand",
                password: PASSWORD,
            },
            Some(&other_invitation),
            at(40),
        )
        .unwrap()
        {
            admitted @ Admission::Admitted(_) => admitted,
            other => panic!("{other:?}"),
        },
    );
    let addressed = f.email_invitation("oldhand@example.com");
    let outcome = registration::accept_invitation(
        &f.store,
        old,
        None,
        &addressed.invitation.secret,
        None,
        at(50),
    )
    .unwrap();
    assert_eq!(outcome, Accepted::VerificationSent);
    assert_eq!(f.role_in(f.tenant, old), 0, "not a member before the proof");
    let proof = f.link(old, None, 51);
    match f.confirm(&proof, 52) {
        Confirmation::Verified { joined, .. } => assert_eq!(joined, Some(f.tenant)),
        other => panic!("{other:?}"),
    }
    assert_eq!(f.role_in(f.tenant, old), Role::Reader as i64);
}

#[test]
fn an_account_with_another_verified_address_cannot_accept_an_invitation_to_a_third() {
    let f = fixture();
    let user = f.user_of(f.sign_up("mine@example.com", &f.admission(), None));
    let link = f.link(user, None, 20);
    f.confirm(&link, 21);
    let invited = f.email_invitation("elsewhere@example.com");
    let outcome = registration::accept_invitation(
        &f.store,
        user,
        None,
        &invited.invitation.secret,
        None,
        at(30),
    )
    .unwrap();
    assert_eq!(outcome, Accepted::Unusable);
    assert_eq!(f.role_in(f.tenant, user), 0);
}

#[test]
fn a_link_form_invitation_still_joins_an_existing_account_at_once() {
    let f = fixture();
    let user = f.user_of(f.sign_up("plain@example.com", &f.admission(), None));
    let (admin, tenant) = (f.admin, f.tenant);
    let invitation = f
        .store
        .writer()
        .write(move |tx| {
            registration::invite(
                tx,
                Authority::credential(admin),
                Terms {
                    tenant: Some(tenant),
                    role: Some(Role::Operator),
                    ..Terms::default()
                },
                at(5),
            )
        })
        .unwrap();
    let outcome =
        registration::accept_invitation(&f.store, user, None, &invitation.secret, None, at(6))
            .unwrap();
    assert_eq!(outcome, Accepted::Joined(f.tenant));
    assert_eq!(f.role_in(f.tenant, user), Role::Operator as i64);
    let nothing =
        registration::accept_invitation(&f.store, user, None, &Secret::generate(), None, at(7))
            .unwrap();
    assert_eq!(nothing, Accepted::Unusable);
}

#[test]
fn a_github_backed_organization_refuses_email_invitations() {
    let f = fixture();
    let tenant = f.tenant;
    f.store
        .writer()
        .write(move |tx| {
            sentinel_store::github_app::stand_in(tx)?;
            let installation: InstallationId = registration::record_installation(
                tx,
                sentinel_store::github_app::stand_in_id(),
                "424242",
                "acme",
                at(4),
            )?;
            registration::bind_installation_trusted(tx, installation, tenant, at(5))
        })
        .unwrap();
    assert!(
        f.store
            .read(|c| registration::tenant_is_github_backed(c, tenant))
            .unwrap()
    );
    let (admin, tenant) = (f.admin, f.tenant);
    let refused = f
        .store
        .writer()
        .write(move |tx| {
            registration::invite_by_email(
                tx,
                Authority::credential(admin),
                Terms {
                    tenant: Some(tenant),
                    role: Some(Role::Reader),
                    ..Terms::default()
                },
                "guest@example.com",
                None,
                at(6),
            )
        })
        .map(|_| ());
    assert!(
        matches!(refused, Err(Error::InvalidInput(_))),
        "{refused:?}"
    );
    let invitations: i64 = f
        .store
        .read(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM invitations WHERE email IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .map_err(Error::from)
        })
        .unwrap();
    assert_eq!(invitations, 0);
}

#[test]
fn an_email_invitation_requires_an_organization_a_valid_address_and_the_inviters_authority() {
    let f = fixture();
    let admin = f.admin;
    let orgless = f
        .store
        .writer()
        .write(move |tx| {
            registration::invite_by_email(
                tx,
                Authority::credential(admin),
                Terms::default(),
                "guest@example.com",
                None,
                at(3),
            )
        })
        .map(|_| ());
    assert!(matches!(orgless, Err(Error::InvalidInput(_))));
    let (tenant, admin) = (f.tenant, f.admin);
    let malformed = f
        .store
        .writer()
        .write(move |tx| {
            registration::invite_by_email(
                tx,
                Authority::credential(admin),
                Terms {
                    tenant: Some(tenant),
                    role: Some(Role::Reader),
                    ..Terms::default()
                },
                "guest at example.com",
                None,
                at(3),
            )
        })
        .map(|_| ());
    assert!(matches!(malformed, Err(Error::InvalidInput(_))));
    let member = f.user_of(f.sign_up("plain@example.com", &f.admission(), None));
    let principal = Principal::new(member, P::REPOSITORY.union(P::TENANT_ADMIN), None, None);
    let tenant = f.tenant;
    let forbidden = f
        .store
        .writer()
        .write(move |tx| {
            registration::invite_by_email(
                tx,
                Authority::credential(principal),
                Terms {
                    tenant: Some(tenant),
                    role: Some(Role::Reader),
                    ..Terms::default()
                },
                "guest@example.com",
                None,
                at(3),
            )
        })
        .map(|_| ());
    assert!(forbidden.is_err(), "an ordinary member cannot invite");
}

#[test]
fn a_revoked_email_invitation_joins_nobody() {
    let f = fixture();
    let invited = f.email_invitation("late@example.com");
    let (admin, id) = (f.admin, invited.invitation.id);
    f.store
        .writer()
        .write(move |tx| {
            registration::revoke_invitation(tx, Authority::credential(admin), id, at(4))
        })
        .unwrap();
    assert!(matches!(
        f.sign_up("late@example.com", &invited.invitation.secret, None),
        Admission::Refused(Refusal::InvitationUnusable)
    ));
}

#[test]
fn the_tenant_scoped_revoke_does_not_reach_another_tenants_invitation() {
    let f = fixture();
    let invited = f.email_invitation("scoped@example.com");
    let (admin, id) = (f.admin, invited.invitation.id);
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
                at(2),
            )
        })
        .unwrap();
    let result = f.store.writer().write(move |tx| {
        registration::revoke_tenant_invitation(tx, Authority::credential(admin), other, id, at(4))
    });
    assert!(matches!(result, Err(Error::NotFound)));
    let right = f.tenant;
    f.store
        .writer()
        .write(move |tx| {
            registration::revoke_tenant_invitation(
                tx,
                Authority::credential(admin),
                right,
                id,
                at(5),
            )
        })
        .unwrap();
}

#[test]
fn an_unknown_account_or_one_claiming_no_address_cannot_be_given_a_link() {
    let f = fixture();
    let ghost = UserId::new();
    let result = f
        .store
        .writer()
        .write(move |tx| {
            email::issue_link(
                tx,
                Authority::HostLocal,
                ghost,
                Some("a@example.com"),
                at(3),
            )
        })
        .map(|_| ());
    assert!(matches!(result, Err(Error::NotFound)));
    let invitation = f.admission();
    let local = f.user_of(
        match registration::register(
            &f.store,
            Applicant::Local {
                display_name: "No Address",
                username: "noaddress",
                password: PASSWORD,
            },
            Some(&invitation),
            at(5),
        )
        .unwrap()
        {
            admitted @ Admission::Admitted(_) => admitted,
            other => panic!("{other:?}"),
        },
    );
    let nothing = f
        .store
        .writer()
        .write(move |tx| email::issue_link(tx, Authority::HostLocal, local, None, at(6)))
        .map(|_| ());
    assert!(matches!(nothing, Err(Error::NotFound)));
}

#[test]
fn the_operator_can_vouch_for_an_address_and_only_a_platform_authority_can() {
    let f = fixture();
    let user = f.user_of(f.sign_up("vouched@example.com", &f.admission(), None));
    let nobody = Principal::new(user, P::REPOSITORY, None, None);
    let denied = f
        .store
        .writer()
        .write(move |tx| email::verify_host_local(tx, Authority::credential(nobody), user, at(10)));
    assert!(denied.is_err());
    f.store
        .writer()
        .write(move |tx| email::verify_host_local(tx, Authority::HostLocal, user, at(11)))
        .unwrap();
    assert_eq!(
        f.address_of(user),
        Some(("vouched@example.com".to_owned(), true))
    );
    assert!(f.sign_in("vouched@example.com"));
}

#[test]
fn the_cli_names_an_account_by_its_address() {
    let f = fixture();
    let user = f.user_of(f.sign_up("named@example.com", &f.admission(), None));
    let found = f
        .store
        .read(|c| email::user_by_address(c, "Named@Example.com"))
        .unwrap();
    assert_eq!(found, Some(user));
    assert_eq!(
        f.store
            .read(|c| email::user_by_address(c, "nobody@example.com"))
            .unwrap(),
        None
    );
}
