#[path = "support/cold.rs"]
mod cold;

#[path = "support/web_fixture.rs"]
mod fixture;

use std::assert_matches;

use fixture::{Fixture, PASSWORD, call};
use sentinel_auth::{secret::Secret, token};
use sentinel_core::{UnixMillis, UserId};
use sentinel_store::{
    email::{self, Confirmation},
    registration::{self, Authority, DeploymentPolicy, Registration, Terms},
};
use serde_json::{Value, json};

fn session(f: &Fixture, username: &str) -> (String, String) {
    let (status, headers, body) = call(
        &f.base,
        "POST",
        "/api/v1/login",
        Some(&json!({ "username": username, "password": PASSWORD })),
        &[],
    );
    assert_eq!(status, 200, "{body}");
    let cookie = headers
        .iter()
        .find(|(n, _)| n == "set-cookie")
        .map(|(_, v)| v.split(';').next().unwrap().to_owned())
        .unwrap();
    (cookie, body["csrf"].as_str().unwrap().to_owned())
}

fn send(
    f: &Fixture,
    method: &str,
    path: &str,
    body: Option<Value>,
    s: &(String, String),
) -> (u16, Value) {
    let (status, _, body) = call(
        &f.base,
        method,
        path,
        body.as_ref(),
        &[("cookie", &s.0), ("x-sentinel-csrf", &s.1)],
    );
    (status, body)
}

fn as_root(f: &Fixture, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
    let (status, _, body) = call(
        &f.base,
        method,
        path,
        body.as_ref(),
        &[("authorization", &f.auth)],
    );
    (status, body)
}

fn public(f: &Fixture, path: &str, body: Value) -> (u16, Value) {
    let (status, _, body) = call(&f.base, "POST", path, Some(&body), &[]);
    (status, body)
}

fn operator_link(f: &Fixture, user: UserId, address: Option<&'static str>) -> String {
    let issued = f
        .store
        .writer()
        .write(move |tx| {
            email::issue_link(tx, Authority::HostLocal, user, address, UnixMillis::now())
        })
        .unwrap();
    let mut text = String::new();
    issued.secret.expose(&mut text);
    text
}

fn verify_address(f: &Fixture, user: UserId, address: &'static str) {
    let issued = f
        .store
        .writer()
        .write(move |tx| {
            email::issue_link(
                tx,
                Authority::HostLocal,
                user,
                Some(address),
                UnixMillis::now(),
            )
        })
        .unwrap();
    assert_matches!(
        email::confirm(
            &f.store,
            &issued.secret,
            email::Claimant {
                signed_in: Some(user),
                password: None
            },
            sentinel_store::local_auth::Policy::default(),
            UnixMillis::now()
        )
        .unwrap(),
        Confirmation::Verified { .. }
    );
}

fn set_registration(f: &Fixture, registration: Registration) {
    f.store
        .writer()
        .write(move |tx| {
            registration::set_policy(
                tx,
                Authority::HostLocal,
                DeploymentPolicy {
                    registration,
                    ..registration::policy(tx)?
                },
                UnixMillis::now(),
            )
        })
        .unwrap();
}

fn accounts_claiming(f: &Fixture, address: &str) -> i64 {
    let address = address.to_owned();
    f.store
        .read(move |conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM users WHERE email = ?1",
                [&address],
                |r| r.get(0),
            )
            .map_err(sentinel_store::Error::from)
        })
        .unwrap()
}

#[test]
fn registering_a_registered_address_is_answered_like_a_new_one() {
    let f = Fixture::new(1);
    verify_address(&f, f.dana, "dana@example.com");
    let (new_status, new_body) = public(
        &f,
        "/api/v1/register",
        json!({ "email": "newcomer@example.com", "password": PASSWORD }),
    );
    let (known_status, known_body) = public(
        &f,
        "/api/v1/register",
        json!({ "email": "Dana@Example.COM", "password": PASSWORD }),
    );
    assert_eq!(new_status, 202, "{new_body}");
    assert_eq!((known_status, &known_body), (new_status, &new_body));
    assert_eq!(accounts_claiming(&f, "dana@example.com"), 1);
    assert_eq!(accounts_claiming(&f, "newcomer@example.com"), 1);
    let (status, _, _) = call(
        &f.base,
        "POST",
        "/api/v1/login",
        Some(&json!({ "username": "newcomer@example.com", "password": PASSWORD })),
        &[],
    );
    assert_eq!(status, 401);
}

#[test]
fn registration_policy_refusals_do_not_depend_on_the_address() {
    let f = Fixture::new(1);
    verify_address(&f, f.dana, "dana@example.com");
    for (policy, reason) in [
        (Registration::Closed, "registration_closed"),
        (Registration::InviteOnly, "invitation_required"),
    ] {
        set_registration(&f, policy);
        for address in ["dana@example.com", "stranger@example.com"] {
            let (status, body) = public(
                &f,
                "/api/v1/register",
                json!({ "email": address, "password": PASSWORD }),
            );
            assert_eq!(status, 403, "{body}");
            assert_eq!(body["details"]["reason"], reason);
        }
    }
    set_registration(&f, Registration::ApprovalRequired);
    let (status, _) = public(
        &f,
        "/api/v1/register",
        json!({ "email": "not an address", "password": PASSWORD }),
    );
    assert_eq!(status, 400);
}

#[test]
fn only_a_verified_address_signs_in() {
    let f = Fixture::new(1);
    verify_address(&f, f.dana, "dana@example.com");
    let login = |name: &str, password: &str| {
        call(
            &f.base,
            "POST",
            "/api/v1/login",
            Some(&json!({ "username": name, "password": password })),
            &[],
        )
        .0
    };
    assert_eq!(login("Dana@Example.com", PASSWORD), 200);
    assert_eq!(login("dana", PASSWORD), 200, "the username keeps working");
    assert_eq!(login("dana@example.com", "wrong password"), 401);
    assert_eq!(login("nobody@example.com", PASSWORD), 401);

    let rui = session(&f, "rui");
    let (status, body) = send(
        &f,
        "POST",
        "/api/v1/me/email",
        Some(json!({ "email": "rui@example.com" })),
        &rui,
    );
    assert_eq!(status, 202, "{body}");
    assert_eq!(login("rui@example.com", PASSWORD), 401);
    let (_, me) = send(&f, "GET", "/api/v1/me", None, &rui);
    assert_eq!(me["email"], "rui@example.com");
    assert_eq!(me["email_verified"], false);
}

#[test]
fn a_verification_link_works_once_and_a_bad_one_is_one_answer() {
    let f = Fixture::new(1);
    let rui = session(&f, "rui");
    send(
        &f,
        "POST",
        "/api/v1/me/email",
        Some(json!({ "email": "rui@example.com" })),
        &rui,
    );
    let link = operator_link(&f, f.rui, None);

    // The mailbox alone is not the account: the link stays good, and gives nothing yet.
    for body in [
        json!({ "token": link }),
        json!({ "token": link, "password": "wrong password" }),
    ] {
        let (status, body) = public(&f, "/api/v1/email/verify", body);
        assert_eq!(status, 403, "{body}");
        assert_eq!(body["details"]["reason"], "not_owner");
    }
    let (_, me) = send(&f, "GET", "/api/v1/me", None, &rui);
    assert_eq!(me["email_verified"], false);
    let (status, body) = public(
        &f,
        "/api/v1/email/verify",
        json!({ "token": link, "password": PASSWORD }),
    );
    assert_eq!((status, &body["verified"]), (200, &json!(true)), "{body}");
    let (_, me) = send(&f, "GET", "/api/v1/me", None, &rui);
    assert_eq!(me["email_verified"], true);

    let replay = public(&f, "/api/v1/email/verify", json!({ "token": link }));
    let mut never_issued = String::new();
    Secret::generate().expose(&mut never_issued);
    let unknown = public(&f, "/api/v1/email/verify", json!({ "token": never_issued }));
    let malformed = public(&f, "/api/v1/email/verify", json!({ "token": "nope" }));
    assert_eq!(replay.0, 400);
    for other in [&unknown, &malformed] {
        assert_eq!(other.0, replay.0);
        assert_eq!(other.1["code"], replay.1["code"]);
        assert_eq!(other.1["message"], replay.1["message"]);
    }
}

#[test]
fn a_link_mailed_for_a_strangers_sign_up_does_not_give_them_the_address() {
    let f = Fixture::new(1);
    let (status, body) = public(
        &f,
        "/api/v1/register",
        json!({ "email": "victim@example.com", "password": "a password only the stranger knows" }),
    );
    assert_eq!(status, 202, "{body}");
    let stranger = f
        .store
        .read(|c| email::user_by_address(c, "victim@example.com"))
        .unwrap()
        .unwrap();
    let link = operator_link(&f, stranger, None);

    // The mailbox owner opens it: anonymous, with their own password, and signed in as themselves.
    let rui = session(&f, "rui");
    let (anonymous, _) = public(&f, "/api/v1/email/verify", json!({ "token": link }));
    let (own_password, _) = public(
        &f,
        "/api/v1/email/verify",
        json!({ "token": link, "password": PASSWORD }),
    );
    let (signed_in, _) = send(
        &f,
        "POST",
        "/api/v1/email/verify",
        Some(json!({ "token": link })),
        &rui,
    );
    assert_eq!((anonymous, own_password, signed_in), (403, 403, 403));
    let held = f
        .store
        .read(move |c| email::account_email(c, stranger))
        .unwrap();
    assert_eq!(held, Some(("victim@example.com".to_owned(), false)));

    let applications = as_root(&f, "GET", "/api/v1/admin/registrations", None).1;
    let row = applications["pending"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["user"] == stranger.to_string())
        .expect("the application is listed");
    assert_eq!(
        (row["email"].as_str(), row["email_verified"].as_bool()),
        (Some("victim@example.com"), Some(false)),
        "the approver sees the claimed address"
    );
}

#[test]
fn the_public_mail_routes_refuse_a_foreign_origin() {
    let f = Fixture::new(1);
    for (path, body) in [
        (
            "/api/v1/register",
            json!({ "email": "x@example.com", "password": PASSWORD }),
        ),
        (
            "/api/v1/email/resend",
            json!({ "email": "x@example.com", "password": PASSWORD }),
        ),
        ("/api/v1/email/verify", json!({ "token": "abc" })),
    ] {
        let (status, _, answer) = call(
            &f.base,
            "POST",
            path,
            Some(&body),
            &[("origin", "https://evil.example")],
        );
        assert_eq!(status, 403, "{path}");
        assert_eq!(answer["details"]["reason"], "wrong_origin", "{path}");
    }
    assert_eq!(accounts_claiming(&f, "x@example.com"), 0);
}

#[test]
fn resend_answers_the_same_for_a_pending_and_an_unknown_address() {
    let f = Fixture::new(1);
    let rui = session(&f, "rui");
    send(
        &f,
        "POST",
        "/api/v1/me/email",
        Some(json!({ "email": "rui@example.com" })),
        &rui,
    );
    let pending = public(
        &f,
        "/api/v1/email/resend",
        json!({ "email": "rui@example.com", "password": PASSWORD }),
    );
    let unknown = public(
        &f,
        "/api/v1/email/resend",
        json!({ "email": "ghost@example.com", "password": PASSWORD }),
    );
    assert_eq!(pending.0, 202);
    assert_eq!(pending, unknown);
}

#[test]
fn an_account_cannot_quietly_take_an_address_another_account_verified() {
    let f = Fixture::new(1);
    verify_address(&f, f.dana, "dana@example.com");
    let rui = session(&f, "rui");

    let (status, _, _) = call(
        &f.base,
        "POST",
        "/api/v1/me/email",
        Some(&json!({ "email": "rui@example.com" })),
        &[("authorization", &f.auth)],
    );
    assert_eq!(status, 400);
    let (status, _, _) = call(
        &f.base,
        "POST",
        "/api/v1/me/email",
        Some(&json!({ "email": "rui@example.com" })),
        &[("cookie", &rui.0)],
    );
    assert_eq!(status, 403);

    let (own, own_body) = send(
        &f,
        "POST",
        "/api/v1/me/email",
        Some(json!({ "email": "rui@example.com" })),
        &rui,
    );
    let (taken, taken_body) = send(
        &f,
        "POST",
        "/api/v1/me/email",
        Some(json!({ "email": "dana@example.com" })),
        &rui,
    );
    assert_eq!((own, &own_body), (taken, &taken_body));
    let (_, me) = send(&f, "GET", "/api/v1/me", None, &rui);
    // Claimed like an address nobody has, until the link that never comes proves it.
    assert_eq!(
        (&me["email"], &me["email_verified"]),
        (&json!("dana@example.com"), &json!(false))
    );

    let mut throttled = false;
    for _ in 0..(email::RESENDS_PER_WINDOW + 2) {
        let (status, _) = send(&f, "POST", "/api/v1/me/email/resend", None, &rui);
        if status == 429 {
            throttled = true;
            break;
        }
        assert_eq!(status, 202);
    }
    assert!(throttled, "the per-account resend allowance is enforced");
}

#[test]
fn changing_a_verified_address_leaves_the_old_one_in_force_until_the_new_one_is_proved() {
    let f = Fixture::new(1);
    verify_address(&f, f.dana, "dana@example.com");
    let dana = session(&f, "dana");
    let (status, body) = send(
        &f,
        "POST",
        "/api/v1/me/email",
        Some(json!({ "email": "dana.new@example.com" })),
        &dana,
    );
    assert_eq!(status, 202, "{body}");
    let (_, me) = send(&f, "GET", "/api/v1/me", None, &dana);
    assert_eq!(
        (me["email"].as_str(), me["email_verified"].as_bool()),
        (Some("dana@example.com"), Some(true))
    );
    let login = |name: &str| {
        call(
            &f.base,
            "POST",
            "/api/v1/login",
            Some(&json!({ "username": name, "password": PASSWORD })),
            &[],
        )
        .0
    };
    assert_eq!(login("dana@example.com"), 200);
    assert_eq!(
        login("dana.new@example.com"),
        401,
        "trust does not transfer"
    );

    let link = operator_link(&f, f.dana, None);
    let (status, _) = send(
        &f,
        "POST",
        "/api/v1/email/verify",
        Some(json!({ "token": link })),
        &dana,
    );
    assert_eq!(status, 200);
    assert_eq!(login("dana.new@example.com"), 200);
    assert_eq!(login("dana@example.com"), 401);
}

#[test]
fn an_organization_administrator_invites_by_email_and_a_member_cannot() {
    let f = Fixture::new(1);
    let (status, body) = as_root(
        &f,
        "POST",
        "/api/v1/tenants/acme/invitations",
        Some(json!({ "email": "Guest@Example.com", "role": "operator", "expires_in_secs": 3600 })),
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(
        body["delivery"], "link",
        "no Resend key: the inviter passes the link on"
    );
    assert_eq!(body["role"], "operator");
    assert!(token::parse(body["token"].as_str().unwrap()).is_some());
    let id = body["id"].as_str().unwrap().to_owned();

    let (status, listing) = as_root(&f, "GET", "/api/v1/tenants/acme/invitations", None);
    assert_eq!(status, 200);
    let row = &listing["invitations"][0];
    assert_eq!(
        (row["email"].as_str(), row["state"].as_str()),
        (Some("guest@example.com"), Some("pending"))
    );
    assert!(!listing.to_string().contains("sntl_"));

    assert_eq!(row["repositories"], Value::Null);
    let (status, body) = as_root(
        &f,
        "POST",
        "/api/v1/tenants/acme/invitations",
        Some(
            json!({ "email": "all@example.com", "repositories": "all", "access": ["read", "run"] }),
        ),
    );
    assert_eq!(status, 201, "{body}");
    let (_, listing) = as_root(&f, "GET", "/api/v1/tenants/acme/invitations", None);
    let all = listing["invitations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["email"] == "all@example.com")
        .unwrap();
    assert_eq!(
        all["repositories"],
        json!({ "all": true, "count": 0, "names": [], "access": ["read", "run"] })
    );

    // An invited administrator can make more of them, so a bearer credential cannot create one.
    let (status, body) = as_root(
        &f,
        "POST",
        "/api/v1/tenants/acme/invitations",
        Some(json!({ "email": "boss@example.com", "role": "admin" })),
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["details"]["step_up"], true);

    let dana = session(&f, "dana");
    let (status, _) = send(
        &f,
        "POST",
        "/api/v1/tenants/acme/invitations",
        Some(json!({ "email": "x@example.com" })),
        &dana,
    );
    assert!(status == 403 || status == 404, "{status}");
    for bad in [
        json!({ "email": "not an address" }),
        json!({ "email": "ok@example.com", "role": "owner" }),
        json!({ "email": "ok@example.com", "expires_in_secs": 0 }),
        json!({ "email": "ok@example.com", "access": ["read"] }),
        json!({ "email": "ok@example.com", "repositories": "some" }),
        json!({ "email": "ok@example.com", "repositories": [] }),
        json!({ "email": "ok@example.com", "repositories": "all", "access": ["own"] }),
        json!({ "email": "ok@example.com", "expires_in_secs": 99999999 }),
    ] {
        let (status, _) = as_root(&f, "POST", "/api/v1/tenants/acme/invitations", Some(bad));
        assert_eq!(status, 400);
    }

    let (status, _) = as_root(
        &f,
        "DELETE",
        &format!("/api/v1/tenants/beta/invitations/{id}"),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = as_root(
        &f,
        "DELETE",
        &format!("/api/v1/tenants/acme/invitations/{id}"),
        None,
    );
    assert_eq!(status, 200);
    let (_, listing) = as_root(&f, "GET", "/api/v1/tenants/acme/invitations", None);
    let states: Vec<&Value> = listing["invitations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["id"] == *id)
        .map(|row| &row["state"])
        .collect();
    assert_eq!(states, ["revoked"]);
}

#[test]
fn an_organization_that_sent_its_invitations_of_the_hour_is_told_when_the_next_can_go() {
    let f = Fixture::new(1);
    let invite = |slug: &str, n: i64| {
        as_root(
            &f,
            "POST",
            &format!("/api/v1/tenants/{slug}/invitations"),
            Some(json!({ "email": format!("guest-{n}@example.com") })),
        )
    };
    for n in 0..registration::EMAIL_INVITES_PER_HOUR {
        let (status, body) = invite("acme", n);
        assert_eq!(status, 201, "{body}");
    }
    let (status, body) = invite("acme", 99);
    assert_eq!(status, 429, "{body}");
    assert_eq!(body["details"]["reason"], "invitation_limit");
    assert_eq!(
        body["message"],
        "an organization can send 50 invitations an hour"
    );
    let wait = body["details"]["retry_after_ms"].as_i64().unwrap();
    assert!((50 * 60_000..=60 * 60_000).contains(&wait), "{wait}");
    let (status, body) = invite("beta", 99);
    assert_eq!(status, 201, "the limit is each organization's own: {body}");
}

#[test]
fn people_are_invited_by_email_beside_an_app_but_not_beside_members_from_github() {
    let f = Fixture::new(1);
    let beta = f.beta;
    f.store
        .writer()
        .write(move |tx| {
            let installation = registration::record_installation(
                tx,
                sentinel_store::github_app::stand_in(tx)?,
                "8675309",
                "beta-org",
                UnixMillis::now(),
            )?;
            registration::bind_installation_trusted(tx, installation, beta, UnixMillis::now())
        })
        .unwrap();
    let invite = |address: &str| {
        as_root(
            &f,
            "POST",
            "/api/v1/tenants/beta/invitations",
            Some(json!({ "email": address })),
        )
    };
    let (status, body) = invite("friend@example.com");
    assert_eq!(status, 201, "{body}");
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE tenants SET membership_source = 1 WHERE id = ?1",
                [beta.as_bytes()],
            )?;
            Ok(())
        })
        .unwrap();
    let (status, body) = invite("guest@example.com");
    assert_eq!(status, 400, "{body}");
    assert!(body["message"].as_str().unwrap().contains("GitHub"));
    let (status, _) = as_root(
        &f,
        "POST",
        "/api/v1/tenants/acme/invitations",
        Some(json!({ "email": "guest@example.com" })),
    );
    assert_eq!(status, 201);
}

#[test]
fn a_signed_in_account_accepts_an_invitation_and_an_addressed_one_waits_for_the_mailbox() {
    let f = Fixture::new(1);
    let rui = session(&f, "rui");
    let joined = |f: &Fixture| -> Vec<String> {
        let (_, body) = send(f, "GET", "/api/v1/tenants", None, &rui);
        body["tenants"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["slug"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(joined(&f), vec!["acme".to_owned()]);

    let beta = f.beta;
    let plain = f
        .store
        .writer()
        .write(move |tx| {
            registration::invite(
                tx,
                Authority::HostLocal,
                Terms {
                    tenant: Some(beta),
                    role: Some(sentinel_core::auth::Role::Reader),
                    ..Terms::default()
                },
                UnixMillis::now(),
            )
        })
        .unwrap();
    let (status, body) = send(
        &f,
        "POST",
        "/api/v1/invitations/accept",
        Some(json!({ "token": token::format(&plain.secret) })),
        &rui,
    );
    assert_eq!(
        (status, body["status"].as_str(), body["tenant"].as_str()),
        (200, Some("joined"), Some("beta")),
        "{body}"
    );
    assert!(joined(&f).contains(&"beta".to_owned()));
    for secret in [
        token::format(&plain.secret),
        token::format(&Secret::generate()),
        "nonsense".to_owned(),
    ] {
        let (status, _) = send(
            &f,
            "POST",
            "/api/v1/invitations/accept",
            Some(json!({ "token": secret })),
            &rui,
        );
        assert_eq!(status, 404);
    }
}

#[test]
fn the_list_of_invitations_says_whose_each_is() {
    let f = Fixture::new(1);
    let acme = f.acme;
    f.store
        .writer()
        .write(move |tx| {
            registration::invite(
                tx,
                Authority::HostLocal,
                Terms {
                    tenant: Some(acme),
                    role: Some(sentinel_core::auth::Role::Reader),
                    identity: Some(("github", "6161")),
                    ..Terms::default()
                },
                UnixMillis::now(),
            )
        })
        .unwrap();
    let (status, body) = as_root(&f, "GET", "/api/v1/tenants/acme/invitations", None);
    assert_eq!(status, 200, "{body}");
    let all = body["invitations"].as_array().unwrap();
    assert!(all.len() > 1, "others are for whoever has the link");
    let accounts: Vec<&str> = all
        .iter()
        .filter_map(|each| each["github_account"].as_str())
        .collect();
    assert_eq!(accounts, ["6161"]);
}

#[test]
fn an_email_invitation_joins_when_its_mailbox_is_proved() {
    let f = Fixture::new(1);
    let (status, body) = as_root(
        &f,
        "POST",
        "/api/v1/tenants/beta/invitations",
        Some(json!({ "email": "rui@example.com" })),
    );
    assert_eq!(status, 201, "{body}");
    let secret = body["token"].as_str().unwrap().to_owned();

    let rui = session(&f, "rui");
    let (status, body) = send(
        &f,
        "POST",
        "/api/v1/invitations/accept",
        Some(json!({ "token": secret })),
        &rui,
    );
    assert_eq!(
        (status, body["status"].as_str()),
        (202, Some("verification_sent")),
        "{body}"
    );
    let (_, tenants) = send(&f, "GET", "/api/v1/tenants", None, &rui);
    assert!(
        !tenants.to_string().contains("beta"),
        "nothing is granted before the mailbox is proved"
    );

    let link = operator_link(&f, f.rui, None);
    let (status, body) = send(
        &f,
        "POST",
        "/api/v1/email/verify",
        Some(json!({ "token": link })),
        &rui,
    );
    assert_eq!((status, &body["joined"]), (200, &json!(true)), "{body}");
    let (_, tenants) = send(&f, "GET", "/api/v1/tenants", None, &rui);
    assert!(tenants.to_string().contains("beta"));
}

#[test]
fn sign_up_with_an_email_invitation_for_another_address_is_refused() {
    let f = Fixture::new(1);
    let (_, body) = as_root(
        &f,
        "POST",
        "/api/v1/tenants/acme/invitations",
        Some(json!({ "email": "guest@example.com" })),
    );
    let secret = body["token"].as_str().unwrap().to_owned();
    set_registration(&f, Registration::InviteOnly);
    let (status, body) = public(
        &f,
        "/api/v1/register",
        json!({ "email": "intruder@example.com", "password": PASSWORD, "invitation": secret }),
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(accounts_claiming(&f, "intruder@example.com"), 0);
    let (status, body) = public(
        &f,
        "/api/v1/register",
        json!({ "email": "guest@example.com", "password": PASSWORD, "invitation": secret }),
    );
    assert_eq!(status, 202, "{body}");
    assert_eq!(accounts_claiming(&f, "guest@example.com"), 1);
}

#[test]
fn a_platform_administrator_outside_an_organization_cannot_invite_without_proof() {
    use sentinel_core::{
        TenantId,
        auth::{Namespace, Permissions, Principal},
    };
    use sentinel_store::auth::{self as authz, NamespaceKind};

    let f = Fixture::new(1);
    let (root, gamma) = (f.root, TenantId::new());
    f.store
        .writer()
        .write(move |tx| {
            authz::create_namespace(
                tx,
                Principal::new(root, Permissions::ALL, None, None),
                gamma,
                Namespace::parse("gamma").unwrap(),
                NamespaceKind::Organization,
                UnixMillis::now(),
            )
        })
        .unwrap();

    for body in [
        json!({ "email": "mine@example.com", "role": "admin" }),
        json!({ "email": "mine@example.com", "role": "admin", "reason": "support case" }),
    ] {
        let (status, reply) = as_root(&f, "POST", "/api/v1/tenants/gamma/invitations", Some(body));
        assert_eq!(status, 403, "{reply}");
    }
    let (_, listing) = as_root(&f, "GET", "/api/v1/tenants/gamma/invitations", None);
    assert!(
        listing["invitations"].as_array().unwrap().is_empty(),
        "no invitation was created"
    );
}

#[test]
fn asking_for_an_address_answers_alike_past_the_link_allowance() {
    let f = Fixture::new(1);
    verify_address(&f, f.dana, "dana@example.com");
    let rui = session(&f, "rui");
    let mut replies = Vec::new();
    for _ in 0..(email::RESENDS_PER_WINDOW + 2) {
        let (status, _) = send(
            &f,
            "POST",
            "/api/v1/me/email",
            Some(json!({ "email": "free@example.com" })),
            &rui,
        );
        replies.push(status);
    }
    let (status, _) = send(
        &f,
        "POST",
        "/api/v1/me/email",
        Some(json!({ "email": "dana@example.com" })),
        &rui,
    );
    replies.push(status);
    assert!(replies.iter().all(|s| *s == 202), "{replies:?}");
}

/// An organization nobody belongs to, so the platform administrator has no ambient access to it.
fn empty_organization(f: &Fixture, slug: &'static str) -> sentinel_core::TenantId {
    let (root, tenant) = (f.root, sentinel_core::TenantId::new());
    f.store
        .writer()
        .write(move |tx| {
            sentinel_store::auth::create_namespace(
                tx,
                sentinel_core::auth::Principal::new(
                    root,
                    sentinel_core::auth::Permissions::ALL,
                    None,
                    None,
                ),
                tenant,
                sentinel_core::auth::Namespace::parse(slug).unwrap(),
                sentinel_store::auth::NamespaceKind::Organization,
                UnixMillis::now(),
            )
        })
        .unwrap();
    tenant
}

fn is_member(f: &Fixture, tenant: sentinel_core::TenantId, user: UserId) -> bool {
    f.store
        .read(move |c| {
            c.query_row(
                "SELECT EXISTS(SELECT 1 FROM memberships WHERE tenant_id = ?1 AND user_id = ?2)",
                [tenant.as_bytes().as_slice(), user.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .map_err(sentinel_store::Error::from)
        })
        .unwrap()
}

// A platform administrator reaches a tenant's data only through the audited override, not as a
// member: beginning an upload reserves that tenant's staging space, so it needs a membership.
#[test]
fn a_platform_administrator_outside_a_tenant_cannot_begin_an_upload_in_it() {
    let f = Fixture::new(1);
    let tenant = empty_organization(&f, "uploads");
    let root = session(&f, "root");
    let (status, body) = send(
        &f,
        "POST",
        "/api/v1/tenants/uploads/uploads",
        Some(json!({ "len": 10, "digest": "a".repeat(64) })),
        &root,
    );
    assert_eq!(status, 404, "{body}");
    let reserved: i64 = f
        .store
        .read(|c| {
            c.query_row("SELECT COUNT(*) FROM uploads", [], |r| r.get(0))
                .map_err(sentinel_store::Error::from)
        })
        .unwrap();
    assert_eq!(reserved, 0, "nothing was reserved in {tenant:?}");
}

// `admin invite create --tenant ... --role admin` is host-local and carries no step-up or reason, so it
// must not let a platform administrator join: the invitation stays unspent for the person it is for.
#[test]
fn a_host_local_invitation_does_not_make_the_platform_administrator_a_member() {
    let f = Fixture::new(1);
    let tenant = empty_organization(&f, "bench");
    let invitation = f
        .store
        .writer()
        .write(move |tx| {
            registration::invite(
                tx,
                Authority::HostLocal,
                Terms {
                    tenant: Some(tenant),
                    role: Some(sentinel_core::auth::Role::TenantAdmin),
                    ..Terms::default()
                },
                UnixMillis::now(),
            )
        })
        .unwrap();
    let secret = token::format(&invitation.secret);
    let root = session(&f, "root");
    let (status, body) = send(
        &f,
        "POST",
        "/api/v1/invitations/accept",
        Some(json!({ "token": secret })),
        &root,
    );
    // Everybody else reads one sentence whatever is wrong; this is about the reader's own account, which may see every
    // organization.
    let why = json!({ "reason": "platform_administrator", "tenant": "bench" });
    assert_eq!((status, &body["details"]), (403, &why), "{body}");
    assert!(!is_member(&f, tenant, f.root));

    let rui = session(&f, "rui");
    let (status, body) = send(
        &f,
        "POST",
        "/api/v1/invitations/accept",
        Some(json!({ "token": secret })),
        &rui,
    );
    assert_eq!(
        (status, body["status"].as_str(), body["tenant"].as_str()),
        (200, Some("joined"), Some("bench")),
        "{body}"
    );
    assert!(is_member(&f, tenant, f.rui));
}

// The supported way for a platform administrator to reach a tenant's data, which a benchmark seed uses
// instead of writing the membership row: a session, a step-up, a stated reason, an audit row.
#[test]
fn a_platform_administrator_joins_a_tenant_only_through_the_audited_override() {
    let f = Fixture::new(1);
    let tenant = empty_organization(&f, "bench");
    let path = format!("/api/v1/tenants/bench/members/{}", f.root);
    let body = json!({ "role": "admin", "reason": "benchmark seed" });

    // A bearer credential never steps up, however broad its scope.
    let (status, reply) = as_root(&f, "PUT", &path, Some(body.clone()));
    assert_eq!(status, 403, "{reply}");
    assert_eq!(reply["details"]["step_up"], true);

    let root = session(&f, "root");
    cold::forget_proof(&f.store, &root.0);
    let (status, reply) = send(&f, "PUT", &path, Some(body.clone()), &root);
    assert_eq!(status, 403, "{reply}");
    assert_eq!(reply["details"]["step_up"], true);
    assert!(!is_member(&f, tenant, f.root));

    let (status, reply) = send(
        &f,
        "POST",
        "/api/v1/step-up",
        Some(json!({ "method": "password", "code": PASSWORD })),
        &root,
    );
    assert_eq!(status, 200, "{reply}");
    let (status, reply) = send(&f, "PUT", &path, Some(json!({ "role": "admin" })), &root);
    assert_eq!(status, 400, "a reason is required: {reply}");
    assert!(!is_member(&f, tenant, f.root));

    let (status, reply) = send(&f, "PUT", &path, Some(body), &root);
    assert_eq!(status, 200, "{reply}");
    assert!(is_member(&f, tenant, f.root));
    let audit = f
        .store
        .read(|c| sentinel_store::local_auth::recent_audit(c, 4))
        .unwrap();
    let override_row = audit
        .iter()
        .find(|row| row.event == sentinel_store::local_auth::Event::PlatformOverride)
        .expect("the override is audited");
    assert_eq!(override_row.actor, Some(f.root));
    assert_eq!(override_row.detail.as_deref(), Some("benchmark seed"));
}
