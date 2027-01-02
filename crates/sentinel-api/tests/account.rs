#[path = "support/web_fixture.rs"]
mod fixture;

use std::assert_matches;

use fixture::{Fixture, PASSWORD, call};
use sentinel_auth::mfa::Seed;
use serde_json::{Value, json};

fn session_with(f: &Fixture, username: &str, password: &str) -> Option<(String, String)> {
    let (status, headers, body) = call(
        &f.base,
        "POST",
        "/api/v1/login",
        Some(&json!({ "username": username, "password": password })),
        &[],
    );
    if status != 200 {
        return None;
    }
    let cookie = headers
        .iter()
        .find(|(n, _)| n == "set-cookie")
        .map(|(_, v)| v.split(';').next().unwrap().to_owned())
        .unwrap();
    Some((cookie, body["csrf"].as_str().unwrap().to_owned()))
}

fn session(f: &Fixture, username: &str) -> (String, String) {
    session_with(f, username, PASSWORD).expect("sign-in accepted")
}

fn send(
    f: &Fixture,
    method: &str,
    path: &str,
    body: Option<Value>,
    session: &(String, String),
) -> (u16, Vec<(String, String)>, Value) {
    call(
        &f.base,
        method,
        path,
        body.as_ref(),
        &[("cookie", &session.0), ("x-sentinel-csrf", &session.1)],
    )
}

fn post(f: &Fixture, path: &str, body: Value, s: &(String, String)) -> (u16, Value) {
    let (status, _, body) = send(f, "POST", path, Some(body), s);
    (status, body)
}

/// The code of the step `steps` after the current one. A code is accepted for one step on either side of its
/// own, so `code_from(uri, 0)` holds for at least 30 s.
fn code_from(uri: &str, steps: u64) -> String {
    let start = uri.find("secret=").unwrap() + "secret=".len();
    let end = uri[start..].find('&').map_or(uri.len(), |e| start + e);
    let seed = Seed::from_base32(&uri[start..end]).unwrap();
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    seed.code_at(seconds + steps * 30)
}

/// A code from an hour ahead: well formed, and not accepted while the test runs.
fn wrong_code(uri: &str) -> String {
    code_from(uri, 120)
}

fn enroll(f: &Fixture, s: &(String, String)) -> (String, Vec<String>) {
    let (status, body) = post(f, "/api/v1/mfa/enroll", json!({ "password": PASSWORD }), s);
    assert_eq!(status, 200, "{body}");
    let uri = body["provisioning_uri"].as_str().unwrap().to_owned();
    let (status, body) = post(
        f,
        "/api/v1/mfa/enroll/confirm",
        json!({ "code": code_from(&uri, 0) }),
        s,
    );
    assert_eq!(status, 200, "{body}");
    let codes = body["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect();
    (uri, codes)
}

fn security(f: &Fixture, s: &(String, String)) -> Value {
    let (status, _, body) = send(f, "GET", "/api/v1/me/security", None, s);
    assert_eq!(status, 200, "{body}");
    body
}

#[test]
fn enrollment_needs_a_browser_session_with_csrf_and_the_password() {
    let f = Fixture::new(1);
    let root = session(&f, "root");

    let (status, _, body) = call(
        &f.base,
        "POST",
        "/api/v1/mfa/enroll",
        Some(&json!({ "password": PASSWORD })),
        &[("authorization", &f.auth)],
    );
    assert_eq!(status, 400, "{body}");
    let (status, _, _) = call(
        &f.base,
        "POST",
        "/api/v1/mfa/enroll",
        Some(&json!({ "password": PASSWORD })),
        &[("cookie", &root.0)],
    );
    assert_eq!(status, 403);

    let (status, _) = post(&f, "/api/v1/mfa/enroll", json!({}), &root);
    assert_eq!(status, 400);
    let (status, body) = post(
        &f,
        "/api/v1/mfa/enroll",
        json!({ "password": "not the password" }),
        &root,
    );
    assert_eq!(
        (status, body["details"]["reason"].as_str()),
        (403, Some("wrong_password"))
    );
    assert_eq!(security(&f, &root)["mfa"]["pending"], false);

    let (status, body) = post(
        &f,
        "/api/v1/mfa/enroll",
        json!({ "password": PASSWORD }),
        &root,
    );
    assert_eq!(status, 200, "{body}");
    assert!(
        body["provisioning_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/Sentinel:root?"),
        "{body}"
    );
    let state = security(&f, &root);
    assert_eq!(
        (
            state["password"].as_bool(),
            state["mfa"]["enrolled"].as_bool(),
            state["mfa"]["pending"].as_bool()
        ),
        (Some(true), Some(false), Some(true))
    );
    assert!(!state.to_string().contains("secret="));
}

#[test]
fn a_wrong_code_confirms_nothing_and_a_confirmed_code_cannot_step_up_again() {
    let f = Fixture::new(1);
    let root = session(&f, "root");

    let (status, _) = post(
        &f,
        "/api/v1/mfa/enroll/confirm",
        json!({ "code": "123456" }),
        &root,
    );
    assert_eq!(status, 404);

    let (_, body) = {
        let (s, b) = post(
            &f,
            "/api/v1/mfa/enroll",
            json!({ "password": PASSWORD }),
            &root,
        );
        (s, b)
    };
    let uri = body["provisioning_uri"].as_str().unwrap().to_owned();
    for bad in [wrong_code(&uri).as_str(), "", "12345", "not a code"] {
        let (status, body) = post(
            &f,
            "/api/v1/mfa/enroll/confirm",
            json!({ "code": bad }),
            &root,
        );
        assert_matches!(status, 400 | 403, "{bad}: {status}");
        assert_eq!(
            body["details"]["reason"] == "wrong_code",
            status == 403,
            "{body}"
        );
    }
    assert_eq!(security(&f, &root)["mfa"]["enrolled"], false);

    let right = code_from(&uri, 0);
    let (status, body) = post(
        &f,
        "/api/v1/mfa/enroll/confirm",
        json!({ "code": right }),
        &root,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["stepped_up"], true);
    let codes = body["recovery_codes"].as_array().unwrap();
    assert_eq!(codes.len(), 10);
    let state = security(&f, &root);
    assert_eq!(
        (
            state["mfa"]["enrolled"].as_bool(),
            state["mfa"]["pending"].as_bool(),
            state["mfa"]["recovery_codes_remaining"].as_u64()
        ),
        (Some(true), Some(false), Some(10))
    );
    let (_, _, me) = send(&f, "GET", "/api/v1/me", None, &root);
    assert_eq!(
        (me["stepped_up"].as_bool(), me["mfa"].as_bool()),
        (Some(true), Some(true))
    );

    let other = session(&f, "root");
    let (status, _) = post(
        &f,
        "/api/v1/step-up",
        json!({ "method": "totp", "code": right }),
        &other,
    );
    assert_eq!(status, 403);
    let (status, _) = post(
        &f,
        "/api/v1/mfa/enroll",
        json!({ "password": PASSWORD }),
        &root,
    );
    assert_eq!(status, 409);
}

#[test]
fn recovery_codes_are_reissued_only_after_a_step_up_and_the_old_set_dies() {
    let f = Fixture::new(1);
    let first = session(&f, "root");
    let (_, codes) = enroll(&f, &first);

    let other = session(&f, "root");
    let (status, body) = post(&f, "/api/v1/mfa/recovery-codes", json!({}), &other);
    assert_eq!(
        (status, body["details"]["step_up"].as_bool()),
        (403, Some(true)),
        "{body}"
    );
    let (status, _, _) = call(
        &f.base,
        "POST",
        "/api/v1/mfa/recovery-codes",
        Some(&json!({})),
        &[("authorization", &f.auth)],
    );
    assert_eq!(status, 400);

    let (status, body) = post(
        &f,
        "/api/v1/step-up",
        json!({ "method": "recovery", "code": codes[0] }),
        &other,
    );
    assert_eq!(status, 200, "{body}");
    let (status, body) = post(&f, "/api/v1/mfa/recovery-codes", json!({}), &other);
    assert_eq!(status, 200, "{body}");
    let fresh: Vec<&str> = body["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    assert_eq!(fresh.len(), 10);
    assert_eq!(security(&f, &other)["mfa"]["recovery_codes_remaining"], 10);

    let third = session(&f, "root");
    let (status, _) = post(
        &f,
        "/api/v1/step-up",
        json!({ "method": "recovery", "code": codes[1] }),
        &third,
    );
    assert_eq!(status, 403);
    let (status, _) = post(
        &f,
        "/api/v1/step-up",
        json!({ "method": "recovery", "code": fresh[0] }),
        &third,
    );
    assert_eq!(status, 200);
}

#[test]
fn a_password_change_needs_the_current_password_and_ends_every_session() {
    let f = Fixture::new(1);
    let (one, two) = (session(&f, "root"), session(&f, "root"));
    let new_password = "a different long passphrase";

    let (status, body) = post(
        &f,
        "/api/v1/password",
        json!({ "current": "not it", "new": new_password }),
        &one,
    );
    assert_eq!(
        (status, body["details"]["reason"].as_str()),
        (403, Some("wrong_password"))
    );
    assert!(session_with(&f, "root", PASSWORD).is_some());
    let (status, _) = post(
        &f,
        "/api/v1/password",
        json!({ "current": PASSWORD, "new": "short" }),
        &one,
    );
    assert_eq!(status, 400);
    let (status, _, _) = call(
        &f.base,
        "POST",
        "/api/v1/password",
        Some(&json!({ "current": PASSWORD, "new": new_password })),
        &[("authorization", &f.auth)],
    );
    assert_eq!(status, 400);

    let (status, headers, body) = send(
        &f,
        "POST",
        "/api/v1/password",
        Some(json!({ "current": PASSWORD, "new": new_password })),
        &one,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["signed_out"], true);
    assert!(
        headers
            .iter()
            .any(|(n, v)| n == "set-cookie" && v.contains("Max-Age=0")),
        "{headers:?}"
    );
    for s in [&one, &two] {
        let (status, _, _) = send(&f, "GET", "/api/v1/me", None, s);
        assert_eq!(status, 401);
    }
    assert!(session_with(&f, "root", PASSWORD).is_none());
    assert!(session_with(&f, "root", new_password).is_some());
}

#[test]
fn five_wrong_current_passwords_revoke_the_session() {
    let f = Fixture::new(1);
    let s = session(&f, "root");
    for _ in 0..5 {
        let (status, _) = post(
            &f,
            "/api/v1/password",
            json!({ "current": "not it", "new": "another long passphrase" }),
            &s,
        );
        assert_eq!(status, 403);
    }
    let (status, _, _) = send(&f, "GET", "/api/v1/me", None, &s);
    assert_eq!(status, 401);
    assert!(session_with(&f, "root", PASSWORD).is_some());
}

#[test]
fn five_wrong_confirmation_codes_revoke_the_session_and_the_enrollment_survives() {
    let f = Fixture::new(1);
    let s = session(&f, "root");
    let (_, body) = post(
        &f,
        "/api/v1/mfa/enroll",
        json!({ "password": PASSWORD }),
        &s,
    );
    let uri = body["provisioning_uri"].as_str().unwrap().to_owned();
    let wrong = wrong_code(&uri);
    for _ in 0..5 {
        let (status, _) = post(
            &f,
            "/api/v1/mfa/enroll/confirm",
            json!({ "code": wrong }),
            &s,
        );
        assert_eq!(status, 403);
    }
    let (status, _, _) = send(&f, "GET", "/api/v1/me", None, &s);
    assert_eq!(status, 401);

    let again = session(&f, "root");
    let state = security(&f, &again);
    assert_eq!(state["mfa"]["pending"], true);
    let (status, body) = post(
        &f,
        "/api/v1/mfa/enroll/confirm",
        json!({ "code": code_from(&uri, 0) }),
        &again,
    );
    assert_eq!(status, 200, "{body}");
}

#[test]
fn with_a_second_factor_a_password_change_asks_for_the_step_up_first() {
    let f = Fixture::new(1);
    let first = session(&f, "root");
    let (_, codes) = enroll(&f, &first);

    let cold = session(&f, "root");
    for current in [PASSWORD, "not it"] {
        let (status, body) = post(
            &f,
            "/api/v1/password",
            json!({ "current": current, "new": "yet another long passphrase" }),
            &cold,
        );
        assert_eq!(
            (status, body["details"]["step_up"].as_bool()),
            (403, Some(true)),
            "{body}"
        );
    }
    assert!(session_with(&f, "root", PASSWORD).is_some());

    let (status, _) = post(
        &f,
        "/api/v1/step-up",
        json!({ "method": "recovery", "code": codes[0] }),
        &cold,
    );
    assert_eq!(status, 200);
    let (status, body) = post(
        &f,
        "/api/v1/password",
        json!({ "current": PASSWORD, "new": "yet another long passphrase" }),
        &cold,
    );
    assert_eq!(status, 200, "{body}");
}

/// A sign-in from that browser, through a proxy that names the client's address.
fn session_from(f: &Fixture, username: &str, agent: &str, address: &str) -> (String, String) {
    let (status, headers, body) = call(
        &f.base,
        "POST",
        "/api/v1/login",
        Some(&json!({ "username": username, "password": PASSWORD })),
        &[("user-agent", agent), ("x-forwarded-for", address)],
    );
    assert_eq!(status, 200, "{body}");
    let (_, cookie) = headers.iter().find(|(n, _)| n == "set-cookie").unwrap();
    (
        cookie.split(';').next().unwrap().to_owned(),
        body["csrf"].as_str().unwrap().to_owned(),
    )
}

const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";

fn signed_in(f: &Fixture, s: &(String, String)) -> Vec<Value> {
    let (status, _, body) = send(f, "GET", "/api/v1/me/sessions", None, s);
    assert_eq!(status, 200, "{body}");
    body["sessions"].as_array().unwrap().clone()
}

#[test]
fn an_account_sees_where_it_is_signed_in_and_ends_any_of_it() {
    let f = Fixture::new(1);
    let here = session_from(&f, "root", FIREFOX, "203.0.113.7");
    let there = session_from(&f, "root", "curl/8.14.1", "2001:db8::7");
    let stranger = session(&f, "dana");

    let seen = signed_in(&f, &here);
    let brief = |each: &Value| {
        (
            each["agent"].clone(),
            each["address"].clone(),
            each["current"].clone(),
        )
    };
    assert_eq!(
        seen.iter().map(brief).collect::<Vec<_>>(),
        [
            (json!("Firefox on Linux"), json!("203.0.113.7"), json!(true)),
            (json!("curl"), json!("2001:db8::7"), json!(false)),
        ]
    );
    assert!(seen[0]["last_seen_ms"].as_i64().unwrap() >= seen[0]["created_ms"].as_i64().unwrap());
    // Nothing in the list signs anybody in.
    let secret = here.0.split_once('=').unwrap().1;
    assert!(!json!(seen).to_string().contains(secret));

    let path = |each: &Value| format!("/api/v1/me/sessions/{}", each["id"].as_str().unwrap());
    assert_eq!(signed_in(&f, &stranger).len(), 1);
    let (status, _, _) = send(&f, "DELETE", &path(&seen[1]), None, &stranger);
    assert_eq!(status, 404);
    let (status, _, _) = call(
        &f.base,
        "DELETE",
        &path(&seen[1]),
        None,
        &[("cookie", &here.0)],
    );
    assert_eq!(status, 403, "without the CSRF header");
    let (status, _, _) = call(
        &f.base,
        "GET",
        "/api/v1/me/sessions",
        None,
        &[("authorization", &f.auth)],
    );
    assert_eq!(status, 400, "a token has no browsers");

    let (status, headers, body) = send(&f, "DELETE", &path(&seen[1]), None, &here);
    assert_eq!((status, &body["signed_out"]), (200, &json!(false)));
    assert!(!headers.iter().any(|(n, _)| n == "set-cookie"));
    assert_eq!(send(&f, "GET", "/api/v1/me", None, &there).0, 401);
    assert_eq!(send(&f, "DELETE", &path(&seen[1]), None, &here).0, 404);
    assert_eq!(signed_in(&f, &here).len(), 1);

    let (status, headers, body) = send(&f, "DELETE", &path(&seen[0]), None, &here);
    assert_eq!((status, &body["signed_out"]), (200, &json!(true)));
    assert!(
        headers
            .iter()
            .any(|(n, v)| n == "set-cookie" && v.contains("Max-Age=0"))
    );
    assert_eq!(send(&f, "GET", "/api/v1/me", None, &here).0, 401);
    assert_eq!(send(&f, "GET", "/api/v1/me", None, &stranger).0, 200);
}

#[test]
fn a_password_just_given_confirms_unless_the_account_has_a_second_factor() {
    let f = Fixture::new(1);
    let confirmed = |s: &(String, String)| {
        let (status, _, me) = send(&f, "GET", "/api/v1/me", None, s);
        assert_eq!(status, 200, "{me}");
        assert_eq!(me["display_name"], "Root Admin");
        me["stepped_up"].as_bool().unwrap()
    };
    let first = session(&f, "root");
    assert!(confirmed(&first));
    enroll(&f, &first);

    let second = session(&f, "root");
    assert!(!confirmed(&second));
    let (status, body) = post(&f, "/api/v1/mfa/recovery-codes", json!({}), &second);
    assert_eq!(
        (status, body["details"]["step_up"].as_bool()),
        (403, Some(true))
    );
}

#[test]
fn a_clean_up_wants_the_name_and_the_whole_proof_each_time() {
    const PATH: &str = "/api/v1/tenants/acme/storage/cleanups";
    let f = Fixture::new(1);
    let root = session(&f, "root");
    let before = sentinel_core::UnixMillis::now().0 - 2 * 86_400_000;
    let ask = |more: Value, s: &(String, String)| {
        let mut body =
            json!({ "kind": "logs", "before_ms": before, "proof": { "confirm": "acme" } });
        for (name, value) in more.as_object().unwrap() {
            match name.as_str() {
                "before_ms" => body[name] = value.clone(),
                _ => body["proof"][name] = value.clone(),
            }
        }
        post(&f, PATH, body, s)
    };
    // The session has just signed in, which is proof enough for everything else.
    let (status, body) = ask(json!({}), &root);
    assert_eq!(status, 400, "{body}");
    let (status, body) = ask(json!({ "confirm": "app", "password": PASSWORD }), &root);
    assert_eq!(
        (status, &body["details"]["field"]),
        (400, &json!("confirm"))
    );
    let (status, body) = ask(json!({ "password": "not it at all" }), &root);
    assert_eq!(
        (status, &body["details"]["reason"]),
        (403, &json!("wrong_password"))
    );
    let (status, _, body) = call(
        &f.base,
        "POST",
        PATH,
        Some(
            &json!({ "kind": "logs", "before_ms": before, "proof": { "confirm": "acme", "password": PASSWORD } }),
        ),
        &[("authorization", &f.auth)],
    );
    assert_eq!(
        (status, &body["details"]["step_up"]),
        (403, &json!(true)),
        "{body}"
    );
    let (status, body) = ask(
        json!({ "password": PASSWORD, "before_ms": before + 86_400_000 * 2 }),
        &root,
    );
    assert_eq!(status, 400, "what is younger than a day stays: {body}");
    let (status, body) = ask(json!({ "password": PASSWORD }), &root);
    assert_eq!(status, 200, "{body}");
    let first = body["id"].as_str().unwrap().to_owned();

    let (_, recovery) = enroll(&f, &root);
    let (status, body) = ask(json!({ "password": PASSWORD }), &root);
    assert_eq!(
        status, 400,
        "a password alone is not enough beside a second factor: {body}"
    );
    let code =
        |password: &str| json!({ "password": password, "code": recovery[0], "method": "recovery" });
    let (status, body) = ask(code("not it at all"), &root);
    assert_eq!(
        (status, &body["details"]["reason"]),
        (403, &json!("wrong_password"))
    );
    let (status, body) = ask(code(PASSWORD), &root);
    assert_eq!(status, 200, "{body}");
    let (status, body) = ask(code(PASSWORD), &root);
    assert_eq!(
        (status, &body["details"]["reason"]),
        (403, &json!("wrong_code"))
    );

    let (status, _, body) = send(&f, "DELETE", &format!("{PATH}/{first}"), None, &root);
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = send(&f, "DELETE", &format!("{PATH}/{first}"), None, &root);
    assert_eq!(status, 409, "{body}");
    let audited: i64 = f
        .store
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM auth_audit WHERE event IN (104, 105)",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(audited, 3);
}

#[test]
fn a_windows_key_wants_the_whole_proof_and_never_comes_out_again() {
    const PATH: &str = "/api/v1/admin/windows/key";
    const KEY: &str = "AAAAA-BBBBB-CCCCC-DDDDD-EEE12";
    let f = Fixture::new(1);
    let root = session(&f, "root");
    let headers = [
        ("cookie", root.0.as_str()),
        ("x-sentinel-csrf", root.1.as_str()),
    ];
    let put = |body: Value| call(&f.base, "PUT", PATH, Some(&body), &headers);
    let shown = || call(&f.base, "GET", "/api/v1/admin/windows", None, &headers).2;
    let proof = json!({ "confirm": "windows", "password": PASSWORD });
    // The session has just signed in, which is proof enough for everything else.
    let (status, _, body) = put(json!({ "edition": "ServerDatacenter", "key": KEY }));
    assert_eq!(status, 400, "{body}");
    let (status, _, body) = put(
        json!({ "edition": "ServerDatacenter", "key": KEY, "proof": { "confirm": "windows", "password": "not it at all" } }),
    );
    assert_eq!(
        (status, &body["details"]["reason"]),
        (403, &json!("wrong_password"))
    );
    let (status, _, body) =
        put(json!({ "edition": "ServerDatacenter", "key": "AAAAA-BBBBB", "proof": proof }));
    assert_eq!(status, 400, "{body}");
    assert!(!body.to_string().contains("AAAAA"), "{body}");
    assert_eq!(shown()["key"], Value::Null);

    let (status, _, body) =
        put(json!({ "edition": "ServerDatacenter", "key": KEY, "proof": proof }));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["key"]["edition"], "ServerDatacenter");
    assert_eq!(body["key"]["ends_in"], "EEE12");
    assert!(body["key"]["by"].is_string() && body["key"]["set_ms"].is_i64());
    let (_, _, audit) = call(
        &f.base,
        "GET",
        "/api/v1/admin/audit?limit=5",
        None,
        &headers,
    );
    assert!(audit.to_string().contains("windows-key-set"), "{audit}");
    for answer in [body, shown(), audit] {
        assert!(!answer.to_string().contains("BBBBB"), "{answer}");
    }

    assert_eq!(call(&f.base, "DELETE", PATH, None, &headers).0, 400);
    assert_eq!(shown()["key"]["ends_in"], "EEE12");
    let given = json!({ "proof": proof });
    let (status, _, body) = call(&f.base, "DELETE", PATH, Some(&given), &headers);
    assert_eq!((status, &body["removed"]), (200, &json!(true)));
    assert_eq!(shown()["key"], Value::Null);
}

#[test]
fn an_image_is_activated_only_after_the_whole_proof_and_asked_for_once() {
    const KEY: &str = "AAAAA-BBBBB-CCCCC-DDDDD-EEE12";
    let f = Fixture::new(1);
    let root = session(&f, "root");
    let headers = [
        ("cookie", root.0.as_str()),
        ("x-sentinel-csrf", root.1.as_str()),
    ];
    let image = sentinel_protocol::windows::Image {
        name: "server".into(),
        id: "sha256:1".into(),
        licence: sentinel_protocol::windows::Licence::Refused {
            reason: "Nothing was activated. Error: 87".into(),
        },
        refusal: Some("it was not activated".into()),
        activating: false,
        failed: None,
    };
    f.store
        .writer()
        .write(move |tx| {
            let worker: [u8; 16] =
                tx.query_row("SELECT id FROM workers WHERE name = 'builder-1'", [], |r| {
                    r.get(0)
                })?;
            sentinel_store::windows_images::said(
                tx,
                sentinel_core::WorkerId::from_bytes(worker).unwrap(),
                &image,
                sentinel_core::UnixMillis::now(),
            )
        })
        .unwrap();
    let shown = || call(&f.base, "GET", "/api/v1/admin/windows", None, &headers).2;
    let worker = shown()["images"][0]["worker"].as_str().unwrap().to_owned();
    let path = format!("/api/v1/admin/windows/images/{worker}/activation");
    let ask = |body: Value| {
        let (status, _, body) = call(&f.base, "POST", &path, Some(&body), &headers);
        (status, body)
    };
    let proof = json!({ "confirm": "windows", "password": PASSWORD });
    // Without a key there is nothing to activate with.
    assert_eq!(ask(json!({ "proof": proof })).0, 400);
    let key = json!({ "edition": "ServerDatacenter", "key": KEY, "proof": proof });
    let put = call(
        &f.base,
        "PUT",
        "/api/v1/admin/windows/key",
        Some(&key),
        &headers,
    );
    assert_eq!(put.0, 200, "{}", put.2);

    assert_eq!(ask(json!({})).0, 400);
    let wrong = json!({ "proof": { "confirm": "windows", "password": "not it at all" } });
    assert_eq!(ask(wrong).0, 403);
    assert_eq!(shown()["images"][0]["activation"], Value::Null);

    // Microsoft was asked for this image before.
    let (status, body) = ask(json!({ "proof": proof }));
    assert_eq!(status, 400, "{body}");
    assert!(
        body.to_string().contains("another activation of your key"),
        "{body}"
    );
    assert_eq!(shown()["images"][0]["activation"], Value::Null);
    let (status, body) = ask(json!({ "proof": proof, "another_activation": true }));
    assert_eq!(status, 200, "{body}");
    let image = &body["images"][0];
    assert_eq!(image["licence"]["state"], "refused");
    assert_eq!(image["licence"]["service_error"], false);
    assert_eq!(image["activation"]["given"], false);
    assert!(image["activation"]["by"].is_string(), "{image}");
    assert!(!body.to_string().contains("BBBBB"), "{body}");
    assert_eq!(ask(json!({ "proof": proof })).0, 400);
}

#[test]
fn an_update_is_asked_for_by_the_version_somebody_read_about_and_names_nothing_else() {
    use sentinel_store::updates;
    let f = Fixture::new(1);
    let root = session(&f, "root");
    let shown = || send(&f, "GET", "/api/v1/admin/updates", None, &root).2;
    let now = |body: Value| post(&f, "/api/v1/admin/updates/now", body, &root);
    let proof = |version: &str, password: &str| json!({ "proof": { "confirm": version, "password": password } });
    assert_eq!(shown()["mode"], "tell");
    assert_eq!(now(proof("99.0.0", PASSWORD)).0, 404);

    f.store
        .writer()
        .write(|tx| {
            let found = updates::Found {
                version: "99.0.0".parse().unwrap(),
                date: "2027-01-31".into(),
                notes: String::new(),
                published_ms: None,
                page: None,
            };
            let newest = updates::Look::Newest(Some(found), None);
            updates::looked(tx, newest, sentinel_core::UnixMillis::now())
        })
        .unwrap();
    // The session has just signed in, which is proof enough for everything else.
    assert_eq!(now(json!({})).0, 400);
    assert_eq!(now(proof("99.0.1", PASSWORD)).0, 400);
    assert_eq!(now(proof("99.0.0", "not it at all")).0, 403);
    // Where it comes from is root's to say.
    for field in ["version", "url", "sha256"] {
        let mut body = proof("99.0.0", PASSWORD);
        body[field] = json!("https://example.com/other");
        assert_eq!(now(body).0, 400, "{field}");
    }
    assert_eq!(shown()["running"], Value::Null);

    let (status, body) = now(proof("99.0.0", PASSWORD));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["running"]["version"], "99.0.0");
    assert_eq!(body["running"]["phase"], "waiting");
    let audit = send(&f, "GET", "/api/v1/admin/audit?limit=5", None, &root).2;
    assert!(audit.to_string().contains("update-asked"), "{audit}");
    // One at a time.
    let (status, body) = now(proof("99.0.0", PASSWORD));
    assert!((400..500).contains(&status), "{status} {body}");

    // Switched off, nobody asks GitHub, whoever wants it.
    let (status, _, body) = send(
        &f,
        "PATCH",
        "/api/v1/admin/settings",
        Some(json!({ "updates": { "mode": "off" } })),
        &root,
    );
    assert_eq!(status, 200, "{body}");
    let (status, body) = post(&f, "/api/v1/admin/updates/check", json!({}), &root);
    assert!((400..500).contains(&status), "{status} {body}");
}

#[test]
fn what_cannot_be_taken_back_wants_the_name_and_the_password_whatever_was_proved_before() {
    let f = Fixture::new(1);
    let shorter = json!({ "log_retention_secs": 86_400 });
    let headers = [("if-match", "0"), ("idempotency-key", "delete")];
    for (method, path, body, name) in [
        ("POST", "/admin/tenants/beta/suspend", json!({}), "beta"),
        ("DELETE", "/tenants/acme/secrets/TOKEN", json!({}), "TOKEN"),
        (
            "PATCH",
            "/admin/settings",
            json!({ "storage": shorter }),
            "platform",
        ),
        (
            "PATCH",
            "/admin/settings",
            json!({ "backup": { "keep": 3 } }),
            "platform",
        ),
        (
            "PUT",
            "/admin/tenants/acme/storage",
            shorter.clone(),
            "acme",
        ),
        (
            "PUT",
            "/tenants/acme/repos/app/storage",
            shorter.clone(),
            "app",
        ),
    ] {
        let path = format!("/api/v1{path}");
        // Five wrong proofs end a session.
        let root = session(&f, "root");
        let ask = |proof: Option<Value>, bearer: bool| {
            let mut body = body.clone();
            if let Some(proof) = proof {
                body["proof"] = proof;
            }
            let mut headers = headers.to_vec();
            match bearer {
                true => headers.push(("authorization", &f.auth)),
                false => headers.extend([
                    ("cookie", root.0.as_str()),
                    ("x-sentinel-csrf", root.1.as_str()),
                ]),
            }
            let (status, _, body) = call(&f.base, method, &path, Some(&body), &headers);
            (status, body)
        };
        let (status, body) = ask(None, false);
        assert_eq!(status, 400, "{path}: {body}");
        assert!(
            body["message"].as_str().unwrap().contains("proof"),
            "{body}"
        );
        let (status, body) = ask(
            Some(json!({ "confirm": "another", "password": PASSWORD })),
            false,
        );
        assert_eq!(
            (status, &body["details"]["field"]),
            (400, &json!("confirm")),
            "{path}: {body}"
        );
        let (status, body) = ask(
            Some(json!({ "confirm": name, "password": "not it at all" })),
            false,
        );
        assert_eq!(
            (status, &body["details"]["reason"]),
            (403, &json!("wrong_password")),
            "{path}: {body}"
        );
        let right = json!({ "confirm": name, "password": PASSWORD });
        let (status, body) = ask(Some(right), true);
        assert_eq!(
            (status, &body["details"]["step_up"]),
            (403, &json!(true)),
            "a token cannot prove who holds it: {path}: {body}"
        );
    }
}

#[test]
fn five_wrong_proofs_of_the_last_step_end_the_session_and_change_nothing() {
    let f = Fixture::new(1);
    let s = session(&f, "root");
    let suspend = |password: &str| {
        let proof = json!({ "confirm": "beta", "password": password });
        post(
            &f,
            "/api/v1/admin/tenants/beta/suspend",
            json!({ "proof": proof }),
            &s,
        )
        .0
    };
    for _ in 0..5 {
        assert_eq!(send(&f, "GET", "/api/v1/me", None, &s).0, 200);
        assert_eq!(suspend("not it at all"), 403);
    }
    assert_eq!(send(&f, "GET", "/api/v1/me", None, &s).0, 401);
    assert_eq!(suspend(PASSWORD), 401, "the right one comes too late");
    let (_, _, tenants) = send(
        &f,
        "GET",
        "/api/v1/admin/tenants",
        None,
        &session(&f, "root"),
    );
    let beta = tenants["tenants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tenant| tenant["slug"] == "beta");
    assert_eq!(beta.unwrap()["active"], true, "{tenants}");
}

#[test]
fn backups_that_go_sooner_need_the_proof_and_more_do_not() {
    let f = Fixture::new(1);
    let s = session(&f, "root");
    let set = |backup: Value, proof: Option<Value>| {
        let mut body = json!({ "backup": backup });
        if let Some(proof) = proof {
            body["proof"] = proof;
        }
        let (status, _, body) = send(&f, "PATCH", "/api/v1/admin/settings", Some(body), &s);
        (status, body["settings"]["backup"].clone())
    };
    let keep = |keep: Value, proof: Option<Value>| {
        let (status, backup) = set(json!({ "keep": keep }), proof);
        (status, backup["keep"].clone())
    };
    let proof = json!({ "confirm": "platform", "password": PASSWORD });
    assert_eq!(keep(json!(30), None), (200, json!(30)));
    assert_eq!(keep(json!(3), None).0, 400);
    assert_eq!(keep(Value::Null, None).0, 400, "the default is fewer too");
    // Of 25 hours only two and a half are left.
    let often = json!({ "interval_secs": 300 });
    assert_eq!(set(often.clone(), None).0, 400);
    let both = json!({ "interval_secs": 300, "keep": 200 });
    assert_eq!(set(both, None).0, 400, "more of them, over less time");
    let rare = json!({ "interval_secs": 30_000, "keep": 12 });
    assert_eq!(set(rare, None).0, 400, "the next one deletes 18");
    let as_far = json!({ "interval_secs": 1500, "keep": 60 });
    assert_eq!(set(as_far.clone(), None), (200, as_far));
    let (status, backup) = set(often, Some(proof.clone()));
    assert_eq!((status, &backup["interval_secs"]), (200, &json!(300)));
    assert_eq!(keep(json!(3), Some(proof)), (200, json!(3)), "at once");
    assert_eq!(keep(json!(4), None), (200, json!(4)));
    assert_eq!(keep(json!(4), None), (200, json!(4)), "as it was");
}
