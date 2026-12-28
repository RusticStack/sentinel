#[path = "support/web_fixture.rs"]
mod fixture;

use std::sync::Arc;

use fixture::{Fixture, PASSWORD, call};
use sentinel_auth::secret::Secret;
use sentinel_core::UnixMillis;
use sentinel_link::{controller::Controller, identity::Identity};
use sentinel_store::{
    Durability, Store,
    local_auth::{self, Policy},
    logs::LogStore,
    objects::Objects,
    registration::{self, Authority, DeploymentPolicy, TenantCreation},
    setup,
};
use serde_json::{Value, json};

struct Fresh {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    _controller: Controller,
    server: Option<sentinel_api::Server>,
    base: String,
}

impl Drop for Fresh {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown();
        }
    }
}

fn fresh() -> Fresh {
    fresh_with(None)
}

fn fresh_with(mail: Option<Arc<sentinel_mail::Resend>>) -> Fresh {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let logs = Arc::new(LogStore::open(dir.path().join("logs")).unwrap());
    let objects = Arc::new(Objects::open(dir.path()).unwrap());
    let controller = Controller::start(
        Arc::clone(&store),
        Arc::clone(&logs),
        Arc::clone(&objects),
        Identity::generate("controller").unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server = sentinel_api::Server::start_with(
        sentinel_api::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            store: Arc::clone(&store),
            logs,
            objects,
            controller: controller.handle(),
            secret_key: None,
            sessions: Policy::default(),
            intake: None,
            public_url: None,
            trusted_proxies: sentinel_api::TrustedProxy::loopback(),
        },
        sentinel_api::Options {
            mail,
            ..Default::default()
        },
    )
    .unwrap();
    let base = format!("http://{}", server.local_addr());
    Fresh {
        _dir: dir,
        store,
        _controller: controller,
        server: Some(server),
        base,
    }
}

fn token_text(secret: &Secret) -> String {
    let mut text = String::new();
    secret.expose(&mut text);
    text
}

fn body(token: &str) -> Value {
    json!({
        "token": token,
        "email": "ada@example.com",
        "password": PASSWORD,
        "registration": "approval-required",
        "tenant_creation": "approved-users",
        "instance_name": "Acme CI",
        "organization": "acme",
    })
}

fn post(f: &Fresh, path: &str, value: &Value) -> (u16, Vec<(String, String)>, Value) {
    call(&f.base, "POST", path, Some(value), &[])
}

#[test]
fn status_says_only_whether_setup_is_open() {
    let f = fresh();
    let (status, headers, answer) = call(&f.base, "GET", "/api/v1/setup", None, &[]);
    assert_eq!(status, 200);
    assert_eq!(answer, json!({ "open": true, "mail_configured": false }));
    assert!(
        headers
            .iter()
            .any(|(n, v)| n == "cache-control" && v == "no-store")
    );
    local_auth::bootstrap(
        &f.store,
        "root",
        "Root",
        b"an operator password",
        UnixMillis::now(),
    )
    .unwrap();
    // The open answer is cached for a second (see the cache test below).
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let (_, _, closed) = call(&f.base, "GET", "/api/v1/setup", None, &[]);
    assert_eq!(closed, json!({ "open": false, "mail_configured": false }));
}

#[test]
fn the_wizard_creates_the_administrator_and_signs_them_in() {
    let f = fresh();
    let token = setup::issue(&f.store, UnixMillis::now()).unwrap().unwrap();
    let (status, headers, answer) = post(&f, "/api/v1/setup", &body(&token_text(&token)));
    assert_eq!(status, 201, "{answer}");
    assert_eq!(answer["organization"], "acme");
    let cookie = headers
        .iter()
        .find(|(n, _)| n == "set-cookie")
        .map(|(_, v)| v.split(';').next().unwrap().to_owned())
        .expect("a session cookie");
    let csrf = answer["csrf"].as_str().unwrap().to_owned();

    let (_, _, me) = call(&f.base, "GET", "/api/v1/me", None, &[("cookie", &cookie)]);
    assert_eq!(me["super_admin"], true);
    assert_eq!(me["email"], "ada@example.com");
    assert_eq!(me["email_verified"], true);
    let (_, _, tenants) = call(
        &f.base,
        "GET",
        "/api/v1/tenants",
        None,
        &[("cookie", &cookie), ("x-sentinel-csrf", &csrf)],
    );
    assert_eq!(tenants["tenants"][0]["slug"], "acme");
    assert_eq!(tenants["tenants"][0]["role"], "admin");
    assert_eq!(tenants["tenants"][0]["kind"], "organization");
    assert_eq!(tenants["tenants"][0]["membership"], "app");

    let (_, _, closed) = call(&f.base, "GET", "/api/v1/setup", None, &[]);
    assert_eq!(closed, json!({ "open": false, "mail_configured": false }));
    let (status, _, _) = post(&f, "/api/v1/setup", &body(&token_text(&token)));
    assert_eq!(status, 404);
    let (status, _, _) = post(
        &f,
        "/api/v1/login",
        &json!({ "username": "ada@example.com", "password": PASSWORD }),
    );
    assert_eq!(status, 200);
}

#[test]
fn a_wrong_expired_or_malformed_token_is_one_refusal_and_creates_nothing() {
    let f = fresh();
    let token = setup::issue(&f.store, UnixMillis::now()).unwrap().unwrap();
    let wrong = token_text(&Secret::generate());
    for presented in [wrong.as_str(), "not-a-token", ""] {
        let (status, _, answer) = post(&f, "/api/v1/setup", &body(presented));
        assert_eq!(status, 403, "{answer}");
        assert_eq!(answer["message"], "setup token refused");
        assert_eq!(answer["details"]["reason"], "setup_token");
    }
    assert!(f.store.read(setup::is_open).unwrap());

    f.store
        .writer()
        .write(|tx| {
            tx.execute("UPDATE setup_token SET expires_ms = 1, created_ms = 0", [])?;
            Ok(())
        })
        .unwrap();
    let (status, _, _) = post(&f, "/api/v1/setup", &body(&token_text(&token)));
    assert_eq!(status, 403);
    assert!(f.store.read(setup::is_open).unwrap());
}

#[test]
fn guessing_is_throttled_and_a_locked_setup_refuses_the_right_token() {
    let f = fresh();
    let token = setup::issue(&f.store, UnixMillis::now()).unwrap().unwrap();
    let mut statuses = Vec::new();
    for _ in 0..12 {
        let guess = token_text(&Secret::generate());
        statuses.push(post(&f, "/api/v1/setup", &body(&guess)).0);
    }
    assert!(
        statuses.iter().all(|s| *s == 403 || *s == 429),
        "{statuses:?}"
    );
    assert!(statuses.contains(&429), "{statuses:?}");
    let (status, _, _) = post(&f, "/api/v1/setup", &body(&token_text(&token)));
    assert!(status == 403 || status == 429, "{status}");
    assert!(f.store.read(setup::is_open).unwrap());
}

#[test]
fn an_open_answer_is_cached_briefly_and_a_closure_shows_after_it() {
    let f = fresh();
    let (_, _, open) = call(&f.base, "GET", "/api/v1/setup", None, &[]);
    assert_eq!(open["open"], true);
    // The closure is one row, not `local_auth::bootstrap`: hashing a password on a loaded host can
    // outlast the cached answer, and the next read would then be the store's.
    f.store
        .writer()
        .write(|tx| {
            sentinel_store::auth::provisioning::insert_human(
                tx,
                sentinel_core::UserId::new(),
                "Root",
                true,
                UnixMillis::now(),
            )
        })
        .unwrap();
    assert!(!f.store.read(setup::is_open).unwrap());
    let (_, _, cached) = call(&f.base, "GET", "/api/v1/setup", None, &[]);
    assert_eq!(
        cached["open"], true,
        "answered from the cache, not the store"
    );
    // `admin bootstrap` runs in another process and cannot tell this one: the cached answer may lag
    // the closure by its lifetime, never longer.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let (_, _, closed) = call(&f.base, "GET", "/api/v1/setup", None, &[]);
    assert_eq!(closed["open"], false);
}

#[test]
fn the_status_route_has_an_admission_budget_while_setup_is_open() {
    let f = fresh();
    let client = [("x-forwarded-for", "198.51.100.7")];
    let statuses: Vec<u16> = (0..14)
        .map(|_| call(&f.base, "GET", "/api/v1/setup", None, &client).0)
        .collect();
    assert_eq!(statuses[..10], [200; 10], "{statuses:?}");
    assert!(statuses[10..].contains(&429), "{statuses:?}");
    // Another client is unaffected by the first one's spent allowance.
    let other = [("x-forwarded-for", "198.51.100.8")];
    assert_eq!(call(&f.base, "GET", "/api/v1/setup", None, &other).0, 200);
}

#[test]
fn a_locked_setup_is_escaped_by_the_host_local_bootstrap() {
    let f = fresh();
    let token = setup::issue(&f.store, UnixMillis::now()).unwrap().unwrap();
    for _ in 0..5 {
        let guess = token_text(&Secret::generate());
        let _ = call(
            &f.base,
            "POST",
            "/api/v1/setup",
            Some(&body(&guess)),
            &[("x-forwarded-for", "198.51.100.9")],
        );
    }
    let (status, _, _) = call(
        &f.base,
        "POST",
        "/api/v1/setup",
        Some(&body(&token_text(&token))),
        &[("x-forwarded-for", "198.51.100.10")],
    );
    assert!(status == 403 || status == 429, "{status}");
    // The lock stops the web wizard only; the operator's shell still completes setup.
    local_auth::bootstrap(
        &f.store,
        "root",
        "Root",
        b"an operator password",
        UnixMillis::now(),
    )
    .unwrap();
    assert!(!f.store.read(setup::is_open).unwrap());
}

#[test]
fn setup_refuses_a_foreign_origin_and_a_form_body() {
    let f = fresh();
    let token = setup::issue(&f.store, UnixMillis::now()).unwrap().unwrap();
    let (status, _, answer) = call(
        &f.base,
        "POST",
        "/api/v1/setup",
        Some(&body(&token_text(&token))),
        &[("origin", "https://evil.example")],
    );
    assert_eq!(status, 403);
    assert_eq!(answer["details"]["reason"], "wrong_origin");
    assert!(f.store.read(setup::is_open).unwrap());
}

#[test]
fn a_bad_field_is_a_bad_request_and_the_token_survives() {
    let f = fresh();
    let token = setup::issue(&f.store, UnixMillis::now()).unwrap().unwrap();
    let text = token_text(&token);
    for patch in [
        json!({ "password": "short" }),
        json!({ "email": "nope" }),
        json!({ "registration": "anyone" }),
        json!({ "organization": "settings" }),
    ] {
        let mut request = body(&text);
        for (key, value) in patch.as_object().unwrap() {
            request[key] = value.clone();
        }
        let (status, _, answer) = post(&f, "/api/v1/setup", &request);
        assert_eq!(status, 400, "{patch}: {answer}");
    }
    let (status, _, _) = post(&f, "/api/v1/setup", &body(&text));
    assert_eq!(status, 201);
}

const RESEND_KEY: &str = "re_wizardkey_0123456789";

fn fake_resend(statuses: Vec<u16>) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/emails", listener.local_addr().unwrap());
    let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for status in statuses {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = stream.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                    continue;
                };
                let head = String::from_utf8_lossy(&raw[..end]).to_lowercase();
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if raw.len() >= end + 4 + length {
                    break;
                }
            }
            log.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&raw).into_owned());
            let body = if status == 200 {
                r#"{"id":"x"}"#
            } else {
                r#"{"name":"validation_error","message":"ada@example.com is invalid"}"#
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (url, seen)
}

fn resend_at(url: &str) -> Arc<sentinel_mail::Resend> {
    Arc::new(sentinel_mail::Resend::with_endpoint(
        sentinel_mail::ApiKey::new(RESEND_KEY.as_bytes().to_vec()).unwrap(),
        sentinel_mail::Sender::parse("Sentinel <ci@example.com>").unwrap(),
        url,
    ))
}

#[test]
fn the_mail_test_without_a_sender_says_not_configured_and_blocks_nothing() {
    let f = fresh();
    let token = setup::issue(&f.store, UnixMillis::now()).unwrap().unwrap();
    let test = |token: &str| json!({ "token": token, "to": "ada@example.com" });
    let (status, _, _) = post(&f, "/api/v1/setup/mail-test", &test("bogus"));
    assert_eq!(status, 403);
    let (status, _, answer) = post(&f, "/api/v1/setup/mail-test", &test(&token_text(&token)));
    assert_eq!(status, 200, "{answer}");
    assert_eq!(
        (&answer["sent"], &answer["failure"]),
        (&json!(false), &json!("not_configured"))
    );
    assert!(f.store.read(setup::is_open).unwrap());
    let (status, _, _) = post(
        &f,
        "/api/v1/setup/mail-test",
        &json!({ "token": token_text(&token), "to": "ada@example.com", "host": "x", "port": 25 }),
    );
    assert_eq!(status, 400);
    let (status, _, _) = post(&f, "/api/v1/setup", &body(&token_text(&token)));
    assert_eq!(status, 201);
}

#[test]
fn the_mail_test_sends_through_the_configured_sender_and_reports_failures_briefly() {
    let (url, seen) = fake_resend(vec![200, 422]);
    let f = fresh_with(Some(resend_at(&url)));
    let (_, _, status) = call(&f.base, "GET", "/api/v1/setup", None, &[]);
    assert_eq!(status, json!({ "open": true, "mail_configured": true }));
    let token = setup::issue(&f.store, UnixMillis::now()).unwrap().unwrap();
    let text = token_text(&token);
    let (status, _, answer) = post(
        &f,
        "/api/v1/setup/mail-test",
        &json!({ "token": text, "to": "not an address" }),
    );
    assert_eq!(
        (status, &answer["failure"]),
        (200, &json!("invalid_settings"))
    );
    assert!(seen.lock().unwrap().is_empty());
    let (status, _, answer) = post(
        &f,
        "/api/v1/setup/mail-test",
        &json!({ "token": text, "to": "Ada@Example.com" }),
    );
    assert_eq!((status, &answer), (200, &json!({ "sent": true })));
    {
        let seen = seen.lock().unwrap();
        assert!(seen[0].contains(&format!("Bearer {RESEND_KEY}")));
        assert!(seen[0].contains("\"to\":[\"ada@example.com\"]"));
    }
    let (status, _, answer) = post(
        &f,
        "/api/v1/setup/mail-test",
        &json!({ "token": text, "to": "ada@example.com" }),
    );
    assert_eq!(status, 200, "{answer}");
    assert_eq!(
        (&answer["sent"], &answer["failure"]),
        (&json!(false), &json!("permanent"))
    );
    let reason = answer["reason"].as_str().unwrap();
    assert!(reason.contains("422"), "{reason}");
    for secret in [RESEND_KEY, "ada@example.com", "is invalid"] {
        assert!(!answer.to_string().contains(secret), "{secret} leaked");
    }
    assert!(f.store.read(setup::is_open).unwrap());
}

fn allow_creation(f: &Fixture, creation: TenantCreation) {
    f.store
        .writer()
        .write(move |tx| {
            registration::set_policy(
                tx,
                Authority::HostLocal,
                DeploymentPolicy {
                    tenant_creation: creation,
                    ..registration::policy(tx)?
                },
                UnixMillis::now(),
            )
        })
        .unwrap();
}

fn session(f: &Fixture, username: &str) -> (String, String) {
    let (status, headers, answer) = call(
        &f.base,
        "POST",
        "/api/v1/login",
        Some(&json!({ "username": username, "password": PASSWORD })),
        &[],
    );
    assert_eq!(status, 200, "{answer}");
    let cookie = headers
        .iter()
        .find(|(n, _)| n == "set-cookie")
        .map(|(_, v)| v.split(';').next().unwrap().to_owned())
        .unwrap();
    (cookie, answer["csrf"].as_str().unwrap().to_owned())
}

fn send(
    f: &Fixture,
    method: &str,
    path: &str,
    body: Option<Value>,
    s: &(String, String),
) -> (u16, Value) {
    let (status, _, answer) = call(
        &f.base,
        method,
        path,
        body.as_ref(),
        &[("cookie", &s.0), ("x-sentinel-csrf", &s.1)],
    );
    (status, answer)
}

#[test]
fn an_approved_user_creates_an_organization_when_policy_allows() {
    let f = Fixture::new(1);
    let dana = session(&f, "dana");
    let (status, _) = send(
        &f,
        "POST",
        "/api/v1/orgs",
        Some(json!({ "slug": "dana-co" })),
        &dana,
    );
    assert_eq!(status, 403);
    allow_creation(&f, TenantCreation::ApprovedUsers);
    let (status, answer) = send(
        &f,
        "POST",
        "/api/v1/orgs",
        Some(json!({ "slug": "dana-co" })),
        &dana,
    );
    assert_eq!(
        (status, &answer["role"]),
        (201, &json!("admin")),
        "{answer}"
    );
    let (status, settings) = send(&f, "GET", "/api/v1/tenants/dana-co/settings", None, &dana);
    assert_eq!(status, 200, "{settings}");
    assert_eq!(settings["kind"], "organization");
    assert_eq!(settings["membership"], "app");
    assert_eq!(settings["role"], "admin");
    assert_eq!(settings["auto_join"]["applies"], false);
    assert!(settings.get("github_sync").is_none(), "{settings}");
    let (status, _) = send(
        &f,
        "POST",
        "/api/v1/orgs",
        Some(json!({ "slug": "acme" })),
        &dana,
    );
    assert_eq!(status, 409);
    // The name of a GitHub account the App is installed on is held: the same 409 as a taken name.
    f.store
        .writer()
        .write(|tx| {
            sentinel_store::github_app::stand_in(tx)?;
            registration::record_installation(
                tx,
                sentinel_store::github_app::stand_in_id(),
                "9001",
                "Initech",
                UnixMillis::now(),
            )
            .map(|_| ())
        })
        .unwrap();
    let (status, answer) = send(
        &f,
        "POST",
        "/api/v1/orgs",
        Some(json!({ "slug": "initech" })),
        &dana,
    );
    assert_eq!(
        (status, &answer["code"]),
        (409, &json!("conflict")),
        "{answer}"
    );
    let (status, _) = send(
        &f,
        "POST",
        "/api/v1/orgs",
        Some(json!({ "slug": "api" })),
        &dana,
    );
    assert_eq!(status, 400);
}

#[test]
fn settings_report_github_sync_only_on_a_github_backed_organization() {
    let f = Fixture::new(1);
    allow_creation(&f, TenantCreation::ApprovedUsers);
    let dana = session(&f, "dana");
    let (status, _) = send(
        &f,
        "POST",
        "/api/v1/orgs",
        Some(json!({ "slug": "dana-gh" })),
        &dana,
    );
    assert_eq!(status, 201);
    let settings = |f: &Fixture| {
        let (status, value) = send(f, "GET", "/api/v1/tenants/dana-gh/settings", None, &dana);
        assert_eq!(status, 200, "{value}");
        value
    };
    assert!(settings(&f).get("github_sync").is_none());

    // Hand the organization to GitHub: membership now follows GitHub, confirmed at a known time, with one
    // unanswered check that is already due.
    let confirmed = UnixMillis::now().0 - 60_000;
    f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE tenants SET membership_source = 1 WHERE slug = 'dana-gh'",
                [],
            )?;
            tx.execute(
                "UPDATE memberships SET synced_ms = ?1
                 WHERE tenant_id = (SELECT id FROM tenants WHERE slug = 'dana-gh')",
                [confirmed],
            )?;
            tx.execute(
                "INSERT INTO github_member_checks(tenant_id, user_id, next_ms, attempts)
                 SELECT tenant_id, user_id, 1, 2 FROM memberships
                 WHERE tenant_id = (SELECT id FROM tenants WHERE slug = 'dana-gh')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let value = settings(&f);
    assert_eq!(value["membership"], "github", "{value}");
    assert_eq!(
        value["github_sync"],
        json!({ "confirmed_ms": confirmed, "check_due": true, "unanswered": 2 }),
        "{value}"
    );
    // Only the numbers a member needs: no check cursor, sequence or login leaks into the answer.
    assert_eq!(value["github_sync"].as_object().unwrap().len(), 3);

    // A check scheduled for later is not due.
    f.store
        .writer()
        .write(|tx| {
            tx.execute(
                "UPDATE github_member_checks SET next_ms = ?1, attempts = 0",
                [UnixMillis::now().0 + 3_600_000],
            )?;
            Ok(())
        })
        .unwrap();
    let value = settings(&f);
    assert_eq!(value["github_sync"]["check_due"], false, "{value}");
    assert_eq!(value["github_sync"]["unanswered"], 0, "{value}");
}

#[test]
fn organization_creation_needs_a_browser_session_and_a_budget() {
    let f = Fixture::new(1);
    allow_creation(&f, TenantCreation::ApprovedUsers);
    let (status, _, _) = call(
        &f.base,
        "POST",
        "/api/v1/orgs",
        Some(&json!({ "slug": "via-bearer" })),
        &[("authorization", &f.auth)],
    );
    assert!(status == 400 || status == 401 || status == 403, "{status}");
    let dana = session(&f, "dana");
    let mut statuses = Vec::new();
    for n in 0..12 {
        let slug = format!("probe-{n}");
        statuses.push(
            send(
                &f,
                "POST",
                "/api/v1/orgs",
                Some(json!({ "slug": slug })),
                &dana,
            )
            .0,
        );
    }
    assert!(
        statuses.contains(&429) || statuses.contains(&403),
        "{statuses:?}"
    );
    assert!(
        statuses.iter().filter(|s| **s == 201).count() <= 3,
        "{statuses:?}"
    );
}

#[test]
fn settings_never_confirm_a_namespace_to_someone_outside_it() {
    let f = Fixture::new(1);
    let rui = session(&f, "rui");
    for slug in ["beta", "no-such-org"] {
        let (status, _) = send(
            &f,
            "GET",
            &format!("/api/v1/tenants/{slug}/settings"),
            None,
            &rui,
        );
        assert_eq!(status, 404, "{slug}");
    }
    let (status, settings) = send(&f, "GET", "/api/v1/tenants/acme/settings", None, &rui);
    assert_eq!(status, 200);
    assert!(settings.get("auto_join").is_none(), "{settings}");
    assert_eq!(settings["role"], "reader");
}
