//! One-click GitHub App setup over loopback HTTP against `sentinel_github::fake`: the manifest,
//! the conversion, the App put in force without a restart, installation binding and every
//! refusal, with canary credentials that must never leave the sealed columns.

use std::sync::{Arc, Mutex};

#[path = "support/cold.rs"]
mod cold;

#[path = "support/github_app.rs"]
mod support;
use support::{CLIENT_SECRET, WEBHOOK_SECRET, test_key};

use sentinel_core::{
    GithubAppId, TenantId, UnixMillis, UserId,
    auth::{Namespace, Permissions as P, Principal, Role},
};
use sentinel_github::{
    apps::Apps,
    fake::{Account, FakeGithub},
};
use sentinel_link::{controller::Controller, identity::Identity};
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind, provisioning},
    local_auth,
    logs::LogStore,
    objects::Objects,
    registration::{self, Applicant, Terms},
};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery staple";
const PUBLIC_URL: &str = "https://ci.example.com";
const APP_ID: u64 = 4242;
type Seen = Arc<Mutex<Vec<String>>>;

struct Deployment {
    dir: tempfile::TempDir,
    store: Arc<Store>,
    _controller: Controller,
    server: Option<sentinel_api::Server>,
    github: FakeGithub,
    base: String,
    root: UserId,
    tenants: Vec<(&'static str, TenantId)>,
    activated: Arc<Mutex<Vec<u64>>>,
    apps: Apps,
    key: Arc<sentinel_auth::sealed::Key>,
    seen: Seen,
}

impl Drop for Deployment {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown();
        }
    }
}

fn deployment(public_url: Option<&str>) -> Deployment {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let logs = Arc::new(LogStore::open(dir.path().join("logs")).unwrap());
    let objects = Arc::new(Objects::open(dir.path()).unwrap());
    let key_path = dir.path().join("master.key");
    sentinel_auth::sealed::Key::create(&key_path).unwrap();
    let key = Arc::new(sentinel_auth::sealed::Key::load(&key_path).unwrap());
    let now = UnixMillis::now();
    let root = local_auth::bootstrap(&store, "root", "Root", PASSWORD.as_bytes(), now).unwrap();
    let mut tenants = Vec::new();
    for (slug, kind) in [
        ("acme", NamespaceKind::Organization),
        ("beta", NamespaceKind::Organization),
        ("gamma", NamespaceKind::Organization),
        ("root-home", NamespaceKind::Personal(root)),
    ] {
        let id = TenantId::new();
        store
            .writer()
            .write(move |tx| {
                let admin = Principal::new(root, P::ALL, None, None);
                auth::create_namespace(tx, admin, id, Namespace::parse(slug).unwrap(), kind, now)?;
                if slug == "acme" {
                    auth::set_membership(tx, admin, id, root, Role::TenantAdmin)?;
                }
                Ok(())
            })
            .unwrap();
        tenants.push((slug, id));
    }
    let tenant = |slug: &str| tenants.iter().find(|(s, _)| *s == slug).unwrap().1;
    let person = |name: &str, tenant: TenantId, role: Role, github: Option<u64>| {
        let invitation = store
            .writer()
            .write(move |tx| {
                registration::invite(
                    tx,
                    Authority::HostLocal,
                    Terms {
                        tenant: Some(tenant),
                        role: Some(role),
                        identity: None,
                        lifetime_ms: 3_600_000,
                    },
                    now,
                )
            })
            .unwrap();
        let user = match registration::register(
            &store,
            Applicant::Local {
                display_name: name,
                username: &name.to_ascii_lowercase(),
                password: PASSWORD.as_bytes(),
            },
            Some(&invitation.secret),
            now,
        )
        .unwrap()
        {
            registration::Admission::Admitted(user) => user,
            other => panic!("{other:?}"),
        };
        if let Some(id) = github {
            store
                .writer()
                .write(move |tx| {
                    provisioning::link_verified_identity(
                        tx,
                        user,
                        "github",
                        &id.to_string(),
                        None,
                        now,
                    )
                })
                .unwrap();
        }
        user
    };
    person("Alice", tenant("beta"), Role::TenantAdmin, Some(7001));
    person("Bob", tenant("gamma"), Role::TenantAdmin, Some(7002));
    person("Carol", tenant("beta"), Role::Operator, Some(7003));
    let ops = person("Ops", tenant("acme"), Role::Reader, None);
    store
        .writer()
        .write(move |tx| local_auth::set_super_admin(tx, Authority::HostLocal, ops, true, now))
        .unwrap();

    let controller = Controller::start(
        Arc::clone(&store),
        Arc::clone(&logs),
        Arc::clone(&objects),
        Identity::generate("controller").unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let github = FakeGithub::start("unused-oauth-secret");
    let activated = Arc::new(Mutex::new(Vec::new()));
    let apps = Apps::default();
    let recorder = Arc::clone(&activated);
    let server = sentinel_api::Server::start_with(
        sentinel_api::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            store: Arc::clone(&store),
            logs,
            objects,
            controller: controller.handle(),
            secret_key: Some(Arc::clone(&key)),
            sessions: local_auth::Policy::default(),
            intake: None,
            public_url: public_url.map(str::to_owned),
            trusted_proxies: sentinel_api::TrustedProxy::loopback(),
        },
        sentinel_api::Options {
            github_app: sentinel_api::GithubAppSetup {
                web_url: github.base(),
                api_url: github.base(),
                apps: apps.clone(),
                on_activate: Some(Arc::new(move |app| {
                    recorder.lock().unwrap().push(app.app_id);
                })),
            },
            ..sentinel_api::Options::default()
        },
    )
    .unwrap();
    let base = format!("http://{}", server.local_addr());
    Deployment {
        dir,
        store,
        _controller: controller,
        server: Some(server),
        github,
        base,
        root,
        tenants,
        activated,
        apps,
        key,
        seen: Seen::default(),
    }
}

impl Deployment {
    fn tenant(&self, slug: &str) -> TenantId {
        self.tenants.iter().find(|(s, _)| *s == slug).unwrap().1
    }

    /// Every status line, header and body the controller answers is kept for the leak scan.
    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        headers: &[(&str, &str)],
    ) -> (u16, Vec<(String, String)>, Value) {
        self.call_raw(method, path, body.map(Value::to_string), headers)
    }

    fn call_raw(
        &self,
        method: &str,
        path: &str,
        body: Option<String>,
        headers: &[(&str, &str)],
    ) -> (u16, Vec<(String, String)>, Value) {
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .max_redirects(0)
                .build(),
        );
        let url = format!("{}{path}", self.base);
        let response = if method == "GET" {
            let mut r = agent.get(&url);
            for (k, v) in headers {
                r = r.header(*k, *v);
            }
            r.call()
        } else if method == "DELETE" {
            let mut r = agent.delete(&url).force_send_body();
            for (k, v) in headers {
                r = r.header(*k, *v);
            }
            r.send(body.unwrap_or_default().as_bytes())
        } else {
            let mut r = agent.post(&url).header("content-type", "application/json");
            for (k, v) in headers {
                r = r.header(*k, *v);
            }
            r.send(body.unwrap_or_else(|| "{}".into()).as_bytes())
        }
        .unwrap();
        let status = response.status().as_u16();
        let out: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(n, v)| {
                (
                    n.as_str().to_ascii_lowercase(),
                    v.to_str().unwrap_or_default().to_owned(),
                )
            })
            .collect();
        let text = response.into_body().read_to_string().unwrap_or_default();
        let mut seen = self.seen.lock().unwrap();
        seen.push(format!("{status}"));
        seen.extend(out.iter().map(|(n, v)| format!("{n}: {v}")));
        seen.push(text.clone());
        (
            status,
            out,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        )
    }

    fn login(&self, username: &str) -> Session {
        let (status, headers, body) = self.call(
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
        cold::forget_proof(&self.store, &cookie);
        Session {
            cookie,
            csrf: body["csrf"].as_str().unwrap().to_owned(),
        }
    }

    fn post(&self, s: &Session, path: &str, body: Value) -> (u16, Value) {
        let (status, _, body) = self.call(
            "POST",
            path,
            Some(&body),
            &[("cookie", &s.cookie), ("x-sentinel-csrf", &s.csrf)],
        );
        (status, body)
    }

    fn get(&self, s: &Session, path: &str) -> (u16, Value) {
        let (status, _, body) = self.call("GET", path, None, &[("cookie", &s.cookie)]);
        (status, body)
    }

    fn step_up(&self, s: &Session) {
        let (status, body) = self.post(
            s,
            "/api/v1/step-up",
            json!({ "method": "password", "code": PASSWORD }),
        );
        assert_eq!(status, 200, "{body}");
    }

    fn delete(&self, s: &Session, path: &str) -> (u16, Value) {
        let (status, _, body) = self.call(
            "DELETE",
            path,
            None,
            &[("cookie", &s.cookie), ("x-sentinel-csrf", &s.csrf)],
        );
        (status, body)
    }

    fn hook(&self, app: &str, secret: &[u8], body: &str) -> (u16, Value) {
        let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, secret);
        let tag = aws_lc_rs::hmac::sign(&key, body.as_bytes());
        let signature = format!(
            "sha256={}",
            tag.as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let (status, _, body) = self.call_raw(
            "POST",
            &format!("/api/v1/hooks/github/{app}"),
            Some(body.to_owned()),
            &[
                ("x-github-event", "ping"),
                ("x-github-delivery", "72d3162e-cc78-11e3-81ab-4c9367dc0958"),
                ("x-hub-signature-256", &signature),
            ],
        );
        (status, body)
    }

    fn conversion(&self) -> String {
        let body = json!({
            "id": APP_ID,
            "slug": "acme-ci",
            "node_id": "A_kwHO",
            "name": "Acme CI",
            "owner": { "login": "acme-gh", "id": 9000, "type": "Organization" },
            "html_url": format!("{}/apps/acme-ci", self.github.base()),
            "client_id": "Iv23.acmeclient",
            "client_secret": CLIENT_SECRET,
            "webhook_secret": WEBHOOK_SECRET,
            "pem": test_key(),
        })
        .to_string();
        // The positive control: the canaries are in what the fake serves, so the scans below can fail.
        support::assert_present_in_source(&body);
        body
    }

    /// Runs the whole platform-administrator half and returns the stepped-up session.
    fn configure(&self) -> Session {
        let root = self.login("root");
        self.step_up(&root);
        let (status, manifest) = self.post(
            &root,
            "/api/v1/github/app/manifest",
            json!({ "owner": { "kind": "user" } }),
        );
        assert_eq!(status, 200, "{manifest}");
        self.github.add_manifest("code0123", &self.conversion());
        let (status, converted) = self.post(
            &root,
            "/api/v1/github/app/conversion",
            json!({ "code": "code0123", "state": manifest["state"] }),
        );
        assert_eq!(status, 200, "{converted}");
        root
    }

    fn installation(&self, id: u64, login: &str, account: u64, personal: bool) {
        self.github.add_installation(
            id,
            &json!({
                "id": id,
                "app_id": APP_ID,
                "account": {
                    "id": account,
                    "login": login,
                    "type": if personal { "User" } else { "Organization" },
                },
                "suspended_at": null,
                "permissions": {
                    "checks": "write", "contents": "read", "metadata": "read",
                    "pull_requests": "read", "members": "read"
                },
            })
            .to_string(),
        );
    }

    fn org_role(&self, org: &str, org_id: u64, login: &str, user: u64, role: &str) {
        self.github.add_membership(
            org,
            login,
            &json!({
                "state": "active",
                "role": role,
                "user": { "id": user, "login": login },
                "organization": { "id": org_id, "login": org },
            })
            .to_string(),
        );
    }

    fn mint(&self, s: &Session, slug: &str, body: Value) -> (u16, Value) {
        self.post(
            s,
            &format!("/api/v1/tenants/{slug}/github/installation-url"),
            body,
        )
    }

    fn returned(
        &self,
        s: &Session,
        installation: u64,
        state: &str,
        account: Option<&str>,
    ) -> (u16, Value) {
        let mut body =
            json!({ "installation_id": installation, "state": state, "setup_action": "install" });
        if let Some(account) = account {
            body["account"] = json!(account);
        }
        self.post(s, "/api/v1/github/app/installation", body)
    }

    /// By somebody who means the account, whatever it is.
    fn bind(&self, s: &Session, installation: u64, state: &str) -> (u16, Value) {
        let first = self.returned(s, installation, state, None);
        let details = &first.1["details"];
        if details["reason"] != "another_account" {
            return first;
        }
        let (state, account) = (details["state"].as_str(), details["account"].as_str());
        self.returned(s, installation, state.unwrap(), account)
    }

    fn audit_details(&self) -> Vec<String> {
        self.store
            .read(|c| local_auth::recent_audit(c, 100))
            .unwrap()
            .into_iter()
            .map(|r| format!("{} {}", r.event.name(), r.detail.unwrap_or_default()))
            .collect()
    }
}

struct Session {
    cookie: String,
    csrf: String,
}

fn state_of(url: &str) -> String {
    url.split_once("state=").unwrap().1.to_owned()
}

#[test]
fn one_click_setup_puts_the_app_in_force_without_a_restart_and_leaks_no_secret() {
    let d = deployment(Some(PUBLIC_URL));
    let root = d.login("root");
    let (status, view) = d.get(&root, "/api/v1/github/app");
    assert_eq!(status, 200);
    assert_eq!(view["app"], Value::Null);
    assert_eq!(view["can_create"], true);
    assert_eq!(view["webhook_reachable"], true);
    assert_eq!(view["reason"], Value::Null);
    assert_eq!(view["public_url"], PUBLIC_URL);
    assert_eq!(view["webhook_url"], Value::Null);

    let (status, refused) = d.post(
        &root,
        "/api/v1/github/app/manifest",
        json!({ "owner": { "kind": "user" } }),
    );
    assert_eq!(
        (status, &refused["details"]["step_up"]),
        (403, &json!(true))
    );
    d.step_up(&root);
    let (status, manifest) = d.post(
        &root,
        "/api/v1/github/app/manifest",
        json!({ "owner": { "kind": "organization", "login": "acme-gh" } }),
    );
    assert_eq!(status, 200, "{manifest}");
    let state = manifest["state"].as_str().unwrap();
    assert_eq!(
        manifest["action_url"],
        format!(
            "{}/organizations/acme-gh/settings/apps/new?state={state}",
            d.github.base()
        )
    );
    assert!(manifest["expires_ms"].as_i64().unwrap() > UnixMillis::now().0);
    let text: Value = serde_json::from_str(manifest["manifest"].as_str().unwrap()).unwrap();
    assert_eq!(text["url"], PUBLIC_URL);
    assert_eq!(text["hook_attributes"]["active"], true);
    let app = text["hook_attributes"]["url"]
        .as_str()
        .unwrap()
        .strip_prefix("https://ci.example.com/api/v1/hooks/github/")
        .unwrap()
        .to_owned();
    assert_eq!(
        text["redirect_url"],
        "https://ci.example.com/setup/github/created"
    );
    assert_eq!(
        text["setup_url"],
        "https://ci.example.com/setup/github/installed"
    );
    assert_eq!(
        text["callback_urls"],
        json!(["https://ci.example.com/auth/github/callback"])
    );
    assert_eq!(text["public"], true, "others install a shared App");
    assert!(text["name"].as_str().unwrap().len() <= 34);

    // Before the conversion no webhook passes and there is no GitHub sign-in.
    assert_eq!(d.hook(&app, WEBHOOK_SECRET.as_bytes(), "{}").0, 401);
    let (_, health) = d.get(&root, "/api/v1/health");
    assert_eq!(health["github_sign_in"], false);

    d.github.add_manifest("code0123", &d.conversion());
    let (status, converted) = d.post(
        &root,
        "/api/v1/github/app/conversion",
        json!({ "code": "code0123", "state": state }),
    );
    assert_eq!(status, 200, "{converted}");
    assert_eq!(
        converted["app"],
        json!({
            "id": app, "github_id": APP_ID, "slug": "acme-ci", "name": "Acme CI",
            "owner": "acme-gh", "html_url": format!("{}/apps/acme-ci", d.github.base()),
            "shared": true, "usable": true,
        })
    );
    assert_eq!(
        converted["install_url"],
        format!("{}/apps/acme-ci/installations/new", d.github.base())
    );
    assert_eq!(*d.activated.lock().unwrap(), vec![APP_ID]);

    // In force at once: the webhook verifies with the new secret, sign-in uses the App's client.
    assert_eq!(
        d.hook(&app, WEBHOOK_SECRET.as_bytes(), "{\"zen\":\"x\"}"),
        (200, json!({ "pong": true }))
    );
    assert_ne!(
        d.hook(&app, b"some-other-secret-0123456789", "{\"zen\":\"x\"}")
            .0,
        200
    );
    let (_, health) = d.get(&root, "/api/v1/health");
    assert_eq!(health["github_sign_in"], true);

    let (status, view) = d.get(&root, "/api/v1/github/app");
    assert_eq!(status, 200);
    assert_eq!(
        view["webhook_url"],
        format!("https://ci.example.com/api/v1/hooks/github/{app}")
    );
    assert_eq!(view["can_create"], false);
    assert_eq!(view["create_refusal"], "configured");
    assert_eq!(view["app"]["slug"], "acme-ci");

    // Replaying the state, or making a second App, is refused.
    let (status, replay) = d.post(
        &root,
        "/api/v1/github/app/conversion",
        json!({ "code": "code0123", "state": state }),
    );
    assert_eq!(status, 404, "{replay}");
    let (status, again) = d.post(
        &root,
        "/api/v1/github/app/manifest",
        json!({ "owner": { "kind": "user" } }),
    );
    assert_eq!(
        (status, &again["details"]["reason"]),
        (409, &json!("configured"))
    );

    // A member sees what GitHub shows of the App; an organization's administrator may still make one of their own.
    let carol = d.login("carol");
    assert_eq!(d.get(&carol, "/api/v1/github/app").0, 403);
    let (status, reduced) = d.get(&carol, "/api/v1/tenants/beta/github/app");
    assert_eq!(status, 200);
    assert_eq!(reduced["app"]["shared"], true);
    assert_eq!(reduced["public_url"], Value::Null);
    assert_eq!(reduced["webhook_url"], Value::Null);
    assert_eq!(reduced["can_create"], false);
    assert_eq!(reduced["app"]["slug"], "acme-ci");
    let alice = d.login("alice");
    let (_, administrators) = d.get(&alice, "/api/v1/tenants/beta/github/app");
    assert_eq!(administrators["can_create"], true);
    assert_eq!(administrators["webhook_url"], Value::Null);
    let (status, _, _) = d.call("GET", "/api/v1/github/app", None, &[]);
    assert_eq!(status, 401);

    assert!(
        d.audit_details()
            .iter()
            .any(|line| line == &format!("github-app-created app {APP_ID} acme-ci"))
    );
    assert_no_canary(&d);
}

/// No answer, audit row or database byte outside the sealed columns holds a canary.
fn assert_no_canary(d: &Deployment) {
    support::assert_clean_text(
        "an HTTP answer",
        &d.seen.lock().unwrap().join(
            "
",
        ),
    );
    support::assert_clean_text(
        "the audit log",
        &d.audit_details().join(
            "
",
        ),
    );
    support::assert_clean_database(d.dir.path());
}

#[test]
fn a_refused_state_answers_one_way_and_is_audited() {
    let d = deployment(Some(PUBLIC_URL));
    let root = d.login("root");
    d.step_up(&root);
    let manifest = |s: &Session| {
        let (status, body) = d.post(
            s,
            "/api/v1/github/app/manifest",
            json!({ "owner": { "kind": "user" } }),
        );
        assert_eq!(status, 200, "{body}");
        body["state"].as_str().unwrap().to_owned()
    };
    let convert = |s: &Session, state: &str| {
        d.post(
            s,
            "/api/v1/github/app/conversion",
            json!({ "code": "code0123", "state": state }),
        )
    };
    let state = manifest(&root);
    // The same person in another session, and another platform administrator.
    let elsewhere = d.login("root");
    d.step_up(&elsewhere);
    let ops = d.login("ops");
    d.step_up(&ops);
    let wrong = "0".repeat(64);
    let mut answers = Vec::new();
    for (session, presented) in [
        (&elsewhere, state.as_str()),
        (&ops, state.as_str()),
        (&root, wrong.as_str()),
        (&root, "not-a-state"),
    ] {
        answers.push(convert(session, presented));
    }
    for (status, body) in &answers {
        assert_eq!(*status, 404, "{body}");
        assert_eq!(body["message"], answers[0].1["message"]);
    }
    assert_eq!(
        d.github.received().len(),
        0,
        "a refused state never reaches GitHub"
    );

    // Expiry: age the state as ten minutes would.
    d.store
        .writer()
        .write(|tx| {
            tx.execute_batch(
                "DROP TRIGGER github_app_state_update;
                 UPDATE github_app_states SET expires_ms = created_ms + 1;",
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(convert(&root, &state).0, 404);

    let audit = d.audit_details();
    for line in [
        "github-app-state-refused manifest foreign",
        "github-app-state-refused manifest unknown",
        "github-app-state-refused manifest expired",
    ] {
        assert!(audit.iter().any(|l| l == line), "{line}: {audit:?}");
    }

    // A non-administrator never reaches the flow; a stale step-up is asked for again.
    let alice = d.login("alice");
    d.step_up(&alice);
    let (status, body) = d.post(
        &alice,
        "/api/v1/github/app/manifest",
        json!({ "owner": { "kind": "user" } }),
    );
    assert_eq!((status, body.get("details")), (403, None));
    assert_eq!(convert(&alice, &state).0, 404);
    let (status, body) = d.post(
        &root,
        "/api/v1/github/app/manifest",
        json!({ "owner": { "kind": "organization", "login": "../evil" } }),
    );
    assert_eq!(status, 400, "{body}");

    // A spent state stays spent even when GitHub fails the conversion.
    let fresh = manifest(&root);
    let (status, failed) = convert(&root, &fresh);
    assert_eq!(status, 502, "{failed}");
    assert_eq!(failed["code"], "upstream_failed");
    d.github.add_manifest("code0123", &d.conversion());
    assert_eq!(convert(&root, &fresh).0, 404);
    assert!(d.activated.lock().unwrap().is_empty());
    assert_no_canary(&d);
}

#[test]
fn an_installation_binds_only_for_its_account_or_an_owner_and_only_once() {
    let d = deployment(Some(PUBLIC_URL));
    let root = d.configure();
    d.installation(11, "beta-gh", 8001, false);
    d.installation(12, "gamma-gh", 8002, false);
    d.installation(13, "alice-gh", 7001, true);
    d.installation(14, "someone-gh", 7999, true);
    d.github.add_user(7001, "alice-gh");
    d.github.add_user(7002, "bob-gh");
    d.org_role("beta-gh", 8001, "alice-gh", 7001, "admin");
    d.org_role("gamma-gh", 8002, "alice-gh", 7001, "member");
    d.org_role("beta-gh", 8001, "bob-gh", 7002, "admin");

    let alice = d.login("alice");
    let (status, minted) = d.mint(&alice, "beta", json!({}));
    assert_eq!(status, 200, "{minted}");
    let url = minted["install_url"].as_str().unwrap();
    assert!(
        url.starts_with(&format!(
            "{}/apps/acme-ci/installations/new?state=",
            d.github.base()
        )),
        "{url}"
    );
    let first = state_of(url);
    let (status, bound) = d.bind(&alice, 11, &first);
    assert_eq!(status, 200, "{bound}");
    assert_eq!(bound, json!({ "tenant": "beta", "account": "beta-gh" }));
    assert_eq!(d.bind(&alice, 11, &first).0, 404, "a state binds once");

    let next = |s: &Session, slug: &str| {
        state_of(
            d.mint(s, slug, json!({})).1["install_url"]
                .as_str()
                .unwrap(),
        )
    };
    let refusal = |(status, body): (u16, Value)| (status, body["details"]["reason"].clone());
    assert_eq!(
        refusal(d.bind(&alice, 12, &next(&alice, "beta"))),
        (403, json!("not_org_owner"))
    );
    assert_eq!(
        refusal(d.bind(&alice, 14, &next(&alice, "beta"))),
        (403, json!("cross_account"))
    );
    assert_eq!(
        refusal(d.bind(&alice, 99, &next(&alice, "beta"))),
        (403, json!("foreign_installation"))
    );
    // The tenant comes from the state: a personal installation lands where the state was minted.
    assert_eq!(
        d.bind(&alice, 13, &next(&alice, "beta")),
        (200, json!({ "tenant": "beta", "account": "alice-gh" }))
    );

    // Bob owns beta-gh on GitHub too, but the installation is bound to beta already.
    let bob = d.login("bob");
    assert_eq!(
        refusal(d.bind(&bob, 11, &next(&bob, "gamma"))),
        (409, json!("not_connectable"))
    );
    // Bob is told whom to ask, and the audit log says why.
    let (_, told) = d.bind(&bob, 11, &next(&bob, "gamma"));
    assert_eq!(
        told["message"],
        "this GitHub account cannot be connected here; ask the administrator of this Sentinel"
    );
    assert!(
        d.audit_details()
            .iter()
            .any(|line| line.ends_with("installation 11 is bound elsewhere"))
    );
    // A state belongs to the person who minted it.
    let alices = next(&alice, "beta");
    assert_eq!(d.bind(&bob, 13, &alices).0, 404);
    // Bob administers gamma only, Carol administers nothing.
    assert_eq!(d.mint(&bob, "beta", json!({})).0, 404);
    let carol = d.login("carol");
    assert_eq!(d.mint(&carol, "beta", json!({})).0, 403);

    // A platform administrator outside the tenant gives a reason and a fresh step-up.
    assert_eq!(d.mint(&root, "gamma", json!({})).0, 400);
    let (status, minted) = d.mint(&root, "gamma", json!({ "reason": "onboarding gamma" }));
    assert_eq!(status, 200, "{minted}");
    let stale = d.login("root");
    let (status, body) = d.mint(&stale, "gamma", json!({ "reason": "onboarding gamma" }));
    assert_eq!((status, &body["details"]["step_up"]), (403, &json!(true)));
    assert!(
        d.audit_details()
            .iter()
            .any(|l| l == "platform-override onboarding gamma")
    );
    // An organization's installation never lands in a personal namespace.
    let (_, home) = d.mint(&root, "root-home", json!({ "reason": "home" }));
    assert_eq!(
        refusal(d.bind(&root, 12, &state_of(home["install_url"].as_str().unwrap()))),
        (403, json!("tenant_mismatch"))
    );
    // A platform administrator needs no GitHub proof: gamma-gh binds to gamma.
    assert_eq!(
        d.bind(
            &root,
            12,
            &state_of(minted["install_url"].as_str().unwrap())
        ),
        (200, json!({ "tenant": "gamma", "account": "gamma-gh" }))
    );
    let bound: Vec<(String, Vec<u8>)> = d
        .store
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT external_id, tenant_id FROM installations WHERE tenant_id IS NOT NULL ORDER BY external_id",
            )?;
            let mut rows = Vec::new();
            for row in stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))? {
                rows.push(row?);
            }
            Ok(rows)
        })
        .unwrap();
    assert_eq!(
        bound,
        vec![
            ("11".to_owned(), d.tenant("beta").as_bytes().to_vec()),
            ("12".to_owned(), d.tenant("gamma").as_bytes().to_vec()),
            ("13".to_owned(), d.tenant("beta").as_bytes().to_vec()),
        ]
    );
    let _ = d.root;
    assert_no_canary(&d);
}

#[test]
fn an_unreachable_controller_is_told_so_and_gets_an_inactive_webhook() {
    let d = deployment(Some("https://ci.tail1234.ts.net"));
    let root = d.login("root");
    d.step_up(&root);
    let (_, view) = d.get(&root, "/api/v1/github/app");
    assert_eq!(view["webhook_reachable"], false);
    assert_eq!(view["reason"], "tailnet_only");
    assert_eq!(view["can_create"], true);
    let (status, manifest) = d.post(
        &root,
        "/api/v1/github/app/manifest",
        json!({ "owner": { "kind": "user" } }),
    );
    assert_eq!(status, 200, "{manifest}");
    let text: Value = serde_json::from_str(manifest["manifest"].as_str().unwrap()).unwrap();
    assert_eq!(text["hook_attributes"]["active"], false);
    assert!(text.get("default_events").is_none());

    let none = deployment(None);
    let root = none.login("root");
    let (_, view) = none.get(&root, "/api/v1/github/app");
    assert_eq!(view["webhook_reachable"], false);
    assert_eq!(view["reason"], "no_public_url");
    assert_eq!(view["webhook_url"], Value::Null);
    assert_eq!(view["can_create"], false);
    assert_eq!(view["create_refusal"], "no_public_url");
}

/// One organization's own App as its administrator makes it: the id here, its webhook secret and its answer.
struct Own {
    app: String,
    secret: String,
    converted: Value,
}

impl Deployment {
    /// `login` owns the App `github_id` on GitHub, as account `owner_id`.
    fn own_app(&self, s: &Session, slug: &str, github_id: u64, login: &str, owner_id: u64) -> Own {
        let (status, manifest) = self.post(
            s,
            &format!("/api/v1/tenants/{slug}/github/app/manifest"),
            json!({ "owner": { "kind": "organization", "login": login } }),
        );
        assert_eq!(status, 200, "{manifest}");
        let text: Value = serde_json::from_str(manifest["manifest"].as_str().unwrap()).unwrap();
        assert_eq!(text["public"], false);
        let (client, client_secret, secret) = (
            format!("Iv23.{login}"),
            format!("client-secret-of-{login}"),
            format!("webhook-secret-of-{login}"),
        );
        let app = json!({
            "id": github_id,
            "slug": format!("{login}-ci"),
            "node_id": "A_kwHO",
            "name": format!("{login} CI"),
            "owner": { "login": login, "id": owner_id, "type": "Organization" },
            "html_url": format!("{}/apps/{login}-ci", self.github.base()),
        });
        self.github
            .add_app(github_id, &app.to_string(), &client, &client_secret);
        let mut conversion = app;
        conversion["client_id"] = json!(client);
        conversion["client_secret"] = json!(client_secret);
        conversion["webhook_secret"] = json!(secret);
        conversion["pem"] = json!(test_key());
        let code = format!("code{github_id}");
        self.github.add_manifest(&code, &conversion.to_string());
        let (status, converted) = self.post(
            s,
            "/api/v1/github/app/conversion",
            json!({ "code": code, "state": manifest["state"] }),
        );
        assert_eq!(status, 200, "{converted}");
        Own {
            app: converted["app"]["id"].as_str().unwrap().to_owned(),
            secret,
            converted,
        }
    }

    /// The random part of the sign-in address, as an administrator of the organization reads it.
    fn code(&self, s: &Session, slug: &str) -> String {
        let (status, view) = self.get(s, &format!("/api/v1/tenants/{slug}/github/app"));
        assert_eq!(status, 200, "{view}");
        let address = view["sign_in_url"].as_str().unwrap();
        let code = address
            .strip_prefix("https://ci.example.com/login?organization=")
            .unwrap();
        assert!(code.len() == 32 && code.bytes().all(|b| b.is_ascii_hexdigit()));
        code.to_owned()
    }

    /// Everything a browser does from the sign-in address of `organization` on.
    fn through_github(&self, code: &str, account: u64) -> (u16, Option<Session>, String) {
        self.github.sign_in_as(Some(Account {
            id: account,
            login: format!("gh-{account}"),
            email: format!("{account}@example.com"),
        }));
        let (status, headers, page) = self.call(
            "GET",
            &format!("/auth/github/start?organization={code}&return_to=%2F"),
            None,
            &[],
        );
        assert_eq!(status, 303, "{page}");
        self.finish(&headers)
    }

    /// From GitHub's authorization page back, with the cookie the start set.
    fn finish(&self, started: &[(String, String)]) -> (u16, Option<Session>, String) {
        let header = |name: &str| {
            started
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
                .unwrap()
        };
        let cookie = header("set-cookie").split(';').next().unwrap();
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .max_redirects(0)
                .build(),
        );
        let at_github = agent.get(header("location")).call().unwrap();
        let back = at_github.headers()["location"].to_str().unwrap().to_owned();
        let query = back
            .strip_prefix("https://ci.example.com/auth/github/callback?")
            .unwrap();
        let (status, _, page) = self.call(
            "GET",
            &format!("/auth/github/callback?{query}"),
            None,
            &[("cookie", cookie)],
        );
        assert_eq!(status, 200, "{page}");
        let (status, headers, page) = self.call(
            "GET",
            "/auth/github/finish",
            None,
            &[("cookie", cookie), ("sec-fetch-site", "same-origin")],
        );
        let page = page.as_str().unwrap_or_default().to_owned();
        let session = headers
            .iter()
            .filter(|(n, _)| n == "set-cookie")
            .find(|(_, v)| v.starts_with("__Host-sentinel_session=") && !v.contains("Max-Age=0"))
            .map(|(_, v)| Session {
                cookie: v.split(';').next().unwrap().to_owned(),
                csrf: String::new(),
            });
        (status, session, page)
    }

    /// Links the GitHub account through the App of `organization`, as the person does on their account page.
    fn link(&self, s: &Session, organization: &str, account: u64) {
        self.github.sign_in_as(Some(Account {
            id: account,
            login: format!("gh-{account}"),
            email: format!("{account}@example.com"),
        }));
        let (status, headers, started) = self.call(
            "POST",
            "/api/v1/identities/github/link",
            Some(&json!({ "organization": organization })),
            &[("cookie", &s.cookie), ("x-sentinel-csrf", &s.csrf)],
        );
        assert_eq!(status, 200, "{started}");
        let signin = headers
            .iter()
            .find(|(n, _)| n == "set-cookie")
            .map(|(_, v)| v.split(';').next().unwrap().to_owned())
            .unwrap();
        // The finish sees the session too: a link belongs to the session it was started in.
        let cookie = format!("{signin}; {}", s.cookie);
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .max_redirects(0)
                .build(),
        );
        let at_github = agent
            .get(started["authorize_url"].as_str().unwrap())
            .call()
            .unwrap();
        let back = at_github.headers()["location"].to_str().unwrap().to_owned();
        let query = back.split_once('?').unwrap().1;
        let (status, _, page) = self.call(
            "GET",
            &format!("/auth/github/callback?{query}"),
            None,
            &[("cookie", &signin)],
        );
        assert_eq!(status, 200, "{page}");
        let (status, _, page) = self.call(
            "GET",
            "/auth/github/finish",
            None,
            &[("cookie", &cookie), ("sec-fetch-site", "same-origin")],
        );
        assert_eq!(status, 200, "{page}");
    }
}

const PING: &str = "{\"zen\":\"x\"}";

#[test]
fn two_organizations_have_an_app_each_and_neither_sees_the_other() {
    let d = deployment(Some(PUBLIC_URL));
    let (alice, bob) = (d.login("alice"), d.login("bob"));
    let (status, body) = d.post(
        &alice,
        "/api/v1/tenants/beta/github/app/manifest",
        json!({ "owner": { "kind": "user" } }),
    );
    assert_eq!((status, &body["details"]["step_up"]), (403, &json!(true)));
    d.step_up(&alice);
    d.step_up(&bob);
    let before = d.get(&alice, "/api/v1/tenants/beta/github/app");
    let gamma = d.own_app(&bob, "gamma", 5002, "gamma-gh", 8002);
    assert_eq!(
        d.get(&alice, "/api/v1/tenants/beta/github/app"),
        before,
        "another organization's App changes nothing here"
    );
    let beta = d.own_app(&alice, "beta", 5001, "beta-gh", 8001);

    // Each sees its own, and what belongs to the platform is closed to both.
    for (session, slug, login, own) in [
        (&alice, "beta", "beta-gh", &beta),
        (&bob, "gamma", "gamma-gh", &gamma),
    ] {
        let (_, view) = d.get(session, &format!("/api/v1/tenants/{slug}/github/app"));
        assert_eq!(view["app"]["id"], *own.app);
        assert_eq!(view["app"]["owner"], login);
        assert_eq!(view["app"]["shared"], false);
        assert_eq!(view["create_refusal"], "configured");
        assert_eq!(d.get(session, "/api/v1/github/apps").0, 403);
        assert_eq!(d.get(session, "/api/v1/github/app").0, 403);
    }
    let root = d.login("root");
    let (_, all) = d.get(&root, "/api/v1/github/apps");
    assert_eq!(all["apps"].as_array().unwrap().len(), 2, "{all}");

    // A delivery is checked against the secret of the App it is addressed to and no other. An address of no App answers
    // like a wrong signature.
    assert_eq!(d.hook(&beta.app, beta.secret.as_bytes(), PING).0, 200);
    assert_eq!(d.hook(&gamma.app, gamma.secret.as_bytes(), PING).0, 200);
    let crossed = d.hook(&gamma.app, beta.secret.as_bytes(), PING);
    assert_eq!(crossed.0, 401);
    assert_eq!(d.hook(&beta.app, gamma.secret.as_bytes(), PING), crossed);
    let nobody = GithubAppId::new().to_string();
    assert_eq!(d.hook(&nobody, beta.secret.as_bytes(), PING), crossed);
    assert_eq!(d.hook("nothing", beta.secret.as_bytes(), PING), crossed);

    // The general page offers nothing, and an organization without an App is the same as none.
    let ask = |query: &str| {
        d.call("GET", &format!("/api/v1/sign-in{query}"), None, &[])
            .2
    };
    assert_eq!(ask(""), json!({ "github": null }));
    assert_eq!(ask("?organization=acme"), json!({ "github": null }));
    assert_eq!(ask("?organization=nobody-here"), json!({ "github": null }));
    // Nor does the name of one that has an App: only its address does.
    assert_eq!(ask("?organization=beta"), json!({ "github": null }));
    let code = d.code(&alice, "beta");
    let at = |code: &str| ask(&format!("?organization={code}"))["github"].clone();
    assert_eq!(
        at(&code),
        format!("https://ci.example.com/auth/github/start?organization={code}")
    );
    let start = |at: &str| {
        let path = format!("/auth/github/start?organization={at}");
        let (status, _, page) = d.call("GET", &path, None, &[]);
        (status, page)
    };
    assert_eq!(start("acme").0, 404);
    assert_eq!(start("acme"), start("nobody-here"));
    assert_eq!(start("beta"), start("nobody-here"));
    assert_eq!(start(&code).0, 303);
    // Somebody with an account cannot ask by name either, unless they are a member.
    let link = |s: &Session, slug: &str| {
        let body = json!({ "organization": slug });
        d.post(s, "/api/v1/identities/github/link", body)
    };
    assert_eq!(link(&bob, "beta"), link(&bob, "nobody-here"));
    assert_eq!(link(&bob, "beta").0, 404);
    assert_eq!(link(&alice, "beta").0, 200);

    // Invitations lead there.
    let invited = d.post(
        &alice,
        "/api/v1/tenants/beta/invitations",
        json!({ "email": "new@example.com" }),
    );
    assert_eq!(invited.1["sign_in_code"], code, "{}", invited.1);

    // An administrator renews it, and the one before is like one that never was.
    let renew = "/api/v1/tenants/beta/github/app/sign-in-address";
    assert_eq!(d.post(&bob, renew, json!({})).0, 404);
    let (status, view) = d.post(&alice, renew, json!({}));
    assert_eq!(status, 200, "{view}");
    let renewed = d.code(&alice, "beta");
    assert!(view["sign_in_url"].as_str().unwrap().ends_with(&renewed));
    assert_ne!(renewed, code);
    assert_eq!(at(&code), Value::Null);
    assert_eq!(start(&code), start("nobody-here"));
    assert_eq!(start(&renewed).0, 303);
    let (_, _, health) = d.call("GET", "/api/v1/health", None, &[]);
    assert_eq!(health["github_sign_in"], false);

    // The account that owns the App needs no proof: registering the App there took its administrator. One App cannot read
    // another's installation.
    d.github.add_installation(
        21,
        &json!({
            "id": 21, "app_id": 5001,
            "account": { "id": 8001, "login": "beta-gh", "type": "Organization" },
            "suspended_at": null,
            "permissions": { "checks": "write", "contents": "read", "metadata": "read" },
        })
        .to_string(),
    );
    let (_, minted) = d.mint(&bob, "gamma", json!({}));
    let (status, refused) = d.bind(&bob, 21, &state_of(minted["install_url"].as_str().unwrap()));
    assert_eq!(
        (status, &refused["details"]["reason"]),
        (403, &json!("foreign_installation"))
    );
    let install = beta.converted["install_url"].as_str().unwrap();
    assert!(install.contains("/apps/beta-gh-ci/installations/new?state="));
    assert_eq!(
        d.bind(&alice, 21, &state_of(install)),
        (200, json!({ "tenant": "beta", "account": "beta-gh" }))
    );
    // The fake lists every repository it holds, whichever token asks: another account's is left out here all the same.
    for (id, owner, account, name) in [
        (61, "beta-gh", 8001, "ledger"),
        (62, "gamma-gh", 8002, "atlas"),
    ] {
        d.github.add_repository(
            id,
            &json!({
                "id": id, "name": name, "full_name": format!("{owner}/{name}"),
                "owner": { "id": account, "login": owner }, "clone_url": format!("https://github.com/{owner}/{name}.git"),
                "default_branch": "main", "private": true, "fork": false, "archived": false,
                "pushed_at": "2026-12-01T10:00:00Z",
            })
            .to_string(),
        );
    }
    let (status, listed) = d.get(&alice, "/api/v1/tenants/beta/github/repositories");
    assert_eq!(status, 200, "{listed}");
    assert_eq!(listed["repositories"][0]["full_name"], "beta-gh/ledger");
    assert_eq!(
        listed["repositories"].as_array().unwrap().len(),
        1,
        "{listed}"
    );

    // Removing one leaves the other.
    let mine = "/api/v1/tenants/beta/github/app";
    assert_eq!(d.delete(&alice, mine).0, 400, "without the proof");
    let name = d.get(&alice, mine).1["app"]["name"].clone();
    let (status, _, removed) = d.call(
        "DELETE",
        mine,
        Some(&json!({ "proof": { "confirm": name, "password": PASSWORD } })),
        &[("cookie", &alice.cookie), ("x-sentinel-csrf", &alice.csrf)],
    );
    assert_eq!(status, 200, "{removed}");
    assert_eq!(d.hook(&beta.app, beta.secret.as_bytes(), PING), crossed);
    assert_eq!(at(&renewed), Value::Null);
    assert_eq!(d.post(&alice, renew, json!({})).0, 404);
    assert_eq!(d.hook(&gamma.app, gamma.secret.as_bytes(), PING).0, 200);
}

/// GitHub's page offers every account of the person, and the first one is their own.
#[test]
fn an_app_installed_on_another_account_connects_nothing_until_that_account_is_named() {
    let d = deployment(Some(PUBLIC_URL));
    let root = d.login("root");
    d.step_up(&root);
    let own = d.own_app(&root, "acme", 5003, "acme-gh", 9000);
    let on = |id: u64, login: &str, account: u64, kind: &str| {
        let body = json!({
            "id": id, "app_id": 5003,
            "account": { "id": account, "login": login, "type": kind },
            "suspended_at": null,
            "permissions": { "checks": "write", "contents": "read", "metadata": "read" },
        });
        d.github.add_installation(id, &body.to_string());
    };
    on(31, "root-gh", 7100, "User");
    on(32, "acme-gh", 9000, "Organization");
    let bound = || -> Vec<String> {
        d.store
            .read(|c| {
                let mut rows = c.prepare(
                    "SELECT external_id FROM installations WHERE tenant_id IS NOT NULL ORDER BY 1",
                )?;
                Ok(rows
                    .query_map([], |r| r.get(0))?
                    .collect::<Result<_, _>>()?)
            })
            .unwrap()
    };

    let state = state_of(own.converted["install_url"].as_str().unwrap());
    let (status, asked) = d.returned(&root, 31, &state, None);
    let details = &asked["details"];
    assert_eq!(
        (status, &details["reason"]),
        (409, &json!("another_account"))
    );
    assert_eq!(details["account"], "root-gh");
    assert_eq!(details["owner"], "acme-gh");
    assert_eq!(details["tenant"], "acme");
    let state = details["state"].as_str().unwrap();
    assert_eq!(
        details["install_url"],
        format!(
            "{}/apps/acme-gh-ci/installations/new/permissions?suggested_target_id=9000&state={state}",
            d.github.base()
        )
    );
    assert_eq!(bound(), Vec::<String>::new());

    // Another name than the installation's is no yes to it.
    let (status, asked) = d.returned(&root, 31, state, Some("acme-gh"));
    assert_eq!((status, bound().len()), (409, 0), "{asked}");
    // The way to the owner's account needs no second question.
    let state = asked["details"]["state"].as_str().unwrap();
    assert_eq!(
        d.returned(&root, 32, state, None),
        (200, json!({ "tenant": "acme", "account": "acme-gh" }))
    );
    // Named, the other is connected as well, and from then on it is known.
    let fresh = || {
        let (_, minted) = d.mint(&root, "acme", json!({}));
        state_of(minted["install_url"].as_str().unwrap())
    };
    let (_, asked) = d.returned(&root, 31, &fresh(), None);
    let state = asked["details"]["state"].as_str().unwrap();
    assert_eq!(d.returned(&root, 31, state, Some("root-gh")).0, 200);
    assert_eq!(bound(), ["31", "32"]);
    assert_eq!(d.returned(&root, 31, &fresh(), None).0, 200);

    // Naming an account is no proof of it.
    let alice = d.login("alice");
    d.step_up(&alice);
    let beta = d.own_app(&alice, "beta", 5001, "beta-gh", 8001);
    d.github.add_installation(
        33,
        &json!({
            "id": 33, "app_id": 5001,
            "account": { "id": 7999, "login": "someone-gh", "type": "User" },
            "suspended_at": null,
            "permissions": { "checks": "write", "contents": "read", "metadata": "read" },
        })
        .to_string(),
    );
    let state = state_of(beta.converted["install_url"].as_str().unwrap());
    assert_eq!(d.bind(&alice, 33, &state).0, 403);
}

/// One person sets up several organizations with the shared App, and GitHub's page still has the account of the last.
#[test]
fn a_shared_app_asks_before_an_account_of_another_name_is_connected() {
    let d = deployment(Some(PUBLIC_URL));
    let root = d.configure();
    d.installation(11, "beta", 8001, false);
    d.installation(12, "acme", 8002, false);
    let state = |slug: &str, body: Value| {
        state_of(d.mint(&root, slug, body).1["install_url"].as_str().unwrap())
    };
    let (status, asked) = d.returned(&root, 11, &state("acme", json!({})), None);
    let details = &asked["details"];
    assert_eq!(
        (status, &details["reason"]),
        (409, &json!("another_account"))
    );
    assert_eq!(details["owner"], Value::Null);
    assert_eq!(
        d.returned(&root, 12, details["state"].as_str().unwrap(), None)
            .0,
        200
    );
}

/// Somebody closed the tab on GitHub, or an owner there approved the request later: no browser came back with a state.
#[test]
fn an_own_app_that_is_installed_is_found_without_a_way_back() {
    let d = deployment(Some(PUBLIC_URL));
    let (alice, bob) = (d.login("alice"), d.login("bob"));
    d.step_up(&alice);
    d.step_up(&bob);
    let path = |slug: &str| format!("/api/v1/tenants/{slug}/github/app/installation");
    assert_eq!(
        d.get(&alice, &path("beta")),
        (200, json!({ "account": null })),
        "no App"
    );
    d.own_app(&alice, "beta", 5001, "beta-gh", 8001);
    d.own_app(&bob, "gamma", 5002, "gamma-gh", 8002);
    let installed = |id: u64, app: u64, login: &str, account: u64| {
        d.github.add_installation(
            id,
            &json!({
                "id": id, "app_id": app, "suspended_at": null,
                "account": { "id": account, "login": login, "type": "Organization" },
                "permissions": { "checks": "write", "contents": "read", "members": "read" },
            })
            .to_string(),
        );
    };
    // Another organization's App, and this one's on an account that does not own it, are not it.
    installed(21, 5002, "gamma-gh", 8002);
    installed(22, 5001, "elsewhere", 8003);
    assert_eq!(
        d.get(&alice, &path("beta")),
        (200, json!({ "account": null }))
    );
    let (status, body) = d.post(&alice, &path("beta"), json!({}));
    assert_eq!(
        (status, &body["details"]["reason"]),
        (409, &json!("not_installed"))
    );

    installed(23, 5001, "beta-gh", 8001);
    assert_eq!(
        d.get(&alice, &path("beta")),
        (200, json!({ "account": "beta-gh" }))
    );
    assert_eq!(d.get(&bob, &path("beta")).0, 404);
    assert_eq!(d.post(&bob, &path("beta"), json!({})).0, 404);
    assert_eq!(
        d.post(&alice, &path("beta"), json!({})),
        (200, json!({ "tenant": "beta", "account": "beta-gh" }))
    );
    let (_, listed) = d.get(&alice, "/api/v1/tenants/beta/github/installations");
    assert_eq!(listed["installations"][0]["account"], "beta-gh");
    assert_eq!(listed["installations"].as_array().unwrap().len(), 1);
}

#[test]
fn a_person_in_two_organizations_is_one_account_and_each_sign_in_opens_one() {
    let d = deployment(Some(PUBLIC_URL));
    let (alice, bob) = (d.login("alice"), d.login("bob"));
    d.step_up(&alice);
    d.step_up(&bob);
    d.own_app(&alice, "beta", 5001, "beta-gh", 8001);
    d.own_app(&bob, "gamma", 5002, "gamma-gh", 8002);
    let (root, gamma) = (d.root, d.tenant("gamma"));
    let carol = d.login("carol");
    let (_, me) = d.get(&carol, "/api/v1/me");
    let id: UserId = me["user"].as_str().unwrap().parse().unwrap();
    d.store
        .writer()
        .write(move |tx| {
            let admin = Principal::new(root, P::ALL, None, None);
            auth::set_membership(tx, admin, gamma, id, Role::Reader)
        })
        .unwrap();
    d.step_up(&carol);
    let (_, security) = d.get(&carol, "/api/v1/me/security");
    assert_eq!(
        security["github_links"],
        json!([{ "organization": "beta" }, { "organization": "gamma" }])
    );
    d.link(&carol, "beta", 7100);
    d.link(&carol, "gamma", 7100);

    // Who is no administrator is not told the address.
    let (_, seen) = d.get(&carol, "/api/v1/tenants/gamma/github/app");
    assert_eq!(seen["sign_in_url"], Value::Null);

    for (admin, slug, other) in [(&alice, "beta", "gamma"), (&bob, "gamma", "beta")] {
        let (status, session, page) = d.through_github(&d.code(admin, slug), 7100);
        assert_eq!(status, 200, "{page}");
        let mut session = session.unwrap();
        session.csrf = d.get(&session, "/api/v1/me").1["csrf"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(d.get(&session, "/api/v1/me").1["user"], me["user"]);
        let (_, tenants) = d.get(&session, "/api/v1/tenants");
        let slugs: Vec<&str> = tenants["tenants"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["slug"].as_str().unwrap())
            .collect();
        assert_eq!(slugs, [slug]);
        // The other one answers as it does to a stranger.
        let hidden = d.get(&session, &format!("/api/v1/tenants/{other}/repos"));
        assert_eq!(hidden.0, 404);
        assert_eq!(
            hidden,
            d.get(&session, "/api/v1/tenants/nobody-here/repos"),
            "{other}"
        );
        let (_, security) = d.get(&session, "/api/v1/me/security");
        assert_eq!(security["organization"], slug);
        assert_eq!(security["github_links"], json!([]));
        assert!(!security.to_string().contains(other), "{security}");
        // What belongs to the whole account stays closed.
        for (path, body) in [
            ("/api/v1/me/email", json!({ "email": "new@example.com" })),
            ("/api/v1/mfa/enroll", json!({ "password": PASSWORD })),
            (
                "/api/v1/password",
                json!({ "current": PASSWORD, "new": "another long password" }),
            ),
            (
                "/api/v1/identities/github/link",
                json!({ "organization": other }),
            ),
        ] {
            let (status, refused) = d.post(&session, path, body);
            assert_eq!(
                (status, &refused["details"]["reason"]),
                (403, &json!("organization_session")),
                "{path}: {refused}"
            );
        }
    }
}

#[test]
fn one_app_with_a_lost_key_stops_nobody_else() {
    let d = deployment(Some(PUBLIC_URL));
    let (alice, bob) = (d.login("alice"), d.login("bob"));
    d.step_up(&alice);
    d.step_up(&bob);
    let beta = d.own_app(&alice, "beta", 5001, "beta-gh", 8001);
    let gamma = d.own_app(&bob, "gamma", 5002, "gamma-gh", 8002);
    let stored = d
        .store
        .writer()
        .write(|tx| {
            tx.execute_batch(
                "DROP TRIGGER github_app_update;
                 UPDATE github_apps SET sealed_key = zeroblob(64) WHERE app_id = 5001;",
            )?;
            sentinel_store::github_app::all(tx)
        })
        .unwrap();
    for facts in stored {
        sentinel_api::put_in_force(&d.store, &d.key, &d.apps, facts).unwrap();
    }

    let (_, broken) = d.get(&alice, "/api/v1/tenants/beta/github/app");
    assert_eq!(broken["app"]["usable"], false);
    let (_, whole) = d.get(&bob, "/api/v1/tenants/gamma/github/app");
    assert_eq!(whole["app"]["usable"], true);
    // Its webhooks still verify, so nothing GitHub says meanwhile is lost.
    assert_eq!(d.hook(&beta.app, beta.secret.as_bytes(), PING).0, 200);
    let bind = |s: &Session, slug: &str, app: u64, owner: u64, id: u64| {
        d.github.add_installation(
            id,
            &json!({
                "id": id, "app_id": app,
                "account": { "id": owner, "login": format!("{slug}-gh"), "type": "Organization" },
                "suspended_at": null,
                "permissions": { "checks": "write", "contents": "read", "metadata": "read" },
            })
            .to_string(),
        );
        let (_, minted) = d.mint(s, slug, json!({}));
        d.bind(s, id, &state_of(minted["install_url"].as_str().unwrap()))
    };
    let (status, refused) = bind(&alice, "beta", 5001, 8001, 31);
    assert_eq!(
        (status, &refused["details"]["reason"]),
        (409, &json!("not_configured"))
    );
    assert_eq!(bind(&bob, "gamma", 5002, 8002, 32).0, 200);
    assert_eq!(d.hook(&gamma.app, gamma.secret.as_bytes(), PING).0, 200);
}
