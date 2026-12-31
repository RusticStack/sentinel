//! The controller's lanes: threads that each work through one durable queue. Here they are started, with what the log
//! says about their work.

use std::sync::{Arc, Mutex};

use sentinel_auth::sealed::Key;
use sentinel_checks::reconcile::Notice as Reconciled;
use sentinel_github::apps::Apps;
use sentinel_intake::Resolver;
use sentinel_link::controller::Handle;
use sentinel_store::Store;

pub fn intake(store: &Arc<Store>, resolver: &Arc<Resolver>, link: Handle) -> sentinel_intake::Lane {
    sentinel_intake::Lane::start(
        Arc::clone(store),
        Some(Arc::clone(resolver)),
        // A new run can supersede a running one (`cancel_in_progress`), so its cancel is pushed now.
        Some(Arc::new(move || link.cancel_hint())),
        sentinel_intake::lane::Config::default(),
        move |batch| {
            if let Some(error) = &batch.error {
                tracing::warn!(event = "intake_stalled", error = %error, "intake lane pass failed");
            }
            if batch.failed > 0 {
                tracing::warn!(
                    event = "intake_failed",
                    failed = batch.failed,
                    "deliveries settled with an explicit failure"
                );
            }
            if batch.retried > 0 {
                tracing::info!(event = "intake_retried", retried = batch.retried);
            }
            for settled in &batch.settled {
                tracing::info!(
                    event = "intake_settled",
                    delivery = %settled.id,
                    outcome = %settled.outcome,
                    detail = settled.detail.as_deref()
                );
            }
        },
    )
}

pub fn poll(
    store: &Arc<Store>,
    key: &Arc<Key>,
    apps: Apps,
    work: std::path::PathBuf,
) -> std::io::Result<sentinel_intake::Poll> {
    sentinel_intake::Poll::start(
        Arc::clone(store),
        Some(Arc::clone(key)),
        apps,
        Arc::new(sentinel_intake::GitLister),
        work,
        sentinel_intake::poll::Config::default(),
        move |notice| {
            if notice.failed {
                tracing::warn!(
                    event = "poll_failed",
                    repo = %notice.repo,
                    outcome = %notice.outcome
                );
            } else {
                tracing::info!(
                    event = "poll_observed",
                    repo = %notice.repo,
                    outcome = %notice.outcome
                );
            }
        },
    )
}

pub fn schedules(store: &Arc<Store>, resolver: Arc<Resolver>) -> sentinel_intake::ScheduleLane {
    sentinel_intake::ScheduleLane::start(
        Arc::clone(store),
        resolver,
        sentinel_intake::schedules::Config::default(),
        move |notice| match (&notice.repo, &notice.error) {
            (_, Some(error)) => tracing::warn!(
                event = "schedule_failed",
                repo = %notice.repo.map(|r| r.to_string()).unwrap_or_default(),
                at_ms = notice.at_ms,
                outcome = %notice.outcome,
                error = %error
            ),
            (Some(repo), None) => tracing::info!(
                event = "schedule_settled",
                repo = %repo,
                at_ms = notice.at_ms,
                outcome = %notice.outcome
            ),
            (None, None) => {}
        },
    )
}

pub fn mail(
    store: &Arc<Store>,
    key: &Arc<Key>,
    resend: &Arc<sentinel_mail::Resend>,
) -> sentinel_mail::Lane {
    sentinel_mail::Lane::start(
        Arc::clone(store),
        Arc::clone(key),
        Box::new(Arc::clone(resend)),
        sentinel_mail::LaneConfig::default(),
        move |batch| {
            // Once per change of state, with the class of the fault only, never a row or an address.
            match batch.health {
                Some(sentinel_mail::Health::Degraded(cause)) => tracing::warn!(
                    event = "mail_degraded",
                    cause = cause.name(),
                    "queued mail is not moving; it waits until the fault is fixed or it expires"
                ),
                Some(sentinel_mail::Health::Recovered) => {
                    tracing::info!(event = "mail_recovered")
                }
                None => {}
            }
            if batch.abandoned > 0 {
                tracing::warn!(
                    event = "mail_abandoned",
                    abandoned = batch.abandoned,
                    "messages were given up on"
                );
            }
            // Never the recipient: only the message's own identifier.
            for entry in &batch.entries {
                tracing::info!(
                    event = "mail_settled",
                    mail = %entry.id,
                    kind = entry.kind,
                    outcome = %entry.outcome
                );
            }
        },
    )
}

/// The lanes that act as the GitHub Apps: started at boot when there is one, or when the first is put in force. They stop in the order of the fields.
pub struct Github {
    _members: sentinel_checks::Members,
    _job_tokens: sentinel_checks::JobTokens,
    _reconcile: sentinel_checks::Reconcile,
    _checks: sentinel_checks::Lane,
}

/// Where the lanes are, once there is an App.
pub type GithubSlot = Arc<Mutex<Option<Github>>>;

/// What runs when an App is put in force: the lanes that act for Apps start if no App had started them, and one line says
/// so. It names the App and nothing it was handed.
pub fn on_activate(
    store: &Arc<Store>,
    slot: &GithubSlot,
    apps: &Apps,
    key: &Arc<Key>,
    details_url: Option<String>,
) -> sentinel_api::OnActivate {
    let (store, slot, apps) = (Arc::clone(store), Arc::clone(slot), apps.clone());
    let key = Arc::clone(key);
    Arc::new(move |app| {
        slot.lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_or_insert_with(|| Github::start(&store, &apps, &key, details_url.clone()));
        tracing::info!(
            event = "github_app_activated",
            app = %app.id,
            app_id = app.app_id,
            slug = %app.slug,
            "a GitHub App is in force; no restart needed"
        );
    })
}

/// The Apps the database holds, each opened by itself: one that does not open is logged and stops nothing.
pub fn apps(store: &Store, key: &Key) -> Result<Apps, String> {
    let apps = Apps::default();
    let stored = store
        .read(sentinel_store::github_app::all)
        .map_err(|error| format!("cannot read the GitHub Apps: {error}"))?;
    for facts in stored {
        sentinel_api::put_in_force(store, key, &apps, facts)
            .map_err(|error| format!("cannot read a GitHub App: {error}"))?;
    }
    Ok(apps)
}

impl Github {
    pub fn start(
        store: &Arc<Store>,
        apps: &Apps,
        key: &Arc<Key>,
        details_url: Option<String>,
    ) -> Github {
        let job_tokens = sentinel_checks::JobTokens::start(
            Arc::clone(store),
            apps.clone(),
            Arc::clone(key),
            |error| {
                tracing::warn!(
                    event = "job_token_not_revoked",
                    error = %error,
                    "GitHub did not end a job's token; it is asked again"
                );
            },
        );
        let reconcile = sentinel_checks::Reconcile::start(
            Arc::clone(store),
            apps.clone(),
            sentinel_checks::reconcile::Config::default(),
            |notice| match notice {
                Reconciled::Installation { outcome } => {
                    tracing::info!(event = "github_reconciled", outcome = %outcome);
                }
                Reconciled::AskedAgain {
                    delivery,
                    age_ms,
                    accepted,
                } => tracing::warn!(
                    event = "github_webhook_asked_again",
                    webhook = delivery.event.as_deref(),
                    delivery = delivery.guid,
                    repository = delivery.repository,
                    status = delivery.status.as_deref(),
                    status_code = delivery.status_code,
                    age_ms,
                    accepted,
                    "a webhook did not arrive"
                ),
                Reconciled::Unlisted { app, error } => tracing::warn!(
                    event = "github_webhooks_unlisted",
                    app,
                    error = %error,
                    "GitHub does not say which webhooks arrived; it is asked again later"
                ),
                Reconciled::Cut { app, pages } => tracing::warn!(
                    event = "github_webhooks_cut",
                    app,
                    pages,
                    "GitHub's list of webhooks is too long to be read whole; older ones that did not arrive stay lost"
                ),
            },
        );
        let members = sentinel_checks::Members::start(
            Arc::clone(store),
            apps.clone(),
            sentinel_checks::members::Config::default(),
            move |notice| {
                if notice.outcome.starts_with("parked") {
                    tracing::warn!(
                        event = "github_members_parked",
                        outcome = %notice.outcome,
                        "a membership check could not read its stored target"
                    );
                } else {
                    tracing::info!(event = "github_members_checked", outcome = %notice.outcome);
                }
            },
        );
        let publisher = sentinel_checks::github::GithubChecks::new(
            Arc::clone(store),
            apps.clone(),
            details_url,
        );
        let checks = sentinel_checks::Lane::start(
            Arc::clone(store),
            Box::new(publisher),
            sentinel_checks::lane::Config::default(),
            move |batch| {
                if batch.refused > 0 {
                    tracing::warn!(
                        event = "checks_failed",
                        refused = batch.refused,
                        "publications were refused"
                    );
                }
                if let Some(until) = batch.paused_until_ms {
                    tracing::warn!(event = "checks_paused", until_ms = until);
                }
                if batch.quarantined > 0 {
                    tracing::warn!(
                        event = "checks_quarantined",
                        rows = batch.quarantined,
                        "rows whose store writes kept failing were set aside"
                    );
                }
                if batch.corrupt_parked > 0 {
                    tracing::warn!(
                        event = "checks_corrupt_parked",
                        rows = batch.corrupt_parked,
                        "rows that could not be decoded were parked"
                    );
                }
                if batch.store_unavailable {
                    tracing::warn!(
                        event = "checks_store_unavailable",
                        "the checks lane cannot use the store; retrying under back-off"
                    );
                }
                if batch.store_recovered {
                    tracing::info!(event = "checks_store_recovered");
                }
                for entry in &batch.entries {
                    tracing::info!(
                        event = "check_settled",
                        check = %entry.id,
                        name = %entry.name,
                        outcome = %entry.outcome
                    );
                }
            },
        );
        Github {
            _members: members,
            _job_tokens: job_tokens,
            _reconcile: reconcile,
            _checks: checks,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    /// What a test subscriber writes, kept to be read back.
    #[derive(Clone, Default)]
    struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Capture;

        fn make_writer(&'a self) -> Capture {
            self.clone()
        }
    }

    /// GitHub's origins are fixed for one-click setup, so the real binary cannot be made to do it against a test double: the hook the controller installs is run here against
    /// a real conversion over HTTP, with the log it writes captured: one line, naming the App, and no secret it was handed.
    #[test]
    fn the_activation_hook_logs_one_line_and_no_secret() {
        use sentinel_core::UnixMillis;
        use sentinel_github::fake::{Blueprint, FakeGithub};
        use sentinel_link::{controller::Controller, identity::Identity};
        use sentinel_store::{Durability, Store, local_auth, logs::LogStore, objects::Objects};
        use serde_json::{Value, json};

        const PASSWORD: &str = "correct horse battery staple";
        const CLIENT_SECRET: &str = "client-secret-canary-6f1d2a9e0b7c4d3e8f5a";
        const WEBHOOK_SECRET: &str = "webhook-secret-canary-3e9f0a1b2c7d4e5f6a8b";
        const PEM_MARKER: &str = "-----BEGIN PRIVATE KEY-----";
        // A test-only RSA key generated for this run with the `openssl` CLI; it authenticates nothing.
        let out = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("the openssl CLI must be installed to generate the test-only App key");
        assert!(out.status.success(), "openssl genpkey failed");
        let pem = String::from_utf8(out.stdout).unwrap();
        // A run of random key material (the first body lines of a PKCS#8 key are the same in every key).
        let key_canary: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .nth(7)
            .unwrap()[..40]
            .to_owned();

        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
        let logs = Arc::new(LogStore::open(dir.path().join("logs")).unwrap());
        let objects = Arc::new(Objects::open(dir.path()).unwrap());
        let key_path = dir.path().join("master.key");
        sentinel_auth::sealed::Key::create(&key_path).unwrap();
        let key = Arc::new(sentinel_auth::sealed::Key::load(&key_path).unwrap());
        local_auth::bootstrap(
            &store,
            "root",
            "Root",
            PASSWORD.as_bytes(),
            UnixMillis::now(),
        )
        .unwrap();
        let controller = Controller::start(
            Arc::clone(&store),
            Arc::clone(&logs),
            Arc::clone(&objects),
            Identity::generate("controller").unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let fake = FakeGithub::start("unused-oauth-secret");
        fake.set_blueprint(Blueprint {
            id: 4242,
            slug: "acme-ci".into(),
            name: "Acme CI".into(),
            owner_login: "acme-gh".into(),
            owner_id: 9000,
            owner_kind: "Organization".into(),
            client_id: "Iv23.acmeclient".into(),
            client_secret: CLIENT_SECRET.into(),
            webhook_secret: WEBHOOK_SECRET.into(),
            pem: pem.clone(),
        });
        // The positive control: every canary is in what the fake hands back, so a clean capture means something.
        for canary in [
            key_canary.as_str(),
            CLIENT_SECRET,
            WEBHOOK_SECRET,
            PEM_MARKER,
        ] {
            assert!(
                [pem.as_str(), CLIENT_SECRET, WEBHOOK_SECRET]
                    .iter()
                    .any(|s| s.contains(canary)),
                "{canary}"
            );
        }

        let capture = Capture::default();
        let dispatch = tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .json()
                .with_max_level(tracing::Level::DEBUG)
                .with_writer(capture.clone())
                .finish(),
        );
        tracing::dispatcher::set_global_default(dispatch).unwrap();
        let lanes = GithubSlot::default();
        let apps = Apps::default();
        let hook = on_activate(
            &store,
            &lanes,
            &apps,
            &key,
            Some("https://ci.example.com".into()),
        );
        let setup = sentinel_api::GithubAppSetup {
            web_url: fake.base(),
            api_url: fake.base(),
            apps,
            on_activate: Some(hook),
        };
        let server = sentinel_api::Server::start_with(
            sentinel_api::Config {
                listen: "127.0.0.1:0".parse().unwrap(),
                store: Arc::clone(&store),
                logs,
                objects,
                controller: controller.handle(),
                secret_key: Some(key),
                sessions: local_auth::Policy::default(),
                intake: None,
                public_url: Some("https://ci.example.com".into()),
                trusted_proxies: sentinel_api::TrustedProxy::loopback(),
            },
            sentinel_api::Options {
                github_app: setup,
                ..sentinel_api::Options::default()
            },
        )
        .unwrap();
        let base = format!("http://{}", server.local_addr());
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .max_redirects(0)
                .build(),
        );
        let post = |path: &str, body: &Value, session: Option<&(String, String)>| {
            let mut request = agent
                .post(format!("{base}{path}"))
                .header("content-type", "application/json");
            if let Some((cookie, csrf)) = session {
                request = request
                    .header("cookie", cookie)
                    .header("x-sentinel-csrf", csrf);
            }
            let mut response = request.send(body.to_string().as_bytes()).unwrap();
            let cookie = response
                .headers()
                .get("set-cookie")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.split(';').next().unwrap_or_default().to_owned());
            let status = response.status().as_u16();
            let text = response.body_mut().read_to_string().unwrap_or_default();
            (
                status,
                cookie,
                serde_json::from_str::<Value>(&text).unwrap_or(Value::Null),
            )
        };
        let (status, cookie, login) = post(
            "/api/v1/login",
            &json!({ "username": "root", "password": PASSWORD }),
            None,
        );
        assert_eq!(status, 200, "{login}");
        let session = (cookie.unwrap(), login["csrf"].as_str().unwrap().to_owned());
        let (status, _, body) = post(
            "/api/v1/step-up",
            &json!({ "method": "password", "code": PASSWORD }),
            Some(&session),
        );
        assert_eq!(status, 200, "{body}");
        let (status, _, manifest) = post(
            "/api/v1/github/app/manifest",
            &json!({ "owner": { "kind": "user" } }),
            Some(&session),
        );
        assert_eq!(status, 200, "{manifest}");
        fake.add_manifest(
            "code0123",
            &json!({
                "id": 4242,
                "slug": "acme-ci",
                "name": "Acme CI",
                "owner": { "login": "acme-gh", "id": 9000, "type": "Organization" },
                "html_url": format!("{}/apps/acme-ci", fake.base()),
                "client_id": "Iv23.acmeclient",
                "client_secret": CLIENT_SECRET,
                "webhook_secret": WEBHOOK_SECRET,
                "pem": pem,
            })
            .to_string(),
        );
        let (status, _, converted) = post(
            "/api/v1/github/app/conversion",
            &json!({ "code": "code0123", "state": manifest["state"] }),
            Some(&session),
        );
        assert_eq!(status, 200, "{converted}");

        // The lane threads join when their slot is dropped; then the log is complete.
        lanes.lock().unwrap_or_else(|p| p.into_inner()).take();
        server.shutdown();
        drop(controller);
        let written = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert!(!written.is_empty(), "the subscriber saw nothing");
        let records: Vec<Value> = written
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let activations: Vec<&Value> = records
            .iter()
            .filter(|r| r["fields"]["event"] == "github_app_activated")
            .collect();
        assert_eq!(activations.len(), 1, "{written}");
        let fields = activations[0]["fields"].as_object().unwrap();
        assert_eq!(fields["app_id"], 4242);
        assert_eq!(fields["slug"], "acme-ci");
        let mut names: Vec<&str> = fields.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["app", "app_id", "event", "message", "slug"]);
        for canary in [
            key_canary.as_str(),
            CLIENT_SECRET,
            WEBHOOK_SECRET,
            PEM_MARKER,
        ] {
            assert!(!written.contains(canary), "{canary} in the log");
        }
    }
}
