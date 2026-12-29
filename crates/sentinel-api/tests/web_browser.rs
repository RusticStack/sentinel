//! The web interface against a real controller. Needs Node 22+, the built interface (`pnpm -C web build`) and
//! Playwright's Chromium (`pnpm -C web exec playwright install chromium-headless-shell`): run with --ignored.
//! Everything that needs no real controller is tested in `web/test`.

#[path = "support/web_fixture.rs"]
mod fixture;

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use fixture::{Fixture, PASSWORD};
use sentinel_core::{
    RepoId, TenantId, UnixMillis,
    auth::{Namespace, Permissions, Principal, Role},
};
use sentinel_store::{
    auth::{self as authz, Authority, NamespaceKind},
    email,
    registration::{self, Admission, Applicant, Terms},
};
use serde_json::json;

/// Somebody with an account and a proven address who belongs to no organization yet.
fn seed_newcomer(f: &Fixture, name: &'static str, address: &'static str) {
    let secret = f
        .store
        .writer()
        .write(|tx| {
            let terms = Terms {
                tenant: None,
                role: None,
                identity: None,
                lifetime_ms: 3_600_000,
            };
            registration::invite(tx, Authority::HostLocal, terms, UnixMillis::now())
        })
        .unwrap()
        .secret;
    let applicant = Applicant::Local {
        display_name: name,
        username: name,
        password: PASSWORD.as_bytes(),
    };
    let Admission::Admitted(user) =
        registration::register(&f.store, applicant, Some(&secret), UnixMillis::now()).unwrap()
    else {
        panic!("{name} was not admitted")
    };
    let link = f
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
    email::confirm(
        &f.store,
        &link.secret,
        email::Claimant {
            signed_in: Some(user),
            password: None,
        },
        sentinel_store::local_auth::Policy::default(),
        UnixMillis::now(),
    )
    .unwrap();
}

fn web() -> PathBuf {
    // Not `canonicalize`: on Windows it yields a verbatim path Node rejects.
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("web")
}

fn node() -> String {
    std::env::var("SENTINEL_NODE").unwrap_or_else(|_| "node".into())
}

fn bulk_mib(default: usize) -> usize {
    std::env::var("SENTINEL_BULK_MIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// The built interface behind the path split of a deployment, in front of the fixture's controller.
struct Interface {
    fixture: Arc<Fixture>,
    origin: String,
    server: Child,
    stop: Arc<AtomicBool>,
    writer: Option<std::thread::JoinHandle<()>>,
}

impl Interface {
    fn start(bulk_mib: usize) -> Interface {
        Interface::start_with(bulk_mib, sentinel_api::Options::default())
    }

    fn start_with(bulk_mib: usize, options: sentinel_api::Options) -> Interface {
        let web = web();
        assert!(
            web.join(".next/standalone/server.mjs").exists(),
            "build the web interface first: pnpm -C web build"
        );
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let origin = format!("http://127.0.0.1:{port}");
        let fixture = Arc::new(Fixture::serving_with(
            bulk_mib,
            Some(origin.clone()),
            options,
        ));
        fixture.seed_artifacts();
        let server = Command::new(node())
            .arg(web.join("test/serve.ts"))
            .env("PORT", port.to_string())
            .env("SENTINEL_API", &fixture.base)
            .env("SERVE_UNTIL_EOF", "1")
            .stdin(Stdio::piped())
            .spawn()
            .expect("start the web interface");
        let deadline = Instant::now() + Duration::from_secs(30);
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(
                Instant::now() < deadline,
                "the web interface did not listen"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        let stop = Arc::new(AtomicBool::new(false));
        let writer = {
            let (fixture, stop) = (Arc::clone(&fixture), Arc::clone(&stop));
            std::thread::spawn(move || {
                let mut n = 0u64;
                while !stop.load(Ordering::Acquire) {
                    n += 1;
                    fixture.live_line(0, &format!("live line {n}"));
                    std::thread::sleep(Duration::from_millis(150));
                }
            })
        };
        Interface {
            fixture,
            origin,
            server,
            stop,
            writer: Some(writer),
        }
    }
}

impl Drop for Interface {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
        // End of input: it stops its own children and leaves.
        drop(self.server.stdin.take());
        let _ = self.server.wait();
    }
}

#[test]
#[ignore = "needs Node, the built web interface and Chromium"]
fn the_web_interface_works_with_a_real_controller() {
    let interface = Interface::start(bulk_mib(64));
    let f = &interface.fixture;
    let config = f.dir.path().join("real.json");
    std::fs::write(
        &config,
        json!({
            "origin": interface.origin,
            "username": "root",
            "password": PASSWORD,
            "run": f.diamond.to_string(),
            "failed_attempt": f.attempts["beta"].0.to_string(),
            "live_attempt": f.live.2.to_string(),
            "bulk": f.bulk.to_string(),
            "bulk_attempt": f.bulk_attempt.to_string(),
            "bulk_lines": f.bulk_lines,
        })
        .to_string(),
    )
    .unwrap();
    let status = Command::new(node())
        .arg(web().join("test/real.ts"))
        .arg(&config)
        .status()
        .expect("run node");
    assert!(status.success(), "real.ts failed: {status}");
}

/// Takes what goes to the mail service, `POST /emails` with a JSON body (resend.com/docs/api-reference/emails/send-email),
/// and leaves each body in `into` as a file, numbered from 1.
fn mailbox(into: PathBuf) -> sentinel_mail::Resend {
    std::fs::create_dir_all(&into).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/emails", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for (n, stream) in (1..).zip(listener.incoming()) {
            let mut stream = BufReader::new(stream.unwrap());
            let mut length = 0;
            loop {
                let mut line = String::new();
                stream.read_line(&mut line).unwrap();
                let Some((name, value)) = line.trim_end().split_once(':') else {
                    if line.trim_end().is_empty() {
                        break;
                    }
                    continue;
                };
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            // Under its name only once it is whole.
            std::fs::write(into.join("arriving"), body).unwrap();
            std::fs::rename(into.join("arriving"), into.join(format!("{n}.json"))).unwrap();
            stream
                .get_mut()
                .write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 10\r\nconnection: close\r\n\r\n{\"id\":\"1\"}",
                )
                .unwrap();
        }
    });
    sentinel_mail::Resend::with_endpoint(
        sentinel_mail::ApiKey::new(b"re_not_a_real_key".to_vec()).unwrap(),
        sentinel_mail::Sender::parse("Sentinel <ci@example.com>").unwrap(),
        &endpoint,
    )
}

#[test]
#[ignore = "needs Node, the built web interface and Chromium"]
fn somebody_new_joins_by_mail_and_sees_what_they_were_given() {
    let mails = tempfile::tempdir().unwrap();
    let resend = Arc::new(mailbox(mails.path().to_owned()));
    let interface = Interface::start_with(
        1,
        sentinel_api::Options {
            mail: Some(Arc::clone(&resend)),
            ..sentinel_api::Options::default()
        },
    );
    let f = &interface.fixture;
    // Names that stand nowhere else, so that one of them anywhere in what the newcomer is sent gives it away.
    let (root, acme, elsewhere) = (f.root, f.acme, TenantId::new());
    let (sibling, foreign) = (RepoId::new(), RepoId::new());
    f.store
        .writer()
        .write(move |tx| {
            let (admin, now) = (
                Principal::new(root, Permissions::ALL, None, None),
                UnixMillis::now(),
            );
            let slug = Namespace::parse("unseen-company").unwrap();
            authz::create_namespace(tx, admin, elsewhere, slug, NamespaceKind::Organization, now)?;
            authz::set_membership(tx, admin, elsewhere, root, Role::TenantAdmin)?;
            authz::create_repo(tx, admin, elsewhere, foreign, "unseen-app", now)?;
            authz::create_repo(tx, admin, acme, sibling, "unseen-sibling", now)
        })
        .unwrap();
    email::set_delivery(&f.store, true, Some(&interface.origin), UnixMillis::now()).unwrap();
    let key = sentinel_auth::sealed::Key::load(&f.dir.path().join("master.key")).unwrap();
    let _lane = sentinel_mail::Lane::start(
        Arc::clone(&f.store),
        Arc::new(key),
        Box::new(resend),
        sentinel_mail::LaneConfig::default(),
        |_| {},
    );
    let config = f.dir.path().join("newcomer.json");
    std::fs::write(
        &config,
        json!({
            "origin": interface.origin,
            "username": "root",
            "password": PASSWORD,
            "mails": mails.path(),
            "given": f.app.to_string(),
            "hidden": [f.web.to_string(), sibling.to_string(), foreign.to_string()],
            "run": f.diamond.to_string(),
        })
        .to_string(),
    )
    .unwrap();
    let status = Command::new(node())
        .arg(web().join("test/newcomer.ts"))
        .arg(&config)
        .status()
        .expect("run node");
    assert!(status.success(), "newcomer.ts failed: {status}");
}

#[test]
#[ignore = "a measurement: time to the first useful picture with many repositories and runs"]
fn how_soon_the_pages_are_there() {
    let number = |name: &str, default| {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let interface = Interface::start(1);
    let f = &interface.fixture;
    let repositories = number("SENTINEL_SPEED_REPOS", 300);
    let (repository, run) = f.seed_history(repositories, number("SENTINEL_SPEED_RUNS", 30_000));
    seed_newcomer(f, "kim", "kim@example.com");
    seed_newcomer(f, "lee", "lee@example.com");
    let config = f.dir.path().join("speed.json");
    std::fs::write(
        &config,
        json!({
            "origin": interface.origin,
            "username": "root",
            "password": PASSWORD,
            "repositories": repositories,
            "repository": repository.to_string(),
            "run": run.to_string(),
        })
        .to_string(),
    )
    .unwrap();
    for script in ["speed.ts", "many.ts"] {
        let status = Command::new(node())
            .arg(web().join("test").join(script))
            .arg(&config)
            .status()
            .expect("run node");
        assert!(status.success(), "{script} failed: {status}");
    }
}

#[test]
#[ignore = "manual: serves the fixture until the time runs out"]
fn serve_the_fixture() {
    let interface = Interface::start(bulk_mib(16));
    println!(
        "Sentinel web interface: {}/  (root / dana / rui, password {PASSWORD:?})",
        interface.origin
    );
    let secs = std::env::var("SENTINEL_SERVE_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(600);
    std::thread::sleep(Duration::from_secs(secs));
}
