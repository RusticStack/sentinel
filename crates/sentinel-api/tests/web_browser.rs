//! The web interface against a real controller. Needs Node 22+, the built interface (`pnpm -C web build`) and
//! Playwright's Chromium (`pnpm -C web exec playwright install chromium-headless-shell`): run with --ignored.
//! Everything that needs no real controller is tested in `web/test`.

#[path = "support/web_fixture.rs"]
mod fixture;

use std::{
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
use sentinel_core::UnixMillis;
use sentinel_store::{
    auth::Authority,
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
        let fixture = Arc::new(Fixture::serving(bulk_mib, Some(origin.clone())));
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
