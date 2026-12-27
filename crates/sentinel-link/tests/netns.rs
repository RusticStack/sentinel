//! The link on networks that misbehave: a name with a dead address, a controller that moves, an address that appears
//! after the controller started, a path that goes silent, and a slow and lossy one.
//!
//! Each test runs itself again inside a user, network and mount namespace of its own, so nothing here touches the
//! machine's network: interfaces, routes and `/etc/hosts` are the namespace's.
//!
//! They need unprivileged user namespaces, `unshare` and `ip`: `cargo nextest run -p sentinel-link --test netns
//! --run-ignored only`.

#![cfg(target_os = "linux")]

use std::{
    net::TcpStream,
    path::Path,
    process::Command,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use sentinel_core::{AttemptId, PoolId, UnixMillis, UserId, WorkerId};
use sentinel_link::{
    address::Endpoint,
    controller::Controller,
    identity::Identity,
    session::{self, Capacity, Executor, JobContext, Offer},
    worker::{self, Event},
};
use sentinel_protocol::negotiate::{Arch, Capabilities, Hello, ProtocolVersion};
use sentinel_store::{
    Durability, Store,
    auth::{Authority, provisioning},
    logs::LogStore,
    objects::Objects,
    tenancy::{self, PoolKind},
    workers,
};

const INSIDE: &str = "SENTINEL_TEST_NETNS";
const HOSTS: &str = "SENTINEL_TEST_HOSTS";

/// Runs `body` in namespaces of its own, by running the test called `name` again in them.
fn isolated(name: &str, body: impl FnOnce(&Path)) {
    if std::env::var_os(INSIDE).is_some() {
        let hosts = std::env::var(HOSTS).unwrap();
        run("mount", &["--bind", &hosts, "/etc/hosts"]);
        run("ip", &["link", "set", "lo", "up"]);
        return body(Path::new(&hosts));
    }
    let dir = tempfile::tempdir().unwrap();
    let hosts = dir.path().join("hosts");
    std::fs::write(&hosts, "127.0.0.1 localhost\n").unwrap();
    let status = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "--mount"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", name, "--ignored", "--nocapture"])
        .env(INSIDE, "1")
        .env(HOSTS, &hosts)
        .status()
        .unwrap();
    assert!(status.success(), "{name} failed in its namespace");
}

fn run(program: &str, args: &[&str]) {
    assert!(ran(program, args), "{program} {args:?}");
}

fn ran(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .status()
        .is_ok_and(|status| status.success())
}

struct Idle;

impl Executor for Idle {
    fn offered(&self, _: &Offer) -> bool {
        false
    }
    fn stop(&self, _: AttemptId) {}
    fn cancel(&self, _: AttemptId) {}
    fn held(&self) -> Vec<AttemptId> {
        Vec::new()
    }
    fn renewed(&self, _: UnixMillis) {}
    fn attached(&self, _: session::Reporter) {}
    fn detached(&self) {}
    fn spec(&self, _: AttemptId, _: JobContext, _: Vec<u8>) {}
    fn no_spec(&self, _: AttemptId) {}
    fn log_acked(&self, _: AttemptId, _: u64) {}
    fn log_refused(&self, _: AttemptId) {}
}

struct Site {
    dir: tempfile::TempDir,
    store: Arc<Store>,
    worker: WorkerId,
}

impl Site {
    /// A store with one enrolled worker and the controller's identity, whichever address it will listen on.
    fn new() -> Site {
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
        let pool = PoolId::new();
        let secret = store
            .writer()
            .write(move |tx| {
                provisioning::insert_human(tx, UserId::new(), "Root", true, UnixMillis(1))?;
                tenancy::create_pool(
                    tx,
                    Authority::HostLocal,
                    pool,
                    "builders",
                    PoolKind::Shared,
                    UnixMillis(1),
                )?;
                workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, UnixMillis::now())
            })
            .unwrap()
            .secret;
        let site = Site {
            dir,
            store,
            worker: WorkerId::new(),
        };
        for name in ["controller", "worker"] {
            Identity::generate(name)
                .unwrap()
                .save(&site.file(name, "crt"), &site.file(name, "key"))
                .unwrap();
        }
        sentinel_link::testing::enroll(&site.store, &secret, site.worker, &site.identity("worker"))
            .unwrap();
        site
    }

    fn file(&self, name: &str, kind: &str) -> std::path::PathBuf {
        self.dir.path().join(format!("{name}.{kind}"))
    }

    fn identity(&self, name: &str) -> Identity {
        Identity::load(&self.file(name, "crt"), &self.file(name, "key")).unwrap()
    }

    fn controller(&self, listen: &str) -> Controller {
        Controller::start(
            Arc::clone(&self.store),
            Arc::new(LogStore::open(self.dir.path().join("logs")).unwrap()),
            Arc::new(Objects::open(self.dir.path().join("objects")).unwrap()),
            self.identity("controller"),
            listen.parse().unwrap(),
        )
        .unwrap()
    }

    fn worker(&self, dial: &str) -> Worker {
        let handle = Arc::new(worker::Handle::new());
        let events = Arc::new(Mutex::new(Vec::new()));
        let config = worker::Config {
            controller: dial.parse().unwrap(),
            dialed: Default::default(),
            server: self.identity("controller").fingerprint(),
            also_pinned: Vec::new(),
            worker: self.worker,
            hello: Hello {
                protocol_min: ProtocolVersion(1),
                protocol_max: sentinel_protocol::negotiate::SUPPORTED_MAX,
                capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                arch: Arch::X86_64,
                software: "test".into(),
            },
            capacity: Capacity {
                cpu_millis: 1_000,
                memory_bytes: 1 << 30,
            },
            profile: Default::default(),
            remote_cache: false,
        };
        let (identity, grip, log) = (
            self.identity("worker"),
            Arc::clone(&handle),
            Arc::clone(&events),
        );
        let thread = thread::spawn(move || {
            worker::run(config, identity, &Idle, &grip, &|event| {
                eprintln!("{event:?}");
                log.lock().unwrap().push(match event {
                    Event::Connected { .. } => "connected",
                    Event::Disconnected(_) => "disconnected",
                    Event::Backoff(_) => "backoff",
                });
            })
            .unwrap();
        });
        Worker {
            handle,
            events,
            thread: Some(thread),
        }
    }
}

struct Worker {
    handle: Arc<worker::Handle>,
    events: Arc<Mutex<Vec<&'static str>>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Worker {
    fn count(&self, event: &str) -> usize {
        let events = self.events.lock().unwrap();
        events.iter().filter(|e| **e == event).count()
    }

    fn wait(&self, event: &str, count: usize, within: Duration) -> Duration {
        let started = Instant::now();
        while self.count(event) < count {
            assert!(started.elapsed() < within, "no {event} in {within:?}");
            thread::sleep(Duration::from_millis(20));
        }
        started.elapsed()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.handle.stop();
        let _ = self.thread.take().unwrap().join();
    }
}

/// Addresses of this namespace that something can listen on.
fn assign(addresses: &[&str]) {
    for address in addresses {
        run("ip", &["address", "add", address, "dev", "lo"]);
    }
}

#[test]
#[ignore = "needs unprivileged namespaces, unshare and ip"]
fn a_dead_address_of_the_name_costs_a_bounded_wait_once() {
    isolated(
        "a_dead_address_of_the_name_costs_a_bounded_wait_once",
        |hosts| {
            assign(&["198.51.100.1/32", "198.51.100.2/32"]);
            std::fs::write(hosts, "198.51.100.1 ci.test\n198.51.100.2 ci.test\n").unwrap();
            let site = Site::new();
            let controller = site.controller("0.0.0.0:7443");
            let name: Endpoint = "ci.test:7443".parse().unwrap();
            let used = name.resolve().unwrap()[0].ip().to_string();
            let worker = site.worker("ci.test:7443");
            worker.wait("connected", 1, Duration::from_secs(10));
            // From here on, packets to the address in use go into an interface nothing is behind.
            run(
                "ip",
                &["address", "del", &format!("{used}/32"), "dev", "lo"],
            );
            run("ip", &["link", "add", "void", "type", "dummy"]);
            run("ip", &["link", "set", "void", "up"]);
            run("ip", &["address", "add", "192.0.2.9/32", "dev", "void"]);
            run("ip", &["route", "add", &used, "dev", "void"]);
            run(
                "ip",
                &[
                    "neigh",
                    "add",
                    &used,
                    "lladdr",
                    "02:00:00:00:00:02",
                    "dev",
                    "void",
                ],
            );
            worker.wait("disconnected", 1, Duration::from_secs(40));
            let first = worker.wait("connected", 2, Duration::from_secs(20));
            assert!(
                first > Duration::from_secs(4),
                "the dead address was not tried: {first:?}"
            );
            // The address that answered is tried first from then on.
            assert!(controller.handle().disconnect(site.worker));
            let again = worker.wait("connected", 3, Duration::from_secs(4));
            println!("first {first:?}, again {again:?}");
        },
    );
}

#[test]
#[ignore = "needs unprivileged namespaces, unshare and ip"]
fn a_controller_that_moves_is_found_by_its_name() {
    isolated("a_controller_that_moves_is_found_by_its_name", |hosts| {
        assign(&["198.51.100.1/32", "198.51.100.3/32"]);
        std::fs::write(hosts, "198.51.100.1 ci.test\n").unwrap();
        let site = Site::new();
        let old = site.controller("198.51.100.1:7443");
        let worker = site.worker("ci.test:7443");
        worker.wait("connected", 1, Duration::from_secs(10));
        old.shutdown(Duration::from_secs(5));
        // Away for a while, as during a move; the worker keeps asking.
        worker.wait("disconnected", 3, Duration::from_secs(30));
        let _new = site.controller("198.51.100.3:7443");
        std::fs::write(hosts, "198.51.100.3 ci.test\n").unwrap();
        worker.wait("connected", 2, Duration::from_secs(30));
    });
}

/// The private mode: the link has only its network's address, also when that appears long after the start.
#[test]
#[ignore = "needs unprivileged namespaces, unshare and ip"]
fn a_private_address_is_served_from_the_moment_it_exists_and_no_other_is() {
    isolated(
        "a_private_address_is_served_from_the_moment_it_exists_and_no_other_is",
        |_| {
            assign(&["203.0.113.1/32"]);
            let site = Site::new();
            let controller = site.controller("100.64.0.5:7443");
            let worker = site.worker("100.64.0.5:7443");
            worker.wait("disconnected", 2, Duration::from_secs(20));
            assert_eq!(worker.count("connected"), 0);
            run("ip", &["link", "add", "vpn0", "type", "dummy"]);
            run("ip", &["address", "add", "100.64.0.5/10", "dev", "vpn0"]);
            run("ip", &["link", "set", "vpn0", "up"]);
            worker.wait("connected", 1, Duration::from_secs(40));
            for elsewhere in ["203.0.113.1:7443", "127.0.0.1:7443"] {
                assert!(
                    TcpStream::connect(elsewhere).is_err(),
                    "{elsewhere} is open"
                );
            }
            // A controller whose address never came must still stop.
            drop(worker);
            let started = Instant::now();
            controller.shutdown(Duration::from_secs(5));
            let absent = site.controller("[fd00::5]:7443");
            absent.shutdown(Duration::from_secs(5));
            assert!(started.elapsed() < Duration::from_secs(8));
        },
    );
}

#[test]
#[ignore = "needs unprivileged namespaces, unshare and ip"]
fn a_path_that_goes_silent_is_noticed_by_both_ends_and_dialled_again() {
    isolated(
        "a_path_that_goes_silent_is_noticed_by_both_ends_and_dialled_again",
        |_| {
            let site = Site::new();
            let controller = site.controller("127.0.0.1:7443");
            let worker = site.worker("127.0.0.1:7443");
            worker.wait("connected", 1, Duration::from_secs(10));
            // No reset and no error: packets just stop, as when a NAT forgets the connection.
            run("ip", &["link", "set", "lo", "down"]);
            let noticed = worker.wait("disconnected", 1, Duration::from_secs(40));
            let started = Instant::now();
            while !controller.connected().is_empty() {
                assert!(
                    started.elapsed() < Duration::from_secs(40),
                    "a dead session stays listed"
                );
                thread::sleep(Duration::from_millis(50));
            }
            run("ip", &["link", "set", "lo", "up"]);
            let again = worker.wait("connected", 2, Duration::from_secs(45));
            println!("noticed after {noticed:?}, connected {again:?} after the path came back");
        },
    );
}

#[test]
#[ignore = "needs unprivileged namespaces, unshare, ip and tc with the netem module"]
fn a_slow_and_lossy_path_carries_a_session() {
    isolated("a_slow_and_lossy_path_carries_a_session", |_| {
        run(
            "tc",
            &[
                "qdisc", "add", "dev", "lo", "root", "netem", "delay", "100ms", "loss", "3%",
            ],
        );
        let site = Site::new();
        let controller = site.controller("127.0.0.1:7443");
        let worker = site.worker("127.0.0.1:7443");
        let took = worker.wait("connected", 1, Duration::from_secs(20));
        thread::sleep(Duration::from_secs(25));
        assert_eq!(worker.count("disconnected"), 0, "the session did not hold");
        assert_eq!(controller.connected(), vec![site.worker]);
        println!("connected in {took:?}");
    });
}
