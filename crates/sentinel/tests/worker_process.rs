//! The `sentinel worker` process against a real controller: what ends it, and what it waits out.

#![cfg(all(target_os = "linux", feature = "server", feature = "worker"))]

use std::{
    fs,
    os::unix::{fs::PermissionsExt, net::UnixDatagram},
    path::Path,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use sentinel_link::{controller::Controller, identity::Identity};
use sentinel_store::{Durability, Store, logs::LogStore, objects::Objects};

struct Worker {
    process: Child,
    root: tempfile::TempDir,
}

impl Worker {
    /// A worker whose Podman answers nothing, dialing `controller`.
    fn start(controller: std::net::SocketAddr, fingerprint: &str) -> Worker {
        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("bin");
        fs::create_dir(&bin).unwrap();
        let podman = bin.join("podman");
        fs::write(
            &podman,
            "#!/bin/sh\necho 'Error: cannot reach the runtime' >&2\nexit 125\n",
        )
        .unwrap();
        fs::set_permissions(&podman, fs::Permissions::from_mode(0o755)).unwrap();
        Worker::run(root, controller, fingerprint)
    }

    /// Runs the worker of `root`, with the programs in its `bin` before the machine's and its service manager's
    /// socket at `notify`.
    fn run(root: tempfile::TempDir, controller: std::net::SocketAddr, fingerprint: &str) -> Worker {
        let data = root.path().join("data");
        Worker::run_in(root, &data, controller, fingerprint)
    }

    fn run_in(
        root: tempfile::TempDir,
        data: &Path,
        controller: std::net::SocketAddr,
        fingerprint: &str,
    ) -> Worker {
        let bin = root.path().join("bin");
        let config = root.path().join("worker.toml");
        fs::write(
            &config,
            format!(
                "data_dir = \"{}\"\nlog_format = \"json\"\ncontroller = \"{controller}\"\ncontroller_fingerprint = \"{fingerprint}\"\n",
                data.display()
            ),
        )
        .unwrap();
        let process = Command::new(env!("CARGO_BIN_EXE_sentinel"))
            .args(["worker", "--config"])
            .arg(&config)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    bin.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .env("NOTIFY_SOCKET", root.path().join("notify"))
            // Without its agent a worker does not get as far as asking the runtime.
            .env(
                "SENTINEL_AGENT",
                std::env::var_os("SENTINEL_AGENT").unwrap_or_else(|| "/bin/sh".into()),
            )
            .stdout(Stdio::null())
            .stderr(fs::File::create(root.path().join("log")).unwrap())
            .spawn()
            .unwrap();
        Worker { process, root }
    }

    fn log(&self) -> String {
        read(&self.root.path().join("log"))
    }

    fn exit(&mut self) -> Option<i32> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.process.try_wait().unwrap() {
                return status.code();
            }
            assert!(
                Instant::now() < deadline,
                "the worker process is still up: {}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Where no controller listens, and no test beside this one can: opening a port this low takes root.
fn away() -> std::net::SocketAddr {
    ([127, 0, 0, 1], 1).into()
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

/// The status the shipped unit names in `RestartPreventExitStatus`: a restart would only be refused again.
#[test]
fn a_worker_the_controller_does_not_know_exits_with_a_status_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let logs = Arc::new(LogStore::open(dir.path().join("logs")).unwrap());
    let objects = Arc::new(Objects::open(dir.path()).unwrap());
    let controller = Controller::start(
        store,
        logs,
        objects,
        Identity::generate("controller").unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let mut worker = Worker::start(
        controller.local_addr(),
        &controller
            .fingerprint()
            .0
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    );
    assert_eq!(worker.exit(), Some(3), "{}", worker.log());
    assert!(worker.log().contains("NotEnrolled"), "{}", worker.log());
    controller.shutdown(Duration::from_secs(2));
}

/// What the service manager is told until `until` says it is enough.
fn told(socket: &UnixDatagram, mut until: impl FnMut(&[String]) -> bool) -> Vec<String> {
    socket
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let mut said = Vec::new();
    let mut buf = [0u8; 4096];
    while !until(&said) {
        let n = socket
            .recv(&mut buf)
            .unwrap_or_else(|e| panic!("nothing more was said ({e}): {said:?}"));
        said.push(String::from_utf8_lossy(&buf[..n]).into_owned());
    }
    said
}

/// A worker that runs and cannot run a job is not ready, and its status line says why.
#[test]
fn a_worker_without_a_working_runtime_says_so_and_never_that_it_is_ready() {
    let root = tempfile::tempdir().unwrap();
    let socket = UnixDatagram::bind(root.path().join("notify")).unwrap();
    let bin = root.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let podman = bin.join("podman");
    fs::write(
        &podman,
        "#!/bin/sh\necho 'Error: no runtime' >&2\nexit 125\n",
    )
    .unwrap();
    fs::set_permissions(&podman, fs::Permissions::from_mode(0o755)).unwrap();
    let _worker = Worker::run(root, away(), &"ab".repeat(32));
    let said = told(&socket, |said| said.len() >= 4);
    assert!(
        said.iter()
            .all(|line| line.starts_with("STATUS=cannot run jobs: ")),
        "{said:?}"
    );
    assert!(
        said.iter().any(|line| line.contains("no runtime")),
        "{said:?}"
    );
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_worker_is_ready_when_it_can_run_jobs_and_then_reports_its_link() {
    let root = tempfile::tempdir().unwrap();
    let socket = UnixDatagram::bind(root.path().join("notify")).unwrap();
    fs::create_dir(root.path().join("bin")).unwrap();
    let mut worker = Worker::run(root, away(), &"ab".repeat(32));
    let ready = |said: &[String]| said.iter().filter(|l| l.starts_with("READY=1\n")).count();
    let said = told(&socket, |said| {
        ready(said) > 0
            && said
                .last()
                .is_some_and(|line| line.contains("STATUS=retrying"))
    });
    assert_eq!(ready(&said), 1, "{said:?}");
    assert!(
        said.last().unwrap().contains(&away().to_string()),
        "{said:?}"
    );
    // SAFETY: signals the child this test started and has not reaped.
    unsafe { libc::kill(worker.process.id() as i32, libc::SIGTERM) };
    assert_eq!(worker.exit(), Some(0), "{}", worker.log());
}

/// Until a worker process has ended, the next one touches nothing in its data directory.
#[test]
fn a_second_worker_waits_for_the_data_directory_until_the_first_has_ended() {
    let wait = |worker: &Worker, event: &str| {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !worker.log().contains(event) {
            assert!(Instant::now() < deadline, "{event}: {}", worker.log());
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let ask = |worker: &Worker| {
        // SAFETY: signals the child this test started and has not reaped.
        unsafe { libc::kill(worker.process.id() as i32, libc::SIGTERM) };
    };
    let mut first = Worker::start(away(), &"ab".repeat(32));
    wait(&first, "\"link_configured\"");
    let data = first.root.path().join("data");
    let beside = || {
        let root = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(first.root.path().join("bin"), root.path().join("bin")).unwrap();
        let worker = Worker::run_in(root, &data, away(), &"ab".repeat(32));
        wait(&worker, "\"data_dir_in_use\"");
        worker
    };
    let (mut second, mut asked) = (beside(), beside());
    ask(&asked);
    assert_eq!(asked.exit(), Some(0), "{}", asked.log());
    assert!(!asked.log().contains("link_configured"), "{}", asked.log());
    assert!(
        !second.log().contains("link_configured"),
        "{}",
        second.log()
    );
    ask(&first);
    assert_eq!(first.exit(), Some(0), "{}", first.log());
    wait(&second, "\"link_configured\"");
    ask(&second);
    assert_eq!(second.exit(), Some(0), "{}", second.log());
}

/// Neither a controller that is away nor a container runtime that does not answer ends the worker.
#[test]
fn a_worker_keeps_trying_while_its_controller_and_its_runtime_are_away() {
    let mut worker = Worker::start(away(), &"ab".repeat(32));
    let deadline = Instant::now() + Duration::from_secs(30);
    let tried = |log: &str, event: &str| log.matches(event).count();
    loop {
        let log = worker.log();
        if tried(&log, "\"executor_unavailable\"") >= 3 && tried(&log, "\"link_lost\"") >= 2 {
            assert!(log.contains("cannot reach the runtime"), "{log}");
            break;
        }
        assert!(worker.process.try_wait().unwrap().is_none(), "{log}");
        assert!(Instant::now() < deadline, "{log}");
        std::thread::sleep(Duration::from_millis(50));
    }
    // SAFETY: signals the child this test started and has not reaped.
    unsafe { libc::kill(worker.process.id() as i32, libc::SIGTERM) };
    assert_eq!(worker.exit(), Some(0), "{}", worker.log());
}
