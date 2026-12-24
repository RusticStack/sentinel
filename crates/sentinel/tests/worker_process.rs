//! The `sentinel worker` process against a real controller: what ends it, and what it waits out.

#![cfg(all(target_os = "linux", feature = "server", feature = "worker"))]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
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
        let config = root.path().join("worker.toml");
        fs::write(
            &config,
            format!(
                "data_dir = \"{}\"\nlog_format = \"json\"\ncontroller = \"{controller}\"\ncontroller_fingerprint = \"{fingerprint}\"\n",
                root.path().join("data").display()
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

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

/// The status the shipped unit names in `RestartPreventExitStatus`: a restart would only be refused again.
#[test]
fn a_worker_the_controller_refuses_for_good_exits_with_the_configuration_status() {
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
    assert_eq!(worker.exit(), Some(2), "{}", worker.log());
    assert!(worker.log().contains("NotEnrolled"), "{}", worker.log());
    controller.shutdown(Duration::from_secs(2));
}

/// Neither a controller that is away nor a container runtime that does not answer ends the worker.
#[test]
fn a_worker_keeps_trying_while_its_controller_and_its_runtime_are_away() {
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = free.local_addr().unwrap();
    drop(free);
    let mut worker = Worker::start(addr, &"ab".repeat(32));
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
