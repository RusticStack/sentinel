//! Shim behavior is switched per container or worker id, so tests run in parallel.

#![cfg(target_os = "linux")]

#[path = "support/shim_dir.rs"]
mod shim_dir;

use std::{
    assert_matches, fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use sentinel_core::{AttemptId, Fence, WorkerId};
use sentinel_link::session::Executor as LinkExecutor;
use sentinel_worker::{
    executor::{Executor, Notice},
    podman::{self, Container, Limits},
    recovery,
};

const SHIM: &str = r#"#!/bin/sh
dir="$(dirname "$0")"
# Global flags (`--log-level=error` and, for a private store, `--root` and `--runroot`) precede the subcommand, so
# find it before relying on the positions below.
while [ "$#" -gt 0 ]; do
  case "$1" in ps|container|rm|stop|run|info|inspect) break ;; esac
  shift
done
case "$1" in
  info)
    env >"$dir/environment"
    if [ -e "$dir/info-error" ]; then echo "Error: cannot connect to the Podman socket" >&2; exit 125; fi
    case "$3" in *Store*) echo /nonexistent; exit 0 ;; esac
    cat "$dir/info" 2>/dev/null
    exit 0 ;;
  ps)
    id="${4##*=}"
    if [ -e "$dir/fail-ps-$id" ]; then echo "Error: cannot list containers" >&2; exit 1; fi
    # What each release does with a template: 4.9 has no Label function, and 6 renders Labels as one string.
    case "$(cat "$dir/version-$id" 2>/dev/null)|$6" in
      "4.9|"*"{{.Label "*) echo "Error: template: ps:1:12: can't evaluate field Label in type containers.psReporter" >&2; exit 125 ;;
      "6|"*"index .Labels"*) echo "Error: template: ps:1:14: error calling index: cannot index slice/array with type string" >&2; exit 125 ;;
      *"|{{.Names}}") cat "$dir/owned-$id" 2>/dev/null ;;
      *) sed -e 's/^sentinel-\(att_.*\)$/& \1/' -e 's/^sentinel-runner-.*$/& /' "$dir/owned-$id" 2>/dev/null ;;
    esac
    exit 0 ;;
  # The one question asked of it, for a container on Podman's overlay driver.
  inspect)
    echo "$dir/overlay/$5/diff"
    exit 0 ;;
  container)
    name="$4"
    if [ -e "$dir/gone-$name" ]; then exit 1; fi
    exit 0 ;;
  rm)
    name="$5"
    if [ -e "$dir/gone-$name" ]; then echo "Error: no container with name or ID $name found: no such container" >&2; exit 1; fi
    if [ -e "$dir/fail-rm-$name" ]; then echo "Error: cannot remove" >&2; exit 1; fi
    echo "$name" >> "$dir/removed"
    exit 0 ;;
  stop)
    name="$5"
    if [ -e "$dir/gone-$name" ]; then echo "Error: no such container" >&2; exit 125; fi
    if [ -e "$dir/fail-stop-$name" ]; then echo "Error: stop timed out" >&2; exit 125; fi
    exit 0 ;;
  run)
    name="$4"
    echo "$name" >> "$dir/created"
    if [ -e "$dir/hold-start-$name" ]; then
      echo "$name" >> "$dir/started"
      while [ -e "$dir/hold-start-$name" ]; do sleep 0.05; done
    fi
    exit 0 ;;
  *) exit 1 ;;
esac
"#;

fn shim() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = shim_dir::create("runtime-failures");
        let path = dir.join("podman");
        fs::write(&path, SHIM).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        let joined = format!(
            "{}:{}",
            dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        // SAFETY: set once, before any test in this binary spawns a helper
        // (every test calls `shim()` first, and `OnceLock` serializes it).
        unsafe {
            std::env::set_var("PATH", joined);
            for name in [
                "HTTPS_PROXY",
                "NOTIFY_SOCKET",
                "DOCKER_HOST",
                "OPERATOR_TOKEN",
            ] {
                std::env::set_var(name, "kept-from-jobs");
            }
        }
        dir
    })
}

fn removed() -> Vec<String> {
    fs::read_to_string(shim().join("removed"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// Podman passes parts of its own environment on to containers, some of them because an image asks.
#[test]
fn podman_is_given_none_of_the_workers_environment_but_what_it_runs_on() {
    let dir = shim();
    let _ = podman::graph_root();
    let given = fs::read_to_string(dir.join("environment")).unwrap();
    assert!(given.contains("PATH="), "{given}");
    assert!(!given.contains("kept-from-jobs"), "{given}");
}

#[test]
fn a_canceled_attempt_never_starts_a_container() {
    let dir = shim();
    let attempt = AttemptId::new();
    let name = format!("sentinel-{attempt}");
    let workspace = tempfile::tempdir().unwrap();
    let outcome = Container::start_canceled(
        workspace.path(),
        WorkerId::new(),
        attempt,
        "example.org/image@sha256:0000000000000000000000000000000000000000000000000000000000000000",
        Limits {
            cpu_millis: 1_000,
            memory_bytes: 1 << 30,
            pids: 64,
            disk_bytes: 0,
            lifetime_secs: 0,
        },
        workspace.path(),
        &[],
        &podman::Store::Shared,
        sentinel_worker::podman::Network::None,
        None,
        &[0; 16],
        &AtomicBool::new(true),
    );
    assert!(outcome.is_err());
    let created = fs::read_to_string(dir.join("created")).unwrap_or_default();
    assert!(
        !created.lines().any(|created| created == name),
        "canceled attempt invoked podman run: {created}"
    );
}

#[test]
fn canceling_container_start_removes_the_created_container() {
    let dir = shim();
    let attempt = AttemptId::new();
    let name = format!("sentinel-{attempt}");
    fs::write(dir.join(format!("hold-start-{name}")), "").unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let canceled = Arc::clone(&cancel);
    let starting = std::thread::spawn(move || {
        Container::start_canceled(
            workspace.path(),
            WorkerId::new(),
            attempt,
            "example.org/image@sha256:0000000000000000000000000000000000000000000000000000000000000000",
            Limits {
                cpu_millis: 1_000,
                memory_bytes: 1 << 30,
                pids: 64,
                disk_bytes: 0,
                lifetime_secs: 0,
            },
            workspace.path(),
            &[],
            &podman::Store::Shared,
            sentinel_worker::podman::Network::None,
            None,
            &[0; 16],
            &canceled,
        )
        .is_err()
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let started = fs::read_to_string(dir.join("started")).unwrap_or_default();
        if started.lines().any(|started| started == name) {
            break;
        }
        assert!(Instant::now() < deadline, "podman run was not invoked");
        std::thread::sleep(Duration::from_millis(10));
    }
    cancel.store(true, Ordering::Release);
    assert!(starting.join().unwrap(), "start cancellation succeeded");
    assert!(removed().contains(&name), "{:?}", removed());
}

#[test]
fn a_container_whose_cgroup_cannot_be_written_is_halted_by_removing_it() {
    let dir = shim();
    let (worker, attempt) = (WorkerId::new(), AttemptId::new());
    let name = format!("sentinel-{attempt}");
    let workspace = tempfile::tempdir().unwrap();
    let container = Container::start(
        workspace.path(),
        worker,
        attempt,
        "example.org/image@sha256:0000000000000000000000000000000000000000000000000000000000000000",
        Limits {
            cpu_millis: 1_000,
            memory_bytes: 1 << 30,
            pids: 64,
            disk_bytes: 0,
            lifetime_secs: 0,
        },
        workspace.path(),
        &[],
        &podman::Store::Shared,
        sentinel_worker::podman::Network::None,
    )
    .unwrap();
    container.halt().unwrap();
    assert!(removed().contains(&name), "{:?}", removed());
    fs::write(dir.join(format!("gone-{name}")), "").unwrap();
    container.destroy().unwrap();
}

#[test]
fn teardown_of_a_container_already_removed_is_not_a_failure() {
    let dir = shim();
    let (worker, attempt) = (WorkerId::new(), AttemptId::new());
    let name = format!("sentinel-{attempt}");
    let workspace = tempfile::tempdir().unwrap();
    let container = Container::start(
        workspace.path(),
        worker,
        attempt,
        "example.org/image@sha256:0000000000000000000000000000000000000000000000000000000000000000",
        Limits {
            cpu_millis: 1_000,
            memory_bytes: 1 << 30,
            pids: 64,
            disk_bytes: 0,
            lifetime_secs: 0,
        },
        workspace.path(),
        &[],
        &podman::Store::Shared,
        sentinel_worker::podman::Network::None,
    )
    .unwrap();
    // A cancel, a lease loss or the storage guard removed it by name first: both the stop and the remove now
    // fail with "no such container", and that is the outcome teardown wanted.
    fs::write(dir.join(format!("gone-{name}")), "").unwrap();
    container.destroy().unwrap();
}

#[test]
fn recovery_fails_when_the_runtime_cannot_list_what_it_owns() {
    let dir = shim();
    let root = tempfile::tempdir().unwrap();
    let worker = WorkerId::new();
    let attempt = AttemptId::new();
    recovery::mark(root.path(), attempt, Fence(2)).unwrap();
    fs::write(dir.join(format!("fail-ps-{worker}")), "").unwrap();
    assert!(recovery::recover(root.path(), worker).is_err());
    assert_eq!(recovery::leftovers(root.path()).unwrap().len(), 1);
}

#[test]
fn recovery_fails_when_a_leftover_container_cannot_be_removed() {
    let dir = shim();
    let root = tempfile::tempdir().unwrap();
    let (worker, attempt) = (WorkerId::new(), AttemptId::new());
    let name = format!("sentinel-{attempt}");
    let other = format!("sentinel-{}", AttemptId::new());
    fs::write(
        dir.join(format!("owned-{worker}")),
        format!("{name}\n{other}\n"),
    )
    .unwrap();
    fs::write(dir.join(format!("fail-rm-{name}")), "").unwrap();
    assert!(recovery::recover(root.path(), worker).is_err());
    // One that is stuck does not keep the job in the other running.
    assert!(removed().contains(&other), "{:?}", removed());
    fs::remove_file(dir.join(format!("fail-rm-{name}"))).unwrap();
    let (recovered, _) = recovery::recover(root.path(), worker).unwrap();
    assert_eq!(recovered.containers_removed, 2);
    assert!(removed().contains(&name));
}

#[test]
fn a_leftover_that_ends_by_itself_while_it_is_removed_does_not_fail_recovery() {
    let dir = shim();
    let root = tempfile::tempdir().unwrap();
    let worker = WorkerId::new();
    let name = format!("sentinel-{}", AttemptId::new());
    fs::write(dir.join(format!("owned-{worker}")), format!("{name}\n")).unwrap();
    fs::write(dir.join(format!("gone-{name}")), "").unwrap();
    recovery::recover(root.path(), worker).unwrap();
}

/// A crashed worker leaves job containers, named for their attempt, and runner containers, named for their lease
/// and with no attempt at all. Both are found and removed whatever the release makes of a label template.
#[test]
fn recovery_removes_job_and_runner_containers_on_every_supported_podman() {
    let dir = shim();
    for version in ["4.9", "5", "6"] {
        let root = tempfile::tempdir().unwrap();
        let worker = WorkerId::new();
        let attempt = AttemptId::new();
        let job = format!("sentinel-{attempt}");
        let runner = format!("sentinel-runner-{}", attempt.to_string().replace('_', "-"));
        fs::write(dir.join(format!("version-{worker}")), version).unwrap();
        fs::write(
            dir.join(format!("owned-{worker}")),
            format!("{job}\n{runner}\n"),
        )
        .unwrap();
        let checkout = root.path().join("runners").join("abandoned").join("work");
        fs::create_dir_all(&checkout).unwrap();
        fs::write(checkout.join("source.rs"), "a job's checkout").unwrap();

        assert_eq!(podman::owned(worker).unwrap(), [(attempt, job.clone())]);
        let (recovered, _) = recovery::recover(root.path(), worker)
            .unwrap_or_else(|error| panic!("Podman {version}: {error}"));
        assert_eq!(recovered.containers_removed, 2, "Podman {version}");
        let removed = removed();
        assert!(
            removed.contains(&job) && removed.contains(&runner),
            "Podman {version}: {removed:?}"
        );
        assert!(!root.path().join("runners").join("abandoned").exists());
    }
}

/// An orphan container that cannot be removed keeps the worker from taking work, with the cause stated, and only for
/// as long as it is there.
#[test]
fn a_worker_whose_recovery_failed_takes_no_work_until_a_retry_succeeds() {
    let _turn = INFO.lock().unwrap_or_else(|p| p.into_inner());
    let dir = shim();
    let info = dir.join("info");
    fs::write(&info, "true v2 crun systemd 5.1.0").unwrap();
    let root = tempfile::tempdir().unwrap();
    let (worker, orphan) = (WorkerId::new(), AttemptId::new());
    recovery::mark(root.path(), orphan, Fence(4)).unwrap();
    let name = format!("sentinel-{orphan}");
    fs::write(dir.join(format!("owned-{worker}")), format!("{name}\n")).unwrap();
    fs::write(dir.join(format!("fail-rm-{name}")), "").unwrap();

    let notices = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&notices);
    let executor = Executor::start(
        root.path().to_path_buf(),
        worker,
        move |notice| seen.lock().unwrap().push(notice),
        false,
    )
    .unwrap();
    assert!(!LinkExecutor::ready(&executor));
    assert_eq!(executor.leftovers_pending(), 0);
    assert_matches!(&notices.lock().unwrap()[..], [Notice::NotReady { error, .. }] if error.contains("cannot remove"), "{:?}", notices.lock().unwrap());

    fs::remove_file(dir.join(format!("fail-rm-{name}"))).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !LinkExecutor::ready(&executor) {
        assert!(Instant::now() < deadline, "the worker never became ready");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(removed().contains(&name), "{:?}", removed());
    assert_eq!(executor.leftovers_pending(), 1);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !notices.lock().unwrap().iter().any(|notice| {
        matches!(notice, Notice::Ready { recovered, .. } if recovered.leftovers == [(orphan, Fence(4))])
    }) {
        assert!(Instant::now() < deadline, "{:?}", notices.lock().unwrap());
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = fs::remove_file(&info);
}

/// At the start of a machine the worker can be there before the user session of its account.
#[test]
fn a_worker_without_a_user_session_takes_work_once_it_is_there() {
    let _turn = INFO.lock().unwrap_or_else(|p| p.into_inner());
    let info = shim().join("info");
    fs::write(&info, "true v2 runc cgroupfs 4.9.3").unwrap();
    let root = tempfile::tempdir().unwrap();
    let notices = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&notices);
    let executor = Executor::start(
        root.path().to_path_buf(),
        WorkerId::new(),
        move |notice| seen.lock().unwrap().push(notice),
        false,
    )
    .unwrap();
    assert!(!LinkExecutor::ready(&executor));
    assert_matches!(&notices.lock().unwrap()[..], [Notice::NotReady { error, .. }] if error.contains("no systemd user session"), "{:?}", notices.lock().unwrap());

    fs::write(&info, "true v2 runc systemd 4.9.3").unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !LinkExecutor::ready(&executor) {
        assert!(Instant::now() < deadline, "the worker never became ready");
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = fs::remove_file(&info);
}

/// One `podman info` answer at a time: the shim reads a single file, so the probe tests take turns.
static INFO: Mutex<()> = Mutex::new(());

/// What the shim answers for `podman info`: the five fields the probe reads, or `None` for a runtime that
/// cannot be reached at all.
fn probe_with(answer: Option<&str>) -> std::result::Result<podman::Runtime, String> {
    let _turn = INFO.lock().unwrap_or_else(|p| p.into_inner());
    let dir = shim();
    let error = dir.join("info-error");
    let info = dir.join("info");
    let _ = fs::remove_file(&error);
    let _ = fs::remove_file(&info);
    match answer {
        Some(fields) => fs::write(&info, fields).unwrap(),
        None => fs::write(&error, "").unwrap(),
    }
    let outcome = podman::probe().map_err(|e| e.to_string());
    let _ = fs::remove_file(&error);
    let _ = fs::remove_file(&info);
    outcome
}

#[test]
fn a_runtime_that_is_not_rootless_on_cgroup_v2_is_refused_with_the_reason() {
    let rootless_refused = probe_with(Some("false v2 runc systemd 5.0.0")).unwrap_err();
    assert!(
        rootless_refused.to_string().contains("not rootless"),
        "{rootless_refused}"
    );
    let cgroup_refused = probe_with(Some("true v1 runc systemd 5.0.0")).unwrap_err();
    assert!(
        cgroup_refused
            .to_string()
            .contains("cgroup v1 is not supported"),
        "{cgroup_refused}"
    );
    let unheld = probe_with(Some("true v2 crun cgroupfs 5.1.0")).unwrap_err();
    assert!(unheld.contains("enable-linger"), "{unheld}");
    let probed = probe_with(Some("true v2 runc systemd 5.1.0")).unwrap();
    assert_eq!(probed.version, "5.1.0");
    assert_eq!(probed.oci_runtime, "runc");
    assert_eq!(probed.cgroup_manager, "systemd");
    assert_eq!(probed.cgroup_version, "v2");
}

#[test]
fn a_runtime_that_cannot_be_asked_is_a_failure_never_a_permissive_default() {
    let error = probe_with(None).unwrap_err();
    let text = error.to_string();
    assert!(text.contains("podman info:"), "{text}");
    assert!(
        text.contains("cannot connect to the Podman socket"),
        "{text}"
    );
    // An answer missing the fields the probe decides on is refused, not read as rootless.
    assert!(probe_with(Some("")).is_err());
    assert!(probe_with(Some("true")).is_err());
}
