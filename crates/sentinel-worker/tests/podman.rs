#![cfg(target_os = "linux")]

#[path = "support/neighbour.rs"]
mod neighbour;
#[path = "support/slow_runtime.rs"]
mod slow_runtime;

use std::{fs, time::Duration};

use sentinel_auth::storage::StorageKey;
use sentinel_core::{AttemptId, WorkerId};
use sentinel_pipeline::run::StepCommand;
use sentinel_worker::{
    microvm::net::{Guard, Net},
    podman::{self, Container, Limits},
    workspace::Workspace,
};

use neighbour::Neighbour;

pub const IMAGE: &str = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";
const DEBIAN: &str = "docker.io/library/debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0";

fn authfile(root: &std::path::Path) -> std::path::PathBuf {
    sentinel_worker::images::prepare_anonymous_authfile(root).unwrap()
}

fn require_podman() {
    assert!(
        std::env::var_os("SENTINEL_PODMAN_TESTS").is_some(),
        "set SENTINEL_PODMAN_TESTS=1 as a rootless Podman account"
    );
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_present_image_still_checks_registry_authorization() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let authfile = authfile(temp.path());
    podman::pull(
        IMAGE,
        &authfile,
        &podman::Store::Shared,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    assert!(
        podman::pull(
            IMAGE,
            &authfile,
            &podman::Store::Shared,
            Duration::from_secs(600),
            &std::sync::atomic::AtomicBool::new(false)
        )
        .unwrap()
    );
}

fn sh(script: &str, timeout_secs: u64) -> StepCommand {
    StepCommand {
        script: None,
        argv: vec!["/bin/sh".into(), "-e".into(), "-c".into(), script.into()],
        env: Vec::new(),
        values: Vec::new(),
        secrets: Vec::new(),
        secret_files: Vec::new(),
        workdir: None,
        timeout_secs,
    }
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_container_is_limited_unprivileged_offline_and_owned() {
    require_podman();
    let runtime = podman::probe().unwrap();
    assert_eq!(runtime.cgroup_version, "v2");
    let temp = tempfile::tempdir().unwrap();
    let authfile = authfile(temp.path());
    podman::pull(
        IMAGE,
        &authfile,
        &podman::Store::Shared,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    assert!(
        podman::pull(
            "docker.io/library/busybox:latest",
            &authfile,
            &podman::Store::Shared,
            Duration::from_secs(1),
            &std::sync::atomic::AtomicBool::new(false)
        )
        .is_err()
    );

    let (worker, attempt) = (WorkerId::new(), AttemptId::new());
    let ws = Workspace::create(temp.path(), attempt).unwrap();
    let container = Container::start(
        temp.path(),
        worker,
        attempt,
        IMAGE,
        Limits {
            cpu_millis: 500,
            memory_bytes: 64 << 20,
            pids: 32,
            disk_bytes: 0,
            lifetime_secs: 0,
        },
        ws.path(),
        &[],
        &podman::Store::Shared,
        sentinel_worker::podman::Network::None,
    )
    .unwrap();
    assert_eq!(container.name(), format!("sentinel-{attempt}"));
    assert_eq!(
        podman::owned(worker).unwrap(),
        vec![(attempt, container.name().to_owned())]
    );

    let exit = container
        .exec(
            &sh(
                "cat /sys/fs/cgroup/cpu.max; cat /sys/fs/cgroup/memory.max; cat /sys/fs/cgroup/memory.high; cat /sys/fs/cgroup/pids.max; \
                 grep CapEff /proc/self/status; ls /sys/class/net; \
                 touch /tmp/x && echo TMP_OK; echo hello > /workspace/out.txt && echo WS_OK; \
                 echo $SENTINEL_ATTEMPT; pwd",
                30,
            ),
            &[("SENTINEL_ATTEMPT".into(), attempt.to_string())],
        )
        .unwrap();
    let text = String::from_utf8_lossy(&exit.stdout).to_string();
    assert_eq!(
        exit.code,
        Some(0),
        "{text} {}",
        String::from_utf8_lossy(&exit.stderr)
    );
    let mut lines = text.lines();
    assert_eq!(lines.next().unwrap(), "50000 100000", "cpu.max");
    let memory = [lines.next().unwrap(), lines.next().unwrap()];
    // Older crun shows the container a cgroup below the one that was given `memory.high`.
    let (asked, above) = ((64 << 20).to_string(), (128 << 20).to_string());
    assert_eq!(memory[0], above, "memory.max");
    assert!(["max", &*asked].contains(&memory[1]), "{memory:?}");
    let high = fs::read_to_string(memory_high(container.name())).unwrap();
    assert_eq!(high.trim(), asked);
    assert_eq!(lines.next().unwrap(), "32", "pids.max");
    assert_eq!(lines.next().unwrap().trim(), "CapEff:\t0000000000000000");
    assert_eq!(lines.next().unwrap(), "lo");
    assert_eq!(lines.next().unwrap(), "TMP_OK");
    assert_eq!(lines.next().unwrap(), "WS_OK");
    assert_eq!(lines.next().unwrap(), attempt.to_string());
    assert_eq!(lines.next().unwrap(), "/workspace");
    assert_eq!(
        fs::read_to_string(ws.path().join("out.txt")).unwrap(),
        "hello\n"
    );

    fs::create_dir(ws.path().join("sub")).unwrap();
    let mut cmd = sh("pwd; exit 3", 30);
    cmd.workdir = Some("sub".into());
    let exit = container.exec(&cmd, &[]).unwrap();
    assert_eq!(exit.code, Some(3));
    assert_eq!(
        String::from_utf8_lossy(&exit.stdout).trim(),
        "/workspace/sub"
    );
    let exit = container.exec(&sh("kill -9 $$", 30), &[]).unwrap();
    assert_eq!((exit.code, exit.signal), (None, Some(9)));
    let exit = container
        .exec(&sh("echo before; false; echo after", 30), &[])
        .unwrap();
    assert_eq!(exit.code, Some(1));
    assert_eq!(String::from_utf8_lossy(&exit.stdout).trim(), "before");
    let exit = container
        .exec(&sh("no-such-command-here", 30), &[])
        .unwrap();
    assert_eq!(exit.code, Some(127));
    assert!(
        !exit.stderr_excerpt().starts_with("Error:"),
        "{}",
        exit.stderr_excerpt()
    );
    let mut missing_workdir = sh("true", 30);
    missing_workdir.workdir = Some("does-not-exist".into());
    let exit = container.exec(&missing_workdir, &[]).unwrap();
    assert_eq!(exit.code, Some(127));
    let said = exit.stderr_excerpt();
    assert!(said.contains("working directory"), "{said}");
    let mut missing_program = sh("true", 30);
    missing_program.argv = vec!["no-such-program".into()];
    let exit = container.exec(&missing_program, &[]).unwrap();
    assert_eq!(exit.code, Some(127));
    let said = exit.stderr_excerpt();
    assert!(said.contains("no-such-program"), "{said}");
    assert_eq!(container.oom_kills().unwrap(), 0);
    // The pipeline's environment cannot override the worker's context.
    let mut cmd = sh("echo $SENTINEL_ATTEMPT", 30);
    cmd.env = vec![("SENTINEL_ATTEMPT".into(), "spoofed".into())];
    let exit = container
        .exec(&cmd, &[("SENTINEL_ATTEMPT".into(), "real".into())])
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&exit.stdout).trim(), "real");

    let exit = container.exec(&sh("sleep 30", 1), &[]).unwrap();
    assert!(exit.timed_out);
    // Only the step's processes went: what runs after a timeout still can.
    let after = container.exec(&sh("ps | grep -c '[s]leep 30'", 30), &[]);
    assert_eq!(after.unwrap().stdout, b"0\n");

    container
        .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
        .unwrap();
    assert!(podman::owned(worker).unwrap().is_empty());
    ws.destroy().unwrap();
}

/// Against the installed runtime: a crashed worker's job container and its runner container, which has no attempt.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn recovery_removes_the_job_and_the_runner_container_of_a_dead_worker() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let authfile = authfile(temp.path());
    podman::pull(
        IMAGE,
        &authfile,
        &podman::Store::Shared,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    let id = podman::image_id(&podman::Store::Shared, IMAGE).expect("the image is held");
    let shared = podman::Store::Shared;
    let stored = podman::stored(&shared, &podman::graph_of(&shared).unwrap()).unwrap();
    assert!(stored.images.iter().any(|image| image.id == id));

    let (worker, attempt) = (WorkerId::new(), AttemptId::new());
    let ws = Workspace::create(temp.path(), attempt).unwrap();
    let job = Container::start(
        temp.path(),
        worker,
        attempt,
        IMAGE,
        Limits {
            cpu_millis: 500,
            memory_bytes: 64 << 20,
            pids: 32,
            disk_bytes: 0,
            lifetime_secs: 0,
        },
        ws.path(),
        &[],
        &podman::Store::Shared,
        sentinel_worker::podman::Network::None,
    )
    .unwrap();
    let _job = RemoveOnFailure(job.name().to_owned());
    let runner = format!("sentinel-runner-{}", attempt.to_string().replace('_', "-"));
    let _runner = RemoveOnFailure(runner.clone());
    let started = podman::command()
        .args(["run", "--detach", "--rm", "--network", "none", "--name"])
        .arg(&runner)
        .arg("--label")
        .arg(format!("{}={worker}", podman::LABEL_WORKER))
        // Ignores `TERM`, as every first process of a container does until it has a handler for it.
        .args([IMAGE, "sleep", "300"])
        .output()
        .unwrap();
    assert!(started.status.success(), "{started:?}");

    let (recovered, _) = sentinel_worker::recovery::recover(temp.path(), worker).unwrap();
    assert_eq!(recovered.containers_removed, 2);
    assert!(
        podman::names_in(worker, &podman::Store::Shared)
            .unwrap()
            .is_empty()
    );
}

/// Podman notes that a container exists once the runtime made it. Ended before that, by a cancel or with the worker, it does
/// not know that there is a process to end.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_container_that_podman_had_no_time_to_note_leaves_no_process() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    podman::pull(
        IMAGE,
        &authfile(temp.path()),
        &podman::Store::Shared,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    // SAFETY: nextest gives this test a process, and no other thread of it runs yet.
    let made = unsafe { slow_runtime::install(temp.path()) };
    let (worker, attempt) = (WorkerId::new(), AttemptId::new());
    let ws = Workspace::create(temp.path(), attempt).unwrap();
    let cancel = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            slow_runtime::wait_for(&made);
            cancel.store(true, std::sync::atomic::Ordering::Release);
        });
        let started = Container::start_canceled(
            temp.path(),
            worker,
            attempt,
            IMAGE,
            Limits {
                cpu_millis: 500,
                memory_bytes: 64 << 20,
                pids: 32,
                disk_bytes: 0,
                lifetime_secs: 0,
            },
            ws.path(),
            &[],
            &podman::Store::Shared,
            podman::Network::None,
            None,
            &[0; 16],
            &cancel,
        );
        let error = started.expect_err("a canceled start");
        eprintln!("canceled: {error}");
    });
    let none: [String; 0] = [];
    assert_eq!(slow_runtime::left(&attempt.to_string()), none, "a cancel");

    // With services a job's container is in their pod, whose cgroup is elsewhere.
    for in_pod in [false, true] {
        let attempt = AttemptId::new();
        let ws = Workspace::create(temp.path(), attempt).unwrap();
        let label = format!("{}={worker}", podman::LABEL_WORKER);
        let pod = format!("sentinel-{attempt}-pod");
        let place = if in_pod {
            for args in [
                &[
                    "create",
                    "--network",
                    "none",
                    "--label",
                    &label,
                    "--name",
                    &pod,
                ][..],
                &["start", &pod],
            ] {
                let made = podman::command().arg("pod").args(args).status().unwrap();
                assert!(made.success(), "{args:?}");
            }
            ["--pod", &pod]
        } else {
            ["--network", "none"]
        };
        fs::remove_file(&made).unwrap();
        let mut podman = podman::command()
            .args(["run", "--detach", "--name"])
            .arg(format!("sentinel-{attempt}"))
            .args(place)
            .args(["--label", &label, "--volume"])
            .arg(format!("{}:/workspace", ws.path().display()))
            .args([IMAGE, "sleep", "300"])
            .spawn()
            .unwrap();
        slow_runtime::wait_for(&made);
        podman.kill().unwrap();
        podman.wait().unwrap();
        sentinel_worker::recovery::recover(temp.path(), worker).unwrap();
        assert_eq!(
            slow_runtime::left(&attempt.to_string()),
            none,
            "a crash, in a pod: {in_pod}"
        );
    }
}

fn memory_high(name: &str) -> std::path::PathBuf {
    let inner = host_cgroup(name);
    // Older crun runs the container in a cgroup below the one with the bounds.
    let bounded = inner.ancestors().find(|dir| !dir.ends_with("container"));
    bounded.unwrap().join("memory.high")
}

fn host_cgroup(name: &str) -> std::path::PathBuf {
    let output = podman::command()
        .args(["inspect", "--format", "{{.State.CgroupPath}}", "--", name])
        .output()
        .unwrap();
    assert!(output.status.success());
    let path = String::from_utf8(output.stdout).unwrap();
    let cgroup = std::path::Path::new("/sys/fs/cgroup").join(path.trim().trim_start_matches('/'));
    // crun puts the processes one level below the one Podman names.
    let inner = cgroup.join("container");
    if inner.exists() { inner } else { cgroup }
}

struct RemoveOnFailure(String);

impl Drop for RemoveOnFailure {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = podman::remove_named(&self.0, &podman::Store::Shared);
        }
    }
}

fn procs(cgroup: &std::path::Path) -> Vec<i32> {
    fs::read_to_string(cgroup.join("cgroup.procs"))
        .unwrap()
        .lines()
        .map(|l| l.trim().parse().unwrap())
        .collect()
}

/// The harder case: what a job writes is still on its way to the disk when it needs the memory for something else.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_job_can_grow_to_nearly_its_limit_while_it_writes_files() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    podman::pull(
        IMAGE,
        &authfile(temp.path()),
        &podman::Store::Shared,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    let (mib, held) = (256, 192);
    for _ in 0..3 {
        let attempt = AttemptId::new();
        let ws = Workspace::create(temp.path(), attempt).unwrap();
        let container = Container::start(
            temp.path(),
            WorkerId::new(),
            attempt,
            IMAGE,
            Limits {
                cpu_millis: 2_000,
                memory_bytes: mib << 20,
                pids: 32,
                disk_bytes: 0,
                lifetime_secs: 0,
            },
            ws.path(),
            &[],
            &podman::Store::Shared,
            sentinel_worker::podman::Network::None,
        )
        .unwrap();
        let _outer = RemoveOnFailure(container.name().to_owned());
        let exit = container
            .exec(
                &sh(
                    &format!(
                        "dd if=/dev/zero bs={held}M count=1 | {{ for n in 1 2 3; do \
                         dd if=/dev/zero of=file$n bs=1M count=64; done; wc -c; }}"
                    ),
                    300,
                ),
                &[],
            )
            .unwrap();
        assert_eq!(
            (
                String::from_utf8_lossy(&exit.stdout).trim(),
                container.oom_kills().unwrap()
            ),
            (&*(held << 20_u64).to_string(), 0),
            "{mib} MiB: {}",
            String::from_utf8_lossy(&exit.stderr)
        );
        container.destroy().unwrap();
        ws.destroy().unwrap();
    }
}

/// The bytes this machine leaves all containers of the account together, if it bounds them.
fn left_for_containers() -> Option<u64> {
    let uid = std::os::unix::fs::MetadataExt::uid(&fs::metadata("/proc/self").unwrap());
    let manager = format!("/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service");
    std::path::Path::new(&manager)
        .ancestors()
        .flat_map(|dir| ["memory.high", "memory.max"].map(|file| dir.join(file)))
        .filter_map(|file| fs::read_to_string(file).ok()?.trim().parse().ok())
        .min()
}

/// Below its `memory.max` the kernel would slow it down for minutes.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_job_that_needs_more_than_its_memory_ends_soon() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    podman::pull(
        IMAGE,
        &authfile(temp.path()),
        &podman::Store::Shared,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    // Where the containers together are held to less, that bound would slow the job down, and nothing lifts it.
    let most = left_for_containers().map_or(2048, |bytes| (bytes >> 21).min(2048));
    // No job may ask for less than 128 MiB.
    let least = (most / 8).max(128);
    for (mib, held) in [(least, 0), (most / 2, 0), (most, most - 148)] {
        let attempt = AttemptId::new();
        let ws = Workspace::create(temp.path(), attempt).unwrap();
        let container = Container::start(
            temp.path(),
            WorkerId::new(),
            attempt,
            IMAGE,
            Limits {
                cpu_millis: 2_000,
                memory_bytes: mib << 20,
                pids: 32,
                disk_bytes: 0,
                lifetime_secs: 0,
            },
            ws.path(),
            &[],
            &podman::Store::Shared,
            sentinel_worker::podman::Network::None,
        )
        .unwrap();
        let _outer = RemoveOnFailure(container.name().to_owned());
        // Written out before the time counts: until then the kernel cannot take the memory back, however slow the disk.
        let files = container
            .exec(
                &sh(
                    &format!(
                        "dd if=/dev/zero of=file bs=1M count={} conv=fsync",
                        mib.min(512)
                    ),
                    300,
                ),
                &[],
            )
            .unwrap();
        assert_eq!(files.code, Some(0));
        let began = std::time::Instant::now();
        let exit = container
            .exec(
                &sh(
                    &format!("dd if=/dev/zero of=/tmp/held bs=1M count={held}; tail /dev/zero"),
                    60,
                ),
                &[],
            )
            .unwrap();
        let took = began.elapsed();
        assert!(!exit.timed_out, "{mib} MiB: still running after {took:?}");
        assert_ne!(exit.code, Some(0));
        assert!(container.oom_kills().unwrap() > 0, "{exit:?}");
        assert!(took < Duration::from_secs(20), "{mib} MiB: {took:?}");
        eprintln!("{mib} MiB: {took:?}");
        // The next step has the bound again.
        let exit = container
            .exec(&sh("rm -f /tmp/held; sleep 3", 30), &[])
            .unwrap();
        assert_eq!(exit.code, Some(0));
        let high = fs::read_to_string(memory_high(container.name())).unwrap();
        assert_eq!(high.trim(), (mib << 20).to_string());
        container.destroy().unwrap();
        ws.destroy().unwrap();
    }
}

/// Linux 7 did so before the job had a `memory.high`: files it had not written out yet filled the limit.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_job_that_uses_most_of_its_memory_can_write_files_larger_than_the_rest() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    podman::pull(
        IMAGE,
        &authfile(temp.path()),
        &podman::Store::Shared,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    let attempt = AttemptId::new();
    let ws = Workspace::create(temp.path(), attempt).unwrap();
    let container = Container::start(
        temp.path(),
        WorkerId::new(),
        attempt,
        IMAGE,
        Limits {
            cpu_millis: 2_000,
            memory_bytes: 256 << 20,
            pids: 32,
            disk_bytes: 0,
            lifetime_secs: 0,
        },
        ws.path(),
        &[],
        &podman::Store::Shared,
        sentinel_worker::podman::Network::None,
    )
    .unwrap();
    let _outer = RemoveOnFailure(container.name().to_owned());
    let exit = container
        .exec(
            // Without a directory of the caller `/tmp` is memory.
            &sh(
                "dd if=/dev/zero of=/tmp/held bs=1M count=200; \
                 for n in 1 2 3; do dd if=/dev/zero of=file$n bs=1M count=64; done",
                300,
            ),
            &[],
        )
        .unwrap();
    let kills = container.oom_kills().unwrap();
    assert_eq!(
        (exit.code, kills),
        (Some(0), 0),
        "{}",
        String::from_utf8_lossy(&exit.stderr)
    );
    // What `systemctl daemon-reload` does: systemd knows of no such bound.
    let high = memory_high(container.name());
    fs::write(&high, "max").unwrap();
    let exit = container
        .exec(
            &sh(
                "for n in 1 2 3; do dd if=/dev/zero of=file$n bs=1M count=64; done; sleep 2",
                300,
            ),
            &[],
        )
        .unwrap();
    assert_eq!((exit.code, container.oom_kills().unwrap()), (Some(0), 0));
    let high = fs::read_to_string(high).unwrap();
    assert_eq!(high.trim(), (256 << 20).to_string());
    container.destroy().unwrap();
}

/// The kernel compares what processes use, and a step's shell uses little more than the agent.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_step_is_killed_for_memory_before_the_process_that_holds_the_container() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    podman::pull(
        IMAGE,
        &authfile(temp.path()),
        &podman::Store::Shared,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    let attempt = AttemptId::new();
    let ws = Workspace::create(temp.path(), attempt).unwrap();
    let container = Container::start(
        temp.path(),
        WorkerId::new(),
        attempt,
        IMAGE,
        Limits {
            cpu_millis: 500,
            memory_bytes: 64 << 20,
            pids: 32,
            disk_bytes: 0,
            lifetime_secs: 0,
        },
        ws.path(),
        &[],
        &podman::Store::Shared,
        sentinel_worker::podman::Network::None,
    )
    .unwrap();
    let _outer = RemoveOnFailure(container.name().to_owned());
    let exit = container
        .exec(
            &sh("sleep 1; cat /proc/self/oom_score /proc/1/oom_score", 30),
            &[],
        )
        .unwrap();
    let scores: Vec<i32> = std::str::from_utf8(&exit.stdout)
        .unwrap()
        .lines()
        .map(|line| line.parse().unwrap())
        .collect();
    assert!(scores[0] > scores[1] + 100, "{scores:?}");

    // A job can still make the kernel take the container; its count goes with its cgroup, the reason must not.
    let cgroup = host_cgroup(container.name());
    let exit = container
        .exec(
            &sh(
                // Several share the memory: one that held all of it would score as high as the first process.
                "sleep 1; echo 1000 > /proc/1/oom_score_adj; echo 0 2>/dev/null > /proc/self/oom_score_adj || true; for i in 1 2 3 4; do head -c 1000000000 /dev/zero | tail > /dev/null & done; wait",
                30,
            ),
            &[],
        )
        .unwrap();
    assert_ne!(exit.code, Some(0));
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while cgroup.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "the container outlived the kill: {exit:?} {:?}",
            fs::read_to_string(cgroup.join("memory.events"))
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(container.oom_kills().unwrap() > 0);
    container
        .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
        .unwrap();
    ws.destroy().unwrap();
}

/// A runtime may nest an exec'd step in a child cgroup, so cancel must search the whole tree.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_step_in_a_nested_cgroup_is_found_and_terminated() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let authfile = authfile(temp.path());
    podman::pull(
        IMAGE,
        &authfile,
        &podman::Store::Shared,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    let (worker, attempt) = (WorkerId::new(), AttemptId::new());
    let ws = Workspace::create(temp.path(), attempt).unwrap();
    let container = Container::start(
        temp.path(),
        worker,
        attempt,
        IMAGE,
        Limits {
            cpu_millis: 500,
            memory_bytes: 64 << 20,
            pids: 32,
            disk_bytes: 0,
            lifetime_secs: 0,
        },
        ws.path(),
        &[],
        &podman::Store::Shared,
        sentinel_worker::podman::Network::None,
    )
    .unwrap();
    let _outer = RemoveOnFailure(container.name().to_owned());
    let cgroup = host_cgroup(container.name());
    let init = procs(&cgroup);
    assert_eq!(init.len(), 1, "only the agent before the step: {init:?}");

    let exit = std::thread::scope(|scope| {
        let _inner = RemoveOnFailure(container.name().to_owned());
        let step = scope.spawn(|| {
            let sleep = StepCommand {
                script: None,
                argv: vec!["sleep".into(), "300".into()],
                env: Vec::new(),
                values: Vec::new(),
                secrets: Vec::new(),
                secret_files: Vec::new(),
                workdir: None,
                timeout_secs: 120,
            };
            container.exec(&sleep, &[]).unwrap()
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let pid = loop {
            let found = procs(&cgroup).into_iter().find(|pid| {
                !init.contains(pid)
                    && fs::read_to_string(format!("/proc/{pid}/comm"))
                        .is_ok_and(|comm| comm.trim() == "sleep")
            });
            if let Some(pid) = found {
                break pid;
            }
            assert!(std::time::Instant::now() < deadline, "the step never ran");
            std::thread::sleep(Duration::from_millis(25));
        };
        let nested = cgroup.join("step").join("inner");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("cgroup.procs"), pid.to_string()).unwrap();
        assert_eq!(
            procs(&cgroup),
            init,
            "the container's cgroup holds only the agent"
        );
        assert_eq!(procs(&nested), vec![pid]);

        assert_eq!(
            podman::terminate_named(
                container.name(),
                &podman::Store::Shared,
                Duration::from_secs(10)
            )
            .unwrap(),
            podman::Terminated::Graceful
        );
        step.join().unwrap()
    });
    assert_eq!((exit.code, exit.signal), (None, Some(15)), "{exit:?}");
    assert!(cgroup.join("step").join("inner").exists());
    assert_eq!(
        podman::terminate_named(
            container.name(),
            &podman::Store::Shared,
            Duration::from_secs(1)
        )
        .unwrap(),
        podman::Terminated::Gone
    );

    container
        .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
        .unwrap();
    assert!(podman::owned(worker).unwrap().is_empty());
    ws.destroy().unwrap();
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn the_agent_is_no_step_and_outlives_a_full_process_table() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    podman::pull(
        DEBIAN,
        &authfile(temp.path()),
        &podman::Store::Shared,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    let attempt = AttemptId::new();
    let ws = Workspace::create(temp.path(), attempt).unwrap();
    let container = Container::start(
        temp.path(),
        WorkerId::new(),
        attempt,
        DEBIAN,
        Limits {
            cpu_millis: 1000,
            memory_bytes: 128 << 20,
            pids: 32,
            disk_bytes: 0,
            lifetime_secs: 0,
        },
        ws.path(),
        &[],
        &podman::Store::Shared,
        sentinel_worker::podman::Network::None,
    )
    .unwrap();
    let _outer = RemoveOnFailure(container.name().to_owned());
    let terminate = || {
        podman::terminate_named(
            container.name(),
            &podman::Store::Shared,
            Duration::from_secs(3),
        )
        .unwrap()
    };
    assert_eq!(terminate(), podman::Terminated::Gone, "no step runs");

    // Takes every process slot the moment it is free.
    let exit = container
        .exec(
            &sh(
                "exec perl -e '$end = time + 4; while (time < $end) { \
                 $pid = fork; if (!defined $pid) { $full = 1 } elsif (!$pid) { sleep 5; exit } } \
                 1 while wait > 0; exit !$full'",
                60,
            ),
            &[],
        )
        .unwrap();
    assert_eq!(exit.code, Some(0), "never reached its limit: {exit:?}");
    let after = container.exec(&sh("echo alive", 30), &[]).unwrap();
    assert_eq!(
        (after.code, &after.stdout[..]),
        (Some(0), &b"alive\n"[..]),
        "{}",
        String::from_utf8_lossy(&after.stderr)
    );

    container.clear_strays().unwrap();
    assert_eq!(terminate(), podman::Terminated::Gone, "no step runs");
    container
        .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
        .unwrap();
    ws.destroy().unwrap();
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn an_image_a_container_holds_stays_and_a_layer_of_two_counts_once() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let store = podman::Store::private(
        &temp.path().join("stores"),
        &StorageKey::from_bytes([0x5e; 32]),
    )
    .unwrap();
    let podman::Store::Private { graph, run, .. } = &store else {
        unreachable!("a private store")
    };
    let in_store = |args: &[&str]| {
        podman::command()
            .arg("--root")
            .arg(graph)
            .arg("--runroot")
            .arg(run)
            .args(args)
            .output()
            .unwrap()
    };
    podman::pull(
        IMAGE,
        &authfile(temp.path()),
        &store,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    let look = || podman::stored(&store, graph).unwrap();
    let alone = look();
    assert_eq!(alone.images.len(), 1, "{alone:?}");
    let image = alone.images[0].clone();
    assert_eq!(
        format!("docker.io/library/busybox@{}", image.digests[0]),
        IMAGE
    );
    assert!(alone.bytes() > 1 << 20, "{alone:?}");
    assert_eq!(image.containers, 0);
    let age = image.arrived.elapsed().unwrap_or_default();
    assert!(age < Duration::from_secs(600), "it came just now: {age:?}");

    assert!(
        in_store(&[
            "run",
            "--name",
            "r01-holder",
            "--network=none",
            &store.image(IMAGE),
            "dd",
            "if=/dev/zero",
            "of=/more",
            "bs=1M",
            "count=3"
        ])
        .status
        .success()
    );
    assert_eq!(look().images[0].containers, 1);
    assert!(!podman::remove_image(&store, &image.id), "in use: kept");
    assert_eq!(look().images.len(), 1);

    let committed = in_store(&["commit", "r01-holder", "localhost/r01-more"]);
    assert!(committed.status.success(), "{committed:?}");
    let both = look();
    assert_eq!(both.images.len(), 2);
    let more = both.bytes() - alone.bytes();
    assert!((3 << 20..4 << 20).contains(&more), "{alone:?} {both:?}");

    assert!(in_store(&["rm", "r01-holder"]).status.success());
    let made = both.images.iter().find(|each| each.id != image.id).unwrap();
    assert!(podman::remove_image(&store, &made.id));
    assert_eq!(look().bytes(), alone.bytes());
    assert!(podman::remove_image(&store, &image.id));
    assert_eq!(look(), podman::Stored::default());
    for dir in [graph, run] {
        let _ = sentinel_worker::podman::command()
            .args(["unshare", "rm", "-rf"])
            .arg(dir)
            .output();
    }
}

/// A private store with the image, below a worker's data directory; removed in the end.
fn store_of_its_own(
    root: &std::path::Path,
) -> std::mem::DropGuard<podman::Store, fn(podman::Store)> {
    let store = podman::Store::private(root, &StorageKey::from_bytes([0x5f; 32])).unwrap();
    podman::pull(
        IMAGE,
        &authfile(root),
        &store,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    std::mem::DropGuard::new(store, |store| {
        let podman::Store::Private { graph, run, .. } = store else {
            return;
        };
        let _ = podman::command()
            .args(["unshare", "rm", "-rf", "--"])
            .args([graph, run])
            .output();
    })
}

fn said(command: &mut std::process::Command) -> String {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_container_changes_nothing_podman_keeps_on_the_disk_and_its_layer_goes_after_a_reboot() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let store = store_of_its_own(temp.path());
    let podman::Store::Private { graph, run, .. } = &*store else {
        unreachable!("a private store")
    };
    let image = store.image(IMAGE).into_owned();
    let layers = || fs::read(graph.join("overlay-layers/layers.json")).unwrap();
    let before = layers();
    let in_store = || {
        let mut cmd = podman::command();
        cmd.arg("--root").arg(graph).arg("--runroot").arg(run);
        cmd
    };
    let id = said(in_store().args(["create", &image, "true"]));
    let layer =
        said(in_store().args(["inspect", "--format", "{{.GraphDriver.Data.UpperDir}}", &id]));
    let layer = std::path::PathBuf::from(layer);
    assert!(layer.starts_with(graph) && layer.exists());
    assert!(layers() == before, "the list of layers");
    assert!(!graph.join("db.sql").exists());
    for list in ["containers.json", "volatile-containers.json"] {
        let list = fs::read_to_string(graph.join("overlay-containers").join(list));
        assert!(!list.unwrap_or_default().contains(&id));
    }

    // A worker that starts again in the same boot takes no layer from a container.
    let worker = WorkerId::new();
    sentinel_worker::recovery::recover(temp.path(), worker).unwrap();
    assert!(layer.exists());
    said(
        podman::command()
            .args(["unshare", "rm", "-rf", "--"])
            .arg(run),
    );
    sentinel_worker::recovery::recover(temp.path(), worker).unwrap();
    assert!(
        layer.exists(),
        "a layer of this boot can be one that is just being made"
    );
    // Before the boot, which is the first use of the runtime directory.
    let old = std::time::SystemTime::now() - Duration::from_secs(365 * 24 * 60 * 60);
    let old = fs::FileTimes::new().set_modified(old);
    let dir = layer.parent().unwrap();
    let link = graph
        .join("overlay/l")
        .join(fs::read_to_string(dir.join("link")).unwrap());
    fs::set_times_nofollow(&link, old).unwrap();
    // A power cut leaves files that were just written empty.
    fs::write(dir.join("link"), "").unwrap();
    fs::set_times(dir, old).unwrap();
    sentinel_worker::recovery::recover(temp.path(), worker).unwrap();
    assert!(!dir.exists());
    assert!(fs::symlink_metadata(link).is_err());
    assert_eq!(
        said(in_store().args(["run", "--rm", "--network=none", &image, "echo", "whole"])),
        "whole"
    );
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn an_image_that_was_new_at_a_power_cut_is_pulled_again_with_the_layers_it_shares() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let store = store_of_its_own(temp.path());
    let podman::Store::Private { graph, run, .. } = &*store else {
        unreachable!("a private store")
    };
    let image = store.image(IMAGE).into_owned();
    let in_store = || {
        let mut cmd = podman::command();
        cmd.arg("--root").arg(graph).arg("--runroot").arg(run);
        cmd
    };
    let worker = WorkerId::new();
    let images = || podman::stored(&store, graph).unwrap().images.len();
    // Empties what the image runs, and lets its pull be one of the boot before.
    let power_cut = || {
        let mut emptied = 0;
        for layer in fs::read_dir(graph.join("overlay")).unwrap() {
            let program = layer.unwrap().path().join("diff/bin/busybox");
            if program.exists() {
                fs::write(program, "").unwrap();
                emptied += 1;
            }
        }
        assert!(emptied > 0);
        let notes = Vec::from_iter(fs::read_dir(graph.join("sentinel-unwritten")).unwrap());
        assert!(!notes.is_empty());
        for note in notes {
            let note = note.unwrap().path();
            let text = fs::read_to_string(&note).unwrap();
            let (_, known) = text.split_once('\n').unwrap();
            fs::write(&note, format!("the-boot-before\n{known}")).unwrap();
        }
    };
    let pull_and_run = || {
        podman::pull(
            IMAGE,
            &authfile(temp.path()),
            &store,
            Duration::from_secs(600),
            &std::sync::atomic::AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(
            said(in_store().args(["run", "--rm", "--network=none", &image, "echo", "whole"])),
            "whole"
        );
    };

    // Another image shares its layer, and no pull noted that one.
    let holder = said(in_store().args(["create", &image, "true"]));
    said(in_store().args(["commit", "--quiet", &holder, "localhost/shares"]));
    said(in_store().args(["rm", &holder]));
    sentinel_worker::recovery::recover(temp.path(), worker).unwrap();
    assert_eq!(images(), 2, "a restart of the worker removes nothing");

    power_cut();
    let (recovered, _) = sentinel_worker::recovery::recover(temp.path(), worker).unwrap();
    let removed = recovered.images_removed;
    assert!(
        removed.contains(&"localhost/shares:latest".to_owned())
            && removed.iter().any(|name| image.starts_with(name.as_str()))
            && removed.len() == 2,
        "{removed:?} for {image}"
    );
    assert_eq!(images(), 0);
    pull_and_run();

    // The pull was cut before the image was listed, so only its layers are there.
    power_cut();
    fs::write(graph.join("overlay-images/images.json"), "[]").unwrap();
    sentinel_worker::recovery::recover(temp.path(), worker).unwrap();
    pull_and_run();

    sentinel_worker::recovery::recover(temp.path(), worker).unwrap();
    assert_eq!(images(), 1, "what was pulled since stays");
}

/// Seen with Podman 5.7: removing a layer whose `link` file is empty removes the directory of all links. A container that
/// starts at that moment can fail to mount its image, so recovery has to be over before the worker takes a job.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn jobs_start_together_after_a_damaged_image_took_the_links_of_good_ones_with_it() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let store = store_of_its_own(temp.path());
    let podman::Store::Private { graph, run, .. } = &*store else {
        unreachable!("a private store")
    };
    let image = store.image(IMAGE).into_owned();
    let in_store = || {
        let mut cmd = podman::command();
        cmd.arg("--root").arg(graph).arg("--runroot").arg(run);
        cmd
    };
    let layers = || {
        Vec::from_iter(
            fs::read_dir(graph.join("overlay"))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter(|name| name.len() == 64),
        )
    };
    let good = layers();
    // The pull is on the disk since long ago, and what comes now is not.
    fs::remove_dir_all(graph.join("sentinel-unwritten")).unwrap();
    let holder = said(in_store().args(["create", &image, "true"]));
    said(in_store().args(["commit", "--quiet", &holder, "localhost/new"]));
    said(in_store().args(["rm", &holder]));
    for layer in layers().iter().filter(|layer| !good.contains(layer)) {
        fs::write(graph.join("overlay").join(layer).join("link"), "").unwrap();
    }
    fs::create_dir(graph.join("sentinel-unwritten")).unwrap();
    fs::write(
        graph.join("sentinel-unwritten/pull"),
        format!("the-boot-before\n{}", good.join(" ")),
    )
    .unwrap();

    sentinel_worker::recovery::recover(temp.path(), WorkerId::new()).unwrap();
    let mut failed = Vec::new();
    for round in 0..3 {
        if round > 0 {
            fs::remove_dir_all(graph.join("overlay/l")).unwrap();
        }
        let together = std::sync::Barrier::new(8);
        std::thread::scope(|threads| {
            let jobs = Vec::from_iter((0..8).map(|_| {
                threads.spawn(|| {
                    let attempt = AttemptId::new();
                    let ws = Workspace::create(temp.path(), attempt).unwrap();
                    let limits = Limits {
                        cpu_millis: 500,
                        memory_bytes: 64 << 20,
                        pids: 32,
                        disk_bytes: 0,
                        lifetime_secs: 0,
                    };
                    together.wait();
                    let job = Container::start(
                        temp.path(),
                        WorkerId::new(),
                        attempt,
                        IMAGE,
                        limits,
                        ws.path(),
                        &[],
                        &store,
                        podman::Network::None,
                    )
                    .map_err(|error| format!("{error:?}"))?;
                    let ended = job.exec(&sh("echo whole", 60), &[]).unwrap();
                    assert_eq!(ended.stdout, b"whole\n", "{:?}", ended.code);
                    job.destroy().unwrap();
                    Ok::<_, String>(())
                })
            }));
            failed.extend(jobs.into_iter().filter_map(|job| job.join().unwrap().err()));
        });
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// Seen with Podman 4.9.3 and 5.7: a call without the option unmounts what it does not know.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_container_that_lost_its_image_as_it_started_is_a_fault_of_the_machine_and_runs_no_step() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let store = store_of_its_own(temp.path());
    let podman::Store::Private { graph, run, .. } = &*store else {
        unreachable!("a private store")
    };
    let layers = || -> std::collections::BTreeSet<_> {
        fs::read_dir(graph.join("overlay"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            // Podman keeps directories of its own beside them.
            .filter(|name| name.len() == 64)
            .collect()
    };
    let before = layers();
    let done = std::sync::atomic::AtomicBool::new(false);
    let mut lost = 0;
    std::thread::scope(|threads| {
        threads.spawn(|| {
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                let mut plain = podman::command();
                plain.arg("--root").arg(graph).arg("--runroot").arg(run);
                let _ = plain.args(["--transient-store=false", "ps"]).output();
            }
        });
        let _done = std::mem::DropGuard::new((), |()| {
            done.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        for _ in 0..60 {
            let attempt = AttemptId::new();
            let ws = Workspace::create(temp.path(), attempt).unwrap();
            let started = Container::start(
                temp.path(),
                WorkerId::new(),
                attempt,
                IMAGE,
                Limits {
                    cpu_millis: 500,
                    memory_bytes: 64 << 20,
                    pids: 32,
                    disk_bytes: 0,
                    lifetime_secs: 0,
                },
                ws.path(),
                &[],
                &store,
                podman::Network::None,
            );
            match started {
                Ok(container) => {
                    let ended = container.exec(&sh("echo whole", 60), &[]).unwrap();
                    assert_eq!(ended.stdout, b"whole\n", "{:?}", ended.code);
                    container.destroy().unwrap();
                }
                Err(sentinel_worker::Error::Preparation(ref why))
                    if why.contains("without its image") =>
                {
                    lost += 1;
                }
                Err(error) => panic!("{error}"),
            }
            if lost == 3 {
                break;
            }
        }
    });
    assert!(lost > 0, "it never happened");
    assert_eq!(layers(), before, "left on the disk");
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn an_image_loaded_by_hand_is_noted_until_it_is_on_the_disk() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let store = store_of_its_own(temp.path());
    let podman::Store::Private { graph, .. } = &*store else {
        unreachable!("a private store")
    };
    let by_hand = |args: &[&str]| {
        let args = Vec::from_iter(args.iter().map(std::ffi::OsString::from));
        podman::run_by_hand(&store, &args).unwrap().success()
    };
    let image = store.image(IMAGE).into_owned();
    let saved = temp.path().join("image.tar");
    let saved = saved.to_str().unwrap();
    assert!(by_hand(&["save", "--quiet", "--output", saved, &image]));
    assert!(by_hand(&["rmi", "--all", "--force"]));
    // The note of the pull would be there as well.
    let notes = graph.join("sentinel-unwritten");
    fs::remove_dir_all(&notes).unwrap();

    let noted = format!("[ -n \"$(ls {})\" ]", notes.display());
    assert!(by_hand(&["unshare", "sh", "-c", &noted]), "noted meanwhile");
    assert!(by_hand(&["load", "--quiet", "--input", saved]));
    assert_eq!(podman::stored(&store, graph).unwrap().images.len(), 1);
    assert_eq!(fs::read_dir(&notes).unwrap().count(), 0);
    assert!(!by_hand(&["load", "--input", "/nothing/here"]));
    assert_eq!(fs::read_dir(&notes).unwrap().count(), 0);

    // A pull that ended minutes ago is still noted, by layers it knew. The second load finds everything there, as the jobs before it left it.
    for loaded in [true, false] {
        let note = notes.join("pull");
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
        if loaded {
            assert!(by_hand(&["rmi", "--all", "--force"]));
        }
        fs::write(&note, format!("{}\n", boot.trim())).unwrap();
        assert!(by_hand(&["load", "--quiet", "--input", saved]));
        let text = fs::read_to_string(&note).unwrap();
        let (_, known) = text.split_once('\n').unwrap();
        fs::write(&note, format!("the-boot-before\n{known}")).unwrap();
        sentinel_worker::recovery::recover(temp.path(), WorkerId::new()).unwrap();
        assert_eq!(
            podman::stored(&store, graph).unwrap().images.len(),
            1,
            "with a new layer: {loaded}"
        );
    }
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn what_containers_left_that_cannot_be_removed_is_said_and_stops_no_start() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let store = store_of_its_own(temp.path());
    let podman::Store::Private { graph, .. } = &*store else {
        unreachable!("a private store")
    };
    let recover = || {
        sentinel_worker::recovery::recover(temp.path(), WorkerId::new())
            .unwrap()
            .0
    };
    assert_eq!(recover().layers_kept, None);
    // Older than this boot, and the list that says whose it is cannot be read.
    let lost = graph.join("overlay-containers").join("a".repeat(64));
    fs::create_dir_all(&lost).unwrap();
    let list = graph.join("overlay-containers/volatile-containers.json");
    let _ = fs::remove_file(&list);
    fs::create_dir(&list).unwrap();
    fs::set_times(
        &lost,
        fs::FileTimes::new().set_modified(std::time::SystemTime::UNIX_EPOCH),
    )
    .unwrap();
    assert!(recover().layers_kept.is_some());
    assert!(lost.exists());
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn what_a_worker_from_before_left_in_the_database_on_the_disk_is_removed_and_the_owners_stays() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let store = store_of_its_own(temp.path());
    let podman::Store::Private { graph, run, .. } = &*store else {
        unreachable!("a private store")
    };
    let image = store.image(IMAGE).into_owned();
    let worker = WorkerId::new();
    let label = format!("{}={worker}", podman::LABEL_WORKER);
    let as_before = || {
        let mut cmd = std::process::Command::new("podman");
        cmd.arg("--root").arg(graph).arg("--runroot").arg(run);
        cmd
    };
    let ours = said(as_before().args([
        "run",
        "-d",
        "--network=none",
        "--label",
        &label,
        &image,
        "sleep",
        "300",
    ]));
    said(as_before().args(["pod", "create", "--network=none", "--label", &label]));
    let owners = said(as_before().args(["create", "--network=none", &image, "true"]));
    assert!(graph.join("db.sql").exists());

    let (recovered, _) = sentinel_worker::recovery::recover(temp.path(), worker).unwrap();
    assert_eq!(recovered.containers_removed, 2);
    assert_eq!(
        said(as_before().args(["ps", "-aq", "--no-trunc"])),
        owners,
        "not {ours}"
    );
    let start = said(as_before().args(["start", "--attach", &owners]));
    assert_eq!(start, "", "its layer is there");

    said(as_before().args(["rm", &owners]));
    sentinel_worker::recovery::recover(temp.path(), worker).unwrap();
    assert!(!graph.join("db.sql").exists());
    assert_eq!(podman::stored(&store, graph).unwrap().images.len(), 1);
}

#[test]
#[ignore = "needs rootless Podman and nft: SENTINEL_PODMAN_TESTS=1"]
fn a_container_reaches_only_the_private_networks_that_are_named() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let authfile = authfile(temp.path());
    podman::pull(
        IMAGE,
        &authfile,
        &podman::Store::Shared,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    let attempt = AttemptId::new();
    let ws = Workspace::create(temp.path(), attempt).unwrap();
    let container = Container::start(
        temp.path(),
        WorkerId::new(),
        attempt,
        IMAGE,
        Limits {
            cpu_millis: 500,
            memory_bytes: 64 << 20,
            pids: 32,
            disk_bytes: 0,
            lifetime_secs: 0,
        },
        ws.path(),
        &[],
        &podman::Store::Shared,
        podman::Network::Egress(Guard {
            private: [Net::private(neighbour::NAMED).unwrap()].into(),
            ..Default::default()
        }),
    )
    .unwrap();
    let _neighbour = Neighbour::of(temp.path(), IMAGE, neighbour::pid_of(container.name()));
    let reaches = |address: &str| {
        let script = format!("nc -w 3 {address} {} </dev/null", neighbour::PORT);
        container.exec(&sh(&script, 30), &[]).unwrap().code == Some(0)
    };
    assert!(reaches(neighbour::IN_NAMED));
    assert!(!reaches(neighbour::IN_OTHER));
    // Whoever may set the interface down may take the rules away. A user namespace of the job's own gives it no right to
    // the network it was started in.
    let script = "grep -q '^CapBnd:[[:space:]]*0*$' /proc/self/status && echo NONE; \
                  for as in '' 'unshare -Ur'; do $as ip link set beside down 2>/dev/null && echo TOOK; done; true";
    let exit = container.exec(&sh(script, 30), &[]).unwrap();
    assert_eq!(String::from_utf8_lossy(&exit.stdout), "NONE\n");
    assert!(!reaches(neighbour::IN_OTHER));
    container
        .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
        .unwrap();
}

#[test]
#[ignore = "needs rootless Podman and nft: SENTINEL_PODMAN_TESTS=1"]
fn a_granted_egress_container_has_a_route_out_but_reaches_nothing_of_the_host() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let authfile = authfile(temp.path());
    podman::pull(
        IMAGE,
        &authfile,
        &podman::Store::Shared,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    let host = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    host.set_nonblocking(true).unwrap();
    let port = host.local_addr().unwrap().port();
    let (worker, attempt) = (WorkerId::new(), AttemptId::new());
    let ws = Workspace::create(temp.path(), attempt).unwrap();
    let container = Container::start(
        temp.path(),
        worker,
        attempt,
        IMAGE,
        Limits {
            cpu_millis: 500,
            memory_bytes: 64 << 20,
            pids: 32,
            disk_bytes: 0,
            lifetime_secs: 0,
        },
        ws.path(),
        &[],
        &podman::Store::Shared,
        podman::Network::Egress(Guard::default()),
    )
    .unwrap();
    let addresses: Vec<String> = sentinel_worker::microvm::net::host_addresses()
        .unwrap()
        .iter()
        .map(ToString::to_string)
        .collect();
    let addresses = addresses.join(" ");
    let script = format!(
        "ls /sys/class/net | grep -vx lo | head -1; ip route | grep -q '^default' && echo ROUTE; \
         gw=$(ip route | awk '/^default/ {{print $3}}'); \
         for a in {addresses} $gw; do nc -w 2 $a {port} </dev/null && echo REACHED $a || echo REFUSED; done"
    );
    let exit = container.exec(&sh(&script, 30), &[]).unwrap();
    let text = String::from_utf8_lossy(&exit.stdout).to_string();
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines.first().is_some_and(|l| !l.is_empty()),
        "no interface besides lo: {text}"
    );
    assert_eq!(lines.get(1), Some(&"ROUTE"), "{text}");
    assert!(!text.contains("REACHED"), "{text}");
    assert!(
        host.accept().is_err(),
        "a listener of the host took a connection"
    );
    container
        .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
        .unwrap();
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_mounted_cache_is_seen_where_declared_and_never_under_the_workspace() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let authfile = authfile(temp.path());
    podman::pull(
        IMAGE,
        &authfile,
        &podman::Store::Shared,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    let (worker, attempt) = (WorkerId::new(), AttemptId::new());
    let ws = Workspace::create(temp.path(), attempt).unwrap();
    let cache = ws
        .path()
        .join(sentinel_cache::attach::PRIVATE_DIR)
        .join("gomod")
        .join("0");
    fs::create_dir_all(&cache).unwrap();
    fs::write(cache.join("restored.go"), "package cached\n").unwrap();
    let container = Container::start(
        temp.path(),
        worker,
        attempt,
        IMAGE,
        Limits {
            cpu_millis: 500,
            memory_bytes: 64 << 20,
            pids: 32,
            disk_bytes: 0,
            lifetime_secs: 0,
        },
        ws.path(),
        &[podman::Mount {
            host: cache.clone(),
            container: "/cache/gomod".into(),
            read_only: false,
            overlay: None,
        }],
        &podman::Store::Shared,
        podman::Network::None,
    )
    .unwrap();
    let script = "cat /cache/gomod/restored.go; echo built > /cache/gomod/new.go && echo WROTE; \
                  find /workspace -name '*.go' | wc -l; \
                  touch /workspace/.sentinel-cache/x 2>/dev/null && echo PLANTED || echo SEALED";
    let exit = container.exec(&sh(script, 30), &[]).unwrap();
    let text = String::from_utf8_lossy(&exit.stdout).to_string();
    assert_eq!(
        text.lines().collect::<Vec<_>>(),
        ["package cached", "WROTE", "0", "SEALED"],
        "{text}"
    );
    assert_eq!(fs::read_to_string(cache.join("new.go")).unwrap(), "built\n");
    container
        .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
        .unwrap();
}

fn started_sandbox(
    temp: &std::path::Path,
    disk_bytes: u64,
) -> (sentinel_worker::sandbox::Sandbox, Workspace) {
    let authfile = authfile(temp);
    podman::pull(
        IMAGE,
        &authfile,
        &podman::Store::Shared,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    let attempt = AttemptId::new();
    let ws = Workspace::create(temp, attempt).unwrap();
    let container = Container::start(
        temp,
        WorkerId::new(),
        attempt,
        IMAGE,
        Limits {
            cpu_millis: 500,
            memory_bytes: 512 << 20,
            pids: 32,
            disk_bytes,
            lifetime_secs: 0,
        },
        ws.path(),
        &[],
        &podman::Store::Shared,
        podman::Network::None,
    )
    .unwrap();
    (
        sentinel_worker::sandbox::Sandbox::Container(Box::new(container)),
        ws,
    )
}

fn start_with_tmp(
    root: &std::path::Path,
    ws: &Workspace,
    memory_bytes: u64,
    disk_bytes: u64,
) -> (Container, WorkerId) {
    let authfile = authfile(root);
    podman::pull(
        IMAGE,
        &authfile,
        &podman::Store::Shared,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    let worker = WorkerId::new();
    let tmp = podman::Mount {
        host: ws.create_tmp().unwrap(),
        container: podman::TMP_MOUNT.into(),
        read_only: false,
        overlay: None,
    };
    let container = Container::start(
        root,
        worker,
        ws.attempt(),
        IMAGE,
        Limits {
            cpu_millis: 500,
            memory_bytes,
            pids: 32,
            disk_bytes,
            lifetime_secs: 0,
        },
        ws.path(),
        &[tmp],
        &podman::Store::Shared,
        podman::Network::None,
    )
    .unwrap();
    (container, worker)
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_workspace_that_passes_its_declared_disk_stops_the_container() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let limit: u64 = 64 << 20;
    let (sandbox, ws) = started_sandbox(temp.path(), limit);
    let guard = sandbox
        .guard_storage(ws.path(), limit)
        .expect("a container's workspace is guarded");
    // Many files, not one: `--ulimit fsize` only stops a single file past the limit. The step then waits instead of
    // writing on, so the guard has to end it however fast the disk is.
    let started = std::time::Instant::now();
    let exit = sandbox.exec(
        &sh(
            "i=0; while [ $i -lt 4 ]; do dd if=/dev/zero of=/workspace/part$i bs=1M count=32 conv=fsync 2>/dev/null; \
             i=$((i+1)); done; sleep 100; echo LEFT_ALONE",
            120,
        ),
        &[],
    );
    let took = started.elapsed();
    let used = guard
        .exceeded()
        .expect("the workspace passed its limit and the guard noticed");
    assert!(used > limit, "{used}");
    // The step was cut short: it did not reach its last line, and not by timing out.
    // (An `Err` is the container removed under the exec, which is the same stop.)
    if let Ok(exit) = exit {
        assert!(!String::from_utf8_lossy(&exit.stdout).contains("LEFT_ALONE"));
        assert!(!exit.timed_out);
    }
    assert!(took < Duration::from_secs(100), "{took:?}");
    drop(guard);
    // The guard already removed the container, so there is nothing left for the teardown to stop.
    let _ = sandbox.destroy();
}

/// Runs `script` against a disk of `limit` bytes and says what the guard measured when it stopped the job, if it did.
fn stopped_at(limit: u64, script: &str) -> Option<u64> {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let (sandbox, ws) = started_sandbox(temp.path(), limit);
    let guard = sandbox.guard_storage(ws.path(), limit).unwrap();
    if let Ok(exit) = sandbox.exec(&sh(script, 60), &[]) {
        eprintln!(
            "{:?} {} {}",
            exit.code,
            String::from_utf8_lossy(&exit.stdout),
            exit.stderr_excerpt()
        );
    }
    let used = guard.exceeded();
    drop(guard);
    let _ = sandbox.destroy();
    ws.destroy().unwrap();
    used
}

/// What tools do first in a job: npm makes `/root/.npm`, Maven and Gradle go to the home that `/etc/passwd` names.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_job_may_change_its_system_and_the_next_one_finds_the_images() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let (first, _ws) = started_sandbox(temp.path(), 0);
    let layer = |sandbox: &sentinel_worker::sandbox::Sandbox| match sandbox {
        sentinel_worker::sandbox::Sandbox::Container(container) => {
            container.layer().unwrap().to_owned()
        }
        _ => unreachable!("started as a container"),
    };
    let gone = layer(&first);
    let exit = first
        .exec(
            &sh(
                "mkdir -p ~/.npm /usr/local/lib/new && echo mine > ~/.npm/a && echo mine >> /etc/passwd && rm /etc/group \
                 && cat ~/.npm/a && echo $HOME",
                60,
            ),
            &[],
        )
        .unwrap();
    assert_eq!(exit.code, Some(0), "{}", exit.stderr_excerpt());
    assert_eq!(String::from_utf8_lossy(&exit.stdout), "mine\n/root\n");
    assert!(gone.join("root/.npm/a").is_file());
    let (second, _ws) = started_sandbox(temp.path(), 0);
    let exit = second
        .exec(
            &sh(
                "test ! -e ~/.npm && test ! -e /usr/local/lib/new && test -s /etc/group && ! grep mine /etc/passwd",
                60,
            ),
            &[],
        )
        .unwrap();
    assert_eq!(exit.code, Some(0), "{}", exit.stderr_excerpt());
    for sandbox in [first, second] {
        let layer = layer(&sandbox);
        sandbox.destroy().unwrap();
        assert!(!layer.exists());
    }
}

/// Podman's runtime directory is in memory that all jobs share, and nothing measures what a job writes there.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_job_can_write_to_nothing_that_podman_keeps_in_its_runtime_directory() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let (sandbox, _ws) = started_sandbox(temp.path(), 0);
    let exit = sandbox
        .exec(
            &sh(
                "awk '$4 ~ /overlay-containers/ && $6 ~ /^rw/ {print $5}' /proc/self/mountinfo; ls /run/secrets; \
                 hostname; cat /etc/hostname; test -e /run/.containerenv && echo x > /run/secrets/mine && echo a container",
                60,
            ),
            &[],
        )
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&exit.stdout),
        "sentinel\nsentinel\na container\n",
        "{}",
        exit.stderr_excerpt()
    );
    sandbox.destroy().unwrap();
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn what_a_job_changes_in_its_system_counts_against_the_declared_disk() {
    let limit = 64 << 20;
    let used = stopped_at(
        limit,
        "i=0; while [ $i -lt 4 ]; do dd if=/dev/zero of=/root/part$i bs=1M count=32 conv=fsync 2>/dev/null; \
         i=$((i+1)); done; sleep 50",
    );
    assert!(used.is_some_and(|used| used > limit), "{used:?}");
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn empty_files_count_against_the_declared_disk() {
    let limit = 16 << 20;
    let used = stopped_at(
        limit,
        "i=0; while [ $i -lt 6000 ]; do : >/workspace/f$i; i=$((i+1)); done; echo MADE; sleep 20",
    );
    assert!(used.is_some_and(|used| used > limit), "{used:?}");
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn bytes_behind_many_closed_directories_count_against_the_declared_disk() {
    let limit = 200 << 20;
    // Closed before a byte is written, so no sample sees them on the way.
    let used = stopped_at(
        limit,
        "i=0; while [ $i -lt 4000 ]; do mkdir /workspace/d$i; i=$((i+1)); done
         exec 3>/workspace/d1/x 4>/workspace/d700/x 5>/workspace/d1400/x 6>/workspace/d2100/x \\
              7>/workspace/d2800/x 8>/workspace/d3500/x 9>/workspace/d3999/x
         find /workspace -mindepth 1 -type d -exec chmod 000 {} + 2>/dev/null || true
         for fd in 3 4 5 6 7 8 9; do dd if=/dev/zero bs=1M count=32 >&$fd 2>/dev/null; done
         echo MADE; sleep 25",
    );
    assert!(used.is_some_and(|used| used > limit), "{used:?}");
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_workspace_under_its_declared_disk_is_left_alone() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let limit: u64 = 256 << 20;
    let (sandbox, ws) = started_sandbox(temp.path(), limit);
    let guard = sandbox.guard_storage(ws.path(), limit).unwrap();
    let exit = sandbox
        .exec(
            &sh(
                "dd if=/dev/zero of=/workspace/data bs=1M count=16 2>/dev/null; sleep 2; echo DONE",
                60,
            ),
            &[],
        )
        .unwrap();
    assert_eq!(exit.code, Some(0));
    assert!(String::from_utf8_lossy(&exit.stdout).contains("DONE"));
    assert_eq!(guard.exceeded(), None);
    drop(guard);
    let sentinel_worker::sandbox::Sandbox::Container(container) = sandbox else {
        unreachable!("started as a container");
    };
    container
        .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
        .unwrap();
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_job_tmp_outgrows_the_old_one_gib_tmpfs_on_the_workspace_disk() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let ws = Workspace::create(temp.path(), AttemptId::new()).unwrap();
    // 256 MiB of memory and a 3 GiB disk budget: a file of 1.1 GiB in /tmp, 300 MiB of it written, can only succeed if
    // /tmp is disk: a tmpfs of 1 GiB has no room for the first, and the memory none for the second. The write is direct
    // so host write-back speed does not turn page-cache pressure into an architecture-dependent memory-limit race.
    let (container, worker) = start_with_tmp(temp.path(), &ws, 256 << 20, 3 << 30);
    let big = 1100u64 << 20;
    let exit = container
        .exec(
            &sh(
                "fallocate -l 1153433600 /tmp/big && \
                 dd if=/dev/zero of=/tmp/big bs=1M count=300 oflag=direct conv=notrunc 2>/dev/null; \
                 ls -l /tmp/big; ls -ld /tmp; mount | grep ' on /tmp ' || true",
                300,
            ),
            &[],
        )
        .unwrap();
    let text = String::from_utf8_lossy(&exit.stdout).to_string();
    assert_eq!(exit.code, Some(0), "{text} {}", exit.stderr_excerpt());
    assert!(text.contains(&big.to_string()), "{text}");
    assert!(
        text.contains("drwxrwxrwt"),
        "sticky and world-writable: {text}"
    );
    assert_eq!(container.oom_kills().unwrap(), 0);
    // The bytes are on the host in the directory the workspace owns, not in memory.
    assert_eq!(fs::metadata(ws.tmp_path().join("big")).unwrap().len(), big);
    container
        .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
        .unwrap();
    assert!(podman::owned(worker).unwrap().is_empty());
    let tmp = ws.tmp_path();
    ws.destroy().unwrap();
    assert!(!tmp.exists(), "the job /tmp goes with its workspace");
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_file_in_tmp_is_bound_by_the_jobs_disk_budget() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let ws = Workspace::create(temp.path(), AttemptId::new()).unwrap();
    let (container, worker) = start_with_tmp(temp.path(), &ws, 256 << 20, 64 << 20);
    let exit = container
        .exec(&sh("dd if=/dev/zero of=/tmp/big bs=1M count=100", 60), &[])
        .unwrap();
    assert_ne!(exit.code, Some(0), "a 100 MiB file passed a 64 MiB cap");
    assert!(
        fs::metadata(ws.tmp_path().join("big")).map_or(0, |m| m.len()) <= 64 << 20,
        "the per-file cap stopped the write"
    );
    container
        .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
        .unwrap();
    assert!(podman::owned(worker).unwrap().is_empty());
    ws.destroy().unwrap();
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_job_tmp_counts_against_the_declared_disk_and_the_guard_stops_the_container() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let ws = Workspace::create(temp.path(), AttemptId::new()).unwrap();
    let limit: u64 = 64 << 20;
    let (container, worker) = start_with_tmp(temp.path(), &ws, 512 << 20, limit);
    let sandbox = sentinel_worker::sandbox::Sandbox::Container(Box::new(container));
    let guard = sandbox
        .guard_storage(ws.path(), limit)
        .expect("a container's workspace and /tmp are guarded");
    // Many files in /tmp, none in the workspace: only a guard that walks /tmp can end this.
    let exit = sandbox.exec(
        &sh(
            "i=0; while [ $i -lt 4 ]; do dd if=/dev/zero of=/tmp/part$i bs=1M count=32 conv=fsync 2>/dev/null; \
             i=$((i+1)); done; sleep 100; echo LEFT_ALONE",
            120,
        ),
        &[],
    );
    let used = guard
        .exceeded()
        .expect("/tmp passed the declared disk and the guard noticed");
    assert!(used > limit, "{used}");
    if let Ok(exit) = exit {
        assert!(!String::from_utf8_lossy(&exit.stdout).contains("LEFT_ALONE"));
        assert!(!exit.timed_out);
    }
    drop(guard);
    let _ = sandbox.destroy();
    assert!(podman::owned(worker).unwrap().is_empty());
    ws.destroy().unwrap();
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_tree_another_in_namespace_user_owns_is_counted_by_the_guard_and_removed_with_the_workspace() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    let ws = Workspace::create(temp.path(), AttemptId::new()).unwrap();
    // What a job running as another in-namespace user leaves: owned by a subordinate id on the host, sealed so
    // the worker account can neither enter, chmod nor unlink it.
    let made = sentinel_worker::podman::command()
        .args(["unshare", "sh", "-e", "-c"])
        .arg(
            "mkdir -p \"$1/foreign/inner\"; \
             dd if=/dev/zero of=\"$1/foreign/inner/data\" bs=1M count=32 2>/dev/null; \
             chown -R 1000:1000 \"$1/foreign\"; chmod 0700 \"$1/foreign\" \"$1/foreign/inner\"",
        )
        .arg("sh")
        .arg(ws.path())
        .output()
        .unwrap();
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    assert!(
        fs::read_dir(ws.path().join("foreign")).is_err(),
        "the worker must not be able to read it"
    );

    let limit: u64 = 16 << 20;
    let stops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&stops);
    let guard =
        sentinel_worker::quota::Guard::start(vec![ws.path().to_path_buf()], limit, move || {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            true
        });
    let started = std::time::Instant::now();
    while guard.exceeded().is_none() && started.elapsed() < Duration::from_secs(120) {
        std::thread::sleep(Duration::from_millis(100));
    }
    let used = guard
        .exceeded()
        .expect("the 32 MiB behind the foreign directory passed the 16 MiB budget");
    assert!(used >= 32 << 20, "{used}");
    // On a loaded host an earlier sample may have run out of its three seconds before `podman unshare` answered; the
    // guard says so and samples again. Any other gap would be a tree it cannot count.
    assert!(
        !guard.unreadable() || guard.timed_out(),
        "the namespace count saw all of it"
    );
    drop(guard);
    assert_eq!(stops.load(std::sync::atomic::Ordering::SeqCst), 1);

    ws.destroy().unwrap();
    assert_eq!(
        fs::read_dir(temp.path().join("workspaces"))
            .unwrap()
            .count(),
        0
    );
}

/// Whether `needle` is in a file below one of `dirs`, read with the rights of the user namespace: what a job or
/// Podman wrote there can belong to an account the test is not.
fn found_below(needle: &str, dirs: &[&std::path::Path]) -> String {
    let output = sentinel_worker::podman::command()
        .args(["unshare", "grep", "-rlaF", "-e", needle, "--"])
        .args(dirs.iter().filter(|dir| dir.exists()))
        .output()
        .unwrap();
    // Podman's journal files come and go while the search runs; anything else it could not read is no answer.
    let unread = String::from_utf8_lossy(&output.stderr);
    assert!(
        unread
            .lines()
            .all(|line| line.ends_with("No such file or directory")),
        "{unread}"
    );
    String::from_utf8_lossy_owned(output.stdout)
}

fn process_arguments_with(needle: &str) -> Vec<String> {
    fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|entry| fs::read(entry.path().join("cmdline")).ok())
        .map(String::from_utf8_lossy_owned)
        .filter(|line| line.contains(needle))
        .collect()
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn what_a_step_runs_is_in_no_process_argument_and_nothing_podman_keeps() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    // A store of its own, so that every byte Podman writes for this container lies below `temp`.
    let store = podman::Store::private(temp.path(), &StorageKey::from_bytes([7; 32])).unwrap();
    let podman::Store::Private { graph, run, .. } = &store else {
        panic!("a private store");
    };
    podman::pull(
        IMAGE,
        &authfile(temp.path()),
        &store,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    let (worker, attempt) = (WorkerId::new(), AttemptId::new());
    let ws = Workspace::create(temp.path(), attempt).unwrap();
    let mark = format!("marked{}", attempt.to_string().replace(['_', '-'], ""));
    let workdir = format!("dir-{mark}");
    fs::create_dir(ws.path().join(&workdir)).unwrap();
    let container = Container::start(
        temp.path(),
        worker,
        attempt,
        IMAGE,
        Limits {
            cpu_millis: 1000,
            memory_bytes: 64 << 20,
            pids: 32,
            disk_bytes: 0,
            lifetime_secs: 0,
        },
        ws.path(),
        &[],
        &store,
        podman::Network::None,
    )
    .unwrap();
    // Below a store of its own nothing else would find it when an assertion fails.
    let _on_failure = std::mem::DropGuard::new(container.name().to_owned(), |name| {
        let _ = podman::remove_named(&name, &store);
    });
    let mut step = sh(
        &format!(
            ": {mark}; touch /workspace/running; while [ ! -e /workspace/go ]; do sleep 0.05; done; \
             pwd; printf '%s' \"$VALUE\""
        ),
        60,
    );
    let value = format!("{mark} it's \"$HOME\" `id`\\\n\tsecond line");
    step.env = vec![
        ("VALUE".into(), value.clone()),
        // The shell's own in bash, an ordinary variable elsewhere.
        ("UID".into(), "7".into()),
    ];
    step.workdir = Some(workdir.clone());
    let runtime = sentinel_worker::step_files::root(temp.path()).join(attempt.to_string());
    let exit = std::thread::scope(|scope| {
        let running = scope.spawn(|| container.exec(&step, &[("EXTRA".into(), mark.clone())]));
        let until = std::time::Instant::now() + Duration::from_secs(30);
        while !ws.path().join("running").exists() {
            assert!(std::time::Instant::now() < until, "the step never started");
            std::thread::sleep(Duration::from_millis(20));
        }
        let seen = (
            process_arguments_with(&mark),
            found_below(&mark, &[graph, run]),
        );
        // The search finds what is there: the step's script, for as long as it runs.
        let staged = found_below(&mark, &[&runtime]);
        fs::write(ws.path().join("go"), "").unwrap();
        let exit = running.join().unwrap().unwrap();
        assert_eq!(seen, (Vec::new(), String::new()));
        assert_eq!(staged.lines().count(), 1, "{staged}");
        exit
    });
    assert_eq!(exit.code, Some(0), "{}", exit.stderr_excerpt());
    assert_eq!(
        String::from_utf8_lossy(&exit.stdout),
        format!("/workspace/{workdir}\n{value}")
    );
    assert_eq!(
        found_below(&mark, &[&runtime, graph, run]),
        "",
        "after the step"
    );
    container
        .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
        .unwrap();
    ws.destroy().unwrap();
    assert!(!runtime.exists());
    assert_eq!(found_below(&mark, &[temp.path()]), "", "after the job");
    let address = IMAGE.split_once('@').unwrap().0;
    assert_eq!(found_below(address, &[temp.path()]), "", "of its image");
    let events = std::process::Command::new("podman")
        .args(["--transient-store", "events", "--stream=false"])
        .args(["--since", "10m"])
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&events.stdout).contains(&attempt.to_string()));
    // Its layers belong to the user namespace, which the temporary directory's own removal is not in.
    let _ = sentinel_worker::podman::command()
        .args(["unshare", "rm", "-rf", "--"])
        .args([graph, run])
        .status();
}

fn started(temp: &std::path::Path, image: &str) -> (Container, Workspace) {
    let attempt = AttemptId::new();
    let ws = Workspace::create(temp, attempt).unwrap();
    let container = Container::start(
        temp,
        WorkerId::new(),
        attempt,
        image,
        Limits {
            cpu_millis: 1000,
            memory_bytes: 64 << 20,
            pids: 64,
            disk_bytes: 0,
            lifetime_secs: 0,
        },
        ws.path(),
        &[],
        &podman::Store::Shared,
        podman::Network::None,
    )
    .unwrap();
    (container, ws)
}

fn pulled(temp: &std::path::Path) {
    podman::pull(
        IMAGE,
        &authfile(temp),
        &podman::Store::Shared,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
}

/// Everything of a job runs as the agent's own user, the processes a step leaves included.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_job_cannot_reach_the_agent_or_answer_for_a_later_step() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    pulled(temp.path());
    let (container, ws) = started(temp.path(), IMAGE);
    let _on_failure = RemoveOnFailure(container.name().to_owned());
    let exit = container
        .exec(
            &sh(
                "ls /proc/self/fd | tr '\\n' ' '; echo; \
                 for f in fd/3 mem environ; do head -c 1 /proc/1/$f >/dev/null 2>&1 && echo READ $f; done; \
                 readlink /proc/1/fd/3 || true; \
                 kill -9 1; kill -STOP 1; kill -SEGV 1; \
                 (while :; do for p in /proc/[0-9]*/fd/*; do echo forged > $p; done; sleep 0.01; done) >/dev/null 2>&1 & \
                 echo done",
                60,
            ),
            &[],
        )
        .unwrap();
    // `ls` has the directory open as the next free one.
    assert_eq!(
        String::from_utf8_lossy(&exit.stdout),
        "0 1 2 3 \ndone\n",
        "{}",
        exit.stderr_excerpt()
    );
    for code in [0, 7, 0, 9] {
        let exit = container
            .exec(&sh(&format!("sleep 0.1; exit {code}"), 30), &[])
            .unwrap();
        assert_eq!((exit.code, exit.signal), (Some(code), None));
    }
    container
        .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
        .unwrap();
    ws.destroy().unwrap();
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_step_is_over_when_its_program_is_and_what_it_left_goes_on() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    pulled(temp.path());
    let (container, ws) = started(temp.path(), IMAGE);
    let _on_failure = RemoveOnFailure(container.name().to_owned());
    let begun = std::time::Instant::now();
    let exit = container
        .exec(
            &sh(
                "(i=0; while :; do echo late; i=$((i+1)); echo $i > /tmp/alive; sleep 0.1; done) & echo first",
                60,
            ),
            &[],
        )
        .unwrap();
    assert_eq!(exit.code, Some(0));
    assert!(begun.elapsed() < Duration::from_secs(30), "waited for it");
    let exit = container
        .exec(
            &sh("a=$(cat /tmp/alive); sleep 1; b=$(cat /tmp/alive); [ \"$b\" -gt \"$a\" ] && echo own", 60),
            &[],
        )
        .unwrap();
    assert_eq!(
        exit.stdout, b"own\n",
        "alive, and not in a later step's log"
    );

    // All of what a step wrote is delivered, however slowly it is taken.
    let taken = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = std::sync::Arc::clone(&taken);
    container
        .exec_streaming(
            &sh("head -c 1000000 /dev/zero", 60),
            &[],
            &Default::default(),
            Some(std::sync::Arc::new(move |_, bytes: &[u8]| {
                std::thread::sleep(Duration::from_millis(100));
                count.fetch_add(bytes.len(), std::sync::atomic::Ordering::Relaxed);
            })),
        )
        .unwrap();
    assert_eq!(taken.load(std::sync::atomic::Ordering::Relaxed), 1_000_000);
    container
        .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
        .unwrap();
    ws.destroy().unwrap();
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_container_that_ends_under_a_step_is_a_failure_of_the_sandbox() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    pulled(temp.path());
    let (container, ws) = started(temp.path(), IMAGE);
    let name = container.name().to_owned();
    std::thread::scope(|scope| {
        let step = scope.spawn(|| container.exec(&sh("touch up; sleep 300", 300), &[]));
        let until = std::time::Instant::now() + Duration::from_secs(30);
        while !ws.path().join("up").exists() {
            assert!(std::time::Instant::now() < until, "the step never started");
            std::thread::sleep(Duration::from_millis(10));
        }
        podman::remove_named_within(
            &name,
            &podman::Store::Shared,
            podman::PATIENT_REMOVE_TIMEOUT,
        )
        .unwrap();
        let error = step.join().unwrap().unwrap_err();
        assert!(
            error.to_string().contains("ended under the step"),
            "{error}"
        );
    });
    assert!(container.exec(&sh("true", 5), &[]).is_err());
    container
        .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
        .unwrap();
    ws.destroy().unwrap();
}

/// The agent and the steps are the image's user, who is not the owner of the pipes.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn gnu_tar_unpacks_an_archive_of_another_user_unless_the_job_wants_its_owners() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    podman::pull(
        DEBIAN,
        &authfile(temp.path()),
        &podman::Store::Shared,
        Duration::from_secs(600),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    let (container, ws) = started(temp.path(), DEBIAN);
    let _on_failure = RemoveOnFailure(container.name().to_owned());
    let mut step = sh(
        "echo text > file; tar --owner=1001 --group=1001 -cf a.tar file; rm file; tar -xf a.tar; cat file",
        30,
    );
    let exit = container.exec(&step, &[]).unwrap();
    assert_eq!(
        (exit.code, exit.stdout.as_slice()),
        (Some(0), &b"text\n"[..]),
        "{}",
        exit.stderr_excerpt()
    );
    step.env = vec![("TAR_OPTIONS".into(), "--same-owner".into())];
    let exit = container.exec(&step, &[]).unwrap();
    assert_eq!(exit.code, Some(2));
    let said = String::from_utf8_lossy(&exit.stderr);
    assert!(said.contains("Cannot change ownership"), "{said}");
    container
        .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
        .unwrap();
    ws.destroy().unwrap();
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_step_of_an_image_with_a_user_runs_as_that_user_and_can_open_its_output_by_name() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    pulled(temp.path());
    let tag = format!("localhost/sentinel-user-{}", std::process::id());
    let podman = |args: &[&str]| {
        let out = podman::command().args(args).output().unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let base = podman(&["create", IMAGE, "true"]);
    podman(&[
        "commit",
        "-q",
        "--change",
        "USER 65534:65534",
        "--change",
        "ENV FROM_IMAGE=yes",
        &base,
        &tag,
    ]);
    podman(&["rm", &base]);
    let _image = std::mem::DropGuard::new(tag.clone(), |tag| {
        let _ = sentinel_worker::podman::command()
            .args(["rmi", "-f", &tag])
            .output();
    });
    let (container, ws) = started(temp.path(), &tag);
    let _on_failure = RemoveOnFailure(container.name().to_owned());
    let exit = container
        .exec(
            &sh("id -u; echo $FROM_IMAGE; echo out > /dev/stdout; echo err > /dev/stderr; ls /proc/1/fd", 30),
            &[],
        )
        .unwrap();
    assert_eq!(
        exit.stdout,
        b"65534\nyes\nout\n",
        "{}",
        exit.stderr_excerpt()
    );
    let errors = String::from_utf8_lossy(&exit.stderr);
    assert!(errors.starts_with("err\n"), "{errors}");
    container
        .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
        .unwrap();
    ws.destroy().unwrap();
}

/// What the kernel lets any process of the same user do to another without tracing it.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_job_that_meddles_with_the_agent_never_turns_a_failing_step_into_a_passed_one() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    pulled(temp.path());
    for script in [
        "kill -TERM 1; sleep 1",
        "kill -INT 1; sleep 1",
        "(while :; do for p in /proc/[0-9]*; do n=${p#/proc/}; [ $n = 1 ] || [ $n = $$ ] || kill -STOP $n; done; done) >/dev/null 2>&1 &",
        "(while :; do for p in /proc/[0-9]*; do n=${p#/proc/}; [ $n = 1 ] || [ $n = $$ ] || kill -9 $n; done; done) >/dev/null 2>&1 &",
        "(while :; do for i in 1 2 3 4 5 6 7 8 9; do (exit 0) & done; wait; done) >/dev/null 2>&1 &",
        "(while :; do cat /proc/[0-9]*/fd/1 /proc/[0-9]*/fd/2 >/dev/null 2>&1; done) &",
        "for i in $(seq 1 70); do sleep 100 & done; true",
    ] {
        let (container, ws) = started(temp.path(), IMAGE);
        let _on_failure = RemoveOnFailure(container.name().to_owned());
        let _ = container.exec(&sh(script, 20), &[]);
        for _ in 0..5 {
            let begun = std::time::Instant::now();
            let exit = container.exec(&sh("sleep 0.05; exit 7", 10), &[]);
            assert!(begun.elapsed() < Duration::from_secs(40), "{script}");
            if let Ok(exit) = exit {
                assert_ne!(exit.code, Some(0), "{script}");
            }
        }
        container
            .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
            .unwrap();
        ws.destroy().unwrap();
    }
}
