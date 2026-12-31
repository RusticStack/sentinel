#![cfg(target_os = "linux")]
//! The microVM executor end to end: a Firecracker guest per attempt on a KVM host.
//! Runs only with SENTINEL_MICROVM_TESTS=1 and the setup in SENTINEL_FIRECRACKER, SENTINEL_GUEST_KERNEL and
//! SENTINEL_AGENT, as an account that can use /dev/kvm and rootless Podman.

#[path = "support/monitor.rs"]
mod monitor;
#[path = "support/neighbour.rs"]
mod neighbour;

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::{Duration, Instant, SystemTime},
};

use sentinel_core::{AttemptId, WorkerId};
use sentinel_pipeline::run::StepCommand;
use sentinel_worker::{
    microvm::{self, Setup, Vm},
    podman::{self, Limits, Mount, Network, Store, Terminated},
    sandbox::{Caches, NotCopied},
};

use neighbour::Neighbour;

const IMAGE: &str = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";

fn require_kvm_host() {
    assert!(
        std::env::var_os("SENTINEL_MICROVM_TESTS").is_some(),
        "set SENTINEL_MICROVM_TESTS=1 on a KVM host, as an account with rootless Podman and nft"
    );
}

fn setup() -> Setup {
    require_kvm_host();
    let path = |name: &str| {
        PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is required")))
    };
    let (kernel, agent) = (path("SENTINEL_GUEST_KERNEL"), path("SENTINEL_AGENT"));
    let setup = Setup {
        monitor: monitor::monitor(),
        kernel,
        agent,
        guest_agent: None,
        snapshots: true,
        warm_up: None,
    };
    setup.check().unwrap();
    setup
}

/// The names of a snapshot's files: the state and the memory.
fn saved(setup: &Setup) -> (&'static str, &'static str) {
    match setup.monitor {
        microvm::Monitor::Firecracker(_) => ("state", "mem"),
        microvm::Monitor::CloudHypervisor(_) => ("state.json", "memory-ranges"),
    }
}

fn pull() {
    // The image is pinned by digest, so a copy in the store is the image: the registry is asked only once.
    let present = sentinel_worker::podman::command()
        .args(["image", "exists", IMAGE])
        .status()
        .is_ok_and(|status| status.success());
    if present {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let authfile = sentinel_worker::images::prepare_anonymous_authfile(temp.path()).unwrap();
    podman::pull(
        IMAGE,
        &authfile,
        &Store::Shared,
        Duration::from_secs(600),
        &AtomicBool::new(false),
    )
    .unwrap();
}

fn sh(script: &str, timeout_secs: u64) -> StepCommand {
    StepCommand {
        script: None,
        argv: vec!["/bin/sh".into(), "-e".into(), "-c".into(), script.into()],
        env: vec![("STEP".into(), "step-env".into())],
        values: Vec::new(),
        secrets: Vec::new(),
        secret_files: Vec::new(),
        workdir: None,
        timeout_secs,
    }
}

fn limits() -> Limits {
    Limits {
        cpu_millis: 1000,
        memory_bytes: 512 << 20,
        pids: 1024,
        disk_bytes: 1 << 30,
        lifetime_secs: 600,
    }
}

fn start(
    root: &std::path::Path,
    setup: &Setup,
    workspace: &std::path::Path,
    mounts: &[Mount],
) -> (AttemptId, Vm) {
    start_with(root, setup, workspace, mounts, limits())
}

fn start_with(
    root: &std::path::Path,
    setup: &Setup,
    workspace: &std::path::Path,
    mounts: &[Mount],
    limits: Limits,
) -> (AttemptId, Vm) {
    let attempt = AttemptId::new();
    let vm = Vm::start(
        root,
        setup,
        WorkerId::new(),
        attempt,
        IMAGE,
        limits,
        workspace,
        mounts,
        &Store::Shared,
        Network::None,
    )
    .unwrap();
    microvm::settle_templates(root);
    (attempt, vm)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

/// What the files of the VMs under `root` occupy, without their scratch disks: those have a size of their own.
fn occupied(root: &std::path::Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let mut bytes = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                stack.push(entry.path());
            } else if entry.file_name() != "scratch.ext4" {
                bytes += meta.blocks() * 512;
            }
        }
    }
    bytes
}

/// What a container refuses, and what the hint of a failed installation promises.
#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_guest_may_change_its_system_and_the_owner_of_a_file() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (_, vm) = start(root.path(), &setup, workspace.path(), &[]);
    let script = "mkdir -p /usr/local/bin; echo installed > /usr/local/bin/x; chown 1001 /usr/local/bin/x; \
                  cat /usr/local/bin/x; stat -c %u /usr/local/bin/x";
    let exit = vm.exec(&sh(script, 60), &[]).unwrap();
    let said = text(&exit.stderr);
    assert_eq!(text(&exit.stdout), "installed\n1001", "{said}");
    vm.destroy().unwrap();
}

/// What `find -xdev`, `du -x` and tools that link instead of copy go by.
#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn files_and_directories_of_a_guest_are_on_one_device() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (_, vm) = start(root.path(), &setup, workspace.path(), &[]);
    let script = "mkdir q; echo x > q/f; echo x >> /etc/group; \
                  stat -c '%d %n' / /etc /etc/passwd /etc/group /var /workspace q q/f";
    let exit = vm.exec(&sh(script, 60), &[]).unwrap();
    let said = text(&exit.stdout);
    let mut devices: Vec<&str> = said.lines().filter_map(|l| l.split(' ').next()).collect();
    assert_eq!(devices.len(), 8, "{said} {}", text(&exit.stderr));
    devices.dedup();
    assert_eq!(devices.len(), 1, "{said}");
    vm.destroy().unwrap();
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn what_a_guest_writes_to_its_console_takes_no_disk_of_the_worker() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (_, vm) = start(root.path(), &setup, workspace.path(), &[]);
    let before = occupied(root.path());
    let started = Instant::now();
    let exit = vm
        .exec(
            &sh(
                "dd if=/dev/zero of=/dev/ttyS0 bs=4096 count=200; echo written",
                120,
            ),
            &[],
        )
        .unwrap();
    eprintln!("{:?} {}", started.elapsed(), text(&exit.stderr));
    assert_eq!(text(&exit.stdout), "written");
    let grown = occupied(root.path()).saturating_sub(before);
    assert!(grown < 64 << 10, "{grown}");
    vm.destroy().unwrap();
}

/// A build tool that reads a directory in another order than the job before may take it for changed.
#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_directory_is_read_in_the_same_order_in_every_guest() {
    // Guests restored from one snapshot share its disk.
    let setup = Setup {
        guest_agent: None,
        snapshots: false,
        warm_up: None,
        ..setup()
    };
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    for name in 0..40 {
        fs::write(workspace.path().join(format!("file-{name}")), "").unwrap();
    }
    let read = || {
        let (_, vm) = start(root.path(), &setup, workspace.path(), &[]);
        let order = vm.exec(&sh("find .", 60), &[]).unwrap();
        vm.destroy().unwrap();
        text(&order.stdout)
    };
    let first = read();
    assert_eq!(first.lines().count(), 41);
    assert_eq!(read(), first);
}

/// What is large goes in over several connections, and arrives as if it had come over one.
#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_large_mount_arrives_with_every_file_link_mode_and_time() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let tree = cache.path();
    for dir in ["empty", "a/b/c", "locked"] {
        fs::create_dir_all(tree.join(dir)).unwrap();
    }
    for index in 0..60u8 {
        let dir = ["", "a", "a/b", "a/b/c", "locked"][usize::from(index) % 5];
        fs::write(
            tree.join(dir).join(format!("f{index}")),
            vec![index; 3 << 20],
        )
        .unwrap();
    }
    for index in 0..10 {
        fs::hard_link(tree.join("a/f1"), tree.join(format!("a/b/link{index}"))).unwrap();
    }
    // More than wait for a connection at once.
    fs::create_dir(tree.join("many")).unwrap();
    for index in 0..1000 {
        fs::write(tree.join(format!("many/{index}")), format!("{index}")).unwrap();
    }
    std::os::unix::fs::symlink("a/f1", tree.join("soft")).unwrap();
    let mode = |mode| fs::Permissions::from_mode(mode);
    fs::set_permissions(tree.join("locked"), mode(0o555)).unwrap();
    for (at, dir) in ["empty", "a/b/c", "a/b", "a", "locked", "many", "."]
        .iter()
        .enumerate()
    {
        let time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000 + at as u64);
        fs::File::open(tree.join(dir))
            .unwrap()
            .set_modified(time)
            .unwrap();
    }
    let script = "cd \"$DIR\" && find . ! -path './many/*' | sort | xargs stat -c '%n %a %h %F %Y' && find . -type f ! -path './many/*' | sort | xargs cksum && find many | sort | xargs stat -c '%n %a %Y' | cksum && find many -type f | sort | xargs cat | cksum";
    let here = std::process::Command::new("sh")
        .args(["-c", script])
        .env("DIR", tree)
        .output()
        .unwrap();
    let mounts = [Mount {
        host: tree.to_path_buf(),
        container: "/cache/c".into(),
        read_only: true,
        overlay: None,
    }];
    let limits = Limits {
        cpu_millis: 4000,
        memory_bytes: 1 << 30,
        ..limits()
    };
    let (_, vm) = start_with(root.path(), &setup, workspace.path(), &mounts, limits);
    let there = vm
        .exec(&sh(&format!("DIR=/cache/c; {script}"), 60), &[])
        .unwrap();
    let (there, here) = (text(&there.stdout), text(&here.stdout));
    assert_eq!(
        there.lines().collect::<Vec<_>>(),
        here.lines().collect::<Vec<_>>()
    );
    assert!(there.lines().count() > 130);
    vm.destroy().unwrap();
    fs::set_permissions(tree.join("locked"), mode(0o755)).unwrap();
}

/// A sealed cache of any size is there at once, the guest changes only what is its own, and its VMM could not write to the
/// sealed files either.
#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_sealed_cache_is_shown_to_the_guest_without_a_copy_and_only_changes_come_back() {
    let setup = setup();
    pull();
    let temp = tempfile::tempdir().unwrap();
    let (root, sealed) = (temp.path().join("root"), temp.path().join("sealed"));
    fs::create_dir_all(sealed.join("many")).unwrap();
    fs::create_dir_all(sealed.join("gone/below")).unwrap();
    fs::write(sealed.join("gone/below/x"), "x").unwrap();
    fs::write(sealed.join("edited"), "sealed").unwrap();
    for index in 0..20_000 {
        fs::write(sealed.join(format!("many/{index}")), format!("{index}\n")).unwrap();
    }
    // Larger than the guest's disk.
    let large = fs::File::create(sealed.join("large")).unwrap();
    large.set_len(3 << 30).unwrap();
    std::os::unix::fs::FileExt::write_all_at(&large, b"the end", (3 << 30) - 7).unwrap();
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    for path in [sealed.join("edited"), sealed.join("many"), sealed.clone()] {
        fs::File::open(path).unwrap().set_modified(time).unwrap();
    }
    let edited = fs::metadata(sealed.join("edited")).unwrap();
    // One in the workspace, which the job may remove like any directory it made itself.
    let built = temp.path().join("built");
    fs::create_dir_all(built.join("debug/deps")).unwrap();
    for name in ["debug/app", "debug/deps/lib", "stamp"] {
        fs::write(built.join(name), name).unwrap();
    }

    // The second start restores the snapshot that the first has made, the third boots cold.
    for (turn, snapshots) in [(0, true), (1, true), (2, false)] {
        let own = temp.path().join(format!("attempt-{turn}"));
        let (workspace, upper) = (own.join("workspace"), own.join("upper"));
        let target = workspace.join("crates/target");
        fs::create_dir_all(&target).unwrap();
        fs::write(workspace.join("crates/source"), "checked out").unwrap();
        fs::create_dir_all(&upper).unwrap();
        let shown = |host: &std::path::Path, container: &str, lower: &std::path::Path| Mount {
            host: host.to_owned(),
            container: container.into(),
            read_only: false,
            overlay: Some(sentinel_cache::attach::Overlay {
                lower: lower.to_owned(),
                work: own.join("work"),
            }),
        };
        let mounts = [
            shown(&upper, "/cache/c", &sealed),
            shown(&target, "/workspace/crates/target", &built),
        ];
        let setup = Setup {
            snapshots,
            warm_up: None,
            ..setup.clone()
        };
        let started = Instant::now();
        let (attempt, vm) = start(&root, &setup, &workspace, &mounts);
        let took = started.elapsed();
        let report = vm.start_report();
        assert_eq!(report.caches_copied, None);
        assert_eq!(report.mode == microvm::Start::Restored, turn == 1);
        eprintln!(
            "start {:?}: {took:?}, of which the guest {:?}",
            report.mode,
            Duration::from_nanos(report.ready_ns)
        );
        let mut seen = 0;
        for pid in processes_mentioning(&attempt.to_string()) {
            let mounts = fs::read_to_string(format!("/proc/{pid}/mountinfo")).unwrap_or_default();
            for line in mounts
                .lines()
                .filter(|line| line.contains("workspace.overlays/drive"))
            {
                let options = line.split(' ').nth(5).unwrap();
                assert!(options.split(',').any(|option| option == "ro"), "{line}");
                seen += 1;
            }
        }
        assert!(seen > 0, "no process of the VM has the drive");

        let ran = vm
            .exec(
                &sh(
                    "cd /cache/c; stat -c %Y . many edited; ls many | wc -l; cat many/* | cksum; tail -c 7 large; echo; \
                     echo changed > edited; echo new > made; rm -r gone; rm many/7",
                    120,
                ),
                &[],
            )
            .unwrap();
        assert_eq!(ran.code, Some(0), "{}", text(&ran.stderr));
        let told = text(&ran.stdout);
        let told: Vec<&str> = told.lines().collect();
        assert_eq!(
            told[..4],
            ["1600000000", "1600000000", "1600000000", "20000"]
        );
        assert_eq!(told[5], "the end");

        let (script, left): (_, &[&str]) = match turn {
            0 => (
                "cat source target/stamp target/debug/app; ln target/debug/app target/again; mv target/debug target/release",
                &[
                    "again",
                    "debug",
                    "release",
                    "release/app",
                    "release/deps",
                    "release/deps/lib",
                ],
            ),
            1 => ("cat source target/stamp target/debug/app", &[]),
            _ => (
                "cat source target/stamp target/debug/app; rm -rf target; mkdir target; echo > target/fresh",
                &["debug", "fresh", "stamp"],
            ),
        };
        let ran = vm
            .exec(
                &StepCommand {
                    workdir: Some("crates".into()),
                    ..sh(script, 60)
                },
                &[],
            )
            .unwrap();
        assert_eq!(ran.code, Some(0), "{}", text(&ran.stderr));
        assert_eq!(text(&ran.stdout), "checked outstampdebug/app");

        vm.sync_out(&workspace, &["crates/target/*".into()])
            .unwrap();
        assert!(vm.caches_are_sound());
        let caches = [Caches {
            mounts: vec![upper.clone()],
            views: vec!["crates/target".into()],
        }];
        let until = Instant::now() + Duration::from_secs(60);
        let came = vm.bring_caches(&workspace, &caches, &AtomicBool::new(false), until);
        assert_eq!((came.whole, came.stopped), (1, None));
        let mut names: Vec<_> = fs::read_dir(&upper)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["edited", "gone", "made", "many"]);
        assert_eq!(fs::read_dir(upper.join("many")).unwrap().count(), 1);
        assert_eq!(fs::read(upper.join("edited")).unwrap(), b"changed\n");
        let mut names = Vec::new();
        let mut unread = vec![target.clone()];
        while let Some(dir) = unread.pop() {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                names.push(path.strip_prefix(&target).unwrap().display().to_string());
                if fs::symlink_metadata(&path).unwrap().is_dir() {
                    unread.push(path);
                }
            }
        }
        names.sort();
        assert_eq!(names, left);
        if turn == 2 {
            // Its size is the same, so only the time tells.
            fs::write(built.join("stamp"), "STAMP").unwrap();
            assert!(!vm.caches_are_sound());
            let came = vm.bring_caches(&workspace, &caches, &AtomicBool::new(false), until);
            assert_eq!((came.whole, came.stopped), (0, Some(NotCopied::Changed)));
        }
        vm.destroy().unwrap();
        // The next job is shown what this one was.
        assert_eq!(fs::read(sealed.join("edited")).unwrap(), b"sealed");
        assert_eq!(
            fs::metadata(sealed.join("edited"))
                .unwrap()
                .modified()
                .unwrap(),
            edited.modified().unwrap()
        );
        sentinel_worker::workspace::remove_attempt_dirs(&workspace).unwrap();
    }
}

/// The files of the workspace are given to the user the image names, those of a cache on its drive too, and only what that
/// user changed is the job's.
#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_cache_in_the_workspace_belongs_to_the_user_of_the_image_and_is_not_changed_by_that() {
    let setup = setup();
    pull();
    let temp = tempfile::tempdir().unwrap();
    let image = format!("localhost/sentinel-test-user-{}", std::process::id());
    fs::write(
        temp.path().join("Dockerfile"),
        format!("FROM {IMAGE}\nUSER 1000:1000\n"),
    )
    .unwrap();
    let built = sentinel_worker::podman::command()
        .args(["build", "-q", "-t", &image])
        .arg(temp.path())
        .output()
        .unwrap();
    assert!(built.status.success(), "{built:?}");
    let digest = sentinel_worker::podman::command()
        .args(["image", "inspect", "--format", "{{.Digest}}", &image])
        .output()
        .unwrap();
    let pinned = format!("{image}@{}", text(&digest.stdout));
    let sealed = temp.path().join("sealed");
    fs::create_dir_all(sealed.join("debug/deps")).unwrap();
    for name in ["debug/app", "debug/deps/lib", "stamp"] {
        fs::write(sealed.join(name), name).unwrap();
    }
    let workspace = temp.path().join("a/workspace");
    let target = workspace.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(workspace.join("source"), "checked out").unwrap();
    let mounts = [Mount {
        host: target.clone(),
        container: "/workspace/target".into(),
        read_only: false,
        overlay: Some(sentinel_cache::attach::Overlay {
            lower: sealed.clone(),
            work: temp.path().join("a/work"),
        }),
    }];
    let vm = Vm::start(
        &temp.path().join("root"),
        &setup,
        WorkerId::new(),
        AttemptId::new(),
        &pinned,
        limits(),
        &workspace,
        &mounts,
        &Store::Shared,
        Network::None,
    );
    let _ = sentinel_worker::podman::command()
        .args(["rmi", "-f", &image])
        .output();
    let vm = vm.unwrap();
    assert_eq!(vm.start_report().caches_copied, None);
    let script = "id -u; stat -c %u target target/debug/app; cat target/debug/app; echo; \
                  echo more >> target/stamp; rm target/debug/deps/lib; echo new > target/new";
    let ran = vm.exec(&sh(script, 60), &[]).unwrap();
    assert_eq!(ran.code, Some(0), "{}", text(&ran.stderr));
    assert_eq!(text(&ran.stdout), "1000\n1000\n1000\ndebug/app");
    vm.sync_out(&workspace, &["target/*".into()]).unwrap();
    assert!(vm.caches_are_sound());
    let caches = [Caches {
        views: vec!["target".into()],
        ..Caches::default()
    }];
    let until = Instant::now() + Duration::from_secs(60);
    let came = vm.bring_caches(&workspace, &caches, &AtomicBool::new(false), until);
    assert_eq!((came.whole, came.stopped), (1, None));
    assert_eq!(
        fs::read_to_string(target.join("stamp")).unwrap(),
        "stampmore\n"
    );
    assert!(target.join("new").exists());
    assert!(
        fs::symlink_metadata(target.join("debug/deps/lib")).is_ok(),
        "the removal is told"
    );
    assert!(
        fs::symlink_metadata(target.join("debug/app")).is_err(),
        "only its owner was another"
    );
    vm.destroy().unwrap();
    assert_eq!(fs::read(sealed.join("stamp")).unwrap(), b"stamp");
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_guest_runs_steps_with_the_workspace_and_brings_back_what_the_host_reads() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    fs::write(workspace.path().join("source.txt"), "checked out\n").unwrap();
    fs::create_dir_all(workspace.path().join("sub/dir")).unwrap();
    // A cache view declared by a relative path: restored into the workspace before the steps run.
    fs::create_dir_all(workspace.path().join("vendor")).unwrap();
    fs::write(workspace.path().join("vendor/old"), "restored\n").unwrap();
    fs::write(workspace.path().join(".sentinel-cache"), "never shipped").unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::write(cache.path().join("restored"), "from the host").unwrap();
    let mounts = [Mount {
        host: cache.path().to_path_buf(),
        container: "/cache/c".into(),
        read_only: false,
        overlay: None,
    }];
    let started = Instant::now();
    let (attempt, vm) = start(root.path(), &setup, workspace.path(), &mounts);
    eprintln!(
        "start (image build on first use, boot, put): {:?}",
        started.elapsed()
    );
    assert!(microvm::exists(root.path(), attempt));

    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink: sentinel_worker::OutputSink = {
        let seen = Arc::clone(&seen);
        Arc::new(move |_, bytes: &[u8]| seen.lock().unwrap().extend_from_slice(bytes))
    };
    let exit = vm
        .exec_streaming(
            &sh("cat source.txt; pwd; echo $STEP $EXTRA; test ! -e .sentinel-cache; cat /cache/c/restored; ls /sub 2>/dev/null || true", 60),
            &[("EXTRA".into(), "worker-env".into())],
            Some(sink),
        )
        .unwrap();
    assert_eq!(exit.code, Some(0), "{}", text(&exit.stderr));
    let out = text(&exit.stdout);
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        [
            "checked out",
            "/workspace",
            "step-env worker-env",
            "from the host"
        ]
    );
    assert_eq!(
        text(&seen.lock().unwrap()),
        out,
        "the sink saw the same output"
    );

    let failed = vm.exec(&sh("echo to-stderr >&2; exit 7", 60), &[]).unwrap();
    assert_eq!(
        (failed.code, text(&failed.stderr).as_str()),
        (Some(7), "to-stderr")
    );
    let in_dir = vm
        .exec(
            &StepCommand {
                workdir: Some("sub/dir".into()),
                ..sh("pwd", 60)
            },
            &[],
        )
        .unwrap();
    assert_eq!(text(&in_dir.stdout), "/workspace/sub/dir");

    let made = vm
        .exec(&sh("mkdir -p out && echo built > out/app && echo cached > /cache/c/new && rm /cache/c/restored && echo scratch > notanartifact && rm vendor/old && echo fresh > vendor/new", 60), &[])
        .unwrap();
    assert_eq!(made.code, Some(0));
    // The job failed: nothing is stored, and an artifact in a cache is still what the guest has.
    let other = tempfile::tempdir().unwrap();
    fs::create_dir(other.path().join("vendor")).unwrap();
    fs::write(other.path().join("vendor/old"), "restored\n").unwrap();
    vm.sync_out(other.path(), &["vendor/n*".into()]).unwrap();
    let names = fs::read_dir(other.path().join("vendor")).unwrap();
    let names: Vec<_> = names.map(|entry| entry.unwrap().file_name()).collect();
    assert_eq!(names, ["new"]);
    assert!(cache.path().join("restored").exists(), "left as it was");

    let caches = [
        Caches {
            views: vec!["vendor".into()],
            ..Caches::default()
        },
        Caches {
            mounts: vec![cache.path().to_path_buf()],
            ..Caches::default()
        },
    ];
    vm.sync_out(workspace.path(), &["out/app".into(), "missing".into()])
        .unwrap();
    assert!(
        workspace.path().join("vendor/old").exists(),
        "a cache comes after the verdict"
    );
    let brought =
        |until| vm.bring_caches(workspace.path(), &caches, &AtomicBool::new(false), until);
    let came = brought(Instant::now());
    assert_eq!((came.whole, came.stopped), (0, Some(NotCopied::Late)));
    vm.yield_cpu();
    let came = brought(Instant::now() + Duration::from_secs(60));
    assert_eq!((came.whole, came.stopped), (2, None));
    assert_eq!(
        fs::read_to_string(workspace.path().join("vendor/new")).unwrap(),
        "fresh\n"
    );
    assert!(
        !workspace.path().join("vendor/old").exists(),
        "a replaced view mirrors the guest, so a file the job deleted is gone"
    );
    assert_eq!(
        fs::read_to_string(workspace.path().join("out/app")).unwrap(),
        "built\n"
    );
    assert!(
        !workspace.path().join("notanartifact").exists(),
        "only declared paths come back"
    );
    assert_eq!(
        fs::read_to_string(cache.path().join("new")).unwrap(),
        "cached\n"
    );
    assert!(
        !cache.path().join("restored").exists(),
        "the mount mirrors the guest's view"
    );

    let timed = vm.exec(&sh("sleep 30", 1), &[]).unwrap();
    assert!(timed.timed_out);
    let after = vm.exec(&sh("echo alive", 60), &[]).unwrap();
    assert_eq!(
        text(&after.stdout),
        "alive",
        "the guest serves steps after a timeout"
    );

    vm.destroy().unwrap();
    assert!(!microvm::exists(root.path(), attempt));
    assert!(microvm::owned(root.path()).is_empty());
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_program_that_does_not_exist_fails_like_a_command_and_the_guest_goes_on() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (_, vm) = start(root.path(), &setup, workspace.path(), &[]);
    let missing = StepCommand {
        script: None,
        argv: vec!["/no/such/program".into()],
        ..sh("", 60)
    };
    for _ in 0..200 {
        let ended = vm.exec(&missing, &[]).unwrap();
        assert_eq!(ended.code, Some(127));
        let said = text(&ended.stderr);
        assert!(said.contains("No such file"), "{said}");
    }
    let after = vm.exec(&sh("echo alive", 60), &[]).unwrap();
    assert_eq!(text(&after.stdout), "alive");
    vm.destroy().unwrap();
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn strays_are_cleared_and_oom_kills_counted() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (_, vm) = start(root.path(), &setup, workspace.path(), &[]);
    // Enough of them that some are still ending when the kill has only been sent. BusyBox runs `sleep` as `sh`.
    let strays = "i=0; while [ $i -lt 200 ]; do sleep 300 & i=$((i+1)); done; echo started";
    let count = |vm: &Vm| {
        let listed = vm
            .exec(&sh("cat /proc/[0-9]*/comm 2>/dev/null; true", 60), &[])
            .unwrap();
        text(&listed.stdout).lines().filter(|l| *l == "sh").count()
    };
    let without = count(&vm);
    for _ in 0..5 {
        let bg = vm.exec(&sh(strays, 60), &[]).unwrap();
        assert_eq!(text(&bg.stdout), "started");
        assert_eq!(count(&vm), without + 200);
        vm.clear_strays().unwrap();
        assert_eq!(
            count(&vm),
            without,
            "a process of an earlier step is still there"
        );
    }
    let before = vm.oom_kills().unwrap();
    let oom = vm
        .exec(
            &sh("head -c 2000000000 /dev/zero | tail > /dev/null", 120),
            &[],
        )
        .unwrap();
    assert_ne!(oom.code, Some(0));
    assert!(
        vm.oom_kills().unwrap() > before,
        "the guest kernel counted the OOM kill"
    );
    vm.destroy().unwrap();
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_cancel_by_name_ends_the_running_step_and_removal_leaves_nothing() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (attempt, vm) = start(root.path(), &setup, workspace.path(), &[]);
    let vm = Arc::new(vm);
    let running = {
        let vm = Arc::clone(&vm);
        std::thread::spawn(move || {
            vm.exec(
                &sh("trap 'echo bye; exit 3' TERM; sleep 600 & wait", 600),
                &[],
            )
            .unwrap()
        })
    };
    std::thread::sleep(Duration::from_millis(500));
    let started = Instant::now();
    let outcome =
        microvm::terminate_named(root.path(), attempt, Duration::from_millis(500)).unwrap();
    assert_eq!(
        outcome,
        Terminated::Graceful,
        "the step ended on SIGTERM within the grace period"
    );
    let exit = running.join().unwrap();
    eprintln!("cancel -> step ended: {:?}", started.elapsed());
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "cancel within its latency budget"
    );
    assert_eq!(exit.code, Some(3), "{exit:?}");
    microvm::remove_named(root.path(), attempt).unwrap();
    assert!(!microvm::exists(root.path(), attempt));
    assert_scope_gone(root.path(), attempt);
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_step_that_ignores_the_polite_signal_is_killed_when_the_grace_period_ends() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (attempt, vm) = start(root.path(), &setup, workspace.path(), &[]);
    let vm = Arc::new(vm);
    let running = {
        let vm = Arc::clone(&vm);
        std::thread::spawn(move || {
            vm.exec(
                &sh("trap '' TERM; echo up; while :; do sleep 1; done", 600),
                &[],
            )
            .unwrap()
        })
    };
    std::thread::sleep(Duration::from_millis(500));
    let grace = Duration::from_millis(700);
    let started = Instant::now();
    let outcome = microvm::terminate_named(root.path(), attempt, grace).unwrap();
    assert_eq!(outcome, Terminated::Forced);
    let exit = running.join().unwrap();
    assert!(
        started.elapsed() >= grace,
        "the step had its whole grace period"
    );
    assert_eq!(exit.signal, Some(libc::SIGKILL), "{exit:?}");
    microvm::remove_named(root.path(), attempt).unwrap();
    assert!(!microvm::exists(root.path(), attempt));
    assert_scope_gone(root.path(), attempt);
}

fn assert_scope_gone(root: &std::path::Path, attempt: AttemptId) {
    let status = std::process::Command::new("systemctl")
        .args(["--user", "is-active", &microvm::scope_name(root, attempt)])
        .output()
        .unwrap();
    assert_ne!(text(&status.stdout), "active", "the VM's scope is gone");
}

const IMAGE_DIGEST: &str =
    "sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn the_digest_a_guest_ran_is_the_pinned_one_and_its_image_is_reused() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (_, first) = start(root.path(), &setup, workspace.path(), &[]);
    let record = first.guest_image().clone();
    assert_eq!(record.digest, IMAGE_DIGEST);
    assert!(record.built && record.build_ns.is_some() && record.rootfs_bytes > 0);
    first.destroy().unwrap();
    let (_, second) = start(root.path(), &setup, workspace.path(), &[]);
    let reused = second.guest_image();
    assert_eq!(reused.digest, IMAGE_DIGEST);
    assert!(!reused.built && reused.build_ns.is_none());
    assert_eq!(reused.rootfs_bytes, record.rootfs_bytes);
    second.destroy().unwrap();
    let cached = microvm::guest_images(root.path());
    assert_eq!(cached.len(), 1);
    assert_eq!(cached[0].digest, IMAGE_DIGEST);
    assert!(microvm::remove_guest_image(root.path(), &cached[0].key));
    assert!(microvm::guest_images(root.path()).is_empty());
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn the_guest_has_no_kvm() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (_, vm) = start(root.path(), &setup, workspace.path(), &[]);
    let exit = vm
        .exec(
            &sh(
                "test ! -e /dev/kvm && ! grep -Eqw 'vmx|svm' /proc/cpuinfo",
                60,
            ),
            &[],
        )
        .unwrap();
    assert_eq!(exit.code, Some(0), "{}", text(&exit.stderr));
    vm.destroy().unwrap();
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_steps_secrets_live_in_guest_memory_and_are_gone_after_it() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (_, vm) = start(root.path(), &setup, workspace.path(), &[]);
    let (files, env) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    fs::create_dir(files.path().join("deep")).unwrap();
    fs::write(files.path().join("deep/token"), "file-secret").unwrap();
    fs::write(env.path().join("step-0.sh"), "export TOKEN='env\nsecret'\n").unwrap();
    vm.deliver_secrets(&[
        (files.path(), "/run/sentinel-secrets"),
        (env.path(), "/run/sentinel-env"),
    ])
    .unwrap();
    let seen = vm
        .exec(
            &sh(
                ". /run/sentinel-env/step-0.sh && echo \"$TOKEN $(cat /run/sentinel-secrets/deep/token)\"; \
                 grep -c '^tmpfs /run/sentinel-\\(env\\|secrets\\) tmpfs' /proc/mounts",
                60,
            ),
            &[],
        )
        .unwrap();
    assert_eq!(
        text(&seen.stdout),
        "env\nsecret file-secret\n2",
        "{}",
        text(&seen.stderr)
    );
    vm.retract_secrets().unwrap();
    let after = vm
        .exec(
            &sh(
                "ls -A /run/sentinel-env /run/sentinel-secrets | grep -c . ; true",
                60,
            ),
            &[],
        )
        .unwrap();
    // Only the two directory headers `ls` prints remain: nothing the step was given.
    assert_eq!(text(&after.stdout), "2", "{}", text(&after.stderr));
    vm.destroy().unwrap();
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn reconciliation_removes_a_vm_a_crashed_worker_left_running() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (attempt, vm) = start(root.path(), &setup, workspace.path(), &[]);
    // The worker dies without tearing the VM down: nothing runs its destroy.
    std::mem::forget(vm);
    assert!(microvm::exists(root.path(), attempt));
    assert_eq!(microvm::reconcile(root.path()).unwrap(), 1);
    assert!(!microvm::exists(root.path(), attempt));
    assert!(microvm::owned(root.path()).is_empty());
    assert_scope_gone(root.path(), attempt);
    // systemd unloads a killed scope a moment after it stops; a pass that sees it still listed removes nothing.
    let mut left = usize::MAX;
    for _ in 0..50 {
        left = microvm::reconcile(root.path()).unwrap();
        if left == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(left, 0, "a second pass finds nothing left");
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn losing_the_lease_kills_the_vm_and_ends_the_running_step() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (attempt, vm) = start(root.path(), &setup, workspace.path(), &[]);
    let vm = Arc::new(vm);
    let running = {
        let vm = Arc::clone(&vm);
        std::thread::spawn(move || vm.exec(&sh("sleep 600", 600), &[]))
    };
    std::thread::sleep(Duration::from_millis(500));
    let started = Instant::now();
    microvm::remove_named(root.path(), attempt).unwrap();
    assert!(
        running.join().unwrap().is_err(),
        "the step is cut off with its VM"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!microvm::exists(root.path(), attempt));
    assert_scope_gone(root.path(), attempt);
    let _ = Arc::try_unwrap(vm).map(|vm| vm.destroy());
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_cancel_during_the_start_leaves_no_vm() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let attempt = AttemptId::new();
    let cancel = Arc::new(AtomicBool::new(false));
    let starting = {
        let (root, workspace, cancel) = (
            root.path().to_path_buf(),
            workspace.path().to_path_buf(),
            Arc::clone(&cancel),
        );
        std::thread::spawn(move || {
            // A fresh data root: the guest image is built first, which takes long enough to cancel.
            Vm::start_canceled(
                &root,
                &setup,
                WorkerId::new(),
                attempt,
                IMAGE,
                None,
                limits(),
                &workspace,
                &[],
                &Store::Shared,
                Network::None,
                &cancel,
            )
        })
    };
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        microvm::exists(root.path(), attempt),
        "the VM is found by name from the start of its start"
    );
    cancel.store(true, std::sync::atomic::Ordering::Release);
    microvm::remove_named(root.path(), attempt).unwrap();
    assert!(starting.join().unwrap().is_err());
    assert!(!microvm::exists(root.path(), attempt));
    assert_scope_gone(root.path(), attempt);
}

// ---------------------------------------------------------------- lifecycle (cancel, lease loss, crashes)

/// Records a functional observation: on stderr, and as a JSON line in `SENTINEL_MICROVM_LIFECYCLE_OUT` when set.
/// These are single runs on a host that does other work, not benchmarks.
fn observe(name: &str, millis: u128) {
    eprintln!("m04 observation: {name} = {millis} ms");
    if let Some(out) = std::env::var_os("SENTINEL_MICROVM_LIFECYCLE_OUT") {
        use std::io::Write as _;
        let line = format!("{{\"observation\":\"{name}\",\"ms\":{millis}}}\n");
        if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(out) {
            let _ = file.write_all(line.as_bytes());
        }
    }
}

/// The processes whose command line mentions `needle` (the namespace holder and `pasta` name the VM's
/// directory) or whose root directory is below it (the VMM runs in a chroot that is the VM's directory), other
/// than this one.
fn processes_mentioning(needle: &str) -> Vec<u32> {
    let me = std::process::id();
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return found;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == me {
            continue;
        }
        let chrooted = fs::read_link(entry.path().join("root"))
            .is_ok_and(|root| root.to_string_lossy().contains(needle));
        let named = fs::read(entry.path().join("cmdline"))
            .is_ok_and(|cmdline| String::from_utf8_lossy(&cmdline).contains(needle));
        if chrooted || named {
            found.push(pid);
        }
    }
    found
}

fn scope_active(root: &std::path::Path, attempt: AttemptId) -> bool {
    let status = std::process::Command::new("systemctl")
        .args(["--user", "is-active", &microvm::scope_name(root, attempt)])
        .output()
        .unwrap();
    text(&status.stdout) == "active"
}

/// The pids of the VM's network namespace holder, as the launch script recorded it, and of the `pasta` whose last
/// argument is that pid.
fn network_pids(root: &std::path::Path, attempt: AttemptId) -> Vec<u32> {
    let dir = root
        .join(microvm::DIR)
        .join("vms")
        .join(attempt.to_string());
    let Ok(holder) = fs::read_to_string(dir.join("netns.pid")) else {
        return Vec::new();
    };
    let holder = holder.trim();
    let pasta = fs::read_dir("/proc").unwrap().filter_map(|entry| {
        let pid = entry.ok()?.file_name().to_str()?.parse::<u32>().ok()?;
        let line = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let mut words = line.trim_suffix(b"\0").split(|byte| *byte == 0);
        let named = words.next()?.starts_with(b"pasta");
        (named && words.next_back()? == holder.as_bytes()).then_some(pid)
    });
    holder.parse().into_iter().chain(pasta).collect()
}

/// The device and the place of each mount in `mountinfo`, and whether one of its tags begins with one of `tagged`.
fn mounts(mountinfo: &str, tagged: &[&str]) -> Vec<(String, bool)> {
    let mut found = Vec::new();
    for line in mountinfo.lines() {
        let words: Vec<&str> = line.split(' ').collect();
        let mut tags = words[6..].iter().take_while(|word| **word != "-");
        let has = tags.any(|tag| tagged.iter().any(|kind| tag.starts_with(kind)));
        found.push((format!("{} {} {}", words[2], words[3], words[4]), has));
    }
    found
}

/// A disk that somebody unmounts while a VM runs has to be free then. Unmounting takes root, so this looks at whether the
/// VM's copy of each mount hears of it.
#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_running_vm_keeps_no_disk_of_the_machine_mounted() {
    let setup = setup();
    pull();
    let temp = tempfile::tempdir().unwrap();
    let workspace = temp.path().join("a/workspace");
    fs::create_dir_all(&workspace).unwrap();
    let (attempt, vm) = start(&temp.path().join("root"), &setup, &workspace, &[]);
    let own = fs::read_link("/proc/self/ns/mnt").unwrap();
    let here = fs::read_to_string("/proc/self/mountinfo").unwrap();
    let here = mounts(&here, &["shared:", "master:"]);
    let mut seen = 0;
    for pid in processes_mentioning(&attempt.to_string()) {
        let Ok(namespace) = fs::read_link(format!("/proc/{pid}/ns/mnt")) else {
            continue;
        };
        if namespace == own {
            continue;
        }
        let there = fs::read_to_string(format!("/proc/{pid}/mountinfo")).unwrap_or_default();
        for (place, hears) in mounts(&there, &["master:"]) {
            if here.contains(&(place.clone(), true)) {
                assert!(hears, "process {pid} keeps {place}\n{there}");
                seen += 1;
            }
        }
    }
    assert!(seen > 0, "no process of the VM has a mount of the machine");
    vm.destroy().unwrap();
}

fn pid_alive(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

/// Everything a VM can leave behind, checked after its removal: no directory (so no scratch overlay,
/// rules or socket), no scope, no process of the VM's (VMM, namespace holder, `pasta`), hence no tap and
/// no network namespace and no `vmtap` on the host.
fn assert_vm_left_nothing(root: &std::path::Path, attempt: AttemptId, pids: &[u32]) {
    assert!(!microvm::exists(root, attempt), "the VM directory remains");
    assert!(microvm::owned(root).is_empty(), "a VM directory remains");
    assert_scope_gone(root, attempt);
    let deadline = Instant::now() + Duration::from_secs(5);
    let needle = root.to_string_lossy().into_owned();
    loop {
        let alive: Vec<u32> = pids.iter().copied().filter(|p| pid_alive(*p)).collect();
        let named = processes_mentioning(&needle);
        if alive.is_empty() && named.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "processes of the VM remain: {alive:?} {named:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let links = std::process::Command::new("ip")
        .args(["-o", "link", "show", "vmtap"])
        .output()
        .unwrap();
    assert!(
        !links.status.success(),
        "a tap named vmtap exists on the host"
    );
}

/// A cancel to a running step, then the attempt's own teardown of the VM: the outcome and the time from the
/// cancel until the VM is gone.
fn cancel_to_gone(
    setup: &Setup,
    network: Network,
    script: &str,
    grace: Duration,
) -> (Terminated, Duration) {
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    // The first VM of a shape has its snapshot made; the measured one restores it, as a worker's VMs do.
    let (_, warm) = start_net(root.path(), setup, workspace.path(), &network);
    warm.destroy().unwrap();
    let (attempt, vm) = start_net(root.path(), setup, workspace.path(), &network);
    let vm = Arc::new(vm);
    let running = {
        let vm = Arc::clone(&vm);
        let script = script.to_owned();
        std::thread::spawn(move || vm.exec(&sh(&script, 600), &[]))
    };
    std::thread::sleep(Duration::from_millis(500));
    let pids = network_pids(root.path(), attempt);
    let started = Instant::now();
    let outcome = microvm::terminate_named(root.path(), attempt, grace).unwrap();
    let ended = running.join().unwrap();
    assert!(ended.is_ok(), "{ended:?}");
    // The attempt thread's teardown once its step has ended.
    Arc::try_unwrap(vm)
        .expect("the step's thread has ended")
        .destroy()
        .unwrap();
    let gone = started.elapsed();
    assert_vm_left_nothing(root.path(), attempt, &pids);
    (outcome, gone)
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_polite_cancel_has_the_vm_gone_within_two_seconds() {
    let setup = setup();
    for (name, network) in [
        ("none", Network::None),
        ("egress", Network::Egress(Default::default())),
    ] {
        let (outcome, gone) = cancel_to_gone(
            &setup,
            network,
            "trap 'exit 3' TERM; sleep 600 & wait",
            Duration::from_secs(5),
        );
        assert_eq!(outcome, Terminated::Graceful);
        observe(
            &format!("polite_cancel_to_vm_gone_{name}"),
            gone.as_millis(),
        );
        assert!(
            gone < Duration::from_secs(2),
            "cancel to VM gone took {gone:?} ({name})"
        );
    }
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_stubborn_step_costs_its_grace_period_and_then_under_two_seconds() {
    let setup = setup();
    let grace = Duration::from_millis(700);
    let (outcome, gone) = cancel_to_gone(
        &setup,
        Network::None,
        "trap '' TERM; while :; do sleep 1; done",
        grace,
    );
    assert_eq!(outcome, Terminated::Forced);
    observe("forced_cancel_to_vm_gone_none_grace_700", gone.as_millis());
    assert!(
        gone >= grace && gone < grace + Duration::from_secs(2),
        "forced cancel to VM gone took {gone:?}"
    );
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_cancel_to_an_unresponsive_guest_still_has_the_vm_gone_within_two_seconds() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (attempt, vm) = start_net(root.path(), &setup, workspace.path(), &Network::None);
    let vm = Arc::new(vm);
    let running = {
        let vm = Arc::clone(&vm);
        std::thread::spawn(move || vm.exec(&sh("sleep 600", 600), &[]))
    };
    std::thread::sleep(Duration::from_millis(300));
    // Freeze the VMM, so the guest agent cannot answer.
    let needle = root.path().to_string_lossy().into_owned();
    let vmm: Vec<u32> = processes_mentioning(&needle)
        .into_iter()
        .filter(|pid| {
            fs::read_to_string(format!("/proc/{pid}/comm"))
                .map(|comm| comm.trim() == "vmm")
                .unwrap_or(false)
        })
        .collect();
    assert_eq!(vmm.len(), 1, "one VMM: {vmm:?}");
    // SAFETY: stopping a process this test started.
    unsafe { libc::kill(i32::try_from(vmm[0]).unwrap(), libc::SIGSTOP) };
    let started = Instant::now();
    let outcome =
        microvm::terminate_named(root.path(), attempt, Duration::from_millis(500)).unwrap();
    assert_eq!(outcome, Terminated::Forced);
    assert!(running.join().unwrap().is_err());
    let _ = Arc::try_unwrap(vm).map(|vm| vm.destroy());
    let gone = started.elapsed();
    observe("unresponsive_guest_cancel_to_vm_gone", gone.as_millis());
    assert_vm_left_nothing(root.path(), attempt, &vmm);
    assert!(
        gone < Duration::from_secs(2),
        "a cancel to a frozen guest took {gone:?}"
    );
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn losing_the_lease_has_the_vm_gone_within_two_seconds_with_or_without_a_network() {
    let setup = setup();
    pull();
    for (name, network) in [
        ("none", Network::None),
        ("egress", Network::Egress(Default::default())),
    ] {
        let root = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let (attempt, vm) = start_net(root.path(), &setup, workspace.path(), &network);
        let vm = Arc::new(vm);
        let running = {
            let vm = Arc::clone(&vm);
            std::thread::spawn(move || vm.exec(&sh("sleep 600", 600), &[]))
        };
        std::thread::sleep(Duration::from_millis(500));
        let pids = network_pids(root.path(), attempt);
        let started = Instant::now();
        // What the executor's lease watchdog does.
        sentinel_worker::sandbox::remove(root.path(), attempt, &Store::Shared, false).unwrap();
        let gone = started.elapsed();
        assert!(
            running.join().unwrap().is_err(),
            "the step is cut off with its VM"
        );
        observe(&format!("lease_loss_to_vm_gone_{name}"), gone.as_millis());
        assert!(
            gone < Duration::from_secs(2),
            "lease loss to VM gone took {gone:?} ({name})"
        );
        assert_vm_left_nothing(root.path(), attempt, &pids);
        // The attempt thread still holds the handle: dropping it after the removal changes nothing.
        drop(vm);
        assert_vm_left_nothing(root.path(), attempt, &pids);
    }
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_handle_dropped_without_destroy_takes_its_vm_with_it() {
    let setup = setup();
    pull();
    for network in [Network::None, Network::Egress(Default::default())] {
        let root = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let (attempt, vm) = start_net(root.path(), &setup, workspace.path(), &network);
        let pids = network_pids(root.path(), attempt);
        // An attempt thread that panics drops the handle on its way out.
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = vm;
            panic!("the attempt failed");
        }));
        assert!(panicked.is_err());
        assert_vm_left_nothing(root.path(), attempt, &pids);
    }
}

/// The role of a re-executed copy of this test binary: a worker that starts a VM, runs a step in it and waits
/// to be killed by the parent. `SENTINEL_M04_VICTIM` is `<data root>|<egress 0 or 1>|<ready file>`.
fn run_as_victim(spec: &str) {
    let mut parts = spec.splitn(3, '|');
    let root = PathBuf::from(parts.next().unwrap());
    let network = if parts.next() == Some("1") {
        Network::Egress(Default::default())
    } else {
        Network::None
    };
    let ready = PathBuf::from(parts.next().unwrap());
    let setup = setup();
    let workspace = tempfile::tempdir().unwrap();
    let attempt = AttemptId::new();
    let vm = Vm::start(
        &root,
        &setup,
        WorkerId::new(),
        attempt,
        IMAGE,
        limits(),
        workspace.path(),
        &[],
        &Store::Shared,
        network,
    )
    .unwrap();
    let vm = Arc::new(vm);
    {
        let vm = Arc::clone(&vm);
        std::thread::spawn(move || {
            let _ = vm.exec(&sh("sleep 600", 600), &[]);
        });
    }
    std::thread::sleep(Duration::from_millis(300));
    fs::write(&ready, attempt.to_string()).unwrap();
    // The parent kills this process: it must never reach a destructor.
    std::thread::sleep(Duration::from_secs(600));
}

/// A re-executed copy of this test binary playing a worker, killed with SIGKILL by the test.
struct Victim {
    child: std::process::Child,
}

impl Victim {
    fn spawn(
        test: &str,
        root: &std::path::Path,
        network: &Network,
        ready: &std::path::Path,
    ) -> Self {
        let spec = format!(
            "{}|{}|{}",
            root.display(),
            u8::from(network.is_egress()),
            ready.display()
        );
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                test,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("SENTINEL_M04_VICTIM", spec)
            .stdin(std::process::Stdio::null())
            .spawn()
            .unwrap();
        Victim { child }
    }

    fn kill9(&mut self) {
        // SAFETY: SIGKILL to the child this test started.
        unsafe { libc::kill(i32::try_from(self.child.id()).unwrap(), libc::SIGKILL) };
        let status = self.child.wait().unwrap();
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(libc::SIGKILL),
            "the victim was killed, not exited: {status:?}"
        );
    }
}

impl Drop for Victim {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Removes whatever a failed test left, so one failure does not leak VMs.
struct Sweep<'a>(&'a std::path::Path);

impl Drop for Sweep<'_> {
    fn drop(&mut self) {
        let _ = microvm::reconcile(self.0);
    }
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_worker_killed_with_sigkill_mid_attempt_leaves_only_what_recovery_removes() {
    const NAME: &str = "a_worker_killed_with_sigkill_mid_attempt_leaves_only_what_recovery_removes";
    if let Ok(spec) = std::env::var("SENTINEL_M04_VICTIM") {
        run_as_victim(&spec);
        return;
    }
    require_kvm_host();
    pull();
    for (name, network) in [
        ("none", Network::None),
        ("egress", Network::Egress(Default::default())),
    ] {
        let root = tempfile::tempdir().unwrap();
        let _sweep = Sweep(root.path());
        let ready = root.path().join("ready");
        let mut victim = Victim::spawn(NAME, root.path(), &network, &ready);
        let deadline = Instant::now() + Duration::from_secs(300);
        while !ready.exists() {
            assert!(Instant::now() < deadline, "the victim never became ready");
            assert!(
                victim.child.try_wait().unwrap().is_none(),
                "the victim ended early"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        let attempt: AttemptId = fs::read_to_string(&ready).unwrap().parse().unwrap();
        let pids = network_pids(root.path(), attempt);
        if network.is_egress() {
            assert_eq!(pids.len(), 2, "a namespace holder and pasta: {pids:?}");
        }
        victim.kill9();
        // The VM outlives its worker (it runs in a scope of its own): this is what recovery exists for.
        assert!(scope_active(root.path(), attempt));
        // Beside it can be the guest whose snapshot was being made for the jobs after it.
        let left = microvm::owned(root.path());
        assert!(left.contains(&attempt) && left.len() <= 2, "{left:?}");
        let started = Instant::now();
        let (recovered, _) =
            sentinel_worker::recovery::recover(root.path(), WorkerId::new()).unwrap();
        let took = started.elapsed();
        assert_eq!(recovered.containers_removed, left.len(), "{recovered:?}");
        observe(&format!("recovery_after_kill9_{name}"), took.as_millis());
        // Wide, because the machine may be busy with other suites; the record above says what it took.
        assert!(took < Duration::from_secs(30), "recovery took {took:?}");
        assert_vm_left_nothing(root.path(), attempt, &pids);
        // A second pass finds nothing.
        let (again, _) = sentinel_worker::recovery::recover(root.path(), WorkerId::new()).unwrap();
        assert_eq!(again.containers_removed, 0, "{again:?}");
    }
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_worker_killed_at_any_point_of_a_vm_start_leaves_nothing_after_recovery() {
    const NAME: &str = "a_worker_killed_at_any_point_of_a_vm_start_leaves_nothing_after_recovery";
    if let Ok(spec) = std::env::var("SENTINEL_M04_VICTIM") {
        run_as_victim(&spec);
        return;
    }
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let _sweep = Sweep(root.path());
    let workspace = tempfile::tempdir().unwrap();
    // The guest image and a snapshot of each network shape exist, so the victim's start is a restore of
    // under a second and the kills land in different phases of it.
    for network in [Network::None, Network::Egress(Default::default())] {
        let (_, warm) = start_net(root.path(), &setup, workspace.path(), &network);
        warm.destroy().unwrap();
    }
    let mut round = 0u64;
    for network in [Network::None, Network::Egress(Default::default())] {
        for delay_ms in [0u64, 20, 60, 120, 250, 500] {
            round += 1;
            let ready = root.path().join(format!("ready-{round}"));
            let mut victim = Victim::spawn(NAME, root.path(), &network, &ready);
            let deadline = Instant::now() + Duration::from_secs(120);
            while microvm::owned(root.path()).is_empty() && !ready.exists() {
                assert!(Instant::now() < deadline, "the victim never started a VM");
                std::thread::sleep(Duration::from_millis(2));
            }
            std::thread::sleep(Duration::from_millis(delay_ms));
            victim.kill9();
            let started = Instant::now();
            let (recovered, _) =
                sentinel_worker::recovery::recover(root.path(), WorkerId::new()).unwrap();
            let took = started.elapsed();
            eprintln!(
                "round {round}: killed {delay_ms} ms after the VM directory appeared (network {network:?}, step {}), recovery removed {} in {took:?}",
                if ready.exists() {
                    "running"
                } else {
                    "not yet running"
                },
                recovered.containers_removed
            );
            assert!(took < Duration::from_secs(10), "recovery took {took:?}");
            let deadline = Instant::now() + Duration::from_secs(5);
            let needle = root.path().to_string_lossy().into_owned();
            while !processes_mentioning(&needle).is_empty() {
                assert!(
                    Instant::now() < deadline,
                    "round {round}: processes of the killed worker's VM remain: {:?}",
                    processes_mentioning(&needle)
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            nothing_left(root.path(), &[]);
            assert_eq!(
                microvm::reconcile(root.path()).unwrap(),
                0,
                "round {round}: a second pass found something"
            );
        }
    }
}

// ---------------------------------------------------------------- snapshot warm start

fn start_net(
    root: &std::path::Path,
    setup: &Setup,
    workspace: &std::path::Path,
    network: &Network,
) -> (AttemptId, Vm) {
    let attempt = AttemptId::new();
    let vm = Vm::start(
        root,
        setup,
        WorkerId::new(),
        attempt,
        IMAGE,
        limits(),
        workspace,
        &[],
        &Store::Shared,
        network.clone(),
    )
    .unwrap();
    eprintln!("start report: {:?}", vm.start_report());
    // Nobody but a test waits for it, which has to know what is there, and must not end while a VM is.
    microvm::settle_templates(root);
    (attempt, vm)
}

fn snapshots(root: &std::path::Path) -> Vec<PathBuf> {
    let dir = root.join(microvm::DIR).join("snapshots");
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut all: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    all.sort();
    all
}

fn nothing_left(root: &std::path::Path, attempts: &[AttemptId]) {
    assert!(microvm::owned(root).is_empty(), "no VM directory remains");
    for attempt in attempts {
        assert_scope_gone(root, *attempt);
    }
    assert!(
        snapshots(root)
            .iter()
            .all(|p| !p.file_name().unwrap().to_string_lossy().starts_with('.')),
        "no snapshot build is left half done"
    );
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn the_first_vm_of_a_shape_boots_cold_and_the_next_ones_restore_a_snapshot_with_their_own_state() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (a_id, a) = start_net(root.path(), &setup, workspace.path(), &Network::None);
    let first = a.start_report().clone();
    assert_eq!(first.mode, microvm::Start::Cold, "{first:?}");
    assert!(first.fallback.is_none(), "{first:?}");
    assert_eq!(snapshots(root.path()).len(), 1);

    // State this attempt writes: into the image overlay (the scratch disk), its memory and its random stream.
    let wrote = a
        .exec(
            &sh("echo mine > /etc/attempt-a; echo mem > /tmp/a; head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'", 60),
            &[],
        )
        .unwrap();
    assert_eq!(wrote.code, Some(0), "{}", text(&wrote.stderr));
    let rand_a = text(&wrote.stdout);

    let started = Instant::now();
    let (b_id, b) = start_net(root.path(), &setup, workspace.path(), &Network::None);
    eprintln!("second start (restore): {:?}", started.elapsed());
    let second = b.start_report().clone();
    assert_eq!(second.mode, microvm::Start::Restored, "{second:?}");
    assert!(second.fallback.is_none(), "{second:?}");
    assert_eq!(snapshots(root.path()).len(), 1, "the snapshot is shared");
    let seen = b
        .exec(
            &sh("test ! -e /etc/attempt-a && test ! -e /tmp/a && head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'; echo; date +%s", 60),
            &[],
        )
        .unwrap();
    assert_eq!(
        seen.code,
        Some(0),
        "A's state leaked into B: {}",
        text(&seen.stderr)
    );
    let out = text(&seen.stdout);
    let mut lines = out.lines();
    let rand_b = lines.next().unwrap();
    let clock: i64 = lines.next().unwrap().parse().unwrap();
    assert_ne!(
        rand_a, rand_b,
        "two restores must not share a random stream"
    );
    let host = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(
        (host - clock).abs() <= 5,
        "guest clock {clock} vs host {host}"
    );

    // A's own state is intact while B runs.
    let still = a.exec(&sh("cat /etc/attempt-a /tmp/a", 60), &[]).unwrap();
    assert_eq!(text(&still.stdout), "mine\nmem");

    a.destroy().unwrap();
    b.destroy().unwrap();
    nothing_left(root.path(), &[a_id, b_id]);
    // The snapshot itself holds no attempt's data.
    let snap = &snapshots(root.path())[0];
    assert!(
        !fs::read(snap.join("scratch.ext4"))
            .unwrap()
            .windows(9)
            .any(|w| w == b"attempt-a")
    );
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn machines_of_one_snapshot_have_the_memory_that_was_saved_and_each_its_own() {
    // No two pages of it are alike, and it lies in memory alone.
    const WRITE: &str = "seq 1 14000000 > /tmp/saved";
    const READ: &str = "wc -c < /tmp/saved; sha256sum < /tmp/saved";
    let mut setup = setup();
    setup.warm_up = Some(["/bin/sh", "-c", WRITE].map(str::to_owned).to_vec());
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let start = |mode| {
        let (id, vm) = start_net(root.path(), &setup, workspace.path(), &Network::None);
        assert_eq!(vm.start_report().mode, mode, "{:?}", vm.start_report());
        (id, vm)
    };
    let said = |vm: &Vm, script: &str| {
        let exit = vm.exec(&sh(script, 120), &[]).unwrap();
        assert_eq!(exit.code, Some(0), "{}", text(&exit.stderr));
        text(&exit.stdout)
    };
    let (cold_id, cold) = start(microvm::Start::Cold);
    let written = said(&cold, &format!("{WRITE}; {READ}"));
    let bytes: u64 = written.lines().next().unwrap().trim().parse().unwrap();
    assert!(bytes > 100 << 20, "{written}");
    cold.destroy().unwrap();

    let (a_id, a) = start(microvm::Start::Restored);
    let (b_id, b) = start(microvm::Start::Restored);
    assert_eq!(said(&a, READ), written);
    // B has not read it yet, so that a page A changed below it would show.
    let changed = said(
        &a,
        &format!(
            "tr 0-9 a-j < /tmp/saved | dd of=/tmp/saved conv=notrunc bs=1M 2>/dev/null; {READ}"
        ),
    );
    assert_ne!(changed, written);
    assert_eq!(said(&b, READ), written, "B sees what A wrote");
    said(
        &b,
        "dd if=/dev/zero of=/tmp/saved conv=notrunc bs=1M count=100 2>/dev/null",
    );
    assert_eq!(said(&a, READ), changed, "A sees what B wrote");
    // Nor did either write to the snapshot.
    let (c_id, c) = start(microvm::Start::Restored);
    assert_eq!(said(&c, READ), written);
    for vm in [a, b, c] {
        vm.destroy().unwrap();
    }
    nothing_left(root.path(), &[cold_id, a_id, b_id, c_id]);
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn with_snapshots_off_every_vm_boots_cold_and_makes_none() {
    let mut setup = setup();
    setup.snapshots = false;
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (id, vm) = start_net(root.path(), &setup, workspace.path(), &Network::None);
    let report = vm.start_report().clone();
    assert_eq!(report.mode, microvm::Start::Cold);
    assert!(report.fallback.is_none());
    assert!(snapshots(root.path()).is_empty());
    vm.destroy().unwrap();
    nothing_left(root.path(), &[id]);
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_snapshot_that_cannot_be_restored_falls_back_to_a_cold_boot_and_is_rebuilt() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (id, first) = start_net(root.path(), &setup, workspace.path(), &Network::None);
    first.destroy().unwrap();
    let snap = snapshots(root.path()).remove(0);
    // Damage the saved VM state in a way the marker and the sizes do not show.
    let (state, _) = saved(&setup);
    let state = snap.join(state);
    let len = fs::metadata(&state).unwrap().len() as usize;
    fs::write(&state, vec![0xA5u8; len]).unwrap();

    let (b_id, b) = start_net(root.path(), &setup, workspace.path(), &Network::None);
    let report = b.start_report().clone();
    assert_eq!(report.mode, microvm::Start::Cold, "{report:?}");
    assert!(
        report
            .fallback
            .as_deref()
            .is_some_and(|f| f.contains("restoring the snapshot failed")),
        "{report:?}"
    );
    let ran = b.exec(&sh("echo cold-and-working", 60), &[]).unwrap();
    assert_eq!(text(&ran.stdout), "cold-and-working");
    b.destroy().unwrap();
    assert!(
        snapshots(root.path()).is_empty(),
        "the unusable snapshot is gone"
    );

    let (c_id, c) = start_net(root.path(), &setup, workspace.path(), &Network::None);
    assert_eq!(c.start_report().mode, microvm::Start::Cold);
    c.destroy().unwrap();
    let (d_id, d) = start_net(root.path(), &setup, workspace.path(), &Network::None);
    assert_eq!(d.start_report().mode, microvm::Start::Restored);
    d.destroy().unwrap();
    nothing_left(root.path(), &[id, b_id, c_id, d_id]);
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn simultaneous_first_starts_of_a_shape_publish_one_snapshot_and_both_run() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    // The image is built once up front so the race is about the snapshot.
    let (id, warm) = start_net(root.path(), &setup, workspace.path(), &Network::None);
    warm.destroy().unwrap();
    for entry in snapshots(root.path()) {
        fs::remove_dir_all(entry).unwrap();
    }
    let starts: Vec<_> = (0..2)
        .map(|_| {
            let (root, workspace, setup) = (
                root.path().to_path_buf(),
                workspace.path().to_path_buf(),
                setup.clone(),
            );
            std::thread::spawn(move || start_net(&root, &setup, &workspace, &Network::None))
        })
        .collect();
    let mut ids = vec![id];
    for start in starts {
        let (attempt, vm) = start.join().unwrap();
        let ran = vm.exec(&sh("echo ok", 60), &[]).unwrap();
        assert_eq!(text(&ran.stdout), "ok");
        vm.destroy().unwrap();
        ids.push(attempt);
    }
    assert_eq!(snapshots(root.path()).len(), 1);
    nothing_left(root.path(), &ids);
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn removing_a_guest_image_removes_its_snapshots() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (_, vm) = start_net(root.path(), &setup, workspace.path(), &Network::None);
    vm.destroy().unwrap();
    let image = microvm::guest_images(root.path()).remove(0);
    assert!(
        image.bytes > vm_image_bytes(root.path()),
        "the budget counts the snapshot beside the root file system"
    );
    assert_eq!(snapshots(root.path()).len(), 1);
    assert!(microvm::remove_guest_image(root.path(), &image.key));
    assert!(snapshots(root.path()).is_empty());
}

/// The root file system's own size, as the image directory holds it.
fn vm_image_bytes(root: &std::path::Path) -> u64 {
    fs::read_dir(root.join(microvm::DIR).join("images"))
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "ext4"))
        .map(|e| e.metadata().unwrap().len())
        .sum()
}

// ---------------------------------------------------------------- isolation between restored attempts

/// A random marker no file of the guest or the host has any reason to hold.
fn marker() -> String {
    let mut bytes = [0u8; 16];
    std::io::Read::read_exact(&mut fs::File::open("/dev/urandom").unwrap(), &mut bytes).unwrap();
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("sentinel-m06-secret-{hex}")
}

/// The guest-side pattern for any marker [`marker`] makes. The pattern is not a marker itself, so a step that
/// carries it does not match its own search.
const MARKER_PATTERN: &str = "sentinel-m06-secret-[0-9a-f]{32}";

/// Whether `needle` occurs anywhere in the file, read in blocks that overlap by the needle's length.
fn file_holds(path: &std::path::Path, needle: &[u8]) -> bool {
    use std::io::Read as _;
    let mut file = fs::File::open(path).unwrap();
    let mut block = vec![0u8; 8 << 20];
    let mut kept = 0;
    loop {
        let read = file.read(&mut block[kept..]).unwrap();
        if read == 0 {
            return false;
        }
        let end = kept + read;
        if block[..end].windows(needle.len()).any(|w| w == needle) {
            return true;
        }
        kept = (needle.len() - 1).min(end);
        block.copy_within(end - kept..end, 0);
    }
}

fn digest_of(path: &std::path::Path) -> String {
    use std::io::Read as _;
    let mut file = fs::File::open(path).unwrap();
    let mut hasher = blake3::Hasher::new();
    let mut block = vec![0u8; 8 << 20];
    loop {
        let read = file.read(&mut block).unwrap();
        if read == 0 {
            return hasher.finalize().to_hex().to_string();
        }
        hasher.update(&block[..read]);
    }
}

/// The files that make a snapshot and what is in them.
fn snapshot_digests(
    files: [&'static str; 3],
    snapshot: &std::path::Path,
) -> Vec<(&'static str, String)> {
    files
        .into_iter()
        .map(|file| (file, digest_of(&snapshot.join(file))))
        .collect()
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn two_restored_attempts_share_no_writable_state_and_no_secrets() {
    use std::os::unix::fs::MetadataExt as _;
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let (wa, wb) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (_, first) = start_net(root.path(), &setup, wa.path(), &Network::None);
    first.destroy().unwrap();
    let (a_id, a) = start_net(root.path(), &setup, wa.path(), &Network::None);
    assert_eq!(a.start_report().mode, microvm::Start::Restored);
    let snapshot = snapshots(root.path()).remove(0);
    let (state, memory) = saved(&setup);
    let parts = [state, memory, "scratch.ext4"];
    let pristine = snapshot_digests(parts, &snapshot);
    let (b_id, b) = start_net(root.path(), &setup, wb.path(), &Network::None);
    assert_eq!(b.start_report().mode, microvm::Start::Restored);
    assert!(b.start_report().fallback.is_none());

    // Each attempt's scratch disk is a file of its own, not the snapshot's.
    let vms = root.path().join(microvm::DIR).join("vms");
    let scratch = |id: AttemptId| vms.join(id.to_string()).join("scratch.ext4");
    let inodes = [
        fs::metadata(snapshot.join("scratch.ext4")).unwrap().ino(),
        fs::metadata(scratch(a_id)).unwrap().ino(),
        fs::metadata(scratch(b_id)).unwrap().ino(),
    ];
    assert!(
        inodes[0] != inodes[1] && inodes[0] != inodes[2] && inodes[1] != inodes[2],
        "a scratch disk is shared: {inodes:?}"
    );

    // A is given a secret (a file and an environment file, both in guest memory), uses it, and keeps it while B runs.
    let secret = marker();
    let (files, env) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    fs::write(files.path().join("token"), &secret).unwrap();
    fs::write(
        env.path().join("step-0.sh"),
        format!("export TOKEN='{secret}'\n"),
    )
    .unwrap();
    a.deliver_secrets(&[
        (files.path(), "/run/sentinel-secrets"),
        (env.path(), "/run/sentinel-env"),
    ])
    .unwrap();
    let used = a
        .exec(
            &sh(
                ". /run/sentinel-env/step-0.sh; test \"$TOKEN\" = \"$(cat /run/sentinel-secrets/token)\"; \
                 echo \"$TOKEN\" > /tmp/a-copy; echo \"$TOKEN\" > /dev/shm/a-copy; \
                 echo mine-a > /tmp/same; echo mine-a > /dev/shm/same",
                60,
            ),
            &[],
        )
        .unwrap();
    assert_eq!(used.code, Some(0), "{}", text(&used.stderr));

    // B writes the same names with other content, and looks for A's secret and files everywhere it can.
    let mine = b
        .exec(
            &sh("echo mine-b > /tmp/same; echo mine-b > /dev/shm/same", 60),
            &[],
        )
        .unwrap();
    assert_eq!(mine.code, Some(0), "{}", text(&mine.stderr));
    let looked = b
        .exec(
            &sh(
                &format!(
                    "for f in /tmp/a-copy /dev/shm/a-copy; do [ ! -e $f ] || echo \"LEAK $f\"; done; \
                     [ \"$(cat /tmp/same)\" = mine-b ] || echo LEAK tmp-same; \
                     [ \"$(cat /dev/shm/same)\" = mine-b ] || echo LEAK shm-same; \
                     env | grep -c '{MARKER_PATTERN}' || true; \
                     grep -rEsl '{MARKER_PATTERN}' /etc /tmp /run /var /root /dev/shm /job /workspace || true; \
                     echo looked"
                ),
                120,
            ),
            &[],
        )
        .unwrap();
    assert_eq!(
        text(&looked.stdout),
        "0\nlooked",
        "B saw A's state or secret: {}{}",
        text(&looked.stdout),
        text(&looked.stderr)
    );
    // A's own state is intact, B's writes did not reach it.
    let own = a
        .exec(&sh("cat /tmp/same /dev/shm/same /tmp/a-copy", 60), &[])
        .unwrap();
    assert_eq!(text(&own.stdout), format!("mine-a\nmine-a\n{secret}"));

    // While A still holds the secret in its memory, the snapshot's files are what they were: the guest memory
    // is a private mapping, so no page A dirtied went back to the file, and the disk A writes is a clone.
    assert_eq!(snapshot_digests(parts, &snapshot), pristine);
    for file in parts {
        assert!(
            !file_holds(&snapshot.join(file), secret.as_bytes()),
            "A's secret is in the snapshot's {file}"
        );
    }
    a.retract_secrets().unwrap();
    a.destroy().unwrap();
    b.destroy().unwrap();

    // A later restore of the same snapshot starts from the pristine state: nothing of A or B.
    let (c_id, c) = start_net(root.path(), &setup, wa.path(), &Network::None);
    assert_eq!(c.start_report().mode, microvm::Start::Restored);
    let fresh = c
        .exec(
            &sh(
                &format!(
                    "for f in /tmp/same /dev/shm/same /tmp/a-copy; do [ ! -e $f ] || echo \"LEAK $f\"; done; \
                     grep -rEsl '{MARKER_PATTERN}' /etc /tmp /run /var /root /dev/shm /job /workspace || true; \
                     echo clean"
                ),
                120,
            ),
            &[],
        )
        .unwrap();
    assert_eq!(text(&fresh.stdout), "clean", "{}", text(&fresh.stderr));
    c.destroy().unwrap();
    assert_eq!(snapshot_digests(parts, &snapshot), pristine);
    nothing_left(root.path(), &[a_id, b_id, c_id]);
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_snapshot_restores_after_the_data_directory_moved() {
    let setup = setup();
    pull();
    let parent = tempfile::tempdir().unwrap();
    let (before, after) = (parent.path().join("before"), parent.path().join("after"));
    fs::create_dir(&before).unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (a_id, a) = start_net(&before, &setup, workspace.path(), &Network::None);
    a.destroy().unwrap();
    assert_eq!(snapshots(&before).len(), 1);

    // The whole data directory (guest image, initramfs and snapshot) now lives at another path.
    fs::rename(&before, &after).unwrap();
    let (b_id, b) = start_net(&after, &setup, workspace.path(), &Network::None);
    let report = b.start_report().clone();
    assert_eq!(report.mode, microvm::Start::Restored, "{report:?}");
    assert!(
        report.fallback.is_none(),
        "the moved snapshot was not used as it was: {report:?}"
    );
    assert_eq!(snapshots(&after).len(), 1);
    let ran = b
        .exec(&sh("echo restored-after-the-move", 60), &[])
        .unwrap();
    assert_eq!(text(&ran.stdout), "restored-after-the-move");
    b.destroy().unwrap();
    nothing_left(&after, &[a_id, b_id]);
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_changed_agent_or_kernel_makes_a_new_snapshot_and_never_a_stale_hit() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (a_id, a) = start_net(root.path(), &setup, workspace.path(), &Network::None);
    a.destroy().unwrap();
    assert_eq!(snapshots(root.path()).len(), 1);

    // An agent with other bytes is another initramfs and so another snapshot.
    let mut changed = setup.clone();
    changed.agent = scratch.path().join("agent");
    let mut bytes = fs::read(&setup.agent).unwrap();
    bytes.push(0);
    fs::write(&changed.agent, bytes).unwrap();
    fs::set_permissions(
        &changed.agent,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    let (b_id, b) = start_net(root.path(), &changed, workspace.path(), &Network::None);
    assert_eq!(
        b.start_report().mode,
        microvm::Start::Cold,
        "a changed agent restored the old snapshot: {:?}",
        b.start_report()
    );
    b.destroy().unwrap();
    assert_eq!(snapshots(root.path()).len(), 2);

    // A kernel file that is not the one the snapshot was taken with is a miss as well.
    let mut other = setup.clone();
    other.kernel = scratch.path().join("vmlinux");
    fs::copy(&setup.kernel, &other.kernel).unwrap();
    let (c_id, c) = start_net(root.path(), &other, workspace.path(), &Network::None);
    assert_eq!(
        c.start_report().mode,
        microvm::Start::Cold,
        "a different kernel file restored the old snapshot: {:?}",
        c.start_report()
    );
    c.destroy().unwrap();
    assert_eq!(snapshots(root.path()).len(), 3);

    // And the original setup still finds its own.
    let (d_id, d) = start_net(root.path(), &setup, workspace.path(), &Network::None);
    assert_eq!(d.start_report().mode, microvm::Start::Restored);
    d.destroy().unwrap();

    // A worker that starts with the changed agent keeps only what that one uses: its snapshot and its initramfs.
    assert_eq!(microvm::remove_former(root.path(), &changed).unwrap(), 3);
    assert_eq!(snapshots(root.path()).len(), 1);
    let (e_id, e) = start_net(root.path(), &changed, workspace.path(), &Network::None);
    assert_eq!(e.start_report().mode, microvm::Start::Restored);
    e.destroy().unwrap();
    nothing_left(root.path(), &[a_id, b_id, c_id, d_id, e_id]);
}

/// Only what the guest wrote is in the file, and a guest that starts from it finds the rest of its memory zeroed.
#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_snapshot_is_as_small_as_what_its_guest_touched_and_the_rest_of_the_memory_works() {
    use std::os::unix::fs::MetadataExt as _;
    let setup = setup();
    pull();
    for gib in [4, 12] {
        let root = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let limits = Limits {
            cpu_millis: 2000,
            memory_bytes: gib << 30,
            ..limits()
        };
        let start = || start_with(root.path(), &setup, workspace.path(), &[], limits).1;
        start().destroy().unwrap();
        let mem = snapshots(root.path()).remove(0).join(saved(&setup).1);
        let meta = fs::metadata(&mem).unwrap();
        let held = meta.blocks() * 512;
        eprintln!("{gib} GiB: {} MiB of {}", held >> 20, meta.len() >> 20);
        assert!(meta.len() >= gib << 30);
        assert!(held < 1 << 30, "{held}");
        let vm = start();
        assert_eq!(vm.start_report().mode, microvm::Start::Restored);
        eprintln!("restored: {:?}", vm.start_report());
        // `tail` holds all of it, which is more than the template ever touched, so in pages that are holes in the file.
        let ran = vm
            .exec(
                &sh(
                    "p() { yes 0123456789abcde | head -c 1073741824; }; \
                     [ \"$(p | tail -c 1073741824 | md5sum)\" = \"$(p | md5sum)\" ] && echo same",
                    120,
                ),
                &[],
            )
            .unwrap();
        assert_eq!(text(&ran.stdout), "same", "{}", text(&ran.stderr));
        vm.destroy().unwrap();
    }
}

/// The worker does not leave the VM of a snapshot that is being made behind.
#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_worker_that_ends_takes_the_snapshot_being_made_with_it() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let executor = sentinel_worker::executor::Executor::start(
        root.path().into(),
        WorkerId::new(),
        |_| {},
        false,
    )
    .unwrap();
    let vm = Vm::start(
        root.path(),
        &setup,
        WorkerId::new(),
        AttemptId::new(),
        IMAGE,
        limits(),
        workspace.path(),
        &[],
        &Store::Shared,
        Network::None,
    )
    .unwrap();
    assert_eq!(vm.start_report().mode, microvm::Start::Cold);
    vm.destroy().unwrap();
    // While it boots: the VM is there, or its directory is about to be.
    std::thread::sleep(Duration::from_millis(150));
    let making = microvm::owned(root.path());
    let began = Instant::now();
    executor.shutdown(Duration::from_secs(10));
    eprintln!("{making:?} ended after {:?}", began.elapsed());
    assert_eq!(making.len(), 1, "the template was not caught at work");
    nothing_left(root.path(), &making);
    assert!(snapshots(root.path()).is_empty());
}

// ---------------------------------------------------------------- network

/// A listener the guest must never reach; it records whether anything connected.
fn listener(addr: &str) -> (std::net::TcpListener, std::net::SocketAddr) {
    let listener = std::net::TcpListener::bind(format!("{addr}:0")).unwrap();
    listener.set_nonblocking(true).unwrap();
    let bound = listener.local_addr().unwrap();
    (listener, bound)
}

fn connects(vm: &Vm, host: &str, port: u16) -> bool {
    let exit = vm
        .exec(&sh(&format!("nc -w 2 {host} {port} < /dev/null"), 30), &[])
        .unwrap();
    exit.code == Some(0)
}

fn egress_target() -> (String, u16) {
    let target =
        std::env::var("SENTINEL_MICROVM_EGRESS_TARGET").unwrap_or_else(|_| "1.1.1.1:443".into());
    let (host, port) = target.rsplit_once(':').unwrap();
    (host.to_owned(), port.parse().unwrap())
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn the_rules_are_accepted_by_nft() {
    require_kvm_host();
    let dir = tempfile::tempdir().unwrap();
    let host = microvm::net::host_addresses().unwrap();
    let guard = microvm::net::Guard {
        link: vec![
            "198.51.100.9:7443".parse().unwrap(),
            "127.0.0.1:9000".parse().unwrap(),
        ]
        .into(),
        private: [microvm::net::Net::private("10.20.0.0/16").unwrap()].into(),
    };
    let rules = microvm::net::Policy::new(&host, &guard).guest_rules();
    let file = dir.path().join("egress.nft");
    fs::write(&file, &rules).unwrap();
    let out = sentinel_worker::podman::command()
        .args(["unshare", "unshare", "--net", "nft", "-c", "-f"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "nft refused the rules: {}\n{rules}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_guest_without_egress_has_no_network_interface() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (id, vm) = start_net(root.path(), &setup, workspace.path(), &Network::None);
    let exit = vm.exec(&sh("ls /sys/class/net", 30), &[]).unwrap();
    assert_eq!(text(&exit.stdout), "lo", "{}", text(&exit.stderr));
    assert!(!connects(&vm, "1.1.1.1", 443));
    vm.destroy().unwrap();
    nothing_left(root.path(), &[id]);
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_granted_guest_reaches_out_but_not_the_host_the_link_or_metadata() {
    let setup = setup();
    pull();
    // What the guest must not reach: a service on loopback, one on each non-loopback address of the host, and
    // the worker's own link endpoint (here a listener standing for the controller).
    let (loopback, loopback_addr) = listener("127.0.0.1");
    let (link, link_addr) = listener("127.0.0.1");
    let network = Network::Egress(microvm::net::Guard {
        link: vec![link_addr].into(),
        ..Default::default()
    });
    let mut watched = vec![loopback, link];
    let mut targets = vec![
        ("127.0.0.1".to_owned(), loopback_addr.port()),
        ("127.0.0.1".to_owned(), link_addr.port()),
    ];
    for address in microvm::net::host_addresses().unwrap() {
        if address.is_loopback() {
            continue;
        }
        let (l, bound) = listener(&address.to_string());
        watched.push(l);
        targets.push((address.to_string(), bound.port()));
    }
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (id, vm) = start_net(root.path(), &setup, workspace.path(), &network);
    let net = vm
        .exec(&sh("ip -4 -o addr show eth0; ip route", 30), &[])
        .unwrap();
    eprintln!("guest network:\n{}", text(&net.stdout));
    for (host, port) in &targets {
        assert!(
            !connects(&vm, host, *port),
            "the guest reached {host}:{port}"
        );
    }
    // The namespace's own side of the tap and the link-local range with the metadata endpoints.
    for (host, port) in [
        ("10.211.0.1", 22u16),
        ("169.254.169.254", 80),
        ("169.254.170.2", 80),
    ] {
        assert!(
            !connects(&vm, host, port),
            "the guest reached {host}:{port}"
        );
    }
    for listener in &watched {
        assert!(
            listener.accept().is_err(),
            "something connected to a service the guest must not reach"
        );
    }
    // Egress works where granted: a name resolves and a public address answers.
    let (host, port) = egress_target();
    assert!(connects(&vm, &host, port), "no egress to {host}:{port}");
    let dns = vm.exec(&sh("nslookup example.com", 30), &[]).unwrap();
    assert_eq!(
        dns.code,
        Some(0),
        "{}{}",
        text(&dns.stdout),
        text(&dns.stderr)
    );
    vm.destroy().unwrap();
    nothing_left(root.path(), &[id]);
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_restored_guest_keeps_its_network_and_its_policy() {
    let setup = setup();
    pull();
    let (link, link_addr) = listener("127.0.0.1");
    let network = Network::Egress(microvm::net::Guard {
        link: vec![link_addr].into(),
        ..Default::default()
    });
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (a_id, a) = start_net(root.path(), &setup, workspace.path(), &network);
    a.destroy().unwrap();
    let (b_id, b) = start_net(root.path(), &setup, workspace.path(), &network);
    assert_eq!(
        b.start_report().mode,
        microvm::Start::Restored,
        "{:?}",
        b.start_report()
    );
    let (host, port) = egress_target();
    assert!(connects(&b, &host, port), "no egress after a restore");
    assert!(!connects(&b, "127.0.0.1", link_addr.port()));
    assert!(link.accept().is_err());
    b.destroy().unwrap();
    nothing_left(root.path(), &[a_id, b_id]);
}

// ---------------------------------------------------------------- the boundary, probed from inside

/// The pids of a VM's network namespace holder, as the launch script recorded them (see [`network_pids`]).
fn netns_id(root: &std::path::Path, attempt: AttemptId) -> String {
    let pid = network_pids(root, attempt)[0];
    fs::read_link(format!("/proc/{pid}/ns/net"))
        .unwrap()
        .to_string_lossy()
        .into_owned()
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn two_granted_guests_share_no_network_and_cannot_reach_each_other() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let (wa, wb) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a_id, a) = start_net(
        root.path(),
        &setup,
        wa.path(),
        &Network::Egress(Default::default()),
    );
    let (b_id, b) = start_net(
        root.path(),
        &setup,
        wb.path(),
        &Network::Egress(Default::default()),
    );
    // Two VMs, two network namespaces: the same guest address in each is a different host to the other.
    assert_ne!(
        netns_id(root.path(), a_id),
        netns_id(root.path(), b_id),
        "two VMs share a network namespace"
    );
    for vm in [&a, &b] {
        let addr = vm.exec(&sh("ip -4 -o addr show eth0", 30), &[]).unwrap();
        assert!(
            text(&addr.stdout).contains("10.211.0.2/30"),
            "{}",
            text(&addr.stdout)
        );
    }

    // B listens on all its addresses (in the background: a guest runs one step at a time); A tries every address
    // either of them has; then B proves with a connection of its own that the listener was up the whole time.
    let up = b
        .exec(
            &sh(
                "nohup timeout 60 nc -l -p 9000 > /tmp/heard 2>/dev/null < /dev/null & sleep 1; echo up",
                30,
            ),
            &[],
        )
        .unwrap();
    assert_eq!(text(&up.stdout), "up", "{}", text(&up.stderr));
    for target in ["10.211.0.2", "10.211.0.1"] {
        let sent = a
            .exec(
                &sh(
                    &format!("echo from-a | nc -w 2 {target} 9000 && echo SENT || echo REFUSED"),
                    30,
                ),
                &[],
            )
            .unwrap();
        assert!(
            text(&sent.stdout).ends_with("REFUSED"),
            "A reached {target}:9000: {}",
            text(&sent.stdout)
        );
    }
    let before = b.exec(&sh("cat /tmp/heard", 30), &[]).unwrap();
    assert_eq!(text(&before.stdout), "", "B's listener heard A");
    let control = b
        .exec(
            &sh(
                "echo control | nc -w 2 127.0.0.1 9000; sleep 1; cat /tmp/heard",
                30,
            ),
            &[],
        )
        .unwrap();
    assert_eq!(
        text(&control.stdout),
        "control",
        "the listener was not up: {}",
        text(&control.stderr)
    );
    a.destroy().unwrap();
    b.destroy().unwrap();
    nothing_left(root.path(), &[a_id, b_id]);
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_granted_guest_reaches_no_controller_or_control_service_on_the_worker_host() {
    let setup = setup();
    pull();
    // A controller on the worker's own host, listening on every address: the API, the link port and the
    // worker's admin socket's TCP stand-ins. The link endpoint is the one the worker would be configured with.
    let control = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    control.set_nonblocking(true).unwrap();
    let port = control.local_addr().unwrap().port();
    let hosts: Vec<std::net::Ipv4Addr> = microvm::net::host_addresses().unwrap();
    let link = hosts
        .iter()
        .find(|a| !a.is_loopback())
        .copied()
        .unwrap_or(std::net::Ipv4Addr::LOCALHOST);
    let network = Network::Egress(microvm::net::Guard {
        link: vec![std::net::SocketAddr::from((link, port))].into(),
        ..Default::default()
    });
    let control6 = std::net::TcpListener::bind("[::1]:0").ok();
    if let Some(listener) = &control6 {
        listener.set_nonblocking(true).unwrap();
    }

    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (id, vm) = start_net(root.path(), &setup, workspace.path(), &network);
    for host in &hosts {
        assert!(
            !connects(&vm, &host.to_string(), port),
            "the guest reached the control service at {host}:{port}"
        );
    }
    // The guest has no IPv6 address or route at all.
    let v6 = vm
        .exec(
            &sh(
                "ip -6 -o addr | grep -c global || true; ip -6 route | grep -c default || true",
                30,
            ),
            &[],
        )
        .unwrap();
    let lines: Vec<String> = text(&v6.stdout).lines().map(str::to_owned).collect();
    assert_eq!(
        lines[..2],
        ["0", "0"],
        "the guest has IPv6 routing: {lines:?}"
    );
    if let Some(listener) = &control6 {
        let port6 = listener.local_addr().unwrap().port();
        assert!(
            !connects(&vm, "::1", port6),
            "the guest reached a service on the host's IPv6 loopback"
        );
        assert!(listener.accept().is_err());
    }
    // The namespace's own side of the link answers nothing on any port a worker or controller commonly uses.
    for probe in [22u16, 80, 443, 7443, 8080, port] {
        assert!(
            !connects(&vm, "10.211.0.1", probe),
            "the guest reached its gateway's port {probe}"
        );
    }
    assert!(
        control.accept().is_err(),
        "something connected to the control service the guest must not reach"
    );
    vm.destroy().unwrap();
    nothing_left(root.path(), &[id]);
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_guest_reaches_only_the_private_networks_that_are_named() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let network = Network::Egress(microvm::net::Guard {
        private: [microvm::net::Net::private(neighbour::NAMED).unwrap()].into(),
        ..Default::default()
    });
    let (id, vm) = start_net(root.path(), &setup, workspace.path(), &network);
    let holder = network_pids(root.path(), id)[0];
    let beside = tempfile::tempdir().unwrap();
    let _neighbour = Neighbour::of(beside.path(), IMAGE, holder);
    assert!(connects(&vm, neighbour::IN_NAMED, neighbour::PORT));
    assert!(!connects(&vm, neighbour::IN_OTHER, neighbour::PORT));
    vm.destroy().unwrap();
    nothing_left(root.path(), &[id]);
}

/// What a job step can observe of its network, one `key=verdict` per probe, the same script in a container and in a guest.
fn network_view(
    run: &dyn Fn(&str) -> String,
    loopback_port: u16,
    egress: &(String, u16),
) -> Vec<String> {
    let script = format!(
        "nics=$(ls /sys/class/net | grep -vx lo | wc -l); echo nics=$nics; \
         if ip route | grep -q '^default'; then echo route=yes; else echo route=no; fi; \
         gw=$(ip route | awk '/^default/ {{print $3}}'); \
         try() {{ if nc -w 2 \"$1\" \"$2\" </dev/null >/dev/null 2>&1; then echo \"$3=reached\"; else echo \"$3=refused\"; fi; }}; \
         try 127.0.0.1 {loopback_port} loopback; \
         if [ -n \"$gw\" ]; then try \"$gw\" {loopback_port} gateway; else echo gateway=none; fi; \
         try 169.254.169.254 80 metadata; \
         try {} {} egress",
        egress.0, egress.1
    );
    run(&script).lines().map(str::to_owned).collect()
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn the_container_and_the_microvm_job_networks_agree() {
    let setup = setup();
    pull();
    let (loopback, loopback_addr) = listener("127.0.0.1");
    let port = loopback_addr.port();
    let egress = egress_target();
    let temp = tempfile::tempdir().unwrap();
    let mut views = Vec::new();
    for network in [Network::None, Network::Egress(Default::default())] {
        // The container.
        let attempt = AttemptId::new();
        let ws = sentinel_worker::workspace::Workspace::create(temp.path(), attempt).unwrap();
        let container = podman::Container::start(
            temp.path(),
            WorkerId::new(),
            attempt,
            IMAGE,
            Limits {
                cpu_millis: 500,
                memory_bytes: 128 << 20,
                pids: 64,
                disk_bytes: 0,
                lifetime_secs: 0,
            },
            ws.path(),
            &[],
            &Store::Shared,
            network.clone(),
        )
        .unwrap();
        let in_container = network_view(
            &|script| {
                let exit = container.exec(&sh(script, 60), &[]).unwrap();
                assert_eq!(exit.code, Some(0), "{}", text(&exit.stderr));
                text(&exit.stdout)
            },
            port,
            &egress,
        );
        container
            .destroy_within(podman::PATIENT_REMOVE_TIMEOUT)
            .unwrap();

        // The guest.
        let root = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let (id, vm) = start_net(root.path(), &setup, workspace.path(), &network);
        let in_guest = network_view(
            &|script| {
                let exit = vm.exec(&sh(script, 60), &[]).unwrap();
                assert_eq!(exit.code, Some(0), "{}", text(&exit.stderr));
                text(&exit.stdout)
            },
            port,
            &egress,
        );
        vm.destroy().unwrap();
        nothing_left(root.path(), &[id]);
        eprintln!("{network:?}: container {in_container:?}, guest {in_guest:?}");
        assert_eq!(
            in_container, in_guest,
            "the container and the guest see different job networks under {network:?}"
        );
        views.push(in_guest);
    }
    // And the views are what the policy says: nothing without a grant, a route out but no host, link or metadata with one.
    assert_eq!(
        views[0],
        [
            "nics=0",
            "route=no",
            "loopback=refused",
            "gateway=none",
            "metadata=refused",
            "egress=refused"
        ]
    );
    assert_eq!(views[1][0], "nics=1");
    assert_eq!(
        views[1][1..],
        [
            "route=yes",
            "loopback=refused",
            "gateway=refused",
            "metadata=refused",
            "egress=reached"
        ]
    );
    assert!(loopback.accept().is_err());
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_guest_cannot_write_past_its_declared_scratch_disk() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    // `limits()` declares 1 GiB of disk: the guest's writable layer is a scratch image of that size, so the
    // write below runs out of room inside the guest and no host-side guard is involved.
    let (_, vm) = start(root.path(), &setup, workspace.path(), &[]);
    let exit = vm
        .exec(
            &sh(
                "dd if=/dev/zero of=/workspace/big bs=1M count=1600 2>&1",
                120,
            ),
            &[],
        )
        .unwrap();
    assert_ne!(exit.code, Some(0), "{}", text(&exit.stdout));
    assert!(
        text(&exit.stdout).contains("No space left on device"),
        "{}",
        text(&exit.stdout)
    );
    let _ = vm.destroy();
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_guest_tmp_is_sized_to_the_declared_disk_and_cannot_pass_it() {
    let setup = setup();
    pull();
    let root = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    // 2 GiB of disk and 3 GiB of memory: the old fixed 1 GiB /tmp would be half the disk the job declared. The
    // tmpfs follows the scratch disk (a little less after ext4's own metadata) and cannot pass it, so the 2.5 GiB
    // write below is refused by /tmp itself, before the memory limit is reached.
    let (_, vm) = start_with(
        root.path(),
        &setup,
        workspace.path(),
        &[],
        Limits {
            memory_bytes: 3 << 30,
            disk_bytes: 2 << 30,
            ..limits()
        },
    );
    let size = vm
        .exec(
            &sh("df -B1 /tmp | tail -n 1 | tr -s ' ' | cut -d' ' -f2", 60),
            &[],
        )
        .unwrap();
    let size: u64 = text(&size.stdout).parse().unwrap();
    assert!(size > 3 << 29, "a fixed 1 GiB /tmp is back: {size}");
    assert!(
        size <= 2 << 30,
        "/tmp is larger than the declared disk: {size}"
    );
    let exit = vm
        .exec(
            &sh("dd if=/dev/zero of=/tmp/big bs=1M count=2560 2>&1", 300),
            &[],
        )
        .unwrap();
    assert_ne!(exit.code, Some(0), "{}", text(&exit.stdout));
    assert!(
        text(&exit.stdout).contains("No space left on device"),
        "{}",
        text(&exit.stdout)
    );
    let _ = vm.destroy();
}
