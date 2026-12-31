#![cfg(target_os = "linux")]

//! The runner sandbox on a container runtime: one container per lease, the runner's only interface to its
//! configuration is its standard input, nothing of that configuration reaches a host path the worker manages, and
//! what a granted sandbox can reach.
//!
//! Ignored by default: a run needs `SENTINEL_PODMAN_TESTS=1` (as the other sandbox suites do), the guest's test
//! `SENTINEL_MICROVM_TESTS=1` and that suite's settings, and the tests of the real listener `SENTINEL_RUNNER_IMAGE` naming a digest-pinned runner image the runtime already holds, because
//! [`Plan`] pulls never. The others build an image whose runner is a script of the test.

#[path = "support/monitor.rs"]
mod monitor;

use std::{
    assert_matches, fs,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};

use sentinel_core::{RunnerLeaseId, WorkerId};
use sentinel_worker::{
    microvm::{self, net},
    podman::{self, Limits, Network},
    runner::{Image, MAX_CONFIG_BYTES, Plan, Policy, START, Sandbox, guest},
};

/// The canary this suite looks for in every sink. It is the marker a real answer would carry: a fake
/// configuration is still a credential-shaped value, so how far it travels is the question.
const MARKER: &str = "SENTINEL-RUNNER-CANARY-marker-9137";

fn require_podman() {
    assert!(
        std::env::var_os("SENTINEL_PODMAN_TESTS").is_some(),
        "set SENTINEL_PODMAN_TESTS=1 as a rootless Podman account"
    );
}

/// The image the operator pinned, and only a pinned one: a tag is refused before anything is created.
fn image() -> Image {
    let reference = std::env::var_os("SENTINEL_RUNNER_IMAGE")
        .expect("set SENTINEL_RUNNER_IMAGE to a digest-pinned runner image");
    let reference = reference.to_string_lossy();
    let image = Image::parse(&reference)
        .unwrap_or_else(|| panic!("SENTINEL_RUNNER_IMAGE is not pinned by digest: {reference}"));
    // `--pull never` is the plan's: a worker runs an image it already holds, so a suite that would
    // have to pull is not running the sandbox a worker runs.
    assert!(
        sentinel_worker::podman::command()
            .args(["image", "exists"])
            .arg(image.as_str())
            .status()
            .is_ok_and(|status| status.success()),
        "the runtime does not hold {}; pull it first",
        image.as_str()
    );
    image
}

fn plan(root: &Path, image: &Image) -> Plan {
    planned(root, image, Network::None)
}

const DISK_BYTES: u64 = 64 << 20;

fn planned(root: &Path, image: &Image, network: Network) -> Plan {
    Plan::new(
        root,
        WorkerId::new(),
        RunnerLeaseId::new(),
        image,
        Limits {
            cpu_millis: 1_000,
            memory_bytes: 1 << 30,
            pids: 256,
            // No `--ulimit fsize`: the listener's own .NET runtime sizes a file on startup and dies of
            // SIGXFSZ under any file-size cap a disk budget would state.
            disk_bytes: DISK_BYTES,
            lifetime_secs: 120,
        },
        network,
    )
    .expect("a runner sandbox is planned from a lease")
}

/// A configuration the listener accepts as base64 and then cannot use, so it ends by itself instead
/// of retrying a server that does not exist: one encoded file the JIT reader materializes into the
/// runner's installation directory, carrying the marker, and no settings at all.
fn configuration() -> Vec<u8> {
    let body = format!("{{\"sentinel-runner\":\"{}\"}}", base64(MARKER.as_bytes()));
    base64(body.as_bytes()).into_bytes()
}

/// Standard base64 with padding, which is what the runner's `--jitconfig` takes.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let n = group
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, byte)| n | (u32::from(*byte) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= group.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 0x3f) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Whether the runtime holds a container of that name: `podman container exists` answers 0 when it
/// does and 1 when it does not, and any other answer counts as present so a broken runtime is never
/// read as a clean teardown.
fn present(name: &str) -> bool {
    !sentinel_worker::podman::command()
        .args(["container", "exists", name])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.code() == Some(1))
}

fn inspect(name: &str, format: &str) -> String {
    let output = sentinel_worker::podman::command()
        .args(["inspect", "--format", format, "--", name])
        .output()
        .expect("podman inspect runs");
    String::from_utf8_lossy_owned(output.stdout)
}

/// Whether any file below `dir` holds `needle`: the whole lease directory is one sink, and a file the
/// job wrote is as much of one as a file the worker wrote.
fn contains(dir: &Path, needle: &str) -> Option<PathBuf> {
    let mut pending = vec![dir.to_path_buf()];
    while let Some(path) = pending.pop() {
        let Ok(entries) = fs::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => pending.push(path),
                Ok(_) => {
                    if fs::read(&path).is_ok_and(|bytes| {
                        bytes
                            .windows(needle.len())
                            .any(|window| window == needle.as_bytes())
                    }) {
                        return Some(path);
                    }
                }
                Err(_) => continue,
            }
        }
    }
    None
}

/// Removes what a failed assertion left: a sandbox's teardown is the thing under test, so a panic
/// must not leave the container or the directory for the next run.
struct Lease(String, PathBuf);

impl Drop for Lease {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = podman::remove_named(&self.0, &podman::Store::Shared);
            let _ = fs::remove_dir_all(&self.1);
        }
    }
}

#[test]
#[ignore = "needs rootless Podman and a pulled runner image: SENTINEL_PODMAN_TESTS=1, SENTINEL_RUNNER_IMAGE"]
fn a_runner_sandbox_runs_once_and_leaves_nothing_behind() {
    require_podman();
    let image = image();
    let temp = tempfile::tempdir().unwrap();
    // As the worker does before it takes an offer: the first container of the image waits for a copy of it.
    let policy = Policy {
        image: Some(image.clone()),
        ..Policy::default()
    };
    policy.prepare(temp.path(), WorkerId::new()).unwrap();
    let plan = plan(temp.path(), &image);
    let _lease = Lease(plan.name().to_owned(), plan.dir().to_path_buf());
    let config = configuration();
    let cancel = AtomicBool::new(false);

    // The container exists while the runner runs, and neither its environment nor its command line
    // carries the configuration: those are the two sinks a process listing would expose.
    let outcome = std::thread::scope(|scope| {
        let start = scope.spawn(|| plan.start(&config, &cancel));
        let deadline = Instant::now() + Duration::from_secs(60);
        while !present(plan.name()) {
            assert!(Instant::now() < deadline, "the container was never created");
            std::thread::sleep(Duration::from_millis(10));
        }
        for (field, format) in [
            ("environment", "{{json .Config.Env}}"),
            ("command", "{{json .Config.Cmd}}"),
            ("arguments", "{{json .Args}}"),
        ] {
            let seen = inspect(plan.name(), format);
            assert!(
                !seen.contains(MARKER),
                "the sandbox's {field} holds the configuration: {seen}"
            );
        }
        start.join().unwrap()
    });

    // The run ends by itself, with a code, and nobody killing it: the configuration is one the
    // listener cannot use, which is the honest fake — a plausible one has it retrying a server that
    // does not exist until the sandbox's lifetime ends it.
    let exit = outcome.expect("the runner sandbox starts and its runner ends");
    assert!(!exit.canceled, "{exit:?}");
    assert_matches!(exit.code, Some(code) if code != 0, "the runner did not end with a failure of its own: {exit:?}");

    // `--rm` removed it with the runner, so nothing outlives the lease.
    assert!(!present(plan.name()), "the container outlived its runner");
    if let Some(path) = contains(plan.dir(), MARKER) {
        panic!("the configuration reached {}", path.display());
    }
    let dir = plan.dir().to_path_buf();
    plan.destroy().expect("the sandbox is torn down");
    assert!(!dir.exists(), "the lease directory outlived the sandbox");
    assert!(!present(plan.name()), "the container outlived its teardown");
}

#[test]
#[ignore = "needs rootless Podman and a pulled runner image: SENTINEL_PODMAN_TESTS=1, SENTINEL_RUNNER_IMAGE"]
fn a_configuration_over_the_workers_bound_is_refused_before_anything_exists() {
    require_podman();
    let image = image();
    let temp = tempfile::tempdir().unwrap();
    let plan = plan(temp.path(), &image);
    let cancel = AtomicBool::new(false);
    for config in [Vec::new(), vec![b'A'; MAX_CONFIG_BYTES + 1]] {
        let refused = plan.start(&config, &cancel);
        let bytes = config.len();
        assert!(refused.is_err(), "a {bytes}-byte configuration was started");
        assert!(
            !present(plan.name()),
            "a refused configuration made a container"
        );
        assert!(
            !plan.dir().exists(),
            "a refused {bytes}-byte configuration made a directory"
        );
    }
}

const BASE: &str = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";

/// An image that keeps the contract of the runner image, or as `root` of the guest image, with `script` for its runner.
struct Scripted {
    tag: String,
    image: Image,
}

impl Scripted {
    fn build(user: &str, script: &str) -> Scripted {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("sentinel-runner"),
            format!("#!/bin/sh\ncat >/dev/null\ncd /home/runner/_work\n{script}\n"),
        )
        .unwrap();
        fs::write(
            dir.path().join("Containerfile"),
            format!(
                "FROM {BASE}\nRUN adduser -D -u 1001 runner && mkdir /home/runner/_work /home/runner/_diag \
                 && chown -R runner /home/runner\nCOPY --chmod=0755 sentinel-runner {START}\n\
                 COPY --chmod=0755 sentinel-runner {}\nUSER {user}\n",
                guest::START
            ),
        )
        .unwrap();
        Scripted::tagged(&["build", "-q"], dir.path())
    }

    /// Builds what `build` says from the context, under a name of its own.
    fn tagged(build: &[&str], context: &Path) -> Scripted {
        let tag = format!("localhost/sentinel-test-runner:{}", RunnerLeaseId::new());
        let podman = |args: &[&str]| {
            let out = sentinel_worker::podman::command()
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "podman {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        podman(&[build, &["-t", &tag, context.to_str().unwrap()]].concat());
        let digest = podman(&["image", "inspect", "--format", "{{.Digest}}", &tag]);
        let name = tag.rsplit_once(':').unwrap().0;
        let image = Image::parse(&format!("{name}@{digest}")).unwrap();
        Scripted { tag, image }
    }
}

impl Drop for Scripted {
    fn drop(&mut self) {
        let _ = sentinel_worker::podman::command()
            .args(["rmi", "-f", &self.tag])
            .output();
    }
}

/// Runs the plan and returns what its runner wrote to `result`, by the first word of each line.
fn results(plan: &Plan) -> std::collections::HashMap<String, String> {
    let _lease = Lease(plan.name().to_owned(), plan.dir().to_path_buf());
    let exit = plan
        .start(b"configuration", &AtomicBool::new(false))
        .expect("the sandbox starts and its runner ends");
    assert_eq!(exit.code, Some(0), "{exit:?}");
    let text = fs::read_to_string(plan.dir().join("work").join("result")).unwrap();
    plan.destroy().unwrap();
    text.lines()
        .filter_map(|line| line.split_once(' '))
        .map(|(what, how)| (what.to_owned(), how.to_owned()))
        .collect()
}

/// The rules as a sandbox gets them, for a host with IPv4 and IPv6 endpoints, are ones nft takes.
#[test]
#[ignore = "needs rootless Podman and nft: SENTINEL_PODMAN_TESTS=1"]
fn the_generated_rules_are_accepted_by_nft() {
    require_podman();
    let temp = tempfile::tempdir().unwrap();
    for (link, private) in [
        (Vec::new(), Vec::new()),
        (
            vec![
                "198.51.100.9:7443".parse().unwrap(),
                "[2001:db8::1]:7443".parse().unwrap(),
            ],
            vec![
                net::Net::private("10.0.0.0/8").unwrap(),
                net::Net::private("10.20.0.0/16").unwrap(),
            ],
        ),
    ] {
        let guard = net::Guard {
            link: link.into(),
            private: private.into(),
        };
        let host = net::host_addresses().unwrap();
        let rules = temp.path().join("rules.nft");
        fs::write(&rules, net::Policy::new(&host, &guard).container_rules()).unwrap();
        let out = sentinel_worker::podman::command()
            .args(["unshare", "unshare", "--net", "nft", "-c", "-f"])
            .arg(&rules)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "nft refused the rules: {}\n{}",
            String::from_utf8_lossy(&out.stderr),
            fs::read_to_string(&rules).unwrap()
        );
    }
}

/// A granted sandbox resolves names and reaches the outside, and reaches neither the host, the controller link nor a
/// metadata address, over IPv4 or IPv6.
#[test]
#[ignore = "needs rootless Podman, nft and an outbound network: SENTINEL_PODMAN_TESTS=1"]
fn a_granted_sandbox_reaches_github_and_nothing_of_the_host() {
    require_podman();
    // A service on every address of the host, as a neighbour of the worker would have.
    let service = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port = service.local_addr().unwrap().port();
    let hosts: Vec<String> = net::host_addresses()
        .unwrap()
        .into_iter()
        .filter(|address| !address.is_loopback())
        .map(|address| address.to_string())
        .collect();
    assert!(!hosts.is_empty(), "the host has an address to protect");
    let mut script = String::from(
        "probe() { if nc -w 4 \"$2\" \"$3\" </dev/null 2>/dev/null; then echo \"$1 open\"; else echo \"$1 closed\"; fi >>result; }\n\
         nslookup github.com >/dev/null 2>&1 && echo 'dns works' >>result\n\
         probe github github.com 443\n\
         probe loopback 127.0.0.1 PORT\n\
         probe metadata 169.254.169.254 80\n\
         probe link 1.1.1.1 443\n\
         probe allowed 1.1.1.1 53\n\
         ip -6 route show default 2>/dev/null | grep -q . && echo 'ipv6 routed' >>result\n",
    )
    .replace("PORT", &port.to_string());
    for (i, host) in hosts.iter().enumerate() {
        script.push_str(&format!("probe host{i} {host} {port}\n"));
    }
    script.push_str("exit 0\n");
    let image = Scripted::build("runner", &script);
    let temp = tempfile::tempdir().unwrap();
    // A public address stands in for the controller's link: refused by address and port, and only that port.
    let guard = net::Guard {
        link: vec!["1.1.1.1:443".parse().unwrap()].into(),
        ..Default::default()
    };
    let found = results(&planned(temp.path(), &image.image, Network::Egress(guard)));
    let is = |what: &str| found.get(what).map(String::as_str);
    assert_eq!(is("dns"), Some("works"), "{found:?}");
    assert_eq!(is("github"), Some("open"), "{found:?}");
    assert_eq!(is("allowed"), Some("open"), "{found:?}");
    for what in ["loopback", "metadata", "link"] {
        assert_eq!(is(what), Some("closed"), "{what}: {found:?}");
    }
    for i in 0..hosts.len() {
        assert_eq!(is(&format!("host{i}")), Some("closed"), "{found:?}");
    }
    assert_eq!(is("ipv6"), None, "{found:?}");
}

/// The runner's writable layer counts, not only its work directory.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_runner_that_fills_its_disk_is_stopped() {
    require_podman();
    let image = Scripted::build(
        "runner",
        "dd if=/dev/zero of=/home/runner/fill bs=1M count=80 2>/dev/null; sleep 100",
    );
    let temp = tempfile::tempdir().unwrap();
    let plan = plan(temp.path(), &image.image);
    let _lease = Lease(plan.name().to_owned(), plan.dir().to_path_buf());
    let started = Instant::now();
    let error = plan
        .start(b"configuration", &AtomicBool::new(false))
        .unwrap_err();
    assert!(error.to_string().contains("bytes of disk"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(60));
    assert!(!present(plan.name()));
    plan.destroy().unwrap();
}

fn guest_setup() -> microvm::Setup {
    assert!(
        std::env::var_os("SENTINEL_MICROVM_TESTS").is_some(),
        "set SENTINEL_MICROVM_TESTS=1 on a host with /dev/kvm"
    );
    let path = |name: &str| PathBuf::from(std::env::var_os(name).expect(name));
    microvm::Setup {
        monitor: monitor::monitor(),
        kernel: path("SENTINEL_GUEST_KERNEL"),
        agent: path("SENTINEL_AGENT"),
        // One is made beside the job, and a test that ends before it would leave its VM.
        guest_agent: None,
        snapshots: false,
        warm_up: None,
    }
}

/// The same lease in a Firecracker guest: the configuration is in its memory, the policy is the container's, and
/// nothing is left on the host.
#[test]
#[ignore = "needs a KVM host and an outbound network: SENTINEL_MICROVM_TESTS=1"]
fn a_guest_runs_its_runner_once_and_leaves_nothing_behind() {
    let setup = guest_setup();
    let service = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port = service.local_addr().unwrap().port();
    let mut script = String::from(
        "[ \"$(cat \"$SENTINEL_RUNNER_CONFIG\")\" = configuration ] || exit 11\n\
         nc -w 4 github.com 443 </dev/null || exit 12\n",
    );
    for address in net::host_addresses().unwrap() {
        if !address.is_loopback() {
            script.push_str(&format!("nc -w 4 {address} {port} </dev/null && exit 13\n"));
        }
    }
    script.push_str("exit 7\n");
    let image = Scripted::build("root", &script);
    let temp = tempfile::tempdir().unwrap();
    let policy = Policy {
        image: Some(image.image.clone()),
        sandbox: Sandbox::Microvm,
    };
    policy.prepare(temp.path(), WorkerId::new()).unwrap();
    assert_eq!(microvm::guest_images(temp.path()).len(), 1);
    let plan = guest::Plan::new(
        temp.path(),
        Arc::new(setup),
        WorkerId::new(),
        RunnerLeaseId::new(),
        &image.image,
        Limits {
            cpu_millis: 1_000,
            memory_bytes: 1 << 30,
            pids: 256,
            disk_bytes: 1 << 30,
            lifetime_secs: 120,
        },
        Network::Egress(net::Guard::default()),
    )
    .unwrap();
    let exit = plan.start(b"configuration", &AtomicBool::new(false), &|_| ());
    let dir = plan.dir().to_path_buf();
    plan.destroy().unwrap();
    assert_eq!(exit.unwrap().code, Some(7));
    assert!(!dir.exists());
}

/// What GitHub's runner does for a job with `container:` and a service, in the guest image of this repository. The
/// commands have the form its source gives them (actions/runner: `DockerCommandManager.cs`, `ContainerOperationProvider.cs`
/// and `StepHost.cs`); the listener that runs them is a script, as GitHub gives a real one its job.
#[test]
#[ignore = "needs a KVM host and an outbound network: SENTINEL_MICROVM_TESTS=1"]
fn a_guest_runs_the_containers_that_a_runner_starts_for_a_job() {
    let setup = guest_setup();
    let listener = r#"#!/bin/sh
[ "$*" = "run --jitconfig configuration" ] && [ "$(id -un)" = runner ] || exit 20
image=public.ecr.aws/docker/library/alpine:3
work=/home/runner/_work
mkdir -p $work/app/app $work/_temp/_github_home || exit 20
docker version --format '{{.Server.APIVersion}}' || exit 21
docker network create --label abc123 github_network_1 || exit 22
docker pull $image || exit 23
id=$(docker create --name job --label abc123 --workdir /__w/app/app --network github_network_1 -e "HOME=/github/home" \
  -e GITHUB_ACTIONS=true -e CI=true -v "/var/run/docker.sock":"/var/run/docker.sock" -v "$work":"/__w" \
  -v "/home/runner/externals":"/__e":ro -v "$work/_temp":"/__w/_temp" -v "$work/_temp/_github_home":"/github/home" \
  --entrypoint "tail" $image "-f" "/dev/null") || exit 24
docker start $id || exit 25
[ "$(docker exec $id sh -c "cat /etc/*release | grep ^ID")" = ID=alpine ] || exit 26
echo 'echo "$STEP $(cat /__e/tool)" >made' >$work/_temp/step.sh
STEP=written docker exec -i --workdir /__w/app/app -e STEP $id sh -e /__w/_temp/step.sh || exit 27
[ "$(cat $work/app/app/made)" = "written by a step" ] || exit 28
docker create --name service --network github_network_1 --network-alias web $image sh -c 'while :; do echo up | nc -l -p 80; done' || exit 29
docker start service || exit 29
docker exec $id sh -c 'until [ "$(nc web 80 </dev/null)" = up ]; do sleep 0.1; done' || exit 30
[ "$(docker run --name action --workdir /github/workspace --rm -v "$work/app/app":"/github/workspace" $image cat made)" = "written by a step" ] || exit 31
docker rm --force $id service && docker network rm github_network_1 || exit 32
exit 7
"#;
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("listener"), listener).unwrap();
    fs::write(
        dir.path().join("Containerfile"),
        "FROM public.ecr.aws/docker/library/debian:13-slim\nRUN useradd -m -u 1001 runner && cd /home/runner \
         && mkdir _work externals bin && echo by a step >externals/tool && chown -R runner .\n\
         COPY --chmod=0755 listener /home/runner/bin/Runner.Listener\nUSER runner\n",
    )
    .unwrap();
    let base = Scripted::tagged(&["build", "-q"], dir.path());
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let file = repository.join("examples/Containerfile.runner-guest");
    let runner = format!("RUNNER={}", base.tag);
    let image = Scripted::tagged(
        &[
            "build",
            "-q",
            "-f",
            file.to_str().unwrap(),
            "--build-arg",
            &runner,
        ],
        &repository,
    );
    let temp = tempfile::tempdir().unwrap();
    // As the worker does before each runner.
    sentinel_worker::images::Images::for_worker_data_dir(temp.path())
        .unwrap()
        .pull_engine(temp.path(), &Arc::default())
        .unwrap();
    let plan = guest::Plan::new(
        temp.path(),
        Arc::new(setup),
        WorkerId::new(),
        RunnerLeaseId::new(),
        &image.image,
        Limits {
            cpu_millis: 2_000,
            memory_bytes: 2 << 30,
            pids: 1024,
            disk_bytes: 8 << 30,
            lifetime_secs: 240,
        },
        Network::Egress(net::Guard::default()),
    )
    .unwrap();
    let exit = plan.start(b"configuration", &AtomicBool::new(false), &|start| {
        eprintln!("{start:?}");
    });
    plan.destroy().unwrap();
    assert_eq!(exit.unwrap().code, Some(7));
}
