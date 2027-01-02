#![cfg(target_os = "linux")]
//! The Docker engine of a job, in real microVMs. The images come from the network, from the mirror of Docker's official
//! images that does not limit anonymous pulls by address.
//! Runs only with SENTINEL_MICROVM_TESTS=1 and the setup that `tests/microvm.rs` needs.

#[path = "support/monitor.rs"]
mod monitor;

use std::{
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use sentinel_core::{AttemptId, WorkerId};
use sentinel_pipeline::run::StepCommand;
use sentinel_worker::{
    microvm::{ENGINE_IMAGE, Setup, Vm},
    podman::{self, Exit, Limits, Mount, Network, Store},
};

/// Has a shell and no Docker client.
const BUSYBOX: &str = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";
const M: &str = "public.ecr.aws/docker/library";

struct Job {
    vm: Vm,
    _root: tempfile::TempDir,
}

fn pull(image: &str) {
    let present = sentinel_worker::podman::command()
        .args(["image", "exists", image])
        .status()
        .is_ok_and(|status| status.success());
    if !present {
        let temp = tempfile::tempdir().unwrap();
        let authfile = sentinel_worker::images::prepare_anonymous_authfile(temp.path()).unwrap();
        let limit = Duration::from_secs(600);
        podman::pull(
            image,
            &authfile,
            &Store::Shared,
            limit,
            &AtomicBool::new(false),
        )
        .unwrap();
    }
}

fn job(image: &str, snapshots: bool) -> Job {
    assert!(
        std::env::var_os("SENTINEL_MICROVM_TESTS").is_some(),
        "set SENTINEL_MICROVM_TESTS=1 on a KVM host"
    );
    pull(image);
    pull(ENGINE_IMAGE);
    let root = tempfile::tempdir().unwrap();
    let vm = start(root.path(), image, snapshots);
    Job { vm, _root: root }
}

fn start(root: &Path, image: &str, snapshots: bool) -> Vm {
    let workspace = tempfile::tempdir().unwrap();
    std::fs::write(workspace.path().join("source"), "checked out").unwrap();
    start_with(root, image, snapshots, workspace.path(), &[])
}

fn start_with(root: &Path, image: &str, snapshots: bool, workspace: &Path, mounts: &[Mount]) -> Vm {
    let path = |name: &str| {
        PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is required")))
    };
    let setup = Setup {
        monitor: monitor::monitor(),
        kernel: path("SENTINEL_GUEST_KERNEL"),
        agent: path("SENTINEL_AGENT"),
        snapshots,
        warm_up: None,
        guest_agent: None,
    };
    let vm = Vm::start_canceled(
        root,
        &setup,
        WorkerId::new(),
        AttemptId::new(),
        image,
        Some(ENGINE_IMAGE),
        Limits {
            cpu_millis: 2000,
            memory_bytes: 2 << 30,
            pids: 1024,
            disk_bytes: 8 << 30,
            lifetime_secs: 900,
        },
        workspace,
        mounts,
        &Store::Shared,
        Network::Egress(Default::default()),
        &AtomicBool::new(false),
    )
    .unwrap();
    sentinel_worker::microvm::settle_templates(root);
    vm
}

impl Job {
    fn exec(&self, script: &str, timeout_secs: u64) -> Exit {
        let step = StepCommand {
            script: None,
            argv: ["/bin/sh", "-ec", script].map(String::from).to_vec(),
            env: vec![("M".into(), M.into())],
            values: Vec::new(),
            secrets: Vec::new(),
            secret_files: Vec::new(),
            workdir: None,
            timeout_secs,
        };
        self.vm.exec(&step, &[]).unwrap()
    }

    #[track_caller]
    fn run(&self, script: &str) -> String {
        let started = Instant::now();
        let exit = self.exec(script, 300);
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_owned();
        assert_eq!(
            exit.code,
            Some(0),
            "{script}\n{}\n{}",
            text(&exit.stdout),
            text(&exit.stderr)
        );
        let line = script.trim().lines().next().unwrap_or_default();
        eprintln!("{:>7} ms  {line}", started.elapsed().as_millis());
        text(&exit.stdout)
    }
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn an_engine_is_ready_when_the_first_step_starts() {
    let job = job(BUSYBOX, true);
    let root = &job._root;
    eprintln!("first start: {:?}", job.vm.start_report());
    job.run("docker version >/dev/null");
    for _ in 0..3 {
        let vm = start(root.path(), BUSYBOX, true);
        eprintln!("from the snapshot: {:?}", vm.start_report());
        assert_eq!(vm.start_report().mode.as_str(), "restored");
        let next = Job {
            vm,
            _root: tempfile::tempdir().unwrap(),
        };
        next.run("docker version >/dev/null");
        next.vm.destroy().unwrap();
    }
    let cold = start(root.path(), BUSYBOX, false);
    eprintln!("cold: {:?}", cold.start_report());
    cold.destroy().unwrap();
    job.vm.destroy().unwrap();
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_job_builds_runs_and_pushes_images_within_its_own_limits() {
    let job = job(BUSYBOX, false);
    job.run(r#"printf "FROM $M/alpine:3\nCOPY source /got\nRUN apk add --no-cache curl >/dev/null\n" >Dockerfile; docker build -q -t app ."#);
    assert_eq!(job.run("docker run --rm app cat /got"), "checked out");
    // The engine sees the job's files where the job sees them.
    job.run("mkdir -p /root/elsewhere; echo here >/root/elsewhere/file");
    assert_eq!(
        job.run("docker run --rm -v /root/elsewhere:/e -v $PWD:/w app cat /e/file /w/source"),
        "here\nchecked out"
    );
    job.run("docker run --rm -v /var/run/docker.sock:/var/run/docker.sock app curl -sf --unix-socket /var/run/docker.sock http://d/_ping");
    // Joining a container's namespaces, as health checks do.
    job.run("docker run -d --name long app sleep 600; docker exec long cat /got");
    job.run("docker run -d --name registry -p 5000:5000 $M/registry:2; until wget -qO- http://localhost:5000/v2/; do sleep 0.1; done");
    job.run("docker tag app localhost:5000/app:1; docker push -q localhost:5000/app:1; docker rmi localhost:5000/app:1; docker pull -q localhost:5000/app:1");
    // One container that asks for everything gets no more than the job has.
    let greedy = job.exec("docker run --rm app tail /dev/zero", 120);
    assert_eq!(greedy.code, Some(137), "{greedy:?}");
    job.run("docker run --rm app true");
    job.vm.destroy().unwrap();
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn layers_go_through_a_directory_that_a_cache_can_keep() {
    let job = job(BUSYBOX, false);
    job.run(r#"printf "FROM $M/alpine:3\nRUN apk add --no-cache build-base >/dev/null && date +%%s%%N >/made\nCOPY source /\n" >Dockerfile"#);
    // As docs/recipes.md has it.
    let build = "from=
[ ! -f /cache/layers/now/index.json ] || from=--cache-from=type=local,src=/cache/layers/now
mkdir -p /cache/layers
docker build -q -t app $from --cache-to type=local,dest=/cache/layers/new,mode=max .
rm -rf /cache/layers/now; mv /cache/layers/new /cache/layers/now; docker run --rm app cat /made";
    let made = job.run(build);
    job.run("docker rmi -f app; docker builder prune -af; docker image prune -af");
    eprintln!("{} MiB", job.run("du -sm /cache/layers"));
    job.run("echo changed >source");
    assert_eq!(
        job.run(build).lines().last(),
        made.lines().last(),
        "the layer was made again"
    );
    assert_eq!(job.run("docker run --rm app cat /source"), "changed");
    job.vm.destroy().unwrap();
}

/// The engine is there before the caches are, in a restored guest long before, and its containers have to see them like a
/// step does.
#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn containers_see_the_sealed_caches_that_no_guest_gets_a_copy_of() {
    let Job { vm, _root: root } = job(BUSYBOX, true);
    vm.destroy().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let (sealed, built) = (temp.path().join("sealed"), temp.path().join("built"));
    for (dir, name) in [(&sealed, "kept"), (&sealed, "gone"), (&built, "lib")] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(name), format!("{name}\n")).unwrap();
    }
    for (turn, snapshots) in [true, false].into_iter().enumerate() {
        let own = temp.path().join(format!("attempt-{turn}"));
        let (workspace, upper) = (own.join("workspace"), own.join("upper"));
        let vendor = workspace.join("vendor");
        for dir in [&vendor, &upper] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(workspace.join("source"), "checked out").unwrap();
        let shown = |host: &Path, container: &str, lower: &Path| Mount {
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
            shown(&vendor, "/workspace/vendor", &built),
        ];
        let vm = start_with(root.path(), BUSYBOX, snapshots, &workspace, &mounts);
        let report = vm.start_report();
        assert_eq!(report.caches_copied, None);
        assert_eq!(report.mode.as_str() == "restored", snapshots);
        let job = Job {
            vm,
            _root: tempfile::tempdir().unwrap(),
        };
        assert_eq!(
            job.run("grep -cE '^overlay (/cache/c|/workspace) ' /proc/mounts"),
            "2"
        );
        job.run("docker pull -q $M/alpine:3");
        let both = "docker run --rm -v /cache/c:/c -v $PWD:/w $M/alpine:3";
        assert_eq!(
            job.run(&format!("{both} cat /c/kept /w/vendor/lib /w/source")),
            "kept\nlib\nchecked out"
        );
        job.run(&format!(
            "{both} sh -ec 'echo made >/c/made; rm /c/gone; echo made >/w/vendor/made'"
        ));
        assert_eq!(
            job.run("ls /cache/c vendor | xargs"),
            "/cache/c: kept made vendor: lib made"
        );
        // The engine is started anew after a step that ran out of time, and sees them again.
        assert!(job.exec("sleep 60", 1).timed_out);
        assert_eq!(job.run(&format!("{both} cat /c/kept")), "kept");
        job.vm.destroy().unwrap();
        assert!(sealed.join("gone").exists() && !sealed.join("made").exists());
        sentinel_worker::workspace::remove_attempt_dirs(&workspace).unwrap();
    }
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn compose_starts_services_that_wait_for_each_other() {
    let job = job(BUSYBOX, false);
    job.run(
        r#"cat >compose.yml <<E
services:
  db:
    image: $M/postgres:17-alpine
    environment: {POSTGRES_PASSWORD: example}
    ports: ["5432:5432"]
    healthcheck: {test: pg_isready -h localhost, interval: 1s, retries: 60}
  app:
    image: $M/postgres:17-alpine
    depends_on: {db: {condition: service_healthy}}
    environment: {PGPASSWORD: example}
    command: psql -h db -U postgres -tAc "select 'the app reached ' || current_database()"
E
docker compose pull -q"#,
    );
    let out = job.run("docker compose up --exit-code-from app 2>&1");
    assert!(out.contains("the app reached postgres"), "{out}");
    job.run("docker compose down -v");
    job.vm.destroy().unwrap();
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn testcontainers_finds_the_engine_without_being_told() {
    let python = sentinel_worker::podman::command()
        .args(["pull", "-q", &format!("{M}/python:3.13-slim")])
        .status()
        .unwrap();
    assert!(python.success());
    let digest = sentinel_worker::podman::command()
        .args(["image", "inspect", "--format", "{{index .RepoDigests 0}}"])
        .arg(format!("{M}/python:3.13-slim"))
        .output()
        .unwrap();
    let job = job(String::from_utf8(digest.stdout).unwrap().trim(), false);
    job.run("pip install -q --root-user-action=ignore 'testcontainers[postgres]' 'psycopg[binary]' 2>&1");
    // Its helper that removes containers is only on Docker Hub, which refuses addresses that ask often.
    let out = job.run(
        r#"cat >t.py <<E
import psycopg
from testcontainers.postgres import PostgresContainer
with PostgresContainer("$M/postgres:17-alpine", driver=None) as db:
    print(psycopg.connect(db.get_connection_url()).execute("select 6 * 7").fetchone()[0])
E
TESTCONTAINERS_RYUK_DISABLED=true python t.py"#,
    );
    assert_eq!(out.lines().last(), Some("42"), "{out}");
    job.vm.destroy().unwrap();
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn nothing_an_earlier_step_started_survives_when_processes_are_cleared_or_time_runs_out() {
    let job = job(BUSYBOX, false);
    job.run("docker run -d --restart always --name w1 -v data:/d $M/alpine:3 sh -c 'echo kept >/d/f; sleep 600'; sleep 1");
    job.vm.clear_strays().unwrap();
    // Also what the engine would start again by itself; images and volumes stay.
    assert_eq!(
        job.run("docker ps -aq; ps | grep -c '[s]leep 600' || true"),
        "0"
    );
    assert_eq!(
        job.run("docker run --rm --pull never -v data:/d $M/alpine:3 cat /d/f"),
        "kept"
    );
    let late = job.exec("docker run --name w1 $M/alpine:3 sleep 600", 3);
    assert!(late.timed_out);
    assert_eq!(
        job.run("docker ps -aq; docker run --rm $M/alpine:3 echo again"),
        "again"
    );
    job.vm.destroy().unwrap();
}
