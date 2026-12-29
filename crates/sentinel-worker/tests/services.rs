#![cfg(target_os = "linux")]

//! Services beside a job, against real Podman and the images people use: how PostgreSQL's entry point behaves
//! (initdb as another user, a first server on its socket only) is the image's, not ours.

use std::{
    fs,
    path::Path,
    process::Command,
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::{Duration, Instant},
};

use sentinel_core::{AttemptId, FailureClass, Fence, JobId, RepoId, RunId, TenantId, WorkerId};
use sentinel_link::session::JobContext;
use sentinel_pipeline::{EventValues, PinnedSource, RunSpec, compile_str};
use sentinel_protocol::{
    logs::Stream,
    summary::{AttemptSummary, StepOutcome},
};
use sentinel_worker::{
    artifacts::NoSink,
    attempt::{self, Job, Output, Report, Verdict},
    images::{Images, prepare_anonymous_authfile},
    podman::{self, Container, Limits, Network, Store},
    recovery,
    services::{self, Services, Setting, Wanted},
};

const POSTGRES: &str = "docker.io/library/postgres@sha256:00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57";
const REDIS: &str = "docker.io/library/redis@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe";

fn require() {
    assert!(
        std::env::var_os("SENTINEL_PODMAN_TESTS").is_some(),
        "set SENTINEL_PODMAN_TESTS=1 as a rootless Podman account"
    );
}

struct Silent;
impl Report for Silent {
    fn event(&self, _: AttemptId, _: Fence, _: sentinel_core::Event) {}
    fn finish(&self, _: AttemptId, _: Fence, _: sentinel_core::Event, _: Vec<u8>) {}
}

#[derive(Default)]
struct Log(Mutex<Vec<(u32, Vec<u8>)>>);
impl Output for Log {
    fn write(&self, step: u32, _: Stream, bytes: &[u8]) {
        self.0.lock().unwrap().push((step, bytes.to_vec()));
    }
    fn complete(&self) -> bool {
        true
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

struct Ran {
    verdict: Verdict,
    summary: AttemptSummary,
    /// What the job's log got, and the step it is shown under.
    log: String,
    steps: Vec<u32>,
}

/// Runs the only job of `jobs`, whose image is `image`, and checks that nothing of it stays behind.
fn run(image: &str, network: Network, job: &str) -> Ran {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("origin");
    fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "--initial-branch=main"]);
    fs::write(repo.join("file"), "one\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "one"]);
    let sha = git(&repo, &["rev-parse", "HEAD"]);
    let root = temp.path().join("worker");
    fs::create_dir(&root).unwrap();
    let yaml = format!("schema: 1\non: [push]\njobs:\n  build:\n    image: {image}\n{job}");
    let source = PinnedSource::new(repo.to_str().unwrap(), &sha, Some("main")).unwrap();
    let worker = WorkerId::new();
    let mut job = Job {
        worker,
        attempt: AttemptId::new(),
        fence: Fence(1),
        job_index: 0,
        digest: image.split_once('@').unwrap().1.to_owned(),
        spec: RunSpec::new(source, compile_str(&yaml).unwrap()).unwrap(),
        context: JobContext {
            outputs: Vec::new(),
            source: None,
            source_valid_until: None,
            checkouts: Vec::new(),
            run: RunId::new(),
            repo: RepoId::new(),
            repo_name: "services".into(),
            job: JobId::new(),
            job_name: "build".into(),
            sha,
            event: EventValues {
                name: "push".into(),
                ref_name: "refs/heads/main".into(),
                key: "services".into(),
                ..Default::default()
            },
            cancelled: false,
            needs: Vec::new(),
            tenant: TenantId::new(),
            trust: sentinel_protocol::cache::Trust::Protected,
            reuse_fresh: false,
            storage: Default::default(),
        },
        images: Images::for_worker_data_dir(&root).unwrap(),
        secret_bundle: sentinel_protocol::secrets::DeliveryBundle::empty(),
        caches: Vec::new(),
        reuse_seal: None,
        reuse_fresh: false,
        cache_budget_bytes: 1 << 30,
        mirrors: None,
        open: None,
        prepare_hold: None,
        network,
        runtime: Default::default(),
        store: Store::Shared,
    };
    let log = Arc::new(Log::default());
    let (verdict, summary) = attempt::run(
        &root,
        &mut job,
        &Silent,
        Arc::clone(&log) as Arc<dyn Output>,
        Arc::new(NoSink),
        &Arc::new(AtomicBool::new(false)),
    );
    assert_nothing_left(worker, &root);
    let written = std::mem::take(&mut *log.0.lock().unwrap());
    Ran {
        verdict,
        summary,
        steps: written.iter().map(|(step, _)| *step).collect(),
        log: written
            .iter()
            .map(|(_, bytes)| String::from_utf8_lossy(bytes))
            .collect(),
    }
}

fn assert_nothing_left(worker: WorkerId, root: &Path) {
    assert_eq!(podman::names_in(worker, &Store::Shared).unwrap(), [""; 0]);
    assert_eq!(podman::pods_in(worker, &Store::Shared).unwrap(), [""; 0]);
    let workspaces = fs::read_dir(root.join("workspaces"));
    assert_eq!(workspaces.map_or(0, Iterator::count), 0);
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1)"]
fn a_job_reaches_its_services_by_name_with_and_without_a_network() {
    require();
    for network in [Network::None, Network::Egress] {
        let ran = run(
            POSTGRES,
            network,
            &format!(
                "    resources: {{cpu: 2, memory: 1GiB}}
    services:
      database:
        image: {POSTGRES}
        env: {{POSTGRES_PASSWORD: example, POSTGRES_DB: app}}
        ready: pg_isready -h localhost -U postgres
      cache:
        image: {REDIS}
        ready: redis-cli ping
    steps:
      - id: database
        env: {{PGPASSWORD: example}}
        run: psql -h database -U postgres -d app -tc 'create table t (n int); insert into t values (41); select n + 1 from t'
      - id: cache
        shell: bash
        run: exec 3<>/dev/tcp/cache/6379; printf 'PING\\r\\n' >&3; read -r answer <&3; echo \"$answer\"; [[ $answer == +PONG* ]]
"
            ),
        );
        assert_eq!(ran.verdict, Verdict::Passed, "{}", ran.log);
        assert!(
            ran.log.contains("42") && ran.log.contains("+PONG"),
            "{}",
            ran.log
        );
        assert!(!ran.log.contains("--- service"), "{}", ran.log);
        assert_eq!(ran.summary.services_ended, [""; 0]);
        let ms = |ns: Option<u64>| ns.unwrap() / 1_000_000;
        println!(
            "{network:?}: image {} ms, container {} ms, then services {} ms",
            ms(ran.summary.image_pull_ns),
            ms(ran.summary.container_start_ns),
            ms(ran.summary.services_ns)
        );
    }
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1)"]
fn a_service_that_does_not_come_up_fails_the_job_with_its_log() {
    require();
    let job = |service: &str| {
        run(
            REDIS,
            Network::None,
            &format!(
                "    resources: {{cpu: 1, memory: 512MiB}}
    services:
      database:
        image: {POSTGRES}
{service}    steps:
      - id: never
        run: 'true'
"
            ),
        )
    };
    let refused = job("        ready: pg_isready -h localhost\n");
    let Verdict::Failed(FailureClass::Preparation, why) = &refused.verdict else {
        panic!("{:?}", refused.verdict);
    };
    assert!(
        why.contains("service database: ended with 1 before it was ready"),
        "{why}"
    );
    assert!(
        refused.log.contains("superuser password is not specified"),
        "{}",
        refused.log
    );

    let deaf = job(
        "        env: {POSTGRES_PASSWORD: example}\n        ready: exit 1\n        timeout: 5s\n",
    );
    let Verdict::Failed(FailureClass::Preparation, why) = &deaf.verdict else {
        panic!("{:?}", deaf.verdict);
    };
    assert!(
        why.contains("service database: not ready within 5 s"),
        "{why}"
    );
    assert!(
        deaf.log.contains("--- service database: running")
            && deaf.log.contains("ready to accept connections"),
        "{}",
        deaf.log
    );
    assert_eq!(deaf.summary.steps[0].outcome, StepOutcome::NotRun);
    assert_eq!(deaf.summary.services_ns, None);
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1)"]
fn a_service_that_ends_beside_the_steps_is_named_with_its_log_and_does_not_fail_the_job() {
    require();
    let ran = run(
        REDIS,
        Network::None,
        &format!(
            "    resources: {{cpu: 1, memory: 256MiB}}
    services:
      cache:
        image: {REDIS}
        ready: redis-cli ping
    steps:
      - id: end
        run: redis-cli -h cache shutdown nosave || true; sleep 1
"
        ),
    );
    assert_eq!(ran.verdict, Verdict::Passed, "{}", ran.log);
    assert_eq!(ran.summary.services_ended, ["cache"]);
    assert!(
        ran.log.contains("--- service cache: ended with 0"),
        "{}",
        ran.log
    );
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1)"]
fn a_job_and_its_services_share_the_jobs_memory_and_the_failed_step_shows_their_logs() {
    require();
    // Each half fits into the limit, both together do not.
    let ran = run(
        REDIS,
        Network::None,
        &format!(
            "    resources: {{cpu: 1, memory: 256MiB}}
    services:
      cache:
        image: {REDIS}
        ready: dd if=/dev/zero of=/tmp/held bs=1M count=160
    steps:
      - id: small
        run: 'true'
      - id: large
        run: dd if=/dev/zero of=/dev/null bs=160M count=1
"
        ),
    );
    let Verdict::Failed(class, why) = &ran.verdict else {
        panic!("the job had its limit for itself: {}", ran.log);
    };
    assert_eq!(*class, FailureClass::OutOfMemory, "{why}");
    assert!(
        ran.log.contains("--- service cache: running"),
        "{}",
        ran.log
    );
    assert!(
        ran.log.contains("Ready to accept connections"),
        "{}",
        ran.log
    );
    assert_eq!(ran.steps.last(), Some(&1), "under the step that failed");
}

/// An image made of Redis' and `more`. No layer runs anything, so it needs no network once Redis is there.
fn image_with(name: &str, more: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("Containerfile"),
        format!("FROM {REDIS}\nENTRYPOINT []\n{more}\n"),
    )
    .unwrap();
    let podman = |args: &[&str]| {
        let output = Command::new("podman")
            .args(args)
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    // The format of OCI has no health check.
    podman(&["build", "-q", "--format", "docker", "-t", name, "."]);
    let digest = podman(&["image", "inspect", "--format", "{{.Digest}}", name]);
    format!("{name}@{digest}")
}

const LIMITS: Limits = Limits {
    cpu_millis: 1_000,
    memory_bytes: 256 << 20,
    pids: 256,
    disk_bytes: 0,
    lifetime_secs: 300,
};

fn setting(
    root: &Path,
    worker: WorkerId,
    attempt: AttemptId,
    workspace: &Path,
    wanted: &[Wanted],
) -> Setting {
    Setting {
        worker,
        attempt,
        tenant: [0; 16],
        store: Store::Shared,
        network: Network::None,
        limits: LIMITS,
        images: Images::for_worker_data_dir(root).unwrap(),
        authfile: prepare_anonymous_authfile(root).unwrap(),
        credential: [0; 32],
        hosts: services::hosts_mount(workspace, wanted).unwrap(),
    }
}

fn inspect(container: &str, format: &str) -> String {
    let output = Command::new("podman")
        .args(["inspect", "--format", format, container])
        .output()
        .unwrap();
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1)"]
fn all_that_a_service_makes_podman_do_is_below_the_jobs_limits() {
    require();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (worker, attempt) = (WorkerId::new(), AttemptId::new());
    let workspace = root.join("workspaces").join(attempt.to_string());
    fs::create_dir_all(&workspace).unwrap();
    let image = image_with(
        "localhost/sentinel-services-noisy",
        "HEALTHCHECK --interval=1s CMD true\n\
         CMD [\"/bin/sh\", \"-c\", \"exec yes ''\"]",
    );
    let wanted = vec![Wanted {
        name: "noisy".into(),
        image: image.clone(),
        env: Vec::new(),
        ready: Some("true".into()),
        timeout: Duration::from_secs(60),
    }];
    let started =
        Services::start(setting(root, worker, attempt, &workspace, &wanted), wanted).unwrap();
    started
        .ready(&AtomicBool::new(false), Duration::from_secs(120))
        .unwrap();
    let names = podman::names_in(worker, &Store::Shared).unwrap();
    let service = names.iter().find(|name| name.contains("service")).unwrap();
    let cgroup = |field: &str| {
        let pid = inspect(service, field);
        fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap()
    };
    let (own, monitor) = (cgroup("{{.State.Pid}}"), cgroup("{{.State.ConmonPid}}"));
    assert_eq!(
        Path::new(own.trim()).parent(),
        Path::new(monitor.trim()).parent(),
        "what passes the log on is not beside the service"
    );
    // Podman runs a health check from outside the container.
    let job = Container::start(
        root,
        worker,
        AttemptId::new(),
        &image,
        LIMITS,
        &workspace,
        &[],
        &Store::Shared,
        Network::None,
    )
    .unwrap();
    for container in [service, job.name()] {
        let check = inspect(container, "{{json .Config.Healthcheck}}");
        assert!(!check.contains("true"), "{container}: {check}");
    }
    job.destroy().unwrap();
    started.destroy().unwrap();
    assert_eq!(podman::names_in(worker, &Store::Shared).unwrap(), [""; 0]);
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1)"]
fn a_restarted_worker_removes_the_services_a_killed_one_left() {
    require();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (worker, attempt) = (WorkerId::new(), AttemptId::new());
    let workspace = root.join("workspaces").join(attempt.to_string());
    fs::create_dir_all(&workspace).unwrap();
    let wanted = vec![Wanted {
        name: "cache".into(),
        image: REDIS.into(),
        env: Vec::new(),
        ready: Some("redis-cli ping".into()),
        timeout: Duration::from_secs(60),
    }];
    let started =
        Services::start(setting(root, worker, attempt, &workspace, &wanted), wanted).unwrap();
    started
        .ready(&AtomicBool::new(false), Duration::from_secs(120))
        .unwrap();
    // What a killed worker does: it runs no destructor.
    std::mem::forget(started);
    assert_eq!(podman::pods_in(worker, &Store::Shared).unwrap().len(), 1);
    assert_eq!(podman::names_in(worker, &Store::Shared).unwrap().len(), 2);
    let began = Instant::now();
    recovery::recover(root, worker).unwrap();
    assert_nothing_left(worker, root);
    assert!(began.elapsed() < Duration::from_secs(60));
}
