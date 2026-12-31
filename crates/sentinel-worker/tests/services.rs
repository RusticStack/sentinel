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

use sentinel_auth::storage::StorageKey;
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
    recovery, sandbox,
    services::{self, Services, Setting, Wanted},
};

const POSTGRES: &str = "docker.io/library/postgres@sha256:00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57";
const REDIS: &str = "docker.io/library/redis@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe";

/// Its entry point gives up capabilities for good before it becomes another user.
const REDIS_8: &str = "docker.io/library/redis@sha256:1a83f8503a70bf0197c8a1dbf96a12ade5954714e9170955cc6e9159431b7a71";
/// Without an entry point.
const BUSYBOX: &str = "docker.io/library/busybox@sha256:60b3536cdae28c42a469bc8291dbedbf721fee7507b4ddb0f6e1b8a79e88e339";
/// Both write beside the volumes of their image: the one its database, which has none, the other its configuration.
const MEILISEARCH: &str = "docker.io/getmeili/meilisearch@sha256:b157ba34b1b66bd0a9bfe88a67b50bcd75048a33eea23d5b3a421b42de9fcc64";
const COUCHDB: &str = "docker.io/library/couchdb@sha256:5f8a06dd9abc87a90bebd86aee882d402314d68ebc3149b916f82677d63ade8e";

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

/// What the containers of an attempt do while its caches are stored.
#[derive(Default)]
struct WhileStoring(Mutex<Vec<String>>);
impl Report for WhileStoring {
    fn event(&self, _: AttemptId, _: Fence, _: sentinel_core::Event) {}
    fn finish(&self, _: AttemptId, _: Fence, _: sentinel_core::Event, _: Vec<u8>) {}
    fn cache_note(&self, attempt: AttemptId, _: attempt::CacheNote) {
        let output = podman::command()
            .args(["ps", "-a", "--format", "{{.Names}} {{.State}}", "--filter"])
            .arg(format!("name={attempt}"))
            .output()
            .unwrap();
        let states = String::from_utf8(output.stdout).unwrap();
        self.0
            .lock()
            .unwrap()
            .extend(states.lines().map(str::to_owned));
    }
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
    run_told(image, network, job, &Silent)
}

fn run_told(image: &str, network: Network, job: &str, report: &dyn Report) -> Ran {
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
            usual: None,
        },
        images: Images::for_worker_data_dir(&root).unwrap(),
        secret_bundle: sentinel_protocol::secrets::DeliveryBundle::empty(),
        caches: Vec::new(),
        reuse_seal: None,
        reuse_fresh: false,
        cache_budget_bytes: 1 << 30,
        mirrors: None,
        home: None,
        prepare_hold: None,
        network,
        runtime: Default::default(),
        store: Store::Shared,
    };
    let log = Arc::new(Log::default());
    let (verdict, summary) = attempt::run(
        &root,
        &mut job,
        report,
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
    for network in [Network::None, Network::Egress(Default::default())] {
        let ran = run(
            POSTGRES,
            network.clone(),
            &format!(
                "    resources: {{cpu: 2, memory: 1GiB}}
    services:
      database:
        image: {POSTGRES}
        env: {{POSTGRES_PASSWORD: example, POSTGRES_DB: app}}
        ready: pg_isready -h localhost -U postgres
      cache:
        image: {REDIS}
        ready: redis-cli ping && ! grep -E 'overlay-containers/[^ ]* [^ ]* rw' /proc/self/mountinfo
    steps:
      - id: system
        run: \"! grep -E 'overlay-containers/[^ ]* [^ ]* rw' /proc/self/mountinfo\"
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
fn a_service_writes_to_its_own_system_and_starts_with_the_command_it_is_given() {
    require();
    let ran = run(
        REDIS,
        Network::None,
        &format!(
            "    resources: {{cpu: 2, memory: 2GiB}}
    services:
      search:
        image: {MEILISEARCH}
        ready: curl -sf http://localhost:7700/health
      documents:
        image: {COUCHDB}
        env: {{COUCHDB_USER: example, COUCHDB_PASSWORD: example}}
        ready: curl -sf http://localhost:5984/_up
      cache:
        image: {REDIS_8}
        command: [redis-server, --requirepass, a b]
        ready: redis-cli -a 'a b' ping | grep PONG
    steps:
      - id: search
        run: wget -qO- http://search:7700/health
      - id: documents
        run: wget -qO- http://documents:5984/_up
      - id: cache
        run: test \"$(redis-cli -h cache --no-auth-warning -a 'a b' ping)\" = PONG; redis-cli -h cache ping | grep NOAUTH
"
        ),
    );
    assert_eq!(ran.verdict, Verdict::Passed, "{}", ran.log);
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1)"]
fn what_services_write_counts_against_the_jobs_disk_before_and_during_the_steps() {
    require();
    let job = |service: &str, step: &str| {
        run(
            REDIS,
            Network::None,
            &format!(
                "    resources: {{cpu: 2, memory: 512MiB, disk: 1GiB}}
    services:
      cache:
        image: {REDIS}
{service}    steps:
      - id: write
        run: {step}
"
            ),
        )
    };
    // Two files, as no single one can be larger than the disk.
    let write = "dd if=/dev/zero of=/srv/a bs=1M count=700; dd if=/dev/zero of=/var/b bs=1M count=700; sleep 60";
    let early = job(
        &format!("        ready: {write}\n        timeout: 2m\n"),
        "'true'",
    );
    let Verdict::Failed(FailureClass::CommandFailed, why) = &early.verdict else {
        panic!("{:?}", early.verdict);
    };
    assert!(why.contains("the job's disk limit"), "{why}");
    assert_eq!(early.summary.steps[0].outcome, StepOutcome::NotRun);

    // Neither half is over the limit: 600 MiB of the service, then 600 MiB of the job.
    let late = job(
        "        ready: dd if=/dev/zero of=/srv/a bs=1M count=600\n",
        "dd if=/dev/zero of=held bs=1M count=600; sleep 60",
    );
    let Verdict::Failed(FailureClass::CommandFailed, why) = &late.verdict else {
        panic!("{:?}", late.verdict);
    };
    assert!(
        why.contains("exceeded the job's disk limit") && why.contains("its services"),
        "{why}"
    );
    assert_eq!(late.summary.services_ended, ["cache"]);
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
    let Verdict::Failed(FailureClass::CommandFailed, why) = &refused.verdict else {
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

    let absent = run(
        REDIS,
        Network::None,
        &format!(
            "    services: {{db: {{image: {BUSYBOX}, command: /nowhere}}}}\n    steps: [{{id: never, run: 'true'}}]\n"
        ),
    );
    let Verdict::Failed(FailureClass::CommandFailed, why) = &absent.verdict else {
        panic!("{:?}", absent.verdict);
    };
    assert!(
        why.contains("service db: its command is not in the image"),
        "{why}"
    );

    let deaf = job(
        "        env: {POSTGRES_PASSWORD: example}\n        ready: exit 1\n        timeout: 5s\n",
    );
    let Verdict::Failed(FailureClass::CommandFailed, why) = &deaf.verdict else {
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
fn services_have_ended_when_the_caches_of_their_job_are_stored() {
    require();
    let told = WhileStoring::default();
    let ran = run_told(
        REDIS,
        Network::None,
        &format!(
            "    resources: {{cpu: 1, memory: 256MiB}}
    cache:
      - {{name: deps, class: downloads, key: one, paths: [/deps]}}
    services:
      cache:
        image: {REDIS}
        ready: redis-cli ping
    steps:
      - id: make
        run: echo x >/deps/file
"
        ),
        &told,
    );
    assert_eq!(ran.verdict, Verdict::Passed, "{}", ran.log);
    let states = told.0.into_inner().unwrap();
    let services = || states.iter().filter(|state| state.contains("service"));
    assert_ne!(services().count(), 0, "{states:?}");
    assert!(
        services().all(|state| state.ends_with(" exited")),
        "{states:?}"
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
        ready: dd if=/dev/zero of=/data/held bs=1M count=160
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
    // The kernel may take the service too, while what the step held is still being freed.
    assert!(
        ran.log.contains("--- service cache: running")
            || ran
                .log
                .contains("--- service cache: ended for want of memory"),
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
        let output = sentinel_worker::podman::command()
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
        system: podman::system_mounts(root, &Network::None).unwrap(),
        logs: sentinel_worker::step_files::service_logs(root, attempt, &[0; 16]).unwrap(),
    }
}

/// A service of the busybox image and how it came up. `meanwhile` gets the worker it belongs to.
fn comes_up(
    store: &Store,
    limits: Limits,
    command: &str,
    ready: &str,
    meanwhile: impl FnOnce(WorkerId),
) -> Result<(), services::Failed> {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (worker, attempt) = (WorkerId::new(), AttemptId::new());
    let workspace = root.join("workspaces").join(attempt.to_string());
    fs::create_dir_all(&workspace).unwrap();
    let wanted = vec![Wanted {
        name: "db".into(),
        image: BUSYBOX.into(),
        env: Vec::new(),
        command: command.split(' ').map(str::to_owned).collect(),
        ready: Some(ready.into()),
        timeout: Duration::from_secs(60),
    }];
    let setting = Setting {
        store: store.clone(),
        limits,
        ..setting(root, worker, attempt, &workspace, &wanted)
    };
    let started = Services::start(setting, wanted).unwrap();
    meanwhile(worker);
    let ready = started.ready(&AtomicBool::new(false));
    remove(started, root, attempt, store);
    assert_eq!(podman::pods_in(worker, store).unwrap(), [""; 0]);
    ready
}

/// As the worker does it: Podman that is disturbed can fail to remove a pod, and is asked again.
fn remove(services: Services, root: &Path, attempt: AttemptId, store: &Store) {
    let Err(mut error) = services.destroy() else {
        return;
    };
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        eprintln!("the pod is still there: {error}");
        assert!(Instant::now() < until, "{error}");
        std::thread::sleep(Duration::from_secs(1));
        match sandbox::remove(root, attempt, store, true) {
            Ok(()) => return,
            Err(again) => error = again,
        }
    }
}

/// Podman says of a limit that the machine refuses what it says of a command without the permission to be executed.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1)"]
fn a_limit_that_the_machine_refuses_is_not_the_fault_of_the_services_command() {
    require();
    comes_up(&Store::Shared, LIMITS, "sleep 60", "true", |_| {}).unwrap();
    let hard = 1 << 30;
    let limit = libc::rlimit {
        rlim_cur: hard,
        rlim_max: hard,
    };
    // SAFETY: a plain call with a valid structure. nextest runs each test in a process of its own.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limit) }, 0);
    let limits = Limits {
        disk_bytes: 2 * hard,
        ..LIMITS
    };
    let failed = comes_up(&Store::Shared, limits, "sleep 60", "true", |_| {}).unwrap_err();
    assert_eq!(failed.class, FailureClass::Preparation, "{}", failed.why);
    assert!(
        failed.why.contains("operation not permitted"),
        "{}",
        failed.why
    );
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1)"]
fn a_health_check_that_podman_lost_is_not_the_fault_of_the_service() {
    require();
    let failed = comes_up(&Store::Shared, LIMITS, "sleep 60", "exit 1", |worker| {
        let began = Instant::now();
        loop {
            let names = podman::names_in(worker, &Store::Shared).unwrap();
            let service = names.iter().find(|name| name.contains("service"));
            let id = service.map_or_default(|name| inspect(name, "{{.Id}}"));
            // The monitor of the check is told where to attach; that of the container is not.
            let monitor = fs::read_dir("/proc").unwrap().flatten().find(|entry| {
                fs::read_to_string(entry.path().join("cmdline")).is_ok_and(|line| {
                    id.len() == 64 && line.contains(&id) && line.contains("--exec-attach")
                })
            });
            if let Some(monitor) = monitor {
                std::thread::sleep(Duration::from_secs(1));
                let pid = monitor.file_name().to_str().unwrap().parse().unwrap();
                // SAFETY: a plain signal to a process of this account.
                assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
                return;
            }
            assert!(began.elapsed() < Duration::from_secs(60), "no health check");
            std::thread::sleep(Duration::from_millis(50));
        }
    })
    .unwrap_err();
    assert_eq!(failed.class, FailureClass::Preparation, "{}", failed.why);
    assert!(failed.why.contains("podman exec"), "{}", failed.why);
}

/// Seen with Podman 5.7: a call without the option unmounts what it does not know, and a second start fares no better while
/// such calls go on.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1)"]
fn a_service_that_lost_its_image_as_it_started_is_not_told_that_its_command_is_missing() {
    require();
    let temp = tempfile::tempdir().unwrap();
    let store = Store::private(temp.path(), &StorageKey::from_bytes([0x5f; 32])).unwrap();
    comes_up(&store, LIMITS, "sleep 60", "true", |_| {}).unwrap();
    let Store::Private { graph, run, .. } = &store else {
        unreachable!("a private store")
    };
    let done = AtomicBool::new(false);
    let failed: Vec<_> = std::thread::scope(|threads| {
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
        (0..12)
            .filter_map(|_| comes_up(&store, LIMITS, "sleep 60", "true", |_| {}).err())
            .collect()
    });
    let absent = comes_up(&store, LIMITS, "/nowhere", "true", |_| {}).unwrap_err();
    let _ = podman::command()
        .args(["unshare", "rm", "-rf", "--"])
        .args([graph, run])
        .output();
    assert!(
        failed
            .iter()
            .any(|failed| failed.why.contains("without its image")),
        "it never happened: {failed:?}"
    );
    for failed in failed {
        assert_eq!(failed.class, FailureClass::Preparation, "{}", failed.why);
    }
    assert_eq!(absent.class, FailureClass::CommandFailed, "{}", absent.why);
}

fn inspect(container: &str, format: &str) -> String {
    let output = sentinel_worker::podman::command()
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
        command: Vec::new(),
        ready: Some("true".into()),
        timeout: Duration::from_secs(60),
    }];
    let started =
        Services::start(setting(root, worker, attempt, &workspace, &wanted), wanted).unwrap();
    started.ready(&AtomicBool::new(false)).unwrap();
    let names = podman::names_in(worker, &Store::Shared).unwrap();
    let service = names.iter().find(|name| name.contains("service")).unwrap();
    let cgroup = |field: &str| {
        let pid = inspect(service, field);
        fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap()
    };
    let (own, monitor) = (cgroup("{{.State.Pid}}"), cgroup("{{.State.ConmonPid}}"));
    // crun from 1.29 on has the service one directory further down.
    let beside = Path::new(monitor.trim()).parent().unwrap();
    assert!(
        Path::new(own.trim()).starts_with(beside)
            && beside.to_string_lossy().contains("libpod_pod"),
        "what passes the log on is not beside the service: {own}{monitor}"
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
        command: Vec::new(),
        ready: Some("redis-cli ping".into()),
        timeout: Duration::from_secs(60),
    }];
    let started =
        Services::start(setting(root, worker, attempt, &workspace, &wanted), wanted).unwrap();
    started.ready(&AtomicBool::new(false)).unwrap();
    // What a killed worker does: it runs no destructor.
    std::mem::forget(started);
    assert_eq!(podman::pods_in(worker, &Store::Shared).unwrap().len(), 1);
    assert_eq!(podman::names_in(worker, &Store::Shared).unwrap().len(), 2);
    let began = Instant::now();
    recovery::recover(root, worker).unwrap();
    assert_nothing_left(worker, root);
    assert!(began.elapsed() < Duration::from_secs(60));
}

/// What a machine without catatonit gets. Podman is told of it here, as it would find that program in a fixed place too.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1)"]
fn our_agent_holds_a_pod_until_it_is_told_to_end() {
    require();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let agent = sentinel_worker::step_agent::program();
    let conf = root.join("containers.conf");
    // The suite may have named a cgroup manager in the file that this one replaces.
    let given = std::env::var_os("CONTAINERS_CONF_OVERRIDE")
        .map_or_default(|given| fs::read_to_string(given).unwrap());
    fs::write(
        &conf,
        format!("{given}\n[containers]\ninit_path = {agent:?}\n"),
    )
    .unwrap();
    // SAFETY: nextest gives this test a process, and no other thread of it runs yet.
    unsafe { std::env::set_var("CONTAINERS_CONF_OVERRIDE", &conf) };
    // A new store: Podman makes the image of the first process once for each.
    let store = Store::private(root, &StorageKey::from_bytes([9; 32])).unwrap();
    let Store::Private { graph, run, .. } = &store else {
        panic!("a private store");
    };
    let _afterwards = std::mem::DropGuard::new((), |()| {
        let _ = podman::command()
            .args(["unshare", "rm", "-rf", "--"])
            .args([graph, run])
            .status();
    });
    let (worker, attempt) = (WorkerId::new(), AttemptId::new());
    let workspace = root.join("workspaces").join(attempt.to_string());
    fs::create_dir_all(&workspace).unwrap();
    let setting = Setting {
        store: store.clone(),
        ..setting(root, worker, attempt, &workspace, &[])
    };
    let services = Services::start(setting, Vec::new()).unwrap();
    services.pod(&AtomicBool::new(false)).unwrap();
    let ours = fs::read(agent).unwrap();
    let holds = |pid: &str| {
        fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|line| line.ends_with(b"\0-P\0"))
            && fs::read(format!("/proc/{pid}/exe")).is_ok_and(|program| program == ours)
    };
    // The runtime answers when it lets the first process go, which only then becomes our program.
    let until = Instant::now() + Duration::from_secs(10);
    let pid = loop {
        let mut all = fs::read_dir("/proc")
            .unwrap()
            .filter_map(|entry| entry.unwrap().file_name().into_string().ok());
        if let Some(pid) = all.find(|pid| holds(pid)) {
            break pid;
        }
        assert!(Instant::now() < until, "another program holds the pod");
        std::thread::sleep(Duration::from_millis(20));
    };
    // SAFETY: a plain signal to a process of this test's pod.
    unsafe { libc::kill(pid.parse().unwrap(), libc::SIGTERM) };
    let until = Instant::now() + Duration::from_secs(10);
    while holds(&pid) {
        assert!(Instant::now() < until, "it does not end");
        std::thread::sleep(Duration::from_millis(20));
    }
    services.destroy().unwrap();
    assert_eq!(podman::pods_in(worker, &store).unwrap(), [""; 0]);
}
