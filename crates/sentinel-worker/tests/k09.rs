#![cfg(target_os = "linux")]

//! Cache publication under the isolation of the run: rootless containers, or Firecracker microVMs with
//! `SENTINEL_MICROVM_TESTS=1` (see `support/isolation.rs`).

#[path = "support/isolation.rs"]
mod isolation;

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex, atomic::AtomicBool},
};

use sentinel_cache::{
    Os, Platform, Scope,
    attach::{self, ROOT_DIR},
    scope,
};
use sentinel_core::{AttemptId, Event, Fence, JobId, RepoId, RunId, WorkerId};
use sentinel_link::session::JobContext;
use sentinel_pipeline::EventValues;
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::{
    cache::{Class, Trust},
    negotiate::Arch,
    summary::AttemptSummary,
};
use sentinel_worker::{
    artifacts::NoSink,
    attempt::{self, CacheNote, CacheOutcome, Job, NoOutput, Report, Verdict},
    images::Images,
};

const IMAGE: &str = "docker.io/library/busybox";
const DIGEST: &str = "sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";
const KEY: &str = "k09-deps";
const REPO_NAME: &str = "k09-worker";

const PIPELINE: &str = r#"
schema: 1
on: [push]
jobs:
  build:
    image: docker.io/library/busybox:1.36
    resources: { cpu: 1, memory: 128MiB }
    timeout: 5m
    cache:
      - name: deps
        key: k09-deps
        paths: [vendor]
    steps:
      - id: work
        run: 'mkdir -p vendor && echo payload > vendor/lib'
"#;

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

/// A one-commit local repository the attempt checks out.
fn make_repo(dir: &Path) -> String {
    fs::create_dir(dir).unwrap();
    git(dir, &["init", "-q", "--initial-branch=main"]);
    fs::write(dir.join("seed.txt"), "seed\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-q", "-m", "one"]);
    git(dir, &["rev-parse", "HEAD"])
}

/// Keeps the cache notes that the default `Report::cache_note` drops.
#[derive(Default)]
struct Notes {
    cache: Mutex<Vec<CacheNote>>,
}

impl Report for Notes {
    fn event(&self, _: AttemptId, _: Fence, _: Event) {}
    fn finish(&self, _: AttemptId, _: Fence, _: Event, _: Vec<u8>) {}
    fn cache_note(&self, _: AttemptId, note: CacheNote) {
        self.cache.lock().unwrap().push(note);
    }
}

/// Every attempt of one test is the same tenant's: a cache entry is never served across tenants.
fn tenant() -> sentinel_core::TenantId {
    static TENANT: std::sync::OnceLock<sentinel_core::TenantId> = std::sync::OnceLock::new();
    *TENANT.get_or_init(sentinel_core::TenantId::new)
}

fn entry_dir(worker_dir: &Path, repo: RepoId, trust: Trust) -> PathBuf {
    let image = format!("{IMAGE}@{DIGEST}");
    let scope = Scope::new(
        tenant(),
        repo,
        Class::Dependencies,
        trust,
        Platform {
            os: Os::Linux,
            arch: if cfg!(target_arch = "aarch64") {
                Arch::Aarch64
            } else {
                Arch::X86_64
            },
        },
        Scope::toolchain_digest(image.as_bytes()),
        "deps",
    )
    .unwrap();
    scope.entry_dir(
        &worker_dir.join(ROOT_DIR),
        attach::entry_key(Class::Dependencies, KEY),
    )
}

fn make_job(worker_dir: &Path, repo_dir: &Path, sha: &str, repo: RepoId, trust: Trust) -> Job {
    // The worker's data directory exists before a worker prepares its image authority, as it does in service.
    std::fs::create_dir_all(worker_dir).unwrap();
    let compiled = compile_str(PIPELINE).unwrap();
    let source = PinnedSource::new(repo_dir.to_str().unwrap(), sha, Some("main")).unwrap();
    Job {
        worker: WorkerId::new(),
        attempt: AttemptId::new(),
        fence: Fence(1),
        job_index: 0,
        digest: DIGEST.to_owned(),
        spec: RunSpec::new(source, compiled).unwrap(),
        context: JobContext {
            outputs: Vec::new(),
            source: None,
            source_valid_until: None,
            checkouts: Vec::new(),
            run: RunId::new(),
            repo,
            repo_name: REPO_NAME.to_owned(),
            job: JobId::new(),
            job_name: "build".to_owned(),
            sha: sha.to_owned(),
            event: EventValues {
                name: "push".into(),
                ref_name: "refs/heads/main".into(),
                key: "k09".into(),
                ..Default::default()
            },
            cancelled: false,
            needs: Vec::new(),
            tenant: tenant(),
            trust,
            reuse_fresh: false,
            storage: Default::default(),
            usual: None,
        },
        images: Images::for_worker_data_dir(worker_dir).unwrap(),
        secret_bundle: sentinel_protocol::secrets::DeliveryBundle::empty(),
        caches: Vec::new(),
        reuse_seal: None,
        reuse_fresh: false,
        cache_budget_bytes: sentinel_cache::gc::DEFAULT_BUDGET_BYTES,
        mirrors: None,
        home: None,
        prepare_hold: None,
        network: sentinel_worker::podman::Network::None,
        runtime: isolation::runtime().unwrap_or_default(),
        store: sentinel_worker::podman::Store::Shared,
    }
}

fn run_attempt(worker_dir: &Path, job: &mut Job) -> (Verdict, AttemptSummary, Vec<CacheNote>) {
    let notes = Notes::default();
    let cancel: Arc<AtomicBool> = Arc::new(AtomicBool::new(false));
    let (verdict, summary) = attempt::run(
        worker_dir,
        job,
        &notes,
        Arc::new(NoOutput),
        std::sync::Arc::new(NoSink),
        &cancel,
    );
    isolation::put_away(job.attempt, &job.store);
    (verdict, summary, notes.cache.lock().unwrap().clone())
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_failing_publish_is_a_note_never_the_verdict() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let repo_dir = temp.path().join("origin");
    let sha = make_repo(&repo_dir);
    let repo = RepoId::new();
    let worker_dir = temp.path().join("worker");

    let mut job = make_job(&worker_dir, &repo_dir, &sha, repo, Trust::Protected);
    let (verdict, summary, notes) = run_attempt(&worker_dir, &mut job);
    assert_eq!(verdict, Verdict::Passed);
    assert_eq!(summary.caches.len(), 1);
    assert_eq!(summary.caches[0].publish.as_deref(), Some("sealed"));
    assert!(matches!(notes[0].outcome, CacheOutcome::Sealed { .. }));
    let entry = entry_dir(&worker_dir, repo, Trust::Protected);

    fs::write(entry.join(scope::WRITING_NAME), b"not a directory").unwrap();

    let mut job = make_job(&worker_dir, &repo_dir, &sha, repo, Trust::Protected);
    let (verdict, summary, notes) = run_attempt(&worker_dir, &mut job);
    assert_eq!(
        verdict,
        Verdict::Passed,
        "a cache failure must never decide the verdict"
    );
    assert_eq!(summary.caches.len(), 1);
    let record = &summary.caches[0];
    assert_eq!(record.outcome, "hit", "the sabotaged lane is write-only");
    assert_eq!(record.publish.as_deref(), Some("failed"));
    assert!(matches!(notes[0].outcome, CacheOutcome::Failed(_)));
    assert!(
        summary
            .steps
            .iter()
            .all(|s| s.outcome == sentinel_protocol::summary::StepOutcome::Passed),
        "the steps ran and passed on restored bytes"
    );
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_pull_request_attempt_never_touches_protected_state() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let repo_dir = temp.path().join("origin");
    let sha = make_repo(&repo_dir);
    let repo = RepoId::new();
    let worker_dir = temp.path().join("worker");

    let mut job = make_job(&worker_dir, &repo_dir, &sha, repo, Trust::Protected);
    let (verdict, _, _) = run_attempt(&worker_dir, &mut job);
    assert_eq!(verdict, Verdict::Passed);
    let protected = entry_dir(&worker_dir, repo, Trust::Protected);
    let pr = entry_dir(&worker_dir, repo, Trust::PullRequest);
    let before = tree_snapshot(&protected);

    let mut job = make_job(&worker_dir, &repo_dir, &sha, repo, Trust::PullRequest);
    let (verdict, summary, notes) = run_attempt(&worker_dir, &mut job);
    assert_eq!(verdict, Verdict::Passed);
    assert_eq!(summary.caches[0].outcome, "absent");
    assert_eq!(summary.caches[0].publish.as_deref(), Some("sealed"));
    assert!(matches!(notes[0].outcome, CacheOutcome::Sealed { .. }));
    assert!(pr.is_dir(), "the PR publish sealed under its own scope");

    assert_eq!(tree_snapshot(&protected), before);
    assert!(pr.join(scope::CURRENT_NAME).exists());
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn publish_runs_with_the_container_stopped() {
    isolation::require();
    struct Probe {
        churn: PathBuf,
        written_at_publish: Mutex<Vec<bool>>,
    }
    impl Report for Probe {
        fn event(&self, _: AttemptId, _: Fence, _: Event) {}
        fn finish(&self, _: AttemptId, _: Fence, _: Event, _: Vec<u8>) {}
        fn cache_note(&self, _: AttemptId, _: CacheNote) {
            let changed = || fs::metadata(&self.churn).unwrap().modified().unwrap();
            let before = changed();
            std::thread::sleep(std::time::Duration::from_millis(300));
            let written = changed() != before;
            self.written_at_publish.lock().unwrap().push(written);
        }
    }
    let temp = tempfile::tempdir().unwrap();
    let repo_dir = temp.path().join("origin");
    let sha = make_repo(&repo_dir);
    let worker_dir = temp.path().join("worker");
    let mut job = make_job(
        &worker_dir,
        &repo_dir,
        &sha,
        RepoId::new(),
        Trust::Protected,
    );
    let yaml = PIPELINE.replace(
        "run: 'mkdir -p vendor && echo payload > vendor/lib'",
        "run: 'mkdir -p vendor && echo payload > vendor/lib && (while :; do date > vendor/churn; done) >/dev/null 2>&1 &'",
    );
    job.spec = RunSpec::new(job.spec.source.clone(), compile_str(&yaml).unwrap()).unwrap();
    let probe = Probe {
        churn: worker_dir
            .join("workspaces")
            .join(job.attempt.to_string())
            .join("vendor/churn"),
        written_at_publish: Mutex::new(Vec::new()),
    };
    let cancel: Arc<AtomicBool> = Arc::new(AtomicBool::new(false));
    let (verdict, summary) = attempt::run(
        &worker_dir,
        &mut job,
        &probe,
        Arc::new(NoOutput),
        std::sync::Arc::new(NoSink),
        &cancel,
    );
    isolation::put_away(job.attempt, &job.store);
    assert_eq!(verdict, Verdict::Passed);
    assert_eq!(summary.caches[0].publish.as_deref(), Some("sealed"));
    assert_eq!(
        *probe.written_at_publish.lock().unwrap(),
        [false],
        "nothing in the {} may run when publication reads the views",
        isolation::name()
    );
}

/// A microVM has to hand its caches over, which can take minutes. The verdict comes first, a cache whose copy fails is
/// not stored, and the verdict stays what it was.
#[test]
#[ignore = "needs a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn the_verdict_of_a_microvm_job_does_not_wait_for_its_caches() {
    isolation::require();
    assert!(isolation::microvm(), "SENTINEL_MICROVM_TESTS=1 is required");
    struct Probe {
        worker_dir: PathBuf,
        kill: bool,
        copied_at_verdict: Mutex<Vec<bool>>,
        notes: Mutex<Vec<CacheNote>>,
    }
    impl Report for Probe {
        fn event(&self, _: AttemptId, _: Fence, _: Event) {}
        fn finish(&self, attempt: AttemptId, _: Fence, event: Event, _: Vec<u8>) {
            assert_eq!(event, Event::Passed);
            let workspace = self.worker_dir.join("workspaces").join(attempt.to_string());
            let copied = workspace.join("vendor/lib").exists();
            self.copied_at_verdict.lock().unwrap().push(copied);
            if self.kill {
                let unit = sentinel_worker::microvm::scope_name(&self.worker_dir, attempt);
                // Its status says nothing: it also fails when the scope ends under it.
                Command::new("systemctl")
                    .args(["--user", "kill", "--signal=KILL", &unit])
                    .status()
                    .unwrap();
            }
        }
        fn cache_note(&self, _: AttemptId, note: CacheNote) {
            self.notes.lock().unwrap().push(note);
        }
    }
    let temp = tempfile::tempdir().unwrap();
    let repo_dir = temp.path().join("origin");
    let sha = make_repo(&repo_dir);
    let (repo, worker_dir) = (RepoId::new(), temp.path().join("worker"));
    for kill in [true, false] {
        let mut job = make_job(&worker_dir, &repo_dir, &sha, repo, Trust::Protected);
        let probe = Probe {
            worker_dir: worker_dir.clone(),
            kill,
            copied_at_verdict: Mutex::default(),
            notes: Mutex::default(),
        };
        let (verdict, summary) = attempt::run(
            &worker_dir,
            &mut job,
            &probe,
            Arc::new(NoOutput),
            Arc::new(NoSink),
            &Arc::new(AtomicBool::new(false)),
        );
        assert_eq!(verdict, Verdict::Passed);
        assert_eq!(*probe.copied_at_verdict.lock().unwrap(), [false]);
        assert_eq!(probe.notes.lock().unwrap().len(), 1);
        let stored = summary.caches[0].publish.as_deref();
        assert_eq!(stored, Some(if kill { "vm_lost" } else { "sealed" }));
        let current = entry_dir(&worker_dir, repo, Trust::Protected).join(scope::CURRENT_NAME);
        assert_eq!(current.exists(), !kill);
        assert!(!isolation::sandbox_exists(
            job.worker,
            &worker_dir,
            job.attempt
        ));
    }
}

fn tree_snapshot(dir: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let path = e.unwrap().path();
            let rel = path
                .strip_prefix(dir)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    out
}
