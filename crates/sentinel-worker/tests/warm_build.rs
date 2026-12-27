#![cfg(target_os = "linux")]

//! A real Cargo build over a restored `target`: what changed is built again, and only that.
//!
//! Gated like the rest of the executor suite: rootless containers, or Firecracker microVMs with
//! `SENTINEL_MICROVM_TESTS=1`.

#[path = "support/isolation.rs"]
mod isolation;

use std::{
    fs,
    path::Path,
    process::Command,
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::Duration,
};

use sentinel_core::{AttemptId, Event, Fence, JobId, RepoId, RunId, WorkerId};
use sentinel_link::session::{EventContext, JobContext};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::{cache::Trust, logs::Stream};
use sentinel_worker::{
    artifacts::NoSink,
    attempt::{self, Job, Output, Report, Verdict},
    images::Images,
    podman::{Network, Store},
};

const DIGEST: &str = "sha256:1716b3aa042d735f4566d14dc54e8037de9d69556e2d5dd58131d93a613d173d";
const PIPELINE: &str = r#"
schema: 1
on: [push]
jobs:
  build:
    image: docker.io/library/rust:1-alpine
    resources: { cpu: 2, memory: 1GiB }
    timeout: 10m
    cache:
      - { name: target, class: compiler, key: "cc-${{ hash_files('Cargo.toml') }}", paths: [target] }
    steps:
      - { id: build, run: cargo build --offline }
      - { id: run, run: ./target/debug/app }
"#;

/// Every attempt of one test is the same tenant's: a cache entry is never served across tenants.
fn tenant() -> sentinel_core::TenantId {
    static TENANT: std::sync::OnceLock<sentinel_core::TenantId> = std::sync::OnceLock::new();
    *TENANT.get_or_init(sentinel_core::TenantId::new)
}

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(output.status.success(), "{args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// Commits these files over what the repository holds.
fn commit(dir: &Path, files: &[(&str, &str)]) -> String {
    if !dir.exists() {
        fs::create_dir(dir).unwrap();
        git(dir, &["init", "-q", "--initial-branch=main"]);
    }
    for (rel, body) in files {
        let path = dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }
    git(dir, &["add", "."]);
    git(dir, &["commit", "-q", "--allow-empty", "-m", "change"]);
    git(dir, &["rev-parse", "HEAD"])
}

#[derive(Default)]
struct Printed(Mutex<Vec<u8>>);

impl Output for Printed {
    fn write(&self, _: u32, _: Stream, bytes: &[u8]) {
        self.0.lock().unwrap().extend_from_slice(bytes);
    }
    fn complete(&self) -> bool {
        true
    }
}

struct Silent;

impl Report for Silent {
    fn event(&self, _: AttemptId, _: Fence, _: Event) {}
    fn finish(&self, _: AttemptId, _: Fence, _: Event, _: Vec<u8>) {}
}

/// What one passing attempt at `sha` printed.
fn build(worker_dir: &Path, repo_dir: &Path, sha: &str, repo: RepoId) -> String {
    fs::create_dir_all(worker_dir).unwrap();
    let source = PinnedSource::new(repo_dir.to_str().unwrap(), sha, Some("main")).unwrap();
    let mut job = Job {
        worker: WorkerId::new(),
        attempt: AttemptId::new(),
        fence: Fence(1),
        job_index: 0,
        digest: DIGEST.to_owned(),
        spec: RunSpec::new(source, compile_str(PIPELINE).unwrap()).unwrap(),
        context: JobContext {
            source: None,
            source_valid_until: None,
            run: RunId::new(),
            repo,
            repo_name: "warm-build".to_owned(),
            job: JobId::new(),
            job_name: "build".to_owned(),
            sha: sha.to_owned(),
            event: EventContext {
                name: "push".into(),
                ref_name: "refs/heads/main".into(),
                base_ref: None,
                pr_number: None,
                key: "main".into(),
            },
            cancelled: false,
            needs: Vec::new(),
            tenant: tenant(),
            trust: Trust::Protected,
            outputs: Vec::new(),
            checkouts: Vec::new(),
            reuse_fresh: false,
        },
        images: Images::for_worker_data_dir(worker_dir).unwrap(),
        secret_bundle: sentinel_protocol::secrets::DeliveryBundle::empty(),
        caches: Vec::new(),
        reuse_seal: None,
        reuse_fresh: false,
        cache_budget_bytes: sentinel_cache::gc::DEFAULT_BUDGET_BYTES,
        mirrors: None,
        prepare_hold: Duration::ZERO,
        network: Network::None,
        runtime: isolation::runtime().unwrap_or_default(),
        store: Store::Shared,
    };
    let printed = Arc::new(Printed::default());
    let output: Arc<dyn Output> = printed.clone();
    let cancel = Arc::new(AtomicBool::new(false));
    let (verdict, summary) = attempt::run(
        worker_dir,
        &mut job,
        &Silent,
        output,
        Arc::new(NoSink),
        &cancel,
    );
    let text = String::from_utf8_lossy(&printed.0.lock().unwrap()).into_owned();
    assert_eq!(verdict, Verdict::Passed, "{}\n{text}", summary.detail);
    text
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_cached_cargo_build_runs_the_program_the_sources_say() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let origin = temp.path().join("origin");
    let worker = temp.path().join("worker");
    let repo = RepoId::new();
    let first = commit(
        &origin,
        &[
            (".gitignore", "target/\n"),
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nwords = { path = \"words\" }\n[workspace]\n",
            ),
            (
                "Cargo.lock",
                "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"words\"]\n\n[[package]]\nname = \"words\"\nversion = \"0.1.0\"\n",
            ),
            (
                "words/Cargo.toml",
                "[package]\nname = \"words\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("words/src/lib.rs", "pub const WORD: &str = \"old\";\n"),
            (
                "src/main.rs",
                "fn main() { println!(\"program says {}\", words::WORD); }\n",
            ),
        ],
    );
    let run = |sha: &str| build(&worker, &origin, sha, repo);

    let cold = run(&first);
    assert!(cold.contains("Compiling words") && cold.contains("program says old"));

    let unchanged = run(&first);
    assert!(unchanged.contains("program says old"), "{unchanged}");
    if !isolation::microvm() {
        assert!(!unchanged.contains("Compiling"), "{unchanged}");
    }

    let edited = commit(
        &origin,
        &[("words/src/lib.rs", "pub const WORD: &str = \"new\";\n")],
    );
    let after = run(&edited);
    assert!(after.contains("program says new"), "{after}");
    assert!(after.contains("Compiling words"), "{after}");

    // The next output was built from the edit, so going back to the first source is a change again.
    let reverted = commit(
        &origin,
        &[("words/src/lib.rs", "pub const WORD: &str = \"old\";\n")],
    );
    let back = run(&reverted);
    assert!(back.contains("program says old"), "{back}");
}
