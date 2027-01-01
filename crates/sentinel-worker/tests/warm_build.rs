#![cfg(target_os = "linux")]

//! A real Cargo build over a restored `target`: what changed is built again, and only that.
//!
//! Gated like the rest of the executor suite: rootless containers, or Firecracker microVMs with
//! `SENTINEL_MICROVM_TESTS=1`.

#[path = "support/isolation.rs"]
mod isolation;

use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    process::Command,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use sentinel_cache::attach::Attached;
use sentinel_core::{AttemptId, Event, Fence, JobId, RepoId, RunId, WorkerId};
use sentinel_link::session::JobContext;
use sentinel_pipeline::EventValues;
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::{cache::Trust, logs::Stream};
use sentinel_worker::{
    artifacts::NoSink,
    attempt::{self, Job, Output, Report, Runtime, Verdict},
    images::Images,
    podman::{self, Network, Store},
};

/// A job built from what an earlier one left behind, and how to run it.
struct Recipe<'a> {
    digest: &'static str,
    pipeline: &'a str,
    /// How long the job waits between its checkout and its caches.
    hold: Option<attempt::Hold>,
}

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
fn build(
    recipe: &Recipe<'_>,
    worker_dir: &Path,
    repo_dir: &Path,
    sha: &str,
    repo: RepoId,
) -> String {
    build_with_caches(recipe, worker_dir, repo_dir, sha, repo).0
}

/// What one passing attempt at `sha` printed, and the caches it had.
fn build_with_caches(
    recipe: &Recipe<'_>,
    worker_dir: &Path,
    repo_dir: &Path,
    sha: &str,
    repo: RepoId,
) -> (String, Vec<Attached>) {
    // Two at once would get in each other's way.
    static OVERLAYS: OnceLock<bool> = OnceLock::new();
    fs::create_dir_all(worker_dir).unwrap();
    let source = PinnedSource::new(repo_dir.to_str().unwrap(), sha, Some("main")).unwrap();
    let mut job = Job {
        worker: WorkerId::new(),
        attempt: AttemptId::new(),
        fence: Fence(1),
        job_index: 0,
        digest: recipe.digest.to_owned(),
        spec: RunSpec::new(source, compile_str(recipe.pipeline).unwrap()).unwrap(),
        context: JobContext {
            source: None,
            source_valid_until: None,
            run: RunId::new(),
            repo,
            repo_name: "warm-build".to_owned(),
            job: JobId::new(),
            job_name: "build".to_owned(),
            sha: sha.to_owned(),
            event: EventValues {
                name: "push".into(),
                ref_name: "refs/heads/main".into(),
                key: "main".into(),
                ..Default::default()
            },
            cancelled: false,
            needs: Vec::new(),
            tenant: tenant(),
            trust: Trust::Protected,
            outputs: Vec::new(),
            checkouts: Vec::new(),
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
        prepare_hold: recipe.hold.clone(),
        network: Network::None,
        runtime: Runtime {
            overlays: *OVERLAYS.get_or_init(|| podman::mounts_overlays(worker_dir).is_ok()),
            ..isolation::warm_runtime().unwrap_or_default()
        },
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
    isolation::put_away(job.attempt, &job.store);
    isolation::settle(worker_dir);
    let text = String::from_utf8_lossy(&printed.0.lock().unwrap()).into_owned();
    // Shown when the test fails: whether a cold build had no cache, or had one that was no use.
    for cache in &job.caches {
        eprintln!(
            "{} {}: {:?} {:?}",
            &sha[..8],
            cache.name,
            cache.outcome,
            cache.stats
        );
    }
    assert_eq!(verdict, Verdict::Passed, "{}\n{text}", summary.detail);
    (text, job.caches)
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
    let cargo = Recipe {
        digest: DIGEST,
        pipeline: PIPELINE,
        hold: None,
    };
    let run = |sha: &str| build(&cargo, &worker, &origin, sha, repo);

    let cold = run(&first);
    assert!(cold.contains("Compiling words") && cold.contains("program says old"));

    let unchanged = run(&first);
    assert!(unchanged.contains("program says old"), "{unchanged}");
    assert!(!unchanged.contains("Compiling"), "{unchanged}");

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

/// Jobs of one repository share what they downloaded, and each leaves something in it. That says nothing about what
/// another of them built: that one goes on with the downloads its output was built beside.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn what_another_job_left_in_shared_downloads_changes_no_other_build() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let (origin, worker) = (temp.path().join("origin"), temp.path().join("worker"));
    let repo = RepoId::new();
    let first = commit(
        &origin,
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\n",
            ),
            (
                "Cargo.lock",
                "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
            ),
            ("tool.txt", "old tool"),
            (
                "src/main.rs",
                "fn main() { println!(\"old source, {}\", include_str!(\"/cache/shared/word\")); }\n",
            ),
        ],
    );
    let job = |target: &str, before: &str| {
        let pipeline = format!(
            r#"
schema: 1
on: [push]
jobs:
  build:
    image: docker.io/library/rust:1-alpine
    resources: {{ cpu: 2, memory: 1GiB }}
    timeout: 10m
    env: {{ CARGO_TARGET_DIR: /cache/target }}
    cache:
      - {{ name: shared, class: downloads, key: "shared-1", paths: [/cache/shared] }}
      - {{ name: {target}, class: compiler, key: "{target}-1", paths: [/cache/target] }}
    steps:
      - id: before
        run: |
          {before}
      - {{ id: run, run: cargo run --offline }}
"#
        );
        Recipe {
            digest: DIGEST,
            pipeline: pipeline.leak(),
            hold: None,
        }
    };
    let run = |target, before, sha: &str| {
        build_with_caches(&job(target, before), &worker, &origin, sha, repo)
    };
    let builds = |text: &str| text.contains("Compiling app");

    let (cold, _) = run("mine", "echo -n word one >/cache/shared/word", &first);
    assert!(builds(&cold) && cold.contains("old source, word one"));
    let (other, _) = run("other", "echo used >/cache/shared/used", &first);
    assert!(builds(&other), "it has output of its own");

    let (unchanged, caches) = run("mine", "echo used again >/cache/shared/used", &first);
    assert!(unchanged.contains("old source, word one"), "{unchanged}");
    assert!(!builds(&unchanged), "{unchanged}");
    let copied: u64 = caches.iter().map(|cache| cache.stats.copied_bytes).sum();
    assert_eq!(copied, 0);

    let edited = commit(
        &origin,
        &[
            (
                "src/main.rs",
                "fn main() { println!(\"new source, {}\", include_str!(\"/cache/shared/word\")); }\n",
            ),
            ("tool.txt", "new tool"),
        ],
    );
    // As make does: a tool that is newer than what it is made from is not made again.
    let tool = "[ /cache/shared/tool -nt tool.txt ] || cp tool.txt /cache/shared/tool; cat /cache/shared/tool";
    // With the time of an old file, as an unpacked archive has it, so that Cargo would not see it.
    let word = "echo -n word two >/cache/shared/word; touch -t 202001010000 /cache/shared/word";
    let before: &'static str = format!("{tool}; {word}").leak();
    let (other, _) = run("other", before, &edited);
    assert!(
        other.contains("new source") && other.contains("new tool"),
        "{other}"
    );
    let (mine, _) = run("mine", tool, &first);
    assert!(mine.contains("old source, word one"), "{mine}");
    assert!(
        mine.contains("old tool") && !mine.contains("new tool"),
        "{mine}"
    );
    let (mine, _) = run("mine", tool, &edited);
    assert!(mine.contains("new source, word one"), "{mine}");
    assert!(mine.contains("new tool"), "{mine}");
}

/// Keeps the sources of a tool, as a script does that looks only at the commit it checked out last, and builds the tool.
/// Its build script leaves out the messages it does not find, and its messages lie behind a link.
const LINKED_PIPELINE: &str = r#"
schema: 1
on: [push]
jobs:
  build:
    image: docker.io/library/rust:1-alpine
    resources: { cpu: 2, memory: 1GiB }
    timeout: 10m
    cache:
      - { name: tools, class: compiler, key: tools, paths: [/cache/tools] }
    steps:
      - id: sync
        run: |
          [ "$(cat /cache/tools/pin 2>/dev/null)" != one ] || { echo there; exit 0; }
          cp -a tool shared /cache/tools/
          echo one >/cache/tools/pin
      - { id: run, run: cd /cache/tools/tool && cargo run --offline }
"#;

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_tool_built_from_cached_sources_has_what_lies_behind_their_links() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let (origin, worker) = (temp.path().join("origin"), temp.path().join("worker"));
    let files = [
        (
            "tool/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\n",
        ),
        (
            "tool/Cargo.lock",
            "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
        ),
        ("shared/en", "invalid input"),
        (
            "tool/build.rs",
            r#"fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let text = std::fs::read_to_string("messages/en").inspect(|_| println!("cargo:rerun-if-changed=messages/en"));
    println!("cargo:rustc-env=TEXT={}", text.unwrap_or("its-key".into()));
}
"#,
        ),
        (
            "tool/src/main.rs",
            "fn main() { println!(\"it says: {}\", env!(\"TEXT\")); }\n",
        ),
    ];
    commit(&origin, &files);
    std::os::unix::fs::symlink("../shared", origin.join("tool/messages")).unwrap();
    let sha = commit(&origin, &[]);
    let recipe = Recipe {
        digest: DIGEST,
        pipeline: LINKED_PIPELINE,
        hold: None,
    };
    let repo = RepoId::new();
    let run = || build(&recipe, &worker, &origin, &sha, repo);
    let cold = run();
    assert!(cold.contains("it says: invalid input"), "{cold}");
    let warm = run();
    assert!(
        warm.contains("there") && warm.contains("it says: invalid input"),
        "{warm}"
    );
    assert!(!warm.contains("Compiling"), "{warm}");
}

/// The first job builds from a source it changed itself, and hides that from the file's own time.
const PATCHING_PIPELINE: &str = r#"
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
      - id: patch
        run: |
          [ ! -e target/patched ] || exit 0
          mkdir -p target
          touch target/patched
          sed -i s/committed/patched/ src/main.rs
          touch -r Cargo.toml src/main.rs
      - { id: run, run: cargo run --offline }
"#;

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_source_that_the_job_before_changed_is_built_again_as_it_was_committed() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let (origin, worker) = (temp.path().join("origin"), temp.path().join("worker"));
    let sha = commit(
        &origin,
        &[
            (".gitignore", "target/\n"),
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\n",
            ),
            (
                "Cargo.lock",
                "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
            ),
            (
                "src/main.rs",
                "fn main() { println!(\"says committed\"); }\n",
            ),
        ],
    );
    let recipe = Recipe {
        digest: DIGEST,
        pipeline: PATCHING_PIPELINE,
        hold: None,
    };
    let repo = RepoId::new();
    let run = || build(&recipe, &worker, &origin, &sha, repo);
    let first = run();
    assert!(first.contains("says patched"), "{first}");
    let second = run();
    assert!(second.contains("says committed"), "{second}");
    let third = run();
    assert!(
        third.contains("says committed") && !third.contains("Compiling"),
        "{third}"
    );
}

/// Every job changes what the one before left, each time in another way.
const CHANGING_PIPELINE: &str = r#"
schema: 1
on: [push]
jobs:
  change:
    image: docker.io/library/rust:1-alpine
    resources: { cpu: 1, memory: 256MiB }
    timeout: 10m
    cache:
      - { name: kept, class: compiler, key: "kept-1", paths: [/cache/kept, held] }
    steps:
      - id: change
        run: |
          set -e
          for dir in /cache/kept held; do
            cd $dir
            case $(ls) in
              '')
                mkdir -p tree/deep swapped
                echo same >tree/same; echo old >tree/deep/edited; echo old >tree/gone; echo old >swapped/file
                echo old >file; ln tree/same linked ;;
              *edited*) echo unchanged ;;
              *linked*)
                echo new >tree/deep/edited; rm tree/gone linked; rm -r swapped; echo new >swapped
                rm file; mkdir file; echo new >file/below; touch edited ;;
            esac
            find . -type f | sort | while read name; do echo "$dir $name $(cat $name)"; done
            cd /workspace
          done
"#;

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_cache_holds_what_the_last_job_left_whatever_it_wrote_or_removed() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let (origin, worker) = (temp.path().join("origin"), temp.path().join("worker"));
    let sha = commit(&origin, &[(".gitignore", "held/\n")]);
    let recipe = Recipe {
        digest: DIGEST,
        pipeline: CHANGING_PIPELINE,
        hold: None,
    };
    let repo = RepoId::new();
    let run = || build(&recipe, &worker, &origin, &sha, repo);
    let shown = |files: &[(&str, &str)]| -> String {
        let dirs = ["/cache/kept", "held"].into_iter();
        dirs.flat_map(|dir| {
            files
                .iter()
                .map(move |(name, text)| format!("{dir} ./{name} {text}\n"))
        })
        .collect()
    };
    let first = [
        ("file", "old"),
        ("linked", "same"),
        ("swapped/file", "old"),
        ("tree/deep/edited", "old"),
        ("tree/gone", "old"),
        ("tree/same", "same"),
    ];
    assert_eq!(run(), shown(&first));
    let second = [
        ("edited", ""),
        ("file/below", "new"),
        ("swapped", "new"),
        ("tree/deep/edited", "new"),
        ("tree/same", "same"),
    ];
    assert_eq!(run(), shown(&second));
    let third = format!("unchanged\n{}", shown(&second[..]));
    let third = third.replacen("held ", "unchanged\nheld ", 1);
    assert_eq!(run(), third);
    assert_eq!(run(), third);

    // The files of a job may be stored as they are, and none of the later ones wrote to what was stored.
    let mut generations = 0;
    let mut pending = vec![worker];
    while let Some(dir) = pending.pop() {
        if let Ok(blob) = sentinel_cache::manifest::read_files(&dir) {
            generations += 1;
            for entry in blob.entries {
                let bytes = std::fs::read(dir.join(&entry.path)).unwrap();
                assert_eq!(
                    *blake3::hash(&bytes).as_bytes(),
                    entry.digest,
                    "{}",
                    entry.path
                );
            }
        } else if let Ok(entries) = std::fs::read_dir(&dir) {
            let entries = entries.map(Result::unwrap);
            pending.extend(
                entries
                    .filter(|e| e.file_type().unwrap().is_dir())
                    .map(|e| e.path()),
            );
        }
    }
    assert!(generations >= 2, "{generations}");
}

/// Fills what is missing, builds when a dependency is newer than the output, and with `change` in the checkout writes
/// over its dependencies. It lasts long enough for two of them to run side by side, and builds in a later second than
/// that of any time the dependencies got, because its shell compares no finer.
const DEPENDENT_STEPS: &str = r#"
    steps:
      - id: go
        run: |
          deps=/cache/deps out=/cache/out
          [ -e $deps/lib ] || { mkdir -p $deps/d; cp lock $deps/lib; echo kept > $deps/d/gone; echo filled; }
          if [ -d $out ] && ! [ $out/app -nt $deps/lib ]; then sleep 2; cp $deps/lib $out/app; echo built; fi
          if [ -e change ]; then echo changed > $deps/lib; rm -r $deps/d; echo more > $deps/new; fi
          sleep 3
          echo "$(cat $deps/lib) $(ls $deps | tr '\n' ' ')"
"#;

/// Dependencies that another job filled, beside older output: one job copies them, the next ones are shown that copy.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn dependencies_beside_older_output_are_copied_once_and_later_jobs_share_the_copy() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let (origin, worker) = (temp.path().join("origin"), temp.path().join("worker"));
    let first = commit(&origin, &[("lock", "one\n")]);
    let second = commit(&origin, &[("lock", "two\n")]);
    let changing = commit(&origin, &[("change", "")]);
    let pipeline = |out: &str| {
        format!(
            "schema: 1\non: [push]\njobs:\n  build:\n    image: docker.io/library/rust:1-alpine\n    resources: {{ cpu: 1, memory: 512MiB }}\n    timeout: 5m\n    cache:\n      - {{ name: deps, class: dependencies, key: \"deps-${{{{ hash_files('lock') }}}}\", paths: [/cache/deps] }}\n{out}{DEPENDENT_STEPS}"
        )
    };
    let installs = pipeline("");
    let builds =
        pipeline("      - { name: out, class: compiler, key: out, paths: [/cache/out] }\n");
    let repo = RepoId::new();
    let run = |pipeline: &str, sha: &str| {
        let recipe = Recipe {
            digest: DIGEST,
            pipeline,
            hold: None,
        };
        let (text, mut caches) = build_with_caches(&recipe, &worker, &origin, sha, repo);
        let deps = caches.iter().position(|c| c.name == "deps").unwrap();
        (text, caches.swap_remove(deps))
    };
    let both = |one: &str, other: &str| {
        std::thread::scope(|scope| {
            let one = scope.spawn(|| run(&builds, one));
            let other = run(&builds, other);
            (one.join().unwrap(), other)
        })
    };

    assert_eq!(run(&builds, &first).0, "filled\nbuilt\none d lib \n");
    assert_eq!(run(&installs, &second).0, "filled\ntwo d lib \n");

    let (one, other) = both(&second, &second);
    for (text, deps) in [&one, &other] {
        assert_eq!(text, "built\ntwo d lib \n");
        assert!(deps.stats.copied_bytes > 0 && deps.targets[0].overlay.is_none());
    }
    assert!(one.1.at.is_some() && one.1.at == other.1.at);

    // Each has the same tree below its own changes.
    let (reads, writes) = both(&second, &changing);
    assert_eq!(reads.0, "two d lib \n");
    assert_eq!(writes.0, "changed lib new \n");
    let lower = |deps: &Attached| {
        assert_eq!((deps.stats.copied_bytes, deps.at), (0, one.1.at));
        deps.targets[0].overlay.as_ref().unwrap().lower.clone()
    };
    let kept = lower(&reads.1);
    assert_eq!(kept, lower(&writes.1));
    let time = |path: &Path| fs::metadata(path).unwrap().modified().unwrap();
    let at = std::time::UNIX_EPOCH + Duration::from_nanos(one.1.at.unwrap() as u64);
    assert_eq!(fs::read(kept.join("lib")).unwrap(), b"two\n");
    assert_eq!(fs::read(kept.join("d/gone")).unwrap(), b"kept\n");
    assert!(!kept.join("new").exists());
    for path in [&kept, &kept.join("lib"), &kept.join("d")] {
        assert_eq!(time(path), at, "{}", path.display());
    }
}

const GO_DIGEST: &str = "sha256:af1bfc2614ebb1dbd31af514b78740fd678850e76498762b425ecee4c5c6ea80";
const GO_PIPELINE: &str = r#"
schema: 1
on: [push]
jobs:
  test:
    image: docker.io/library/golang:1.27.3-trixie
    resources: { cpu: 2, memory: 2GiB }
    timeout: 10m
    # With this Go says why it did not take a cached result.
    env: { GOFLAGS: -mod=mod, GOTOOLCHAIN: local, GOCACHE: /cache/go, GOPATH: /tmp/go, HOME: /tmp, GODEBUG: gocachetest=1 }
    cache:
      - { name: go, class: compiler, key: "go-${{ hash_files('go.mod') }}", paths: [/cache/go] }
    steps:
      - { id: test, run: go test -v ./... }
"#;

/// The tests read a file, list a directory and resolve a path, and print what they found.
const GO_TEST: &str = r#"package words

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestWords(t *testing.T) {
	word, err := os.ReadFile("testdata/word")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := filepath.EvalSymlinks("/workspace/testdata/word"); err != nil {
		t.Fatal(err)
	}
	fmt.Printf("word=%s entries=%d\n", word, len(entries))
}
"#;

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_cached_go_test_is_run_again_when_anything_it_read_changed() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let (origin, worker) = (temp.path().join("origin"), temp.path().join("worker"));
    let repo = RepoId::new();
    let go = Recipe {
        digest: GO_DIGEST,
        pipeline: GO_PIPELINE,
        hold: None,
    };
    let files = [
        ("go.mod", "module example.test/words\n\ngo 1.27\n"),
        ("words.go", "package words\n"),
        ("words_test.go", GO_TEST),
        ("testdata/word", "one"),
        ("README", "one"),
    ];
    let first = commit(&origin, &files);
    let run = |sha: &str| build(&go, &worker, &origin, sha, repo);
    let cached = |out: &str| out.contains("(cached)");

    let cold = run(&first);
    assert!(
        cold.contains("word=one entries=1") && !cached(&cold),
        "{cold}"
    );
    let same = run(&first);
    assert!(
        same.contains("word=one entries=1") && cached(&same),
        "{cold}\n{same}"
    );

    // As long as before, so only its time tells Go that it changed.
    let edited = run(&commit(&origin, &[("testdata/word", "two")]));
    assert!(
        edited.contains("word=two entries=1") && !cached(&edited),
        "{edited}"
    );
    let reverted = run(&commit(&origin, &[("testdata/word", "one")]));
    assert!(reverted.contains("word=one"), "{reverted}");
    let added = run(&commit(&origin, &[("testdata/more", "x")]));
    assert!(
        added.contains("word=one entries=2") && !cached(&added),
        "{added}"
    );

    // A file beside them that the test does not read leaves its result valid.
    let settled = commit(&origin, &[]);
    // Go keeps no result of a test that read a file younger than this.
    std::thread::sleep(Duration::from_secs(2));
    let before = run(&settled);
    let again = run(&settled);
    assert!(
        again.contains("entries=2") && cached(&again),
        "{before}\n{again}"
    );
}

/// Every job downloads one more version of a module, which `proxy.go` offers to it as a module proxy does.
const MODULES_PIPELINE: &str = r#"
schema: 1
on: [push]
jobs:
  download:
    image: docker.io/library/golang:1.27.3-trixie
    resources: { cpu: 2, memory: 2GiB }
    timeout: 10m
    env: { GOTOOLCHAIN: local, GOCACHE: /tmp/cache, HOME: /tmp, GOPROXY: "file:///tmp/proxy", GOSUMDB: "off" }
    cache:
      - { name: modules, class: downloads, key: "modules-1", paths: [/go/pkg/mod] }
    steps:
      - id: download
        run: |
          set -e
          cd /tmp
          had=$(cd /go/pkg/mod/example.test 2>/dev/null && echo *) || had=
          echo "had: $had."
          version=v1.0.$(echo $had | wc -w)
          go run /workspace/proxy.go $version
          go mod download example.test/m@$version
          stat -c '%a %n' /go/pkg/mod/example.test/m@$version/deep
"#;

const PROXY: &str = r#"package main

import (
	"archive/zip"
	"os"
)

func main() {
	version, dir := os.Args[1], "/tmp/proxy/example.test/m/@v/"
	mod := []byte("module example.test/m\n")
	check(os.MkdirAll(dir, 0o755))
	check(os.WriteFile(dir+version+".info", []byte(`{"Version":"`+version+`"}`), 0o644))
	check(os.WriteFile(dir+version+".mod", mod, 0o644))
	file, err := os.Create(dir + version + ".zip")
	check(err)
	archive := zip.NewWriter(file)
	for name, body := range map[string][]byte{"go.mod": mod, "deep/m.go": []byte("package deep\n")} {
		entry, err := archive.Create("example.test/m@" + version + "/" + name)
		check(err)
		_, err = entry.Write(body)
		check(err)
	}
	check(archive.Close())
	check(file.Close())
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
"#;

/// Go takes the right to write from every directory of a module it unpacks.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn the_modules_go_downloads_stay_in_the_cache() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let (origin, worker) = (temp.path().join("origin"), temp.path().join("worker"));
    let sha = commit(&origin, &[("proxy.go", PROXY)]);
    let recipe = Recipe {
        digest: GO_DIGEST,
        pipeline: MODULES_PIPELINE,
        hold: None,
    };
    let repo = RepoId::new();
    let mut had = String::new();
    for version in 0..3 {
        let printed = build(&recipe, &worker, &origin, &sha, repo);
        assert!(printed.contains(&format!("had: {had}.\n")), "{printed}");
        assert!(
            printed.contains("555 /go/pkg/mod/example.test"),
            "{printed}"
        );
        had = format!("{had} m@v1.0.{version}").trim_start().to_owned();
    }
}

const MAKE_PIPELINE: &str = r#"
schema: 1
on: [push]
jobs:
  build:
    image: docker.io/library/golang:1.27.3-trixie
    resources: { cpu: 1, memory: 512MiB }
    timeout: 10m
    cache:
      - { name: out, class: compiler, key: "out-1", paths: [out, /cache/abs] }
    steps:
      - { id: make, run: make -s && cat out/all /cache/abs/list }
"#;

/// Rules that depend on files, on directories, and on both; every output says exactly what it was made from.
const MAKEFILE: &str = "FILES := $(sort $(shell find src -type f))
DIRS := $(shell find src -type d)
all: out/all /cache/abs/list
out/all: $(FILES:src/%=out/%.o) $(DIRS)
\tfor f in $(FILES:src/%=out/%.o); do cat $$f; done > $@
out/%.o: src/%
\tmkdir -p $(@D) && echo \"$* $$(cat $<)\" > $@
/cache/abs/list: $(DIRS)
\tfind src -type f | sort > $@
";

/// The property behind every tool that compares times: after any sequence of commits, building over the last job's
/// output gives what a clean build of the same commit would.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_build_over_a_cache_is_the_build_of_the_sources_whatever_changed() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let (origin, worker) = (temp.path().join("origin"), temp.path().join("worker"));
    let repo = RepoId::new();
    let make = Recipe {
        digest: GO_DIGEST,
        pipeline: MAKE_PIPELINE,
        hold: None,
    };
    let mut tree: BTreeMap<String, String> = ["a", "b", "d/x", "d/y", "d/e/z"]
        .into_iter()
        .map(|name| (name.to_owned(), "0".to_owned()))
        .collect();
    commit(&origin, &[("Makefile", MAKEFILE), (".gitignore", "out/\n")]);
    // Values repeat, so content comes back to what an older output was made from.
    let mut seed = 0x9e37_79b9_u32;
    let mut random = |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed as usize % below
    };
    let mut history = Vec::new();
    for round in 0..24 {
        let names: Vec<String> = tree.keys().cloned().collect();
        let pick = names[random(names.len())].clone();
        let did = match random(7) {
            _ if round == 0 => "start".to_owned(),
            0 => {
                let name = format!("d/new{}", random(3));
                tree.insert(name.clone(), "0".into());
                format!("add {name}")
            }
            1 if tree.len() > 3 => {
                tree.remove(&pick);
                format!("remove {pick}")
            }
            2 => {
                let other = names[random(names.len())].clone();
                let (one, two) = (tree[&pick].clone(), tree[&other].clone());
                tree.insert(pick.clone(), two);
                tree.insert(other.clone(), one);
                format!("swap {pick} {other}")
            }
            3 => "nothing".to_owned(),
            _ => {
                let value = random(3).to_string();
                tree.insert(pick.clone(), value.clone());
                format!("edit {pick} = {value}")
            }
        };
        history.push(did);
        let src = origin.join("src");
        let _ = fs::remove_dir_all(&src);
        let files: Vec<(String, &str)> = tree
            .iter()
            .map(|(name, value)| (format!("src/{name}"), value.as_str()))
            .collect();
        let files: Vec<(&str, &str)> = files.iter().map(|(n, v)| (n.as_str(), *v)).collect();
        let sha = commit(&origin, &files);
        // Make lists the outputs in the order of its sorted names, as `sort` does the paths.
        let mut expected = String::new();
        for (name, value) in &tree {
            expected += &format!("{name} {value}\n");
        }
        for name in tree.keys() {
            expected += &format!("src/{name}\n");
        }
        assert_eq!(
            build(&make, &worker, &origin, &sha, repo),
            expected,
            "{history:#?}"
        );
    }
}

/// Cargo's output under the class whose files were never compared with the checkout.
const CARGO_AS_DEPENDENCIES: &str = r#"
schema: 1
on: [push]
jobs:
  build:
    image: docker.io/library/rust:1-alpine
    resources: { cpu: 2, memory: 1GiB }
    timeout: 10m
    cache:
      - { name: target, class: dependencies, key: "cc-${{ hash_files('Cargo.toml') }}", paths: [target] }
    steps:
      - { id: run, run: cargo run --offline }
"#;

const MAKE_AS_DEPENDENCIES: &str = r#"
schema: 1
on: [push]
jobs:
  build:
    image: docker.io/library/golang:1.27.3-trixie
    resources: { cpu: 1, memory: 512MiB }
    timeout: 10m
    cache:
      - { name: out, class: dependencies, key: "out-1", paths: [out, /cache/abs] }
    steps:
      - { id: make, run: make -s && cat out/all /cache/abs/list }
"#;

/// The older commit is built while the newer one is already checked out, so what it leaves is younger than every
/// source of the newer one.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn output_of_a_build_that_ran_beside_the_checkout_does_not_hide_a_change() {
    isolation::require();
    let cargo = [
        (".gitignore", "target/\n"),
        (
            "Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\n",
        ),
        (
            "Cargo.lock",
            "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
        ),
        ("src/main.rs", "fn main() { println!(\"says old\"); }\n"),
    ];
    let make = [
        ("Makefile", MAKEFILE),
        (".gitignore", "out/\n"),
        ("src/a", "says old"),
    ];
    let cases: [(_, _, &[_], _); 3] = [
        (
            DIGEST,
            CARGO_AS_DEPENDENCIES,
            &cargo,
            ("src/main.rs", "fn main() { println!(\"says new\"); }\n"),
        ),
        (
            GO_DIGEST,
            MAKE_AS_DEPENDENCIES,
            &make,
            ("src/a", "says new"),
        ),
        (GO_DIGEST, MAKE_PIPELINE, &make, ("src/a", "says new")),
    ];
    std::thread::scope(|scope| {
        for (digest, pipeline, files, edit) in cases {
            scope.spawn(move || {
                let temp = tempfile::tempdir().unwrap();
                let (origin, worker) = (temp.path().join("origin"), temp.path().join("worker"));
                let repo = RepoId::new();
                let recipe = |hold| Recipe {
                    digest,
                    pipeline,
                    hold,
                };
                let old = commit(&origin, files);
                let new = commit(&origin, &[edit]);
                // Dropped once the older build is over, also when that fails.
                let (over, waits) = (Arc::new(()), Arc::new(AtomicBool::new(false)));
                let hold: attempt::Hold = {
                    let (over, waits) = (Arc::downgrade(&over), Arc::clone(&waits));
                    Arc::new(move |_| {
                        waits.store(true, Ordering::Release);
                        over.strong_count() > 0
                    })
                };
                let newer = recipe(Some(hold));
                std::thread::scope(|scope| {
                    let held = scope.spawn(|| build(&newer, &worker, &origin, &new, repo));
                    while !waits.load(Ordering::Acquire) {
                        assert!(!held.is_finished(), "the newer build did not wait");
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    std::thread::sleep(Duration::from_secs(2));
                    let first = build(&recipe(None), &worker, &origin, &old, repo);
                    drop(over);
                    assert!(first.contains("says old"), "{first}");
                    let second = held.join().unwrap();
                    assert!(second.contains("says new"), "{pipeline}\n{second}");
                });
            });
        }
    });
}

/// The recipe for Docker layers as docs/recipes.md has it: the next job takes a layer from the cache and does not run
/// its command again, also when a later line of the Dockerfile changed.
#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn docker_layers_come_back_from_the_cache_in_the_next_job() {
    isolation::require();
    let recipes = include_str!("../../../docs/recipes.md");
    let (_, section) = recipes.split_once("## Docker layers").unwrap();
    let (_, block) = section.split_once("```yaml\n").unwrap();
    let (keys, _) = block.split_once("```").unwrap();
    // The base comes from the job's own image, so nothing needs a network.
    let base = "steps:\n  - {id: base, run: 'tar -c /bin /lib /lib64 >root.tar'}\n";
    let keys = keys.replacen("steps:\n", base, 1);
    let keys: String = keys.lines().map(|line| format!("    {line}\n")).collect();
    let pipeline = format!(
        "schema: 1\non: [push]\njobs:\n  build:\n    image: docker.io/library/busybox:1.36\n    resources: {{cpu: 2, memory: 1GiB}}\n\
         {keys}      - {{id: show, run: docker run --rm app cat /made /source}}\n"
    );
    let recipe = Recipe {
        digest: "sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662",
        pipeline: pipeline.leak(),
        hold: None,
    };
    let temp = tempfile::tempdir().unwrap();
    let (repo_dir, worker) = (temp.path().join("repo"), temp.path().join("worker"));
    let repo = RepoId::new();
    let dockerfile = "FROM scratch\nADD root.tar /\nRUN cat /proc/sys/kernel/random/uuid >/made\nCOPY source /\n";
    let changed = format!("{dockerfile}ENV A=1\n");
    let made: Vec<String> = [
        [("Dockerfile", dockerfile), ("source", "source one\n")],
        [("Dockerfile", dockerfile), ("source", "source two\n")],
        [("Dockerfile", &changed), ("source", "source three\n")],
    ]
    .into_iter()
    .map(|files| {
        let sha = commit(&repo_dir, &files);
        let said = build(&recipe, &worker, &repo_dir, &sha, repo);
        let (_, source) = files[1];
        let (before, _) = said
            .rsplit_once(source)
            .expect("the image has the new file");
        before.trim_end().rsplit('\n').next().unwrap().to_owned()
    })
    .collect();
    assert_eq!(made[0].len(), 36, "{made:?}");
    assert_eq!(made[0], made[1], "the layer was made again");
    assert_eq!(made[0], made[2], "the layer was made again");
}
