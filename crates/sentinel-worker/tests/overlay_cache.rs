#![cfg(target_os = "linux")]

//! A cache shown to a job through an overlay behaves and is sealed as a copy of it would be: the same script runs over
//! both in real rootless containers.

use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

use sentinel_cache::{
    Attached, FilesBlob, Os, Platform, Scope,
    attach::{UNKNOWN_TENANT, entry_key},
    clone::Backend,
    manifest::read_files,
    publish::{self, Published},
    restore::{self, Context},
};
use sentinel_core::{AttemptId, RepoId, UnixMillis, WorkerId};
use sentinel_pipeline::{expr::Template, run::StepCommand, schema::Cache};
use sentinel_protocol::{
    cache::{Class, Trust},
    negotiate::Arch,
};
use sentinel_worker::{
    podman::{self, Container, Limits, Mount, Network, Store},
    workspace,
};

const IMAGE: &str = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";
const KEY: &str = "deps-1";

struct Bench {
    dir: tempfile::TempDir,
    scope: Scope,
}

impl Bench {
    fn new(class: Class) -> Self {
        assert!(
            std::env::var_os("SENTINEL_PODMAN_TESTS").is_some(),
            "set SENTINEL_PODMAN_TESTS=1 as a rootless Podman account"
        );
        let dir = tempfile::tempdir().unwrap();
        let authfile = sentinel_worker::images::prepare_anonymous_authfile(dir.path()).unwrap();
        let limit = Duration::from_secs(600);
        podman::pull(IMAGE, &authfile, &Store::Shared, limit, &false.into()).unwrap();
        let platform = Platform {
            os: Os::Linux,
            arch: Arch::X86_64,
        };
        let toolchain = Scope::toolchain_digest(IMAGE.as_bytes());
        let (repo, trust) = (RepoId::new(), Trust::Protected);
        Self {
            dir,
            scope: Scope::new(
                UNKNOWN_TENANT,
                repo,
                class,
                trust,
                platform,
                toolchain,
                "deps",
            )
            .unwrap(),
        }
    }

    fn root(&self) -> PathBuf {
        self.dir.path().join("cache")
    }

    /// Restores the entry, runs `script` over it and seals what it left; answers what the script printed.
    fn job(&self, overlay: bool, script: &str) -> (Attached, Published, String) {
        let attempt = AttemptId::new();
        let ws = self.dir.path().join(attempt.to_string());
        fs::create_dir(&ws).unwrap();
        let scratch = workspace::overlays_beside(&ws);
        let decl = Cache {
            name: "deps".into(),
            class: self.scope.class,
            key: Template::parse(KEY).unwrap(),
            paths: vec!["/deps".into()],
        };
        let env = Context {
            cache_root: &self.root(),
            workspace: &ws,
            workspace_mount: podman::WORKSPACE_MOUNT,
            backend: Backend::Copy,
            checkout_began: SystemTime::now(),
            compiled: &[],
            overlay: overlay.then_some(&scratch),
        };
        let at = restore::restore(&env, &decl, Some(KEY.into()), self.scope.clone(), "attempt");
        assert_eq!(
            at.targets[0].overlay.is_some(),
            overlay && at.outcome.is_hit()
        );
        let mounts = [Mount {
            host: at.targets[0].dir.clone(),
            container: "/deps".into(),
            read_only: false,
            overlay: at.targets[0].overlay.clone(),
        }];
        let limits = Limits {
            cpu_millis: 1_000,
            memory_bytes: 256 << 20,
            pids: podman::DEFAULT_PIDS_LIMIT,
            disk_bytes: 0,
            lifetime_secs: 0,
        };
        let (worker, store, network) = (WorkerId::new(), Store::Shared, Network::None);
        let container = Container::start(
            worker, attempt, IMAGE, limits, &ws, &mounts, &store, network,
        )
        .unwrap();
        let step = StepCommand {
            argv: vec!["/bin/sh".into(), "-ec".into(), script.into()],
            env: Vec::new(),
            secrets: Vec::new(),
            secret_files: Vec::new(),
            workdir: None,
            timeout_secs: 120,
        };
        let exit = container.exec(&step, &[]).unwrap();
        assert_eq!(exit.code, Some(0), "{}", exit.stderr_excerpt());
        container.halt().unwrap();
        container.destroy().unwrap();
        let sealed = publish::commit(
            &self.root(),
            &at,
            Trust::Protected,
            UnixMillis::now(),
            Instant::now() + publish::CACHE_PUBLISH_TIMEOUT,
            &|| false,
        )
        .unwrap();
        workspace::remove_attempt_dirs(&ws).unwrap();
        assert!(!scratch.exists() && !ws.exists());
        let printed = String::from_utf8_lossy(&exit.stdout).into_owned();
        (at, sealed, printed)
    }

    fn generation(&self, sealed: &Published) -> PathBuf {
        let Published::Sealed { generation, .. } = sealed else {
            panic!("{sealed:?}")
        };
        let entry = entry_key(self.scope.class, KEY);
        self.scope.entry_dir(&self.root(), entry).join(generation)
    }

    /// Makes the first generation the current one again.
    fn rewind(&self, generation: &Path) {
        let current = generation.with_file_name(sentinel_cache::scope::CURRENT_NAME);
        fs::write(current, generation.file_name().unwrap().as_encoded_bytes()).unwrap();
    }
}

const SEED: &str = "cd /deps
mkdir -p kept/deep emptied removed/sub replaced renamed/a hollow
for f in top kept/one kept/deep/two emptied/x removed/sub/y replaced/old renamed/a/z appended truncated moded touched linked; do
  echo $f > $f; touch -d '2024-01-02 03:04:05' $f
done
touch -d '2024-01-02 03:04:05' kept/deep kept hollow
ln -s top alias";

/// Every way a job changes a tree. Times it sets are fixed, so two runs of it leave the same.
const CHANGES: &str = "cd /deps
echo more >> appended; : > truncated; chmod 755 moded; touch -d '2025-01-01 00:00:00' touched
rm emptied/x; rm -rf removed; rm -rf replaced; mkdir replaced; echo new > replaced/new
mv renamed moved; rm top; mkdir top; echo inner > top/inner; rm -rf hollow; echo file > hollow
echo added > kept/added; ln -s kept/one linked2; ln linked hard; echo x > kept/one.tmp; mv kept/one.tmp kept/one
touch -d '2025-06-01 00:00:00' /tmp/then; find . -type f -newer /tmp/then -exec touch -d '2025-02-02 02:02:02' {} +
find . | sort; find . -type f | sort | xargs md5sum; find . -type f | sort | xargs stat -c '%n %a %Y %s'";

fn listing(generation: &Path) -> Vec<(String, u64, [u8; 32], u32, i64)> {
    let FilesBlob { entries, .. } = read_files(generation).unwrap();
    let entry = |e: sentinel_cache::FileEntry| (e.path, e.size, e.digest, e.mode, e.mtime);
    entries.into_iter().map(entry).collect()
}

fn directories(generation: &Path) -> Vec<String> {
    let blob = read_files(generation).unwrap();
    blob.dirs.into_iter().map(|d| d.path).collect()
}

fn payload(generation: &Path) -> Vec<(PathBuf, u64, i64, i64, u32)> {
    let mut found = Vec::new();
    let mut left = vec![generation.join("payload")];
    while let Some(dir) = left.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                left.push(path.clone());
            }
            let time = (meta.mtime(), meta.mtime_nsec());
            found.push((path, meta.len(), time.0, time.1, meta.mode()));
        }
    }
    found.sort();
    found
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1)"]
fn a_job_sees_and_leaves_the_same_through_an_overlay_as_in_a_copy() {
    let bench = Bench::new(Class::Compiler);
    assert!(
        podman::mounts_overlays(bench.dir.path()),
        "this host cannot mount an overlay"
    );
    let (_, seed, _) = bench.job(false, SEED);
    let first = bench.generation(&seed);
    let before = payload(&first);

    let (_, copied, seen_copy) = bench.job(false, CHANGES);
    bench.rewind(&first);
    let (at, layered, seen_overlay) = bench.job(true, CHANGES);

    assert_eq!(seen_overlay, seen_copy);
    let (copied, layered) = (bench.generation(&copied), bench.generation(&layered));
    assert_eq!(listing(&layered), listing(&copied));
    assert_eq!(directories(&layered), directories(&copied));
    assert_eq!(at.stats.copied_bytes, 0);
    assert_eq!(payload(&first), before, "a sealed generation never changes");

    // What was sealed from the overlay restores like any other, and an idle job leaves it alone.
    let (_, idle, shown) = bench.job(true, "cd /deps; find . | sort; cat kept/one appended");
    let (_, again, copy) = bench.job(false, "cd /deps; find . | sort; cat kept/one appended");
    assert_eq!(shown, copy);
    for sealed in [idle, again] {
        assert_eq!(sealed, Published::Skipped(publish::SkipReason::Unchanged));
    }
}
