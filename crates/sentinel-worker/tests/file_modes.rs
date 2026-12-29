#![cfg(target_os = "linux")]

//! What a job finds in its workspace has the modes it would have on a GitHub runner, whatever umask the worker's service
//! was started with. The expected modes are those of a `git clone` by the Git of this machine under umask 022, the umask
//! of the steps of GitHub's Ubuntu runners.

#[path = "support/isolation.rs"]
mod isolation;
#[path = "support/live.rs"]
mod live;

use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::Command,
    time::Duration,
};

use live::{DIGEST, IMAGE, Live, eventually};
use sentinel_core::{AttemptId, JobId, JobState, Outcome, RepoId, RunId};
use sentinel_pipeline::PinnedSource;
use sentinel_protocol::{
    negotiate::Capabilities,
    summary::{AttemptSummary, CheckoutRoute},
};
use sentinel_store::dispatch;
use sentinel_worker::{
    checkout::{self, Mirrors},
    executor::Executor,
    workspace::{Workspace, checkout_dir},
};

const LIMIT: Duration = Duration::from_secs(60);

/// The umask of `examples/sentinel-worker.service`. nextest gives every test a process of its own.
fn as_the_service() {
    // SAFETY: `umask` has no preconditions and cannot fail.
    unsafe { libc::umask(0o077) };
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

fn git(dir: &Path, script: &str) -> String {
    let output = Command::new("sh")
        .args(["-ec", &format!("umask 022; {script}")])
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(output.status.success(), "{script}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

const ENTRYPOINT: &str = "#!/bin/sh\ncat /srv/app/config/app.conf\n";
const DOCKERFILE: &str = "COPY docker-entrypoint.sh /\nCOPY config /srv/app/config\nUSER 1000:1000\nENTRYPOINT [\"/docker-entrypoint.sh\"]\n";

/// Commits what an image is built from, and gives the commit.
fn commit_files(repo: &Path) -> String {
    fs::create_dir_all(repo.join("config/deep")).unwrap();
    fs::write(repo.join("config/app.conf"), "it-reads-this\n").unwrap();
    fs::write(repo.join("config/deep/more.conf"), "more\n").unwrap();
    fs::write(repo.join("docker-entrypoint.sh"), ENTRYPOINT).unwrap();
    let executable = fs::Permissions::from_mode(0o755);
    fs::set_permissions(repo.join("docker-entrypoint.sh"), executable).unwrap();
    fs::write(repo.join("Dockerfile"), format!("FROM local\n{DOCKERFILE}")).unwrap();
    if fs::symlink_metadata(repo.join("link")).is_err() {
        symlink("config/app.conf", repo.join("link")).unwrap();
    }
    git(
        repo,
        "git init -q --initial-branch=main; git add .; git commit -q -m files; git rev-parse HEAD",
    )
}

/// Every mode below `dir`, but for Git's own directory.
fn modes(dir: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, dir: &Path, found: &mut BTreeMap<String, String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.file_name().is_some_and(|name| name == ".git") {
                continue;
            }
            let name = path.strip_prefix(root).unwrap().display().to_string();
            found.insert(name, format!("{:o}", mode(&path)));
            if fs::symlink_metadata(&path).unwrap().is_dir() {
                walk(root, &path, found);
            }
        }
    }
    let mut found = BTreeMap::from([(".".to_owned(), format!("{:o}", mode(dir)))]);
    walk(dir, dir, &mut found);
    found
}

/// Whatever another user of the job could not read or enter below `dir`.
fn closed(dir: &Path) -> String {
    git(
        dir,
        "find . ! -type l \\( ! -perm -444 -o -type d ! -perm -555 \\)",
    )
}

#[test]
fn a_checkout_has_the_modes_of_git_and_only_the_directory_above_is_closed() {
    let temp = tempfile::tempdir().unwrap();
    let origin = temp.path().join("origin");
    fs::create_dir(&origin).unwrap();
    let sha = commit_files(&origin);
    git(temp.path(), "git clone -q origin expected");
    let expected = modes(&temp.path().join("expected"));
    assert_eq!(expected["docker-entrypoint.sh"], "755");
    assert_eq!(
        (&*expected["Dockerfile"], &*expected["config"]),
        ("644", "755")
    );

    let data = temp.path().join("worker");
    fs::create_dir(&data).unwrap();
    as_the_service();
    let source = PinnedSource::new(origin.to_str().unwrap(), &sha, None).unwrap();
    let mirrors = Mirrors::open(&data.join("mirrors")).unwrap();
    let repo = RepoId::new();
    let through_mirror = |ws: &Path, lease: &str| {
        let out = checkout::through_mirror(ws, &mirrors, &repo, &source, None, None, lease, LIMIT)
            .unwrap();
        assert_eq!(out.route, CheckoutRoute::Mirror);
    };
    // A mirror from before the worker opened its files stays closed.
    let ws = Workspace::create(&data, AttemptId::new()).unwrap();
    through_mirror(ws.path(), "att_before");
    assert_ne!(modes(ws.path()), expected);
    assert_ne!(closed(&mirrors.path(&repo)), "");

    fs::set_permissions(&data, fs::Permissions::from_mode(0o755)).unwrap();
    sentinel_worker::open_to_jobs(&data).unwrap();
    assert_eq!(mode(&data), 0o700);

    let mirrored = Workspace::create(&data, AttemptId::new()).unwrap();
    through_mirror(mirrored.path(), "att_after");
    let direct = Workspace::create(&data, AttemptId::new()).unwrap();
    checkout::checkout(direct.path(), &source, None, LIMIT).unwrap();
    let second = checkout_dir(direct.path(), "vendor/shared").unwrap();
    checkout::checkout(&second, &source, None, LIMIT).unwrap();
    for ws in [mirrored.path(), &second] {
        assert_eq!(modes(ws), expected);
    }
    assert_eq!(mode(&direct.path().join("vendor")), 0o755);
    for ws in [mirrored.path(), direct.path()] {
        assert_eq!(closed(ws), "");
    }

    // The files that hold credentials do not count on the umask.
    let auth = sentinel_worker::images::prepare_anonymous_authfile(&data).unwrap();
    assert_eq!(mode(&auth), 0o600);
    assert_eq!(mode(auth.parent().unwrap()), 0o700);
}

fn passed(live: &Live, job: JobId) {
    eventually("the job ended", 4 * LIMIT, || {
        matches!(live.job(job).state, JobState::Terminal(_))
    });
    let attempt = live.attempt(job).unwrap();
    let summary = live
        .store
        .read(|c| dispatch::attempt_summary(c, live.tenant, attempt))
        .unwrap()
        .map(|bytes| AttemptSummary::decode(&bytes).unwrap().detail);
    let state = live.job(job).state;
    assert_eq!(state, JobState::Terminal(Outcome::Passed), "{summary:?}");
}

#[track_caller]
fn printed(live: &Live, run: RunId, job: JobId, line: &str) {
    let attempt = live.attempt(job).unwrap();
    let log = live.logs.tail(run, job, attempt, 0, 1_000, None).unwrap();
    let text: String = log
        .frames
        .iter()
        .map(|frame| String::from_utf8_lossy(&frame.bytes))
        .collect();
    assert!(text.contains(line), "no {line:?} in {text}");
}

/// A worker as the service starts it, over a repository with the files of an image.
fn worker() -> (Live, std::sync::Arc<Executor>) {
    isolation::require();
    as_the_service();
    let mut has = Capabilities::REQUIRED.union(Capabilities::OS_LINUX);
    if isolation::microvm() {
        has = has
            .union(Capabilities::ISOLATION_MICROVM)
            .union(Capabilities::DOCKER);
    }
    let start = |dir: &Path, worker| {
        let executor = Executor::start(dir.to_path_buf(), worker, |_| {}, true).unwrap();
        isolation::apply(&executor);
        executor
    };
    let (mut live, executor) = Live::start_with(start, 5, has, None);
    live.sha = commit_files(&live.repo);
    (live, executor)
}

fn finish(live: Live, executor: &Executor) {
    eventually("nothing held", LIMIT, || executor.state_is_idle());
    live.stop();
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_job_and_the_one_after_it_find_the_modes_they_would_on_github() {
    let (live, executor) = worker();
    let head =
        format!("    image: {IMAGE}@{DIGEST}\n    resources: {{ cpu: 1, memory: 256MiB }}\n");
    let (run, jobs) = live.enqueue(&format!(
        "schema: 1
on: [push]
jobs:
  make:
{head}    steps:
      - id: found
        run: 'echo found $(stat -c %a . config config/deep config/app.conf docker-entrypoint.sh)'
      - id: made
        run: 'mkdir -p out/dir && echo x > out/dir/file && echo x > out/own && chmod 600 out/own && echo x > out/run && chmod 755 out/run && echo umask $(umask) made $(stat -c %a out out/dir out/dir/file)'
    artifacts:
      - {{ name: out, paths: [out/**] }}
  take:
{head}    needs: [make]
    handoff: [{{ from: make, artifact: out, into: in }}]
    steps:
      - id: taken
        run: 'echo taken $(stat -c %a in in/out in/out/dir in/out/dir/file in/out/own in/out/run)'
"
    ));
    for job in &jobs {
        passed(&live, *job);
    }
    printed(&live, run, jobs[0], "found 755 755 755 644 755");
    printed(&live, run, jobs[0], "umask 0022 made 755 755 644");
    printed(&live, run, jobs[1], "taken 755 755 755 644 600 755");
    finish(live, &executor);
}

/// The image is built from the workspace itself, as a job does that has an engine.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn an_image_built_from_a_checkout_runs_as_a_user_of_its_own() {
    live::require_podman();
    let temp = tempfile::tempdir().unwrap();
    let origin = temp.path().join("origin");
    fs::create_dir(&origin).unwrap();
    let sha = commit_files(&origin);
    let source = PinnedSource::new(origin.to_str().unwrap(), &sha, None).unwrap();
    as_the_service();
    let data = temp.path().join("worker");
    let tag = format!("localhost/sentinel-test-{}", std::process::id());
    let image = |name: &str| {
        let ws = Workspace::create(&data, AttemptId::new()).unwrap();
        checkout::checkout(ws.path(), &source, None, LIMIT).unwrap();
        let file = ws.path().join("Dockerfile");
        fs::write(file, format!("FROM {IMAGE}@{DIGEST}\n{DOCKERFILE}")).unwrap();
        let script = format!(
            "podman --transient-store build -q -t {tag}:{name} . >/dev/null && podman --transient-store run --rm --network none {tag}:{name}"
        );
        let ran = Command::new("sh")
            .args(["-c", &script])
            .current_dir(ws.path())
            .output()
            .unwrap();
        let _ = sentinel_worker::podman::command()
            .args(["rmi", "-f", &format!("{tag}:{name}")])
            .output();
        ran
    };
    let closed = image("closed");
    assert!(!closed.status.success(), "{closed:?}");
    sentinel_worker::open_to_jobs(&data).unwrap();
    let open = image("open");
    assert!(open.status.success(), "{open:?}");
    assert_eq!(String::from_utf8_lossy(&open.stdout), "it-reads-this\n");
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn an_image_that_a_job_builds_from_its_checkout_runs_as_a_user_of_its_own() {
    assert!(isolation::microvm(), "SENTINEL_MICROVM_TESTS=1 is required");
    let engine = sentinel_worker::microvm::ENGINE_IMAGE;
    let pulled = sentinel_worker::podman::command()
        .args(["pull", "-q", engine])
        .status();
    assert!(pulled.unwrap().success());
    let (live, executor) = worker();
    let (run, jobs) = live.enqueue(&format!(
        "schema: 1
on: [push]
jobs:
  image:
    image: {IMAGE}@{DIGEST}
    resources: {{ cpu: 2, memory: 1GiB, disk: 4GiB }}
    docker: true
    steps:
      - id: base
        run: 'tar -c /bin /lib /lib64 | docker import - local'
      - id: build
        run: 'docker build -q -t app . && docker run --rm app'
"
    ));
    passed(&live, jobs[0]);
    printed(&live, run, jobs[0], "it-reads-this");
    finish(live, &executor);
}
