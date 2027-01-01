#![cfg(target_os = "linux")]

//! What the worker takes from a job's sandbox while the attempt runs: the outputs its steps declare and the
//! artifacts it publishes. The job writes all of it, so nothing it plants may reach a file of the host, hold the
//! attempt up, or pass for a result. Runs under the isolation of the run: rootless containers, or Firecracker
//! microVMs with `SENTINEL_MICROVM_TESTS=1` (see `support/isolation.rs`).

#[path = "support/isolation.rs"]
mod isolation;

use std::{
    assert_matches,
    collections::BTreeMap,
    fs,
    path::Path,
    process::Command,
    sync::{Arc, Mutex, atomic::AtomicBool, mpsc},
    thread,
    time::{Duration, Instant},
};

use sentinel_core::{AttemptId, Event, FailureClass, Fence, JobId, RepoId, RunId, WorkerId};
use sentinel_link::session::{ArtifactCode, JobContext};
use sentinel_pipeline::{EventValues, PinnedSource, RunSpec, compile_str};
use sentinel_protocol::{
    cache::Trust,
    logs::Stream,
    summary::{AttemptSummary, StepOutcome},
};
use sentinel_worker::{
    artifacts::Sink,
    attempt::{self, Job, Output, Report, Verdict},
    images::Images,
};

const IMAGE: &str = "docker.io/library/busybox";
const DIGEST: &str = "sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";
/// No attempt here has more than a few seconds of work: one that is still going after this is stuck.
const STUCK: Duration = Duration::from_secs(180);

struct Silent;
impl Report for Silent {
    fn event(&self, _: AttemptId, _: Fence, _: Event) {}
    fn finish(&self, _: AttemptId, _: Fence, _: Event, _: Vec<u8>) {}
}

/// Accepts every publication and keeps what it was sent.
#[derive(Default)]
struct Published {
    open: Mutex<Vec<(String, Vec<u8>)>>,
    stored: Mutex<BTreeMap<String, BTreeMap<String, Vec<u8>>>>,
    absent: Mutex<Vec<(String, u8)>>,
}

impl Sink for Published {
    fn capable(&self) -> bool {
        true
    }
    fn begin(&self, _: AttemptId, _: &str) -> Option<ArtifactCode> {
        self.open.lock().unwrap().clear();
        None
    }
    fn offer(&self, _: AttemptId, _: &str, _: &[sentinel_link::session::Offered], _: bool) -> bool {
        true
    }
    fn held(&self, _: AttemptId, _: &str) -> Result<Vec<u32>, ArtifactCode> {
        Ok(Vec::new())
    }
    fn file(&self, _: AttemptId, path: &str, _: u64, _: u32) -> bool {
        self.open
            .lock()
            .unwrap()
            .push((path.to_owned(), Vec::new()));
        true
    }
    fn data(&self, _: AttemptId, _: u32, bytes: &[u8]) -> bool {
        let mut open = self.open.lock().unwrap();
        // The first bytes tell the files apart; a large one is not kept whole.
        let kept = &mut open.last_mut().unwrap().1;
        let room = 64usize.saturating_sub(kept.len());
        kept.extend_from_slice(&bytes[..bytes.len().min(room)]);
        true
    }
    fn end(&self, _: AttemptId, name: &str) -> ArtifactCode {
        let files = self.open.lock().unwrap().drain(..).collect();
        self.stored.lock().unwrap().insert(name.to_owned(), files);
        ArtifactCode::Stored
    }
    fn absent(&self, _: AttemptId, name: &str, reason: u8) -> ArtifactCode {
        self.absent.lock().unwrap().push((name.to_owned(), reason));
        ArtifactCode::Absent
    }
    fn settle(&self, _: AttemptId, _: &str) -> ArtifactCode {
        ArtifactCode::Store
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

/// A one-commit local repository the attempt checks out; `dist/stale.txt` is what an artifact must not publish.
fn make_repo(dir: &Path) -> String {
    fs::create_dir_all(dir.join("dist")).unwrap();
    git(dir, &["init", "-q", "--initial-branch=main"]);
    fs::write(dir.join("dist/stale.txt"), "stale\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-q", "-m", "one"]);
    git(dir, &["rev-parse", "HEAD"])
}

fn yaml(image: &str, job: &str) -> String {
    format!(
        "schema: 1\non: [push]\njobs:\n  build:\n    image: {image}\n    resources: {{ cpu: 1, memory: 256MiB, disk: 1GiB }}\n{job}"
    )
}

/// The end of what the attempt wrote to its log.
#[derive(Default)]
struct Log(Mutex<Vec<u8>>);
impl Output for Log {
    fn write(&self, _: u32, _: Stream, bytes: &[u8]) {
        let mut kept = self.0.lock().unwrap();
        kept.extend_from_slice(bytes);
        let over = kept.len().saturating_sub(64 << 10);
        kept.drain(..over);
    }
    fn complete(&self) -> bool {
        true
    }
}

struct Ran {
    log: String,
    verdict: Verdict,
    summary: AttemptSummary,
    sink: Arc<Published>,
}

impl Ran {
    fn failure(&self) -> (FailureClass, &str) {
        match &self.verdict {
            Verdict::Failed(class, why) => (*class, why),
            verdict => panic!("the job did not fail: {verdict:?}"),
        }
    }
}

/// Runs one attempt to its end, on its own thread so that a stuck one fails the test instead of hanging it.
fn run(temp: &Path, yaml: &str, digest: &str, images: Option<Images>) -> Ran {
    run_with(temp, yaml, digest, images, |_| {})
}

fn run_with(
    temp: &Path,
    yaml: &str,
    digest: &str,
    images: Option<Images>,
    prepare: impl FnOnce(&mut Job),
) -> Ran {
    let repo = temp.join("origin");
    let sha = make_repo(&repo);
    let worker_dir = temp.join("worker");
    fs::create_dir_all(&worker_dir).unwrap();
    let source = PinnedSource::new(repo.to_str().unwrap(), &sha, Some("main")).unwrap();
    let mut job = Job {
        worker: WorkerId::new(),
        attempt: AttemptId::new(),
        fence: Fence(1),
        job_index: 0,
        digest: digest.to_owned(),
        spec: RunSpec::new(source, compile_str(yaml).unwrap()).unwrap(),
        context: JobContext {
            outputs: Vec::new(),
            source: None,
            source_valid_until: None,
            checkouts: Vec::new(),
            run: RunId::new(),
            repo: RepoId::new(),
            repo_name: "step-results".into(),
            job: JobId::new(),
            job_name: "build".into(),
            sha,
            event: EventValues {
                name: "pull_request".into(),
                ref_name: "refs/pull/7/merge".into(),
                key: "pr-7".into(),
                head_ref: Some(HOSTILE_BRANCH.into()),
                ..Default::default()
            },
            cancelled: false,
            needs: Vec::new(),
            tenant: sentinel_core::TenantId::new(),
            trust: Trust::Protected,
            reuse_fresh: false,
            storage: Default::default(),
            usual: None,
        },
        images: images.unwrap_or_else(|| Images::for_worker_data_dir(&worker_dir).unwrap()),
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
    };
    prepare(&mut job);
    let sink = Arc::new(Published::default());
    let log = Arc::new(Log::default());
    let written = Arc::clone(&log);
    let (tx, rx) = mpsc::channel();
    let (dir, publish) = (worker_dir.clone(), Arc::clone(&sink) as Arc<dyn Sink>);
    let (attempt, store) = (job.attempt, job.store.clone());
    thread::spawn(move || {
        let cancel = Arc::new(AtomicBool::new(false));
        let ended = attempt::run(&dir, &mut job, &Silent, written, publish, &cancel);
        let _ = tx.send(ended);
    });
    let Ok((verdict, summary)) = rx.recv_timeout(STUCK) else {
        let _ = sentinel_worker::sandbox::remove(&worker_dir, attempt, &store, false);
        panic!("the attempt did not end: the worker is stuck on what the job left");
    };
    isolation::put_away(attempt, &store);
    assert_eq!(
        fs::read_dir(worker_dir.join("workspaces")).unwrap().count(),
        0,
        "the attempt left a directory behind"
    );
    Ran {
        log: String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned(),
        verdict,
        summary,
        sink,
    }
}

fn run_steps(temp: &Path, job: &str) -> Ran {
    run(temp, &yaml(&format!("{IMAGE}:1.36"), job), DIGEST, None)
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_later_step_and_the_job_see_what_a_step_declared() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let ran = run_steps(
        temp.path(),
        r#"    outputs: [release-tag]
    steps:
      - {id: write, run: 'echo "release-tag=1.4.0 it''s" > "$SENTINEL_OUTPUT"', outputs: [release-tag]}
      - {id: read, run: 'test "$SENTINEL_OUTPUT_RELEASE_TAG" = "1.4.0 it''s" && test ! -s "$SENTINEL_OUTPUT"'}
"#,
    );
    assert_eq!(ran.verdict, Verdict::Passed, "{:?}", ran.summary);
    assert_eq!(
        ran.summary.outputs,
        [("release-tag".to_owned(), "1.4.0 it's".to_owned())]
    );
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_directory_that_a_step_adds_is_on_the_path_of_the_steps_after_it() {
    use sentinel_protocol::secrets::{DeliveryBundle, DeliveryTarget, DeliveryValue, TargetKind};
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let job = r#"    secrets: [KEY]
    steps:
      - id: add
        run: |
          mkdir tools
          printf '#!/bin/sh\necho tool\n' > tools/own-tool
          cp tools/own-tool tools/id
          chmod +x tools/*
          echo "$SENTINEL_WORKSPACE/tools" >> "$SENTINEL_PATH"
          if command -v own-tool; then exit 1; fi
      - {id: plain, run: 'test "$(own-tool)" = tool && test "$(id)" = tool'}
      - {id: secret, secrets: [KEY], run: 'test "$KEY" = of-the-step && test "$(own-tool)" = tool && test "$(id)" != tool'}
      - {id: again, run: 'test "$(id)" = tool'}
    finalize: {run: 'test "$(own-tool)" = tool'}
"#;
    let yaml = yaml(&format!("{IMAGE}:1.36"), job);
    let ran = run_with(temp.path(), &yaml, DIGEST, None, |job| {
        job.secret_bundle = DeliveryBundle {
            values: vec![DeliveryValue::new("of-the-step".into())],
            targets: vec![DeliveryTarget {
                step: 2,
                name: "KEY".into(),
                value: 0,
                target: TargetKind::Environment,
            }],
        };
    });
    assert_eq!(
        ran.verdict,
        Verdict::Passed,
        "{:?}\n{}",
        ran.summary,
        ran.log
    );
    assert_eq!(ran.summary.finalizer.unwrap().outcome, StepOutcome::Passed);
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_step_that_leaves_anything_but_directories_for_the_path_fails() {
    isolation::require();
    for (run, why) in [
        ("echo bin >> $SENTINEL_PATH", "not the absolute path"),
        ("ln -s /etc/hosts $SENTINEL_PATH", "not a file"),
        (
            "yes /bin | head -c 9000 > $SENTINEL_PATH",
            "more than 8 KiB",
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let job = format!(
            "    steps:\n      - {{id: add, run: '{run}'}}\n      - {{id: after, run: 'true'}}\n"
        );
        let ran = run_steps(temp.path(), &job);
        let (class, said) = ran.failure();
        assert_eq!(class, FailureClass::CommandFailed, "{run}: {said}");
        assert!(said.contains(why), "{run}: {said}");
        let steps: Vec<_> = ran.summary.steps.iter().map(|s| s.outcome).collect();
        assert_eq!(
            steps,
            [StepOutcome::Failed { code: -1 }, StepOutcome::NotRun],
            "{run}"
        );
    }
}

/// The job has 256 MiB of memory, and Podman puts a file system in memory there for a container with a read-only system.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_job_can_write_more_than_its_memory_to_var_tmp() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let ran = run_steps(
        temp.path(),
        r#"    steps:
      - {id: write, run: 'mkdir -p /var/tmp && ! grep " /var/tmp tmpfs " /proc/mounts && for n in 1 2 3 4 5 6; do dd if=/dev/zero of=/var/tmp/$n bs=1M count=100 || exit 1; done'}
      - {id: read, run: 'test "$(cat /var/tmp/* | wc -c)" = 629145600 && test ! -e /tmp/1'}
"#,
    );
    assert_eq!(ran.verdict, Verdict::Passed, "{}", ran.log);
}

/// A branch name Git accepts and a shell would run.
const HOSTILE_BRANCH: &str = "x';touch${IFS}/workspace/ran;'$(id)`id`";

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_value_of_the_event_reaches_the_steps_and_the_finalizer_as_text() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let ran = run_steps(
        temp.path(),
        &format!(
            r#"    env: {{HEAD: '${{{{ event.head_ref }}}}', TAG: stated}}
    outputs: [head]
    steps:
      - {{id: read, run: 'echo "head=$HEAD" > "$SENTINEL_OUTPUT"', outputs: [head]}}
      - {{id: stated, run: 'test "$TAG" = stated'}}
      - {{id: absent, run: 'test -z "${{TAG+x}}" && test ! -e ran', env: {{TAG: '${{{{ event.tag }}}}'}}}}
    finalize: {{run: 'test "${{#HEAD}}" = {}'}}
"#,
            HOSTILE_BRANCH.len()
        ),
    );
    assert_eq!(ran.verdict, Verdict::Passed, "{:?}", ran.summary);
    assert_eq!(
        ran.summary.outputs,
        [("head".to_owned(), HOSTILE_BRANCH.to_owned())]
    );
    assert_eq!(ran.summary.finalizer.unwrap().outcome, StepOutcome::Passed);
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_link_in_place_of_the_output_file_reaches_no_host_file() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    // Shaped like an output, so that a worker that follows the link takes it for one and goes on to the next step.
    let host = temp.path().join("host-file");
    fs::write(&host, "version=host-only\n").unwrap();
    let ran = run_steps(
        temp.path(),
        &format!(
            r#"    outputs: [version]
    steps:
      - {{id: link, run: 'rm -f "$SENTINEL_OUTPUT"; ln -s {host} "$SENTINEL_OUTPUT"', outputs: [version]}}
      - {{id: after, run: 'true'}}
"#,
            host = host.display()
        ),
    );
    assert_eq!(fs::read_to_string(&host).unwrap(), "version=host-only\n");
    let (class, why) = ran.failure();
    assert_eq!(class, FailureClass::CommandFailed, "{why}");
    assert!(why.contains("not a regular file"), "{why}");
    assert!(!why.contains("host-only"), "{why}");
    assert!(ran.summary.outputs.is_empty());
    assert_eq!(ran.summary.steps[1].outcome, StepOutcome::NotRun);
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_link_beside_the_output_file_reaches_no_host_file() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let host = temp.path().join("host-file");
    fs::write(&host, "untouched").unwrap();
    let ran = run_steps(
        temp.path(),
        &format!(
            r#"    steps:
      - id: link
        run: 'echo version=1 > "$SENTINEL_OUTPUT"; cd "$(dirname "$SENTINEL_OUTPUT")"; rm -f values.sh; ln -s {host} values.sh'
        outputs: [version]
      - {{id: after, run: 'test "$SENTINEL_OUTPUT_VERSION" = 1'}}
"#,
            host = host.display()
        ),
    );
    assert_eq!(fs::read_to_string(&host).unwrap(), "untouched");
    assert_eq!(ran.verdict, Verdict::Passed, "{:?}", ran.summary);
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn an_output_that_is_no_regular_file_fails_its_step_and_holds_nothing_up() {
    isolation::require();
    for make in ["mkfifo", "mkdir"] {
        let temp = tempfile::tempdir().unwrap();
        let ran = run_steps(
            temp.path(),
            &format!(
                r#"    steps:
      - {{id: swap, run: 'rm -f "$SENTINEL_OUTPUT"; {make} "$SENTINEL_OUTPUT"', outputs: [version]}}
"#
            ),
        );
        let (class, why) = ran.failure();
        assert_eq!(class, FailureClass::CommandFailed, "{make}: {why}");
        assert!(why.contains("not a regular file"), "{make}: {why}");
    }
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn an_oversized_output_file_fails_its_step_and_the_rest_of_the_job_is_still_reported() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let ran = run_steps(
        temp.path(),
        r#"    artifacts:
      - {name: report, paths: [report.txt], when: always}
    steps:
      - {id: big, run: 'echo kept > report.txt; yes version=1 | head -c 8000000 > "$SENTINEL_OUTPUT"', outputs: [version]}
"#,
    );
    let (class, why) = ran.failure();
    assert_eq!(class, FailureClass::CommandFailed, "{why}");
    assert!(why.contains("larger than"), "{why}");
    let stored = ran.sink.stored.lock().unwrap();
    assert_eq!(stored["report"]["report.txt"], b"kept\n");
}

/// The image's user owns neither the output directory nor the mount, and still writes its outputs.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_step_of_an_image_with_its_own_user_writes_its_outputs() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let name = "localhost/sentinel-test-output-user";
    let file = temp.path().join("Containerfile");
    fs::write(&file, format!("FROM {IMAGE}@{DIGEST}\nUSER 1000:1000\n")).unwrap();
    let built = sentinel_worker::podman::command()
        .args(["build", "-q", "-t", name, "-f"])
        .arg(&file)
        .arg(temp.path())
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let digest = sentinel_worker::podman::command()
        .args(["image", "inspect", "--format", "{{.Digest}}", name])
        .output()
        .unwrap();
    let digest = String::from_utf8(digest.stdout).unwrap().trim().to_owned();
    let ran = run(
        temp.path(),
        &yaml(
            &format!("{name}:latest"),
            r#"    outputs: [version]
    steps:
      - {id: write, run: 'test "$(id -u)" = 1000 && echo version=2 > "$SENTINEL_OUTPUT"', outputs: [version]}
      - {id: read, run: 'test "$SENTINEL_OUTPUT_VERSION" = 2 && echo channel=3 > "$SENTINEL_OUTPUT"', outputs: [channel]}
      - {id: tell, run: 'echo mine > "$SENTINEL_SUMMARY"'}
"#,
        ),
        &digest,
        Some(Images::with_download(|_, _, _, _, _| Ok(true))),
    );
    assert_eq!(ran.verdict, Verdict::Passed, "{:?}", ran.summary);
    let stored = ran.sink.stored.lock().unwrap();
    assert_eq!(stored[".summary"]["002-tell.md"], b"mine\n");
}

/// Every step has a file of its own, needs no declaration for it, and is read whatever it ended as.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_job_fetches_submodules_and_files_of_git_lfs_only_as_its_checkout_says() {
    use sentinel_link::session::CheckoutSource;
    use sentinel_protocol::source::{Access, Binding, Credential};

    isolation::require();
    let ran = |checkout: &str, private: bool| {
        let temp = tempfile::tempdir().unwrap();
        let steps = "    steps: [{ id: s, run: test ! -e libs/x/file && grep -q ^oid a.bin }]\n";
        let yaml = yaml(&format!("{IMAGE}:1.36"), &format!("{checkout}{steps}"));
        let origin = temp.path().join("origin");
        run_with(temp.path(), &yaml, DIGEST, None, |job| {
            fs::write(origin.join(".gitattributes"), "*.bin filter=lfs -text\n").unwrap();
            let oid = "0".repeat(64);
            let pointer =
                format!("version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize 1\n");
            fs::write(origin.join("a.bin"), pointer).unwrap();
            let modules =
                "[submodule \"x\"]\n\tpath = libs/x\n\turl = https://forge.invalid:1/team/x.git\n";
            fs::write(origin.join(".gitmodules"), modules).unwrap();
            git(&origin, &["add", "."]);
            let link = format!("160000,{},libs/x", "1".repeat(40));
            git(&origin, &["update-index", "--add", "--cacheinfo", &link]);
            git(&origin, &["commit", "-q", "-m", "two"]);
            job.spec.source.sha = git(&origin, &["rev-parse", "HEAD"]);
            if private {
                let access = Access {
                    binding: Binding {
                        remote: "https://forge.invalid:1/team/x.git".into(),
                        allowed_refs: vec!["refs/heads/main".into()],
                        pipeline_path: ".sentinel.yml".into(),
                        trust: String::new(),
                    },
                    version: 1,
                    expires_ms: i64::MAX,
                    credential: Credential::Https {
                        username: "u".into(),
                        secret: "s3cret".into(),
                    },
                };
                job.context.checkouts.push(CheckoutSource::at_arrival(
                    1,
                    RepoId::new(),
                    None,
                    false,
                    access,
                ));
            }
        })
    };
    let plain = ran("", false);
    assert_matches!(plain.verdict, Verdict::Passed);
    // Nothing answers at these addresses, so each failure says what was tried.
    let hint = "checkout.submodules.private";
    let public = ran("    checkout: { submodules: true }\n", false);
    let (_, why) = public.failure();
    assert!(
        why.contains("submodule `libs/x`") && why.contains(hint),
        "{why}"
    );
    let private = ran("    checkout: { submodules: { private: [x] } }\n", true);
    let (_, why) = private.failure();
    assert!(
        why.contains("submodule `libs/x`") && !why.contains(hint),
        "{why}"
    );
    assert!(!why.contains("s3cret"), "{why}");
    let lfs = ran("    checkout: { lfs: true }\n", false);
    assert!(lfs.failure().1.contains("Git LFS"), "{:?}", lfs.verdict);
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn what_steps_write_about_themselves_is_published_and_a_planted_link_is_not_followed() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let ran = run_steps(
        temp.path(),
        r##"    finalize: {run: 'test -z "${SENTINEL_SUMMARY+x}"'}
    steps:
      - {id: test, run: 'echo "# 3 passed" >> "$SENTINEL_SUMMARY"'}
      - {id: quiet, run: 'true'}
      - {id: link, run: 'ln -s /etc/hostname "$SENTINEL_SUMMARY"'}
      - {id: pipe, run: 'mkfifo "$SENTINEL_SUMMARY"'}
      - {id: huge, run: 'yes | head -c 9000000 > "$SENTINEL_SUMMARY"'}
      - {id: fails, run: 'echo broken > "$SENTINEL_SUMMARY"; exit 3'}
      - {id: never, run: 'echo no > "$SENTINEL_SUMMARY"'}
"##,
    );
    let (class, why) = ran.failure();
    assert_eq!(class, FailureClass::CommandFailed, "{why}");
    let finalizer = ran.summary.finalizer.as_ref().unwrap();
    assert_eq!(finalizer.outcome, StepOutcome::Passed, "{finalizer:?}");
    let stored = ran.sink.stored.lock().unwrap();
    let texts: BTreeMap<&str, String> = stored[".summary"]
        .iter()
        .map(|(name, text)| (name.as_str(), String::from_utf8_lossy(text).into_owned()))
        .collect();
    assert_eq!(texts["000-test.md"], "# 3 passed\n");
    assert_eq!(texts["005-fails.md"], "broken\n");
    assert!(texts["002-link.md"].starts_with("*This summary is not a file"));
    assert!(texts["003-pipe.md"].starts_with("*This summary is not a file"));
    assert!(texts["004-huge.md"].starts_with("*This summary is larger"));
    assert_eq!(texts.len(), 5, "{texts:?}");
}

fn outcomes(ran: &Ran) -> Vec<StepOutcome> {
    ran.summary.steps.iter().map(|s| s.outcome).collect()
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn steps_after_a_failure_run_when_their_condition_asks_for_it_and_never_undo_it() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let ran = run_steps(
        temp.path(),
        r#"    steps:
      - {id: early, run: 'exit 9', if: failure()}
      - {id: breaks, run: 'exit 3'}
      - {id: plain, run: 'exit 9'}
      - {id: stated, run: 'exit 9', if: "event.name == 'push'"}
      - {id: good, run: 'exit 9', if: success()}
      - {id: bad, run: 'true', if: failure()}
      - {id: also-breaks, run: 'exit 4', if: always()}
      - {id: last, run: 'true', if: "always() && !cancelled()"}
"#,
    );
    let (class, why) = ran.failure();
    assert_eq!(class, FailureClass::CommandFailed);
    assert!(
        why.contains("step 1"),
        "the first failure is the job's: {why}"
    );
    assert_eq!(
        outcomes(&ran),
        [
            StepOutcome::Skipped,
            StepOutcome::Failed { code: 3 },
            StepOutcome::NotRun,
            StepOutcome::NotRun,
            StepOutcome::Skipped,
            StepOutcome::Passed,
            StepOutcome::Failed { code: 4 },
            StepOutcome::Passed,
        ]
    );
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_step_that_may_fail_stops_nothing_and_the_job_does_not_count_as_passed() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let ran = run_steps(
        temp.path(),
        r#"    steps:
      - {id: lint, run: 'exit 3', may_fail: true}
      - {id: broken, run: 'exit 9', if: failure()}
      - {id: test, run: 'true'}
"#,
    );
    assert_eq!(ran.verdict, Verdict::AllowedFailure);
    assert_eq!(
        outcomes(&ran),
        [
            StepOutcome::Failed { code: 3 },
            StepOutcome::Skipped,
            StepOutcome::Passed
        ]
    );
    assert!(ran.summary.steps[0].allowed && !ran.summary.steps[2].allowed);
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_step_that_may_fail_may_use_up_its_own_time_but_not_the_jobs() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let ran = run_steps(
        temp.path(),
        r#"    steps:
      - {id: slow, run: 'sleep 60', may_fail: true, timeout: 3s}
      - {id: test, run: 'true'}
"#,
    );
    assert_eq!(ran.verdict, Verdict::AllowedFailure);
    let temp = tempfile::tempdir().unwrap();
    let ran = run_steps(
        temp.path(),
        r#"    timeout: 5s
    steps:
      - {id: slow, run: 'sleep 60', may_fail: true}
"#,
    );
    assert_eq!(ran.failure().0, FailureClass::ExecutionTimeout);
}

/// Also without a network, and also after a step whose timeout ended every process of the guest.
#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_job_that_asks_for_docker_has_an_engine_in_every_step() {
    isolation::require();
    let pulled = sentinel_worker::podman::command()
        .args(["pull", "-q", sentinel_worker::microvm::ENGINE_IMAGE])
        .status()
        .unwrap();
    assert!(pulled.success());
    let temp = tempfile::tempdir().unwrap();
    let ran = run_steps(
        temp.path(),
        r#"    docker: true
    steps:
      - {id: image, run: 'tar -c /bin /lib /lib64 | docker import - local'}
      - {id: use, run: 'test "$(docker run --rm local /bin/echo hi)" = hi'}
      - {id: slow, run: 'docker run --rm local /bin/sleep 60', timeout: 3s, may_fail: true}
      - {id: again, run: 'test -z "$(docker ps -aq)" && docker run --rm local /bin/true'}
"#,
    );
    assert_eq!(ran.verdict, Verdict::AllowedFailure, "{:?}", ran.summary);
}

#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_docker_job_names_the_engine_image_that_cannot_be_pulled() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let real = Images::for_worker_data_dir(temp.path()).unwrap();
    let images = Images::with_download(move |image, _, _, limit, cancel| {
        if image == sentinel_worker::microvm::ENGINE_IMAGE {
            return Err(sentinel_worker::Error::Preparation("out of reach".into()));
        }
        real.pull(
            image,
            limit,
            &Arc::new(AtomicBool::new(
                cancel.load(std::sync::atomic::Ordering::Acquire),
            )),
        )
    });
    let job = "    docker: true\n    steps:\n      - {id: use, run: docker version}\n";
    let yaml = yaml(&format!("{IMAGE}:1.36"), job);
    let ran = run(temp.path(), &yaml, DIGEST, Some(images.clone()));
    assert_ne!(ran.verdict, Verdict::Passed);
    let engine = sentinel_worker::microvm::ENGINE_IMAGE;
    assert!(ran.summary.detail.contains(engine), "{:?}", ran.summary);
    assert!(
        ran.summary.detail.contains("out of reach"),
        "{:?}",
        ran.summary
    );
    assert_eq!(images.missing(), [engine]);
}

/// The engine answered before the first step, so a job that has none later has broken it. That is no fault of the
/// worker's, which would run the job again, and a step without Docker does not mind.
#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_job_that_breaks_its_docker_engine_fails_by_itself() {
    isolation::require();
    let pulled = sentinel_worker::podman::command()
        .args(["pull", "-q", sentinel_worker::microvm::ENGINE_IMAGE])
        .status()
        .unwrap();
    assert!(pulled.success());
    let broken = |then: &str| {
        let temp = tempfile::tempdir().unwrap();
        run_steps(
            temp.path(),
            &format!(
                r#"    docker: true
    steps:
      - {{id: break, run: 'rm -rf /run/sentinel-engine/bin; kill -9 $(pidof dockerd); sleep 1'}}
      - {{id: plain, run: 'echo fine'}}
{then}"#
            ),
        )
    };
    let ran = broken("");
    assert_eq!(ran.verdict, Verdict::Passed, "{:?}", ran.summary);
    // One that hangs holds the step's request, but not for so long that the worker gives the guest up.
    let temp = tempfile::tempdir().unwrap();
    let ran = run_steps(
        temp.path(),
        r#"    docker: true
    steps:
      - {id: hang, run: 'kill -STOP $(pidof dockerd)'}
      - {id: use, run: 'docker version', timeout: 3s, may_fail: true}
      - {id: again, run: 'docker version'}
"#,
    );
    assert_eq!(ran.verdict, Verdict::AllowedFailure, "{:?}", ran.summary);
    let ran = broken("      - {id: use, run: 'docker version'}\n");
    assert_eq!(
        ran.failure().0,
        FailureClass::CommandFailed,
        "{:?}",
        ran.summary
    );
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_step_runs_after_the_job_ran_out_of_time_within_its_own_limit() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let ran = run_steps(
        temp.path(),
        r#"    timeout: 10s
    steps:
      - {id: slow, run: 'sleep 60'}
      - {id: collect, run: 'sleep 2', if: always()}
      - {id: hangs, run: 'sleep 60', if: always(), timeout: 3s}
"#,
    );
    assert_eq!(ran.failure().0, FailureClass::ExecutionTimeout);
    assert_eq!(
        outcomes(&ran),
        [
            StepOutcome::TimedOut,
            StepOutcome::Passed,
            StepOutcome::TimedOut
        ]
    );
}

/// A step that ran out of time is when a report matters most: what it wrote is published, not the checkout's copy.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_timed_out_step_still_publishes_what_the_job_wrote() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let ran = run_steps(
        temp.path(),
        r#"    artifacts:
      - {name: report, paths: ['dist/*'], when: always}
    steps:
      - {id: slow, run: 'echo fresh > dist/stale.txt; sleep 60', timeout: 15s}
"#,
    );
    assert_eq!(ran.failure().0, FailureClass::ExecutionTimeout);
    let stored = ran.sink.stored.lock().unwrap();
    assert_eq!(stored["report"]["dist/stale.txt"], b"fresh\n");
}

/// More to send than the guest's disk could hold, so the copy out of it fails.
const FILL: &str = "dd if=/dev/urandom of=dist/a bs=1M count=200 2>/dev/null; for i in 1 2 3 4 5 6 7 8 9; do ln dist/a dist/a$i; done";

/// A guest that has more to send than its disk could hold fails the copy; the host's older tree is not its result.
#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn an_artifact_that_could_not_be_copied_out_is_not_published_from_the_checkout() {
    assert!(
        isolation::microvm(),
        "set SENTINEL_MICROVM_TESTS=1 on a KVM host"
    );
    for (when, id) in [("success", "final"), ("step:fill", "step")] {
        let temp = tempfile::tempdir().unwrap();
        let ran = run_steps(
            temp.path(),
            &format!(
                r#"    artifacts:
      - {{name: {id}, paths: ['dist/*'], when: '{when}', required: true}}
    steps:
      - {{id: fill, run: '{FILL}'}}
"#
            ),
        );
        assert!(
            ran.sink.stored.lock().unwrap().is_empty(),
            "{when}: a partial or stale tree was published"
        );
        assert_eq!(
            *ran.sink.absent.lock().unwrap(),
            [(id.to_owned(), 1)],
            "{when}"
        );
        let (class, why) = ran.failure();
        assert_eq!(class, FailureClass::Publication, "{when}: {why}");
        assert!(why.contains("was not published"), "{when}: {why}");
    }
}

/// A condition over files that could not be copied out is an error, not a decision about the checkout's files.
#[test]
#[ignore = "needs a KVM host: SENTINEL_MICROVM_TESTS=1"]
fn a_condition_does_not_hash_the_checkout_when_the_copy_failed() {
    assert!(
        isolation::microvm(),
        "set SENTINEL_MICROVM_TESTS=1 on a KVM host"
    );
    let temp = tempfile::tempdir().unwrap();
    let ran = run_steps(
        temp.path(),
        &format!(
            r#"    steps:
      - {{id: fill, run: '{FILL}'}}
      - {{id: after, if: "${{{{ hash_files('dist/s*') != '' }}}}", run: 'true'}}
"#
        ),
    );
    let (class, why) = ran.failure();
    assert_eq!(class, FailureClass::Preparation, "{why}");
    assert!(why.contains("could not be copied out"), "{why}");
}

/// What the machine calls itself and its neighbours is none of a job's business; its own names still work, for a
/// service that one step starts and another one asks.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_job_finds_itself_by_name_and_no_machine() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let ran = run_steps(
        temp.path(),
        r#"    outputs: [others]
    steps:
      - {id: names, run: 'echo "others=$(grep -cv "^127[.]\|^::1" /etc/hosts)" > "$SENTINEL_OUTPUT"', outputs: [others]}
      - {id: serve, run: 'echo here > /tmp/x; httpd -p 127.0.0.1:4000 -h /tmp; for name in localhost "$(hostname)"; do wget -qO- "http://$name:4000/x" || exit 1; done'}
"#,
    );
    assert_eq!(ran.summary.outputs, [("others".to_owned(), "0".to_owned())]);
    assert_eq!(ran.verdict, Verdict::Passed, "{:?}", ran.summary);
}

/// Outgrows the job's memory in a child, whose death the shell survives. Some kernels kill once more before what the
/// first kill freed is counted, and among small processes any may be next, so the children are made to go first.
const OUTGROW: &str = "(echo 1000 > /proc/self/oom_score_adj; head -c 1000000000 /dev/zero | tail > /dev/null) || true";

/// A step that went on after the kernel killed its child passed, but the job says so, and a later failure of another
/// kind is not taken for that one.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_kill_for_memory_that_a_step_survived_is_reported_and_belongs_to_that_step() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let ran = run_steps(
        temp.path(),
        &format!(
            r#"    steps:
      - {{id: outgrow, run: '{OUTGROW}'}}
      - {{id: after, run: 'exit 3'}}
"#
        ),
    );
    assert_eq!(
        ran.failure(),
        (FailureClass::CommandFailed, "step 1 exited with 3")
    );
    // Some kernels kill more than the one.
    let detail = &ran.summary.detail;
    assert!(
        detail.contains("the kernel killed ") && detail.contains(" of step 0 for memory"),
        "{detail}"
    );
    let told = |line: &str| {
        line.starts_with("--- the kernel killed ") && line.ends_with(" for lack of memory")
    };
    assert_eq!(
        ran.log.lines().filter(|line| told(line)).count(),
        1,
        "{}",
        ran.log
    );
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_step_that_hangs_after_a_kill_for_memory_says_so_when_it_times_out() {
    isolation::require();
    // The step says when it is past the kill. On a slow machine it may not get there in time, and then it has nothing
    // to report yet.
    for seconds in [15, 45, 120] {
        let temp = tempfile::tempdir().unwrap();
        let ran = run_steps(
            temp.path(),
            &format!(
                r#"    artifacts:
      - {{name: report, paths: ['dist/*'], when: always}}
    steps:
      - {{id: outgrow, run: '{OUTGROW}; echo outgrown > dist/stale.txt; sleep 600', timeout: {seconds}s}}
"#
            ),
        );
        let (class, why) = ran.failure();
        assert_eq!(class, FailureClass::ExecutionTimeout, "{why}");
        if ran.sink.stored.lock().unwrap()["report"]["dist/stale.txt"] == b"outgrown\n" {
            assert!(why.contains("for memory"), "{why}");
            return;
        }
    }
    panic!("the step never outgrew its memory");
}

/// Whether anything that was sent, also in a publication that failed later, came from the file of the host.
fn sent_host_bytes(sink: &Published) -> bool {
    let secret = |bytes: &[u8]| bytes.starts_with(b"host-only");
    sink.open.lock().unwrap().iter().any(|(_, b)| secret(b))
        || sink
            .stored
            .lock()
            .unwrap()
            .values()
            .flatten()
            .any(|(_, b)| secret(b))
}

/// Whatever stands where the artifact should be: links to a file and to a directory of the host, a link within the
/// workspace, a FIFO nobody writes, or nothing at all, where the checkout had a file.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn an_artifact_that_is_a_link_or_a_fifo_is_not_published_and_holds_nothing_up() {
    isolation::require();
    let host = tempfile::tempdir().unwrap();
    fs::write(host.path().join("secret.txt"), "host-only").unwrap();
    let at = host.path().display();
    for (plant, path) in [
        (format!("ln -s {at}/secret.txt out/secret.txt"), "out/*"),
        (format!("rmdir out; ln -s {at} out"), "out/*"),
        (format!("rmdir out; ln -s {at} out"), "out/secret.txt"),
        ("mkfifo out/pipe".to_owned(), "out/*"),
        ("rm dist/stale.txt".to_owned(), "dist/stale.txt"),
        ("rm -r dist; mkfifo dist".to_owned(), "dist/stale.txt"),
        (
            "rm -r dist; echo mine > out/stale.txt; ln -s out dist".to_owned(),
            "dist/stale.txt",
        ),
        (
            "rmdir out; mkdir real; echo mine > real/f; ln -s real out".to_owned(),
            "out/f",
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let ran = run_steps(
            temp.path(),
            &format!(
                r#"    artifacts:
      - {{name: report, paths: ['{path}'], when: always, required: true}}
    steps:
      - {{id: plant, run: 'mkdir out; {plant}'}}
"#
            ),
        );
        assert!(!sent_host_bytes(&ran.sink), "{plant}");
        assert!(ran.sink.stored.lock().unwrap().is_empty(), "{plant}");
        assert_eq!(ran.failure().0, FailureClass::ArtifactMissing, "{plant}");
    }
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_condition_over_what_no_hash_can_be_made_of_fails_the_job_and_not_the_machine() {
    isolation::require();
    for (plant, said) in [
        ("ln -s stale.txt dist/link", "may only meet regular files"),
        ("mkfifo dist/pipe", "may only meet regular files"),
        ("rm dist/stale.txt", "no file matches"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let ran = run_steps(
            temp.path(),
            &format!(
                r#"    steps:
      - {{id: plant, run: '{plant}'}}
      - {{id: asks, if: "${{{{ hash_files('dist/*') != '' }}}}", run: 'true'}}
      - {{id: after, if: "${{{{ always() }}}}", run: 'true'}}
"#
            ),
        );
        let (class, why) = ran.failure();
        assert_eq!(class, FailureClass::CommandFailed, "{plant}: {why}");
        assert!(why.contains("step 1 `if`: hash_files: "), "{plant}: {why}");
        assert!(why.contains(said), "{plant}: {why}");
        assert_eq!(outcomes(&ran)[2], StepOutcome::Passed, "{plant}");
    }
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_step_that_cannot_start_fails_like_a_command() {
    isolation::require();
    for (allowed, plant) in [
        (false, "true"),
        (false, "ln -s /nowhere gone"),
        (true, "rm -r dist"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let ran = run_steps(
            temp.path(),
            &format!(
                r#"    steps:
      - {{id: plant, run: '{plant}'}}
      - {{id: stuck, run: 'true', workdir: {}, may_fail: {allowed}}}
"#,
                if allowed { "dist" } else { "gone" }
            ),
        );
        assert_eq!(
            outcomes(&ran)[1],
            StepOutcome::Failed { code: 127 },
            "{plant}"
        );
        if allowed {
            assert_eq!(ran.verdict, Verdict::AllowedFailure, "{plant}");
        } else {
            assert_eq!(ran.failure().0, FailureClass::CommandFailed, "{plant}");
        }
    }
}

/// A process of the job goes on after its step and changes the directory under the worker while artifacts are read
/// from it.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_directory_that_becomes_a_link_while_it_is_read_leads_nowhere() {
    isolation::require();
    let host = tempfile::tempdir().unwrap();
    for i in 0..3 {
        fs::write(host.path().join(format!("f{i}")), "host-only").unwrap();
    }
    let temp = tempfile::tempdir().unwrap();
    let artifacts: String = (0..8)
        .map(|i| format!("      - {{name: a{i}, paths: ['out/*'], when: 'step:s{i}'}}\n"))
        .collect();
    let steps: String = (1..8)
        .map(|i| format!("      - {{id: s{i}, run: 'sleep 0.2'}}\n"))
        .collect();
    let at = host.path().display();
    let ran = run_steps(
        temp.path(),
        &format!(
            r#"    artifacts:
{artifacts}    steps:
      - id: s0
        run: |
          mkdir out
          for i in 0 1 2; do echo mine > out/f$i; done
          (while :; do mv out real; ln -s {at} out; rm out; mv real out; done) > /dev/null 2>&1 &
{steps}"#
        ),
    );
    assert_eq!(ran.verdict, Verdict::Passed, "{:?}", ran.summary);
    assert!(!sent_host_bytes(&ran.sink));
}

fn peak_memory() -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let peak = status.lines().find_map(|l| l.strip_prefix("VmHWM:"));
    let kib = peak.unwrap().trim().trim_end_matches(" kB");
    kib.parse::<u64>().unwrap() << 10
}

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_flood_of_output_and_of_files_costs_the_worker_little_memory() {
    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let before = peak_memory();
    let ran = run_steps(
        temp.path(),
        r#"    artifacts:
      - {name: many, paths: ['out/*'], when: always}
    steps:
      - {id: lines, run: 'yes | head -c 400000000'}
      - {id: one-line, run: 'head -c 400000000 /dev/zero >&2'}
      - {id: files, run: 'mkdir out; cd out; seq 1 20000 | xargs touch'}
"#,
    );
    let grown = peak_memory() - before;
    assert_eq!(ran.verdict, Verdict::Passed, "{:?}", ran.summary);
    assert_eq!(*ran.sink.absent.lock().unwrap(), [("many".to_owned(), 1)]);
    assert!(grown < 64 << 20, "{} MiB", grown >> 20);
}

/// The fixture serves the job's repository over HTTPS, because only such a repository has a token.
#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn every_step_has_the_job_s_token_and_nothing_else_does() {
    use sentinel_protocol::{
        secrets::{DeliveryBundle, DeliveryTarget, DeliveryValue, TOKEN_NAME, TargetKind},
        source::{Access, Binding, Credential},
    };
    use std::{io::BufRead, process::Stdio};
    const TOKEN: &str = "ghs_0123456789abcdefghij";

    isolation::require();
    let temp = tempfile::tempdir().unwrap();
    let (cert, key) = (temp.path().join("ca.pem"), temp.path().join("tls.key"));
    let made = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        ])
        .args([
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let password = temp.path().join("password");
    fs::write(&password, "source-password").unwrap();
    let mut server = Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/git_https.py"
        ))
        .arg(temp.path())
        .arg(&cert)
        .arg(&key)
        .env("FIXTURE_PASSWORD", &password)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut port = String::new();
    std::io::BufReader::new(server.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    let port: u16 = port.trim().parse().expect("fixtures/git_https.py started");
    let remote = format!("https://127.0.0.1:{port}/origin");

    // The scripts are arguments of their shells, so they put the value together themselves.
    let halves = format!("t={}; t=${{t}}{}", &TOKEN[..12], &TOKEN[12..]);
    let job = format!(
        r#"    permissions: {{contents: write}}
    artifacts:
      - {{name: seen, paths: ['seen/*'], when: always, required: true}}
    steps:
      - id: first
        run: |
          set -e; {halves}
          mkdir seen
          test "$GITHUB_TOKEN" = "$t"
          test "$GH_TOKEN" = "$t"
          test "$GIT_CONFIG_COUNT" = 2
          grep -q 'url = "{remote}"' .git/config
          (while :; do sleep 1; done) >/dev/null 2>&1 &
          echo $! > /tmp/service
      - id: second
        run: |
          set -e; {halves}
          test "$GITHUB_TOKEN" = "$t"
          kill -0 "$(cat /tmp/service)"
          if grep -rqF "$t" . /tmp; then exit 1; fi
          tr '\0' '\n' < /proc/1/environ | grep -cF "$t" > seen/init || true
          tr '\0' '\n' < /proc/$$/cmdline > seen/arguments
    finalize: {{run: '{halves}; echo "token=${{GITHUB_TOKEN-}}" > seen/left; grep -rsF "$t" . /tmp /run/sentinel-env >> seen/left || true'}}
"#
    );
    let trust = fs::read_to_string(&cert).unwrap();
    let ran = run_with(
        temp.path(),
        &yaml(&format!("{IMAGE}:1.36"), &job),
        DIGEST,
        None,
        |job| {
            let sha = job.spec.source.sha.clone();
            let git = |args: &[&str]| git(&temp.path().join("origin"), args);
            git(&["config", "uploadpack.allowAnySHA1InWant", "true"]);
            job.spec.source = PinnedSource::new(&remote, &sha, Some("refs/heads/main")).unwrap();
            job.context.source = Some(Access {
                binding: Binding {
                    remote: remote.clone(),
                    allowed_refs: vec!["refs/heads/main".into()],
                    pipeline_path: ".sentinel.yml".into(),
                    trust,
                },
                version: 1,
                expires_ms: sentinel_core::UnixMillis::now().0 + 60_000,
                credential: Credential::Https {
                    username: "deploy".into(),
                    secret: "source-password".into(),
                },
            });
            job.context.source_valid_until = Some(Instant::now() + Duration::from_secs(60));
            job.secret_bundle = DeliveryBundle {
                values: vec![DeliveryValue::new(TOKEN.into())],
                targets: vec![DeliveryTarget {
                    step: 0,
                    name: TOKEN_NAME.into(),
                    value: 0,
                    target: TargetKind::Token,
                }],
            };
        },
    );
    let _ = server.kill();
    let _ = server.wait();
    assert_eq!(ran.verdict, Verdict::Passed, "{:?}", ran.summary);
    let stored = ran.sink.stored.lock().unwrap();
    let seen = |name: &str| String::from_utf8_lossy(&stored["seen"][name]).into_owned();
    assert_eq!(seen("seen/init").trim(), "0");
    assert!(!seen("seen/arguments").contains(TOKEN));
    assert_eq!(seen("seen/left"), "token=\n", "after the last step");
    assert!(!format!("{:?}", ran.summary).contains(TOKEN));
}
