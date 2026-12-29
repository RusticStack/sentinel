#![cfg(target_os = "linux")]

//! Files that one job leaves and another one takes, over a real controller, link, executor and sandbox.

#[path = "support/isolation.rs"]
mod isolation;
#[path = "support/live.rs"]
mod live;

use std::time::Duration;

use live::{DIGEST, IMAGE, Live, eventually};
use sentinel_core::{JobState, Outcome};
use sentinel_store::dispatch;
use sentinel_worker::executor::Executor;

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_job_finds_the_files_of_another_where_they_were_or_where_it_asks() {
    isolation::require();
    let (live, executor) = Live::start(|dir, worker| {
        let executor = Executor::start(dir.to_path_buf(), worker, |_| {}, false).unwrap();
        isolation::apply(&executor);
        executor
    });
    let head =
        format!("    image: {IMAGE}@{DIGEST}\n    resources: {{ cpu: 1, memory: 256MiB }}\n");
    let (run, jobs) = live.enqueue(&format!(
        "schema: 1
on: [push]
jobs:
  make:
{head}    steps:
      - id: write
        run: 'mkdir -p dist/bin lib/.git && echo \"echo it-works\" > dist/bin/app && chmod 755 dist/bin/app && echo new > greeting.txt && echo x > lib/.git/config'
    artifacts:
      - {{ name: built, paths: [dist/**, greeting.txt] }}
      - {{ name: nested, paths: [lib/.git/config] }}
  back:
{head}    needs: [make]
    handoff: [{{ from: make, artifact: built }}]
    steps:
      - id: look
        run: './dist/bin/app && test \"$(cat greeting.txt)\" = new && echo more >> greeting.txt'
  below:
{head}    needs: [make]
    handoff: [{{ from: make, artifact: built, into: in }}]
    steps:
      - id: look
        run: './in/dist/bin/app && test \"$(cat in/greeting.txt)\" = new && test \"$(cat greeting.txt)\" != new && test ! -e dist'
  git:
{head}    needs: [make]
    handoff: [{{ from: make, artifact: nested }}]
    steps:
      - {{ id: never, run: 'true' }}
"
    ));
    let compiled = ["make", "back", "below", "git"];
    eventually("every job ended", Duration::from_secs(240), || {
        jobs.iter()
            .all(|job| matches!(live.job(*job).state, JobState::Terminal(_)))
    });
    let detail = |job| {
        let attempt = live.attempt(job).unwrap();
        let bytes = live
            .store
            .read(|c| dispatch::attempt_summary(c, live.tenant, attempt))
            .unwrap()
            .unwrap();
        sentinel_protocol::summary::AttemptSummary::decode(&bytes)
            .unwrap()
            .detail
    };
    for (name, job) in compiled.iter().zip(&jobs).take(3) {
        assert_eq!(
            live.job(*job).state,
            JobState::Terminal(Outcome::Passed),
            "{name}: {}",
            detail(*job)
        );
    }
    for job in &jobs[1..3] {
        assert!(live.printed(run, *job, "it-works"));
    }
    assert_ne!(live.job(jobs[3]).state, JobState::Terminal(Outcome::Passed));
    let why = detail(jobs[3]);
    assert!(
        why.contains("`make/nested`") && why.contains("`.git`"),
        "{why}"
    );
    eventually("nothing held", Duration::from_secs(60), || {
        executor.state_is_idle()
    });
    live.stop();
}
