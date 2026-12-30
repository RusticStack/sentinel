//! What the web interface reads of runs, failures, workers and logs, over HTTP: the answers, and who gets none.

#[path = "support/web_fixture.rs"]
mod fixture;
#[path = "support/web_answers.rs"]
mod web_answers;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use fixture::{Fixture, call};
use sentinel_core::{
    AttemptId, Event, FailureClass, Fence, JobId, RepoId, RunId, UnixMillis, UserId,
    auth::{Audience, Permissions as P, Principal, Scopes},
};
use sentinel_git::{Error as GitError, FetchedFile};
use sentinel_intake::{Fetch, FileRequest, Resolver, resolve};
use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
use sentinel_protocol::{
    logs::{Frame, Stream},
    source::{Binding, Credential},
    summary::{AttemptSummary, FinalizerRecord, StepOutcome, StepRecord},
};
use sentinel_store::{
    auth::{self as authz, Authority},
    dispatch, jobs,
    oauth::{self, GrantKind, NewGrant},
    provenance, runs, sources,
};
use serde_json::{Value, json};

const SHA: &str = "7777777777777777777777777777777777777777";
const REMOTE: &str = "https://git.example:8443/acme/app.git";
const ORIGIN: &str = "https://git.example:8443";

/// A forge that holds the files it is given, and counts what it is asked for.
#[derive(Default)]
struct Forge {
    files: Mutex<HashMap<String, Vec<u8>>>,
    asked: Mutex<Vec<String>>,
}

impl Fetch for Forge {
    fn file_at(&self, request: FileRequest<'_>) -> Result<FetchedFile, GitError> {
        assert_eq!((request.remote, request.sha), (REMOTE, SHA));
        assert!(request.budget <= Duration::from_secs(5));
        self.asked.lock().unwrap().push(request.path.to_owned());
        match self.files.lock().unwrap().get(request.path) {
            Some(bytes) if bytes.len() > request.max_bytes => Err(GitError::TooLarge("the file")),
            Some(bytes) => Ok(FetchedFile {
                commit: request.sha.to_owned(),
                bytes: bytes.clone(),
            }),
            None if request.path == "gone" => Err(GitError::Timeout("git fetch")),
            None => Err(GitError::Missing),
        }
    }

    fn merge_at(&self, _: resolve::MergeRequest<'_>) -> Result<FetchedFile, GitError> {
        unreachable!("only files at a commit are read")
    }

    fn is_ancestor(&self, _: resolve::AncestryRequest<'_>) -> Result<bool, GitError> {
        unreachable!("only files at a commit are read")
    }
}

struct World {
    // Dropped before the fixture whose store it serves.
    _server: sentinel_api::Server,
    base: String,
    forge: Arc<Forge>,
    f: Fixture,
}

struct Attempt {
    run: RunId,
    job: JobId,
    id: AttemptId,
    fence: Fence,
}

impl World {
    fn new() -> World {
        let f = Fixture::new(1);
        let key =
            Arc::new(sentinel_auth::sealed::Key::load(&f.dir.path().join("master.key")).unwrap());
        let (repo, sealing) = (f.app, Arc::clone(&key));
        f.store
            .writer()
            .write(move |tx| {
                sources::bind(
                    tx,
                    Authority::HostLocal,
                    None,
                    sources::Update {
                        repo,
                        expected: 0,
                        binding: &Binding {
                            remote: REMOTE.into(),
                            allowed_refs: vec!["refs/heads/*".into()],
                            pipeline_path: ".sentinel.yml".into(),
                            trust: String::new(),
                        },
                        credential: &Credential::Public,
                        forge: None,
                    },
                    &[ORIGIN.into()],
                    &sealing,
                    UnixMillis::now(),
                )
            })
            .unwrap();
        sentinel_store::settings::change(
            &f.store,
            Authority::HostLocal,
            serde_json::json!({ "source_destinations": [ORIGIN] }),
            UnixMillis::now(),
        )
        .unwrap();
        let forge = Arc::new(Forge::default());
        let resolver = Resolver::new(
            Arc::clone(&f.store),
            Some(Arc::clone(&key)),
            sentinel_github::apps::Apps::default(),
            Arc::clone(&forge) as Arc<dyn Fetch>,
            Arc::new(sentinel_intake::GitLister),
            f.dir.path().join("files"),
            resolve::Config::default(),
        )
        .unwrap();
        let service_log = sentinel_core::service_log::ServiceLog::new(UnixMillis(1));
        for at in [2, 3] {
            service_log.keep(false, "poll_failed", "outcome=refused", UnixMillis(at));
        }
        let server = sentinel_api::Server::start_with(
            sentinel_api::Config {
                listen: "127.0.0.1:0".parse().unwrap(),
                store: Arc::clone(&f.store),
                logs: Arc::clone(&f.logs),
                objects: Arc::clone(&f.objects),
                controller: f.controller.handle(),
                secret_key: Some(key),
                sessions: sentinel_store::local_auth::Policy::default(),
                intake: None,
                public_url: None,
                trusted_proxies: sentinel_api::TrustedProxy::loopback(),
            },
            sentinel_api::Options {
                sources: Some(sentinel_api::Sources(Arc::new(resolver))),
                service_log: Some(Arc::new(service_log)),
                ..sentinel_api::Options::default()
            },
        )
        .unwrap();
        World {
            base: format!("http://{}", server.local_addr()),
            _server: server,
            forge,
            f,
        }
    }

    fn get(&self, auth: &str, path: &str) -> (u16, Value) {
        let path = format!("/api/v1{path}");
        let (status, _, body) = call(&self.base, "GET", &path, None, &[("authorization", auth)]);
        (status, body)
    }

    fn read(&self, path: &str) -> Value {
        let (status, body) = self.get(&self.f.auth, path);
        assert_eq!(status, 200, "{path}: {body}");
        body
    }

    fn post(&self, auth: &str, path: &str, body: &Value) -> (u16, Value) {
        let path = format!("/api/v1{path}");
        let (status, _, body) = call(
            &self.base,
            "POST",
            &path,
            Some(body),
            &[("authorization", auth)],
        );
        (status, body)
    }

    /// A run of the jobs named, each with one step.
    fn run(&self, repo: RepoId, names: &[&str]) -> (RunId, Vec<JobId>) {
        let mut text = "schema: 1\non: { push: {} }\njobs:\n".to_owned();
        for name in names {
            text.push_str(&format!(
                "  {name}:\n    image: busybox@sha256:{}\n    steps: [{{ id: unit, run: 'true' }}]\n",
                "a".repeat(64)
            ));
        }
        let spec = RunSpec::new(
            PinnedSource::new(REMOTE, SHA, Some("refs/heads/main")).unwrap(),
            compile_str(&text).unwrap(),
        )
        .unwrap();
        let images = runs::pinned_images(&spec).unwrap();
        let tenant = if [self.f.app, self.f.web].contains(&repo) {
            self.f.acme
        } else {
            self.f.beta
        };
        let run = RunId::new();
        let ids = self
            .f
            .store
            .writer()
            .write(move |tx| {
                let now = UnixMillis::now();
                let ids = runs::create_run(tx, tenant, repo, run, &spec, now)?;
                for (job, (digest, platform)) in ids.iter().zip(&images) {
                    runs::resolve_image(tx, tenant, *job, digest, platform)?;
                }
                provenance::insert(
                    tx,
                    &provenance::Provenance {
                        tenant,
                        repo,
                        trigger: "push".into(),
                        delivery: None,
                        provider: None,
                        ref_name: Some("refs/heads/main".into()),
                        old_sha: None,
                        new_sha: None,
                        head_sha: None,
                        base_sha: None,
                        merge_sha: None,
                        pipeline_sha: SHA.into(),
                        pipeline_path: None,
                        pipeline_digest: [0; 16],
                        pr_number: None,
                        group_ref: None,
                    },
                    run,
                    now,
                )?;
                Ok(ids)
            })
            .unwrap();
        (run, ids)
    }

    fn lease(&self, run: RunId, job: JobId) -> Attempt {
        let (tenant, worker) = (self.f.acme, self.f.worker);
        let (id, fence) = self
            .f
            .store
            .writer()
            .write(move |tx| {
                let now = UnixMillis::steady();
                let leased = jobs::lease(tx, tenant, job, worker, UnixMillis(i64::MAX / 2), now)?;
                dispatch::acknowledge(tx, worker, leased.0, leased.1, now)?;
                for event in [Event::PreparationStarted, Event::StepsStarted] {
                    dispatch::report(tx, worker, leased.0, leased.1, event, None, now, None)?;
                }
                Ok(leased)
            })
            .unwrap();
        fixture::hold::hold(&self.f.store, worker, id);
        Attempt {
            run,
            job,
            id,
            fence,
        }
    }

    fn write(&self, a: &Attempt, frames: &[(Stream, &[u8])]) -> u64 {
        for (at, (stream, bytes)) in frames.iter().enumerate() {
            let frame = Frame {
                seq: at as u64 + 1,
                step: 0,
                stream: *stream,
                bytes: bytes.to_vec(),
            };
            self.f.logs.append(a.run, a.job, a.id, &frame).unwrap();
        }
        frames.len() as u64
    }

    fn end(&self, a: &Attempt, frames: u64, outcome: StepOutcome) {
        self.end_with(a, frames, outcome, None, "");
    }

    fn end_with(
        &self,
        a: &Attempt,
        frames: u64,
        outcome: StepOutcome,
        network: Option<bool>,
        detail: &str,
    ) {
        self.end_as(
            a,
            frames,
            outcome,
            AttemptSummary {
                network,
                detail: detail.into(),
                ..AttemptSummary::default()
            },
        );
    }

    fn end_as(&self, a: &Attempt, frames: u64, outcome: StepOutcome, summary: AttemptSummary) {
        let event = match outcome {
            StepOutcome::Passed => Event::Passed,
            StepOutcome::TimedOut => Event::Failed(FailureClass::ExecutionTimeout),
            _ => Event::Failed(FailureClass::CommandFailed),
        };
        let summary = AttemptSummary {
            steps: vec![StepRecord {
                index: 0,
                id: "unit".into(),
                outcome,
                allowed: false,
                duration_ns: Some(1),
            }],
            ..summary
        }
        .encode()
        .unwrap();
        let (worker, id, fence) = (self.f.worker, a.id, a.fence);
        if frames > 0 {
            self.f.logs.finish(a.run, a.job, a.id, frames, &[]).unwrap();
        }
        self.f
            .store
            .writer()
            .write(move |tx| {
                let now = UnixMillis::steady();
                let done = Event::FinalizationStarted;
                dispatch::report(tx, worker, id, fence, done, None, now, None)?;
                dispatch::report(tx, worker, id, fence, event, Some(&summary), now, None)
            })
            .unwrap();
    }

    /// One job that printed this and ended so.
    fn failed(&self, frames: &[(Stream, &[u8])], outcome: StepOutcome) -> Attempt {
        let (run, ids) = self.run(self.f.app, &["test"]);
        let attempt = self.lease(run, ids[0]);
        let written = self.write(&attempt, frames);
        self.end(&attempt, written, outcome);
        attempt
    }

    /// The run's document once nothing in it is pending.
    fn explained(&self, run: RunId) -> Value {
        let asked = Instant::now();
        loop {
            let view = self.read(&format!("/runs/{run}"));
            let jobs = view["jobs"].as_array().unwrap();
            if jobs.iter().all(|job| job["failure_pending"] == false) {
                return view;
            }
            assert!(asked.elapsed() < Duration::from_secs(10), "{view}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A member of the organization who was given no repository.
    fn outsider(&self) -> String {
        self.f.bearer(self.f.rui, P::REPOSITORY)
    }

    fn oauth(&self, scopes: Scopes) -> String {
        format!("Bearer {}", access_token(&self.f, scopes))
    }
}

const CARGO: &str = "\nrunning 2 tests\ntest retry::a_failed_claim_is_kept ... ok\ntest retry::claims_once ... FAILED\n\nfailures:\n\n---- retry::claims_once stdout ----\n\nthread 'retry::claims_once' (71) panicked at src/retry.rs:42:9:\nassertion `left == right` failed: claimed twice\n  left: 2\n right: 1\n\n\nfailures:\n    retry::claims_once\n\ntest result: FAILED. 1 passed; 1 failed; 0 ignored\n";

#[test]
fn a_failed_test_is_told_in_the_run_and_in_the_list() {
    let w = World::new();
    let (run, ids) = w.run(w.f.app, &["lint", "test"]);
    let named = |name: &str| {
        let view = w.read(&format!("/runs/{run}"));
        let jobs = view["jobs"].as_array().unwrap();
        let job = jobs.iter().find(|job| job["name"] == name).unwrap();
        *ids.iter().find(|id| job["id"] == id.to_string()).unwrap()
    };
    let lint = w.lease(run, named("lint"));
    let written = w.write(
        &lint,
        &[(
            Stream::Stderr,
            b"src/a.c:1:1: error: printed by a passing step\n",
        )],
    );
    w.end(&lint, written, StepOutcome::Passed);
    let test = w.lease(run, named("test"));
    // The message is cut in the middle of a line, with another stream's frame between the halves.
    let at = CARGO.find("claimed twice").unwrap();
    let frames: [(Stream, &[u8]); 4] = [
        (Stream::Stderr, b"   Compiling app\n"),
        (Stream::Stdout, &CARGO.as_bytes()[..at]),
        (
            Stream::Stderr,
            b"error: test failed, to rerun pass `--lib`\n",
        ),
        (Stream::Stdout, &CARGO.as_bytes()[at..]),
    ];
    let written = w.write(&test, &frames);
    w.end(&test, written, StepOutcome::Failed { code: 101 });

    let view = w.explained(run);
    let jobs = view["jobs"].as_array().unwrap();
    let of = |name: &str| jobs.iter().find(|job| job["name"] == name).unwrap();
    assert_eq!(of("lint")["failure"], Value::Null);
    assert_eq!(
        of("test")["worker"],
        json!({ "id": w.f.worker.to_string(), "name": "builder-1" })
    );
    let mut failure = of("test")["failure"].clone();
    let group = failure.as_object_mut().unwrap().remove("group").unwrap();
    assert_eq!(group.as_str().unwrap().len(), 16);
    let line = 2 + CARGO[..CARGO.find("thread 'retry").unwrap()]
        .matches('\n')
        .count();
    assert_eq!(
        failure,
        json!({
            "attempt": test.id.to_string(),
            "kind": "values",
            "step": { "index": 0, "id": "unit", "outcome": "failed", "exit_code": 101, "signal": null },
            "message": "assertion `left == right` failed: claimed twice",
            "test": "retry::claims_once",
            "path": "src/retry.rs",
            "line": 42,
            "values": [{ "label": "left", "value": "2" }, { "label": "right", "value": "1" }],
            "log_seq": 2,
            "log_line": line,
            "end_line": 2 + CARGO.matches('\n').count(),
            "hint": null,
        })
    );
    // The same line by the log's own count.
    let log = w.read(&format!("/attempts/{}/logs?line={line}", test.id));
    assert_eq!(log["frames"][0]["seq"], 2, "{log}");

    let listed = w.read("/runs?limit=1&include=jobs,failure");
    let row = &listed["runs"][0];
    assert_eq!(row["id"], run.to_string());
    for field in ["created_ms", "queued_ms", "started_ms", "finished_ms"] {
        assert!(row[field].is_i64(), "{field}: {row}");
        assert_eq!(row[field], view[field]);
    }
    assert_eq!(row["usual_ms"], Value::Null, "nothing to compare with");
    assert_eq!(row["failure"]["message"], failure["message"]);
    assert_eq!(row["failure"]["failed_jobs"], 1);
    assert_eq!(row["failure"]["job"]["name"], "test");
    let shapes = row["jobs"].as_array().unwrap();
    assert_eq!(shapes.len(), 2);
    let shape = shapes.iter().find(|s| s[0] == "test").unwrap();
    assert_eq!(shape[1], "failed");
    let times: Vec<i64> = (2..6).map(|i| shape[i].as_i64().unwrap()).collect();
    assert!(times.is_sorted() && times[0] >= 0, "{times:?}");
    let plain = w.read("/runs?limit=1");
    assert!(plain["runs"][0].get("jobs").is_none() && plain["runs"][0].get("failure").is_none());

    // The same matchers in the failure view and in the evidence bundle.
    let failure = w.read(&format!("/attempts/{}/failure", test.id));
    let report = failure["reports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["report"]["provenance"]["producer"]["name"] == "rust")
        .unwrap();
    let found = &report["report"]["diagnostics"][0];
    assert_eq!(report["report"]["provenance"]["format"], "plain_text");
    assert_eq!(found["test"]["name"], "retry::claims_once");
    assert_eq!(
        found["values"][1],
        json!({ "label": "right", "value": "1" })
    );
    let bundle = w.read(&format!("/attempts/{}/evidence", test.id));
    assert_eq!(bundle["diagnostics"][0]["values"][0]["value"], "2");
}

#[test]
fn a_job_that_failed_for_want_of_the_network_is_told_how_to_get_it() {
    let w = World::new();
    let of = |network| {
        let (run, ids) = w.run(w.f.app, &["test"]);
        let attempt = w.lease(run, ids[0]);
        let line = b"curl: (6) Could not resolve host: example.com\n";
        let written = w.write(&attempt, &[(Stream::Stderr, line)]);
        w.end_with(
            &attempt,
            written,
            StepOutcome::Failed { code: 6 },
            network,
            "",
        );
        let job = w.explained(run)["jobs"][0].clone();
        assert_eq!(job["state"], "failed");
        assert_eq!(job["failure_class"], "command_failed");
        (
            job["failure"]["hint"].clone(),
            w.read(&format!("/attempts/{}/failure", attempt.id))["hint"].clone(),
            w.read(&format!("/attempts/{}/evidence", attempt.id))["hint"].clone(),
            job["failure"]["group"].clone(),
        )
    };
    let (told, read, bundle, group) = of(Some(false));
    assert!(
        told.as_str()
            .unwrap()
            .contains("runs_on: { labels: [egress] }"),
        "{told}"
    );
    assert_eq!(
        (&read, &bundle),
        (&told, &told),
        "the same words everywhere"
    );
    for network in [Some(true), None] {
        let none = Value::Null;
        assert_eq!(
            of(network),
            (none.clone(), none.clone(), none, group.clone())
        );
    }
}

#[test]
fn an_attempt_that_no_step_ended_says_why_when_it_is_asked_itself() {
    let w = World::new();
    let (run, ids) = w.run(w.f.app, &["test"]);
    let (tenant, worker, job) = (w.f.acme, w.f.worker, ids[0]);
    let told = "podman pod create exceeded its deadline";
    let attempt = w
        .f
        .store
        .writer()
        .write(move |tx| {
            let now = UnixMillis::steady();
            let (id, fence) = jobs::lease(tx, tenant, job, worker, UnixMillis(i64::MAX / 2), now)?;
            dispatch::acknowledge(tx, worker, id, fence, now)?;
            dispatch::report(
                tx,
                worker,
                id,
                fence,
                Event::PreparationStarted,
                None,
                now,
                None,
            )?;
            let summary = AttemptSummary {
                detail: told.into(),
                ..AttemptSummary::default()
            };
            let summary = summary.encode().unwrap();
            let end = Event::Failed(FailureClass::Preparation);
            dispatch::report(tx, worker, id, fence, end, Some(&summary), now, None)?;
            Ok(id)
        })
        .unwrap();
    let asked = Instant::now();
    let failure = loop {
        // Asked before the reason is there as well: an answer from then does not stay.
        let failure = w.read(&format!("/attempts/{attempt}/failure"));
        if failure["failure"] != Value::Null {
            break failure;
        }
        assert!(asked.elapsed() < Duration::from_secs(10), "{failure}");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(failure["failure"]["kind"], "message");
    assert_eq!(failure["failure"]["message"], told);
    let view = w.read(&format!("/runs/{run}"));
    let earlier = &view["jobs"][0]["earlier"][0];
    assert_eq!(earlier["attempt"], attempt.to_string(), "{view}");
    assert_eq!(earlier["failure"], failure["failure"]);
}

#[test]
fn what_a_service_wrote_below_a_failed_step_is_not_why_it_failed() {
    let w = World::new();
    let (run, ids) = w.run(w.f.app, &["test"]);
    let attempt = w.lease(run, ids[0]);
    // As the worker writes it: a line that names the service, and the last 50 of its own.
    let services = format!(
        "--- service postgres: running\n{}ERROR:  relation \"orders\" does not exist\n",
        "LOG:  checkpoint complete\n".repeat(49)
    );
    let written = w.write(
        &attempt,
        &[
            (Stream::Stdout, b"migrating\nError: quota reached\n"),
            (Stream::Stderr, services.as_bytes()),
        ],
    );
    let summary = AttemptSummary {
        services_ns: Some(1),
        ..AttemptSummary::default()
    };
    w.end_as(&attempt, written, StepOutcome::Failed { code: 1 }, summary);
    let failure = &w.explained(run)["jobs"][0]["failure"];
    assert_eq!(
        (&failure["log_line"], &failure["end_line"]),
        (&json!(2), &json!(2))
    );
}

#[test]
fn a_failure_nobody_recognises_gives_the_step_and_where_its_output_ends() {
    let w = World::new();
    let of = |frames: &[(Stream, &[u8])], outcome| {
        let attempt = w.failed(frames, outcome);
        let failure = w.explained(attempt.run)["jobs"][0]["failure"].clone();
        (attempt, failure)
    };
    let (_, plain) = of(
        &[(
            Stream::Stdout,
            b"deploying\nError: quota reached\nrolled back\n",
        )],
        StepOutcome::Failed { code: 3 },
    );
    assert_eq!(plain["kind"], "output");
    assert_eq!(plain["message"], Value::Null);
    assert_eq!(plain["step"]["exit_code"], 3);
    assert_eq!(
        (&plain["log_seq"], &plain["log_line"], &plain["end_line"]),
        (&json!(1), &json!(2), &json!(3))
    );
    let (_, shell) = of(
        &[
            (Stream::Stdout, b"> pnpm build\n"),
            (Stream::Stderr, b"sh: 1: pnpm: not found\n"),
            (Stream::Stdout, b"##[cleanup] removing workspace\n\n"),
        ],
        StepOutcome::Failed { code: 127 },
    );
    assert_eq!(
        (&shell["log_seq"], &shell["log_line"], &shell["end_line"]),
        (&json!(2), &json!(2), &json!(3))
    );
    // Nothing states an error, so no line is said to be one.
    let (_, silent) = of(
        &[(Stream::Stdout, b"one\ntwo\n")],
        StepOutcome::Failed { code: 1 },
    );
    assert_eq!(
        (&silent["log_seq"], &silent["log_line"], &silent["end_line"]),
        (&Value::Null, &Value::Null, &json!(2))
    );

    // Out of time: what it printed before is not why it ended.
    let (_, timed_out) = of(&[(Stream::Stdout, CARGO.as_bytes())], StepOutcome::TimedOut);
    assert_eq!(timed_out["kind"], "output");
    assert_eq!(timed_out["step"]["outcome"], "timed_out");
    assert_eq!(timed_out["message"], Value::Null);
    assert_eq!(timed_out["log_line"], Value::Null);
    assert!(timed_out["end_line"].is_u64(), "{timed_out}");

    // Ended by the worker: its words are the reason, whatever the log has.
    let (run, ids) = w.run(w.f.app, &["test"]);
    let over = w.lease(run, ids[0]);
    let written = w.write(&over, &[(Stream::Stdout, CARGO.as_bytes())]);
    let told = "step 0 exceeded the job's disk limit";
    w.end_with(&over, written, StepOutcome::Failed { code: -1 }, None, told);
    let over = w.explained(run)["jobs"][0]["failure"].clone();
    assert_eq!(over["kind"], "message");
    assert_eq!(over["message"], told);
    assert_eq!(over["step"]["exit_code"], Value::Null);
    assert_eq!(over["log_line"], Value::Null);
    assert!(over["end_line"].is_u64(), "{over}");

    // The worker could not run it to its end.
    let (run, ids) = w.run(w.f.app, &["test"]);
    let gone = w.lease(run, ids[0]);
    let written = w.write(&gone, &[(Stream::Stdout, b"compiling\n")]);
    let told = "Linux ended the virtual machine around the job";
    w.end_with(&gone, written, StepOutcome::Runtime, None, told);
    let gone = w.explained(run)["jobs"][0]["failure"].clone();
    assert_eq!(
        (&gone["kind"], &gone["message"]),
        (&json!("message"), &json!(told))
    );

    // Equal failures are equal; an exit code alone tells two others apart.
    let (_, again) = of(&[(Stream::Stdout, b"x\n")], StepOutcome::Failed { code: 3 });
    let (_, other) = of(&[(Stream::Stdout, b"x\n")], StepOutcome::Failed { code: 4 });
    assert_eq!(plain["group"], again["group"]);
    assert_ne!(plain["group"], other["group"]);

    // `go test -json` is read down to what the test said.
    let go = [
        r#"{"Action":"run","Package":"p","Test":"TestA"}"#,
        r#"{"Action":"output","Package":"p","Test":"TestA","Output":"=== RUN   TestA\n"}"#,
        r#"{"Action":"output","Package":"p","Test":"TestA","Output":"    a_test.go:7: got 2, want 1\n"}"#,
        r#"{"Action":"output","Package":"p","Test":"TestA","Output":"--- FAIL: TestA (0.00s)\n"}"#,
        r#"{"Action":"fail","Package":"p","Test":"TestA"}"#,
    ]
    .join("\n");
    let (_, json) = of(
        &[(Stream::Stdout, go.as_bytes())],
        StepOutcome::Failed { code: 1 },
    );
    assert_eq!(json["message"], "got 2, want 1");
    assert_eq!(
        (&json["test"], &json["path"]),
        (&json!("TestA"), &json!("a_test.go"))
    );
}

#[test]
fn an_allowed_failure_has_a_state_of_its_own_and_still_says_what_failed() {
    let w = World::new();
    let (run, ids) = w.run(w.f.app, &["test"]);
    let attempt = w.lease(run, ids[0]);
    let written = w.write(&attempt, &[(Stream::Stderr, b"sh: 1: lint: not found\n")]);
    w.f.logs
        .finish(run, attempt.job, attempt.id, written, &[])
        .unwrap();
    let step = |index, id: &str, outcome, allowed| StepRecord {
        index,
        id: id.into(),
        outcome,
        allowed,
        duration_ns: Some(1),
    };
    let summary = AttemptSummary {
        steps: vec![
            step(0, "lint", StepOutcome::Failed { code: 127 }, true),
            step(1, "unit", StepOutcome::Passed, false),
        ],
        finalizer: Some(FinalizerRecord {
            outcome: StepOutcome::Failed { code: 3 },
            duration_ns: Some(5),
            annotation: "finalizer exited with 3".into(),
        }),
        ..AttemptSummary::default()
    }
    .encode()
    .unwrap();
    let (worker, id, fence) = (w.f.worker, attempt.id, attempt.fence);
    w.f.store
        .writer()
        .write(move |tx| {
            let now = UnixMillis::steady();
            let done = Event::FinalizationStarted;
            dispatch::report(tx, worker, id, fence, done, None, now, None)?;
            let event = Event::AllowedFailure;
            dispatch::report(tx, worker, id, fence, event, Some(&summary), now, None)
        })
        .unwrap();
    let view = w.explained(run);
    let job = &view["jobs"][0];
    assert_eq!(job["state"], "allowed_failure");
    assert_eq!(
        job["failure_class"],
        Value::Null,
        "the job itself did not fail"
    );
    assert_eq!(job["failure"]["step"]["id"], "lint");
    let steps = w.read(&format!("/attempts/{id}/steps"));
    assert_eq!(steps["steps"][0]["outcome"], "allowed_failure");
    assert_eq!(steps["steps"][0]["allowed"], "failed");
    assert_eq!(steps["steps"][0]["exit_code"], 127);
    assert_eq!(steps["steps"][1]["outcome"], "passed");
    assert_eq!(
        steps["finalizer"],
        json!({"outcome": "failed", "duration_ns": 5, "annotation": "finalizer exited with 3"})
    );
    let list = w.read("/runs?state=allowed_failure&include=failure");
    assert_eq!(list["runs"][0]["state"], "allowed_failure");
    assert_eq!(list["runs"][0]["failure"]["step"]["id"], "lint");
    let passed = w.read("/runs?state=passed");
    let mut listed = passed["runs"].as_array().unwrap().iter();
    assert!(listed.all(|other| other["id"] != run.to_string()));
}

#[test]
fn a_failure_is_log_text_and_only_for_who_reads_logs() {
    let w = World::new();
    let attempt = w.failed(
        &[(Stream::Stdout, CARGO.as_bytes())],
        StepOutcome::Failed { code: 101 },
    );
    let run = format!("/runs/{}", attempt.run);
    let etag = |path: &str| {
        let path = format!("/api/v1{path}");
        let (_, headers, _) = call(&w.base, "GET", &path, None, &[("authorization", &w.f.auth)]);
        headers.into_iter().find(|(k, _)| k == "etag").unwrap().1
    };
    w.explained(attempt.run);
    let tag = etag(&run);
    let path = format!("/api/v1{run}");
    let again = [
        ("authorization", w.f.auth.as_str()),
        ("if-none-match", &tag),
    ];
    assert_eq!(call(&w.base, "GET", &path, None, &again).0, 304);

    let runs_only = w.oauth(Scopes::RUNS_READ);
    let (status, body) = w.get(&runs_only, &run);
    assert_eq!(status, 200, "{body}");
    assert!(body["jobs"][0].get("failure").is_none(), "{body}");
    let (status, body) = w.get(&runs_only, "/runs?include=failure");
    assert_eq!(
        (status, &body["details"]["scope"]),
        (403, &json!("logs:read"))
    );
    assert_eq!(w.get(&runs_only, "/runs?include=jobs").0, 200);
    let with_logs = w.oauth(Scopes::RUNS_READ.union(Scopes::LOGS_READ));
    let (_, body) = w.get(&with_logs, &run);
    assert_eq!(body["jobs"][0]["failure"]["test"], "retry::claims_once");
    let (_, listed) = w.get(&with_logs, "/runs?include=failure&limit=1");
    assert_eq!(listed["runs"][0]["failure"]["line"], 42);

    // Two readers of one stream version: each gets the document their scopes allow.
    let events = format!("/api/v1{run}/events");
    for (auth, told) in [(&runs_only, false), (&with_logs, true)] {
        let mut answer = ureq::get(format!("{}{events}", w.base))
            .header("authorization", auth)
            .call()
            .unwrap();
        let text = answer.body_mut().read_to_string().unwrap();
        assert!(text.contains("event: finished"), "{text}");
        assert_eq!(text.contains("claims_once"), told, "{text}");
    }

    let (status, body) = w.get(&w.f.auth, "/runs?include=everything");
    assert_eq!((status, &body["code"]), (400, &json!("invalid_request")));
    assert_eq!(w.get(&w.f.auth, "/runs?mine=1&branch=main").0, 400);
    assert_eq!(w.get(&w.f.auth, "/runs?mine=yes").0, 400);
    let mine = w.read("/runs?mine=1");
    let mine: Vec<&str> = mine["runs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["trigger"].as_str().unwrap())
        .collect();
    assert_eq!(mine, ["manual"], "the one run the fixture started by hand");
}

#[test]
fn an_excerpt_shows_the_place_of_the_failure_and_only_to_a_reader_of_the_repository() {
    let w = World::new();
    let text: String = (1..=60)
        .map(|n| match n {
            42 => "    let \x1b[31mclaimed = \"é\";\n".to_owned(),
            43 => "x".repeat(2_000) + "\r\n",
            n => format!("line {n}\n"),
        })
        .collect();
    for (path, bytes) in [
        ("src/retry.rs", text.into_bytes()),
        ("src/secret.rs", b"not named by any failure\n".to_vec()),
        ("logo.png", b"\x89PNG\0\0".to_vec()),
        ("big.txt", vec![b'x'; (256 << 10) + 1]),
    ] {
        w.forge.files.lock().unwrap().insert(path.into(), bytes);
    }
    let asked = || w.forge.asked.lock().unwrap().len();
    // A job whose log names this place as a compiler would.
    let failing = |log: &str| {
        let attempt = w.failed(
            &[(Stream::Stderr, log.as_bytes())],
            StepOutcome::Failed { code: 1 },
        );
        w.explained(attempt.run);
        format!("/attempts/{}/source", attempt.id)
    };
    let cargo = w.failed(
        &[(Stream::Stdout, CARGO.as_bytes())],
        StepOutcome::Failed { code: 101 },
    );
    w.explained(cargo.run);
    let path = format!("/attempts/{}/source", cargo.id);

    // Refused before anything is fetched.
    let unknown = format!("/attempts/{}/source", AttemptId::new());
    for (auth, path) in [(&w.outsider(), &path), (&w.f.auth, &unknown)] {
        let (status, body) = w.get(auth, path);
        assert_eq!((status, &body["code"]), (404, &json!("not_found")));
    }
    assert_eq!(w.get(&w.oauth(Scopes::RUNS_READ), &path).0, 403);
    for log in [
        "nothing recognised\n",
        "/etc/passwd:1:1: error: outside the workspace\n",
        "../../secret:1:1: error: above it\n",
        "error TS18003: no place is given.\n",
    ] {
        assert_eq!(w.get(&w.f.auth, &failing(log)).0, 404, "{log}");
    }
    assert_eq!(asked(), 0);

    let excerpt = w.read(&path);
    assert_eq!(excerpt["sha"], SHA);
    assert_eq!(
        [&excerpt["path"], &excerpt["line"]],
        [&json!("src/retry.rs"), &json!(42)]
    );
    assert_eq!(
        [&excerpt["first_line"], &excerpt["total_lines"]],
        [&json!(37), &json!(60)]
    );
    let lines = excerpt["lines"].as_array().unwrap();
    assert_eq!(lines.len(), 11);
    assert_eq!(lines[0], "line 37");
    assert_eq!(lines[5], "    let \u{fffd}[31mclaimed = \"é\";");
    assert_eq!(lines[6].as_str().unwrap().len(), 512);
    // The reader cannot choose another place.
    let chosen = format!("{path}?path=src/secret.rs&line=1&around=60");
    assert_eq!(w.read(&chosen), excerpt);
    let top = w.read(&failing("src/retry.rs:1:1: error: at the top\n"));
    assert_eq!(top["first_line"], 1);
    assert_eq!(top["lines"].as_array().unwrap().len(), 6);
    let past = failing("src/retry.rs:61:1: error: after the end\n");
    assert_eq!(w.get(&w.f.auth, &past).0, 404);
    assert_eq!(*w.forge.asked.lock().unwrap(), ["src/retry.rs"], "kept");
    // What is kept is not handed to somebody who may not read it.
    assert_eq!(w.get(&w.outsider(), &path).0, 404);

    for (file, reason) in [("logo.png", "binary"), ("big.txt", "too_large")] {
        let path = failing(&format!("{file}:1:1: error: x\n"));
        let (status, body) = w.get(&w.f.auth, &path);
        assert_eq!((status, &body["details"]["reason"]), (409, &json!(reason)));
    }
    let absent = failing("none.rs:1:1: error: x\n");
    for _ in 0..2 {
        assert_eq!(w.get(&w.f.auth, &absent).0, 404);
    }
    let (status, body) = w.get(&w.f.auth, &failing("gone:1:1: error: x\n"));
    assert_eq!((status, &body["code"]), (502, &json!("upstream_failed")));
    assert_eq!(asked(), 5, "a file that is not there is asked for once");

    // The source is taken away: what was kept of it is not shown any more.
    let repo = w.f.app;
    w.f.store
        .writer()
        .write(move |tx| {
            sources::revoke(tx, Authority::HostLocal, None, repo, 1, UnixMillis::now())
        })
        .unwrap();
    let (status, body) = w.get(&w.f.auth, &path);
    assert_eq!(
        (status, &body["details"]["reason"]),
        (409, &json!("no_source"))
    );
}

#[test]
fn a_job_waits_until_somebody_approves_it_and_says_who_refused() {
    let w = World::new();
    let start = || {
        let (status, run) = w.post(
            &w.f.auth,
            "/tenants/acme/repos/app/runs",
            &json!({
                "source": { "repo": REMOTE, "sha": SHA, "ref": "refs/heads/main" },
                "inputs": { "target": "eu\u{202e}" },
                "pipeline": "schema: 1\non: [push]\ninputs: { target: { type: string, max_length: 40, default: us } }\njobs:\n  ship:\n    image: alpine@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662\n    approval: { ask: \"De\\u202Eploy\\u200B?\" }\n    steps: [{ id: s, run: 'true' }]\n",
            }),
        );
        assert_eq!(status, 201, "{run}");
        let of = |value: &Value| value["id"].as_str().unwrap().to_owned();
        (of(&run), of(&run["jobs"][0]))
    };
    let asked = |run: &str| {
        w.read(&format!("/runs/{run}"))["jobs"][0]["approval"]["asked_ms"]
            .as_i64()
            .unwrap()
    };
    let (run, job) = start();
    let shown = &w.read(&format!("/runs/{run}"))["jobs"][0];
    assert_eq!(shown["state"], "blocked");
    let approval = &shown["approval"];
    assert_eq!(
        json!([
            approval["state"],
            approval["ask"],
            approval["by"],
            approval["not_author"]
        ]),
        json!(["waiting", "Deploy?", "admins", false])
    );
    let week = approval["expires_ms"].as_i64().unwrap() - approval["asked_ms"].as_i64().unwrap();
    assert_eq!(week, 7 * 86_400_000);
    assert_eq!(
        w.read("/runs?limit=1")["runs"][0]["waits_for_approval"],
        true
    );
    for path in [
        "/approvals".to_owned(),
        format!("/approvals?run={run}&tenant=acme"),
    ] {
        let open = w.read(&path);
        let one = &open["approvals"][0];
        assert_eq!(one["job"], json!({ "id": job, "name": "ship" }), "{open}");
        assert_eq!(one["run"]["id"], json!(run));
        assert_eq!(
            one["repository"],
            json!({ "tenant": "acme", "name": "app" })
        );
    }
    assert_eq!(
        w.get(&w.outsider(), "/approvals").1,
        json!({ "approvals": [] })
    );
    // Whoever decides about one run also sees what goes with it.
    let of_run = w.read(&format!("/approvals?run={run}"));
    assert_eq!(
        (
            &of_run["approvals"][0]["inputs"],
            &of_run["approvals"][0]["secrets"]
        ),
        (
            &json!([{ "name": "target", "value": r"eu\u{202e}" }]),
            &json!([])
        )
    );
    assert!(w.read("/approvals")["approvals"][0].get("inputs").is_none());
    let approve = format!("/jobs/{job}/approve");
    let this = json!({ "asked_ms": asked(&run) });
    assert_eq!(w.post(&w.outsider(), &approve, &this).0, 404);
    assert_eq!(w.post(&w.oauth(Scopes::RUNS_READ), &approve, &this).0, 403);
    assert_eq!(w.post(&w.f.auth, &approve, &json!({})).0, 400);
    let (status, stale) = w.post(&w.f.auth, &approve, &json!({ "asked_ms": asked(&run) - 1 }));
    assert_eq!(
        (status, &stale["details"]["reason"]),
        (409, &json!("not_waiting"))
    );
    assert!(stale.to_string().contains("asked again"), "{stale}");
    let (status, given) = w.post(&w.f.auth, &approve, &this);
    assert_eq!(
        (status, &given["state"]),
        (200, &json!("queued")),
        "{given}"
    );
    let (status, again) = w.post(&w.f.auth, &approve, &this);
    assert_eq!(
        (status, &again["details"]["reason"]),
        (409, &json!("not_waiting"))
    );
    assert_eq!(w.read("/approvals"), json!({ "approvals": [] }));
    assert_eq!(
        w.read("/runs?limit=1")["runs"][0]["waits_for_approval"],
        false
    );
    let shown = w.read(&format!("/runs/{run}"));
    let approval = &shown["jobs"][0]["approval"];
    assert_eq!(approval["state"], "approved");
    assert!(approval["answered_by"]["display_name"].is_string());

    let (run, job) = start();
    let refuse = format!("/jobs/{job}/refuse");
    for bad in [
        json!({ "asked_ms": asked(&run) }),
        json!({ "reason": "not today" }),
        json!({ "asked_ms": asked(&run), "reason": " \n\u{200b}" }),
        json!({ "asked_ms": asked(&run), "reason": "x".repeat(501) }),
    ] {
        assert_eq!(w.post(&w.f.auth, &refuse, &bad).0, 400, "{bad}");
    }
    let (status, given) = w.post(
        &w.f.auth,
        &refuse,
        &json!({ "asked_ms": asked(&run), "reason": "not\n\u{1b}[31m to\u{202e}day" }),
    );
    assert_eq!(
        (status, &given["state"]),
        (200, &json!("canceled")),
        "{given}"
    );
    let shown = w.read(&format!("/runs/{run}"));
    assert_eq!(shown["state"], "canceled");
    assert_eq!(shown["jobs"][0]["approval"]["reason"], "not [31m today");
    let audit = w.read("/tenants/acme/audit?limit=10");
    let actions: Vec<&str> = audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|event| event["action"].as_str())
        .collect();
    assert_eq!(actions[..2], ["refuse_job", "approve_job"], "{audit}");
}

#[test]
fn all_failed_jobs_run_again_in_one_request() {
    let w = World::new();
    let (run, ids) = w.run(w.f.app, &["a", "b", "c"]);
    for (at, id) in ids.iter().enumerate() {
        let attempt = w.lease(run, *id);
        let outcome = match at {
            0 => StepOutcome::Passed,
            _ => StepOutcome::Failed { code: 1 },
        };
        w.end(&attempt, 0, outcome);
    }
    let path = format!("/runs/{run}/rerun");
    let failed = json!({ "jobs": "failed" });
    assert_eq!(w.post(&w.outsider(), &path, &failed).0, 404);
    assert_eq!(w.post(&w.oauth(Scopes::RUNS_READ), &path, &failed).0, 403);
    for bad in [
        json!({}),
        json!({ "jobs": "every" }),
        json!({ "jobs": "failed", "x": 1 }),
    ] {
        assert_eq!(w.post(&w.f.auth, &path, &bad).0, 400, "{bad}");
    }
    let before = w.read(&format!("/runs/{run}"));
    let (status, again) = w.post(&w.f.auth, &path, &failed);
    assert_eq!(status, 200, "{again}");
    let expected: Vec<Value> = ids[1..]
        .iter()
        .map(|id| json!({ "id": id.to_string(), "state": "queued" }))
        .collect();
    assert_eq!(again, json!({ "run": run.to_string(), "jobs": expected }));
    let after = w.read(&format!("/runs/{run}"));
    assert!(after["queued_ms"].as_i64() >= before["finished_ms"].as_i64());
    assert_eq!(after["created_ms"], before["created_ms"]);
    assert_eq!(after["finished_ms"], Value::Null);
    let (job, was) = (&after["jobs"][1], &before["jobs"][1]);
    assert_eq!(
        (&job["attempt"], &job["attempt_number"]),
        (&Value::Null, &json!(2))
    );
    let who = job["started_by"].clone();
    assert!(
        who["user_id"].is_string() && who["display_name"].is_string(),
        "{who}"
    );
    let earlier = &job["earlier"][0];
    assert_eq!(
        json!([
            earlier["attempt"],
            earlier["number"],
            earlier["state"],
            earlier["failure_class"]
        ]),
        json!([was["attempt"], 1, "failed", "command_failed"])
    );
    assert_eq!(earlier["finished_ms"], was["timestamps"]["terminal_ms"]);
    assert_eq!(
        earlier.get("started_by"),
        None,
        "nobody asked for the first"
    );
    assert_eq!(after["jobs"][0]["earlier"], json!([]));
    let listed = w.read("/runs?limit=1&include=jobs,failure");
    let row = &listed["runs"][0];
    assert_eq!(row["failure"], Value::Null, "it runs again");
    assert_eq!(row["jobs"][0][1], "passed");
    let audit = w.read("/tenants/acme/audit?limit=10").to_string();
    assert_eq!(audit.matches("rerun").count(), 2, "{audit}");

    let (status, body) = w.post(&w.f.auth, &path, &failed);
    assert_eq!(
        (status, &body["details"]["reason"]),
        (409, &json!("nothing_failed"))
    );
    let (status, body) = w.post(&w.f.auth, &path, &json!({ "jobs": "all" }));
    assert_eq!(
        (status, &body["details"]["reason"]),
        (409, &json!("not_whole")),
        "it runs"
    );

    // Who has left the organization has no name in it any more.
    let (tenant, user) = (w.f.acme, w.f.root);
    let gone = w.f.store.writer().write(move |tx| {
        let sql = "DELETE FROM memberships WHERE user_id = ?1 AND tenant_id = ?2";
        Ok(tx.execute(sql, (user.as_bytes(), tenant.as_bytes()))?)
    });
    assert_eq!(gone.unwrap(), 1);
    let left =
        w.f.store
            .read(|c| sentinel_store::status::run(c, tenant, run));
    let by = left.unwrap().jobs[1].started_by.clone().unwrap();
    assert_eq!((by.user, by.display_name), (user, None));
}

#[test]
fn a_home_page_covers_what_its_reader_may_read_and_nothing_else() {
    let w = World::new();
    let attempt = w.failed(
        &[
            (Stream::Stdout, b"one\n"),
            (Stream::Stdout, b"two\nthree\n"),
        ],
        StepOutcome::Failed { code: 1 },
    );
    let outsider = w.outsider();

    let home = w.read("/repositories/summary");
    assert_eq!(home["total"], 3);
    let first = &home["repositories"][0];
    assert_eq!(
        first["repository"],
        json!({ "tenant": "acme", "name": "app" })
    );
    assert_eq!(first["state"], "failed");
    assert_eq!(first["usual_ms"], Value::Null);
    assert_eq!(first["change_ms"], Value::Null);
    assert_eq!(first["days"], json!([]));
    // A page about one of them starts from its id alone.
    let one = format!("/repositories/{}", first["id"].as_str().unwrap());
    assert_eq!(&w.read(&one), first);
    assert_eq!(w.get(&outsider, &one).0, 404);
    let runs = w.read("/runs?repository=acme/app")["runs"].clone();
    let mut numbers: Vec<i64> = runs
        .as_array()
        .unwrap()
        .iter()
        .map(|run| run["number"].as_i64().unwrap())
        .collect();
    // Runs of one millisecond are listed in any order.
    numbers.sort_unstable();
    let counted: Vec<i64> = (1..=numbers.len() as i64).collect();
    assert_eq!(numbers, counted, "counted for each repository from 1");
    let newest = w.read(&format!("/runs/{}", runs[0]["id"].as_str().unwrap()));
    assert_eq!(newest["number"], runs[0]["number"]);
    let listed = |filter: &str| w.read(&format!("/runs?{filter}"))["runs"].clone();
    let by_hand = listed("event=manual");
    assert_ne!(by_hand, json!([]));
    assert_eq!(by_hand, listed("repository=acme/web&event=manual"));
    assert_eq!(listed("repository=acme/app&event=manual"), json!([]));
    assert_eq!(listed("event=schedule"), json!([]));
    assert_eq!(listed("event=manual&author=nobody"), json!([]));
    assert_eq!(listed("pipeline=nowhere"), json!([]));
    // A number is one run of each repository, and nothing tells of one that the reader may not see.
    let numbered = listed("number=1");
    let numbered = numbered.as_array().unwrap();
    assert!(numbered.iter().all(|run| run["number"] == 1));
    assert_eq!(
        listed("repository=acme/app&number=1")
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let (status, theirs) = w.get(&outsider, "/runs?number=1");
    let seen = theirs["runs"].as_array().unwrap();
    assert_eq!(status, 200);
    assert!(seen.iter().all(|run| run["repository"]["tenant"] != "acme"));
    assert_eq!(listed("pr=4711"), json!([]));
    for wrong in [
        "number=1&pr=1",
        "number=1&mine=1",
        "number=1&branch=main",
        "mine=1&branch=main",
        "number=x",
        "number=0",
    ] {
        assert_eq!(
            w.get(&w.f.auth, &format!("/runs?{wrong}")).0,
            400,
            "{wrong}"
        );
    }
    let id: RunId = runs[0]["id"].as_str().unwrap().parse().unwrap();
    w.f.store
        .writer()
        .write(move |tx| {
            tx.execute(
                "UPDATE runs SET pipeline = 'nightly' WHERE id = ?1",
                [id.as_bytes()],
            )?;
            Ok(())
        })
        .unwrap();
    let nightly = listed("pipeline=nightly");
    assert_eq!(nightly[0]["id"], runs[0]["id"]);
    assert_eq!(nightly.as_array().unwrap().len(), 1);
    assert_eq!(nightly, listed("pipeline=nightly&tenant=acme"));
    let (status, theirs) = w.get(&outsider, "/runs?pipeline=nightly");
    assert_eq!((status, &theirs["runs"]), (200, &json!([])));
    let (status, none) = w.get(&outsider, "/repositories/summary");
    assert_eq!(
        (status, none),
        (200, json!({ "repositories": [], "total": 0, "next": null }))
    );
    assert_eq!(w.get(&w.f.auth, "/repositories/summary?limit=501").0, 400);
    let brief = w.read("/repositories/summary?brief=true&limit=500&order=standing");
    for of in w.read("/repositories/summary")["repositories"]
        .as_array()
        .unwrap()
    {
        let mut same = of.clone();
        for left_out in ["results", "days", "change_ms", "unstarted"] {
            same.as_object_mut().unwrap().remove(left_out).unwrap();
        }
        let rows = brief["repositories"].as_array().unwrap();
        assert!(rows.contains(&same), "{same} in {rows:?}");
    }
    let mut seen = Vec::new();
    let mut path = "/repositories/summary?order=standing&limit=1".to_owned();
    loop {
        let page = w.read(&path);
        assert_eq!(page["total"], 3);
        assert_eq!(page["standing"]["failing"], 1);
        assert_eq!(page["organizations"][0]["tenant"], "acme");
        seen.push(page["repositories"][0]["repository"]["name"].clone());
        let Some(next) = page["next"].as_str() else {
            break;
        };
        path = format!("/repositories/summary?order=standing&limit=1&after={next}");
    }
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0], "app", "what fails comes first");
    let found = w.read("/repositories/summary?q=ACME%2Fap");
    assert_eq!((&found["total"], &found["next"]), (&json!(1), &Value::Null));
    let inside = w.read("/repositories/summary?order=standing&tenant=acme&q=web");
    assert_eq!(inside["repositories"].as_array().unwrap().len(), 1);
    for (wrong, status) in [
        ("order=oldest", 400),
        ("after=1", 400),
        ("order=standing&after=9.1.x", 400),
        ("order=standing&tenant=nobody", 404),
    ] {
        let path = format!("/repositories/summary?{wrong}");
        assert_eq!(w.get(&w.f.auth, &path).0, status, "{wrong}");
    }
    // A member without a repository is told of none, not how many there are.
    let (status, none) = w.get(
        &outsider,
        "/repositories/summary?order=standing&tenant=acme",
    );
    assert_eq!((status, &none["total"]), (200, &json!(0)));
    assert_eq!(none["organizations"], json!([]));

    let sum = |body: &Value| -> i64 {
        let buckets = body["buckets"].as_array().unwrap();
        buckets
            .iter()
            .flat_map(|b| b.as_object().unwrap().values())
            .map(|n| n.as_i64().unwrap())
            .sum()
    };
    let counts = w.read("/runs/histogram?buckets=4");
    assert_eq!(counts["buckets"].as_array().unwrap().len(), 4);
    let runs = w.read("/runs?limit=500")["runs"].as_array().unwrap().len();
    assert_eq!(sum(&counts), runs as i64);
    let one = w.read("/runs/histogram?repository=acme/web");
    assert!(sum(&one) < runs as i64 && sum(&one) > 0);
    let (status, none) = w.get(&outsider, "/runs/histogram");
    assert_eq!((status, sum(&none)), (200, 0));
    assert_eq!(
        w.get(&outsider, "/runs/histogram?repository=acme/web").0,
        404
    );
    for bad in ["buckets=0", "buckets=201", "since_ms=1", "since_ms=x"] {
        assert_eq!(
            w.get(&w.f.auth, &format!("/runs/histogram?{bad}")).0,
            400,
            "{bad}"
        );
    }

    let worker = format!("/workers/{}/jobs", w.f.worker);
    let ran = w.read(&worker);
    let jobs = ran["jobs"].as_array().unwrap();
    let ours = jobs
        .iter()
        .find(|job| job["attempt"] == attempt.id.to_string())
        .unwrap();
    assert_eq!(
        (&ours["state"], &ours["name"]),
        (&json!("failed"), &json!("test"))
    );
    assert!(ours["to_ms"].as_i64() >= ours["from_ms"].as_i64());
    let holds = jobs.iter().filter(|job| job["to_ms"].is_null()).count();
    assert!(holds > 0 && ran["others"]["jobs"] == 0);
    let (status, hidden) = w.get(&outsider, &worker);
    assert_eq!((status, &hidden["jobs"]), (200, &json!([])));
    assert_eq!(hidden["others"]["jobs"], holds as i64);
    let stranger = stranger(&w.f);
    assert_eq!(w.get(&stranger, &worker).0, 404, "no pool of theirs");

    let queue = w.read("/queue?tenant=acme");
    let waiting = queue["jobs"].as_array().unwrap();
    assert!(
        waiting.iter().any(|job| job["name"] == "enormous"),
        "{queue}"
    );

    let path = format!("/attempts/{}/logs/outline", attempt.id);
    let outline = w.read(&path);
    assert_eq!(
        (&outline["complete"], &outline["lines"]),
        (&json!(true), &json!(3))
    );
    let points = outline["points"].as_array().unwrap();
    assert_eq!((&points[0][0], &points[0][1]), (&json!(1), &json!(1)));
    assert_eq!(points.last().unwrap()[0], 2);
    assert_eq!(points.last().unwrap()[2], outline["bytes"]);
    assert_eq!(w.get(&outsider, &path).0, 404);
    assert_eq!(w.get(&w.oauth(Scopes::RUNS_READ), &path).0, 403);
    assert_eq!(w.get(&w.f.auth, &format!("{path}?points=15")).0, 400);
}

#[test]
fn a_tenant_narrows_the_lists_of_every_repository_and_never_widens_them() {
    let w = World::new();
    let beta = w.f.beta;
    let site =
        w.f.store
            .read(|c| sentinel_store::lookup::repo_by_name(c, beta, "site"))
            .unwrap();
    w.run(site, &["build"]);
    let tenants = |body: &Value, list: &str| -> Vec<String> {
        let mut slugs: Vec<String> = body[list]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["repository"]["tenant"].as_str().unwrap().to_owned())
            .collect();
        slugs.sort();
        slugs.dedup();
        slugs
    };
    let sum = |path: &str| -> i64 {
        w.read(path)["buckets"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|b| b.as_object().unwrap().values())
            .map(|n| n.as_i64().unwrap())
            .sum()
    };
    let every = w.read("/runs?limit=500");
    assert_eq!(tenants(&every, "runs"), ["acme", "beta"]);
    let mut parts = 0;
    for (slug, repositories) in [("acme", 2), ("beta", 1)] {
        let listed = w.read(&format!("/runs?limit=500&tenant={slug}"));
        assert_eq!(tenants(&listed, "runs"), [slug]);
        let count = listed["runs"].as_array().unwrap().len();
        assert_eq!(sum(&format!("/runs/histogram?tenant={slug}")), count as i64);
        parts += count;
        let summary = w.read(&format!("/repositories/summary?tenant={slug}"));
        assert_eq!(tenants(&summary, "repositories"), [slug]);
        assert_eq!(summary["total"], repositories);
    }
    assert_eq!(parts, every["runs"].as_array().unwrap().len());

    // Page by page, and with the other filters.
    let ids = |body: &Value| -> Vec<String> {
        let runs = body["runs"].as_array().unwrap();
        runs.iter()
            .map(|run| run["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let whole = ids(&w.read("/runs?limit=500&tenant=acme"));
    let (mut seen, mut path) = (Vec::new(), "/runs?limit=2&tenant=acme".to_owned());
    loop {
        let page = w.read(&path);
        seen.extend(ids(&page));
        match page["next"].as_str() {
            Some(next) => path = format!("/runs?limit=2&tenant=acme&after={next}"),
            None => break,
        }
    }
    assert_eq!(seen, whole);
    for filter in [
        "state=active",
        "branch=main",
        "mine=1",
        "repository=acme/web",
    ] {
        let alone = w.read(&format!("/runs?limit=500&{filter}"));
        let expected: Vec<String> = ids(&alone)
            .into_iter()
            .filter(|id| whole.contains(id))
            .collect();
        let both = w.read(&format!("/runs?limit=500&{filter}&tenant=acme"));
        assert_eq!(ids(&both), expected, "{filter}");
    }

    let stranger = stranger(&w.f);
    let outsider = w.outsider();
    for path in ["/runs", "/runs/histogram", "/repositories/summary"] {
        let foreign = w.get(&stranger, &format!("{path}?tenant=acme"));
        assert_eq!(foreign.0, 404, "{path}");
        for nobody in ["nowhere", "", "No%20Slug"] {
            let unknown = w.get(&stranger, &format!("{path}?tenant={nobody}"));
            assert_eq!(
                (unknown.0, &unknown.1["code"], &unknown.1["message"]),
                (404, &foreign.1["code"], &foreign.1["message"]),
                "{path} {nobody}"
            );
        }
        assert_eq!(
            w.get(&w.f.auth, &format!("{path}?tenant=acme&tenant=beta"))
                .0,
            400
        );
    }
    for path in ["/runs", "/runs/histogram"] {
        let elsewhere = format!("{path}?tenant=beta&repository=acme/web");
        assert_eq!(w.get(&w.f.auth, &elsewhere).0, 404, "{path}");
    }
    let (status, none) = w.get(&outsider, "/runs?tenant=acme");
    assert_eq!((status, &none["runs"]), (200, &json!([])));
}

#[test]
fn access_to_repositories_can_be_read_by_administrators_and_by_the_person() {
    let w = World::new();
    let admin = w.f.auth.clone();
    let (rui, app) = (w.f.rui, w.f.app);
    let of_repo = "/tenants/acme/repos/app/grants";
    let find = |body: &Value| {
        let members = body["grants"].as_array().unwrap();
        members
            .iter()
            .find(|m| m["user"] == rui.to_string())
            .cloned()
    };
    let (status, before) = w.get(&admin, of_repo);
    assert_eq!(status, 200, "{before}");
    assert_eq!(find(&before), None);
    let root = before["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["user"] == w.f.root.to_string())
        .unwrap();
    assert_eq!(root["may"], json!(["read", "run", "publish", "secrets"]));

    let root = Principal::new(w.f.root, P::ALL, None, None);
    w.f.store
        .writer()
        .write(move |tx| authz::set_repo_grant(tx, root, app, rui, P::READ.union(P::RUN)))
        .unwrap();
    let (_, after) = w.get(&admin, of_repo);
    let row = find(&after).unwrap();
    // A reader starts no runs, whatever was given.
    assert_eq!(
        (&row["role"], &row["may"], &row["access"], &row["source"]),
        (
            &json!("reader"),
            &json!(["read"]),
            &json!(["read", "run"]),
            &json!("app")
        )
    );

    let own = w.outsider();
    let expected = json!({
        "user": rui.to_string(),
        "role": "reader",
        "repositories": [{ "name": "app", "access": ["read", "run"], "may": ["read"], "source": "app" }],
        "next": null,
    });
    for (auth, whom) in [
        (&own, "me".to_owned()),
        (&own, rui.to_string()),
        (&admin, rui.to_string()),
    ] {
        let path = format!("/tenants/acme/members/{whom}/access");
        assert_eq!(w.get(auth, &path), (200, expected.clone()), "{whom}");
    }
    let member = w.f.member(rui);
    for path in [
        of_repo.to_owned(),
        "/tenants/acme/repos/nothing/grants".to_owned(),
        format!("/tenants/acme/members/{}/access", w.f.dana),
        "/tenants/acme/members/nobody/access".to_owned(),
    ] {
        assert_eq!(w.get(&member, &path).0, 403, "{path}");
    }
}

/// Somebody of an organization that may use no pool.
fn stranger(f: &Fixture) -> String {
    let (root, user, beta) = (f.root, UserId::new(), f.beta);
    f.store
        .writer()
        .write(move |tx| {
            authz::provisioning::insert_human(tx, user, "stranger", false, UnixMillis::now())?;
            let admin = Principal::new(root, P::ALL, None, None);
            authz::set_membership(
                tx,
                admin,
                beta,
                user,
                sentinel_core::auth::Role::TenantAdmin,
            )
        })
        .unwrap();
    f.bearer(user, P::REPOSITORY)
}

fn access_token(f: &Fixture, scopes: Scopes) -> String {
    let granted = oauth::issue_grant_trusted(
        &f.store,
        NewGrant {
            user: f.root,
            client_id: sentinel_protocol::oauth::CLI_CLIENT_ID,
            kind: GrantKind::Code,
            scopes,
            tenant: None,
            repo: None,
            audience: Audience::Api,
            name: None,
            lifetime_ms: oauth::LOGIN_GRANT_MS,
            created_by: None,
            created_session: None,
        },
        UnixMillis::now(),
    )
    .unwrap();
    sentinel_auth::oauth::format(sentinel_auth::oauth::Kind::Access, &granted.access)
}

#[test]
fn the_last_faults_of_the_controller_are_for_the_administrators_of_the_platform() {
    let w = World::new();
    let path = "/admin/service-log";
    let (status, body) = w.get(&w.f.auth, path);
    assert_eq!(status, 200, "{body}");
    let said = json!({
        "level": "warning", "event": "poll_failed", "text": "outcome=refused", "first_ms": 2, "last_ms": 3, "times": 2,
    });
    assert_eq!(
        body,
        json!({ "started_ms": 1, "most": 256, "entries": [said] })
    );
    let dana = w.f.member(w.f.dana);
    assert_eq!(w.get(&dana, path).0, 403);
}
