//! Artifact publications of the real executor against a scripted controller, over a real link.

use std::{
    net::TcpListener,
    sync::mpsc,
    time::{Duration, Instant},
};

use sentinel_actions::{Published, Scope, Sealed};
use sentinel_core::{PoolId, RepoId, RunnerLeaseId, TenantId, WorkerId};
use sentinel_link::{
    identity::Identity,
    session::{
        self, Accepted, Admission, Admitted, ArtifactOfferReply, ArtifactReply, Beat, Capacity,
        LogVerdict, Rejection, SessionHandler,
    },
    tls,
};
use sentinel_pipeline::schema::{Artifact, ArtifactWhen};
use sentinel_protocol::{
    cache::Trust,
    negotiate::{Arch, Capabilities, Hello, ProtocolVersion, SUPPORTED_MAX, negotiate},
};

use super::{bookkeeping_tests::executor, *};
use crate::artifacts::Outcome;

/// Well above what a publication needs here and well below the reply window, which is what a lost answer costs.
const PROMPT: Duration = Duration::from_secs(10);
/// Long enough that the publishing thread is parked on its next answer when this one arrives.
const LATER: Duration = Duration::from_millis(300);

struct AnyAdmission;
impl Admission for AnyAdmission {
    fn admit(
        &self,
        _: &sentinel_auth::secret::Digest,
        worker: WorkerId,
        _: &str,
        hello: &Hello,
        _: Option<&sentinel_auth::secret::Secret>,
        _: Capacity,
    ) -> std::result::Result<Admitted, Rejection> {
        Ok(Admitted {
            worker,
            pool: PoolId::new(),
            negotiated: negotiate(hello).map_err(Rejection::from)?,
        })
    }
}

type Answer<T> = Box<dyn Fn() -> T + Send + Sync>;

/// Stores whatever it is sent, except where a test scripts another answer.
struct Controller {
    begin: Answer<ArtifactReply>,
    offer: Answer<ArtifactOfferReply>,
    file: Answer<Option<ArtifactCode>>,
    data: Answer<Option<ArtifactCode>>,
    runner_begin: Answer<ArtifactReply>,
    /// The runner artifact open here: its declared length and what arrived of it.
    runner_body: Mutex<(u64, u64)>,
    absent: Mutex<Vec<String>>,
}

impl Controller {
    fn storing() -> Controller {
        Controller {
            begin: Box::new(|| ArtifactReply::Grant(1)),
            offer: Box::new(|| ArtifactOfferReply::Held(Vec::new())),
            file: Box::new(|| None),
            data: Box::new(|| None),
            runner_begin: Box::new(|| ArtifactReply::Grant(1)),
            runner_body: Mutex::default(),
            absent: Mutex::default(),
        }
    }
}

impl SessionHandler for Controller {
    fn ping(&self, _: WorkerId, _: &[AttemptId]) -> sentinel_link::Result<Beat> {
        Ok(Beat {
            lease_until: UnixMillis(UnixMillis::now().0 + 30_000),
            stop: Vec::new(),
            cancel: Vec::new(),
        })
    }
    fn acknowledged(&self, _: WorkerId, _: AttemptId, _: Fence) {}
    fn declined(&self, _: WorkerId, _: AttemptId, _: Fence) {}
    fn reported(&self, _: WorkerId, _: AttemptId, _: Fence, _: Event, _: Option<Vec<u8>>) {}
    fn spec(&self, _: WorkerId, _: AttemptId) -> Option<(JobContext, Vec<u8>)> {
        None
    }
    fn log(&self, _: WorkerId, _: AttemptId, _: sentinel_protocol::logs::Frame) -> LogVerdict {
        LogVerdict::Refused
    }
    fn abandoned(&self, _: WorkerId, _: AttemptId, _: Fence) {}
    fn artifact_begin(&self, _: WorkerId, _: AttemptId, _: &str) -> ArtifactReply {
        (self.begin)()
    }
    fn artifact_offer(
        &self,
        _: WorkerId,
        _: AttemptId,
        _: u64,
        _: &str,
        _: &[Offered],
        _: bool,
    ) -> ArtifactOfferReply {
        (self.offer)()
    }
    fn artifact_file(
        &self,
        _: WorkerId,
        _: AttemptId,
        _: u64,
        _: &str,
        _: u64,
        _: u32,
    ) -> Option<ArtifactCode> {
        (self.file)()
    }
    fn artifact_data(
        &self,
        _: WorkerId,
        _: AttemptId,
        _: u64,
        _: u32,
        _: &[u8],
    ) -> Option<ArtifactCode> {
        (self.data)()
    }
    fn artifact_end(&self, _: WorkerId, _: AttemptId, _: u64, _: &str) -> ArtifactCode {
        ArtifactCode::Stored
    }
    fn artifact_absent(
        &self,
        _: WorkerId,
        _: AttemptId,
        _: Option<u64>,
        name: &str,
        _: u8,
    ) -> ArtifactCode {
        self.absent.lock().unwrap().push(name.to_owned());
        ArtifactCode::CaptureFailed
    }
    fn runner_artifact_begin(
        &self,
        _: WorkerId,
        _: RunnerLeaseId,
        _: &str,
        bytes: u64,
        _: [u8; 32],
    ) -> ArtifactReply {
        *self.runner_body.lock().unwrap() = (bytes, 0);
        (self.runner_begin)()
    }
    fn runner_artifact_data(
        &self,
        _: WorkerId,
        _: RunnerLeaseId,
        _: u32,
        bytes: &[u8],
    ) -> Option<ArtifactCode> {
        self.runner_body.lock().unwrap().1 += bytes.len() as u64;
        None
    }
    fn runner_artifact_end(&self, _: WorkerId, _: RunnerLeaseId, _: &str) -> ArtifactCode {
        let (declared, received) = *self.runner_body.lock().unwrap();
        if declared == received {
            ArtifactCode::Stored
        } else {
            ArtifactCode::Invalid
        }
    }
}

struct Bed {
    dir: tempfile::TempDir,
    executor: Executor,
    controller: Arc<Controller>,
    session: thread::JoinHandle<()>,
}

fn attach(controller: Controller) -> Bed {
    let dir = tempfile::tempdir().unwrap();
    let (executor, _) = executor(dir.path());
    let controller = Arc::new(controller);
    let identity = Identity::generate("controller").unwrap();
    let pin = identity.fingerprint();
    let server = tls::server_config(identity).unwrap();
    let listener: TcpListener = session::listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();
    let serving = Arc::clone(&controller);
    thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let Accepted::Control(mut control) =
            session::accept(socket, server, &AnyAdmission).unwrap()
        else {
            panic!("control hello first");
        };
        let _ = control.serve(&*serving);
    });
    let mut link = session::connect(
        addr,
        tls::client_config(Identity::generate("worker").unwrap(), pin).unwrap(),
        WorkerId::new(),
        "worker",
        Hello {
            protocol_min: ProtocolVersion(7),
            protocol_max: SUPPORTED_MAX,
            capabilities: Capabilities::REQUIRED,
            arch: Arch::X86_64,
            software: "test".into(),
        },
        None,
        Capacity {
            cpu_millis: 1_000,
            memory_bytes: 1 << 30,
        },
    )
    .unwrap();
    link.send_profile(&sentinel_protocol::negotiate::Profile::default())
        .unwrap();
    let attached = executor.clone();
    let session = thread::spawn(move || {
        let _ = link.run(&attached, || false);
    });
    let deadline = Instant::now() + PROMPT;
    while executor.state().reporter.is_none() {
        assert!(Instant::now() < deadline, "no session");
        thread::sleep(Duration::from_millis(5));
    }
    Bed {
        dir,
        executor,
        controller,
        session,
    }
}

impl Bed {
    /// Publishes one two-file artifact of `attempt` and fails when that takes a reply window.
    fn publish(&self, attempt: AttemptId, name: &str) -> Outcome {
        let files = self.dir.path().join("files");
        fs::create_dir_all(&files).unwrap();
        fs::write(files.join("a.txt"), "alpha").unwrap();
        fs::write(files.join("b.txt"), "beta").unwrap();
        let started = Instant::now();
        let outcome = artifacts::capture(
            &files,
            &Artifact {
                name: name.to_owned(),
                paths: vec!["*.txt".into()],
                when: ArtifactWhen::Always,
                retain_secs: 3_600,
                required: true,
                class: None,
            },
            &*self.executor,
            attempt,
        );
        assert!(started.elapsed() < PROMPT, "waited out a reply window");
        outcome
    }

    fn publish_runner(&self, lease: [u8; 16], name: &str, path: &Path) -> Published {
        let body = b"runner artifact body";
        let started = Instant::now();
        let published = self.executor.publish_runner(
            lease,
            &Sealed {
                scope: &Scope::new(
                    TenantId::new(),
                    RepoId::new(),
                    Trust::Protected,
                    Arch::X86_64,
                ),
                name,
                path,
                len: body.len() as u64,
                digest: *blake3::hash(body).as_bytes(),
            },
        );
        assert!(started.elapsed() < PROMPT, "waited out a reply window");
        published
    }

    fn blob(&self) -> PathBuf {
        let path = self.dir.path().join("blob");
        fs::write(&path, b"runner artifact body").unwrap();
        path
    }
}

fn lease() -> [u8; 16] {
    *RunnerLeaseId::new().as_bytes()
}

#[test]
fn a_held_answer_that_comes_after_the_grant_publishes_the_missing_bodies() {
    let bed = attach(Controller {
        offer: Box::new(|| {
            thread::sleep(LATER);
            ArtifactOfferReply::Held(vec![0])
        }),
        ..Controller::storing()
    });
    let attempt = AttemptId::new();
    assert_eq!(bed.publish(attempt, "dist"), Outcome::Published);
    // Nothing of the first publication is left to answer the second.
    assert_eq!(bed.publish(attempt, "docs"), Outcome::Published);
    assert!(bed.executor.state().artifact_waits.is_empty());
}

#[test]
fn a_quota_refusal_reaches_the_outcome_from_every_phase() {
    const QUOTA: ArtifactCode = ArtifactCode::QuotaExceeded;
    let phases = [
        (
            "begin",
            Controller {
                begin: Box::new(|| ArtifactReply::Verdict(QUOTA)),
                ..Controller::storing()
            },
        ),
        (
            "offer",
            Controller {
                offer: Box::new(|| {
                    thread::sleep(LATER);
                    ArtifactOfferReply::Verdict(QUOTA)
                }),
                ..Controller::storing()
            },
        ),
    ];
    for (phase, controller) in phases {
        let bed = attach(controller);
        assert_eq!(
            bed.publish(AttemptId::new(), "dist"),
            Outcome::QuotaExceeded,
            "refused at the {phase}"
        );
    }
}

#[test]
fn an_answer_about_another_artifact_is_not_taken_for_this_one() {
    let bed = attach(Controller {
        begin: Box::new(|| {
            thread::sleep(LATER);
            ArtifactReply::Grant(1)
        }),
        ..Controller::storing()
    });
    let attempt = AttemptId::new();
    thread::scope(|scope| {
        let publishing = scope.spawn(|| bed.publish(attempt, "docs"));
        while !bed.executor.state().artifact_waits.contains_key(&attempt) {
            thread::sleep(Duration::from_millis(1));
        }
        bed.executor
            .artifact_verdict(attempt, "dist", ArtifactCode::Store);
        assert_eq!(publishing.join().unwrap(), Outcome::Published);
    });
}

#[test]
fn a_runner_artifact_is_published_and_the_lease_may_publish_the_next() {
    let bed = attach(Controller::storing());
    let (lease, blob) = (lease(), bed.blob());
    assert_eq!(bed.publish_runner(lease, "one", &blob), Published::Stored);
    assert_eq!(bed.publish_runner(lease, "two", &blob), Published::Stored);
    assert!(bed.executor.state().runner_waits.is_empty());
}

#[test]
fn a_runner_body_that_cannot_be_read_is_refused_and_costs_neither_the_lease_nor_the_session() {
    let bed = attach(Controller::storing());
    let lease = lease();
    let missing = bed.dir.path().join("missing");
    assert_eq!(
        bed.publish_runner(lease, "one", &missing),
        Published::Refused("invalid")
    );
    assert_eq!(
        bed.publish_runner(lease, "two", &bed.blob()),
        Published::Stored
    );
    assert!(!bed.session.is_finished(), "the session ended");
}

#[test]
fn a_second_runner_artifact_is_refused_while_the_first_is_open_and_keeps_the_session() {
    let (release, held) = mpsc::channel::<()>();
    let held = Mutex::new(held);
    let bed = attach(Controller {
        runner_begin: Box::new(move || {
            let _ = held.lock().unwrap().recv_timeout(PROMPT);
            ArtifactReply::Grant(1)
        }),
        ..Controller::storing()
    });
    let (lease, blob) = (lease(), bed.blob());
    thread::scope(|scope| {
        let first = scope.spawn(|| bed.publish_runner(lease, "one", &blob));
        while !bed.executor.state().runner_waits.contains_key(&lease) {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            bed.publish_runner(lease, "two", &blob),
            Published::Refused("store")
        );
        release.send(()).unwrap();
        assert_eq!(first.join().unwrap(), Published::Stored);
    });
    assert!(!bed.session.is_finished(), "the session ended");
}

#[test]
fn a_lost_session_fails_a_waiting_runner_upload_at_once() {
    let (_release, held) = mpsc::channel::<()>();
    let held = Mutex::new(held);
    let bed = attach(Controller {
        runner_begin: Box::new(move || {
            let _ = held.lock().unwrap().recv_timeout(REPLY_TIMEOUT);
            ArtifactReply::Grant(1)
        }),
        ..Controller::storing()
    });
    let (lease, blob) = (lease(), bed.blob());
    thread::scope(|scope| {
        let waiting = scope.spawn(|| bed.publish_runner(lease, "one", &blob));
        while !bed.executor.state().runner_waits.contains_key(&lease) {
            thread::sleep(Duration::from_millis(1));
        }
        LinkExecutor::detached(&bed.executor);
        assert_eq!(waiting.join().unwrap(), Published::Refused("store"));
    });
    assert!(bed.executor.state().runner_waits.is_empty());
}

#[test]
fn an_artifact_the_controller_never_answered_is_closed_there_before_the_next_begins() {
    let bed = attach(Controller::storing());
    let attempt = AttemptId::new();
    bed.executor
        .state()
        .artifact_waits
        .insert(attempt, Watch::new("dist"));
    bed.executor.give_up(attempt, "dist");
    // The frames are answered in order, so the publication after it proves the first was closed.
    assert_eq!(bed.publish(attempt, "docs"), Outcome::Published);
    assert_eq!(*bed.controller.absent.lock().unwrap(), ["dist"]);
}

/// A hand-off that crosses the wire while the worker is not ready is refused whatever capacity the session stated.
#[test]
fn a_worker_that_is_not_ready_refuses_attempts_and_runners() {
    let bed = attach(Controller::storing());
    let image = format!("example.test/runner@sha256:{}", "0".repeat(64));
    bed.executor.set_runner_policy(crate::runner::Policy {
        image: crate::runner::Image::parse(&image),
        guard: crate::microvm::net::Guard { link: Vec::new() },
        actions: Some("192.0.2.1".parse().unwrap()),
        sandbox: crate::runner::Sandbox::Container,
    });
    let taken = || {
        let offer = Offer {
            attempt: AttemptId::new(),
            tenant: TenantId::new(),
            run: sentinel_core::RunId::new(),
            job: sentinel_core::JobId::new(),
            fence: Fence(1),
            lease_until: UnixMillis(UnixMillis::now().0 + 30_000),
            cpu_millis: 1_000,
            memory_bytes: 1 << 30,
            image_digest: String::new(),
            image_platform: String::new(),
            job_index: 0,
        };
        let runner = session::RunnerLeaseWire {
            lease: lease(),
            class: "sentinel-1cpu".into(),
            lease_until_ms: UnixMillis::now().0 + 30_000,
            cpu_millis: 1_000,
            memory_bytes: 1 << 30,
        };
        (
            bed.executor.offered(&offer),
            bed.executor.runner_offered(&runner),
        )
    };
    bed.executor.ready.store(false, Ordering::Release);
    assert_eq!(taken(), (false, false));
    bed.executor.ready.store(true, Ordering::Release);
    assert_eq!(taken(), (true, true));
}
