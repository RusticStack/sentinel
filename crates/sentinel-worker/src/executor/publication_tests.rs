//! Artifact publications and runner leases of the real executor against a scripted controller, over a real link.

use std::{
    fs,
    net::TcpListener,
    time::{Duration, Instant},
};

use sentinel_core::{PoolId, RunnerLeaseId, TenantId, WorkerId};
use sentinel_link::{
    identity::Identity,
    session::{
        self, Accepted, Admission, Admitted, ArtifactOfferReply, ArtifactReply, Beat, Capacity,
        LogVerdict, Rejection, SessionHandler,
    },
    tls,
};
use sentinel_pipeline::schema::{Artifact, ArtifactWhen};
use sentinel_protocol::negotiate::{
    Arch, Capabilities, Hello, ProtocolVersion, SUPPORTED_MAX, negotiate,
};

use super::{
    bookkeeping_tests::{executor, live},
    *,
};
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
        hello: &Hello,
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
    absent: Mutex<Vec<String>>,
    /// The runner leases reported over.
    ended: Mutex<Vec<RunnerLeaseId>>,
}

impl Controller {
    fn storing() -> Controller {
        Controller {
            begin: Box::new(|| ArtifactReply::Grant(1)),
            offer: Box::new(|| ArtifactOfferReply::Held(Vec::new())),
            file: Box::new(|| None),
            data: Box::new(|| None),
            absent: Mutex::default(),
            ended: Mutex::default(),
        }
    }
}

impl SessionHandler for Controller {
    fn ping(&self, _: WorkerId, _: &[AttemptId]) -> sentinel_link::Result<Beat> {
        Ok(Beat {
            lease_until: UnixMillis(UnixMillis::now().0 + 30_000),
            stop: Vec::new(),
            unnamed: Vec::new(),
        })
    }
    fn acknowledged(&self, _: WorkerId, _: AttemptId, _: Fence) {}
    fn declined(&self, _: WorkerId, _: AttemptId, _: Fence) {}
    fn reported(&self, _: WorkerId, _: AttemptId, _: Fence, _: Event, _: Option<Vec<u8>>) {}
    fn spec_requested(&self, _: WorkerId, _: AttemptId, _: sentinel_link::session::Sender) {}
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
    fn runner_ended(&self, _: WorkerId, lease: RunnerLeaseId) {
        self.ended.lock().unwrap().push(lease);
    }
}

struct Bed {
    dir: tempfile::TempDir,
    executor: Executor,
    controller: Arc<Controller>,
    /// The controller's end of the link.
    socket: std::net::TcpStream,
}

fn attach(controller: Controller) -> Bed {
    let dir = tempfile::tempdir().unwrap();
    let (executor, _) = executor(dir.path());
    let controller = Arc::new(controller);
    let identity = Identity::generate("controller").unwrap();
    let pin = identity.fingerprint();
    let server = tls::server(identity, sentinel_link::testing::everyone()).unwrap();
    let listener: TcpListener = session::listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();
    let serving = Arc::clone(&controller);
    let (accepted, sockets) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        accepted.send(socket.try_clone().unwrap()).unwrap();
        let Accepted::Control(mut control) =
            session::accept(socket, &server, &AnyAdmission).unwrap()
        else {
            panic!("control hello first");
        };
        let _ = control.serve(&*serving);
    });
    let mut link = session::connect(
        &addr.into(),
        &Default::default(),
        &tls::client(Identity::generate("worker").unwrap(), pin).unwrap(),
        WorkerId::new(),
        Hello {
            protocol_min: ProtocolVersion(1),
            protocol_max: SUPPORTED_MAX,
            capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
            arch: Arch::X86_64,
            software: "test".into(),
        },
        Capacity {
            cpu_millis: 1_000,
            memory_bytes: 1 << 30,
        },
    )
    .unwrap();
    link.send_profile(&sentinel_protocol::negotiate::Profile::default())
        .unwrap();
    let attached = executor.clone();
    thread::spawn(move || {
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
        socket: sockets.recv().unwrap(),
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

    fn serve_runners(&self) {
        let image = format!("example.test/runner@sha256:{}", "0".repeat(64));
        self.executor.set_runner_policy(crate::runner::Policy {
            image: crate::runner::Image::parse(&image),
            sandbox: crate::runner::Sandbox::Container,
        });
        self.executor.ready.store(true, Ordering::Release);
    }

    /// Waits until the controller heard that nothing of the lease is left.
    fn reported_over(&self, lease: RunnerLeaseId) {
        let deadline = Instant::now() + 6 * PROMPT;
        while !self.controller.ended.lock().unwrap().contains(&lease) {
            assert!(
                Instant::now() < deadline,
                "the lease was never reported over"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
}

fn runner_offer(lease: RunnerLeaseId) -> session::RunnerLeaseWire {
    session::RunnerLeaseWire {
        lease: *lease.as_bytes(),
        class: "sentinel-1vcpu-ubuntu-2404".into(),
        lifetime_secs: 60,
        cpu_millis: 1_000,
        memory_bytes: 1 << 30,
    }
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

/// The controller restarted, or the link broke for less than the lease: the attempt is still this worker's.
#[test]
fn a_publication_whose_session_ends_goes_on_in_the_next_while_its_attempt_counts() {
    let bed = attach(Controller {
        begin: Box::new(|| {
            thread::sleep(LATER);
            ArtifactReply::Grant(1)
        }),
        ..Controller::storing()
    });
    let reporter = bed.executor.state().reporter.clone().unwrap();
    let interrupt = |attempt| {
        while !bed.executor.state().artifact_waits.contains_key(&attempt) {
            thread::sleep(Duration::from_millis(1));
        }
        LinkExecutor::detached(&bed.executor);
        // The answer to the first beginning comes while nobody waits for it.
        thread::sleep(2 * LATER);
    };

    let attempt = AttemptId::new();
    let _held = live(&bed.executor, attempt);
    thread::scope(|scope| {
        let publishing = scope.spawn(|| bed.publish(attempt, "dist"));
        interrupt(attempt);
        assert!(!publishing.is_finished(), "it gave up with the session");
        LinkExecutor::attached(&bed.executor, reporter.clone());
        assert_eq!(publishing.join().unwrap(), Outcome::Published);
    });
    // One that begins while there is no session waits for it too.
    LinkExecutor::detached(&bed.executor);
    thread::scope(|scope| {
        let publishing = scope.spawn(|| bed.publish(attempt, "docs"));
        thread::sleep(LATER);
        LinkExecutor::attached(&bed.executor, reporter.clone());
        assert_eq!(publishing.join().unwrap(), Outcome::Published);
    });

    // An attempt that is over waits for nothing.
    let attempt = AttemptId::new();
    let canceled = live(&bed.executor, attempt);
    thread::scope(|scope| {
        let publishing = scope.spawn(|| bed.publish(attempt, "dist"));
        interrupt(attempt);
        canceled.store(true, Ordering::Release);
        assert_eq!(publishing.join().unwrap(), Outcome::Failed);
    });
}

/// The connections of a session end one after another, so a publication can lose its own while the session still looks alive.
#[test]
fn a_publication_outlasts_a_session_that_is_dead_and_not_yet_known_to_be() {
    let gone = attach(Controller::storing());
    let dead = gone.executor.state().reporter.clone().unwrap();
    gone.socket.shutdown(std::net::Shutdown::Both).unwrap();
    let deadline = Instant::now() + PROMPT;
    while gone.executor.state().reporter.is_some() {
        assert!(Instant::now() < deadline, "the session outlived its link");
        thread::sleep(Duration::from_millis(5));
    }

    let bed = attach(Controller::storing());
    let alive = bed.executor.state().reporter.clone().unwrap();
    let attempt = AttemptId::new();
    let _held = live(&bed.executor, attempt);
    LinkExecutor::attached(&bed.executor, dead);
    thread::scope(|scope| {
        let publishing = scope.spawn(|| bed.publish(attempt, "dist"));
        thread::sleep(LATER);
        LinkExecutor::detached(&bed.executor);
        LinkExecutor::attached(&bed.executor, alive);
        assert_eq!(publishing.join().unwrap(), Outcome::Published);
    });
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

/// A hand-off that crosses the wire while the worker is not ready is refused whatever capacity the session stated, and so
/// is one while the session's capacity includes what a job that does not end still holds.
#[test]
fn a_worker_refuses_attempts_and_runners_that_it_may_have_no_room_for() {
    let bed = attach(Controller::storing());
    bed.serve_runners();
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
        let runner = runner_offer(RunnerLeaseId::new());
        (
            bed.executor.offered(&offer),
            bed.executor.runner_offered(&runner),
        )
    };
    bed.executor.ready.store(false, Ordering::Release);
    assert_eq!(taken(), (false, false));
    bed.executor.ready.store(true, Ordering::Release);
    assert_eq!(taken(), (true, true));

    let stuck = AttemptId::new();
    live(&bed.executor, stuck);
    let _ = bed.executor.state().live.get_mut(&stuck).unwrap().end();
    assert_eq!(taken(), (false, false));
    bed.executor.withhold();
    assert_eq!(taken(), (true, true));
}

/// Until the next session says so, the controller does not know of an activation.
#[test]
fn a_worker_refuses_a_job_that_does_not_fit_beside_an_activation() {
    use crate::room::{Bound, Ends, ROOM};
    let bed = attach(Controller::storing());
    bed.executor.ready.store(true, Ordering::Release);
    let offer = Offer {
        attempt: AttemptId::new(),
        tenant: TenantId::new(),
        run: sentinel_core::RunId::new(),
        job: sentinel_core::JobId::new(),
        fence: Fence(1),
        lease_until: UnixMillis(UnixMillis::now().0 + 30_000),
        cpu_millis: 1_000,
        memory_bytes: 1 << 50,
        image_digest: String::new(),
        image_platform: String::new(),
        job_index: 0,
    };
    let bound = Bound::here();
    let activation = ROOM.spare(1, Ends::ByItself, &bound, None).unwrap();
    assert!(!bed.executor.offered(&offer));
    drop(activation);
    assert!(bed.executor.offered(&offer));
    let short = || ROOM.short(1, &bound, None);
    assert!(short().is_some(), "what it may take is promised");
    bed.executor.stop(offer.attempt);
    assert!(short().is_none(), "and free again");
}

#[test]
fn offers_are_declined_while_the_runner_image_cannot_be_started() {
    let bed = attach(Controller::storing());
    bed.serve_runners();
    // No store holds the image.
    bed.executor.prepare_runner_image();
    thread::sleep(PROMPT / 5);
    assert!(
        !bed.executor
            .runner_offered(&runner_offer(RunnerLeaseId::new()))
    );
}

#[test]
fn a_runner_that_cannot_start_ends_its_lease_at_once() {
    let bed = attach(Controller::storing());
    bed.serve_runners();
    let lease = RunnerLeaseId::new();
    assert!(bed.executor.runner_offered(&runner_offer(lease)));
    // No store holds the image, and a runner image is never pulled.
    bed.executor
        .runner_config(*lease.as_bytes(), b"configuration".to_vec());
    bed.reported_over(lease);
    assert_eq!(bed.executor.runner_held(), Some(Vec::new()));
}

#[test]
fn a_lease_that_never_got_its_configuration_is_over_as_soon_as_it_is_stopped() {
    let bed = attach(Controller::storing());
    bed.serve_runners();
    let [stopped, kept] = [(); 2].map(|()| RunnerLeaseId::new());
    for lease in [stopped, kept] {
        assert!(bed.executor.runner_offered(&runner_offer(lease)));
    }
    bed.executor.runner_stopped(*stopped.as_bytes());
    bed.reported_over(stopped);
    assert_eq!(
        bed.executor.runner_held(),
        Some(vec![*kept.as_bytes()]),
        "a lost link or another lease's end drops nothing"
    );
    LinkExecutor::detached(&bed.executor);
    assert_eq!(bed.executor.runner_held(), Some(vec![*kept.as_bytes()]));
}

#[test]
fn a_running_sandbox_keeps_its_lease_until_it_is_gone() {
    let bed = attach(Controller::storing());
    bed.serve_runners();
    let lease = RunnerLeaseId::new();
    assert!(bed.executor.runner_offered(&runner_offer(lease)));
    let cancel = Arc::new(AtomicBool::new(false));
    bed.executor
        .state()
        .runners
        .get_mut(lease.as_bytes())
        .unwrap()
        .running = Some(Arc::clone(&cancel));
    bed.executor.runner_stopped(*lease.as_bytes());
    assert!(
        cancel.load(Ordering::Acquire),
        "the sandbox was not stopped"
    );
    assert_eq!(bed.executor.runner_held(), Some(vec![*lease.as_bytes()]));
    assert!(bed.controller.ended.lock().unwrap().is_empty());
}
