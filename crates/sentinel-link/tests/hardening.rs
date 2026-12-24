use std::{
    io::{Read, Write},
    net::TcpStream,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_auth::secret::Secret;
use sentinel_core::{
    AttemptId, Event, Fence, JobId, PoolId, RepoId, RunId, TenantId, UnixMillis, UserId, WorkerId,
    auth::{Namespace, Permissions as P, Principal},
};
use sentinel_link::{
    Error,
    controller::Controller,
    identity::Identity,
    session::{
        self, Accepted, Admission, Admitted, Beat, Capacity, Executor, HandoffError, HandoffPlan,
        HandoffSink, JobContext, LogVerdict, Offer, Rejection, Reporter, SessionHandler,
    },
    tls, worker,
};
use sentinel_protocol::handoff::{Entry, Refusal};
use sentinel_protocol::logs::{Frame, Stream};
use sentinel_protocol::negotiate::{
    Arch, Capabilities, Hello, Negotiated, Profile, ProtocolVersion, negotiate,
};
use sentinel_store::{
    Durability, Store,
    auth::{self, Authority, NamespaceKind, provisioning},
    dispatch,
    logs::LogStore,
    tenancy::{self, PoolKind},
    workers,
};

fn hello(max: u16) -> Hello {
    Hello {
        protocol_min: ProtocolVersion(1),
        protocol_max: ProtocolVersion(max),
        capabilities: Capabilities::REQUIRED,
        arch: Arch::X86_64,
        software: "hardening".into(),
    }
}

fn capacity() -> Capacity {
    Capacity {
        cpu_millis: 4_000,
        memory_bytes: 8 << 30,
    }
}

fn eventually(what: &str, within: Duration, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + within;
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Default)]
struct Scripted {
    verdicts: Mutex<Vec<LogVerdict>>,
    logs: AtomicU64,
    syncs: AtomicU64,
    sync_fails: AtomicBool,
    sync_ms: AtomicU64,
    spec: Mutex<Option<JobContext>>,
    /// What every handoff asked for is made of.
    handoff: Mutex<Option<HandoffSource>>,
}

type HandoffSource = (Entry, Arc<dyn Fn() -> Box<dyn Read + Send> + Send + Sync>);

impl SessionHandler for Scripted {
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
        let context = self.spec.lock().unwrap().clone()?;
        Some((context, b"spec".to_vec()))
    }
    fn handoff_need(
        &self,
        _: WorkerId,
        _: AttemptId,
        _: &str,
        _: &str,
    ) -> Result<HandoffPlan, Refusal> {
        let (entry, open) = self.handoff.lock().unwrap().clone().unwrap();
        Ok(HandoffPlan {
            bytes: entry.len,
            entries: vec![entry],
            open: Box::new(move |_| Ok(open())),
        })
    }
    fn log(&self, _: WorkerId, _: AttemptId, frame: Frame) -> LogVerdict {
        self.logs.fetch_add(1, Ordering::SeqCst);
        let mut script = self.verdicts.lock().unwrap();
        if script.is_empty() {
            LogVerdict::Acked(frame.seq)
        } else {
            script.remove(0)
        }
    }
    fn log_sync(&self, _: WorkerId, _: AttemptId) -> bool {
        self.syncs.fetch_add(1, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(self.sync_ms.load(Ordering::SeqCst)));
        !self.sync_fails.load(Ordering::SeqCst)
    }
    fn abandoned(&self, _: WorkerId, _: AttemptId, _: Fence) {}
}

struct ScriptedAdmission {
    answers: Mutex<Vec<Result<Option<Negotiated>, Rejection>>>,
    asked: AtomicUsize,
    stated: Mutex<Vec<Capacity>>,
}

impl Admission for ScriptedAdmission {
    fn admit(
        &self,
        _: &sentinel_auth::secret::Digest,
        worker: WorkerId,
        _: &str,
        hello: &Hello,
        _: Option<&Secret>,
        capacity: Capacity,
    ) -> Result<Admitted, Rejection> {
        self.stated.lock().unwrap().push(capacity);
        self.asked.fetch_add(1, Ordering::SeqCst);
        let next = {
            let mut answers = self.answers.lock().unwrap();
            if answers.is_empty() {
                Ok(None)
            } else {
                answers.remove(0)
            }
        };
        let negotiated = match next? {
            Some(forced) => forced,
            None => negotiate(hello).map_err(Rejection::from)?,
        };
        Ok(Admitted {
            worker,
            pool: PoolId::new(),
            negotiated,
        })
    }
}

#[derive(Default)]
struct Quiet {
    specs: Mutex<Vec<JobContext>>,
    reporter: Mutex<Option<Reporter>>,
    refused: AtomicU64,
    acked: AtomicU64,
}

impl Executor for Quiet {
    fn offered(&self, _: &Offer) -> bool {
        false
    }
    fn stop(&self, _: AttemptId) {}
    fn cancel(&self, _: AttemptId) {}
    fn held(&self) -> Vec<AttemptId> {
        Vec::new()
    }
    fn renewed(&self, _: UnixMillis) {}
    fn attached(&self, reporter: Reporter) {
        *self.reporter.lock().unwrap() = Some(reporter);
    }
    fn detached(&self) {
        self.reporter.lock().unwrap().take();
    }
    fn spec(&self, _: AttemptId, context: JobContext, _: Vec<u8>) {
        self.specs.lock().unwrap().push(context);
    }
    fn no_spec(&self, _: AttemptId) {}
    fn log_acked(&self, _: AttemptId, through: u64) {
        self.acked.fetch_max(through, Ordering::SeqCst);
    }
    fn log_refused(&self, _: AttemptId) {
        self.refused.fetch_add(1, Ordering::SeqCst);
    }
}

fn stand_in(
    admission: Arc<ScriptedAdmission>,
    handler: Arc<Scripted>,
    alive: Arc<AtomicBool>,
) -> (
    std::net::SocketAddr,
    sentinel_auth::secret::Digest,
    Arc<AtomicUsize>,
) {
    let identity = Identity::generate("stand-in").unwrap();
    let fingerprint = identity.fingerprint();
    let server = tls::server_config(identity).unwrap();
    let listener = session::listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();
    let bulk_ended = Arc::new(AtomicUsize::new(0));
    let ended = Arc::clone(&bulk_ended);
    thread::spawn(move || {
        for socket in listener.incoming() {
            let Ok(socket) = socket else { continue };
            let (server, admission, handler, alive, ended) = (
                Arc::clone(&server),
                Arc::clone(&admission),
                Arc::clone(&handler),
                Arc::clone(&alive),
                Arc::clone(&ended),
            );
            thread::spawn(move || match session::accept(socket, server, &*admission) {
                Ok(Accepted::Control(mut control)) => {
                    let _ = control.serve(&*handler);
                    control.sender().close();
                }
                Ok(Accepted::Bulk(mut bulk)) => {
                    let _ = bulk.serve(
                        &*handler,
                        sentinel_protocol::negotiate::SUPPORTED_MAX.0,
                        &|| alive.load(Ordering::SeqCst),
                    );
                    ended.fetch_add(1, Ordering::SeqCst);
                }
                Err(_) => {}
            });
        }
    });
    (addr, fingerprint, bulk_ended)
}

fn config(
    controller: std::net::SocketAddr,
    server: sentinel_auth::secret::Digest,
    name: &str,
) -> worker::Config {
    worker::Config {
        controller,
        server,
        also_pinned: Vec::new(),
        worker: WorkerId::new(),
        name: name.into(),
        hello: hello(6),
        capacity: capacity(),
        profile: Profile::default(),
        transport: session::TransportStats::default(),
        remote_cache: false,
    }
}

struct StopOnDrop<'a>(&'a AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Runs `body` beside a live session of the current protocol; it gets the session's reporter, its executor and
/// the sender of its bulk connection.
fn with_session(handler: Arc<Scripted>, body: impl FnOnce(&Reporter, &Quiet, &session::Sender)) {
    let (addr, fingerprint, _) = stand_in(
        Arc::new(ScriptedAdmission {
            answers: Mutex::new(Vec::new()),
            asked: AtomicUsize::new(0),
            stated: Mutex::default(),
        }),
        handler,
        Arc::new(AtomicBool::new(true)),
    );
    let mut link = session::connect(
        addr,
        tls::client_config(Identity::generate("w").unwrap(), fingerprint).unwrap(),
        WorkerId::new(),
        "w",
        hello(sentinel_protocol::negotiate::SUPPORTED_MAX.0),
        None,
        capacity(),
    )
    .unwrap();
    let mut bulk = link.bulk_dialer().unwrap().open().unwrap();
    let carrier = bulk.sender();
    let executor = Quiet::default();
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        let _stop = StopOnDrop(&stop);
        scope.spawn(|| link.run(&executor, || stop.load(Ordering::SeqCst)));
        scope.spawn(|| bulk.run(&executor, || stop.load(Ordering::SeqCst)));
        eventually("the session's reporter", Duration::from_secs(5), || {
            executor.reporter.lock().unwrap().is_some()
        });
        let reporter = executor.reporter.lock().unwrap().clone().unwrap();
        body(&reporter, &executor, &carrier);
    });
}

/// Counts what it is given, and fails at the first body when told to.
#[derive(Default)]
struct Sunk {
    entries: Arc<AtomicUsize>,
    bytes: u64,
    refuse: bool,
    /// How long the first body takes to write.
    pause: Duration,
}

impl HandoffSink for Sunk {
    fn begin(&mut self, _: u32, _: u64) -> bool {
        true
    }
    fn entry(&mut self, _: &Entry) -> bool {
        self.entries.fetch_add(1, Ordering::SeqCst);
        true
    }
    fn body(&mut self, _: u32, bytes: &[u8]) -> bool {
        if self.bytes == 0 {
            thread::sleep(self.pause);
        }
        self.bytes += bytes.len() as u64;
        !self.refuse
    }
    fn end(&mut self) -> bool {
        true
    }
}

fn entry_of(len: u64) -> Entry {
    Entry {
        path: "app".into(),
        digest: [0; 32],
        len,
        mode: 0o644,
    }
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

/// Reads as zeros, counting what was read.
struct Counted(Arc<AtomicU64>);

impl Read for Counted {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.fetch_add(buf.len() as u64, Ordering::SeqCst);
        buf.fill(0);
        Ok(buf.len())
    }
}

#[test]
fn a_handoff_its_worker_gave_up_stops_at_the_controller() {
    let read = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&read);
    let handler = Arc::new(Scripted {
        handoff: Mutex::new(Some((
            entry_of(256 << 20),
            Arc::new(move || Box::new(Counted(Arc::clone(&counted)))),
        ))),
        ..Scripted::default()
    });
    with_session(handler, |reporter, _, _| {
        let attempt = AttemptId::new();
        let mut sink = Sunk {
            refuse: true,
            ..Sunk::default()
        };
        assert_eq!(
            reporter.fetch_handoff(attempt, "build", "dist", soon(), &mut sink),
            Err(HandoffError::Sink)
        );
        // What was granted before is still read; then nothing is.
        thread::sleep(Duration::from_millis(500));
        let read_so_far = read.load(Ordering::SeqCst);
        thread::sleep(Duration::from_millis(500));
        assert_eq!(read.load(Ordering::SeqCst), read_so_far);
    });
}

/// The controller reads faster than the workspace is written: the stream waits for the disk and is not cut off.
#[test]
fn a_handoff_waits_for_a_slow_workspace() {
    const BYTES: u64 = 32 << 20;
    let handler = Arc::new(Scripted {
        handoff: Mutex::new(Some((
            entry_of(BYTES),
            Arc::new(|| Box::new(Counted(Arc::default()))),
        ))),
        ..Scripted::default()
    });
    with_session(handler, |reporter, _, _| {
        let mut sink = Sunk {
            pause: Duration::from_millis(500),
            ..Sunk::default()
        };
        assert_eq!(
            reporter.fetch_handoff(AttemptId::new(), "build", "dist", soon(), &mut sink),
            Ok(())
        );
        assert_eq!(sink.bytes, BYTES);
    });
}

#[test]
fn a_handoff_ends_with_the_connection_it_was_asked_for_on() {
    struct Stalled;
    impl Read for Stalled {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            thread::sleep(Duration::from_secs(30));
            Ok(0)
        }
    }
    let handler = Arc::new(Scripted {
        handoff: Mutex::new(Some((entry_of(4), Arc::new(|| Box::new(Stalled))))),
        ..Scripted::default()
    });
    with_session(handler, |reporter, _, carrier| {
        let mut sink = Sunk::default();
        let begun = Arc::clone(&sink.entries);
        thread::scope(|scope| {
            let fetch = scope.spawn(|| {
                reporter.fetch_handoff(AttemptId::new(), "build", "dist", soon(), &mut sink)
            });
            eventually("the stream", Duration::from_secs(5), || {
                begun.load(Ordering::SeqCst) == 1
            });
            let lost = Instant::now();
            carrier.close();
            assert_eq!(fetch.join().unwrap(), Err(HandoffError::Aborted));
            assert!(
                lost.elapsed() < Duration::from_secs(5),
                "{:?}",
                lost.elapsed()
            );
        });
    });
}

#[test]
fn many_handoffs_share_a_bounded_number_of_streams_and_all_arrive() {
    const JOBS: usize = 40;
    struct Slow(Arc<AtomicUsize>);
    impl Read for Slow {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            thread::sleep(Duration::from_millis(20));
            buf.fill(1);
            Ok(buf.len())
        }
    }
    impl Drop for Slow {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let (open, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (gauge, peak) = (Arc::clone(&open), Arc::clone(&most));
    let handler = Arc::new(Scripted {
        handoff: Mutex::new(Some((
            entry_of(100_000),
            Arc::new(move || {
                let now = gauge.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                Box::new(Slow(Arc::clone(&gauge)))
            }),
        ))),
        ..Scripted::default()
    });
    with_session(handler, |reporter, _, _| {
        thread::scope(|scope| {
            for _ in 0..JOBS {
                scope.spawn(|| {
                    let mut sink = Sunk::default();
                    assert_eq!(
                        reporter.fetch_handoff(
                            AttemptId::new(),
                            "build",
                            "dist",
                            soon(),
                            &mut sink
                        ),
                        Ok(())
                    );
                    assert_eq!(sink.bytes, 100_000);
                });
            }
        });
    });
    let most = most.load(Ordering::SeqCst);
    assert!(most <= 8, "{most} streams at once");
}

/// The most a job may depend on: 32 jobs, each with every output it may declare, each as long as it may be.
#[test]
fn a_context_reaches_the_worker_whatever_its_dependencies_declared() {
    use sentinel_protocol::summary::{MAX_OUTPUT_RECORD_BYTES, MAX_OUTPUT_RECORDS};
    let mut outputs = Vec::new();
    for job in 0..32 {
        for name in 0..MAX_OUTPUT_RECORDS {
            let (job, name) = (format!("job-{job}"), format!("name-{name}"));
            let value = "v".repeat(MAX_OUTPUT_RECORD_BYTES - job.len() - name.len());
            outputs.push((job, name, value));
        }
    }
    let context = JobContext {
        source: None,
        source_valid_until: None,
        checkouts: Vec::new(),
        run: RunId::new(),
        repo: RepoId::new(),
        repo_name: "app".into(),
        job: JobId::new(),
        job_name: "fan-in".into(),
        sha: "0".repeat(40),
        event: session::EventContext {
            name: "push".into(),
            ref_name: "refs/heads/main".into(),
            base_ref: None,
            pr_number: None,
            key: "main".into(),
        },
        cancelled: false,
        needs: Vec::new(),
        tenant: Some(TenantId::new()),
        trust: sentinel_protocol::cache::Trust::Protected,
        outputs,
        reuse_fresh: true,
    };
    let handler = Arc::new(Scripted {
        spec: Mutex::new(Some(context.clone())),
        ..Scripted::default()
    });
    with_session(handler, |reporter, executor, _| {
        reporter.need_spec(AttemptId::new()).unwrap();
        eventually("the spec", Duration::from_secs(5), || {
            !executor.specs.lock().unwrap().is_empty()
        });
        assert_eq!(*executor.specs.lock().unwrap(), [context]);
    });
}

#[test]
fn a_refusal_that_can_pass_is_retried_and_the_worker_connects() {
    let admission = Arc::new(ScriptedAdmission {
        answers: Mutex::new(vec![
            Err(Rejection::Unavailable),
            Err(Rejection::UnsupportedVersion {
                supported_min: 1,
                supported_max: 5,
                upgrade_worker: false,
            }),
            Err(Rejection::MissingCapabilities(1)),
        ]),
        asked: AtomicUsize::new(0),
        stated: Mutex::default(),
    });
    let (addr, fingerprint, _) = stand_in(
        Arc::clone(&admission),
        Arc::new(Scripted::default()),
        Arc::new(AtomicBool::new(true)),
    );
    let handle = Arc::new(worker::Handle::new());
    let events = Arc::new(Mutex::new(Vec::<String>::new()));
    let (grip, log) = (Arc::clone(&handle), Arc::clone(&events));
    let running = thread::spawn(move || {
        worker::run(
            config(addr, fingerprint, "retrying"),
            Identity::generate("worker").unwrap(),
            None,
            &Quiet::default(),
            &grip,
            &|event| log.lock().unwrap().push(format!("{event:?}")),
        )
    });
    eventually(
        "a session after three refusals",
        Duration::from_secs(20),
        || {
            events
                .lock()
                .unwrap()
                .iter()
                .any(|e| e.starts_with("Connected"))
        },
    );
    assert_eq!(admission.asked.load(Ordering::SeqCst), 4);
    let seen = events.lock().unwrap().clone();
    assert_eq!(
        seen.iter().filter(|e| e.contains("Rejected")).count(),
        3,
        "{seen:?}"
    );
    assert_eq!(seen.iter().filter(|e| e.starts_with("Backoff")).count(), 3);
    handle.stop();
    assert!(running.join().unwrap().is_ok());
}

#[test]
fn a_refusal_the_operator_has_to_resolve_is_returned_at_once() {
    for refusal in [
        Rejection::NotEnrolled,
        Rejection::Enrollment,
        Rejection::Identity,
        Rejection::Revoked,
    ] {
        let expected = format!("{refusal:?}");
        let (addr, fingerprint, _) = stand_in(
            Arc::new(ScriptedAdmission {
                answers: Mutex::new(vec![Err(refusal)]),
                asked: AtomicUsize::new(0),
                stated: Mutex::default(),
            }),
            Arc::new(Scripted::default()),
            Arc::new(AtomicBool::new(true)),
        );
        let outcome = worker::run(
            config(addr, fingerprint, "final"),
            Identity::generate("worker").unwrap(),
            None,
            &Quiet::default(),
            &worker::Handle::new(),
            &|_| {},
        );
        assert!(
            matches!(&outcome, Err(Error::Rejected(why)) if format!("{why:?}") == expected),
            "{expected}: {outcome:?}"
        );
    }
}

/// A worker that cannot run anything yet: `offered` is only the second line, because a controller that is told the
/// full capacity keeps placing jobs here for the worker to give back.
#[derive(Default)]
struct Preparing {
    ready: AtomicBool,
    quiet: Quiet,
}

impl Executor for Preparing {
    fn ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }
    fn offered(&self, offer: &Offer) -> bool {
        self.quiet.offered(offer)
    }
    fn stop(&self, _: AttemptId) {}
    fn cancel(&self, _: AttemptId) {}
    fn held(&self) -> Vec<AttemptId> {
        Vec::new()
    }
    fn renewed(&self, _: UnixMillis) {}
    fn attached(&self, _: Reporter) {}
    fn detached(&self) {}
    fn spec(&self, _: AttemptId, _: JobContext, _: Vec<u8>) {}
    fn no_spec(&self, _: AttemptId) {}
    fn log_acked(&self, _: AttemptId, _: u64) {}
    fn log_refused(&self, _: AttemptId) {}
}

#[test]
fn a_worker_states_no_capacity_until_it_can_run_and_then_all_of_it() {
    let admission = Arc::new(ScriptedAdmission {
        answers: Mutex::default(),
        asked: AtomicUsize::new(0),
        stated: Mutex::default(),
    });
    let (addr, fingerprint, _) = stand_in(
        Arc::clone(&admission),
        Arc::new(Scripted::default()),
        Arc::new(AtomicBool::new(true)),
    );
    let handle = Arc::new(worker::Handle::new());
    let executor = Arc::new(Preparing::default());
    let (grip, runner) = (Arc::clone(&handle), Arc::clone(&executor));
    let running = thread::spawn(move || {
        worker::run(
            config(addr, fingerprint, "preparing"),
            Identity::generate("worker").unwrap(),
            None,
            &*runner,
            &grip,
            &|_| {},
        )
    });
    eventually("the first session", Duration::from_secs(20), || {
        !admission.stated.lock().unwrap().is_empty()
    });
    assert_eq!(
        *admission.stated.lock().unwrap(),
        [Capacity::default()],
        "a worker that cannot run stated capacity"
    );
    executor.ready.store(true, Ordering::SeqCst);
    eventually(
        "a session with the capacity",
        Duration::from_secs(20),
        || *admission.stated.lock().unwrap() == [Capacity::default(), capacity()],
    );
    handle.stop();
    assert!(running.join().unwrap().is_ok());
}

#[test]
fn a_welcome_outside_the_hellos_range_is_refused() {
    let forced = Negotiated {
        protocol: ProtocolVersion(7),
        capabilities: Capabilities::REQUIRED,
        arch: Arch::X86_64,
    };
    let (addr, fingerprint, _) = stand_in(
        Arc::new(ScriptedAdmission {
            answers: Mutex::new(vec![Ok(Some(forced))]),
            asked: AtomicUsize::new(0),
            stated: Mutex::default(),
        }),
        Arc::new(Scripted::default()),
        Arc::new(AtomicBool::new(true)),
    );
    let refused = session::connect(
        addr,
        tls::client_config(Identity::generate("w").unwrap(), fingerprint).unwrap(),
        WorkerId::new(),
        "w",
        hello(6),
        None,
        capacity(),
    )
    .unwrap_err();
    assert!(matches!(refused, Error::Protocol(_)), "{refused}");
}

#[test]
fn a_transient_log_fault_closes_the_connection_instead_of_refusing() {
    let handler = Arc::new(Scripted {
        verdicts: Mutex::new(vec![LogVerdict::Retry]),
        ..Scripted::default()
    });
    let (addr, fingerprint, _) = stand_in(
        Arc::new(ScriptedAdmission {
            answers: Mutex::new(Vec::new()),
            asked: AtomicUsize::new(0),
            stated: Mutex::default(),
        }),
        Arc::clone(&handler),
        Arc::new(AtomicBool::new(true)),
    );
    let client = tls::client_config(Identity::generate("w").unwrap(), fingerprint).unwrap();
    let mut link = session::connect(
        addr,
        Arc::clone(&client),
        WorkerId::new(),
        "w",
        hello(6),
        None,
        capacity(),
    )
    .unwrap();
    let executor = Quiet::default();
    let attempt = AttemptId::new();
    let outcome = thread::scope(|scope| {
        let running = scope.spawn(|| link.run(&executor, || false));
        eventually("the session's reporter", Duration::from_secs(5), || {
            executor.reporter.lock().unwrap().is_some()
        });
        let reporter = executor.reporter.lock().unwrap().clone().unwrap();
        reporter
            .log(
                attempt,
                &Frame {
                    seq: 1,
                    step: 0,
                    stream: Stream::Stdout,
                    bytes: b"hello\n".to_vec(),
                },
            )
            .unwrap();
        running.join().unwrap()
    });
    assert!(outcome.is_err(), "the connection must close");
    assert_eq!(executor.refused.load(Ordering::SeqCst), 0);
    assert_eq!(handler.logs.load(Ordering::SeqCst), 1);
}

#[test]
fn an_idle_bulk_connection_lives_as_long_as_its_session() {
    let alive = Arc::new(AtomicBool::new(true));
    let (addr, fingerprint, bulk_ended) = stand_in(
        Arc::new(ScriptedAdmission {
            answers: Mutex::new(Vec::new()),
            asked: AtomicUsize::new(0),
            stated: Mutex::default(),
        }),
        Arc::new(Scripted::default()),
        Arc::clone(&alive),
    );
    let client = tls::client_config(Identity::generate("w").unwrap(), fingerprint).unwrap();
    let link = session::connect(
        addr,
        client,
        WorkerId::new(),
        "w",
        hello(7),
        None,
        capacity(),
    )
    .unwrap();
    let bulk = link.bulk_dialer().unwrap().open().unwrap();
    thread::sleep(session::HEARTBEAT_DEADLINE + Duration::from_secs(2));
    assert_eq!(bulk_ended.load(Ordering::SeqCst), 0);
    alive.store(false, Ordering::SeqCst);
    eventually(
        "the bulk connection to end",
        session::HEARTBEAT_DEADLINE * 2 + Duration::from_secs(2),
        || bulk_ended.load(Ordering::SeqCst) == 1,
    );
    drop((link, bulk));
}

struct Deployment {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    pool: PoolId,
    controller: Controller,
}

fn deployment() -> Deployment {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let (root, tenant, repo, pool) = (UserId::new(), TenantId::new(), RepoId::new(), PoolId::new());
    store
        .writer()
        .write(move |tx| {
            provisioning::insert_human(tx, root, "Root", true, UnixMillis(1))?;
            auth::create_namespace(
                tx,
                Principal::new(root, P::ALL, None, None),
                tenant,
                Namespace::parse("acme").unwrap(),
                NamespaceKind::Organization,
                UnixMillis(1),
            )?;
            sentinel_store::jobs::insert_repo(tx, tenant, repo, "app", UnixMillis(1))?;
            tenancy::create_pool(
                tx,
                Authority::HostLocal,
                pool,
                "builders",
                PoolKind::Dedicated(tenant),
                UnixMillis(1),
            )
        })
        .unwrap();
    let logs = Arc::new(LogStore::open(dir.path().join("logs")).unwrap());
    let objects =
        Arc::new(sentinel_store::objects::Objects::open(dir.path().join("objects")).unwrap());
    let controller = Controller::start(
        Arc::clone(&store),
        logs,
        objects,
        Identity::generate("controller").unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    Deployment {
        _dir: dir,
        store,
        pool,
        controller,
    }
}

impl Deployment {
    fn enrollment(&self) -> Secret {
        let pool = self.pool;
        self.store
            .writer()
            .write(move |tx| {
                workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, UnixMillis::now())
            })
            .unwrap()
            .secret
    }

    fn connect(
        &self,
        identity: Identity,
        worker: WorkerId,
        enrollment: Option<&Secret>,
        max: u16,
    ) -> Result<session::Link, Error> {
        session::connect(
            self.controller.local_addr(),
            tls::client_config(identity, self.controller.fingerprint()).unwrap(),
            worker,
            "w",
            hello(max),
            enrollment,
            capacity(),
        )
    }
}

#[test]
fn a_reconnecting_worker_is_renegotiated_and_recorded() {
    let d = deployment();
    let (worker, identity) = (WorkerId::new(), Identity::generate("w").unwrap());
    let (cert, key) = (d._dir.path().join("w.crt"), d._dir.path().join("w.key"));
    identity.save(&cert, &key).unwrap();
    let load = || Identity::load(&cert, &key).unwrap();
    let secret = d.enrollment();
    let stored = |d: &Deployment| {
        d.store
            .read(|c| workers::authenticate(c, &load().fingerprint()))
            .unwrap()
            .negotiated
            .protocol
    };
    let link = d.connect(load(), worker, Some(&secret), 6).unwrap();
    assert_eq!(link.negotiated.protocol, ProtocolVersion(6));
    drop(link);

    let mut link = d.connect(load(), worker, None, 7).unwrap();
    assert_eq!(link.negotiated.protocol, ProtocolVersion(7));
    assert_eq!(stored(&d), ProtocolVersion(7));
    link.send_profile(&Profile {
        disk_bytes: 64 << 30,
        ..Profile::default()
    })
    .unwrap();
    let executor = Quiet::default();
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        let running = scope.spawn(|| link.run(&executor, || stop.load(Ordering::SeqCst)));
        eventually("the profile's disk", Duration::from_secs(10), || {
            d.store
                .read(|c| dispatch::free_capacity(c, worker))
                .is_ok_and(|free| free.disk_bytes == 64 << 30)
        });
        stop.store(true, Ordering::SeqCst);
        let _ = running.join();
    });

    let link = d.connect(load(), worker, None, 5).unwrap();
    assert_eq!(link.negotiated.protocol, ProtocolVersion(5));
    assert_eq!(stored(&d), ProtocolVersion(5));
}

#[test]
fn stalled_handshakes_are_cut_at_their_deadline_and_cannot_lock_workers_out() {
    let d = deployment();
    d.controller
        .set_admission_limits(2, Duration::from_millis(500));
    let secret = d.enrollment();
    let addr = d.controller.local_addr();
    let idle = TcpStream::connect(addr).unwrap();
    let mut drip = TcpStream::connect(addr).unwrap();
    let dripping = thread::spawn(move || {
        let started = Instant::now();
        while drip.write_all(&[0x16]).is_ok() && started.elapsed() < Duration::from_secs(10) {
            thread::sleep(Duration::from_millis(150));
        }
        started.elapsed()
    });
    thread::sleep(Duration::from_millis(100));
    assert!(
        d.connect(
            Identity::generate("w").unwrap(),
            WorkerId::new(),
            Some(&secret),
            6
        )
        .is_err()
    );
    assert!(d.controller.stats().shed.load(Ordering::SeqCst) >= 1);
    let cut = dripping.join().unwrap();
    assert!(cut < Duration::from_secs(3), "drip survived {cut:?}");
    drop(idle);
    eventually("a worker admitted", Duration::from_secs(5), || {
        d.connect(
            Identity::generate("w").unwrap(),
            WorkerId::new(),
            Some(&secret),
            6,
        )
        .is_ok()
    });
}

#[test]
fn enrollment_guessing_is_rate_limited_and_never_touches_enrolled_workers() {
    let d = deployment();
    let (worker, identity) = (WorkerId::new(), Identity::generate("w").unwrap());
    let (cert, key) = (d._dir.path().join("w.crt"), d._dir.path().join("w.key"));
    identity.save(&cert, &key).unwrap();
    let load = || Identity::load(&cert, &key).unwrap();
    let secret = d.enrollment();
    drop(d.connect(load(), worker, Some(&secret), 6).unwrap());

    let mut wrong = 0;
    let mut deferred = 0;
    for _ in 0..12 {
        let guess = Secret::generate();
        match d
            .connect(
                Identity::generate("guesser").unwrap(),
                WorkerId::new(),
                Some(&guess),
                6,
            )
            .unwrap_err()
        {
            Error::Rejected(Rejection::Enrollment) => wrong += 1,
            Error::Rejected(Rejection::Unavailable) => deferred += 1,
            other => panic!("unexpected {other}"),
        }
    }
    assert!(
        (1..=5).contains(&wrong),
        "{wrong} guesses reached the writer"
    );
    assert_eq!(wrong + deferred, 12);
    assert!(
        d.controller
            .stats()
            .enrollment_limited
            .load(Ordering::SeqCst)
            >= 7
    );
    assert!(d.connect(load(), worker, None, 6).is_ok());
}

#[test]
fn one_peer_burning_the_guess_budget_cannot_keep_a_real_enrollment_out() {
    let d = deployment();
    let secret = d.enrollment();
    // Every peer here is loopback, as every peer behind a Tailcat helper is: they all share one budget.
    let mut limited = 0;
    for _ in 0..40 {
        match d
            .connect(
                Identity::generate("guesser").unwrap(),
                WorkerId::new(),
                Some(&Secret::generate()),
                6,
            )
            .unwrap_err()
        {
            Error::Rejected(Rejection::Unavailable) => limited += 1,
            Error::Rejected(Rejection::Enrollment) => {}
            other => panic!("unexpected {other}"),
        }
    }
    assert!(limited >= 30, "{limited} guesses were deferred");
    let enrolled = WorkerId::new();
    let link = d
        .connect(
            Identity::generate("real").unwrap(),
            enrolled,
            Some(&secret),
            6,
        )
        .expect("a valid secret is not held behind the guessing budget");
    drop(link);

    // The refusals that reached the writer left a bounded number of audit rows.
    let (recorded, suppressed) = d.store.read(workers::refusal_counts).unwrap();
    assert!(
        (1..=workers::REFUSAL_ROWS_PER_PEER).contains(&recorded),
        "{recorded} audit rows"
    );
    assert_eq!(suppressed, 0);
}

#[test]
fn a_stranger_through_a_busy_tunnel_is_shed_at_the_hello_but_a_known_worker_is_not() {
    let d = deployment();
    let (worker, identity) = (WorkerId::new(), Identity::generate("w").unwrap());
    let (cert, key) = (d._dir.path().join("w.crt"), d._dir.path().join("w.key"));
    identity.save(&cert, &key).unwrap();
    let load = || Identity::load(&cert, &key).unwrap();
    let secret = d.enrollment();
    drop(d.connect(load(), worker, Some(&secret), 6).unwrap());
    let fresh = d.enrollment();

    // Eight slots: six are the unreserved part. Six idle handshakes fill it, and the loopback address
    // alone would still let the seventh in.
    d.controller
        .set_admission_limits(8, Duration::from_secs(20));
    let idle: Vec<TcpStream> = (0..6)
        .map(|_| TcpStream::connect(d.controller.local_addr()).unwrap())
        .collect();
    thread::sleep(Duration::from_millis(300));
    let shed = d.controller.stats().shed.load(Ordering::SeqCst);

    match d
        .connect(
            Identity::generate("stranger").unwrap(),
            WorkerId::new(),
            Some(&fresh),
            6,
        )
        .unwrap_err()
    {
        Error::Rejected(Rejection::Unavailable) => {}
        other => panic!("unexpected {other}"),
    }
    assert!(d.controller.stats().shed.load(Ordering::SeqCst) > shed);
    assert!(
        d.connect(load(), worker, None, 6).is_ok(),
        "an authenticated worker still gets the reserve"
    );

    drop(idle);
    eventually(
        "the stranger enrolls once the pool drains",
        Duration::from_secs(10),
        || {
            d.connect(
                Identity::generate("stranger").unwrap(),
                WorkerId::new(),
                Some(&fresh),
                6,
            )
            .is_ok()
        },
    );
}

#[test]
fn deferred_log_frames_are_acknowledged_only_after_a_sync() {
    let handler = Arc::new(Scripted {
        verdicts: Mutex::new((1..=8).map(LogVerdict::Stored).collect()),
        ..Scripted::default()
    });
    let (addr, fingerprint, _) = stand_in(
        Arc::new(ScriptedAdmission {
            answers: Mutex::new(Vec::new()),
            asked: AtomicUsize::new(0),
            stated: Mutex::default(),
        }),
        Arc::clone(&handler),
        Arc::new(AtomicBool::new(true)),
    );
    let client = tls::client_config(Identity::generate("w").unwrap(), fingerprint).unwrap();
    let mut link = session::connect(
        addr,
        client,
        WorkerId::new(),
        "w",
        hello(6),
        None,
        capacity(),
    )
    .unwrap();
    let executor = Quiet::default();
    let attempt = AttemptId::new();
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        let running = scope.spawn(|| link.run(&executor, || stop.load(Ordering::SeqCst)));
        eventually("the session's reporter", Duration::from_secs(5), || {
            executor.reporter.lock().unwrap().is_some()
        });
        let reporter = executor.reporter.lock().unwrap().clone().unwrap();
        for seq in 1..=8 {
            reporter
                .log(
                    attempt,
                    &Frame {
                        seq,
                        step: 0,
                        stream: Stream::Stdout,
                        bytes: b"line
"
                        .to_vec(),
                    },
                )
                .unwrap();
        }
        eventually(
            "the last frame's acknowledgement",
            Duration::from_secs(5),
            || executor.acked.load(Ordering::SeqCst) == 8,
        );
        stop.store(true, Ordering::SeqCst);
        let _ = running.join().unwrap();
    });
    let syncs = handler.syncs.load(Ordering::SeqCst);
    assert!((1..=8).contains(&syncs), "{syncs} syncs for 8 frames");
}

/// Output that arrives while one sync runs shares the next one, whatever the frame size: a frame of 32 KiB spans
/// two socket reads, so a batch cut at the read boundary would sync every frame on its own.
#[test]
fn full_size_log_frames_share_their_syncs() {
    const FRAMES: u64 = 128;
    let handler = Arc::new(Scripted {
        verdicts: Mutex::new((1..=FRAMES).map(LogVerdict::Stored).collect()),
        sync_ms: AtomicU64::new(20),
        ..Scripted::default()
    });
    let (addr, fingerprint, _) = stand_in(
        Arc::new(ScriptedAdmission {
            answers: Mutex::new(Vec::new()),
            asked: AtomicUsize::new(0),
            stated: Mutex::default(),
        }),
        Arc::clone(&handler),
        Arc::new(AtomicBool::new(true)),
    );
    let client = tls::client_config(Identity::generate("w").unwrap(), fingerprint).unwrap();
    let mut link = session::connect(
        addr,
        client,
        WorkerId::new(),
        "w",
        hello(6),
        None,
        capacity(),
    )
    .unwrap();
    let executor = Quiet::default();
    let attempt = AttemptId::new();
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        let running = scope.spawn(|| link.run(&executor, || stop.load(Ordering::SeqCst)));
        eventually("the session's reporter", Duration::from_secs(5), || {
            executor.reporter.lock().unwrap().is_some()
        });
        let reporter = executor.reporter.lock().unwrap().clone().unwrap();
        let mut frame = Frame {
            seq: 0,
            step: 0,
            stream: Stream::Stdout,
            bytes: vec![b'x'; sentinel_protocol::limits::MAX_LOG_FRAME_BYTES],
        };
        for seq in 1..=FRAMES {
            frame.seq = seq;
            reporter.log(attempt, &frame).unwrap();
        }
        eventually("the last acknowledgement", Duration::from_secs(20), || {
            executor.acked.load(Ordering::SeqCst) == FRAMES
        });
        stop.store(true, Ordering::SeqCst);
        let _ = running.join().unwrap();
    });
    let syncs = handler.syncs.load(Ordering::SeqCst);
    println!("{syncs} syncs for {FRAMES} frames");
    assert!(syncs <= FRAMES / 4, "{syncs} syncs for {FRAMES} frames");
}

/// A failed sync closes the connection: acknowledging frames that were never durable loses logs.
#[test]
fn a_failed_log_sync_closes_the_connection_without_an_acknowledgement() {
    let handler = Arc::new(Scripted {
        verdicts: Mutex::new(vec![LogVerdict::Stored(1)]),
        sync_fails: AtomicBool::new(true),
        ..Scripted::default()
    });
    let (addr, fingerprint, _) = stand_in(
        Arc::new(ScriptedAdmission {
            answers: Mutex::new(Vec::new()),
            asked: AtomicUsize::new(0),
            stated: Mutex::default(),
        }),
        Arc::clone(&handler),
        Arc::new(AtomicBool::new(true)),
    );
    let client = tls::client_config(Identity::generate("w").unwrap(), fingerprint).unwrap();
    let mut link = session::connect(
        addr,
        client,
        WorkerId::new(),
        "w",
        hello(6),
        None,
        capacity(),
    )
    .unwrap();
    let executor = Quiet::default();
    let attempt = AttemptId::new();
    let outcome = thread::scope(|scope| {
        let running = scope.spawn(|| link.run(&executor, || false));
        eventually("the session's reporter", Duration::from_secs(5), || {
            executor.reporter.lock().unwrap().is_some()
        });
        let reporter = executor.reporter.lock().unwrap().clone().unwrap();
        reporter
            .log(
                attempt,
                &Frame {
                    seq: 1,
                    step: 0,
                    stream: Stream::Stdout,
                    bytes: b"hello
"
                    .to_vec(),
                },
            )
            .unwrap();
        running.join().unwrap()
    });
    assert!(outcome.is_err(), "the connection must close");
    assert_eq!(executor.acked.load(Ordering::SeqCst), 0);
    assert_eq!(executor.refused.load(Ordering::SeqCst), 0);
}
