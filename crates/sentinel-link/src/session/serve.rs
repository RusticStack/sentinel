//! The controller's end: it admits a connection, answers what the worker sends, and pushes what it has for it.

use std::{
    collections::HashMap,
    mem::DropGuard,
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_auth::secret::Digest;
use sentinel_cache::remote::{Chunk, End, Need, Pace, Refusal, Refused, Serving, Upload};
use sentinel_core::{AttemptId, Event, Fence, RunnerLeaseId, UnixMillis, WorkerId};
use sentinel_protocol::{
    limits::{
        MAX_ARTIFACT_BYTES, MAX_ARTIFACT_CHUNK_BYTES, MAX_ARTIFACT_NAME_BYTES,
        MAX_ARTIFACT_PATH_BYTES, MAX_LIST_ITEMS, MAX_LOG_FRAME_BYTES,
    },
    logs::{Frame, MAX_GAPS, Stream},
    negotiate::{
        Hello, MAX_CANCEL_PUSH, MAX_PREFETCH_IMAGES, MAX_PREFETCH_REFERENCE_BYTES, Negotiated,
        Profile,
    },
    summary::MAX_SUMMARY_BYTES,
};

use super::{
    HEARTBEAT_DEADLINE, HEARTBEAT_INTERVAL,
    copies::Copies,
    handoff::{Flow, HandoffPlan, Handoffs},
    inbox::{Arrival, Entry, Inbox, Taken},
    messages::{
        ArtifactCode, Capacity, ClientMessage, JobContext, MAX_CACHE_CHUNK_BYTES, Offer, Offered,
        Rejection, SPEC_CHUNK_BYTES, ServerMessage, TransportStats,
    },
    remote::FETCH_WINDOW,
    transport::{Receiver, Sender, configure, handshake, is_busy, linger, split},
};
use crate::{Error, Result, identity::fingerprint_of, tls};

pub(super) const MAX_CACHE_TRANSFERS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogVerdict {
    Acked(u64),
    /// Not yet durable: the session calls log_sync before acknowledging, so one fsync covers a burst of frames.
    Stored(u64),
    /// For what no resend can repair: the worker stops sending this log. A fault that may pass is `Retry`, which
    /// closes the connection and has the worker send again from its last acknowledgement.
    Refused,
    Retry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactReply {
    /// Accepted. The number names this publication: the connection hands it back with every later frame, so a frame
    /// of a publication that is over never reaches the attempt's next one.
    Grant(u64),
    Verdict(ArtifactCode),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactOfferReply {
    /// Accepted: the offered entries of the whole offer whose bytes this tenant already holds, by index.
    Held(Vec<u32>),
    Verdict(ArtifactCode),
}

/// Sends a job's context, its outputs in as many frames as they need: a job that depends on many others can be owed
/// more of them than one frame holds.
pub fn send_context(sender: &Sender, context: &mut JobContext, attempt: AttemptId) -> Result<()> {
    sender.send(&ServerMessage::Context(Box::new(context.to_wire(attempt))))?;
    if let Some(usual) = context.usual {
        sender.send(&ServerMessage::ContextUsual {
            attempt: *attempt.as_bytes(),
            ms: u64::try_from(usual.as_millis()).unwrap_or(u64::MAX),
        })?;
    }
    let mut outputs = std::mem::take(&mut context.outputs).into_iter().peekable();
    while outputs.peek().is_some() {
        let mut batch = Vec::new();
        let mut bytes = 0;
        while let Some(output) = outputs.next_if(|(job, name, value)| {
            bytes += job.len() + name.len() + value.len() + OUTPUT_FRAMING_BYTES;
            batch.is_empty() || bytes <= SPEC_CHUNK_BYTES
        }) {
            batch.push(output);
        }
        sender.send(&ServerMessage::ContextOutputs {
            attempt: *attempt.as_bytes(),
            outputs: batch,
        })?;
    }
    Ok(())
}

/// What the encoding adds to one output: a length before each of its three strings.
const OUTPUT_FRAMING_BYTES: usize = 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admitted {
    pub worker: WorkerId,
    pub pool: sentinel_core::PoolId,
    pub negotiated: Negotiated,
}

pub trait Admission: Send + Sync {
    /// Judges the hello of a worker whose certificate the handshake accepted.
    fn admit(
        &self,
        fingerprint: &Digest,
        worker: WorkerId,
        hello: &Hello,
        capacity: Capacity,
    ) -> std::result::Result<Admitted, Rejection>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Beat {
    pub lease_until: UnixMillis,
    pub stop: Vec<AttemptId>,
    /// Attempts the worker is done with, by not naming them any more, and has not said so.
    pub unnamed: Vec<AttemptId>,
}

/// Where a cache a worker asked for is read from.
pub struct CacheSource {
    pub root: PathBuf,
    /// Whether the worker says how fast it takes it ([`sentinel_protocol::negotiate::FETCH_CREDIT`]).
    pub credited: bool,
}

pub trait SessionHandler: Send + Sync {
    /// The worker is ready for the attempt's context, source, secrets and spec, which the handler sends through
    /// `sender` when it has them, or `NoSpec`.
    fn spec_requested(&self, worker: WorkerId, attempt: AttemptId, sender: Sender);
    /// Renews the leases of what the worker holds. The worker's own clock runs on until this is answered, so it must
    /// not wait for a write. What else a beat brings about is for [`SessionHandler::beat`].
    fn ping(&self, worker: WorkerId, held: &[AttemptId]) -> Result<Beat>;
    /// Follows an answered ping, in the order of the other messages, and answers which of `held` are to be canceled.
    fn beat(
        &self,
        _worker: WorkerId,
        _held: &[AttemptId],
        _unnamed: Vec<AttemptId>,
    ) -> Vec<AttemptId> {
        Vec::new()
    }
    /// A message that says how far the attempt is has arrived, and waits to be handled.
    fn arrived(&self, _attempt: AttemptId) {}
    /// It has been handled, or never will be.
    fn handled(&self, _attempt: AttemptId) {}
    /// What the messages of all workers that wait take together.
    fn waiting_bytes(&self) -> Arc<AtomicUsize> {
        Arc::default()
    }
    fn acknowledged(&self, worker: WorkerId, attempt: AttemptId, fence: Fence);
    fn declined(&self, worker: WorkerId, attempt: AttemptId, fence: Fence);
    fn reported(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        fence: Fence,
        event: Event,
        summary: Option<Vec<u8>>,
    );
    fn log(&self, worker: WorkerId, attempt: AttemptId, frame: Frame) -> LogVerdict;
    /// Whether every frame up to `through` is on the disk.
    fn log_sync(&self, _worker: WorkerId, _attempt: AttemptId, _through: u64) -> bool {
        true
    }
    fn log_end(
        &self,
        _worker: WorkerId,
        _attempt: AttemptId,
        _last_seq: u64,
        _gaps: &[(u64, u64)],
    ) -> LogVerdict {
        LogVerdict::Refused
    }
    fn abandoned(&self, worker: WorkerId, attempt: AttemptId, fence: Fence);
    /// The attempt ended, and the worker still holds what it reserved.
    fn verdict(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        fence: Fence,
        event: Event,
        summary: Option<Vec<u8>>,
    ) {
        self.reported(worker, attempt, fence, event, summary);
    }
    /// The worker is done with an attempt whose verdict it sent.
    fn settled(
        &self,
        _worker: WorkerId,
        _attempt: AttemptId,
        _fence: Fence,
        _settlement: Option<Vec<u8>>,
    ) {
    }
    /// The worker's answer to a runner lease: it can host the runner, or it cannot.
    fn runner_acked(&self, _worker: WorkerId, _lease: RunnerLeaseId, _accepted: bool) {}
    /// Nothing of the lease is left on the worker.
    fn runner_ended(&self, _worker: WorkerId, _lease: RunnerLeaseId) {}
    /// Every runner lease the worker holds.
    fn runner_held(&self, _worker: WorkerId, _leases: &[RunnerLeaseId]) {}
    fn artifact_begin(&self, _worker: WorkerId, _attempt: AttemptId, _name: &str) -> ArtifactReply {
        ArtifactReply::Verdict(ArtifactCode::Stale)
    }
    /// A batch of one artifact's offer. Only the batch that says `last` is answered, with the held set of the
    /// whole offer, so a large artifact costs one round trip.
    fn artifact_offer(
        &self,
        _worker: WorkerId,
        _attempt: AttemptId,
        _grant: u64,
        _name: &str,
        _entries: &[Offered],
        _last: bool,
    ) -> ArtifactOfferReply {
        ArtifactOfferReply::Verdict(ArtifactCode::Stale)
    }
    fn artifact_file(
        &self,
        _worker: WorkerId,
        _attempt: AttemptId,
        _grant: u64,
        _path: &str,
        _len: u64,
        _mode: u32,
    ) -> Option<ArtifactCode> {
        Some(ArtifactCode::Stale)
    }
    fn artifact_data(
        &self,
        _worker: WorkerId,
        _attempt: AttemptId,
        _grant: u64,
        _seq: u32,
        _bytes: &[u8],
    ) -> Option<ArtifactCode> {
        Some(ArtifactCode::Stale)
    }
    fn artifact_end(
        &self,
        _worker: WorkerId,
        _attempt: AttemptId,
        _grant: u64,
        _name: &str,
    ) -> ArtifactCode {
        ArtifactCode::Stale
    }
    /// The publication's connection ended, or its worker moved on, before it was settled.
    fn artifact_dropped(&self, _worker: WorkerId, _attempt: AttemptId, _grant: u64) {}
    /// `grant` is the publication being given up, `None` for an artifact that was never begun.
    fn artifact_absent(
        &self,
        _worker: WorkerId,
        _attempt: AttemptId,
        _grant: Option<u64>,
        _name: &str,
        _reason: u8,
    ) -> ArtifactCode {
        ArtifactCode::Stale
    }
    fn profiled(&self, _worker: WorkerId, _profile: &Profile, _capacity: Capacity) -> Result<()> {
        Ok(())
    }
    fn transport(&self, _worker: WorkerId, _stats: &TransportStats) {}
    /// The need's tenant, repo and trust class must equal the attempt's, and the worker must hold the attempt.
    fn cache_need(&self, _worker: WorkerId, _need: &Need) -> Option<CacheSource> {
        None
    }
    fn cache_offer(&self, _worker: WorkerId, _upload: &Upload) -> Option<PathBuf> {
        None
    }
    /// The store's byte budget: an offer past `remote::max_bundle_bytes` of it is refused before it is staged.
    fn cache_budget(&self) -> u64 {
        sentinel_cache::remote::STORE_BUDGET_BYTES
    }
    /// The one pace of every copy the controller writes.
    fn cache_pace(&self) -> Arc<Pace> {
        Arc::default()
    }
    /// The artifact a job this attempt needs published, ready to stream: its shape and a way to open each entry.
    fn handoff_need(
        &self,
        _worker: WorkerId,
        _attempt: AttemptId,
        _from: &str,
        _artifact: &str,
    ) -> std::result::Result<HandoffPlan, sentinel_protocol::handoff::Refusal> {
        Err(sentinel_protocol::handoff::Refusal::NotDeclared)
    }
}

pub struct WorkerSession {
    rx: Receiver,
    tx: Sender,
    pub admitted: Admitted,
    pub fingerprint: Digest,
    capacity: Capacity,
    profiled: bool,
}

pub enum Accepted {
    Control(WorkerSession),
    Bulk(BulkSession),
}

pub const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);

pub fn accept(
    socket: TcpStream,
    server: &tls::Server,
    admission: &dyn Admission,
) -> Result<Accepted> {
    let accepted = accept_within(socket, server, admission, HANDSHAKE_DEADLINE)?;
    if let Accepted::Control(session) = &accepted {
        session.welcome()?;
    }
    Ok(accepted)
}

/// Takes one connection to its hello, all of it within `deadline`. A control session still has to be welcomed.
pub fn accept_within(
    socket: TcpStream,
    server: &tls::Server,
    admission: &dyn Admission,
    deadline: Duration,
) -> Result<Accepted> {
    let until = Instant::now() + deadline;
    configure(&socket)?;
    let mut conn = rustls::Connection::Server(server.greet(&socket, until)?);
    if let Err(error) = handshake(&mut conn, &socket, until) {
        linger(&socket, until);
        return Err(error);
    }
    let fingerprint = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(fingerprint_of)
        .ok_or(Error::Protocol("no client certificate"))?;
    let (tx, mut rx) = split(conn, socket)?;
    let first = rx.recv_until::<ClientMessage>(until)?;
    match first {
        ClientMessage::Hello {
            hello,
            worker,
            capacity,
        } => {
            let worker = WorkerId::from_bytes(worker).map_err(|_| Error::Protocol("worker id"))?;
            match admission.admit(&fingerprint, worker, &hello, capacity) {
                Ok(admitted) => Ok(Accepted::Control(WorkerSession {
                    rx,
                    tx,
                    admitted,
                    fingerprint,
                    capacity,
                    profiled: false,
                })),
                Err(rejection) => {
                    let _ = tx.send(&ServerMessage::Reject(rejection));
                    Err(Error::Rejected(rejection))
                }
            }
        }
        ClientMessage::BulkHello { worker } => {
            let worker = WorkerId::from_bytes(worker).map_err(|_| Error::Protocol("worker id"))?;
            Ok(Accepted::Bulk(BulkSession {
                rx,
                tx,
                worker,
                fingerprint,
            }))
        }
        _ => Err(Error::Protocol("expected hello")),
    }
}

pub struct BulkSession {
    rx: Receiver,
    tx: Sender,
    pub worker: WorkerId,
    pub fingerprint: Digest,
}

impl BulkSession {
    pub fn sender(&self) -> Sender {
        self.tx.clone()
    }

    pub fn serve(&mut self, handler: &dyn SessionHandler, alive: &dyn Fn() -> bool) -> Result<()> {
        let mut profiled = true;
        let source = Source::Bulk(&mut self.rx, alive);
        serve_connection(
            handler,
            self.worker,
            source,
            &mut profiled,
            Capacity::default(),
            &self.tx,
        )
    }
}

impl WorkerSession {
    pub fn sender(&self) -> Sender {
        self.tx.clone()
    }

    pub fn capacity(&self) -> Capacity {
        self.capacity
    }

    /// Tells the worker that it is in. It opens its bulk connection on this, so whoever serves that must know the
    /// session by now, and nothing else may be sent before it.
    pub fn welcome(&self) -> Result<()> {
        self.tx.send(&ServerMessage::Welcome {
            worker: *self.admitted.worker.as_bytes(),
            negotiated: self.admitted.negotiated,
            heartbeat_interval_ms: HEARTBEAT_INTERVAL.as_millis() as u32,
        })
    }

    pub fn serve(&mut self, handler: &dyn SessionHandler) -> Result<()> {
        let WorkerSession {
            rx,
            tx,
            profiled,
            capacity,
            ..
        } = self;
        let (worker, capacity) = (self.admitted.worker, *capacity);
        let tx = &*tx;
        let inbox = Inbox::new(handler.waiting_bytes());
        thread::scope(|scope| {
            let handling = thread::Builder::new()
                .name("sentinel-link-control".into())
                .spawn_scoped(scope, || {
                    // Also when a handler panics: a session that only answers beats would keep its jobs forever.
                    let _over = DropGuard::new((), |()| {
                        inbox.abandon();
                        tx.close();
                    });
                    let source = Source::Control(&inbox);
                    let served = serve_connection(handler, worker, source, profiled, capacity, tx);
                    if served.is_ok() {
                        DropGuard::dismiss(_over);
                    }
                    served
                })?;
            let received = receive(handler, worker, rx, tx, &inbox);
            // What arrived is still handled: a worker may have said how a job ended and gone.
            inbox.end();
            let handled = handling
                .join()
                .unwrap_or(Err(Error::Internal("control handler")));
            handled.and(received)
        })
    }
}

/// Reads the control connection and answers its beats. Everything else goes to `inbox`.
fn receive<'a>(
    handler: &'a dyn SessionHandler,
    worker: WorkerId,
    rx: &mut Receiver,
    tx: &Sender,
    inbox: &Inbox<'a>,
) -> Result<()> {
    loop {
        let message = rx
            .recv_timeout::<ClientMessage>(HEARTBEAT_DEADLINE)?
            .ok_or(Error::Lost)?;
        let entry = match message {
            ClientMessage::Ping { seq, held } => {
                if held.len() > MAX_LIST_ITEMS {
                    return Err(Error::Protocol("held list"));
                }
                let held = ids(&held)?;
                let beat = handler.ping(worker, &held)?;
                tx.send(&ServerMessage::Pong {
                    seq,
                    lease_until_ms: beat.lease_until.0,
                    stop: beat.stop.iter().map(|a| *a.as_bytes()).collect(),
                    cancel: Vec::new(),
                })?;
                Entry::Beat {
                    held,
                    unnamed: beat.unnamed,
                }
            }
            ClientMessage::Bye => return Ok(()),
            message => {
                let arrival = match &message {
                    ClientMessage::Ack { attempt, .. }
                    | ClientMessage::Decline { attempt, .. }
                    | ClientMessage::Report { attempt, .. }
                    | ClientMessage::Verdict { attempt, .. }
                    | ClientMessage::Settled { attempt, .. }
                    | ClientMessage::Abandon { attempt, .. } => {
                        Some(Arrival::new(handler, attempt_id(*attempt)?))
                    }
                    _ => None,
                };
                Entry::Message(message, arrival)
            }
        };
        if !inbox.push(entry, rx.taken()) {
            return Err(Error::Lost);
        }
    }
}

/// Where the messages of a connection come from.
enum Source<'s, 'a> {
    /// The connection itself, for as long as the control session is alive.
    Bulk(&'s mut Receiver, &'s dyn Fn() -> bool),
    Control(&'s Inbox<'a>),
}

impl<'a> Source<'_, 'a> {
    fn next(&mut self, wait: bool) -> Result<Taken<'a>> {
        let entry = |message| Taken::Entry(Entry::Message(message, None));
        match self {
            Source::Control(inbox) => Ok(inbox.take(wait)),
            Source::Bulk(rx, _) if !wait => Ok(rx.recv_ready()?.map_or(Taken::Empty, entry)),
            Source::Bulk(rx, alive) => loop {
                if let Some(message) = rx.recv_timeout(HEARTBEAT_DEADLINE)? {
                    return Ok(entry(message));
                }
                if !alive() {
                    return Err(Error::Lost);
                }
            },
        }
    }
}

/// Well below the worker's window (`MAX_UNACKED_LOG_FRAMES`), so a full window never waits for an acknowledgement that
/// is held back here.
const LOG_SYNC_FRAMES: usize = 64;

fn flush_log_acks(
    handler: &dyn SessionHandler,
    worker: WorkerId,
    tx: &Sender,
    unsynced: &mut Vec<(AttemptId, u64)>,
    frames: &mut usize,
) -> Result<()> {
    *frames = 0;
    for (attempt, through) in unsynced.drain(..) {
        if !handler.log_sync(worker, attempt, through) {
            return Err(Error::Internal("log store"));
        }
        tx.send(&ServerMessage::LogAck {
            attempt: *attempt.as_bytes(),
            through,
        })?;
    }
    Ok(())
}

/// One artifact this connection has begun. The grant is gone once a verdict answered it: what the worker had
/// already sent by then is dropped unanswered.
struct OpenArtifact {
    name: String,
    grant: Option<u64>,
}

/// What one connection is publishing. An artifact's frames all travel one connection, so what is still open when
/// it ends can never complete and is given up with it.
struct OpenArtifacts<'a> {
    handler: &'a dyn SessionHandler,
    worker: WorkerId,
    attempts: HashMap<AttemptId, OpenArtifact>,
}

impl OpenArtifacts<'_> {
    fn drop_attempt(&self, attempt: AttemptId, open: OpenArtifact) {
        if let Some(grant) = open.grant {
            self.handler.artifact_dropped(self.worker, attempt, grant);
        }
    }
}

impl Drop for OpenArtifacts<'_> {
    fn drop(&mut self) {
        for (attempt, open) in std::mem::take(&mut self.attempts) {
            self.drop_attempt(attempt, open);
        }
    }
}

/// A refused artifact is remembered until its worker begins another; an attempt that never does must not stay for
/// the life of the connection.
fn forget_refused(open: &mut HashMap<AttemptId, OpenArtifact>) {
    if open.len() >= MAX_LIST_ITEMS {
        open.retain(|_, artifact| artifact.grant.is_some());
    }
}

fn send_artifact_verdict(
    sender: &Sender,
    attempt: [u8; 16],
    name: String,
    code: ArtifactCode,
) -> Result<()> {
    sender.send(&ServerMessage::ArtifactVerdict {
        attempt,
        name,
        code: code.to_u8(),
    })
}

fn serve_connection(
    handler: &dyn SessionHandler,
    worker: WorkerId,
    mut source: Source<'_, '_>,
    profiled: &mut bool,
    capacity: Capacity,
    tx: &Sender,
) -> Result<()> {
    let control = matches!(source, Source::Control(_));
    let mut artifacts = OpenArtifacts {
        handler,
        worker,
        attempts: HashMap::new(),
    };
    let mut handoffs = Handoffs::new(tx.clone());
    let mut copies = Copies::new(tx.clone(), handler.cache_pace());
    let transfers = Arc::new(AtomicUsize::new(0));
    let serving: Arc<Mutex<HashMap<AttemptId, Arc<Flow>>>> = Arc::default();
    let _ended = DropGuard::new(Arc::clone(&serving), |serving| {
        for flow in serving.lock().unwrap_or_else(|p| p.into_inner()).values() {
            flow.grant(0);
        }
    });
    let mut unsynced: Vec<(AttemptId, u64)> = Vec::new();
    let mut unsynced_frames = 0usize;
    loop {
        let entry = match source.next(unsynced.is_empty())? {
            Taken::Entry(entry) => entry,
            Taken::Empty => {
                flush_log_acks(handler, worker, tx, &mut unsynced, &mut unsynced_frames)?;
                continue;
            }
            Taken::Ended => {
                return flush_log_acks(handler, worker, tx, &mut unsynced, &mut unsynced_frames);
            }
        };
        let (message, _arrival) = match entry {
            Entry::Message(message, arrival) => (message, arrival),
            Entry::Beat { held, unnamed } => {
                for chunk in handler.beat(worker, &held, unnamed).chunks(MAX_CANCEL_PUSH) {
                    cancel(tx, chunk)?;
                }
                continue;
            }
        };
        if !unsynced.is_empty() && !matches!(message, ClientMessage::Log { .. }) {
            flush_log_acks(handler, worker, tx, &mut unsynced, &mut unsynced_frames)?;
        }
        match message {
            // On the control connection the reader answers it.
            ClientMessage::Ping { .. } => {
                return Err(Error::Protocol("control message on bulk"));
            }
            ClientMessage::Ack { attempt, fence } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                handler.acknowledged(worker, attempt, Fence(fence));
            }
            ClientMessage::RunnerAck { lease, accepted } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                let lease = RunnerLeaseId::from_bytes(lease).map_err(|_| Error::Protocol("id"))?;
                handler.runner_acked(worker, lease, accepted);
            }
            ClientMessage::RunnerEnded { lease } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                let lease = RunnerLeaseId::from_bytes(lease).map_err(|_| Error::Protocol("id"))?;
                handler.runner_ended(worker, lease);
            }
            ClientMessage::RunnerHeld { leases } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                if leases.len() > MAX_LIST_ITEMS {
                    return Err(Error::Protocol("runner list"));
                }
                let leases = leases
                    .into_iter()
                    .map(|lease| {
                        RunnerLeaseId::from_bytes(lease).map_err(|_| Error::Protocol("id"))
                    })
                    .collect::<Result<Vec<_>>>()?;
                handler.runner_held(worker, &leases);
            }
            ClientMessage::Decline { attempt, fence } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                handler.declined(worker, attempt, Fence(fence));
            }
            ClientMessage::Report {
                attempt,
                fence,
                event,
                summary,
            } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                let summary = summary.filter(|s| s.len() <= MAX_SUMMARY_BYTES);
                handler.reported(worker, attempt, Fence(fence), event.to_event()?, summary);
            }
            ClientMessage::Verdict {
                attempt,
                fence,
                event,
                summary,
            } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                let event = event.to_event()?;
                if !matches!(
                    event,
                    Event::Passed | Event::AllowedFailure | Event::Failed(_)
                ) {
                    return Err(Error::Protocol("a verdict that ends nothing"));
                }
                let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                let summary = summary.filter(|s| s.len() <= MAX_SUMMARY_BYTES);
                handler.verdict(worker, attempt, Fence(fence), event, summary);
            }
            ClientMessage::Settled {
                attempt,
                fence,
                settlement,
            } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                handler.settled(worker, attempt, Fence(fence), settlement);
            }
            ClientMessage::NeedSpec { attempt } => {
                let id = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                handler.spec_requested(worker, id, tx.clone());
            }
            ClientMessage::Log {
                attempt,
                seq,
                step,
                stream,
                bytes,
            } => {
                let id = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                if bytes.len() > MAX_LOG_FRAME_BYTES {
                    return Err(Error::Protocol("log frame size"));
                }
                let stream = Stream::from_code(stream).ok_or(Error::Protocol("stream"))?;
                let frame = Frame {
                    seq,
                    step,
                    stream,
                    bytes,
                };
                match handler.log(worker, id, frame) {
                    LogVerdict::Stored(through) => {
                        match unsynced.iter_mut().find(|(a, _)| *a == id) {
                            Some((_, last)) => *last = through,
                            None => unsynced.push((id, through)),
                        }
                        unsynced_frames += 1;
                        if unsynced_frames >= LOG_SYNC_FRAMES {
                            flush_log_acks(
                                handler,
                                worker,
                                tx,
                                &mut unsynced,
                                &mut unsynced_frames,
                            )?;
                        }
                    }
                    LogVerdict::Acked(through) => {
                        flush_log_acks(handler, worker, tx, &mut unsynced, &mut unsynced_frames)?;
                        tx.send(&ServerMessage::LogAck { attempt, through })?;
                    }
                    LogVerdict::Refused => {
                        flush_log_acks(handler, worker, tx, &mut unsynced, &mut unsynced_frames)?;
                        tx.send(&ServerMessage::LogRefused { attempt })?;
                    }
                    LogVerdict::Retry => return Err(Error::Internal("log store")),
                }
            }
            ClientMessage::LogEnd {
                attempt,
                last_seq,
                gaps,
            } => {
                if gaps.len() > MAX_GAPS {
                    return Err(Error::Protocol("gap list"));
                }
                let id = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                match handler.log_end(worker, id, last_seq, &gaps) {
                    LogVerdict::Acked(_) => {
                        tx.send(&ServerMessage::LogEndAck { attempt })?;
                    }
                    LogVerdict::Refused => {
                        tx.send(&ServerMessage::LogRefused { attempt })?;
                    }
                    LogVerdict::Retry | LogVerdict::Stored(_) => {
                        return Err(Error::Internal("log store"));
                    }
                }
            }
            ClientMessage::Abandon { attempt, fence } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                handler.abandoned(worker, attempt, Fence(fence));
            }
            ClientMessage::ArtifactBegin { attempt, name } => {
                if name.is_empty() || name.len() > MAX_ARTIFACT_NAME_BYTES {
                    return Err(Error::Protocol("artifact name"));
                }
                let id = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                if let Some(open) = artifacts.attempts.remove(&id) {
                    artifacts.drop_attempt(id, open);
                }
                match handler.artifact_begin(worker, id, &name) {
                    ArtifactReply::Grant(grant) => {
                        forget_refused(&mut artifacts.attempts);
                        artifacts.attempts.insert(
                            id,
                            OpenArtifact {
                                name: name.clone(),
                                grant: Some(grant),
                            },
                        );
                        tx.send(&ServerMessage::ArtifactGrant { attempt, name })?;
                    }
                    ArtifactReply::Verdict(code) => {
                        send_artifact_verdict(tx, attempt, name, code)?;
                    }
                }
            }
            ClientMessage::ArtifactFile {
                attempt,
                path,
                len,
                mode,
            } => {
                if path.is_empty()
                    || path.len() > MAX_ARTIFACT_PATH_BYTES
                    || len > MAX_ARTIFACT_BYTES
                {
                    return Err(Error::Protocol("artifact file"));
                }
                let id = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                if let Some(open) = artifacts.attempts.get_mut(&id)
                    && let Some(grant) = open.grant
                    && let Some(code) = handler.artifact_file(worker, id, grant, &path, len, mode)
                {
                    open.grant = None;
                    send_artifact_verdict(tx, attempt, open.name.clone(), code)?;
                }
            }
            ClientMessage::ArtifactData {
                attempt,
                seq,
                bytes,
            } => {
                if bytes.len() > MAX_ARTIFACT_CHUNK_BYTES {
                    return Err(Error::Protocol("artifact chunk"));
                }
                let id = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                if let Some(open) = artifacts.attempts.get_mut(&id)
                    && let Some(grant) = open.grant
                    && let Some(code) = handler.artifact_data(worker, id, grant, seq, &bytes)
                {
                    open.grant = None;
                    send_artifact_verdict(tx, attempt, open.name.clone(), code)?;
                }
            }
            ClientMessage::ArtifactEnd { attempt, name } => {
                let id = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                let code = match artifacts.attempts.get(&id) {
                    Some(open) if open.name == name => {
                        let grant = open.grant;
                        artifacts.attempts.remove(&id);
                        let Some(grant) = grant else { continue };
                        handler.artifact_end(worker, id, grant, &name)
                    }
                    _ => ArtifactCode::Stale,
                };
                send_artifact_verdict(tx, attempt, name, code)?;
            }
            ClientMessage::ArtifactAbsent {
                attempt,
                name,
                reason,
            } => {
                if name.is_empty() || name.len() > MAX_ARTIFACT_NAME_BYTES {
                    return Err(Error::Protocol("artifact name"));
                }
                let id = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                let grant = match artifacts.attempts.remove(&id) {
                    Some(open) if open.name == name => {
                        if open.grant.is_none() {
                            continue;
                        }
                        open.grant
                    }
                    Some(open) => {
                        artifacts.drop_attempt(id, open);
                        None
                    }
                    None => None,
                };
                let code = handler.artifact_absent(worker, id, grant, &name, reason);
                send_artifact_verdict(tx, attempt, name, code)?;
            }
            ClientMessage::ArtifactOffer {
                attempt,
                name,
                entries,
                last,
            } => {
                let id = attempt_id(attempt)?;
                if let Some(what) = Offered::invalid(&entries, "") {
                    return Err(Error::Protocol(what));
                }
                let open = match artifacts.attempts.get_mut(&id) {
                    Some(open) if open.name == name => open,
                    _ => {
                        if last {
                            send_artifact_verdict(tx, attempt, name, ArtifactCode::Stale)?;
                        }
                        continue;
                    }
                };
                let Some(grant) = open.grant else { continue };
                match handler.artifact_offer(worker, id, grant, &name, &entries, last) {
                    ArtifactOfferReply::Verdict(code) => {
                        open.grant = None;
                        send_artifact_verdict(tx, attempt, name, code)?;
                    }
                    ArtifactOfferReply::Held(held) if last => {
                        tx.send(&ServerMessage::ArtifactHeld {
                            attempt,
                            name,
                            held,
                        })?;
                    }
                    // Only the batch that closes an offer is answered; earlier ones are acknowledged by silence.
                    ArtifactOfferReply::Held(_) => {}
                }
            }
            ClientMessage::Profile(profile) => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                if let Some(what) = profile.invalid() {
                    return Err(Error::Protocol(what));
                }
                handler.profiled(worker, &profile, capacity)?;
                *profiled = true;
            }
            ClientMessage::Transport(stats) => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                handler.transport(worker, &stats);
            }
            ClientMessage::BulkHello { .. } => {
                return Err(Error::Protocol(if control {
                    "bulk hello on control"
                } else {
                    "second bulk hello"
                }));
            }
            ClientMessage::CacheNeed(need) => {
                let attempt = need.attempt;
                match handler.cache_need(worker, &need) {
                    None => send_cache_refused(tx, attempt, Refusal::Denied)?,
                    Some(source) => {
                        if transfers.load(Ordering::Acquire) >= MAX_CACHE_TRANSFERS {
                            send_cache_refused(tx, attempt, Refusal::Busy)?;
                        } else {
                            let id = attempt_id(attempt)?;
                            let flow = Arc::new(Flow::new(if source.credited {
                                FETCH_WINDOW
                            } else {
                                u32::MAX
                            }));
                            serving
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .insert(id, Arc::clone(&flow));
                            transfers.fetch_add(1, Ordering::AcqRel);
                            let sender = tx.clone();
                            let counter = Arc::clone(&transfers);
                            let registry = Arc::clone(&serving);
                            let spawned = thread::Builder::new()
                                .name("sentinel-cache-serve".into())
                                .spawn(move || {
                                    let _permit = TransferPermit(counter);
                                    let _ = serve_cache_need(&source.root, &need, &sender, &flow);
                                    let mut live =
                                        registry.lock().unwrap_or_else(|p| p.into_inner());
                                    if live.get(&id).is_some_and(|f| Arc::ptr_eq(f, &flow)) {
                                        live.remove(&id);
                                    }
                                });
                            if spawned.is_err() {
                                transfers.fetch_sub(1, Ordering::AcqRel);
                                serving
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .remove(&id);
                                send_cache_refused(tx, attempt, Refusal::Store)?;
                            }
                        }
                    }
                }
            }
            ClientMessage::HandoffNeed {
                attempt,
                from,
                artifact,
            } => {
                let Some(attempt) = well_formed_attempt(&attempt) else {
                    continue;
                };
                if from.len() > sentinel_protocol::limits::MAX_NAME_BYTES
                    || artifact.len() > sentinel_protocol::limits::MAX_ARTIFACT_NAME_BYTES
                {
                    continue;
                }
                let plan = handler.handoff_need(worker, attempt, &from, &artifact);
                handoffs.start(attempt, plan)?;
            }
            ClientMessage::HandoffCredit { attempt, frames } => {
                if let Some(attempt) = well_formed_attempt(&attempt) {
                    handoffs.credit(attempt, frames);
                }
            }
            ClientMessage::CacheOffer(upload) => {
                let attempt = upload.attempt;
                let id = attempt_id(attempt)?;
                if !copies.room(id) {
                    send_cache_refused(tx, attempt, Refusal::Busy)?;
                    continue;
                }
                match handler.cache_offer(worker, &upload) {
                    None => send_cache_refused(tx, attempt, Refusal::Denied)?,
                    Some(root) => copies.start(id, &root, &upload, handler.cache_budget())?,
                }
            }
            ClientMessage::CachePush(push) => {
                if let Some(id) = well_formed_attempt(&push.attempt) {
                    copies.push(id, push)?;
                }
            }
            ClientMessage::CachePushEnd(end) => {
                if let Some(id) = well_formed_attempt(&end.attempt) {
                    copies.end(id, end.digest)?;
                }
            }
            ClientMessage::CacheCancel { attempt } => {
                let Some(id) = well_formed_attempt(&attempt) else {
                    continue;
                };
                if let Some(flow) = serving.lock().unwrap_or_else(|p| p.into_inner()).get(&id) {
                    flow.grant(0);
                }
                copies.cancel(id)?;
            }
            ClientMessage::CacheTaken { attempt, frames } => {
                if let Some(id) = well_formed_attempt(&attempt)
                    && let Some(flow) = serving.lock().unwrap_or_else(|p| p.into_inner()).get(&id)
                {
                    flow.grant(frames);
                }
            }
            ClientMessage::Bye => return Ok(()),
            ClientMessage::Hello { .. } => return Err(Error::Protocol("second hello")),
        }
    }
}

fn well_formed_attempt(raw: &[u8; 16]) -> Option<AttemptId> {
    AttemptId::from_bytes(*raw).ok()
}

fn attempt_id(raw: [u8; 16]) -> Result<AttemptId> {
    AttemptId::from_bytes(raw).map_err(|_| Error::Protocol("id"))
}

pub(super) fn send_cache_refused(sender: &Sender, attempt: [u8; 16], code: Refusal) -> Result<()> {
    sender.send(&ServerMessage::CacheRefused(Refused {
        attempt,
        code: code.code(),
    }))
}

struct TransferPermit(Arc<AtomicUsize>);

impl Drop for TransferPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn serve_cache_need(
    root: &std::path::Path,
    need: &Need,
    sender: &Sender,
    flow: &Flow,
) -> Result<()> {
    let mut serving = match Serving::open(root, need) {
        Ok(serving) => serving,
        Err(code) => return send_cache_refused(sender, need.attempt, code),
    };
    let plan = serving.plan();
    let digest = plan.digest;
    sender.send(&ServerMessage::CacheGrant(plan))?;
    let mut message = ServerMessage::CacheChunk(Chunk {
        attempt: need.attempt,
        offset: 0,
        bytes: Vec::with_capacity(MAX_CACHE_CHUNK_BYTES),
        prefix: [0; 32],
    });
    loop {
        let ServerMessage::CacheChunk(chunk) = &mut message else {
            return send_cache_refused(sender, need.attempt, Refusal::Store);
        };
        match serving.next_chunk_into(chunk) {
            Ok(true) => {
                if chunk.bytes.len() > MAX_CACHE_CHUNK_BYTES {
                    return send_cache_refused(sender, need.attempt, Refusal::TooLarge);
                }
                // Cancelled, or the worker made no room for too long.
                if !flow.take() {
                    return send_cache_refused(sender, need.attempt, Refusal::Aborted);
                }
                sender.send(&message)?;
            }
            Ok(false) => {
                return sender.send(&ServerMessage::CacheEnd(End {
                    attempt: need.attempt,
                    digest,
                }));
            }
            Err(code) => return send_cache_refused(sender, need.attempt, code),
        }
    }
}

pub(super) fn ids(raw: &[[u8; 16]]) -> Result<Vec<AttemptId>> {
    raw.iter()
        .map(|b| AttemptId::from_bytes(*b).map_err(|_| Error::Protocol("id")))
        .collect()
}

pub fn offer(sender: &Sender, offer: &Offer) -> Result<()> {
    push(sender, &ServerMessage::Offer(offer.to_wire()))
}

/// Write one control message that must not be dropped over a moment's contention — an offer of
/// placed work, or the configuration a lease is waiting for. Another thread's write may be in
/// progress, so it waits its turn; a turn that does not come within the bound is `BUSY`, because
/// the caller serves the whole fleet and one worker's full socket must not hold it.
pub fn push<M: serde::Serialize>(sender: &Sender, message: &M) -> Result<()> {
    let give_up = Instant::now() + DISPATCH_WRITE_BOUND;
    loop {
        match sender.send_bounded(message, DISPATCH_WRITE_BOUND) {
            Err(error) if is_busy(&error) && Instant::now() < give_up => {
                std::thread::sleep(Duration::from_millis(1));
            }
            outcome => return outcome,
        }
    }
}

pub const DISPATCH_WRITE_BOUND: Duration = Duration::from_millis(250);

pub fn prefetch(sender: &Sender, images: &[String]) -> Result<()> {
    if images.len() > MAX_PREFETCH_IMAGES
        || images
            .iter()
            .any(|image| image.is_empty() || image.len() > MAX_PREFETCH_REFERENCE_BYTES)
    {
        return Err(Error::Protocol("prefetch hint"));
    }
    sender.send_bounded(
        &ServerMessage::Prefetch {
            images: images.to_vec(),
        },
        DISPATCH_WRITE_BOUND,
    )
}

pub fn exposed(sender: &Sender, exposed: bool) -> Result<()> {
    sender.send_bounded(&ServerMessage::Exposed(exposed), DISPATCH_WRITE_BOUND)
}

pub fn cancel(sender: &Sender, attempts: &[AttemptId]) -> Result<()> {
    if attempts.is_empty() || attempts.len() > MAX_CANCEL_PUSH {
        return Err(Error::Protocol("cancel push"));
    }
    sender.send_bounded(
        &ServerMessage::Cancel {
            attempts: attempts.iter().map(|a| *a.as_bytes()).collect(),
        },
        DISPATCH_WRITE_BOUND,
    )
}

pub fn listen(addr: SocketAddr) -> Result<TcpListener> {
    Ok(TcpListener::bind(addr)?)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use sentinel_protocol::limits::MAX_CONTROL_MESSAGE_BYTES;

    use super::*;
    use crate::session::tests::{Raw, encoded, everyone, tls_pair, worker_hello};

    #[test]
    fn a_worker_that_takes_nothing_is_sent_no_more_of_a_cache_than_its_window() {
        let store = tempfile::tempdir().unwrap();
        let content = vec![7u8; 8 << 20];
        let attempt = AttemptId::new();
        let upload = Upload {
            attempt: *attempt.as_bytes(),
            tenant: *sentinel_core::TenantId::new().as_bytes(),
            repo: *sentinel_core::RepoId::new().as_bytes(),
            class: 0,
            trust: 0,
            os: sentinel_cache::remote::OS_LINUX,
            arch: sentinel_cache::remote::ARCH_X86_64,
            toolchain: [0; 32],
            name: "deps".into(),
            key: "key".into(),
            total: content.len() as u64,
        };
        let mut receiving =
            sentinel_cache::remote::Receiving::begin(store.path(), &upload, 1 << 40).unwrap();
        for (index, piece) in content.chunks(MAX_CACHE_CHUNK_BYTES).enumerate() {
            let offset = (index * MAX_CACHE_CHUNK_BYTES) as u64;
            receiving.push(offset, piece).unwrap();
        }
        receiving.end(*blake3::hash(&content).as_bytes()).unwrap();
        let need = Need {
            attempt: upload.attempt,
            tenant: upload.tenant,
            repo: upload.repo,
            class: 0,
            trust: 0,
            os: upload.os,
            arch: upload.arch,
            toolchain: upload.toolchain,
            name: upload.name.clone(),
            key: upload.key.clone(),
            offset: 0,
            have: *blake3::hash(b"").as_bytes(),
        };
        let (sender, mut peer) = tls_pair();
        let flow = Flow::new(FETCH_WINDOW);
        thread::scope(|scope| {
            let serving = scope.spawn(|| serve_cache_need(store.path(), &need, &sender, &flow));
            let ServerMessage::CacheGrant(_) = peer.recv(Duration::from_secs(10)).unwrap() else {
                panic!("no grant");
            };
            let mut chunks = 0;
            while let Ok(ServerMessage::CacheChunk(_)) = peer.recv(Duration::from_millis(500)) {
                chunks += 1;
            }
            assert_eq!(chunks, FETCH_WINDOW);
            flow.grant(0);
            serving.join().unwrap().unwrap();
        });
        let ServerMessage::CacheRefused(refused) = peer.recv(Duration::from_secs(10)).unwrap()
        else {
            panic!("the transfer went on");
        };
        assert_eq!(refused.code, Refusal::Aborted.code());
    }

    #[derive(Default)]
    struct Counted {
        pings: AtomicUsize,
    }

    impl SessionHandler for Counted {
        fn ping(&self, _: WorkerId, _: &[AttemptId]) -> Result<Beat> {
            self.pings.fetch_add(1, Ordering::SeqCst);
            Ok(Beat {
                lease_until: UnixMillis(1),
                stop: Vec::new(),
                unnamed: Vec::new(),
            })
        }
        fn acknowledged(&self, _: WorkerId, _: AttemptId, _: Fence) {}
        fn declined(&self, _: WorkerId, _: AttemptId, _: Fence) {}
        fn reported(&self, _: WorkerId, _: AttemptId, _: Fence, _: Event, _: Option<Vec<u8>>) {}
        fn spec_requested(&self, _: WorkerId, _: AttemptId, _: Sender) {}
        fn log(&self, _: WorkerId, _: AttemptId, _: Frame) -> LogVerdict {
            LogVerdict::Refused
        }
        fn abandoned(&self, _: WorkerId, _: AttemptId, _: Fence) {}
    }

    struct AllAdmitted;

    impl Admission for AllAdmitted {
        fn admit(
            &self,
            _: &Digest,
            worker: WorkerId,
            hello: &Hello,
            _: Capacity,
        ) -> std::result::Result<Admitted, Rejection> {
            Ok(Admitted {
                worker,
                pool: sentinel_core::PoolId::new(),
                negotiated: sentinel_protocol::negotiate::negotiate(hello)
                    .map_err(Rejection::from)?,
            })
        }
    }

    /// One controller-side session served to a raw peer, and the error it ended on.
    fn controller_side() -> (Raw, Arc<Counted>, thread::JoinHandle<Result<()>>) {
        let identity = crate::identity::Identity::generate("boundary-controller").unwrap();
        let pin = identity.fingerprint();
        let server = crate::tls::server(identity, everyone()).unwrap();
        let client =
            crate::tls::client(crate::identity::Identity::generate("raw").unwrap(), pin).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let counted = Arc::new(Counted::default());
        let handler = Arc::clone(&counted);
        let served = thread::spawn(move || {
            let (socket, _) = listener.accept()?;
            match accept(socket, &server, &AllAdmitted)? {
                Accepted::Control(mut session) => session.serve(&*handler),
                Accepted::Bulk(_) => {
                    Err(Error::Protocol("a bulk hello where a control one belongs"))
                }
            }
        });
        (Raw::connect(addr, client), counted, served)
    }

    #[test]
    fn a_frame_length_outside_the_bound_ends_the_session_before_it_is_decoded() {
        for length in [0u32, MAX_CONTROL_MESSAGE_BYTES as u32 + 1] {
            let (mut raw, counted, served) = controller_side();
            raw.send(&worker_hello());
            // The body is a well-formed Ping: only the declared length is wrong.
            let ping = encoded(&ClientMessage::Ping {
                seq: 1,
                held: Vec::new(),
            })
            .unwrap();
            raw.frame(length, &ping);
            let ended = served.join().unwrap();
            assert_matches!(&ended, Err(Error::Protocol(what)) if *what == "frame length", "length {length}: {ended:?}");
            assert_eq!(
                counted.pings.load(Ordering::SeqCst),
                0,
                "length {length}: a frame past the bound reached the store"
            );
        }
    }

    #[test]
    fn a_second_hello_after_the_welcome_ends_the_session() {
        let (mut raw, _, served) = controller_side();
        raw.send(&worker_hello());
        raw.send(&worker_hello());
        let ended = served.join().unwrap();
        assert_matches!(&ended, Err(Error::Protocol(what)) if *what == "second hello");
    }

    #[test]
    fn a_held_list_past_the_bound_ends_the_session_and_the_bound_itself_is_served() {
        let (mut raw, counted, served) = controller_side();
        raw.send(&worker_hello());
        raw.send(&ClientMessage::Ping {
            seq: 1,
            held: (0..MAX_LIST_ITEMS)
                .map(|_| *AttemptId::new().as_bytes())
                .collect(),
        });
        raw.send(&ClientMessage::Ping {
            seq: 2,
            held: (0..=MAX_LIST_ITEMS)
                .map(|_| *AttemptId::new().as_bytes())
                .collect(),
        });
        let ended = served.join().unwrap();
        assert_matches!(&ended, Err(Error::Protocol(what)) if *what == "held list");
        assert_eq!(
            counted.pings.load(Ordering::SeqCst),
            1,
            "the bound itself is served and only the excess is refused"
        );
    }
}
