//! The worker's end: it dials the controller, keeps the beat, and hands what arrives to the executor.

use std::{
    collections::HashMap,
    net::{SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use sentinel_core::{AttemptId, Event, Fence, RunnerLeaseId, UnixMillis, WorkerId};
use sentinel_protocol::{
    limits::{
        MAX_ARTIFACT_BYTES, MAX_ARTIFACT_CHUNK_BYTES, MAX_ARTIFACT_ENTRIES,
        MAX_ARTIFACT_NAME_BYTES, MAX_ARTIFACT_PATH_BYTES, MAX_LIST_ITEMS, MAX_LOG_FRAME_BYTES,
    },
    logs::{Frame, Stream},
    negotiate::{
        CACHE_CREDIT, FETCH_CREDIT, Hello, MAX_CANCEL_PUSH, MAX_PREFETCH_IMAGES,
        MAX_PREFETCH_REFERENCE_BYTES, Negotiated, Profile,
    },
    summary::MAX_SUMMARY_BYTES,
    update::SELF_UPDATE,
    windows::WINDOWS_IMAGES,
};
use serde::Serialize;

use super::{
    HEARTBEAT_DEADLINE, HEARTBEAT_INTERVAL, HEARTBEAT_MAX_INTERVAL, HEARTBEAT_MIN_INTERVAL,
    messages::{
        ArtifactCode, Capacity, CheckoutSource, ClientMessage, JobContext, LogRef,
        MAX_RUNNER_CONFIG_BYTES, MAX_SPEC_BYTES, Offer, Offered, RunnerLeaseWire,
        SOURCE_ACCESS_WINDOW, SOURCE_ACCESS_WINDOW_MS, SPEC_CHUNK_BYTES, ServerMessage,
        TransportStats, WireEvent, append_outputs, hex_revision,
    },
    remote::{BulkSlot, CacheAnswer, HandoffError, HandoffSink, LinkRemote, Route, Router},
    serve::ids,
    transport::{Receiver, Sender, configure, handshake, split},
};
use crate::{
    Error, Result,
    address::{Dialed, Endpoint, Host},
    tls,
};

fn clamp_heartbeat(announced_ms: u32) -> Duration {
    Duration::from_millis(u64::from(announced_ms))
        .clamp(HEARTBEAT_MIN_INTERVAL, HEARTBEAT_MAX_INTERVAL)
}

const MAX_IN_FLIGHT_SECRET_BYTES: usize = 8 * sentinel_protocol::secrets::MAX_DELIVERY_BYTES;

const TRANSPORT_BEATS: u64 = 12;

/// How busy the host has been since the last call, as `Availability::load_ns` counts it: busy CPU time per 100 ms.
/// `None` when there is nothing to compare with yet.
pub type LoadSource = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

pub struct Link {
    rx: Receiver,
    tx: Sender,
    pub worker: WorkerId,
    pub negotiated: Negotiated,
    interval: Duration,
    seq: u64,
    addr: SocketAddr,
    host: Host,
    client: tls::Client,
    remote: Arc<LinkRemote>,
    transport: Option<TransportStats>,
    load_source: Option<LoadSource>,
    beats: u64,
    ping_sent: Instant,
    remote_cache: bool,
    profile: Option<Profile>,
    availability_sent: u64,
    exposed: Option<bool>,
    /// What was last said of the Windows image.
    windows: Option<sentinel_protocol::windows::Image>,
    update_ended: Option<sentinel_protocol::update::Ended>,
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Link")
            .field("worker", &self.worker)
            .field("negotiated", &self.negotiated)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

/// A TLS connection to the controller, both certificates sent; whether the controller accepts this end's shows
/// in the first read.
pub(super) fn dial_tls(
    socket: &TcpStream,
    host: &Host,
    client: &tls::Client,
) -> Result<rustls::Connection> {
    configure(socket)?;
    let mut conn = client.connection(host)?;
    handshake(&mut conn, socket, Instant::now() + HEARTBEAT_DEADLINE)?;
    Ok(conn)
}

/// Checks from a machine that is not enrolled that `controller` can be reached and is the pinned one. Showing the
/// pinned certificate is the proof; the refusal of this end's certificate that follows is expected.
pub fn probe(controller: &Endpoint, client: &tls::Client) -> Result<Duration> {
    let started = Instant::now();
    let socket = controller.dial(&Dialed::default())?;
    dial_tls(&socket, &controller.host, &client.pick(0))?;
    Ok(started.elapsed())
}

pub fn connect(
    controller: &Endpoint,
    dialed: &Dialed,
    client: &tls::Client,
    worker: WorkerId,
    hello: Hello,
    capacity: Capacity,
) -> Result<Link> {
    let socket = controller.dial(dialed)?;
    let addr = socket.peer_addr()?;
    let conn = dial_tls(&socket, &controller.host, client)?;
    let (tx, mut rx) = split(conn, socket)?;
    let range = hello.protocol_min.0..=hello.protocol_max.0;
    // A controller that refuses the certificate may be gone before this is written; what it said is still read.
    let _ = tx.send(&ClientMessage::Hello {
        hello,
        worker: *worker.as_bytes(),
        capacity,
    });
    match rx.recv::<ServerMessage>(HEARTBEAT_DEADLINE)? {
        ServerMessage::Welcome { negotiated, .. } if !range.contains(&negotiated.protocol.0) => {
            Err(Error::Protocol(
                "negotiated version outside the hello's range",
            ))
        }
        ServerMessage::Welcome {
            worker,
            negotiated,
            heartbeat_interval_ms,
        } => Ok(Link {
            rx,
            tx: tx.clone(),
            worker: WorkerId::from_bytes(worker).map_err(|_| Error::Protocol("worker id"))?,
            negotiated,
            interval: clamp_heartbeat(heartbeat_interval_ms),
            seq: 0,
            addr,
            host: controller.host.clone(),
            client: client.clone(),
            remote: Arc::new(LinkRemote {
                control: tx,
                bulk: Mutex::new(BulkSlot::default()),
                fences: Mutex::new(HashMap::new()),
                router: Router::default(),
                handoffs: Router::default(),
                artifacts: Mutex::default(),
                copies: negotiated.protocol >= CACHE_CREDIT,
                credits: negotiated.protocol >= FETCH_CREDIT,
            }),
            transport: None,
            load_source: None,
            beats: 0,
            ping_sent: Instant::now(),
            remote_cache: true,
            profile: None,
            availability_sent: 0,
            exposed: None,
            windows: None,
            update_ended: None,
        }),
        ServerMessage::Reject(why) => Err(Error::Rejected(why)),
        ServerMessage::Pong { .. }
        | ServerMessage::RunnerOffer(_)
        | ServerMessage::RunnerConfig { .. }
        | ServerMessage::RunnerStop { .. }
        | ServerMessage::Offer(_)
        | ServerMessage::Spec { .. }
        | ServerMessage::NoSpec { .. }
        | ServerMessage::Context(_)
        | ServerMessage::Source { .. }
        | ServerMessage::CheckoutSource { .. }
        | ServerMessage::LogAck { .. }
        | ServerMessage::LogRefused { .. }
        | ServerMessage::LogEndAck { .. }
        | ServerMessage::ArtifactGrant { .. }
        | ServerMessage::ArtifactVerdict { .. }
        | ServerMessage::ArtifactHeld { .. }
        | ServerMessage::CacheGrant(_)
        | ServerMessage::CacheChunk(_)
        | ServerMessage::CacheEnd(_)
        | ServerMessage::CacheRefused(_)
        | ServerMessage::CacheCredit { .. }
        | ServerMessage::Prefetch { .. }
        | ServerMessage::Exposed(_)
        | ServerMessage::SecretBegin { .. }
        | ServerMessage::SecretChunk { .. }
        | ServerMessage::Handoff { .. }
        | ServerMessage::Cancel { .. }
        | ServerMessage::ContextOutputs { .. }
        | ServerMessage::ActivateWindows { .. }
        | ServerMessage::Update { .. }
        | ServerMessage::ContextUsual { .. } => Err(Error::Protocol("message before welcome")),
    }
}

#[derive(Clone)]
pub struct Reporter {
    control: Sender,
    remote: Arc<LinkRemote>,
    remote_cache: bool,
}

impl Reporter {
    fn bulk_class(&self, message: &ClientMessage) -> Result<()> {
        self.bulk_routed(message).map(|_| ())
    }

    fn bulk_routed(&self, message: &impl Serialize) -> Result<Route> {
        self.remote.send(message)
    }

    pub fn route(&self) -> Route {
        self.remote.route()
    }

    /// Fetches one handoff artifact from the controller into `sink`.
    pub fn fetch_handoff(
        &self,
        attempt: AttemptId,
        from: &str,
        artifact: &str,
        deadline: Instant,
        sink: &mut dyn HandoffSink,
    ) -> std::result::Result<(), HandoffError> {
        self.remote
            .fetch_handoff(attempt, from, artifact, deadline, sink)
    }

    pub fn remote_cache(&self) -> Option<Arc<dyn sentinel_cache::remote::Remote>> {
        self.remote_cache
            .then(|| Arc::clone(&self.remote) as Arc<dyn sentinel_cache::remote::Remote>)
    }

    pub fn report(&self, attempt: AttemptId, fence: Fence, event: Event) -> Result<()> {
        let event = WireEvent::from_event(event).ok_or(Error::Protocol("not a worker event"))?;
        self.control.send(&ClientMessage::Report {
            attempt: *attempt.as_bytes(),
            fence: fence.0,
            event,
            summary: None,
        })
    }

    pub fn finish(
        &self,
        attempt: AttemptId,
        fence: Fence,
        event: Event,
        summary: Vec<u8>,
    ) -> Result<()> {
        let event = WireEvent::from_event(event).ok_or(Error::Protocol("not a worker event"))?;
        if summary.len() > MAX_SUMMARY_BYTES {
            return Err(Error::Protocol("summary size"));
        }
        self.control.send(&ClientMessage::Report {
            attempt: *attempt.as_bytes(),
            fence: fence.0,
            event,
            summary: Some(summary),
        })
    }

    /// The outcome of an attempt this worker is not done with yet; [`Reporter::settled`] follows.
    pub fn verdict(
        &self,
        attempt: AttemptId,
        fence: Fence,
        event: Event,
        summary: Option<Vec<u8>>,
    ) -> Result<()> {
        let event = WireEvent::from_event(event).ok_or(Error::Protocol("not a worker event"))?;
        self.control.send(&ClientMessage::Verdict {
            attempt: *attempt.as_bytes(),
            fence: fence.0,
            event,
            summary,
        })
    }

    pub fn settled(
        &self,
        attempt: AttemptId,
        fence: Fence,
        settlement: Option<Vec<u8>>,
    ) -> Result<()> {
        self.control.send(&ClientMessage::Settled {
            attempt: *attempt.as_bytes(),
            fence: fence.0,
            settlement,
        })
    }

    pub fn need_spec(&self, attempt: AttemptId) -> Result<()> {
        self.bulk_class(&ClientMessage::NeedSpec {
            attempt: *attempt.as_bytes(),
        })
    }

    pub fn log(&self, attempt: AttemptId, frame: &Frame) -> Result<()> {
        self.log_frame(attempt, frame.seq, frame.step, frame.stream, &frame.bytes)
            .map(|_| ())
    }

    pub fn log_frame(
        &self,
        attempt: AttemptId,
        seq: u64,
        step: u32,
        stream: Stream,
        bytes: &[u8],
    ) -> Result<Route> {
        if bytes.len() > MAX_LOG_FRAME_BYTES {
            return Err(Error::Protocol("log frame size"));
        }
        self.bulk_routed(&LogRef {
            attempt: attempt.as_bytes(),
            seq,
            step,
            stream: stream as u8,
            bytes,
        })
    }

    pub fn decline(&self, attempt: AttemptId, fence: Fence) -> Result<()> {
        self.control.send(&ClientMessage::Decline {
            attempt: *attempt.as_bytes(),
            fence: fence.0,
        })
    }

    pub fn abandon(&self, attempt: AttemptId, fence: Fence) -> Result<()> {
        self.control.send(&ClientMessage::Abandon {
            attempt: *attempt.as_bytes(),
            fence: fence.0,
        })
    }

    pub fn log_end(&self, attempt: AttemptId, last_seq: u64, gaps: &[(u64, u64)]) -> Result<()> {
        self.bulk_class(&ClientMessage::LogEnd {
            attempt: *attempt.as_bytes(),
            last_seq,
            gaps: gaps.to_vec(),
        })
    }

    pub fn artifact_begin(&self, attempt: AttemptId, name: &str) -> Result<()> {
        if name.is_empty() || name.len() > MAX_ARTIFACT_NAME_BYTES {
            return Err(Error::Protocol("artifact name"));
        }
        self.remote.begin_artifact(
            attempt,
            name,
            &ClientMessage::ArtifactBegin {
                attempt: *attempt.as_bytes(),
                name: name.to_string(),
            },
        )
    }

    /// One batch of an artifact's offer; `last` closes it and prompts the answer. Callers send the entries in
    /// path order, which the controller checks before answering.
    pub fn artifact_offer(
        &self,
        attempt: AttemptId,
        name: &str,
        entries: &[Offered],
        last: bool,
    ) -> Result<()> {
        if name.is_empty() || name.len() > MAX_ARTIFACT_NAME_BYTES {
            return Err(Error::Protocol("artifact name"));
        }
        if let Some(what) = Offered::invalid(entries, "") {
            return Err(Error::Protocol(what));
        }
        self.remote.send_artifact(
            attempt,
            &ClientMessage::ArtifactOffer {
                attempt: *attempt.as_bytes(),
                name: name.to_string(),
                entries: entries.to_vec(),
                last,
            },
        )
    }

    pub fn artifact_file(&self, attempt: AttemptId, path: &str, len: u64, mode: u32) -> Result<()> {
        if path.is_empty() || path.len() > MAX_ARTIFACT_PATH_BYTES || len > MAX_ARTIFACT_BYTES {
            return Err(Error::Protocol("artifact file"));
        }
        self.remote.send_artifact(
            attempt,
            &ClientMessage::ArtifactFile {
                attempt: *attempt.as_bytes(),
                path: path.to_string(),
                len,
                mode,
            },
        )
    }

    pub fn artifact_data(&self, attempt: AttemptId, seq: u32, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_ARTIFACT_CHUNK_BYTES {
            return Err(Error::Protocol("artifact chunk"));
        }
        self.remote.send_artifact(
            attempt,
            &ClientMessage::ArtifactData {
                attempt: *attempt.as_bytes(),
                seq,
                bytes: bytes.to_vec(),
            },
        )
    }

    pub fn artifact_end(&self, attempt: AttemptId, name: &str) -> Result<()> {
        self.remote.send_artifact(
            attempt,
            &ClientMessage::ArtifactEnd {
                attempt: *attempt.as_bytes(),
                name: name.to_string(),
            },
        )
    }

    /// Nothing of the lease is left here.
    pub fn runner_ended(&self, lease: [u8; 16]) -> Result<()> {
        self.control.send(&ClientMessage::RunnerEnded { lease })
    }

    pub fn artifact_absent(&self, attempt: AttemptId, name: &str, reason: u8) -> Result<()> {
        let message = ClientMessage::ArtifactAbsent {
            attempt: *attempt.as_bytes(),
            name: name.to_string(),
            reason,
        };
        if self.remote.pinned(attempt, name).is_none() {
            self.remote.begin_artifact(attempt, name, &message)
        } else {
            self.remote.send_artifact(attempt, &message)
        }
    }
}

pub trait Executor: Send + Sync {
    /// Whether this worker can run anything now. While it cannot, its session states no capacity, so the
    /// controller places nothing here; a change of the answer ends the session and the next one states it.
    fn ready(&self) -> bool {
        true
    }
    /// What of the capabilities the worker was started with it cannot do now. A change ends the session as well.
    fn unable(&self) -> sentinel_protocol::negotiate::Capabilities {
        sentinel_protocol::negotiate::Capabilities(0)
    }
    /// What jobs that the controller counts no longer still take of this machine. The session that begins states the rest
    /// as its capacity.
    fn withhold(&self) -> Capacity {
        Capacity::default()
    }
    /// Whether [`Executor::withhold`] would answer something else now. It ends the session, and the next one states it.
    fn withholds_otherwise(&self) -> bool {
        false
    }
    fn accepted(&self, _attempt: AttemptId) {}
    fn offered(&self, offer: &Offer) -> bool;
    fn stop(&self, attempt: AttemptId);
    fn cancel(&self, attempt: AttemptId);
    fn held(&self) -> Vec<AttemptId>;
    fn renewed(&self, until: UnixMillis);
    fn renewed_at(&self, until: UnixMillis, _sent: Instant) {
        self.renewed(until);
    }
    fn attached(&self, reporter: Reporter);
    fn detached(&self);
    fn spec(&self, attempt: AttemptId, context: JobContext, bytes: Vec<u8>);
    fn spec_with_secrets(
        &self,
        attempt: AttemptId,
        context: JobContext,
        bytes: Vec<u8>,
        secrets: sentinel_protocol::secrets::DeliveryBundle,
    ) {
        if secrets.is_empty() {
            self.spec(attempt, context, bytes);
        } else {
            self.no_spec(attempt);
        }
    }
    fn fence_of(&self, _attempt: AttemptId) -> Option<Fence> {
        None
    }
    /// Whether this machine can host one ephemeral runner of that class. A worker that does not answer
    /// refuses, so a controller that offered the class to the wrong machine loses nothing.
    fn runner_offered(&self, _lease: &RunnerLeaseWire) -> bool {
        false
    }
    /// The configuration of a lease this worker accepted. It is a credential: it is used to start the
    /// runner and wiped afterwards, and it is never written to a log, a workspace or an environment.
    fn runner_config(&self, _lease: [u8; 16], _config: Vec<u8>) {}
    /// A lease the controller ends: the runner stops, its sandbox goes, and `Reporter::runner_ended` says so.
    fn runner_stopped(&self, _lease: [u8; 16]) {}
    /// Every runner lease this worker holds, or nothing when it serves no runner mode.
    fn runner_held(&self) -> Option<Vec<[u8; 16]>> {
        None
    }
    fn no_spec(&self, attempt: AttemptId);
    fn bulk_detached(&self) {}
    fn log_acked(&self, attempt: AttemptId, through: u64);
    fn log_refused(&self, attempt: AttemptId);
    fn log_ended(&self, _attempt: AttemptId) {}
    fn artifact_granted(&self, _attempt: AttemptId, _name: &str) {}
    fn artifact_verdict(&self, _attempt: AttemptId, _name: &str, _code: ArtifactCode) {}
    fn artifact_held(&self, _attempt: AttemptId, _name: &str, _held: &[u32]) {}
    fn availability(&self) -> Option<(u64, sentinel_protocol::negotiate::Availability)> {
        None
    }
    /// The scratch disk this host can offer jobs right now, when the worker measures it itself (an operator's
    /// `disk_bytes` is a fixed statement and returns `None`). Measured on the file system, it already excludes
    /// whatever any identity on the host keeps there: workspaces, caches, mirrors, images and spools.
    fn disk_room(&self) -> Option<u64> {
        None
    }
    fn prefetch(&self, _images: &[String]) {}
    /// Whether other people can get root on this machine. It is told before the first offer of a session and again when
    /// it changes.
    fn exposed(&self, _exposed: bool) {}
    /// The image of this worker's Windows jobs, if it has one.
    fn windows_image(&self) -> Option<sentinel_protocol::windows::Image> {
        None
    }
    /// The platform's administrator has this image activated. The key is wiped when this is done with it.
    fn activate_windows(
        &self,
        _image: String,
        _edition: String,
        _key: sentinel_protocol::secrets::SecretBytes,
    ) {
    }
    /// The controller wants this worker to run that version. Nothing runs here any more.
    fn update(&self, _number: u64, _version: sentinel_protocol::update::Version) {}
    /// How the last update ended, if not with the new release.
    fn update_ended(&self) -> Option<sentinel_protocol::update::Ended> {
        None
    }
}

impl Link {
    pub fn heartbeat_interval(&self) -> Duration {
        self.interval
    }

    pub fn send_profile(&mut self, profile: &Profile) -> Result<()> {
        if let Some(what) = profile.invalid() {
            return Err(Error::Protocol(what));
        }
        self.tx.send(&ClientMessage::Profile(profile.clone()))?;
        self.profile = Some(profile.clone());
        Ok(())
    }

    pub fn set_availability_sent(&mut self, version: u64) {
        self.availability_sent = version;
    }

    fn state_windows(&mut self, executor: &dyn Executor) -> Result<()> {
        if self.negotiated.protocol < WINDOWS_IMAGES {
            return Ok(());
        }
        if let Some(image) = executor.windows_image()
            && self.windows.as_ref() != Some(&image)
        {
            self.tx.send(&ClientMessage::WindowsImage(image.clone()))?;
            self.windows = Some(image);
        }
        Ok(())
    }

    fn state_update(&mut self, executor: &dyn Executor) -> Result<()> {
        if self.negotiated.protocol < SELF_UPDATE {
            return Ok(());
        }
        if let Some(ended) = executor.update_ended()
            && self.update_ended.as_ref() != Some(&ended)
        {
            self.tx.send(&ClientMessage::UpdateEnded(ended.clone()))?;
            self.update_ended = Some(ended);
        }
        Ok(())
    }

    /// States what changed enough to matter. `asked` for the disk, it states every change of that.
    fn refresh_profile(&mut self, executor: &dyn Executor, asked: bool) -> Result<()> {
        let availability = executor
            .availability()
            .filter(|(version, _)| *version != self.availability_sent);
        let Some(sent) = self
            .profile
            .as_ref()
            .map(|p| (p.disk_bytes, p.availability.load_ns))
        else {
            return Ok(());
        };
        let disk = executor
            .disk_room()
            .filter(|room| disk_moved(sent.0, *room) || (asked && sent.0 != *room));
        let load = self
            .load_source
            .as_ref()
            .and_then(|source| source())
            .filter(|load| sent.1.abs_diff(*load) >= LOAD_REFRESH_NS);
        if availability.is_none() && disk.is_none() && load.is_none() {
            return Ok(());
        }
        let Some(mut profile) = self.profile.clone() else {
            return Ok(());
        };
        if let Some((_, availability)) = &availability {
            profile.availability.images = availability.images.clone();
            profile.availability.cache_bytes = availability.cache_bytes;
            profile.availability.missing_images = availability.missing_images.clone();
        }
        if let Some(room) = disk {
            profile.disk_bytes = room;
        }
        if let Some(load) = load {
            profile.availability.load_ns = load;
        }
        if profile.invalid().is_some() {
            return Ok(());
        }
        self.tx.send(&ClientMessage::Profile(profile.clone()))?;
        self.profile = Some(profile);
        if let Some((version, _)) = availability {
            self.availability_sent = version;
        }
        Ok(())
    }

    pub fn report_transport(&mut self, stats: &TransportStats) -> Result<()> {
        self.transport = Some(stats.clone());
        self.tx.send(&ClientMessage::Transport(stats.clone()))
    }

    pub fn set_load_source(&mut self, source: LoadSource) {
        self.load_source = Some(source);
    }

    pub fn bytes(&self) -> (u64, u64) {
        self.tx.bytes()
    }

    pub fn set_remote_cache(&mut self, enabled: bool) {
        self.remote_cache = enabled;
    }

    pub fn bulk_dialer(&self) -> BulkDialer {
        BulkDialer {
            addr: self.addr,
            host: self.host.clone(),
            client: self.client.clone(),
            worker: self.worker,
            remote: Arc::clone(&self.remote),
        }
    }

    fn ping(&mut self, executor: &dyn Executor) -> Result<()> {
        self.refresh_profile(executor, false)?;
        self.state_windows(executor)?;
        self.state_update(executor)?;
        self.seq += 1;
        let held: Vec<[u8; 16]> = executor
            .held()
            .iter()
            .take(MAX_LIST_ITEMS)
            .map(|a| *a.as_bytes())
            .collect();
        self.ping_sent = Instant::now();
        self.tx.send(&ClientMessage::Ping {
            seq: self.seq,
            held,
        })?;
        // From the thread that answers the offers, so a list never misses a lease it has already accepted.
        match executor.runner_held() {
            Some(leases) => self.tx.send(&ClientMessage::RunnerHeld { leases }),
            None => Ok(()),
        }
    }

    fn beat_recorded(&mut self, rtt: Duration) -> Result<()> {
        self.beats += 1;
        let Some(stats) = self.transport.as_mut() else {
            return Ok(());
        };
        stats.rtt_ns = Some(rtt.as_nanos().min(u64::MAX as u128) as u64);
        let (out, bytes_in) = self.tx.bytes();
        let (bulk_out, bulk_in) = self.remote.bulk_bytes();
        stats.bytes_out = out + bulk_out;
        stats.bytes_in = bytes_in + bulk_in;
        if self.beats.is_multiple_of(TRANSPORT_BEATS) {
            self.tx.send(&ClientMessage::Transport(stats.clone()))?;
        }
        Ok(())
    }

    pub fn beat(&mut self, executor: &dyn Executor) -> Result<()> {
        self.ping(executor)?;
        let sent = std::time::Instant::now();
        let deadline = sent + HEARTBEAT_DEADLINE;
        let mut state = Inbound::default();
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            match self.rx.recv_timeout::<ServerMessage>(remaining)? {
                None => return Err(Error::Lost),
                Some(message) => {
                    if self.handle(message, executor, &mut state)? {
                        self.beat_recorded(sent.elapsed())?;
                        return Ok(());
                    }
                }
            }
        }
    }

    fn handle(
        &mut self,
        message: ServerMessage,
        executor: &dyn Executor,
        state: &mut Inbound,
    ) -> Result<bool> {
        match message {
            ServerMessage::Pong {
                seq,
                lease_until_ms,
                stop,
                cancel,
            } => {
                if seq != self.seq {
                    return Err(Error::Protocol("pong sequence"));
                }
                executor.renewed_at(UnixMillis(lease_until_ms), self.ping_sent);
                for attempt in ids(&stop)? {
                    executor.stop(attempt);
                }
                for attempt in ids(&cancel)? {
                    executor.cancel(attempt);
                }
                Ok(true)
            }
            ServerMessage::Offer(wire) => {
                let offer = Offer::from_wire(wire)?;
                self.remote.set_fence(offer.attempt, offer.fence);
                let seen = &mut state.seen;
                let take = if seen.insert(offer.attempt) {
                    executor.offered(&offer)
                } else {
                    true
                };
                let (attempt, fence) = (*offer.attempt.as_bytes(), offer.fence.0);
                self.tx.send(&if take {
                    ClientMessage::Ack { attempt, fence }
                } else {
                    ClientMessage::Decline { attempt, fence }
                })?;
                if take {
                    executor.accepted(offer.attempt);
                }
                Ok(false)
            }
            ServerMessage::Prefetch { images } => {
                if images.len() > MAX_PREFETCH_IMAGES
                    || images
                        .iter()
                        .any(|image| image.is_empty() || image.len() > MAX_PREFETCH_REFERENCE_BYTES)
                {
                    return Err(Error::Protocol("prefetch hint"));
                }
                executor.prefetch(&images);
                Ok(false)
            }
            ServerMessage::Exposed(exposed) => {
                if self.exposed.replace(exposed) == Some(exposed) {
                    self.refresh_profile(executor, true)?;
                } else {
                    executor.exposed(exposed);
                }
                Ok(false)
            }
            ServerMessage::ActivateWindows {
                image,
                edition,
                key,
            } => {
                executor.activate_windows(image, edition, key);
                Ok(false)
            }
            ServerMessage::Update { number, version } => {
                executor.update(number, version);
                Ok(false)
            }
            ServerMessage::Cancel { attempts } => {
                if attempts.is_empty() || attempts.len() > MAX_CANCEL_PUSH {
                    return Err(Error::Protocol("cancel push"));
                }
                for attempt in ids(&attempts)? {
                    executor.cancel(attempt);
                }
                Ok(false)
            }
            ServerMessage::RunnerOffer(wire) => {
                if wire.class.len() > 40 || wire.cpu_millis == 0 || wire.memory_bytes == 0 {
                    return Err(Error::Protocol("runner lease"));
                }
                let take = executor.runner_offered(&wire);
                self.tx.send(&ClientMessage::RunnerAck {
                    lease: wire.lease,
                    accepted: take,
                })?;
                Ok(false)
            }
            ServerMessage::RunnerConfig { lease, config } => {
                if config.is_empty() || config.len() > MAX_RUNNER_CONFIG_BYTES {
                    return Err(Error::Protocol("runner configuration"));
                }
                executor.runner_config(lease, config.into_vec());
                Ok(false)
            }
            ServerMessage::RunnerStop { leases } => {
                if leases.is_empty() || leases.len() > MAX_LIST_ITEMS {
                    return Err(Error::Protocol("runner stop list"));
                }
                for lease in &leases {
                    RunnerLeaseId::from_bytes(*lease).map_err(|_| Error::Protocol("id"))?;
                    executor.runner_stopped(*lease);
                }
                Ok(false)
            }
            ServerMessage::Welcome { .. } | ServerMessage::Reject(_) => {
                Err(Error::Protocol("unexpected message"))
            }
            bulk => {
                handle_bulk_message(bulk, executor, state, &self.remote)?;
                Ok(false)
            }
        }
    }

    pub fn sender(&self) -> Sender {
        self.tx.clone()
    }

    pub fn run(&mut self, executor: &dyn Executor, mut until: impl FnMut() -> bool) -> Result<()> {
        executor.attached(Reporter {
            control: self.tx.clone(),
            remote: Arc::clone(&self.remote),
            remote_cache: self.remote_cache,
        });
        let outcome = self.serve(executor, &mut until);
        if outcome.is_err() {
            self.tx.close();
        }
        self.remote.router.fail(None);
        self.remote.handoffs.fail(None);
        executor.detached();
        outcome
    }

    fn serve(&mut self, executor: &dyn Executor, until: &mut impl FnMut() -> bool) -> Result<()> {
        let mut state = Inbound::default();
        let mut next_ping = std::time::Instant::now();
        let mut awaiting: Option<std::time::Instant> = None;
        while !until() {
            let now = std::time::Instant::now();
            if let Some(since) = awaiting
                && now.duration_since(since) >= HEARTBEAT_DEADLINE
            {
                return Err(Error::Lost);
            }
            if awaiting.is_none() && now >= next_ping {
                self.ping(executor)?;
                awaiting = Some(now);
                next_ping = now + self.interval;
            }
            let wait = match awaiting {
                Some(since) => (since + HEARTBEAT_DEADLINE).saturating_duration_since(now),
                None => next_ping.saturating_duration_since(now),
            };
            if let Some(message) = self.rx.recv_timeout::<ServerMessage>(wait)?
                && self.handle(message, executor, &mut state)?
            {
                let rtt = awaiting.map_or(HEARTBEAT_INTERVAL, |since| {
                    std::time::Instant::now().duration_since(since)
                });
                self.beat_recorded(rtt)?;
                awaiting = None;
                let held = executor.held();
                state.seen.retain(|a| held.contains(a));
                self.remote.retain_fences(&held);
            }
        }
        self.tx.send(&ClientMessage::Bye)
    }
}

fn handle_bulk_message(
    message: ServerMessage,
    executor: &dyn Executor,
    state: &mut Inbound,
    remote: &LinkRemote,
) -> Result<()> {
    match message {
        ServerMessage::Spec {
            attempt,
            seq,
            last,
            bytes,
        } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            let buffer = state.specs.entry(attempt).or_default();
            if seq as usize != buffer.1 || buffer.0.len() + bytes.len() > MAX_SPEC_BYTES {
                return Err(Error::Protocol("spec chunk"));
            }
            buffer.0.extend_from_slice(&bytes);
            buffer.1 += 1;
            if last {
                let (bytes, _) = state.specs.remove(&attempt).expect("just inserted");
                let context = state
                    .contexts
                    .remove(&attempt)
                    .ok_or(Error::Protocol("spec without context"))?;
                if state.secret_parts.contains_key(&attempt) {
                    return Err(Error::Protocol("spec before secret bundle end"));
                }
                if state.discarded.remove(&attempt) {
                    return Ok(());
                }
                let secrets = state.secret_bundles.remove(&attempt).map_or_else(
                    sentinel_protocol::secrets::DeliveryBundle::empty,
                    |(bundle, length)| {
                        state.secret_bytes = state.secret_bytes.saturating_sub(length);
                        bundle
                    },
                );
                executor.spec_with_secrets(attempt, context, bytes, secrets);
            }
        }
        ServerMessage::SecretBegin {
            attempt,
            fence,
            length,
        } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            let length = length as usize;
            if length == 0
                || length > sentinel_protocol::secrets::MAX_DELIVERY_BYTES
                || state.secret_bytes.saturating_add(length) > MAX_IN_FLIGHT_SECRET_BYTES
                || state.secret_parts.contains_key(&attempt)
                || state.secret_bundles.contains_key(&attempt)
                || state.discarded.contains(&attempt)
                || !state.contexts.contains_key(&attempt)
            {
                return Err(Error::Protocol("secret bundle length or duplicate"));
            }
            if !fence_held(remote, executor, attempt, Fence(fence)) {
                state.discarded.insert(attempt);
                return Ok(());
            }
            state.secret_bytes += length;
            state.secret_parts.insert(
                attempt,
                SecretAssembly {
                    bytes: sentinel_protocol::secrets::SecretBytes::new(Vec::with_capacity(length)),
                    length,
                    fence: Fence(fence),
                    next_seq: 0,
                },
            );
        }
        ServerMessage::SecretChunk {
            attempt,
            fence,
            seq,
            last,
            bytes,
        } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            if bytes.len() > SPEC_CHUNK_BYTES {
                return Err(Error::Protocol("secret chunk size"));
            }
            if state.discarded.contains(&attempt) {
                return Ok(());
            }
            let assembly = state
                .secret_parts
                .get_mut(&attempt)
                .ok_or(Error::Protocol("secret chunk without begin"))?;
            if assembly.fence.0 != fence
                || !fence_held(remote, executor, attempt, Fence(fence))
                || seq != assembly.next_seq
                || assembly.bytes.len().saturating_add(bytes.len()) > assembly.length
            {
                return Err(Error::Protocol("secret chunk order or length"));
            }
            assembly.bytes.extend_from_slice(bytes.as_slice());
            assembly.next_seq += 1;
            if last {
                let assembly = state.secret_parts.remove(&attempt).expect("checked above");
                if assembly.bytes.len() != assembly.length {
                    return Err(Error::Protocol("secret bundle incomplete"));
                }
                let bundle =
                    sentinel_protocol::secrets::DeliveryBundle::decode(assembly.bytes.as_slice())
                        .filter(|bundle| !bundle.is_empty())
                        .ok_or(Error::Protocol("secret bundle invalid"))?;
                state
                    .secret_bundles
                    .insert(attempt, (bundle, assembly.length));
            } else if assembly.bytes.len() == assembly.length {
                return Err(Error::Protocol("secret bundle missing final marker"));
            }
        }
        ServerMessage::Context(wire) => {
            let (attempt, context) = JobContext::from_wire(*wire)?;
            state.contexts.insert(attempt, context);
        }
        ServerMessage::ContextOutputs { attempt, outputs } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            let context = state
                .contexts
                .get_mut(&attempt)
                .ok_or(Error::Protocol("outputs without context"))?;
            append_outputs(&mut context.outputs, outputs)?;
        }
        ServerMessage::ContextUsual { attempt, ms } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            let context = state
                .contexts
                .get_mut(&attempt)
                .ok_or(Error::Protocol("usual time without context"))?;
            context.usual = Some(Duration::from_millis(ms));
        }
        ServerMessage::Handoff { attempt, part } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            remote.handoffs.route(attempt, part);
        }
        ServerMessage::Source { attempt, access } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            if !access.well_formed() {
                return Err(Error::Protocol("source access"));
            }
            let access = access.rebased(UnixMillis::now().0, SOURCE_ACCESS_WINDOW_MS);
            // An unrepresentable instant fails closed: the access is already expired.
            let now = std::time::Instant::now();
            let valid_until = now.checked_add(SOURCE_ACCESS_WINDOW).unwrap_or(now);
            let context = state
                .contexts
                .get_mut(&attempt)
                .ok_or(Error::Protocol("source without context"))?;
            if context.source.replace(access).is_some() {
                return Err(Error::Protocol("duplicate source"));
            }
            context.source_valid_until = Some(valid_until);
        }
        ServerMessage::CheckoutSource {
            attempt,
            index,
            repo,
            revision,
            recorded,
            access,
        } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            if !access.well_formed() || revision.as_deref().is_some_and(|r| !hex_revision(r)) {
                return Err(Error::Protocol("checkout source"));
            }
            let repo = sentinel_core::RepoId::from_bytes(repo)
                .map_err(|_| Error::Protocol("checkout repo"))?;
            let context = state
                .contexts
                .get_mut(&attempt)
                .ok_or(Error::Protocol("checkout source without context"))?;
            // In index order, one frame each, counting from 1 (the run's own checkout is 0): an index that
            // repeats or skips is a protocol error, never a checkout that runs with somebody else's access.
            if index as usize != context.checkouts.len() + 1
                || context.checkouts.len() >= sentinel_protocol::negotiate::MAX_CHECKOUT_SOURCES
            {
                return Err(Error::Protocol("checkout source order"));
            }
            context.checkouts.push(CheckoutSource::at_arrival(
                index, repo, revision, recorded, access,
            ));
        }
        ServerMessage::LogAck { attempt, through } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            executor.log_acked(attempt, through);
        }
        ServerMessage::LogRefused { attempt } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            executor.log_refused(attempt);
        }
        ServerMessage::LogEndAck { attempt } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            executor.log_ended(attempt);
        }
        ServerMessage::ArtifactGrant { attempt, name } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            executor.artifact_granted(attempt, &name);
        }
        ServerMessage::ArtifactVerdict {
            attempt,
            name,
            code,
        } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            // Unpinned after the executor has the verdict, or a frame sent in between would fail as a lost connection.
            let pin = remote.pinned(attempt, &name);
            executor.artifact_verdict(attempt, &name, ArtifactCode::from_u8(code));
            if let Some(pin) = pin {
                remote.unpin(attempt, pin);
            }
        }
        ServerMessage::ArtifactHeld {
            attempt,
            name,
            held,
        } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            if held.len() > MAX_ARTIFACT_ENTRIES {
                return Err(Error::Protocol("artifact held list"));
            }
            executor.artifact_held(attempt, &name, &held);
        }
        ServerMessage::NoSpec { attempt } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            state.specs.remove(&attempt);
            state.contexts.remove(&attempt);
            remote.forget_fence(attempt);
            state.discarded.remove(&attempt);
            if let Some(assembly) = state.secret_parts.remove(&attempt) {
                state.secret_bytes = state.secret_bytes.saturating_sub(assembly.length);
            }
            if let Some((_, length)) = state.secret_bundles.remove(&attempt) {
                state.secret_bytes = state.secret_bytes.saturating_sub(length);
            }
            executor.no_spec(attempt);
        }
        ServerMessage::CacheGrant(grant) => {
            let attempt =
                AttemptId::from_bytes(grant.attempt).map_err(|_| Error::Protocol("id"))?;
            remote.answer(attempt, CacheAnswer::Grant(grant));
        }
        ServerMessage::CacheChunk(chunk) => {
            let attempt =
                AttemptId::from_bytes(chunk.attempt).map_err(|_| Error::Protocol("id"))?;
            remote.answer(attempt, CacheAnswer::Chunk(chunk));
        }
        ServerMessage::CacheEnd(end) => {
            let attempt = AttemptId::from_bytes(end.attempt).map_err(|_| Error::Protocol("id"))?;
            remote.answer(attempt, CacheAnswer::End);
        }
        ServerMessage::CacheRefused(refused) => {
            let attempt =
                AttemptId::from_bytes(refused.attempt).map_err(|_| Error::Protocol("id"))?;
            remote.answer(attempt, CacheAnswer::Refused(refused));
        }
        ServerMessage::CacheCredit { attempt, frames } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            remote.answer(attempt, CacheAnswer::Credit(frames));
        }
        ServerMessage::Welcome { .. }
        | ServerMessage::Reject(_)
        | ServerMessage::Pong { .. }
        | ServerMessage::RunnerOffer(_)
        | ServerMessage::RunnerConfig { .. }
        | ServerMessage::RunnerStop { .. }
        | ServerMessage::Offer(_)
        | ServerMessage::Prefetch { .. }
        | ServerMessage::Exposed(_)
        | ServerMessage::ActivateWindows { .. }
        | ServerMessage::Update { .. }
        | ServerMessage::Cancel { .. } => return Err(Error::Protocol("control message on bulk")),
    }
    Ok(())
}

/// How long a bulk link rests before it asks `until` unprompted. [`BulkDialer::close`] ends the rest.
const BULK_REST: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct BulkDialer {
    addr: SocketAddr,
    host: Host,
    client: tls::Client,
    worker: WorkerId,
    remote: Arc<LinkRemote>,
}

impl BulkDialer {
    pub fn open(&self) -> Result<BulkLink> {
        let socket = TcpStream::connect_timeout(&self.addr, HEARTBEAT_DEADLINE)?;
        let conn = dial_tls(&socket, &self.host, &self.client)?;
        let (tx, rx) = split(conn, socket)?;
        tx.send(&ClientMessage::BulkHello {
            worker: *self.worker.as_bytes(),
        })?;
        self.remote.attach_bulk(tx.clone());
        Ok(BulkLink {
            rx,
            tx,
            worker: self.worker,
            remote: Arc::clone(&self.remote),
        })
    }
}

impl BulkDialer {
    /// Closes the link that is open now. One whose `until` was true before this call does not outlive it: a link
    /// that is attached only later asks before it reads.
    pub fn close(&self) {
        let slot = self.remote.bulk.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(bulk) = &slot.sender {
            bulk.close();
        }
    }
}

pub struct BulkLink {
    rx: Receiver,
    tx: Sender,
    worker: WorkerId,
    remote: Arc<LinkRemote>,
}

impl BulkLink {
    pub fn sender(&self) -> Sender {
        self.tx.clone()
    }

    pub fn worker(&self) -> WorkerId {
        self.worker
    }

    pub fn close(&self) {
        self.tx.close();
    }

    pub fn run(&mut self, executor: &dyn Executor, mut until: impl FnMut() -> bool) -> Result<()> {
        let mut state = Inbound::default();
        let outcome = loop {
            if until() {
                break Ok(());
            }
            match self.rx.recv_timeout::<ServerMessage>(BULK_REST) {
                Ok(None) => continue,
                Ok(Some(message)) => {
                    if let Err(error) =
                        handle_bulk_message(message, executor, &mut state, &self.remote)
                    {
                        break Err(error);
                    }
                }
                Err(error) => break Err(error),
            }
        };
        // Closed first: a frame that finds this connection until it is detached must fail, not vanish into it.
        self.tx.close();
        self.remote.detach_bulk();
        self.remote.router.fail(Some(&self.tx));
        self.remote.handoffs.fail(Some(&self.tx));
        for (attempt, name) in self.remote.stranded(&self.tx) {
            // Nobody refused it: begun again, it takes the connection that is left or the next session.
            executor.artifact_verdict(attempt, &name, ArtifactCode::Interrupted);
        }
        executor.bulk_detached();
        outcome
    }
}

struct SecretAssembly {
    bytes: sentinel_protocol::secrets::SecretBytes,
    length: usize,
    fence: Fence,
    next_seq: u32,
}

#[derive(Default)]
struct Inbound {
    seen: std::collections::HashSet<AttemptId>,
    specs: std::collections::HashMap<AttemptId, (Vec<u8>, usize)>,
    contexts: std::collections::HashMap<AttemptId, JobContext>,
    secret_parts: std::collections::HashMap<AttemptId, SecretAssembly>,
    secret_bundles:
        std::collections::HashMap<AttemptId, (sentinel_protocol::secrets::DeliveryBundle, usize)>,
    secret_bytes: usize,
    discarded: std::collections::HashSet<AttemptId>,
}

fn fence_held(
    remote: &LinkRemote,
    executor: &dyn Executor,
    attempt: AttemptId,
    fence: Fence,
) -> bool {
    remote.has_fence(attempt, fence) || executor.fence_of(attempt) == Some(fence)
}

/// A measured disk figure is re-sent only when it moved by this much or by a sixteenth, so a busy host's
/// byte-by-byte churn is not a profile message per heartbeat.
const DISK_REFRESH_MIN_BYTES: u64 = 256 << 20;

/// The host's load is re-sent once it moved by half a core, the least that changes where a job should go.
const LOAD_REFRESH_NS: u64 = 50_000_000;

fn disk_moved(sent: u64, now: u64) -> bool {
    sent.abs_diff(now) >= disk_slack(sent)
}

/// How far the disk of a worker that stated `sent` can be from that without another word of it.
pub(crate) fn disk_slack(sent: u64) -> u64 {
    DISK_REFRESH_MIN_BYTES.max(sent / 16)
}

/// The key a worker states for the physical host it runs on: identities that state the same key are charged
/// against one machine. It is the machine id joined with this boot's id, so a cloned image that kept the
/// original's `/etc/machine-id` is its own host (its kernel boots with its own id), and a machine without a
/// machine id (a minimal container) is still one host for every identity on its kernel. A reboot changes the
/// key, and every identity of the machine restarts with it. All zeros when neither file can be read.
pub fn host_id() -> [u8; 16] {
    let read = |paths: &[&str]| {
        paths.iter().find_map(|path| {
            let text = std::fs::read_to_string(path).ok()?;
            let text = text.trim();
            (!text.is_empty()).then(|| text.to_owned())
        })
    };
    host_id_from(
        read(&["/etc/machine-id", "/var/lib/dbus/machine-id"]).as_deref(),
        read(&["/proc/sys/kernel/random/boot_id"]).as_deref(),
    )
}

/// What [`host_id`] makes of the two files. Without either the worker states no host and is accounted for alone.
pub fn host_id_from(machine: Option<&str>, boot: Option<&str>) -> [u8; 16] {
    let mut out = [0u8; 16];
    let digest = match (machine, boot) {
        (Some(machine), Some(boot)) => {
            let mut hasher = blake3::Hasher::new_derive_key("sentinel host id machine+boot v1");
            hasher.update(&(machine.len() as u64).to_le_bytes());
            hasher.update(machine.as_bytes());
            hasher.update(boot.as_bytes());
            hasher.finalize()
        }
        (Some(machine), None) => blake3::hash(machine.as_bytes()),
        (None, Some(boot)) => {
            let mut hasher = blake3::Hasher::new_derive_key("sentinel host id boot v1");
            hasher.update(boot.as_bytes());
            hasher.finalize()
        }
        (None, None) => return out,
    };
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

#[cfg(test)]
mod tests {
    use std::{assert_matches, net::TcpListener, thread};

    use sentinel_auth::secret::Digest;
    use sentinel_protocol::cache::Trust;

    use super::*;
    use crate::session::tests::{MAX, answer, context, everyone, hello_range, tls_pair};

    #[test]
    fn an_announced_heartbeat_interval_is_clamped() {
        assert_eq!(clamp_heartbeat(0), HEARTBEAT_MIN_INTERVAL);
        assert_eq!(clamp_heartbeat(1), HEARTBEAT_MIN_INTERVAL);
        assert_eq!(clamp_heartbeat(5_000), HEARTBEAT_INTERVAL);
        assert_eq!(clamp_heartbeat(u32::MAX), HEARTBEAT_MAX_INTERVAL);
    }

    #[test]
    fn a_measured_disk_is_resent_only_when_it_moved_enough() {
        const GIB: u64 = 1 << 30;
        assert!(!disk_moved(100 * GIB, 100 * GIB + (1 << 20)));
        assert!(!disk_moved(100 * GIB, 100 * GIB - 5 * GIB));
        assert!(disk_moved(100 * GIB, 100 * GIB - 7 * GIB));
        assert!(disk_moved(100 * GIB, 100 * GIB + 7 * GIB));
        assert!(!disk_moved(2 * GIB, 2 * GIB - (200 << 20)));
        assert!(disk_moved(2 * GIB, 2 * GIB - (300 << 20)));
        assert!(disk_moved(0, GIB));
    }

    #[test]
    fn a_host_key_separates_clones_and_joins_identities_on_one_boot() {
        let machine = Some("0123456789abcdef0123456789abcdef");
        let one = host_id_from(machine, Some("boot-a"));
        // Identities of one machine in one boot state the same key.
        assert_eq!(one, host_id_from(machine, Some("boot-a")));
        // A clone keeps the machine id but boots its own kernel.
        assert_ne!(one, host_id_from(machine, Some("boot-b")));
        // A container may show only one of the two, and neither alone collides with the other or with the joined key.
        let keys = [
            one,
            host_id_from(machine, None),
            host_id_from(None, Some("boot-a")),
        ];
        assert!(keys.iter().all(|k| *k != [0u8; 16]));
        assert_ne!(keys[0], keys[1]);
        assert_ne!(keys[0], keys[2]);
        assert_ne!(keys[1], keys[2]);
        // Nothing readable is the unreported host, never a shared key.
        assert_eq!(host_id_from(None, None), [0u8; 16]);
        // The joined key cannot be forged by moving bytes between the two ids.
        assert_ne!(
            host_id_from(Some("ab"), Some("c")),
            host_id_from(Some("a"), Some("bc"))
        );
    }

    struct Awaiting {
        attempt: AttemptId,
        fence: Fence,
        delivered: std::sync::Mutex<Vec<(AttemptId, usize)>>,
    }
    impl Executor for Awaiting {
        fn offered(&self, _: &Offer) -> bool {
            true
        }
        fn stop(&self, _: AttemptId) {}
        fn cancel(&self, _: AttemptId) {}
        fn held(&self) -> Vec<AttemptId> {
            vec![self.attempt]
        }
        fn renewed(&self, _: UnixMillis) {}
        fn attached(&self, _: Reporter) {}
        fn detached(&self) {}
        fn spec(&self, attempt: AttemptId, _: JobContext, _: Vec<u8>) {
            self.delivered.lock().unwrap().push((attempt, 0));
        }
        fn spec_with_secrets(
            &self,
            attempt: AttemptId,
            _: JobContext,
            _: Vec<u8>,
            secrets: sentinel_protocol::secrets::DeliveryBundle,
        ) {
            self.delivered
                .lock()
                .unwrap()
                .push((attempt, secrets.values.len()));
        }
        fn fence_of(&self, attempt: AttemptId) -> Option<Fence> {
            (attempt == self.attempt).then_some(self.fence)
        }
        fn no_spec(&self, _: AttemptId) {}
        fn log_acked(&self, _: AttemptId, _: u64) {}
        fn log_refused(&self, _: AttemptId) {}
    }

    fn secret_answer(attempt: AttemptId, fence: u64) -> Vec<ServerMessage> {
        use sentinel_protocol::secrets::{
            DeliveryBundle, DeliveryTarget, DeliveryValue, SecretBytes, TargetKind,
        };
        let bundle = DeliveryBundle {
            values: vec![DeliveryValue::new(b"token-value".to_vec())],
            targets: vec![DeliveryTarget {
                step: 0,
                name: "TOKEN".into(),
                value: 0,
                target: TargetKind::Environment,
            }],
        };
        let payload = bundle.encode().unwrap();
        vec![
            ServerMessage::Context(Box::new(context(Trust::Protected).to_wire(attempt))),
            ServerMessage::SecretBegin {
                attempt: *attempt.as_bytes(),
                fence,
                length: payload.len() as u32,
            },
            ServerMessage::SecretChunk {
                attempt: *attempt.as_bytes(),
                fence,
                seq: 0,
                last: true,
                bytes: SecretBytes::copy_from(payload.as_slice()),
            },
            ServerMessage::Spec {
                attempt: *attempt.as_bytes(),
                seq: 0,
                last: true,
                bytes: b"spec".to_vec(),
            },
        ]
    }

    #[test]
    fn a_secret_transfer_survives_a_new_session_between_ack_and_spec() {
        let (control, _peer) = tls_pair();
        let remote = LinkRemote {
            control,
            bulk: Mutex::new(BulkSlot::default()),
            fences: Mutex::new(HashMap::new()),
            router: Router::default(),
            handoffs: Router::default(),
            artifacts: Mutex::default(),
            copies: true,
            credits: true,
        };
        let attempt = AttemptId::new();
        let executor = Awaiting {
            attempt,
            fence: Fence(7),
            delivered: std::sync::Mutex::new(Vec::new()),
        };
        let mut state = Inbound::default();
        for message in secret_answer(attempt, 7) {
            handle_bulk_message(message, &executor, &mut state, &remote).unwrap();
        }
        assert_eq!(*executor.delivered.lock().unwrap(), vec![(attempt, 1)]);
        assert_eq!(state.secret_bytes, 0);

        executor.delivered.lock().unwrap().clear();
        for message in secret_answer(attempt, 6) {
            handle_bulk_message(message, &executor, &mut state, &remote).unwrap();
        }
        assert!(executor.delivered.lock().unwrap().is_empty());
        assert!(state.discarded.is_empty() && state.contexts.is_empty());
        assert_eq!(state.secret_bytes, 0);
    }

    struct Silent;

    impl Executor for Silent {
        fn offered(&self, _: &Offer) -> bool {
            false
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

    /// A controller that welcomes a worker at `protocol` and then pushes `script`: what a broken one sends,
    /// and what the worker must end the session over.
    fn pushing_controller(
        protocol: u16,
        script: Vec<ServerMessage>,
    ) -> (SocketAddr, Digest, thread::JoinHandle<()>) {
        let identity = crate::identity::Identity::generate("pushing").unwrap();
        let pin = identity.fingerprint();
        let server = crate::tls::server(identity, everyone()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let pushed = thread::spawn(move || {
            let Ok((socket, _)) = listener.accept() else {
                return;
            };
            let Ok(conn) = answer(&server, &socket) else {
                return;
            };
            let Ok((tx, mut rx)) = split(conn, socket) else {
                return;
            };
            if rx.recv::<ClientMessage>(HEARTBEAT_DEADLINE).is_err() {
                return;
            }
            let welcome = ServerMessage::Welcome {
                worker: *WorkerId::new().as_bytes(),
                negotiated: Negotiated {
                    protocol: sentinel_protocol::negotiate::ProtocolVersion(protocol),
                    capabilities: sentinel_protocol::negotiate::Capabilities::REQUIRED
                        .union(sentinel_protocol::negotiate::Capabilities::OS_LINUX),
                    arch: sentinel_protocol::negotiate::Arch::X86_64,
                },
                heartbeat_interval_ms: HEARTBEAT_INTERVAL.as_millis() as u32,
            };
            if tx.send(&welcome).is_err() {
                return;
            }
            for message in script {
                if tx.send(&message).is_err() {
                    return;
                }
            }
            // Hold the connection until the worker ends it, so a slow test peer cannot make the worker see a close.
            while let Ok(Some(_)) = rx.recv_timeout::<ClientMessage>(HEARTBEAT_DEADLINE) {}
        });
        (addr, pin, pushed)
    }

    /// How one worker session against that controller ended.
    fn worker_outcome(protocol: u16, script: Vec<ServerMessage>) -> Error {
        let (addr, pin, pushed) = pushing_controller(protocol, script);
        let client =
            crate::tls::client(crate::identity::Identity::generate("w").unwrap(), pin).unwrap();
        let outcome = match connect(
            &addr.into(),
            &Dialed::default(),
            &client,
            WorkerId::new(),
            hello_range(1, MAX),
            Capacity {
                cpu_millis: 1_000,
                memory_bytes: 1 << 30,
            },
        ) {
            Ok(mut link) => link.run(&Silent, || false),
            Err(error) => Err(error),
        };
        let _ = pushed.join();
        outcome.expect_err("the worker ended the session over what it was sent")
    }

    #[test]
    fn a_controller_that_gives_no_credit_is_sent_no_copy() {
        use sentinel_cache::remote::{Refusal, Remote, Upload};

        let before = sentinel_protocol::negotiate::CACHE_CREDIT.0 - 1;
        let (addr, pin, pushed) = pushing_controller(before, Vec::new());
        let client =
            crate::tls::client(crate::identity::Identity::generate("w").unwrap(), pin).unwrap();
        let link = connect(
            &addr.into(),
            &Dialed::default(),
            &client,
            WorkerId::new(),
            hello_range(1, MAX),
            Capacity {
                cpu_millis: 1_000,
                memory_bytes: 1 << 30,
            },
        )
        .unwrap();
        let upload = Upload {
            attempt: *AttemptId::new().as_bytes(),
            tenant: [1; 16],
            repo: [1; 16],
            class: 0,
            trust: 0,
            os: sentinel_cache::remote::OS_LINUX,
            arch: sentinel_cache::remote::ARCH_X86_64,
            toolchain: [0; 32],
            name: "deps".into(),
            key: "key".into(),
            total: 4,
        };
        let deadline = Instant::now() + HEARTBEAT_DEADLINE;
        assert_eq!(
            link.remote.offer(&upload, deadline, &mut &b"deps"[..]),
            Err(Refusal::Denied)
        );
        assert!(Instant::now() < deadline, "it was asked");
        drop(link);
        let _ = pushed.join();
    }

    #[test]
    fn a_pong_out_of_sequence_ends_the_worker_session() {
        let error = worker_outcome(
            MAX,
            vec![ServerMessage::Pong {
                seq: u64::MAX,
                lease_until_ms: 0,
                stop: Vec::new(),
                cancel: Vec::new(),
            }],
        );
        assert_matches!(&error, Error::Protocol(what) if *what == "pong sequence", "{error}");
    }

    #[test]
    fn a_prefetch_past_the_bound_ends_the_worker_session() {
        let hint = |count: usize| ServerMessage::Prefetch {
            images: vec!["alpine@sha256:0".into(); count],
        };
        let over = worker_outcome(MAX, vec![hint(MAX_PREFETCH_IMAGES + 1)]);
        assert_matches!(&over, Error::Protocol(what) if *what == "prefetch hint", "{over}");
        let long = worker_outcome(
            MAX,
            vec![ServerMessage::Prefetch {
                images: vec!["a".repeat(MAX_PREFETCH_REFERENCE_BYTES + 1)],
            }],
        );
        assert_matches!(&long, Error::Protocol(what) if *what == "prefetch hint", "{long}");
    }

    #[test]
    fn an_empty_cancel_push_ends_the_worker_session() {
        let error = worker_outcome(
            MAX,
            vec![ServerMessage::Cancel {
                attempts: Vec::new(),
            }],
        );
        assert_matches!(&error, Error::Protocol(what) if *what == "cancel push", "{error}");
    }
}
