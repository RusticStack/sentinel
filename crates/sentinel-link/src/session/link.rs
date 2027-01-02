//! The worker's end: it dials the controller, keeps the beat, and hands what arrives to the executor.

use std::{
    collections::HashMap,
    net::{SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use sentinel_core::{RunnerLeaseId, UnixMillis, WorkerId};
use sentinel_protocol::{
    limits::MAX_LIST_ITEMS,
    negotiate::{
        CACHE_CREDIT, FETCH_CREDIT, Hello, MAX_CANCEL_PUSH, MAX_PREFETCH_IMAGES,
        MAX_PREFETCH_REFERENCE_BYTES, Negotiated, Profile,
    },
};

use super::{
    HEARTBEAT_DEADLINE, HEARTBEAT_INTERVAL, HEARTBEAT_MAX_INTERVAL, HEARTBEAT_MIN_INTERVAL,
    messages::{
        Capacity, ClientMessage, MAX_RUNNER_CONFIG_BYTES, Offer, ServerMessage, TransportStats,
    },
    remote::{BulkSlot, LinkRemote, Router},
    serve::ids,
    transport::{Receiver, Sender, configure, handshake, split},
};
use crate::{
    Error, Result,
    address::{Dialed, Endpoint, Host},
    tls,
};

mod bulk;
mod executor;
mod host;
mod inbound;
mod reporter;
mod stated;

pub use bulk::{BulkDialer, BulkLink};
pub use executor::Executor;
pub use host::{host_id, host_id_from};
use inbound::{Inbound, handle_bulk_message};
pub use reporter::Reporter;
pub use stated::LoadSource;
#[cfg(feature = "controller")]
pub(crate) use stated::disk_slack;

fn clamp_heartbeat(announced_ms: u32) -> Duration {
    Duration::from_millis(u64::from(announced_ms))
        .clamp(HEARTBEAT_MIN_INTERVAL, HEARTBEAT_MAX_INTERVAL)
}

const TRANSPORT_BEATS: u64 = 12;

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
        | ServerMessage::Update(_)
        | ServerMessage::ContextUsual { .. } => Err(Error::Protocol("message before welcome")),
    }
}

impl Link {
    pub fn heartbeat_interval(&self) -> Duration {
        self.interval
    }

    pub fn report_transport(&mut self, stats: &TransportStats) -> Result<()> {
        self.transport = Some(stats.clone());
        self.tx.send(&ClientMessage::Transport(stats.clone()))
    }

    pub fn bytes(&self) -> (u64, u64) {
        self.tx.bytes()
    }

    pub fn set_remote_cache(&mut self, enabled: bool) {
        self.remote_cache = enabled;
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
            ServerMessage::Update(request) => {
                executor.update(request);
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

#[cfg(test)]
mod tests {
    use std::{assert_matches, net::TcpListener, thread};

    use sentinel_auth::secret::Digest;
    use sentinel_core::AttemptId;

    use super::*;
    use crate::session::{
        messages::JobContext,
        tests::{MAX, answer, everyone, hello_range},
    };

    #[test]
    fn an_announced_heartbeat_interval_is_clamped() {
        assert_eq!(clamp_heartbeat(0), HEARTBEAT_MIN_INTERVAL);
        assert_eq!(clamp_heartbeat(1), HEARTBEAT_MIN_INTERVAL);
        assert_eq!(clamp_heartbeat(5_000), HEARTBEAT_INTERVAL);
        assert_eq!(clamp_heartbeat(u32::MAX), HEARTBEAT_MAX_INTERVAL);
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
