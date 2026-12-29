//! The messages of a worker's session and the two ends that exchange them.
//!
//! A session is one or two TLS connections of one worker. A frame is a big-endian `u32` length and one encoded message;
//! the length is checked against [`MAX_CONTROL_MESSAGE_BYTES`] before anything is allocated. Once a release exists, a
//! message never gains a field and a variant is only appended, and a new one is sent only to a peer that negotiated the
//! protocol version it came with.
//!
//! **Opening.** The worker sends its [`Hello`] with its identifier and is answered with the negotiated version or a
//! [`Rejection`]. TLS handshake and hello share one absolute [`HANDSHAKE_DEADLINE`], so a peer that drips bytes gains
//! nothing.
//!
//! **Control and bulk.** The first connection is the control connection: beats, offers, acknowledgements, reports. The
//! second carries logs, specs, artifacts and cache objects, and is attached only while the same certificate has a live
//! control session. Each has its own TLS state and lock, so no amount of bulk data can delay a beat. Bulk messages are also
//! accepted on the control connection, for as long as the second one cannot be had; a control message on the bulk
//! connection ends it. An artifact, a transfer or a handoff stays on the connection it began on. When the bulk connection
//! is lost, a log goes back to its last acknowledged frame before it goes on.
//!
//! **Beats.** The worker pings every [`HEARTBEAT_INTERVAL`] with the attempts it holds. The answer renews their leases and
//! names those it must stop. Whichever end hears nothing for [`HEARTBEAT_DEADLINE`] gives the session up as
//! [`Error::Lost`]. A lease outlasts that by design, so work survives a reconnect. A write that blocks as long also ends
//! the session, and the dispatcher waits at most [`DISPATCH_WRITE_BOUND`] for a peer that does not read.
//!
//! **Errors on the wire** are fixed strings. A controller's store or path never reaches a worker.

use std::{
    collections::{HashMap, VecDeque},
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, Receiver as Channel, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_auth::secret::Digest;
use sentinel_cache::remote::{Chunk, End, Grant, Need, Push, Refusal, Refused, Serving, Upload};
use sentinel_core::{
    AttemptId, Event, FailureClass, Fence, JobId, Outcome, RepoId, RunId, RunnerLeaseId, TenantId,
    UnixMillis, WorkerId,
};
use sentinel_pipeline::EventValues;
use sentinel_protocol::{
    bytes::Borrowed,
    cache::Trust,
    limits::{
        MAX_API_BODY_BYTES, MAX_ARTIFACT_BYTES, MAX_ARTIFACT_CHUNK_BYTES, MAX_ARTIFACT_ENTRIES,
        MAX_ARTIFACT_NAME_BYTES, MAX_ARTIFACT_OFFER_ENTRIES, MAX_ARTIFACT_PATH_BYTES,
        MAX_CONTROL_MESSAGE_BYTES, MAX_LIST_ITEMS, MAX_LOG_FRAME_BYTES,
    },
    logs::{Frame, MAX_GAPS, Stream},
    negotiate::{
        Hello, MAX_CANCEL_PUSH, MAX_PREFETCH_IMAGES, MAX_PREFETCH_REFERENCE_BYTES, Negotiated,
        Profile, Rejected,
    },
    summary::MAX_SUMMARY_BYTES,
};
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    address::{Dialed, Endpoint, Host},
    codec,
    identity::fingerprint_of,
    tls,
};

pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
pub const HEARTBEAT_DEADLINE: Duration = Duration::from_secs(15);
pub const HEARTBEAT_MIN_INTERVAL: Duration = Duration::from_secs(1);
pub const HEARTBEAT_MAX_INTERVAL: Duration = Duration::from_millis(7_500);
const _: () = assert!(HEARTBEAT_MAX_INTERVAL.as_millis() * 2 <= HEARTBEAT_DEADLINE.as_millis());

fn clamp_heartbeat(announced_ms: u32) -> Duration {
    Duration::from_millis(u64::from(announced_ms))
        .clamp(HEARTBEAT_MIN_INTERVAL, HEARTBEAT_MAX_INTERVAL)
}
const TLS_READ_BYTES: usize = 16 * 1024 + 512;
pub const SPEC_CHUNK_BYTES: usize = 48 * 1024;
/// The largest runner-mode just-in-time configuration a frame carries. GitHub's is a few kilobytes;
/// the bound is what stops a broken answer from becoming a frame nobody could write.
pub const MAX_RUNNER_CONFIG_BYTES: usize = 65_536;
pub const MAX_SPEC_BYTES: usize = MAX_API_BODY_BYTES;
const MAX_IN_FLIGHT_SECRET_BYTES: usize = 8 * sentinel_protocol::secrets::MAX_DELIVERY_BYTES;
pub const MAX_CACHE_CHUNK_BYTES: usize = sentinel_protocol::limits::MAX_CACHE_CHUNK_BYTES;
const _: () =
    assert!(SPEC_CHUNK_BYTES + 128 <= sentinel_protocol::limits::MAX_CONTROL_MESSAGE_BYTES);
const MAX_CACHE_TRANSFERS: usize = 4;
const UPLOAD_IDLE: Duration = Duration::from_secs(60);
const TRANSPORT_BEATS: u64 = 12;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportStats {
    pub rtt_ns: Option<u64>,
    pub reconnects: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
}

/// How busy the host has been since the last call, as `Availability::load_ns` counts it: busy CPU time per 100 ms.
/// `None` when there is nothing to compare with yet.
pub type LoadSource = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capacity {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
}

/// What a worker sends. Postcard numbers variants by position, so from the first release on a variant is only ever
/// appended.
#[derive(Debug, Serialize, Deserialize)]
pub enum ClientMessage {
    /// The first frame of the control connection.
    Hello {
        hello: Hello,
        worker: [u8; 16],
        capacity: Capacity,
    },
    /// The first frame of a bulk connection.
    BulkHello {
        worker: [u8; 16],
    },
    Profile(Profile),
    Transport(TransportStats),
    Ping {
        seq: u64,
        held: Vec<[u8; 16]>,
    },
    Bye,

    Ack {
        attempt: [u8; 16],
        fence: u64,
    },
    Decline {
        attempt: [u8; 16],
        fence: u64,
    },
    NeedSpec {
        attempt: [u8; 16],
    },
    Report {
        attempt: [u8; 16],
        fence: u64,
        event: WireEvent,
        summary: Option<Vec<u8>>,
    },
    Abandon {
        attempt: [u8; 16],
        fence: u64,
    },

    Log {
        attempt: [u8; 16],
        seq: u64,
        step: u32,
        stream: u8,
        #[serde(with = "sentinel_protocol::bytes")]
        bytes: Vec<u8>,
    },
    LogEnd {
        attempt: [u8; 16],
        last_seq: u64,
        gaps: Vec<(u64, u64)>,
    },

    ArtifactBegin {
        attempt: [u8; 16],
        name: String,
    },
    /// What the artifact will carry, by content, before any body travels.
    ArtifactOffer {
        attempt: [u8; 16],
        name: String,
        entries: Vec<Offered>,
        last: bool,
    },
    ArtifactFile {
        attempt: [u8; 16],
        path: String,
        len: u64,
        mode: u32,
    },
    ArtifactData {
        attempt: [u8; 16],
        seq: u32,
        #[serde(with = "sentinel_protocol::bytes")]
        bytes: Vec<u8>,
    },
    ArtifactEnd {
        attempt: [u8; 16],
        name: String,
    },
    ArtifactAbsent {
        attempt: [u8; 16],
        name: String,
        reason: u8,
    },

    /// One artifact of a job this attempt needs, by its producing job and name.
    HandoffNeed {
        attempt: [u8; 16],
        from: String,
        artifact: String,
    },
    /// How many more frames of the attempt's handoff the worker has room for, beyond `HANDOFF_WINDOW` at the start.
    /// Zero ends the stream.
    HandoffCredit {
        attempt: [u8; 16],
        frames: u32,
    },

    CacheNeed(Need),
    CacheOffer(Upload),
    CachePush(Push),
    CachePushEnd(End),
    CacheCancel {
        attempt: [u8; 16],
    },

    /// Whether this worker takes a runner lease. A refusal costs nothing: no configuration has been asked of GitHub
    /// yet.
    RunnerAck {
        lease: [u8; 16],
        accepted: bool,
    },
    /// Nothing of the lease's sandbox is left on this worker, or it never started one: the lease is over.
    RunnerEnded {
        lease: [u8; 16],
    },
    /// Every runner lease this worker holds, sent with each heartbeat by a worker that serves runner mode. A
    /// lease the controller counts and this does not name is over; one it names and the controller does not
    /// count is stopped.
    RunnerHeld {
        leases: Vec<[u8; 16]>,
    },
    /// The job's outcome, from a worker that still has to put away what the job left. The attempt's reservation stays
    /// until `Settled`, or until a heartbeat does not name the attempt.
    Verdict {
        attempt: [u8; 16],
        fence: u64,
        event: WireEvent,
        summary: Option<Vec<u8>>,
    },
    /// Nothing of an attempt whose verdict was sent is left on this worker. `settlement` is an encoded
    /// `summary::Settlement`.
    Settled {
        attempt: [u8; 16],
        fence: u64,
        settlement: Option<Vec<u8>>,
    },
}

struct LogRef<'a> {
    attempt: &'a [u8; 16],
    seq: u64,
    step: u32,
    stream: u8,
    bytes: &'a [u8],
}

const LOG_VARIANT: u32 = 11;

struct PushRef<'a> {
    attempt: &'a [u8; 16],
    offset: u64,
    bytes: &'a [u8],
}

const CACHE_PUSH_VARIANT: u32 = 23;

impl Serialize for PushRef<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        struct Body<'b>(&'b PushRef<'b>);
        impl Serialize for Body<'_> {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                let mut s = serializer.serialize_struct("Push", 3)?;
                s.serialize_field("attempt", self.0.attempt)?;
                s.serialize_field("offset", &self.0.offset)?;
                s.serialize_field("bytes", &Borrowed(self.0.bytes))?;
                s.end()
            }
        }
        serializer.serialize_newtype_variant(
            "ClientMessage",
            CACHE_PUSH_VARIANT,
            "CachePush",
            &Body(self),
        )
    }
}

impl Serialize for LogRef<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStructVariant;
        let mut s = serializer.serialize_struct_variant("ClientMessage", LOG_VARIANT, "Log", 5)?;
        s.serialize_field("attempt", self.attempt)?;
        s.serialize_field("seq", &self.seq)?;
        s.serialize_field("step", &self.step)?;
        s.serialize_field("stream", &self.stream)?;
        s.serialize_field("bytes", &Borrowed(self.bytes))?;
        s.end()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireEvent {
    PreparationStarted,
    StepsStarted,
    FinalizationStarted,
    Passed,
    AllowedFailure,
    Failed(u8),
}

impl WireEvent {
    pub fn from_event(event: Event) -> Option<WireEvent> {
        Some(match event {
            Event::PreparationStarted => WireEvent::PreparationStarted,
            Event::StepsStarted => WireEvent::StepsStarted,
            Event::FinalizationStarted => WireEvent::FinalizationStarted,
            Event::Passed => WireEvent::Passed,
            Event::AllowedFailure => WireEvent::AllowedFailure,
            Event::Failed(class) => WireEvent::Failed(class as u8),
            _ => return None,
        })
    }

    pub fn to_event(self) -> Result<Event> {
        Ok(match self {
            WireEvent::PreparationStarted => Event::PreparationStarted,
            WireEvent::StepsStarted => Event::StepsStarted,
            WireEvent::FinalizationStarted => Event::FinalizationStarted,
            WireEvent::Passed => Event::Passed,
            WireEvent::AllowedFailure => Event::AllowedFailure,
            WireEvent::Failed(code) => Event::Failed(match code {
                0 => FailureClass::CommandFailed,
                1 => FailureClass::CommandSignaled,
                2 => FailureClass::OutOfMemory,
                3 => FailureClass::ExecutionTimeout,
                5 => FailureClass::Canceled,
                6 => FailureClass::Preparation,
                10 => FailureClass::Publication,
                11 => FailureClass::Runtime,
                13 => FailureClass::ArtifactMissing,
                _ => return Err(Error::Protocol("failure class")),
            }),
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WireOffer {
    pub attempt: [u8; 16],
    pub tenant: [u8; 16],
    pub run: [u8; 16],
    pub job: [u8; 16],
    pub fence: u64,
    pub lease_until_ms: i64,
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub image_digest: String,
    pub image_platform: String,
    pub job_index: u32,
}

/// What the controller sends; the rule for variants is `ClientMessage`'s.
#[derive(Debug, Serialize, Deserialize)]
pub enum ServerMessage {
    Welcome {
        worker: [u8; 16],
        negotiated: Negotiated,
        heartbeat_interval_ms: u32,
    },
    Reject(Rejection),
    Pong {
        seq: u64,
        lease_until_ms: i64,
        stop: Vec<[u8; 16]>,
        cancel: Vec<[u8; 16]>,
    },
    /// Cancellation pushed when it commits; the heartbeat's `cancel` still repeats it.
    Cancel {
        attempts: Vec<[u8; 16]>,
    },
    Prefetch {
        images: Vec<String>,
    },
    /// Whether other people can get root on the worker's machine: first of all after the welcome, and on every change.
    /// Said again unchanged it asks for the free disk as it is now, which a worker from before that takes for nothing.
    Exposed(bool),

    Offer(WireOffer),
    NoSpec {
        attempt: [u8; 16],
    },
    Context(Box<WireContext>),
    /// Some of the outputs that belong to the context sent just before, by producing job and name: all of them need
    /// not fit one frame. They are plain text and public within the tenant, so nothing redacts them.
    ContextOutputs {
        attempt: [u8; 16],
        outputs: Vec<(String, String, String)>,
    },
    Source {
        attempt: [u8; 16],
        access: sentinel_protocol::source::Access,
    },
    /// One additional checkout of the attempt's job: the checkout's index in the job's spec, the repository the
    /// worker's mirror is keyed by, the revision the controller resolved for it and the access that fetch runs under.
    /// One frame per checkout, in index order, after the context and ahead of the spec. The repositories of the job's
    /// private submodules follow, without a revision: the commit that names a submodule decides that.
    CheckoutSource {
        attempt: [u8; 16],
        index: u32,
        repo: [u8; 16],
        revision: Option<String>,
        /// True when `revision` is the manifest's recorded one, so a fetch that cannot find it is reported
        /// as a vanished recorded revision rather than an unknown one.
        recorded: bool,
        access: sentinel_protocol::source::Access,
    },
    SecretBegin {
        attempt: [u8; 16],
        fence: u64,
        length: u32,
    },
    SecretChunk {
        attempt: [u8; 16],
        fence: u64,
        seq: u32,
        last: bool,
        bytes: sentinel_protocol::secrets::SecretBytes,
    },
    Spec {
        attempt: [u8; 16],
        seq: u32,
        last: bool,
        #[serde(with = "sentinel_protocol::bytes")]
        bytes: Vec<u8>,
    },

    LogAck {
        attempt: [u8; 16],
        through: u64,
    },
    LogRefused {
        attempt: [u8; 16],
    },
    LogEndAck {
        attempt: [u8; 16],
    },

    ArtifactGrant {
        attempt: [u8; 16],
        name: String,
    },
    /// The offered entries whose bytes this tenant already holds, by index into the offer.
    ArtifactHeld {
        attempt: [u8; 16],
        name: String,
        held: Vec<u32>,
    },
    ArtifactVerdict {
        attempt: [u8; 16],
        name: String,
        code: u8,
    },
    /// One frame of a handoff artifact's stream.
    Handoff {
        attempt: [u8; 16],
        part: sentinel_protocol::handoff::Part,
    },

    CacheGrant(Grant),
    CacheChunk(Chunk),
    CacheEnd(End),
    CacheRefused(Refused),

    /// One ephemeral runner this worker is offered the capacity for. The lease id is minted for this offer and never
    /// reused; the class is the label set it satisfies.
    RunnerOffer(RunnerLeaseWire),
    /// The just-in-time configuration of an accepted runner lease, delivered once. It is a credential: the frame is
    /// wiped after it is sent and never logged.
    RunnerConfig {
        lease: [u8; 16],
        config: sentinel_protocol::secrets::SecretBytes,
    },
    /// Leases to end. The worker removes each sandbox and answers `RunnerEnded` once it is gone.
    RunnerStop {
        leases: Vec<[u8; 16]>,
    },
}

/// A runner lease as the wire states it: what the worker needs to accept or refuse one, and nothing
/// about the job it will run, which GitHub decides later.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerLeaseWire {
    pub lease: [u8; 16],
    /// The class the lease satisfies, as its label spells it.
    pub class: String,
    /// How long the sandbox may run once it has its configuration.
    pub lifetime_secs: u64,
    /// What the sandbox may take: the class's vCPUs and the memory the class reserves.
    pub cpu_millis: u64,
    pub memory_bytes: u64,
}

pub(crate) trait SensitiveFrame {
    fn is_sensitive(&self) -> bool;
}

impl SensitiveFrame for ClientMessage {
    fn is_sensitive(&self) -> bool {
        false
    }
}

impl SensitiveFrame for ServerMessage {
    fn is_sensitive(&self) -> bool {
        matches!(
            self,
            ServerMessage::SecretChunk { .. }
                | ServerMessage::RunnerConfig { .. }
                | ServerMessage::CheckoutSource { .. }
        )
    }
}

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

/// Setuid, setgid and sticky are never carried: an artifact is data, not a privileged executable.
pub const ARTIFACT_MODE_BITS: u32 = 0o777;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactCode {
    Stored,
    NotDeclared,
    /// The worker's own word, never sent: the connection ended before the controller had answered.
    Interrupted,
    Invalid,
    TooLarge,
    Absent,
    CaptureFailed,
    Stale,
    Store,
    /// The tenant is at its hard storage threshold: its caches were evicted first and the artifact was refused
    /// (the row records used, limit and the largest classes).
    QuotaExceeded,
}

impl ArtifactCode {
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Stored => 0,
            Self::NotDeclared => 1,
            Self::Interrupted => 2,
            Self::Invalid => 3,
            Self::TooLarge => 4,
            Self::Absent => 5,
            Self::CaptureFailed => 6,
            Self::Stale => 7,
            Self::Store => 8,
            Self::QuotaExceeded => 9,
        }
    }
    pub fn from_u8(code: u8) -> Self {
        match code {
            0 => Self::Stored,
            1 => Self::NotDeclared,
            3 => Self::Invalid,
            4 => Self::TooLarge,
            5 => Self::Absent,
            6 => Self::CaptureFailed,
            9 => Self::QuotaExceeded,
            _ => Self::Stale,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactReply {
    /// Accepted. The number names this publication: the connection hands it back with every later frame, so a frame
    /// of a publication that is over never reaches the attempt's next one.
    Grant(u64),
    Verdict(ArtifactCode),
}

/// One file an artifact will carry, identified by its content: what a worker offers before a body travels.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offered {
    pub path: String,
    pub digest: [u8; 32],
    pub len: u64,
    pub mode: u32,
}

impl Offered {
    /// The first thing wrong with a batch offered after `after` (the last path already accepted, empty for none).
    /// Paths are strictly increasing because the worker walks them sorted, and a repeated path would make the
    /// manifest ambiguous.
    pub fn invalid<'a>(entries: &'a [Offered], after: &'a str) -> Option<&'static str> {
        if entries.len() > MAX_ARTIFACT_OFFER_ENTRIES {
            return Some("offer entries");
        }
        let mut last = after;
        for entry in entries {
            if entry.path.is_empty() || entry.path.len() > MAX_ARTIFACT_PATH_BYTES {
                return Some("offer path");
            }
            if entry.path.as_str() <= last {
                return Some("offer path order");
            }
            if entry.len > MAX_ARTIFACT_BYTES {
                return Some("offer length");
            }
            last = entry.path.as_str();
        }
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactOfferReply {
    /// Accepted: the offered entries of the whole offer whose bytes this tenant already holds, by index.
    Held(Vec<u32>),
    Verdict(ArtifactCode),
}

/// `trust` is never defaulted: an undecodable byte is a protocol error, not a guessed cache boundary.
#[derive(Serialize, Deserialize)]
pub struct WireContext {
    pub attempt: [u8; 16],
    pub tenant: [u8; 16],
    pub run: [u8; 16],
    pub repo: [u8; 16],
    pub repo_name: String,
    pub job: [u8; 16],
    pub job_name: String,
    pub sha: String,
    pub trust: u8,
    pub cancelled: bool,
    /// The run asked for fresh execution of every reusable task.
    pub reuse_fresh: bool,
    pub needs: Vec<(String, u8)>,
    pub event: EventValues,
    pub storage: [u8; 32],
}

/// Without the storage key.
impl std::fmt::Debug for WireContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireContext")
            .field("attempt", &self.attempt)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobContext {
    pub source: Option<sentinel_protocol::source::Access>,
    /// Worker-local, never on the wire: the monotonic instant at which `source` stops being usable, stamped
    /// when the access arrives. The wall-clock `expires_ms` inside the access can be stepped by the host clock.
    pub source_valid_until: Option<std::time::Instant>,
    /// The job's additional checkouts, in the job spec's declaration order.
    pub checkouts: Vec<CheckoutSource>,
    pub run: RunId,
    pub repo: RepoId,
    pub repo_name: String,
    pub job: JobId,
    pub job_name: String,
    pub sha: String,
    pub event: EventValues,
    pub cancelled: bool,
    pub needs: Vec<(String, Outcome)>,
    pub tenant: TenantId,
    pub trust: Trust,
    /// The declared outputs of the jobs in `needs`, by producing job and name: bounded, plain text, never secrets.
    pub outputs: Vec<(String, String, String)>,
    /// This run asked for fresh execution of every reusable task, so no sealed result may be served to it.
    pub reuse_fresh: bool,
    /// Names what this worker keeps for the tenant. It never reaches the disk.
    pub storage: sentinel_auth::storage::StorageKey,
}

/// A resolved revision as it travels: a full object id, so nothing else can be asked for by name.
fn hex_revision(revision: &str) -> bool {
    (revision.len() == 40 || revision.len() == 64)
        && revision
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// One additional checkout as the attempt holds it: what to fetch, under which access, and — for the
/// error a vanished revision earns — whether the revision is the run's recorded one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckoutSource {
    pub index: u32,
    pub repo: sentinel_core::RepoId,
    /// Absent for the access of a private submodule.
    pub revision: Option<String>,
    pub recorded: bool,
    pub access: sentinel_protocol::source::Access,
    /// This process's monotonic bound, restated when the access arrived. Never sent on the wire.
    pub valid_until: std::time::Instant,
}

impl CheckoutSource {
    /// An attempt's additional checkout, with its access restated on this process's clock: the wall-clock
    /// `expires_ms` a host clock step could move is replaced by one monotonic instant.
    pub fn at_arrival(
        index: u32,
        repo: sentinel_core::RepoId,
        revision: Option<String>,
        recorded: bool,
        access: sentinel_protocol::source::Access,
    ) -> Self {
        let now = std::time::Instant::now();
        Self {
            index,
            repo,
            revision,
            recorded,
            access: access.rebased(UnixMillis::now().0, SOURCE_ACCESS_WINDOW_MS),
            valid_until: now.checked_add(SOURCE_ACCESS_WINDOW).unwrap_or(now),
        }
    }
}

pub const SOURCE_ACCESS_WINDOW_MS: i64 = 12 * 60 * 1000;
const SOURCE_ACCESS_WINDOW: std::time::Duration =
    std::time::Duration::from_millis(SOURCE_ACCESS_WINDOW_MS as u64);

const fn outcome_code(outcome: Outcome) -> u8 {
    match outcome {
        Outcome::Passed => 0,
        Outcome::Skipped => 1,
        Outcome::AllowedFailure => 2,
        Outcome::Canceled => 3,
        Outcome::TimedOut => 4,
        Outcome::Failed => 5,
        Outcome::InfraFailed => 6,
    }
}

const fn outcome_from_code(code: u8) -> Option<Outcome> {
    Some(match code {
        0 => Outcome::Passed,
        1 => Outcome::Skipped,
        2 => Outcome::AllowedFailure,
        3 => Outcome::Canceled,
        4 => Outcome::TimedOut,
        5 => Outcome::Failed,
        6 => Outcome::InfraFailed,
        _ => return None,
    })
}

impl JobContext {
    /// Everything but the outputs, which travel in frames of their own.
    pub(crate) fn to_wire(&self, attempt: AttemptId) -> WireContext {
        WireContext {
            attempt: *attempt.as_bytes(),
            tenant: *self.tenant.as_bytes(),
            run: *self.run.as_bytes(),
            repo: *self.repo.as_bytes(),
            repo_name: self.repo_name.clone(),
            job: *self.job.as_bytes(),
            job_name: self.job_name.clone(),
            sha: self.sha.clone(),
            trust: self.trust.to_u8(),
            cancelled: self.cancelled,
            reuse_fresh: self.reuse_fresh,
            needs: self
                .needs
                .iter()
                .map(|(name, outcome)| (name.clone(), outcome_code(*outcome)))
                .collect(),
            event: self.event.clone(),
            storage: self.storage.to_bytes(),
        }
    }

    fn from_wire(wire: WireContext) -> Result<(AttemptId, JobContext)> {
        Ok((
            AttemptId::from_bytes(wire.attempt).map_err(|_| Error::Protocol("id"))?,
            JobContext {
                source: None,
                source_valid_until: None,
                checkouts: Vec::new(),
                run: RunId::from_bytes(wire.run).map_err(|_| Error::Protocol("id"))?,
                repo: RepoId::from_bytes(wire.repo).map_err(|_| Error::Protocol("id"))?,
                repo_name: wire.repo_name,
                job: JobId::from_bytes(wire.job).map_err(|_| Error::Protocol("id"))?,
                job_name: wire.job_name,
                sha: wire.sha,
                event: wire.event,
                cancelled: wire.cancelled,
                needs: decode_needs(wire.needs)?,
                tenant: TenantId::from_bytes(wire.tenant).map_err(|_| Error::Protocol("id"))?,
                trust: Trust::from_u8(wire.trust).ok_or(Error::Protocol("trust"))?,
                outputs: Vec::new(),
                reuse_fresh: wire.reuse_fresh,
                storage: sentinel_auth::storage::StorageKey::from_bytes(wire.storage),
            },
        ))
    }
}

/// Adds a frame of outputs to a context: at most every job in `needs` at its declared maximum, each value at the
/// schema's own bound. Outputs past this did not come from a controller this worker talks to, and are refused as a
/// whole.
fn append_outputs(
    held: &mut Vec<(String, String, String)>,
    more: Vec<(String, String, String)>,
) -> Result<()> {
    use sentinel_protocol::summary::{MAX_OUTPUT_RECORD_BYTES, MAX_OUTPUT_RECORDS};
    if held.len() + more.len() > MAX_LIST_ITEMS * MAX_OUTPUT_RECORDS {
        return Err(Error::Protocol("outputs list"));
    }
    if more
        .iter()
        .any(|(job, name, value)| job.len() + name.len() + value.len() > MAX_OUTPUT_RECORD_BYTES)
    {
        return Err(Error::Protocol("output size"));
    }
    held.extend(more);
    Ok(())
}

fn decode_needs(wire: Vec<(String, u8)>) -> Result<Vec<(String, Outcome)>> {
    if wire.len() > MAX_LIST_ITEMS {
        return Err(Error::Protocol("needs list"));
    }
    let mut needs = Vec::with_capacity(wire.len());
    for (name, code) in wire {
        needs.push((
            name,
            outcome_from_code(code).ok_or(Error::Protocol("outcome"))?,
        ));
    }
    Ok(needs)
}

/// Sends a job's context, its outputs in as many frames as they need: a job that depends on many others can be owed
/// more of them than one frame holds.
pub fn send_context(sender: &Sender, context: &mut JobContext, attempt: AttemptId) -> Result<()> {
    sender.send(&ServerMessage::Context(Box::new(context.to_wire(attempt))))?;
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub attempt: AttemptId,
    pub tenant: TenantId,
    pub run: RunId,
    pub job: JobId,
    pub fence: Fence,
    pub lease_until: UnixMillis,
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub image_digest: String,
    pub image_platform: String,
    pub job_index: u32,
}

impl Offer {
    pub(crate) fn to_wire(&self) -> WireOffer {
        WireOffer {
            attempt: *self.attempt.as_bytes(),
            tenant: *self.tenant.as_bytes(),
            run: *self.run.as_bytes(),
            job: *self.job.as_bytes(),
            fence: self.fence.0,
            lease_until_ms: self.lease_until.0,
            cpu_millis: self.cpu_millis,
            memory_bytes: self.memory_bytes,
            image_digest: self.image_digest.clone(),
            image_platform: self.image_platform.clone(),
            job_index: self.job_index,
        }
    }

    fn from_wire(wire: WireOffer) -> Result<Offer> {
        Ok(Offer {
            attempt: AttemptId::from_bytes(wire.attempt).map_err(|_| Error::Protocol("id"))?,
            tenant: TenantId::from_bytes(wire.tenant).map_err(|_| Error::Protocol("id"))?,
            run: RunId::from_bytes(wire.run).map_err(|_| Error::Protocol("id"))?,
            job: JobId::from_bytes(wire.job).map_err(|_| Error::Protocol("id"))?,
            fence: Fence(wire.fence),
            lease_until: UnixMillis(wire.lease_until_ms),
            cpu_millis: wire.cpu_millis,
            memory_bytes: wire.memory_bytes,
            image_digest: wire.image_digest,
            image_platform: wire.image_platform,
            job_index: wire.job_index,
        })
    }
}

/// Wire-flat on purpose: postcard cannot encode the internally tagged `Rejected`, so it is mirrored here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Rejection {
    UnsupportedVersion {
        supported_min: u16,
        supported_max: u16,
        upgrade_worker: bool,
    },
    MissingCapabilities(u64),
    InvalidRange,
    NotEnrolled,
    Identity,
    Capacity,
    Unavailable,
    /// The certificate belongs to a worker that was revoked or uninstalled.
    Revoked,
}

impl Rejection {
    /// Whether the same hello can never be admitted: the operator has to act on this worker. Every other refusal
    /// can pass without that, when the controller is upgraded, reconfigured or free again.
    pub fn permanent(&self) -> bool {
        matches!(self, Self::NotEnrolled | Self::Identity | Self::Revoked)
    }

    /// Whether only another release of either side, or a changed configuration, admits the same hello.
    pub fn mismatch(&self) -> bool {
        matches!(
            self,
            Self::UnsupportedVersion { .. }
                | Self::MissingCapabilities(_)
                | Self::InvalidRange
                | Self::Capacity
        )
    }

    /// What an operator reads on the worker when the controller refuses its hello.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::UnsupportedVersion { upgrade_worker, .. } => {
                if *upgrade_worker {
                    "this worker speaks a protocol the controller no longer serves: upgrade the worker"
                } else {
                    "this controller speaks an older protocol range than the worker offers: upgrade the controller"
                }
            }
            Self::MissingCapabilities(_) => {
                "this worker lacks capabilities the controller requires"
            }
            Self::InvalidRange => "the hello carried an invalid protocol range",
            Self::NotEnrolled => "this worker is not enrolled with the controller",
            Self::Identity => {
                "this identity conflicts with one the controller already holds for another worker"
            }
            Self::Capacity => "the capacity this worker reported is not valid",
            Self::Unavailable => "the controller cannot admit workers right now",
            Self::Revoked => {
                "this worker was revoked or uninstalled at the controller; uninstall it and enroll again with a new enrollment"
            }
        }
    }
}

impl From<Rejected> for Rejection {
    fn from(rejected: Rejected) -> Self {
        match rejected {
            Rejected::UnsupportedVersion {
                supported_min,
                supported_max,
                upgrade_worker,
            } => Rejection::UnsupportedVersion {
                supported_min: supported_min.0,
                supported_max: supported_max.0,
                upgrade_worker,
            },
            Rejected::MissingCapabilities { missing } => Rejection::MissingCapabilities(missing.0),
            Rejected::InvalidRange => Rejection::InvalidRange,
        }
    }
}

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
    pub cancel: Vec<AttemptId>,
}

pub trait SessionHandler: Send + Sync {
    /// The worker is ready for the attempt's context, source, secrets and spec, which the handler sends through
    /// `sender` when it has them, or `NoSpec`.
    fn spec_requested(&self, worker: WorkerId, attempt: AttemptId, sender: Sender);
    fn ping(&self, worker: WorkerId, held: &[AttemptId]) -> Result<Beat>;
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
    fn log_sync(&self, _worker: WorkerId, _attempt: AttemptId) -> bool {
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
    fn cache_need(&self, _worker: WorkerId, _need: &Need) -> Option<PathBuf> {
        None
    }
    fn cache_offer(&self, _worker: WorkerId, _upload: &Upload) -> Option<PathBuf> {
        None
    }
    /// The store's byte budget: an offer past `remote::max_bundle_bytes` of it is refused before it is staged.
    fn cache_budget(&self) -> u64 {
        sentinel_cache::remote::STORE_BUDGET_BYTES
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

/// Opens one entry of a handoff artifact: the object store behind the producer's manifest.
pub type EntryOpener = Box<
    dyn Fn(&sentinel_protocol::handoff::Entry) -> std::io::Result<Box<dyn std::io::Read + Send>>
        + Send
        + Sync,
>;

/// What the controller streams for one handoff: the producer's manifest entries and the object store behind them.
pub struct HandoffPlan {
    pub entries: Vec<sentinel_protocol::handoff::Entry>,
    pub bytes: u64,
    /// A closed closure keeps the store alive for the thread that streams the entries.
    pub open: EntryOpener,
}

struct Shared {
    /// Held only while bytes move between the connection and a buffer, never across a socket call: the reader
    /// needs it for every read, so a writer blocked on a full socket must not have it.
    conn: Mutex<rustls::Connection>,
    /// Held for a whole write, socket call included, so records leave in the order they were encrypted. It owns the
    /// encrypted bytes of that write. Taken before `conn`; whoever holds `conn` may only try it.
    writer: Mutex<Vec<u8>>,
    sock: TcpStream,
    out: AtomicU64,
    in_: AtomicU64,
}

impl Shared {
    fn bytes(&self) -> (u64, u64) {
        (
            self.out.load(Ordering::Relaxed),
            self.in_.load(Ordering::Relaxed),
        )
    }

    fn try_writer(&self) -> Option<MutexGuard<'_, Vec<u8>>> {
        match self.writer.try_lock() {
            Ok(writer) => Some(writer),
            Err(std::sync::TryLockError::Poisoned(p)) => Some(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    /// Writes out what was encrypted and leaves the buffer empty for the next write.
    fn flush(&self, encrypted: &mut Vec<u8>) -> std::io::Result<()> {
        let written = (&self.sock).write_all(encrypted);
        encrypted.clear();
        written
    }
}

/// Moves the records the connection has ready into `out`; no socket is involved.
fn take_records(conn: &mut rustls::Connection, out: &mut Vec<u8>) -> std::io::Result<()> {
    while conn.wants_write() {
        conn.write_tls(out)?;
    }
    Ok(())
}

#[derive(Clone)]
pub struct Sender(Arc<Shared>);

thread_local! {
    static ENCODE: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

impl Sender {
    pub fn send<M: Serialize>(&self, message: &M) -> Result<()> {
        self.send_inner(message, false, None)
    }

    /// `BUSY` at once when another write is in progress, otherwise a write bounded by `within`.
    pub(crate) fn send_bounded<M: Serialize>(&self, message: &M, within: Duration) -> Result<()> {
        self.send_inner(message, false, Some(within))
    }

    #[cfg(feature = "controller")]
    pub(crate) fn send_sensitive<M: Serialize>(&self, message: &M) -> Result<()> {
        self.send_inner(message, true, None)
    }

    fn send_inner<M: Serialize>(
        &self,
        message: &M,
        sensitive: bool,
        bound: Option<Duration>,
    ) -> Result<()> {
        ENCODE.with(|scratch| {
            let mut scratch = scratch.borrow_mut();
            scratch.clear();
            scratch.extend_from_slice(&[0; 4]);
            if sensitive {
                // A buffer that grows leaves its old bytes behind, and nothing wipes those.
                scratch.reserve(MAX_CONTROL_MESSAGE_BYTES);
            }
            let mut buffer = codec::append(message, std::mem::take(&mut *scratch))?;
            let len = buffer.len() - 4;
            let outcome = if len > MAX_CONTROL_MESSAGE_BYTES {
                Err(Error::Protocol("frame too large"))
            } else {
                buffer[..4].copy_from_slice(&(len as u32).to_be_bytes());
                self.write_frame(&buffer, bound)
            };
            if sensitive {
                buffer.fill(0);
            }
            *scratch = buffer;
            outcome
        })
    }

    fn write_frame(&self, frame: &[u8], bound: Option<Duration>) -> Result<()> {
        let mut encrypted = match bound {
            None => self.0.writer.lock().unwrap_or_else(|p| p.into_inner()),
            Some(_) => self.0.try_writer().ok_or(Error::Internal(BUSY))?,
        };
        if let Some(within) = bound {
            let _ = self.0.sock.set_write_timeout(Some(within));
        }
        let written = (|| -> Result<()> {
            {
                let mut conn = self.0.conn.lock().unwrap_or_else(|p| p.into_inner());
                let mut rest = frame;
                // The connection takes at most its own buffer at a time, which a frame's records can pass.
                while !rest.is_empty() {
                    let taken = conn.writer().write(rest)?;
                    if taken == 0 {
                        return Err(Error::Lost);
                    }
                    rest = &rest[taken..];
                    take_records(&mut conn, &mut encrypted)?;
                }
            }
            Ok(self.0.flush(&mut encrypted)?)
        })();
        if bound.is_some() {
            let _ = self.0.sock.set_write_timeout(Some(HEARTBEAT_DEADLINE));
        }
        drop(encrypted);
        match written {
            Ok(()) => {
                self.0.out.fetch_add(frame.len() as u64, Ordering::Relaxed);
                Ok(())
            }
            Err(error) => {
                self.close();
                Err(match error {
                    Error::Io(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        Error::Lost
                    }
                    error => error,
                })
            }
        }
    }

    pub fn bytes(&self) -> (u64, u64) {
        self.0.bytes()
    }

    pub fn close(&self) {
        let _ = self.0.sock.shutdown(Shutdown::Both);
    }

    pub fn peer_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.0.sock.peer_addr()
    }
}

pub struct Receiver {
    shared: Arc<Shared>,
    sock: TcpStream,
    plain: Vec<u8>,
    tls: Box<[u8; TLS_READ_BYTES]>,
    timeout: Option<Duration>,
}

impl Receiver {
    fn take_frame<M: for<'de> Deserialize<'de> + SensitiveFrame>(&mut self) -> Result<Option<M>> {
        if self.plain.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([self.plain[0], self.plain[1], self.plain[2], self.plain[3]])
            as usize;
        if len == 0 || len > MAX_CONTROL_MESSAGE_BYTES {
            return Err(Error::Protocol("frame length"));
        }
        if self.plain.len() < 4 + len {
            return Ok(None);
        }
        let message: M = codec::decode(&self.plain[4..4 + len])?;
        if message.is_sensitive() {
            self.plain[..4 + len].fill(0);
        }
        self.plain.drain(..4 + len);
        Ok(Some(message))
    }

    fn drain_plaintext(&mut self) -> Result<bool> {
        let mut conn = self.shared.conn.lock().unwrap_or_else(|p| p.into_inner());
        let mut got = false;
        loop {
            let start = self.plain.len();
            self.plain.resize(start + TLS_READ_BYTES, 0);
            match conn.reader().read(&mut self.plain[start..]) {
                Ok(0) => {
                    self.plain.truncate(start);
                    return Err(Error::Lost);
                }
                Ok(n) => {
                    self.plain.truncate(start + n);
                    got = true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    self.plain.truncate(start);
                    return Ok(got);
                }
                Err(e) => {
                    self.plain.truncate(start);
                    return Err(e.into());
                }
            }
        }
    }

    pub(crate) fn recv_timeout<M: for<'de> Deserialize<'de> + SensitiveFrame>(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<M>> {
        let started = Instant::now();
        loop {
            if let Some(message) = self.take_frame()? {
                return Ok(Some(message));
            }
            if self.drain_plaintext()? {
                continue;
            }
            if started.elapsed() >= timeout {
                return Ok(None);
            }
            if self.timeout != Some(timeout) {
                self.sock
                    .set_read_timeout(Some(timeout.max(Duration::from_millis(1))))?;
                self.timeout = Some(timeout);
            }
            let read = (&self.sock).read(&mut self.tls[..]);
            if !self.decrypt(read)? {
                return Ok(None);
            }
        }
    }

    /// The next message whose bytes have already arrived, socket buffer included; `None` without waiting for more.
    fn recv_ready<M: for<'de> Deserialize<'de> + SensitiveFrame>(&mut self) -> Result<Option<M>> {
        loop {
            if let Some(message) = self.take_frame()? {
                return Ok(Some(message));
            }
            if self.drain_plaintext()? {
                continue;
            }
            let read = read_now(&self.sock, &mut self.tls[..]);
            if !self.decrypt(read)? {
                return Ok(None);
            }
        }
    }

    /// Takes one socket read into the connection; `false` when the read found nothing.
    fn decrypt(&mut self, read: std::io::Result<usize>) -> Result<bool> {
        let n = match read {
            Ok(0) => return Err(Error::Lost),
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(false);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                return Err(Error::Lost);
            }
            Err(e) => return Err(e.into()),
        };
        let mut conn = self.shared.conn.lock().unwrap_or_else(|p| p.into_inner());
        let mut slice = &self.tls[..n];
        self.shared.in_.fetch_add(n as u64, Ordering::Relaxed);
        while !slice.is_empty() {
            let stalled = match conn.read_tls(&mut slice) {
                Ok(0) => true,
                Ok(_) => false,
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => true,
                Err(e) => return Err(e.into()),
            };
            if stalled {
                conn.process_new_packets().map_err(|e| tls::failure(&e))?;
                let before = self.plain.len();
                move_plaintext(&mut conn, &mut self.plain)?;
                if self.plain.len() == before && conn.read_tls(&mut slice).is_err() {
                    return Err(Error::Protocol("tls buffer"));
                }
            }
        }
        conn.process_new_packets().map_err(|e| tls::failure(&e))?;
        // What reading made the connection owe the peer (a key update's answer) leaves now, or with the write in
        // progress or the next one: waiting for the writer here would stop the reads the peer's own write waits for.
        if conn.wants_write()
            && let Some(mut encrypted) = self.shared.try_writer()
        {
            take_records(&mut conn, &mut encrypted)?;
            drop(conn);
            self.shared.flush(&mut encrypted)?;
        }
        Ok(true)
    }

    /// One message by `until`, however slowly its bytes arrive.
    fn recv_until<M: for<'de> Deserialize<'de> + SensitiveFrame>(
        &mut self,
        until: Instant,
    ) -> Result<M> {
        self.timeout = None;
        loop {
            if let Some(message) = self.recv_ready()? {
                return Ok(message);
            }
            let read = Until(&self.sock, until).read(&mut self.tls[..]);
            if !self.decrypt(read)? {
                return Err(Error::Lost);
            }
        }
    }

    pub(crate) fn recv<M: for<'de> Deserialize<'de> + SensitiveFrame>(
        &mut self,
        deadline: Duration,
    ) -> Result<M> {
        self.recv_timeout(deadline)?.ok_or(Error::Lost)
    }
}

/// One read of what the socket already holds. The descriptor is shared with the sender, so it cannot be switched
/// to non-blocking for this.
#[cfg(unix)]
fn read_now(sock: &TcpStream, buf: &mut [u8]) -> std::io::Result<usize> {
    use std::os::fd::AsRawFd;
    // SAFETY: the descriptor is open for as long as `sock` is borrowed, and the pointer and length are those of
    // `buf`, which the call only writes within.
    let read = unsafe {
        libc::recv(
            sock.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::MSG_DONTWAIT,
        )
    };
    usize::try_from(read).map_err(|_| std::io::Error::last_os_error())
}

#[cfg(not(unix))]
fn read_now(sock: &TcpStream, buf: &mut [u8]) -> std::io::Result<usize> {
    let timeout = sock.read_timeout()?;
    sock.set_read_timeout(Some(Duration::from_millis(1)))?;
    let mut reader = sock;
    let read = reader.read(buf);
    sock.set_read_timeout(timeout)?;
    read
}

fn move_plaintext(conn: &mut rustls::Connection, plain: &mut Vec<u8>) -> Result<()> {
    loop {
        let start = plain.len();
        plain.resize(start + TLS_READ_BYTES, 0);
        match conn.reader().read(&mut plain[start..]) {
            Ok(0) => {
                plain.truncate(start);
                return Ok(());
            }
            Ok(n) => plain.truncate(start + n),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                plain.truncate(start);
                return Ok(());
            }
            Err(e) => {
                plain.truncate(start);
                return Err(e.into());
            }
        }
    }
}

fn split(conn: rustls::Connection, sock: TcpStream) -> Result<(Sender, Receiver)> {
    let reader = sock.try_clone()?;
    let shared = Arc::new(Shared {
        conn: Mutex::new(conn),
        writer: Mutex::new(Vec::new()),
        sock,
        out: AtomicU64::new(0),
        in_: AtomicU64::new(0),
    });
    Ok((
        Sender(Arc::clone(&shared)),
        Receiver {
            shared,
            sock: reader,
            plain: Vec::with_capacity(4096),
            tls: Box::new([0; TLS_READ_BYTES]),
            timeout: None,
        },
    ))
}

enum CacheAnswer {
    Grant(Grant),
    Chunk(Chunk),
    End,
    Refused(Refused),
}

/// One frame of a transfer the controller answers a worker with.
trait Answer {
    /// The transfer's last frame.
    fn terminal(&self) -> bool;
}

impl Answer for CacheAnswer {
    fn terminal(&self) -> bool {
        matches!(self, Self::End | Self::Refused(_))
    }
}

impl Answer for sentinel_protocol::handoff::Part {
    fn terminal(&self) -> bool {
        matches!(self, Self::End { .. } | Self::Refused(_))
    }
}

const ANSWER_QUEUE: usize = 64;

/// The transfers in flight, one per attempt, each on the connection it was asked for on.
struct Router<A>(Mutex<Transfers<A>>);

struct Transfers<A> {
    waiting: HashMap<AttemptId, Transfer<A>>,
    next: u64,
}

struct Transfer<A> {
    id: u64,
    via: Sender,
    /// Gone once the caller has left or fallen behind. The entry stays until the transfer's last frame, so none of
    /// its frames reaches the attempt's next transfer.
    answers: Option<mpsc::SyncSender<A>>,
}

impl<A> Default for Router<A> {
    fn default() -> Self {
        Self(Mutex::new(Transfers {
            waiting: HashMap::new(),
            next: 0,
        }))
    }
}

impl<A: Answer> Router<A> {
    fn transfers(&self) -> MutexGuard<'_, Transfers<A>> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// `None` while an earlier transfer of the attempt is still in flight.
    fn register(
        &self,
        attempt: AttemptId,
        via: &Sender,
        depth: usize,
    ) -> Option<(u64, Channel<A>)> {
        let mut transfers = self.transfers();
        if transfers.waiting.contains_key(&attempt) {
            return None;
        }
        let (tx, rx) = mpsc::sync_channel(depth);
        transfers.next += 1;
        let id = transfers.next;
        transfers.waiting.insert(
            attempt,
            Transfer {
                id,
                via: via.clone(),
                answers: Some(tx),
            },
        );
        Some((id, rx))
    }

    /// The caller of transfer `id` is done with it; `terminal` when it saw the last frame.
    fn finish(&self, attempt: AttemptId, id: u64, terminal: bool) {
        let mut transfers = self.transfers();
        match transfers.waiting.get_mut(&attempt) {
            Some(transfer) if transfer.id == id => transfer.answers = None,
            _ => return,
        }
        if terminal {
            transfers.waiting.remove(&attempt);
        }
    }

    fn route(&self, attempt: AttemptId, answer: A) {
        let mut transfers = self.transfers();
        let Some(transfer) = transfers.waiting.get_mut(&attempt) else {
            return;
        };
        let terminal = answer.terminal();
        if let Some(answers) = &transfer.answers
            && answers.try_send(answer).is_err()
        {
            transfer.answers = None;
        }
        // The last frame, taken or not, ends the entry; a caller still reading keeps what is queued.
        if terminal {
            transfers.waiting.remove(&attempt);
        }
    }

    /// Ends the transfers of a connection that ended, every one when `via` is `None`: their callers stop waiting.
    fn fail(&self, via: Option<&Sender>) {
        self.transfers()
            .waiting
            .retain(|_, t| via.is_some_and(|via| !Arc::ptr_eq(&t.via.0, &via.0)));
    }
}

pub struct LinkRemote {
    control: Sender,
    bulk: Mutex<BulkSlot>,
    fences: Mutex<HashMap<AttemptId, Fence>>,
    router: Router<CacheAnswer>,
    handoffs: Router<sentinel_protocol::handoff::Part>,
    artifacts: Mutex<Pins>,
}

/// The connection each artifact in flight was begun on. The controller keeps an artifact's state with its
/// connection, so every frame of it takes that one; when it ends, the artifact ends with it.
#[derive(Default)]
struct Pins {
    open: HashMap<AttemptId, Pin>,
    next: u64,
}

struct Pin {
    id: u64,
    name: String,
    via: Sender,
}

#[derive(Default)]
struct BulkSlot {
    sender: Option<Sender>,
    route: Route,
    done: (u64, u64),
}

impl BulkSlot {
    fn retire(&mut self) -> bool {
        let Some(sender) = self.sender.take() else {
            return false;
        };
        let (out, in_) = sender.bytes();
        self.done.0 += out;
        self.done.1 += in_;
        true
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Route {
    pub attached: u64,
    pub detached: u64,
}

impl LinkRemote {
    fn set_fence(&self, attempt: AttemptId, fence: Fence) {
        self.fences
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(attempt, fence);
    }

    fn has_fence(&self, attempt: AttemptId, fence: Fence) -> bool {
        self.fences
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&attempt)
            .copied()
            == Some(fence)
    }

    fn forget_fence(&self, attempt: AttemptId) {
        self.fences
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&attempt);
    }

    fn retain_fences(&self, held: &[AttemptId]) {
        self.fences
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|attempt, _| held.contains(attempt));
    }

    fn send(&self, message: &impl Serialize) -> Result<Route> {
        let (bulk, route) = {
            let slot = self.bulk.lock().unwrap_or_else(|p| p.into_inner());
            (slot.sender.clone(), slot.route)
        };
        match bulk {
            Some(bulk) => bulk.send(message)?,
            None => self.control.send(message)?,
        }
        Ok(route)
    }

    fn route(&self) -> Route {
        self.bulk.lock().unwrap_or_else(|p| p.into_inner()).route
    }

    /// The connection a transfer that starts now belongs to.
    fn carrier(&self) -> Sender {
        let slot = self.bulk.lock().unwrap_or_else(|p| p.into_inner());
        slot.sender.as_ref().unwrap_or(&self.control).clone()
    }

    fn pins(&self) -> MutexGuard<'_, Pins> {
        self.artifacts.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Sends the first frame of an artifact, on the connection the rest of it will take.
    fn begin_artifact(
        &self,
        attempt: AttemptId,
        name: &str,
        message: &ClientMessage,
    ) -> Result<()> {
        let via = self.carrier();
        {
            let mut pins = self.pins();
            pins.next += 1;
            let pin = Pin {
                id: pins.next,
                name: name.to_owned(),
                via: via.clone(),
            };
            pins.open.insert(attempt, pin);
        }
        via.send(message)
    }

    fn send_artifact(&self, attempt: AttemptId, message: &ClientMessage) -> Result<()> {
        let via = self.pins().open.get(&attempt).map(|pin| pin.via.clone());
        via.ok_or(Error::Lost)?.send(message)
    }

    /// The pin of this very artifact: the attempt may already be sending its next one.
    fn pinned(&self, attempt: AttemptId, name: &str) -> Option<u64> {
        let pins = self.pins();
        let pin = pins.open.get(&attempt).filter(|pin| pin.name == name)?;
        Some(pin.id)
    }

    fn unpin(&self, attempt: AttemptId, id: u64) {
        let mut pins = self.pins();
        if pins.open.get(&attempt).is_some_and(|pin| pin.id == id) {
            pins.open.remove(&attempt);
        }
    }

    /// The artifacts that were travelling a connection that ended.
    fn stranded(&self, via: &Sender) -> Vec<(AttemptId, String)> {
        self.pins()
            .open
            .extract_if(|_, pin| Arc::ptr_eq(&pin.via.0, &via.0))
            .map(|(attempt, pin)| (attempt, pin.name))
            .collect()
    }

    fn attach_bulk(&self, bulk: Sender) {
        let mut slot = self.bulk.lock().unwrap_or_else(|p| p.into_inner());
        slot.retire();
        slot.sender = Some(bulk);
        slot.route.attached += 1;
    }

    fn detach_bulk(&self) {
        let mut slot = self.bulk.lock().unwrap_or_else(|p| p.into_inner());
        if slot.retire() {
            slot.route.detached += 1;
        }
    }

    fn bulk_bytes(&self) -> (u64, u64) {
        let slot = self.bulk.lock().unwrap_or_else(|p| p.into_inner());
        let (out, in_) = slot.sender.as_ref().map_or((0, 0), Sender::bytes);
        (slot.done.0 + out, slot.done.1 + in_)
    }

    fn answer(&self, attempt: AttemptId, answer: CacheAnswer) {
        self.router.route(attempt, answer);
    }
}

/// The handoff frames a worker holds room for: the controller sends this many before the first credit arrives, and
/// each half that was written to the workspace is granted again. At 48 KiB a frame it is 3 MiB, so a workspace that
/// stalls stops its own stream instead of losing it, and a round trip does not.
const HANDOFF_WINDOW: u32 = 64;

/// Where a handoff artifact's verified entries are written as the controller streams them. The consumer's worker
/// writes them straight into the job's workspace, verifying each entry against the digest the publication recorded.
pub trait HandoffSink {
    /// The artifact's shape: how many entries and how many bytes follow.
    fn begin(&mut self, entries: u32, bytes: u64) -> bool;
    fn entry(&mut self, entry: &sentinel_protocol::handoff::Entry) -> bool;
    /// Every entry has at least one, an empty file an empty one.
    fn body(&mut self, seq: u32, bytes: &[u8]) -> bool;
    /// The artifact is complete and every entry verified.
    fn end(&mut self) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoffError {
    /// The controller refused it, with the reason the consuming job's failure names.
    Refused(sentinel_protocol::handoff::Refusal),
    /// The stream stopped before the artifact was complete.
    Aborted,
    /// The sink refused what the stream held: a past-bound entry, a digest that did not match, a write that failed.
    Sink,
}

impl HandoffError {
    /// Why a consuming job's preparation failed, naming nothing the artifact held.
    pub fn reason(self) -> &'static str {
        match self {
            HandoffError::Refused(refusal) => refusal.reason(),
            HandoffError::Aborted => "the controller stopped before the artifact was complete",
            HandoffError::Sink => "the artifact could not be written or did not verify",
        }
    }
}

impl LinkRemote {
    /// Fetches one handoff artifact from the controller, bounded by `deadline`, writing its verified entries
    /// through `sink`. One at a time per attempt: a job's handoffs are taken in declaration order.
    pub fn fetch_handoff(
        &self,
        attempt: AttemptId,
        from: &str,
        artifact: &str,
        deadline: Instant,
        sink: &mut dyn HandoffSink,
    ) -> std::result::Result<(), HandoffError> {
        let via = self.carrier();
        // One past the window: a refusal is sent without credit.
        let (id, frames) = self
            .handoffs
            .register(attempt, &via, HANDOFF_WINDOW as usize + 1)
            .ok_or(HandoffError::Aborted)?;
        let mut terminal = false;
        let outcome = via
            .send(&ClientMessage::HandoffNeed {
                attempt: *attempt.as_bytes(),
                from: from.to_owned(),
                artifact: artifact.to_owned(),
            })
            .map_err(|_| HandoffError::Aborted)
            .and_then(|()| {
                self.receive_handoff(attempt, &via, &frames, deadline, sink, &mut terminal)
            });
        if !terminal {
            self.credit(&via, attempt, 0);
        }
        self.handoffs.finish(attempt, id, terminal);
        outcome
    }

    /// Tells the controller of room for `frames` more, or with none that the stream is over.
    fn credit(&self, via: &Sender, attempt: AttemptId, frames: u32) {
        let _ = via.send(&ClientMessage::HandoffCredit {
            attempt: *attempt.as_bytes(),
            frames,
        });
    }

    fn receive_handoff(
        &self,
        attempt: AttemptId,
        via: &Sender,
        frames: &Channel<sentinel_protocol::handoff::Part>,
        deadline: Instant,
        sink: &mut dyn HandoffSink,
        terminal: &mut bool,
    ) -> std::result::Result<(), HandoffError> {
        let mut taken = 0;
        loop {
            let wait = deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                return Err(HandoffError::Aborted);
            }
            let part = frames
                .recv_timeout(wait)
                .map_err(|_| HandoffError::Aborted)?;
            *terminal = part.terminal();
            match part {
                sentinel_protocol::handoff::Part::Begin { entries, bytes } => {
                    if !sink.begin(entries, bytes) {
                        return Err(HandoffError::Sink);
                    }
                }
                sentinel_protocol::handoff::Part::Entry(entry) => {
                    if !sink.entry(&entry) {
                        return Err(HandoffError::Sink);
                    }
                }
                sentinel_protocol::handoff::Part::Body { seq, bytes, .. } => {
                    if !sink.body(seq, &bytes) {
                        return Err(HandoffError::Sink);
                    }
                }
                sentinel_protocol::handoff::Part::End { .. } => {
                    return match sink.end() {
                        true => Ok(()),
                        false => Err(HandoffError::Sink),
                    };
                }
                sentinel_protocol::handoff::Part::Refused(code) => {
                    return match sentinel_protocol::handoff::Refusal::from_code(code) {
                        Some(refusal) => Err(HandoffError::Refused(refusal)),
                        None => Err(HandoffError::Aborted),
                    };
                }
            }
            taken += 1;
            if taken == HANDOFF_WINDOW / 2 {
                self.credit(via, attempt, taken);
                taken = 0;
            }
        }
    }
}

impl sentinel_cache::remote::Remote for LinkRemote {
    fn fetch(
        &self,
        need: &Need,
        deadline: Instant,
        sink: &mut dyn sentinel_cache::remote::Sink,
    ) -> std::result::Result<(), Refusal> {
        let attempt = AttemptId::from_bytes(need.attempt).map_err(|_| Refusal::Denied)?;
        let (mut claim, answers) = Claim::register(self, attempt)?;
        claim
            .via
            .send(&ClientMessage::CacheNeed(need.clone()))
            .map_err(|_| Refusal::Aborted)?;
        let mut planned = false;
        loop {
            let wait = deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                return Err(Refusal::Aborted);
            }
            match answers.recv_timeout(wait) {
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
                    return Err(Refusal::Aborted);
                }
                Ok(CacheAnswer::Refused(refused)) => {
                    claim.terminal = true;
                    return Err(Refusal::from_code(refused.code).unwrap_or(Refusal::Denied));
                }
                Ok(CacheAnswer::Grant(grant)) => {
                    if planned {
                        return Err(Refusal::Store);
                    }
                    planned = true;
                    sink.plan(&grant)?;
                }
                Ok(CacheAnswer::Chunk(chunk)) => {
                    if !planned {
                        return Err(Refusal::Store);
                    }
                    sink.chunk(&chunk)?;
                }
                Ok(CacheAnswer::End) => {
                    claim.terminal = true;
                    return if planned { Ok(()) } else { Err(Refusal::Store) };
                }
            }
        }
    }

    fn offer(
        &self,
        upload: &Upload,
        deadline: Instant,
        source: &mut dyn Read,
    ) -> std::result::Result<[u8; 32], Refusal> {
        let attempt = AttemptId::from_bytes(upload.attempt).map_err(|_| Refusal::Denied)?;
        let (mut claim, answers) = Claim::register(self, attempt)?;
        claim
            .via
            .send(&ClientMessage::CacheOffer(upload.clone()))
            .map_err(|_| Refusal::Aborted)?;
        let start = match wait_answer(&answers, deadline)? {
            CacheAnswer::Refused(refused) => {
                claim.terminal = true;
                return Err(Refusal::from_code(refused.code).unwrap_or(Refusal::Denied));
            }
            CacheAnswer::Grant(grant) => grant,
            CacheAnswer::End | CacheAnswer::Chunk(_) => return Err(Refusal::Store),
        };
        let mut offset = 0u64;
        let mut skip = start.offset;
        let mut buffer = vec![0u8; MAX_CACHE_CHUNK_BYTES];
        let mut sent = 0u64;
        let mut hasher = blake3::Hasher::new();
        loop {
            if Instant::now() >= deadline {
                return Err(Refusal::Aborted);
            }
            let read = source.read(&mut buffer).map_err(|_| Refusal::Aborted)?;
            if read == 0 {
                break;
            }
            let mut piece = &buffer[..read];
            hasher.update(piece);
            if skip > 0 {
                let drop = skip.min(piece.len() as u64) as usize;
                skip -= drop as u64;
                piece = &piece[drop..];
            }
            if piece.is_empty() {
                continue;
            }
            claim
                .via
                .send(&PushRef {
                    attempt: &upload.attempt,
                    offset,
                    bytes: piece,
                })
                .map_err(|_| Refusal::Aborted)?;
            offset += piece.len() as u64;
            sent += piece.len() as u64;
            if sent > upload.total {
                return Err(Refusal::Aborted);
            }
        }
        if sent != upload.total {
            return Err(Refusal::Aborted);
        }
        let digest = *hasher.finalize().as_bytes();
        claim
            .via
            .send(&ClientMessage::CachePushEnd(End {
                attempt: upload.attempt,
                digest,
            }))
            .map_err(|_| Refusal::Aborted)?;
        let answer = wait_answer(&answers, deadline)?;
        claim.terminal = answer.terminal();
        match answer {
            CacheAnswer::End => Ok(digest),
            CacheAnswer::Refused(refused) => {
                Err(Refusal::from_code(refused.code).unwrap_or(Refusal::Denied))
            }
            CacheAnswer::Grant(_) | CacheAnswer::Chunk(_) => Err(Refusal::Store),
        }
    }
}

fn wait_answer(
    answers: &Channel<CacheAnswer>,
    deadline: Instant,
) -> std::result::Result<CacheAnswer, Refusal> {
    let wait = deadline.saturating_duration_since(Instant::now());
    if wait.is_zero() {
        return Err(Refusal::Aborted);
    }
    match answers.recv_timeout(wait) {
        Ok(answer) => Ok(answer),
        Err(_) => Err(Refusal::Aborted),
    }
}

/// One cache transfer, on the connection it was asked for on: the controller knows it only there.
struct Claim<'a> {
    remote: &'a LinkRemote,
    attempt: AttemptId,
    id: u64,
    via: Sender,
    terminal: bool,
}

impl<'a> Claim<'a> {
    fn register(
        remote: &'a LinkRemote,
        attempt: AttemptId,
    ) -> std::result::Result<(Claim<'a>, Channel<CacheAnswer>), Refusal> {
        let via = remote.carrier();
        let (id, answers) = remote
            .router
            .register(attempt, &via, ANSWER_QUEUE)
            .ok_or(Refusal::Busy)?;
        let claim = Claim {
            remote,
            attempt,
            id,
            via,
            terminal: false,
        };
        Ok((claim, answers))
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if !self.terminal {
            let _ = self.via.send(&ClientMessage::CacheCancel {
                attempt: *self.attempt.as_bytes(),
            });
        }
        self.remote
            .router
            .finish(self.attempt, self.id, self.terminal);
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

/// A socket whose reads end at one instant, however many of them the peer makes necessary.
struct Until<'a>(&'a TcpStream, Instant);

impl Read for Until<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.1.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.0.set_read_timeout(Some(left))?;
        let mut socket = self.0;
        socket.read(buf)
    }
}

impl Write for Until<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut socket = self.0;
        socket.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn handshake(conn: &mut rustls::Connection, socket: &TcpStream, until: Instant) -> Result<()> {
    use std::io::ErrorKind;
    match conn.complete_io(&mut Until(socket, until)) {
        Ok(_) => Ok(()),
        Err(error) => Err(
            match error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>())
            {
                Some(error) => tls::failure(error),
                None => match error.kind() {
                    ErrorKind::UnexpectedEof
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe => Error::NoAnswer,
                    ErrorKind::WouldBlock | ErrorKind::TimedOut => Error::Lost,
                    _ => error.into(),
                },
            },
        ),
    }
}

/// Lets the peer read the alert that ended its handshake. It has already sent more by then, and closing a socket
/// with unread bytes resets the connection, which can overtake the alert.
fn linger(socket: &TcpStream, until: Instant) {
    const LINGER: Duration = Duration::from_secs(1);
    const MAX_UNREAD: usize = 64 << 10;
    let _ = socket.shutdown(Shutdown::Write);
    let mut reader = Until(socket, until.min(Instant::now() + LINGER));
    let mut sink = [0u8; 2048];
    let mut unread = 0;
    while unread < MAX_UNREAD {
        match reader.read(&mut sink) {
            Ok(0) | Err(_) => return,
            Ok(n) => unread += n,
        }
    }
}

fn configure(socket: &TcpStream) -> Result<()> {
    socket.set_write_timeout(Some(HEARTBEAT_DEADLINE))?;
    socket.set_nodelay(true)?;
    Ok(())
}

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
        serve_connection(
            handler,
            self.worker,
            Some(alive),
            &mut profiled,
            Capacity::default(),
            &mut self.rx,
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
        let worker = self.admitted.worker;
        serve_connection(
            handler,
            worker,
            None,
            &mut self.profiled,
            self.capacity,
            &mut self.rx,
            &self.tx,
        )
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
        if !handler.log_sync(worker, attempt) {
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

#[allow(clippy::too_many_arguments)]
fn serve_connection(
    handler: &dyn SessionHandler,
    worker: WorkerId,
    bulk: Option<&dyn Fn() -> bool>,
    profiled: &mut bool,
    capacity: Capacity,
    rx: &mut Receiver,
    tx: &Sender,
) -> Result<()> {
    let control = bulk.is_none();
    let mut artifacts = OpenArtifacts {
        handler,
        worker,
        attempts: HashMap::new(),
    };
    let mut handoffs = Handoffs::new(tx.clone());
    let mut uploads: HashMap<AttemptId, (sentinel_cache::remote::Receiving, Instant)> =
        HashMap::new();
    let transfers = Arc::new(AtomicUsize::new(0));
    let serving: Arc<Mutex<HashMap<AttemptId, Arc<AtomicBool>>>> = Arc::default();
    let mut unsynced: Vec<(AttemptId, u64)> = Vec::new();
    let mut unsynced_frames = 0usize;
    loop {
        let received = if unsynced.is_empty() {
            rx.recv_timeout::<ClientMessage>(HEARTBEAT_DEADLINE)?
        } else {
            match rx.recv_ready::<ClientMessage>()? {
                Some(message) => Some(message),
                None => {
                    flush_log_acks(handler, worker, tx, &mut unsynced, &mut unsynced_frames)?;
                    rx.recv_timeout::<ClientMessage>(HEARTBEAT_DEADLINE)?
                }
            }
        };
        if !uploads.is_empty() {
            let now = Instant::now();
            uploads.retain(|_, (_, moved)| now.duration_since(*moved) < UPLOAD_IDLE);
        }
        let Some(message) = received else {
            if bulk.is_some_and(|alive| alive()) {
                continue;
            }
            return Err(Error::Lost);
        };
        if !unsynced.is_empty() && !matches!(message, ClientMessage::Log { .. }) {
            flush_log_acks(handler, worker, tx, &mut unsynced, &mut unsynced_frames)?;
        }
        match message {
            ClientMessage::Ping { seq, held } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                if held.len() > MAX_LIST_ITEMS {
                    return Err(Error::Protocol("held list"));
                }
                let held = ids(&held)?;
                let beat = handler.ping(worker, &held)?;
                tx.send(&ServerMessage::Pong {
                    seq,
                    lease_until_ms: beat.lease_until.0,
                    stop: beat.stop.iter().map(|a| *a.as_bytes()).collect(),
                    cancel: beat.cancel.iter().map(|a| *a.as_bytes()).collect(),
                })?;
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
                    Some(root) => {
                        if transfers.load(Ordering::Acquire) >= MAX_CACHE_TRANSFERS {
                            send_cache_refused(tx, attempt, Refusal::Busy)?;
                        } else {
                            let id = attempt_id(attempt)?;
                            let cancel = Arc::new(AtomicBool::new(false));
                            serving
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .insert(id, Arc::clone(&cancel));
                            transfers.fetch_add(1, Ordering::AcqRel);
                            let sender = tx.clone();
                            let counter = Arc::clone(&transfers);
                            let registry = Arc::clone(&serving);
                            let spawned = thread::Builder::new()
                                .name("sentinel-cache-serve".into())
                                .spawn(move || {
                                    let _permit = TransferPermit(counter);
                                    let _ = serve_cache_need(&root, &need, &sender, &cancel);
                                    let mut live =
                                        registry.lock().unwrap_or_else(|p| p.into_inner());
                                    if live.get(&id).is_some_and(|c| Arc::ptr_eq(c, &cancel)) {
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
                if uploads.contains_key(&id) || uploads.len() >= MAX_CACHE_TRANSFERS {
                    send_cache_refused(tx, attempt, Refusal::Busy)?;
                    continue;
                }
                match handler.cache_offer(worker, &upload) {
                    None => send_cache_refused(tx, attempt, Refusal::Denied)?,
                    Some(root) => match sentinel_cache::remote::Receiving::begin(
                        &root,
                        &upload,
                        handler.cache_budget(),
                    ) {
                        Ok(receiving) => {
                            tx.send(&ServerMessage::CacheGrant(receiving.grant(&upload)))?;
                            uploads.insert(id, (receiving, Instant::now()));
                        }
                        Err(code) => send_cache_refused(tx, attempt, code)?,
                    },
                }
            }
            ClientMessage::CachePush(push) => {
                let attempt = push.attempt;
                let Some(id) = well_formed_attempt(&attempt) else {
                    send_cache_refused(tx, attempt, Refusal::Store)?;
                    continue;
                };
                let pushed = match uploads.get_mut(&id) {
                    Some((receiving, moved)) => {
                        *moved = Instant::now();
                        Some(receiving.push(push.offset, &push.bytes))
                    }
                    None => None,
                };
                if let Some(Err(code)) = pushed {
                    uploads.remove(&id);
                    send_cache_refused(tx, attempt, code)?;
                }
            }
            ClientMessage::CachePushEnd(end) => {
                let attempt = end.attempt;
                let digest = end.digest;
                let Some(id) = well_formed_attempt(&attempt) else {
                    send_cache_refused(tx, attempt, Refusal::Store)?;
                    continue;
                };
                let Some((mut receiving, _)) = uploads.remove(&id) else {
                    send_cache_refused(tx, attempt, Refusal::Store)?;
                    continue;
                };
                match receiving.end(digest) {
                    Ok(()) => {
                        tx.send(&ServerMessage::CacheEnd(End { attempt, digest }))?;
                    }
                    Err(code) => send_cache_refused(tx, attempt, code)?,
                }
            }
            ClientMessage::CacheCancel { attempt } => {
                let Some(id) = well_formed_attempt(&attempt) else {
                    continue;
                };
                if let Some(flag) = serving.lock().unwrap_or_else(|p| p.into_inner()).get(&id) {
                    flag.store(true, Ordering::Release);
                }
                if uploads.remove(&id).is_some() {
                    send_cache_refused(tx, attempt, Refusal::Aborted)?;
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

fn send_cache_refused(sender: &Sender, attempt: [u8; 16], code: Refusal) -> Result<()> {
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

/// Handoffs one connection streams at once; the rest wait their turn, so many jobs preparing together cost the
/// controller a bounded number of threads and none of them its artifact.
const MAX_HANDOFF_STREAMS: usize = 8;

/// How long a stream waits for its worker to make room before the thread is given to another.
const HANDOFF_STALL: Duration = Duration::from_secs(60);

/// The room one handoff's worker has left.
struct Flow {
    credit: Mutex<Credit>,
    granted: Condvar,
}

struct Credit {
    frames: u32,
    ended: bool,
}

impl Flow {
    fn credit(&self) -> MutexGuard<'_, Credit> {
        self.credit.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn grant(&self, frames: u32) {
        let mut credit = self.credit();
        credit.frames = credit.frames.saturating_add(frames);
        credit.ended |= frames == 0;
        self.granted.notify_one();
    }

    /// Waits for room for one frame; `false` when the stream is over.
    fn take(&self) -> bool {
        let (mut credit, _) = self
            .granted
            .wait_timeout_while(self.credit(), HANDOFF_STALL, |credit| {
                credit.frames == 0 && !credit.ended
            })
            .unwrap_or_else(|p| p.into_inner());
        if credit.ended || credit.frames == 0 {
            return false;
        }
        credit.frames -= 1;
        true
    }
}

type PlannedHandoff = std::result::Result<HandoffPlan, sentinel_protocol::handoff::Refusal>;

struct HandoffWork {
    attempt: AttemptId,
    flow: Arc<Flow>,
    plan: PlannedHandoff,
}

#[derive(Default)]
struct HandoffQueue {
    waiting: VecDeque<HandoffWork>,
    running: usize,
}

/// The handoffs one connection streams; they end with it.
struct Handoffs {
    sender: Sender,
    live: HashMap<AttemptId, Arc<Flow>>,
    queue: Arc<Mutex<HandoffQueue>>,
}

impl Handoffs {
    fn new(sender: Sender) -> Self {
        Self {
            sender,
            live: HashMap::new(),
            queue: Arc::default(),
        }
    }

    fn start(&mut self, attempt: AttemptId, plan: PlannedHandoff) -> Result<()> {
        let flow = Arc::new(Flow {
            credit: Mutex::new(Credit {
                frames: HANDOFF_WINDOW,
                ended: false,
            }),
            granted: Condvar::new(),
        });
        self.live.retain(|_, flow| Arc::strong_count(flow) > 1);
        // An attempt takes one handoff at a time: asking for the next ends whatever is left of the last.
        if let Some(last) = self.live.insert(attempt, Arc::clone(&flow)) {
            last.grant(0);
        }
        let mut queue = self.queue.lock().unwrap_or_else(|p| p.into_inner());
        queue.waiting.retain(|work| work.attempt != attempt);
        if queue.waiting.len() == sentinel_protocol::limits::MAX_LIST_ITEMS {
            return Err(Error::Protocol(
                "handoffs for more attempts than a worker holds",
            ));
        }
        queue.waiting.push_back(HandoffWork {
            attempt,
            flow,
            plan,
        });
        if queue.running == MAX_HANDOFF_STREAMS {
            return Ok(());
        }
        let (sender, work) = (self.sender.clone(), Arc::clone(&self.queue));
        let spawned = thread::Builder::new()
            .name("sentinel-handoff-serve".into())
            .spawn(move || serve_handoffs(&sender, &work));
        if spawned.is_ok() {
            queue.running += 1;
        } else if queue.running == 0
            && let Some(work) = queue.waiting.pop_back()
        {
            drop(queue);
            refuse_handoff(
                &self.sender,
                work.attempt,
                sentinel_protocol::handoff::Refusal::Unavailable,
            );
        }
        Ok(())
    }

    fn credit(&self, attempt: AttemptId, frames: u32) {
        if let Some(flow) = self.live.get(&attempt) {
            flow.grant(frames);
        }
    }
}

impl Drop for Handoffs {
    fn drop(&mut self) {
        self.queue
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .waiting
            .clear();
        for flow in self.live.values() {
            flow.grant(0);
        }
    }
}

fn serve_handoffs(sender: &Sender, queue: &Mutex<HandoffQueue>) {
    loop {
        let work = {
            let mut queue = queue.lock().unwrap_or_else(|p| p.into_inner());
            let Some(work) = queue.waiting.pop_front() else {
                queue.running -= 1;
                return;
            };
            work
        };
        if let Err(HandoffStop::Refused(refusal)) =
            stream_handoff(sender, work.attempt, &work.flow, work.plan)
        {
            refuse_handoff(sender, work.attempt, refusal);
        }
    }
}

fn refuse_handoff(
    sender: &Sender,
    attempt: AttemptId,
    refusal: sentinel_protocol::handoff::Refusal,
) {
    let _ = sender.send(&ServerMessage::Handoff {
        attempt: *attempt.as_bytes(),
        part: sentinel_protocol::handoff::Part::Refused(refusal.code()),
    });
}

enum HandoffStop {
    /// Said to the worker as the stream's last frame.
    Refused(sentinel_protocol::handoff::Refusal),
    Lost,
}

/// Streams one handoff artifact: its shape, then each entry with its bodies, then its end. Every bound is checked
/// before a byte moves, so a receiver never holds more than the publication itself may.
fn stream_handoff(
    sender: &Sender,
    attempt: AttemptId,
    flow: &Flow,
    plan: PlannedHandoff,
) -> std::result::Result<(), HandoffStop> {
    use sentinel_protocol::handoff::{self, Part, Refusal};
    const UNAVAILABLE: HandoffStop = HandoffStop::Refused(Refusal::Unavailable);
    let plan = plan.map_err(HandoffStop::Refused)?;
    if plan.entries.len() > handoff::MAX_ENTRIES
        || plan.bytes > handoff::MAX_BYTES
        || plan.entries.iter().any(|entry| !entry.well_formed())
    {
        return Err(UNAVAILABLE);
    }
    let send = |part: Part| {
        if !flow.take() {
            return Err(UNAVAILABLE);
        }
        sender
            .send(&ServerMessage::Handoff {
                attempt: *attempt.as_bytes(),
                part,
            })
            .map_err(|_| HandoffStop::Lost)
    };
    send(Part::Begin {
        entries: plan.entries.len() as u32,
        bytes: plan.bytes,
    })?;
    let mut manifest = blake3::Hasher::new();
    let mut buf = vec![0u8; handoff::CHUNK_BYTES];
    let mut bytes = 0u64;
    for entry in &plan.entries {
        manifest.update(&[entry.mode as u8]);
        manifest.update(entry.digest.as_slice());
        manifest.update(&entry.len.to_le_bytes());
        manifest.update(entry.path.as_bytes());
        send(Part::Entry(entry.clone()))?;
        let mut file = (plan.open)(entry).map_err(|_| UNAVAILABLE)?;
        let mut left = entry.len;
        let mut seq = 0u32;
        while left > 0 {
            let take = left.min(buf.len() as u64) as usize;
            let read = match file.read(&mut buf[..take]) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(0) | Err(_) => 0,
                Ok(read) => read,
            };
            if read == 0 {
                // The object is shorter than its manifest states: a damaged publication is never delivered as one.
                return Err(UNAVAILABLE);
            }
            seq += 1;
            left -= read as u64;
            bytes += read as u64;
            send(Part::Body {
                seq: seq - 1,
                last: left == 0,
                bytes: buf[..read].to_vec(),
            })?;
        }
        if entry.len == 0 {
            send(Part::Body {
                seq: 0,
                last: true,
                bytes: Vec::new(),
            })?;
        }
    }
    send(Part::End {
        entries: plan.entries.len() as u32,
        bytes,
        manifest: *manifest.finalize().as_bytes(),
    })
}

fn serve_cache_need(
    root: &std::path::Path,
    need: &Need,
    sender: &Sender,
    cancel: &AtomicBool,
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
        if cancel.load(Ordering::Acquire) {
            return send_cache_refused(sender, need.attempt, Refusal::Aborted);
        }
        let ServerMessage::CacheChunk(chunk) = &mut message else {
            return send_cache_refused(sender, need.attempt, Refusal::Store);
        };
        match serving.next_chunk_into(chunk) {
            Ok(true) => {
                if chunk.bytes.len() > MAX_CACHE_CHUNK_BYTES {
                    return send_cache_refused(sender, need.attempt, Refusal::TooLarge);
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

fn ids(raw: &[[u8; 16]]) -> Result<Vec<AttemptId>> {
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

pub const BUSY: &str = "sender busy";

pub fn is_busy(error: &Error) -> bool {
    matches!(error, Error::Internal(BUSY))
}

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
fn dial_tls(socket: &TcpStream, host: &Host, client: &tls::Client) -> Result<rustls::Connection> {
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
            }),
            transport: None,
            load_source: None,
            beats: 0,
            ping_sent: Instant::now(),
            remote_cache: true,
            profile: None,
            availability_sent: 0,
            exposed: None,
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
        | ServerMessage::Prefetch { .. }
        | ServerMessage::Exposed(_)
        | ServerMessage::SecretBegin { .. }
        | ServerMessage::SecretChunk { .. }
        | ServerMessage::Handoff { .. }
        | ServerMessage::Cancel { .. }
        | ServerMessage::ContextOutputs { .. } => Err(Error::Protocol("message before welcome")),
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
        ServerMessage::Welcome { .. }
        | ServerMessage::Reject(_)
        | ServerMessage::Pong { .. }
        | ServerMessage::RunnerOffer(_)
        | ServerMessage::RunnerConfig { .. }
        | ServerMessage::RunnerStop { .. }
        | ServerMessage::Offer(_)
        | ServerMessage::Prefetch { .. }
        | ServerMessage::Exposed(_)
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

/// The boot id tells a cloned image, which kept its `machine-id`, from the original. Without either file the worker
/// states no host and is accounted for alone.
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

pub fn listen(addr: SocketAddr) -> Result<TcpListener> {
    Ok(TcpListener::bind(addr)?)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    fn encoded<M: Serialize>(message: &M) -> Result<Vec<u8>> {
        codec::append(message, Vec::new())
    }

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

    fn everyone() -> Arc<dyn tls::Roster> {
        Arc::new(|_: &Digest| Some(tls::Membership::Enrolled))
    }

    fn here() -> Host {
        Host::Ip([127, 0, 0, 1].into())
    }

    fn answer(server: &tls::Server, socket: &TcpStream) -> Result<rustls::Connection> {
        let until = Instant::now() + HEARTBEAT_DEADLINE;
        let mut conn = rustls::Connection::Server(server.greet(socket, until)?);
        handshake(&mut conn, socket, until)?;
        Ok(conn)
    }

    fn tls_pair() -> (Sender, Receiver) {
        let ((client, _), (_, server)) = tls_ends();
        (client, server)
    }

    /// Both ends of one connection, the client's first.
    fn tls_ends() -> ((Sender, Receiver), (Sender, Receiver)) {
        let server_identity = crate::identity::Identity::generate("controller").unwrap();
        let pin = server_identity.fingerprint();
        let server = crate::tls::server(server_identity, everyone()).unwrap();
        let client =
            crate::tls::client(crate::identity::Identity::generate("worker").unwrap(), pin)
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let conn = answer(&server, &socket).unwrap();
            split(conn, socket).unwrap()
        });
        let socket = TcpStream::connect(addr).unwrap();
        let conn = dial_tls(&socket, &here(), &client).unwrap();
        (split(conn, socket).unwrap(), accept.join().unwrap())
    }

    #[test]
    fn a_worker_that_keeps_asking_for_a_handoff_leaves_one_request_waiting() {
        let (_client, (server, _)) = tls_ends();
        let mut handoffs = Handoffs::new(server);
        // More entries than a window has room for, so every stream waits for a worker that never answers.
        let plan = || {
            Ok(HandoffPlan {
                entries: (0..2 * HANDOFF_WINDOW)
                    .map(|n| sentinel_protocol::handoff::Entry {
                        path: format!("f{n}"),
                        len: 0,
                        digest: [0; 32],
                        mode: 0o644,
                    })
                    .collect(),
                bytes: 0,
                open: Box::new(|_| Ok(Box::new(std::io::empty()))),
            })
        };
        for _ in 0..MAX_HANDOFF_STREAMS {
            handoffs.start(AttemptId::new(), plan()).unwrap();
        }
        let waiting = |handoffs: &Handoffs| handoffs.queue.lock().unwrap().waiting.len();
        let deadline = Instant::now() + Duration::from_secs(5);
        while waiting(&handoffs) > 0 {
            assert!(Instant::now() < deadline, "every stream has its work");
            thread::sleep(Duration::from_millis(5));
        }
        let again = AttemptId::new();
        for _ in 0..100 {
            handoffs.start(again, plan()).unwrap();
        }
        assert_eq!(waiting(&handoffs), 1);
        for _ in 1..sentinel_protocol::limits::MAX_LIST_ITEMS {
            handoffs.start(AttemptId::new(), plan()).unwrap();
        }
        assert!(handoffs.start(AttemptId::new(), plan()).is_err());
    }

    #[test]
    fn both_directions_can_be_full_at_once() {
        const FRAMES: u32 = 400;
        let (client, server) = tls_ends();
        let body = vec![7u8; 48 * 1024];
        thread::scope(|scope| {
            for (tx, mut rx) in [client, server] {
                tx.0.sock
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let body = &body;
                scope.spawn(move || {
                    for seq in 0..FRAMES {
                        tx.send(&ServerMessage::Spec {
                            attempt: [1; 16],
                            seq,
                            last: false,
                            bytes: body.clone(),
                        })
                        .expect("the peer keeps reading");
                    }
                });
                scope.spawn(move || {
                    // By now both writers sit in a full socket, and only reading lets either go on.
                    thread::sleep(Duration::from_millis(300));
                    for expected in 0..FRAMES {
                        let ServerMessage::Spec { seq, .. } =
                            rx.recv(Duration::from_secs(5)).unwrap()
                        else {
                            panic!("only spec frames were sent");
                        };
                        assert_eq!(seq, expected);
                    }
                });
            }
        });
    }

    #[test]
    fn transport_bytes_count_every_bulk_connection_of_the_session() {
        let (control, _control_peer) = tls_pair();
        let remote = LinkRemote {
            control,
            bulk: Mutex::new(BulkSlot::default()),
            fences: Mutex::new(HashMap::new()),
            router: Router::default(),
            handoffs: Router::default(),
            artifacts: Mutex::default(),
        };
        let cancel = ClientMessage::CacheCancel { attempt: [3; 16] };
        let (first, _first_peer) = tls_pair();
        remote.attach_bulk(first.clone());
        remote.send(&cancel).unwrap();
        remote.send(&cancel).unwrap();
        let first_out = first.bytes().0;
        assert!(first_out > 0);
        assert_eq!(remote.bulk_bytes().0, first_out);
        assert_eq!(remote.control.bytes().0, 0, "bulk-class sends went bulk");
        remote.detach_bulk();
        remote.send(&cancel).unwrap();
        assert_eq!(remote.bulk_bytes().0, first_out);
        let (second, _second_peer) = tls_pair();
        remote.attach_bulk(second.clone());
        remote.send(&cancel).unwrap();
        let second_out = second.bytes().0;
        assert!(second_out > 0);
        assert_eq!(remote.bulk_bytes().0, first_out + second_out);
    }

    #[test]
    fn a_borrowed_cache_push_encodes_exactly_like_the_owned_message() {
        let attempt = AttemptId::new();
        let bytes: Vec<u8> = (0..MAX_CACHE_CHUNK_BYTES as u32).map(|i| i as u8).collect();
        let owned = encoded(&ClientMessage::CachePush(Push {
            attempt: *attempt.as_bytes(),
            offset: 3 << 33,
            bytes: bytes.clone(),
        }))
        .unwrap();
        let borrowed = encoded(&PushRef {
            attempt: attempt.as_bytes(),
            offset: 3 << 33,
            bytes: &bytes,
        })
        .unwrap();
        assert_eq!(owned, borrowed);
        assert_matches!(codec::decode::<ClientMessage>(&borrowed).unwrap(), ClientMessage::CachePush(push) if push.offset == 3 << 33 && push.bytes == bytes);
    }

    #[test]
    fn a_borrowed_log_frame_encodes_exactly_like_the_owned_message() {
        let attempt = AttemptId::new();
        let bytes = vec![7u8; 300];
        let owned = encoded(&ClientMessage::Log {
            attempt: *attempt.as_bytes(),
            seq: 1 << 40,
            step: 3,
            stream: Stream::Stderr as u8,
            bytes: bytes.clone(),
        })
        .unwrap();
        let borrowed = encoded(&LogRef {
            attempt: attempt.as_bytes(),
            seq: 1 << 40,
            step: 3,
            stream: Stream::Stderr as u8,
            bytes: &bytes,
        })
        .unwrap();
        assert_eq!(owned, borrowed);
        assert_matches!(codec::decode::<ClientMessage>(&borrowed).unwrap(), ClientMessage::Log { seq, .. } if seq == 1 << 40);
    }

    #[test]
    fn a_send_to_a_peer_that_never_reads_fails_within_the_write_timeout() {
        let server_identity = crate::identity::Identity::generate("controller").unwrap();
        let pin = server_identity.fingerprint();
        let server = crate::tls::server(server_identity, everyone()).unwrap();
        let client =
            crate::tls::client(crate::identity::Identity::generate("worker").unwrap(), pin)
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let socket = TcpStream::connect(addr).unwrap();
            let _conn = dial_tls(&socket, &here(), &client).unwrap();
            thread::sleep(Duration::from_secs(10));
            drop(socket);
        });
        let (socket, _) = listener.accept().unwrap();
        let conn = answer(&server, &socket).unwrap();
        socket
            .set_write_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let (tx, _rx) = split(conn, socket).unwrap();
        let started = Instant::now();
        let big = vec![0u8; 48 * 1024];
        let failed = loop {
            if let Err(error) = tx.send(&ServerMessage::Spec {
                attempt: [1; 16],
                seq: 0,
                last: false,
                bytes: big.clone(),
            }) {
                break error;
            }
            assert!(started.elapsed() < Duration::from_secs(5), "never blocked");
        };
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_matches!(failed, Error::Lost | Error::Io(_), "{failed}");
        let again = Instant::now();
        assert!(
            tx.send(&ServerMessage::NoSpec { attempt: [1; 16] })
                .is_err()
        );
        assert!(again.elapsed() < Duration::from_millis(150));
        drop(peer);
    }

    fn sender_to_a_peer_that_never_reads() -> (Sender, thread::JoinHandle<()>) {
        let server_identity = crate::identity::Identity::generate("controller").unwrap();
        let pin = server_identity.fingerprint();
        let server = crate::tls::server(server_identity, everyone()).unwrap();
        let client =
            crate::tls::client(crate::identity::Identity::generate("worker").unwrap(), pin)
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let socket = TcpStream::connect(addr).unwrap();
            let _conn = dial_tls(&socket, &here(), &client).unwrap();
            thread::sleep(Duration::from_secs(10));
        });
        let (socket, _) = listener.accept().unwrap();
        let conn = answer(&server, &socket).unwrap();
        (split(conn, socket).unwrap().0, peer)
    }

    #[test]
    fn a_bounded_send_to_a_peer_that_never_reads_fails_fast_and_closes() {
        let (tx, peer) = sender_to_a_peer_that_never_reads();
        let big = vec![0u8; 48 * 1024];
        let overall = Instant::now();
        let (failed, took) = loop {
            let started = Instant::now();
            if let Err(error) = tx.send_bounded(
                &ServerMessage::Spec {
                    attempt: [1; 16],
                    seq: 0,
                    last: false,
                    bytes: big.clone(),
                },
                DISPATCH_WRITE_BOUND,
            ) {
                break (error, started.elapsed());
            }
            assert!(overall.elapsed() < Duration::from_secs(10), "never blocked");
        };
        assert_matches!(failed, Error::Lost | Error::Io(_), "{failed}");
        assert!(!is_busy(&failed));
        assert!(took < Duration::from_secs(2), "{took:?}");
        let again = Instant::now();
        let next = tx
            .send_bounded(
                &ServerMessage::NoSpec { attempt: [1; 16] },
                DISPATCH_WRITE_BOUND,
            )
            .unwrap_err();
        assert!(!is_busy(&next));
        assert!(again.elapsed() < Duration::from_millis(200));
        drop(peer);
    }

    #[test]
    fn a_bounded_send_skips_a_busy_connection_without_closing_it() {
        let (tx, _rx) = tls_pair();
        let held = tx.0.writer.lock().unwrap();
        let started = Instant::now();
        let refused = tx
            .send_bounded(
                &ServerMessage::NoSpec { attempt: [2; 16] },
                DISPATCH_WRITE_BOUND,
            )
            .unwrap_err();
        assert!(is_busy(&refused), "{refused}");
        assert!(started.elapsed() < Duration::from_millis(100));
        drop(held);
        tx.send_bounded(
            &ServerMessage::NoSpec { attempt: [2; 16] },
            DISPATCH_WRITE_BOUND,
        )
        .expect("busy must not have closed the connection");
    }

    #[test]
    fn an_offer_waits_for_the_write_in_progress_instead_of_returning_busy() {
        let (tx, mut rx) = tls_pair();
        let expected = Offer {
            attempt: AttemptId::new(),
            tenant: TenantId::new(),
            run: RunId::new(),
            job: JobId::new(),
            fence: Fence(7),
            lease_until: UnixMillis(123_456),
            cpu_millis: 2_000,
            memory_bytes: 4 << 30,
            image_digest: "sha256:test".into(),
            image_platform: "linux/amd64".into(),
            job_index: 3,
        };
        let message = ServerMessage::Offer(expected.to_wire());
        let held = tx.0.writer.lock().unwrap();
        let busy = tx.send_bounded(&message, DISPATCH_WRITE_BOUND).unwrap_err();
        assert!(is_busy(&busy), "{busy}");

        let (started_tx, started_rx) = mpsc::channel();
        let (sent_tx, sent_rx) = mpsc::channel();
        let sending = {
            let tx = tx.clone();
            let outgoing = expected.clone();
            thread::spawn(move || {
                started_tx.send(()).unwrap();
                sent_tx.send(offer(&tx, &outgoing)).unwrap();
            })
        };
        started_rx.recv().unwrap();
        assert_matches!(
            sent_rx.recv_timeout(Duration::from_millis(40)),
            Err(mpsc::RecvTimeoutError::Timeout),
            "the offer must wait for the writer rather than expire as BUSY"
        );
        drop(held);
        sent_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .unwrap();
        sending.join().unwrap();
        let ServerMessage::Offer(wire) = rx.recv(Duration::from_secs(1)).unwrap() else {
            panic!("the delivered frame must be the offer");
        };
        assert_eq!(Offer::from_wire(wire).unwrap(), expected);
    }

    fn context(trust: Trust) -> JobContext {
        JobContext {
            outputs: Vec::new(),
            source: None,
            source_valid_until: None,
            checkouts: Vec::new(),
            run: RunId::new(),
            repo: RepoId::new(),
            repo_name: "org/repo".to_string(),
            job: JobId::new(),
            job_name: "test".to_string(),
            sha: "0".repeat(40),
            event: EventValues {
                name: "pull_request".to_string(),
                ref_name: "refs/pull/7/merge".to_string(),
                key: "pr-7".to_string(),
                pr_number: Some(7),
                head_ref: Some("topic".to_string()),
                base_sha: Some("1".repeat(40)),
                ..EventValues::default()
            },
            cancelled: false,
            needs: vec![("build".to_string(), Outcome::Passed)],
            tenant: TenantId::new(),
            trust,
            reuse_fresh: false,
            storage: Default::default(),
        }
    }

    #[test]
    fn a_context_survives_the_wire_without_its_outputs() {
        let attempt = AttemptId::new();
        for trust in Trust::ALL {
            let expected = JobContext {
                reuse_fresh: true,
                ..context(trust)
            };
            let sent = JobContext {
                outputs: vec![("build".into(), "version".into(), "1.2.3".into())],
                ..expected.clone()
            };
            let bytes = encoded(&ServerMessage::Context(Box::new(sent.to_wire(attempt)))).unwrap();
            let ServerMessage::Context(wire) = codec::decode(&bytes).unwrap() else {
                panic!("a context decodes as one");
            };
            assert_eq!(JobContext::from_wire(*wire).unwrap(), (attempt, expected));
        }
    }

    #[test]
    fn a_context_with_an_unknown_trust_code_or_too_many_needs_is_refused() {
        let attempt = AttemptId::new();
        for bad in [3u8, 9, 255] {
            let mut wire = context(Trust::Protected).to_wire(attempt);
            wire.trust = bad;
            assert!(JobContext::from_wire(wire).is_err(), "trust {bad}");
        }
        let mut wire = context(Trust::Protected).to_wire(attempt);
        wire.needs = vec![("x".to_string(), 0); MAX_LIST_ITEMS + 1];
        assert!(JobContext::from_wire(wire).is_err());
    }

    #[test]
    fn outputs_past_their_bounds_are_refused_by_the_worker() {
        use sentinel_protocol::summary::{MAX_OUTPUT_RECORD_BYTES, MAX_OUTPUT_RECORDS};
        let output = |name: String, value: String| ("build".to_owned(), name, value);
        let mut held = Vec::new();
        let too_big = output("version".into(), "v".repeat(MAX_OUTPUT_RECORD_BYTES));
        assert!(append_outputs(&mut held, vec![too_big]).is_err());
        let most: Vec<_> = (0..MAX_LIST_ITEMS * MAX_OUTPUT_RECORDS)
            .map(|i| output(format!("n{i}"), "v".into()))
            .collect();
        append_outputs(&mut held, most).unwrap();
        // The bound is on the context, however many frames its outputs arrive in.
        assert!(append_outputs(&mut held, vec![output("one".into(), "v".into())]).is_err());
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
    // What a peer may send, and what a session ends over. A frame length
    // outside the bound, a second hello, a held list past its bound, a pong out of sequence and a push past
    // its bound are protocol violations, so the tests drive the wire themselves: the
    // Hello the worker would send, then what it never would.

    const MAX: u16 = sentinel_protocol::negotiate::SUPPORTED_MAX.0;

    fn hello_range(min: u16, max: u16) -> Hello {
        Hello {
            protocol_min: sentinel_protocol::negotiate::ProtocolVersion(min),
            protocol_max: sentinel_protocol::negotiate::ProtocolVersion(max),
            capabilities: sentinel_protocol::negotiate::Capabilities::REQUIRED
                .union(sentinel_protocol::negotiate::Capabilities::OS_LINUX),
            arch: sentinel_protocol::negotiate::Arch::X86_64,
            software: "boundary".into(),
        }
    }

    fn worker_hello() -> ClientMessage {
        ClientMessage::Hello {
            hello: hello_range(1, MAX),
            worker: *WorkerId::new().as_bytes(),
            capacity: Capacity {
                cpu_millis: 1_000,
                memory_bytes: 1 << 30,
            },
        }
    }

    /// A peer that writes the wire format itself, so a test can send a length no worker sends.
    struct Raw {
        conn: rustls::Connection,
        sock: TcpStream,
    }

    impl Raw {
        fn connect(addr: SocketAddr, client: tls::Client) -> Raw {
            let sock = TcpStream::connect(addr).unwrap();
            let conn = dial_tls(&sock, &here(), &client).unwrap();
            Raw { conn, sock }
        }

        fn write(&mut self, bytes: &[u8]) {
            self.conn.writer().write_all(bytes).unwrap();
            while self.conn.wants_write() {
                self.conn.write_tls(&mut self.sock).unwrap();
            }
        }

        /// One frame whose declared length is `length`, whatever the body actually holds.
        fn frame(&mut self, length: u32, body: &[u8]) {
            self.write(&length.to_be_bytes());
            self.write(body);
        }

        fn send<M: Serialize>(&mut self, message: &M) {
            let body = encoded(message).unwrap();
            self.frame(body.len() as u32, &body);
        }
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
                cancel: Vec::new(),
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
