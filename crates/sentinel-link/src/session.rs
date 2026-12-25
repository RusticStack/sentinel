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

use rustls::{ClientConnection, ServerConnection, pki_types::ServerName};
use sentinel_auth::secret::{Digest, Secret};
use sentinel_cache::remote::{
    Chunk, DIGEST_AT_END, End, Grant, Need, Push, Refusal, Refused, Serving, Upload,
};
use sentinel_core::{
    AttemptId, Event, FailureClass, Fence, JobId, Outcome, RepoId, RunId, RunnerLeaseId, TenantId,
    UnixMillis, WorkerId,
};
use sentinel_protocol::{
    cache::Trust,
    limits::{
        MAX_API_BODY_BYTES, MAX_ARTIFACT_BYTES, MAX_ARTIFACT_CHUNK_BYTES, MAX_ARTIFACT_ENTRIES,
        MAX_ARTIFACT_NAME_BYTES, MAX_ARTIFACT_OFFER_ENTRIES, MAX_ARTIFACT_PATH_BYTES,
        MAX_CONTROL_MESSAGE_BYTES, MAX_LIST_ITEMS, MAX_LOG_FRAME_BYTES,
    },
    logs::{Frame, MAX_GAPS, Stream},
    negotiate::{
        ACTIONS_MIN, CACHE_CANCEL_MIN, CANCEL_PUSH_MIN, CONTEXT_OUTPUTS_MIN, DIGEST_AT_END_MIN,
        DIGEST_FIRST_MIN, HANDOFF_CREDIT_MIN, Hello, MAX_CANCEL_PUSH, MAX_PREFETCH_IMAGES,
        MAX_PREFETCH_REFERENCE_BYTES, Negotiated, PREFETCH_MIN, PROFILE_MIN, Profile, RUNNER_MIN,
        Rejected,
    },
    summary::MAX_SUMMARY_BYTES,
};
use serde::{Deserialize, Serialize};

use crate::{Error, Result, identity::fingerprint_of};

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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Path {
    #[default]
    Unknown,
    Direct,
    Relay,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportStats {
    pub path: Path,
    pub rtt_ns: Option<u64>,
    pub reconnects: u64,
    pub helper_version: Option<String>,
    pub bytes_out: u64,
    pub bytes_in: u64,
}

pub type TransportSource = Arc<dyn Fn() -> TransportStats + Send + Sync>;

/// How busy the host has been since the last call, as `Availability::load_ns` counts it: busy CPU time per 100 ms.
/// `None` when there is nothing to compare with yet.
pub type LoadSource = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capacity {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ClientMessage {
    Hello {
        hello: Hello,
        worker: [u8; 16],
        name: String,
        enrollment: Option<String>,
        capacity: Capacity,
    },
    Ping {
        seq: u64,
        held: Vec<[u8; 16]>,
    },
    Ack {
        attempt: [u8; 16],
        fence: u64,
    },
    Decline {
        attempt: [u8; 16],
        fence: u64,
    },
    Report {
        attempt: [u8; 16],
        fence: u64,
        event: WireEvent,
        summary: Option<Vec<u8>>,
    },
    NeedSpec {
        attempt: [u8; 16],
    },
    Log {
        attempt: [u8; 16],
        seq: u64,
        step: u32,
        stream: u8,
        bytes: Vec<u8>,
    },
    LogEnd {
        attempt: [u8; 16],
        last_seq: u64,
        gaps: Vec<(u64, u64)>,
    },
    Abandon {
        attempt: [u8; 16],
        fence: u64,
    },
    ArtifactBegin {
        attempt: [u8; 16],
        name: String,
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
    Bye,
    Profile(Profile),
    BulkHello {
        worker: [u8; 16],
    },
    Transport(TransportStats),
    CacheNeed(Need),
    CacheOffer(Upload),
    CachePush(Push),
    CachePushEnd(End),
    CacheCancel {
        attempt: [u8; 16],
    },
    /// Protocol 12, appended last so every earlier variant keeps its index: what an artifact will carry, by
    /// content, before any body travels.
    ArtifactOffer {
        attempt: [u8; 16],
        name: String,
        entries: Vec<Offered>,
        last: bool,
    },
    /// Protocol 13: the worker's answer to a runner lease — whether it can host one ephemeral runner of
    /// that class. A refusal costs nothing: no configuration has been asked of GitHub yet.
    RunnerAck {
        lease: [u8; 16],
        accepted: bool,
    },
    /// Protocol 14, appended last so every earlier variant keeps its index: one artifact of a job this attempt
    /// needs, by its producing job and name.
    HandoffNeed {
        attempt: [u8; 16],
        from: String,
        artifact: String,
    },
    /// Protocol 18, appended last so every earlier variant keeps its index: what a runner-mode sandbox's
    /// `upload-artifact` sealed, offered to the tenant's own artifact store. It names the lease the sandbox
    /// serves rather than an attempt, because the artifact is a GitHub job's and the lease is what named it.
    RunnerArtifactBegin {
        lease: [u8; 16],
        name: String,
        bytes: u64,
        digest: [u8; 32],
    },
    /// One chunk of that artifact's body, in the order the sequence numbers it.
    RunnerArtifactData {
        lease: [u8; 16],
        seq: u32,
        bytes: Vec<u8>,
    },
    /// The body is complete; the controller commits the row and answers this frame.
    RunnerArtifactEnd {
        lease: [u8; 16],
        name: String,
    },
    /// Protocol 19, appended last so every earlier variant keeps its index: what this worker's runner-mode
    /// `actions/cache` tree holds per repository, as its own walk measured it. A repository the report no
    /// longer names holds nothing here; the controller answers with `ActionsEvict` when the tenant those
    /// bytes belong to stands at its hard threshold.
    ActionsCache {
        repos: Vec<([u8; 16], u64)>,
    },
    /// Protocol 20, appended last so every earlier variant keeps its index: how many more frames of the attempt's
    /// handoff the worker has room for, beyond `HANDOFF_WINDOW` at the start. Zero ends the stream.
    HandoffCredit {
        attempt: [u8; 16],
        frames: u32,
    },
}

struct LogRef<'a> {
    attempt: &'a [u8; 16],
    seq: u64,
    step: u32,
    stream: u8,
    bytes: &'a [u8],
}

const LOG_VARIANT: u32 = 6;

struct PushRef<'a> {
    attempt: &'a [u8; 16],
    offset: u64,
    bytes: &'a [u8],
}

const CACHE_PUSH_VARIANT: u32 = 20;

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
                s.serialize_field("bytes", self.0.bytes)?;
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
        s.serialize_field("bytes", self.bytes)?;
        s.end()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireEvent {
    PreparationStarted,
    StepsStarted,
    FinalizationStarted,
    Passed,
    Failed(u8),
}

impl WireEvent {
    pub fn from_event(event: Event) -> Option<WireEvent> {
        Some(match event {
            Event::PreparationStarted => WireEvent::PreparationStarted,
            Event::StepsStarted => WireEvent::StepsStarted,
            Event::FinalizationStarted => WireEvent::FinalizationStarted,
            Event::Passed => WireEvent::Passed,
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
            WireEvent::Failed(code) => Event::Failed(match code {
                0 => FailureClass::CommandFailed,
                1 => FailureClass::CommandSignaled,
                2 => FailureClass::OutOfMemory,
                3 => FailureClass::ExecutionTimeout,
                5 => FailureClass::Canceled,
                6 => FailureClass::Preparation,
                10 => FailureClass::Publication,
                11 => FailureClass::Runtime,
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
    Offer(WireOffer),
    Spec {
        attempt: [u8; 16],
        seq: u32,
        last: bool,
        bytes: Vec<u8>,
    },
    NoSpec {
        attempt: [u8; 16],
    },
    Context(WireContext),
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
    Source {
        attempt: [u8; 16],
        access: sentinel_protocol::source::Access,
    },
    ArtifactGrant {
        attempt: [u8; 16],
        name: String,
    },
    ArtifactVerdict {
        attempt: [u8; 16],
        name: String,
        code: u8,
    },
    /// Appended last: postcard encodes enum variants positionally.
    Context2(WireContext2),

    CacheGrant(Grant),
    CacheChunk(Chunk),
    CacheEnd(End),
    CacheRefused(Refused),
    Prefetch {
        images: Vec<String>,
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
    /// Protocol 11: cancellation pushed when it commits; the heartbeat's `cancel` still repeats it.
    Cancel {
        attempts: Vec<[u8; 16]>,
    },
    /// Protocol 12: the offered entries whose bytes this tenant already holds, by index into the offer.
    ArtifactHeld {
        attempt: [u8; 16],
        name: String,
        held: Vec<u32>,
    },
    /// Protocol 13: one ephemeral runner this worker is offered the capacity for. The lease id is minted
    /// for this offer and never reused; the class is the label set it satisfies.
    RunnerOffer(RunnerLeaseWire),
    /// Protocol 13: the just-in-time configuration of an accepted runner lease, delivered once. It is a
    /// credential: the frame is wiped after it is sent and never logged.
    RunnerConfig {
        lease: [u8; 16],
        config: sentinel_protocol::secrets::SecretBytes,
    },
    /// Protocol 13: leases the worker no longer holds — ended, idle, or released by the controller.
    RunnerStop {
        leases: Vec<[u8; 16]>,
    },
    /// Protocol 14, appended last so every earlier variant keeps its index: the job's context with the declared
    /// outputs of the jobs it needs.
    Context3(WireContext3),
    /// One frame of a handoff artifact's stream (protocol 14 and later).
    Handoff {
        attempt: [u8; 16],
        part: sentinel_protocol::handoff::Part,
    },
    /// Protocol 15, appended last so every earlier variant keeps its index: one additional checkout of the
    /// attempt's job — the checkout's index in the job's spec, the repository the worker's mirror is keyed by,
    /// the revision the controller resolved for it and the access that fetch runs under. One frame per
    /// checkout, in index order, so an access never has to share a 64 KiB frame with another; sent after the
    /// context, ahead of the spec.
    CheckoutSource {
        attempt: [u8; 16],
        index: u32,
        repo: [u8; 16],
        revision: String,
        /// True when `revision` is the manifest's recorded one, so a fetch that cannot find it is reported
        /// as a vanished recorded revision rather than an unknown one.
        recorded: bool,
        access: sentinel_protocol::source::Access,
    },
    /// Protocol 16, appended last so every earlier variant keeps its index: `Context3` plus the run's
    /// forced-refresh flag for task-result reuse.
    Context4(WireContext4),
    /// Protocol 17, appended last so every earlier variant keeps its index: the boundary of the job one
    /// runner lease took, sent as soon as GitHub names the job. A sandbox that has not received one
    /// serves no cache or artifact call at all.
    RunnerScope {
        lease: [u8; 16],
        scope: RunnerScopeWire,
    },
    /// Protocol 18, appended last so every earlier variant keeps its index: the controller's answer about
    /// one runner-mode artifact. `code` is an `ArtifactCode`: `Stored` closes the artifact when the row
    /// committed, and any other code fails it — the sandbox then removes the copy on its own disk, because
    /// an artifact the tenant holds no row for is not one a later job of the run may restore.
    RunnerArtifactVerdict {
        lease: [u8; 16],
        name: String,
        code: u8,
    },
    /// Protocol 19, appended last so every earlier variant keeps its index: the repositories of a tenant at
    /// its hard storage threshold whose runner-mode caches must give way. The caches go before artifacts are
    /// refused, and the worker answers a later `ActionsCache` report with the bytes it now holds.
    ActionsEvict {
        repos: Vec<[u8; 16]>,
    },
    /// Protocol 20, appended last so every earlier variant keeps its index: some of the outputs that belong to the
    /// context sent just before, by producing job and name.
    ContextOutputs {
        attempt: [u8; 16],
        outputs: Vec<(String, String, String)>,
    },
}

/// A runner lease as the wire states it: what the worker needs to accept or refuse one, and nothing
/// about the job it will run, which GitHub decides later.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerLeaseWire {
    pub lease: [u8; 16],
    /// The class the lease satisfies, as its label spells it.
    pub class: String,
    /// How long the offer stands unless the controller renews it.
    pub lease_until_ms: i64,
    /// What the sandbox may take: the class's vCPUs and the memory the class reserves.
    pub cpu_millis: u64,
    pub memory_bytes: u64,
}

/// The boundary one runner lease's job may read and write (protocol 17): the tenant and repository the
/// lease was minted for, the trust its provenance allows, and the GitHub run and job the delivery named.
/// It is the controller's statement about the sandbox, never the client's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerScopeWire {
    pub tenant: [u8; 16],
    pub repo: [u8; 16],
    pub trust: u8,
    pub run: u64,
    pub job: u64,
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
    Refused,
    Retry,
}

/// Setuid, setgid and sticky are never carried: an artifact is data, not a privileged executable.
pub const ARTIFACT_MODE_BITS: u32 = 0o777;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactCode {
    Stored,
    NotDeclared,
    Duplicate,
    Invalid,
    TooLarge,
    Absent,
    CaptureFailed,
    Stale,
    Store,
    /// The tenant is at its hard storage threshold: its caches were evicted first and the artifact was refused
    /// (the row records used, limit and the largest classes). Code 9, which an older worker reads as `stale` and
    /// so fails the artifact rather than storing it.
    QuotaExceeded,
}

impl ArtifactCode {
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Stored => 0,
            Self::NotDeclared => 1,
            Self::Duplicate => 2,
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
            2 => Self::Duplicate,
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

#[derive(Debug, Serialize, Deserialize)]
pub struct WireContext {
    pub attempt: [u8; 16],
    pub run: [u8; 16],
    pub repo: [u8; 16],
    pub repo_name: String,
    pub job: [u8; 16],
    pub job_name: String,
    pub sha: String,
    pub cancelled: bool,
    pub needs: Vec<(String, u8)>,
    pub event: String,
    pub event_ref: String,
    pub base_ref: Option<String>,
    pub pr_number: Option<u64>,
    pub event_key: String,
}

/// `trust` is never defaulted: an undecodable byte is a protocol error, not a guessed cache boundary.
#[derive(Debug, Serialize, Deserialize)]
pub struct WireContext2 {
    pub attempt: [u8; 16],
    pub run: [u8; 16],
    pub repo: [u8; 16],
    pub repo_name: String,
    pub job: [u8; 16],
    pub job_name: String,
    pub sha: String,
    pub cancelled: bool,
    pub needs: Vec<(String, u8)>,
    pub event: String,
    pub event_ref: String,
    pub base_ref: Option<String>,
    pub pr_number: Option<u64>,
    pub event_key: String,
    pub tenant: [u8; 16],
    pub trust: u8,
}

/// `outputs` arrives at protocol 14 and later: the declared outputs of the jobs this job needs, as
/// `(producing job, name, value)`. They are plain text and public within the tenant, so nothing redacts them.
#[derive(Debug, Serialize, Deserialize)]
pub struct WireContext3 {
    pub base: WireContext2,
    pub outputs: Vec<(String, String, String)>,
}

/// Protocol 15: `Context3` plus the run's forced-refresh flag for task-result reuse.
#[derive(Debug, Serialize, Deserialize)]
pub struct WireContext4 {
    pub base: WireContext3,
    pub reuse_fresh: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventContext {
    pub name: String,
    pub ref_name: String,
    pub base_ref: Option<String>,
    pub pr_number: Option<u64>,
    pub key: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobContext {
    pub source: Option<sentinel_protocol::source::Access>,
    /// Worker-local, never on the wire: the monotonic instant at which `source` stops being usable, stamped
    /// when the access arrives. The wall-clock `expires_ms` inside the access can be stepped by the host clock.
    pub source_valid_until: Option<std::time::Instant>,
    /// The job's additional checkouts, in the job spec's declaration order. Empty for every job that
    /// declares none, which is what a session below protocol 14 can be given.
    pub checkouts: Vec<CheckoutSource>,
    pub run: RunId,
    pub repo: RepoId,
    pub repo_name: String,
    pub job: JobId,
    pub job_name: String,
    pub sha: String,
    pub event: EventContext,
    pub cancelled: bool,
    pub needs: Vec<(String, Outcome)>,
    pub tenant: Option<TenantId>,
    pub trust: Trust,
    /// The declared outputs of the jobs in `needs`, by producing job and name: bounded, plain text, never secrets.
    pub outputs: Vec<(String, String, String)>,
    /// This run asked for fresh execution of every reusable task, so no sealed result may be served to it.
    pub reuse_fresh: bool,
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
    pub revision: String,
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
        revision: String,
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
        Outcome::Canceled => 2,
        Outcome::TimedOut => 3,
        Outcome::Failed => 4,
        Outcome::InfraFailed => 5,
    }
}

const fn outcome_from_code(code: u8) -> Option<Outcome> {
    Some(match code {
        0 => Outcome::Passed,
        1 => Outcome::Skipped,
        2 => Outcome::Canceled,
        3 => Outcome::TimedOut,
        4 => Outcome::Failed,
        5 => Outcome::InfraFailed,
        _ => return None,
    })
}

impl JobContext {
    pub(crate) fn to_wire(&self, attempt: AttemptId) -> WireContext {
        WireContext {
            attempt: *attempt.as_bytes(),
            run: *self.run.as_bytes(),
            repo: *self.repo.as_bytes(),
            repo_name: self.repo_name.clone(),
            job: *self.job.as_bytes(),
            job_name: self.job_name.clone(),
            sha: self.sha.clone(),
            cancelled: self.cancelled,
            needs: self
                .needs
                .iter()
                .map(|(name, outcome)| (name.clone(), outcome_code(*outcome)))
                .collect(),
            event: self.event.name.clone(),
            event_ref: self.event.ref_name.clone(),
            base_ref: self.event.base_ref.clone(),
            pr_number: self.event.pr_number,
            event_key: self.event.key.clone(),
        }
    }

    pub(crate) fn to_wire2(&self, attempt: AttemptId) -> WireContext2 {
        WireContext2 {
            attempt: *attempt.as_bytes(),
            run: *self.run.as_bytes(),
            repo: *self.repo.as_bytes(),
            repo_name: self.repo_name.clone(),
            job: *self.job.as_bytes(),
            job_name: self.job_name.clone(),
            sha: self.sha.clone(),
            cancelled: self.cancelled,
            needs: self
                .needs
                .iter()
                .map(|(name, outcome)| (name.clone(), outcome_code(*outcome)))
                .collect(),
            event: self.event.name.clone(),
            event_ref: self.event.ref_name.clone(),
            base_ref: self.event.base_ref.clone(),
            pr_number: self.event.pr_number,
            event_key: self.event.key.clone(),
            tenant: self.tenant.map(|id| *id.as_bytes()).unwrap_or([0; 16]),
            trust: self.trust.to_u8(),
        }
    }

    pub(crate) fn to_wire3(&self, attempt: AttemptId) -> WireContext3 {
        WireContext3 {
            base: self.to_wire2(attempt),
            outputs: self.outputs.clone(),
        }
    }

    pub(crate) fn to_wire4(&self, attempt: AttemptId) -> WireContext4 {
        WireContext4 {
            base: self.to_wire3(attempt),
            reuse_fresh: self.reuse_fresh,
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
                event: EventContext {
                    name: wire.event,
                    ref_name: wire.event_ref,
                    base_ref: wire.base_ref,
                    pr_number: wire.pr_number,
                    key: wire.event_key,
                },
                cancelled: wire.cancelled,
                needs: decode_needs(wire.needs)?,
                // The wire could not say it: the safest scope is the one a pull request would get.
                tenant: None,
                trust: Trust::PullRequest,
                outputs: Vec::new(),
                // A format that cannot state it never asked for a fresh run.
                reuse_fresh: false,
            },
        ))
    }

    fn from_wire2(wire: WireContext2) -> Result<(AttemptId, JobContext)> {
        let trust = Trust::from_u8(wire.trust).ok_or(Error::Protocol("trust"))?;
        let tenant = if wire.tenant == [0; 16] {
            None
        } else {
            Some(TenantId::from_bytes(wire.tenant).map_err(|_| Error::Protocol("id"))?)
        };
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
                event: EventContext {
                    name: wire.event,
                    ref_name: wire.event_ref,
                    base_ref: wire.base_ref,
                    pr_number: wire.pr_number,
                    key: wire.event_key,
                },
                cancelled: wire.cancelled,
                needs: decode_needs(wire.needs)?,
                tenant,
                trust,
                outputs: Vec::new(),
                // A format below 15 cannot state the run's forced refresh, so it never asked for one.
                reuse_fresh: false,
            },
        ))
    }
}

impl JobContext {
    fn from_wire3(wire: WireContext3) -> Result<(AttemptId, JobContext)> {
        let (attempt, mut context) = JobContext::from_wire2(wire.base)?;
        context.outputs = decode_outputs(wire.outputs)?;
        Ok((attempt, context))
    }

    fn from_wire4(wire: WireContext4) -> Result<(AttemptId, JobContext)> {
        let (attempt, mut context) = JobContext::from_wire3(wire.base)?;
        context.reuse_fresh = wire.reuse_fresh;
        Ok((attempt, context))
    }
}

/// The outputs a context may carry: every job in `needs` at its declared maximum, each value at the schema's own
/// bound. A frame past this did not come from a controller this worker talks to, and is refused as a whole.
fn decode_outputs(wire: Vec<(String, String, String)>) -> Result<Vec<(String, String, String)>> {
    use sentinel_protocol::summary::{MAX_OUTPUT_RECORD_BYTES, MAX_OUTPUT_RECORDS};
    if wire.len() > MAX_LIST_ITEMS * MAX_OUTPUT_RECORDS {
        return Err(Error::Protocol("outputs list"));
    }
    if wire
        .iter()
        .any(|(job, name, value)| job.len() + name.len() + value.len() > MAX_OUTPUT_RECORD_BYTES)
    {
        return Err(Error::Protocol("output size"));
    }
    Ok(wire)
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

pub(crate) fn context_message(
    protocol: u16,
    context: &JobContext,
    attempt: AttemptId,
) -> ServerMessage {
    if protocol >= 16 {
        let mut wire = context.to_wire4(attempt);
        wire.base.base.trust = context.trust.for_protocol(protocol).to_u8();
        ServerMessage::Context4(wire)
    } else if protocol >= 14 {
        let mut wire = context.to_wire3(attempt);
        wire.base.trust = context.trust.for_protocol(protocol).to_u8();
        ServerMessage::Context3(wire)
    } else if protocol >= 6 {
        let mut wire = context.to_wire2(attempt);
        wire.trust = context.trust.for_protocol(protocol).to_u8();
        ServerMessage::Context2(wire)
    } else {
        ServerMessage::Context(context.to_wire(attempt))
    }
}

/// Sends a job's context, its outputs in as many frames as they need: a job that depends on many others can be owed
/// more of them than one frame holds.
pub(crate) fn send_context(
    sender: &Sender,
    protocol: u16,
    context: &mut JobContext,
    attempt: AttemptId,
) -> Result<()> {
    let outputs = if protocol >= CONTEXT_OUTPUTS_MIN.0 {
        std::mem::take(&mut context.outputs)
    } else {
        Vec::new()
    };
    sender.send(&context_message(protocol, context, attempt))?;
    let mut outputs = outputs.into_iter().peekable();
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
    Enrollment,
    Identity,
    Capacity,
    Unavailable,
    /// The certificate belongs to a worker that was revoked or uninstalled. Appended last: the variants
    /// before it keep their wire index.
    Revoked,
}

impl Rejection {
    /// Whether the same hello can never be admitted: the operator has to act on this worker. Every other refusal
    /// can pass without that, when the controller is upgraded, reconfigured or free again.
    pub fn permanent(&self) -> bool {
        matches!(
            self,
            Self::NotEnrolled | Self::Enrollment | Self::Identity | Self::Revoked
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
            Self::Enrollment => {
                "the enrollment secret was not accepted (unknown, spent, expired or withdrawn)"
            }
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
    fn admit(
        &self,
        fingerprint: &Digest,
        worker: WorkerId,
        name: &str,
        hello: &Hello,
        enrollment: Option<&Secret>,
        capacity: Capacity,
    ) -> std::result::Result<Admitted, Rejection>;

    #[allow(clippy::too_many_arguments)]
    fn admit_from(
        &self,
        _source: Option<std::net::IpAddr>,
        fingerprint: &Digest,
        worker: WorkerId,
        name: &str,
        hello: &Hello,
        enrollment: Option<&Secret>,
        capacity: Capacity,
    ) -> std::result::Result<Admitted, Rejection> {
        self.admit(fingerprint, worker, name, hello, enrollment, capacity)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Beat {
    pub lease_until: UnixMillis,
    pub stop: Vec<AttemptId>,
    pub cancel: Vec<AttemptId>,
}

pub trait SessionHandler: Send + Sync {
    fn spec_requested(
        &self,
        _worker: WorkerId,
        _attempt: AttemptId,
        _sender: Sender,
        _protocol: u16,
    ) -> bool {
        false
    }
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
    fn spec(&self, worker: WorkerId, attempt: AttemptId) -> Option<(JobContext, Vec<u8>)>;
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
    /// The worker's answer to a runner lease: it can host the runner, or it cannot.
    fn runner_acked(&self, _worker: WorkerId, _lease: RunnerLeaseId, _accepted: bool) {}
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
    /// A runner-mode sandbox offers one sealed artifact: its name, the body's length and the digest the
    /// worker computed over it. The controller answers once, with the grant or the reason it refuses.
    fn runner_artifact_begin(
        &self,
        _worker: WorkerId,
        _lease: RunnerLeaseId,
        _name: &str,
        _bytes: u64,
        _digest: [u8; 32],
    ) -> ArtifactReply {
        ArtifactReply::Verdict(ArtifactCode::Stale)
    }
    /// One chunk of that body; `Some` fails the artifact, `None` accepts the chunk.
    fn runner_artifact_data(
        &self,
        _worker: WorkerId,
        _lease: RunnerLeaseId,
        _seq: u32,
        _bytes: &[u8],
    ) -> Option<ArtifactCode> {
        Some(ArtifactCode::Stale)
    }
    fn runner_artifact_end(
        &self,
        _worker: WorkerId,
        _lease: RunnerLeaseId,
        _name: &str,
    ) -> ArtifactCode {
        ArtifactCode::Stale
    }
    /// What one worker's runner-mode cache tree holds, per repository. The answer is the repositories whose
    /// entries must give way now, because their tenant stands at its hard threshold.
    fn actions_cache_reported(&self, _worker: WorkerId, _repos: &[(RepoId, u64)]) -> Vec<RepoId> {
        Vec::new()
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
    closing: std::sync::atomic::AtomicBool,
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
    pub(crate) fn send<M: Serialize>(&self, message: &M) -> Result<()> {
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
            let mut buffer = std::mem::take(&mut *scratch);
            let outcome = if sensitive {
                match postcard::to_allocvec(message) {
                    Err(_) => Err(Error::Protocol("encode")),
                    Ok(mut payload) => {
                        buffer.extend_from_slice(&payload);
                        payload.fill(0);
                        let len = buffer.len() - 4;
                        if len > MAX_CONTROL_MESSAGE_BYTES {
                            Err(Error::Protocol("frame too large"))
                        } else {
                            buffer[..4].copy_from_slice(&(len as u32).to_be_bytes());
                            self.write_frame(&buffer, bound)
                        }
                    }
                }
            } else {
                let encoded = postcard::to_extend(message, buffer);
                buffer = match encoded {
                    Ok(encoded) => encoded,
                    Err(_) => return Err(Error::Protocol("encode")),
                };
                let len = buffer.len() - 4;
                if len > MAX_CONTROL_MESSAGE_BYTES {
                    Err(Error::Protocol("frame too large"))
                } else {
                    buffer[..4].copy_from_slice(&(len as u32).to_be_bytes());
                    self.write_frame(&buffer, bound)
                }
            };
            if sensitive {
                buffer.fill(0);
            }
            *scratch = buffer;
            outcome
        })
    }

    fn write_frame(&self, frame: &[u8], bound: Option<Duration>) -> Result<()> {
        if self.0.closing.load(Ordering::Acquire) {
            // A failed write here would reset the socket before the peer reads the close alert, so the frame is dropped.
            return Ok(());
        }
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

    pub fn close_notify(&self) {
        self.0.closing.store(true, Ordering::Release);
        let deadline = Instant::now() + CLOSE_WRITE_TIMEOUT;
        let writer = loop {
            match self.0.try_writer() {
                None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(1)),
                writer => break writer,
            }
        };
        if let Some(mut encrypted) = writer {
            let _ = self.0.sock.set_write_timeout(Some(CLOSE_WRITE_TIMEOUT));
            {
                let mut conn = self.0.conn.lock().unwrap_or_else(|p| p.into_inner());
                conn.send_close_notify();
                let _ = take_records(&mut conn, &mut encrypted);
            }
            let _ = self.0.flush(&mut encrypted);
        }
        let _ = self.0.sock.shutdown(Shutdown::Write);
    }

    pub fn peer_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.0.sock.peer_addr()
    }
}

const CLOSE_WRITE_TIMEOUT: Duration = Duration::from_millis(50);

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
        let message: M =
            postcard::from_bytes(&self.plain[4..4 + len]).map_err(|_| Error::Protocol("decode"))?;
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
                    return Err(Error::Closed);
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
                conn.process_new_packets()
                    .map_err(|e| Error::Tls(e.to_string()))?;
                let before = self.plain.len();
                move_plaintext(&mut conn, &mut self.plain)?;
                if self.plain.len() == before && conn.read_tls(&mut slice).is_err() {
                    return Err(Error::Protocol("tls buffer"));
                }
            }
        }
        conn.process_new_packets()
            .map_err(|e| Error::Tls(e.to_string()))?;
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
        closing: std::sync::atomic::AtomicBool::new(false),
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
    protocol: u16,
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
        if self.protocol >= HANDOFF_CREDIT_MIN.0 {
            let _ = via.send(&ClientMessage::HandoffCredit {
                attempt: *attempt.as_bytes(),
                frames,
            });
        }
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
        let at_end = upload.digest == DIGEST_AT_END;
        if at_end && !self.digest_at_end() {
            return Err(Refusal::Store);
        }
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
            CacheAnswer::End if !at_end => {
                claim.terminal = true;
                return Ok(upload.digest);
            }
            CacheAnswer::Grant(grant) => grant,
            CacheAnswer::End | CacheAnswer::Chunk(_) => return Err(Refusal::Store),
        };
        let mut offset = 0u64;
        let mut skip = start.offset;
        let mut buffer = vec![0u8; MAX_CACHE_CHUNK_BYTES];
        let mut sent = 0u64;
        let mut hasher = at_end.then(blake3::Hasher::new);
        loop {
            if Instant::now() >= deadline {
                return Err(Refusal::Aborted);
            }
            let read = source.read(&mut buffer).map_err(|_| Refusal::Aborted)?;
            if read == 0 {
                break;
            }
            let mut piece = &buffer[..read];
            if let Some(hasher) = hasher.as_mut() {
                hasher.update(piece);
            }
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
        let digest = match hasher {
            Some(hasher) => *hasher.finalize().as_bytes(),
            None => upload.digest,
        };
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

    fn digest_at_end(&self) -> bool {
        self.protocol >= DIGEST_AT_END_MIN.0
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
        if !self.terminal && self.remote.protocol >= CACHE_CANCEL_MIN.0 {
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

fn handshake(
    conn: &mut rustls::Connection,
    socket: &TcpStream,
    deadline: Duration,
    arrival: Option<&Arrival>,
) -> Result<()> {
    let started = Instant::now();
    let mut sock = socket;
    while conn.is_handshaking() {
        if arrival.is_some_and(Arrival::handed) {
            return Err(Error::Closed);
        }
        if started.elapsed() >= deadline {
            return Err(Error::Lost);
        }
        match conn.complete_io(&mut sock) {
            Ok(_) => {}
            Err(e)
                if arrival.is_some()
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

pub const ARRIVAL_POLL: Duration = Duration::from_millis(20);

#[derive(Debug, Default)]
pub struct Arrival(std::sync::atomic::AtomicU8);

impl Arrival {
    const WAITING: u8 = 0;
    const HANDED: u8 = 1;
    const ADMITTING: u8 = 2;
    const ANSWERED: u8 = 3;
    const UNANSWERED: u8 = 4;
    const LEFT: u8 = 5;

    pub fn hand_off(&self) -> bool {
        self.0
            .compare_exchange(
                Self::WAITING,
                Self::HANDED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub fn admitting(&self) -> bool {
        self.0.load(Ordering::Acquire) == Self::ADMITTING
    }

    pub fn answered(&self) -> Option<bool> {
        match self.0.load(Ordering::Acquire) {
            Self::ANSWERED => Some(true),
            Self::UNANSWERED => Some(false),
            _ => None,
        }
    }

    pub fn leave(&self) {
        let _ = self
            .0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |state| match state {
                Self::WAITING | Self::ADMITTING => Some(Self::LEFT),
                Self::HANDED => Some(Self::ANSWERED),
                _ => None,
            });
    }

    fn handed(&self) -> bool {
        self.0.load(Ordering::Acquire) == Self::HANDED
    }

    fn admit(&self) -> bool {
        self.0
            .compare_exchange(
                Self::WAITING,
                Self::ADMITTING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    fn close(&self, tx: &Sender, socket: &TcpStream, within: Duration) {
        tx.close_notify();
        let started = Instant::now();
        let _ = socket.set_read_timeout(Some(ARRIVAL_POLL));
        let mut sink = [0u8; 2048];
        let answered = loop {
            match (&*socket).read(&mut sink) {
                Ok(0) => break true,
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => break true,
            }
            if started.elapsed() >= within {
                break false;
            }
        };
        self.0.store(
            if answered {
                Self::ANSWERED
            } else {
                Self::UNANSWERED
            },
            Ordering::Release,
        );
    }
}

fn configure(socket: &TcpStream, read: Duration) -> Result<()> {
    socket.set_read_timeout(Some(read))?;
    socket.set_write_timeout(Some(HEARTBEAT_DEADLINE))?;
    socket.set_nodelay(true)?;
    Ok(())
}

pub fn accept(
    socket: TcpStream,
    config: Arc<rustls::ServerConfig>,
    admission: &dyn Admission,
) -> Result<Accepted> {
    accept_within(socket, config, admission, HANDSHAKE_DEADLINE)
}

pub fn accept_within(
    socket: TcpStream,
    config: Arc<rustls::ServerConfig>,
    admission: &dyn Admission,
    deadline: Duration,
) -> Result<Accepted> {
    accept_watched(socket, config, admission, deadline, None)
}

pub fn accept_arriving(
    socket: TcpStream,
    config: Arc<rustls::ServerConfig>,
    admission: &dyn Admission,
    deadline: Duration,
    arrival: &Arrival,
    answer_within: Duration,
) -> Result<Accepted> {
    accept_watched(
        socket,
        config,
        admission,
        deadline,
        Some((arrival, answer_within)),
    )
}

fn accept_watched(
    socket: TcpStream,
    config: Arc<rustls::ServerConfig>,
    admission: &dyn Admission,
    deadline: Duration,
    arrival: Option<(&Arrival, Duration)>,
) -> Result<Accepted> {
    let started = Instant::now();
    let watched = arrival.map(|(arrival, _)| arrival);
    configure(
        &socket,
        match watched {
            Some(_) => ARRIVAL_POLL.min(deadline),
            None => deadline.min(HEARTBEAT_DEADLINE),
        },
    )?;
    let mut conn = rustls::Connection::Server(
        ServerConnection::new(config).map_err(|e| Error::Tls(e.to_string()))?,
    );
    let handshaken = handshake(&mut conn, &socket, deadline, watched);
    if let (Err(Error::Closed), Some((arrival, within))) = (&handshaken, arrival) {
        let (tx, rx) = split(conn, socket)?;
        arrival.close(&tx, &rx.sock, within);
        return Err(Error::Closed);
    }
    handshaken?;
    let fingerprint = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(fingerprint_of)
        .ok_or(Error::Protocol("no client certificate"))?;
    let source = socket.peer_addr().ok().map(|addr| addr.ip());
    let (tx, mut rx) = split(conn, socket)?;
    let first = loop {
        let remaining = deadline.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(Error::Lost);
        }
        let Some((arrival, within)) = arrival else {
            break rx.recv::<ClientMessage>(remaining)?;
        };
        if !arrival.handed()
            && let Some(message) = rx.recv_timeout::<ClientMessage>(ARRIVAL_POLL.min(remaining))?
            && arrival.admit()
        {
            break message;
        }
        if arrival.handed() {
            arrival.close(&tx, &rx.sock, within);
            return Err(Error::Closed);
        }
    };
    match first {
        ClientMessage::Hello {
            hello,
            worker,
            name,
            enrollment,
            capacity,
        } => {
            let worker = WorkerId::from_bytes(worker).map_err(|_| Error::Protocol("worker id"))?;
            let secret = match enrollment.as_deref() {
                Some(text) => Some(
                    sentinel_auth::token::parse(text)
                        .ok_or(Error::Protocol("enrollment secret"))?,
                ),
                None => None,
            };
            match admission.admit_from(
                source,
                &fingerprint,
                worker,
                &name,
                &hello,
                secret.as_ref(),
                capacity,
            ) {
                Ok(admitted) => {
                    tx.send(&ServerMessage::Welcome {
                        worker: *admitted.worker.as_bytes(),
                        negotiated: admitted.negotiated,
                        heartbeat_interval_ms: HEARTBEAT_INTERVAL.as_millis() as u32,
                    })?;
                    Ok(Accepted::Control(WorkerSession {
                        rx,
                        tx,
                        admitted,
                        fingerprint,
                        capacity,
                        profiled: false,
                    }))
                }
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

    pub fn serve(
        &mut self,
        handler: &dyn SessionHandler,
        protocol: u16,
        alive: &dyn Fn() -> bool,
    ) -> Result<()> {
        let mut profiled = true;
        serve_connection(
            handler,
            self.worker,
            protocol,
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

    pub fn serve(&mut self, handler: &dyn SessionHandler) -> Result<()> {
        let worker = self.admitted.worker;
        let protocol = self.admitted.negotiated.protocol.0;
        serve_connection(
            handler,
            worker,
            protocol,
            None,
            &mut self.profiled,
            self.capacity,
            &mut self.rx,
            &self.tx,
        )
    }
}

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
    leases: HashMap<RunnerLeaseId, OpenArtifact>,
}

impl OpenArtifacts<'_> {
    fn drop_attempt(&self, attempt: AttemptId, open: OpenArtifact) {
        if let Some(grant) = open.grant {
            self.handler.artifact_dropped(self.worker, attempt, grant);
        }
    }

    fn drop_lease(&self, lease: RunnerLeaseId, open: OpenArtifact) {
        if open.grant.is_some() {
            // An end that names nothing settles the artifact as invalid.
            self.handler.runner_artifact_end(self.worker, lease, "");
        }
    }
}

impl Drop for OpenArtifacts<'_> {
    fn drop(&mut self) {
        for (attempt, open) in std::mem::take(&mut self.attempts) {
            self.drop_attempt(attempt, open);
        }
        for (lease, open) in std::mem::take(&mut self.leases) {
            self.drop_lease(lease, open);
        }
    }
}

/// A refused artifact is remembered until its worker begins another; an attempt that never does must not stay for
/// the life of the connection.
fn forget_refused<K: Eq + std::hash::Hash>(open: &mut HashMap<K, OpenArtifact>) {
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

fn send_runner_verdict(
    sender: &Sender,
    lease: RunnerLeaseId,
    name: String,
    code: ArtifactCode,
) -> Result<()> {
    sender.send(&ServerMessage::RunnerArtifactVerdict {
        lease: *lease.as_bytes(),
        name,
        code: code.to_u8(),
    })
}

#[allow(clippy::too_many_arguments)]
fn serve_connection(
    handler: &dyn SessionHandler,
    worker: WorkerId,
    protocol: u16,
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
        leases: HashMap::new(),
    };
    let mut handoffs = Handoffs::new(tx.clone(), protocol);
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
                if protocol < RUNNER_MIN.0 {
                    return Err(Error::Protocol("runner ack needs protocol 13"));
                }
                let lease = RunnerLeaseId::from_bytes(lease).map_err(|_| Error::Protocol("id"))?;
                handler.runner_acked(worker, lease, accepted);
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
            ClientMessage::NeedSpec { attempt } => {
                let id = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                if handler.spec_requested(worker, id, tx.clone(), protocol) {
                    continue;
                }
                if protocol < 3 {
                    tx.send(&ServerMessage::NoSpec { attempt })?;
                    continue;
                }
                match handler.spec(worker, id) {
                    Some((mut context, bytes)) if bytes.len() <= MAX_SPEC_BYTES => {
                        let requires_secrets = sentinel_pipeline::RunSpec::decode(&bytes)
                            .ok()
                            .is_some_and(|spec| {
                                spec.pipeline
                                    .jobs
                                    .iter()
                                    .find(|job| job.name == context.job_name)
                                    .is_some_and(|job| job.spec.requires_secret_delivery())
                            });
                        if requires_secrets {
                            tx.send(&ServerMessage::NoSpec { attempt })?;
                            continue;
                        }
                        send_context(tx, protocol, &mut context, id)?;
                        if let Some(access) = context.source {
                            tx.send(&ServerMessage::Source { attempt, access })?;
                        }
                        let chunks = bytes.chunks(SPEC_CHUNK_BYTES);
                        let count = chunks.len().max(1);
                        if bytes.is_empty() {
                            tx.send(&ServerMessage::Spec {
                                attempt,
                                seq: 0,
                                last: true,
                                bytes: Vec::new(),
                            })?;
                        }
                        for (seq, chunk) in chunks.enumerate() {
                            tx.send(&ServerMessage::Spec {
                                attempt,
                                seq: seq as u32,
                                last: seq + 1 == count,
                                bytes: chunk.to_vec(),
                            })?;
                        }
                    }
                    _ => tx.send(&ServerMessage::NoSpec { attempt })?,
                }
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
                    LogVerdict::Acked(_) if protocol >= 5 => {
                        tx.send(&ServerMessage::LogEndAck { attempt })?;
                    }
                    LogVerdict::Acked(_) => {}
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
                if protocol < 4 {
                    return Err(Error::Protocol("artifact needs protocol 4"));
                }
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
                if protocol < DIGEST_FIRST_MIN.0 {
                    return Err(Error::Protocol("artifact offer needs protocol 12"));
                }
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
            ClientMessage::RunnerArtifactBegin {
                lease,
                name,
                bytes,
                digest,
            } => {
                if protocol < sentinel_protocol::negotiate::RUNNER_ARTIFACTS_MIN.0 {
                    return Err(Error::Protocol("runner artifact needs protocol 18"));
                }
                if name.is_empty() || name.len() > MAX_ARTIFACT_NAME_BYTES {
                    return Err(Error::Protocol("artifact name"));
                }
                if bytes > MAX_ARTIFACT_BYTES {
                    return Err(Error::Protocol("artifact size"));
                }
                let id = RunnerLeaseId::from_bytes(lease).map_err(|_| Error::Protocol("id"))?;
                if let Some(open) = artifacts.leases.remove(&id) {
                    artifacts.drop_lease(id, open);
                }
                let answer = match handler.runner_artifact_begin(worker, id, &name, bytes, digest) {
                    ArtifactReply::Grant(grant) => {
                        forget_refused(&mut artifacts.leases);
                        artifacts.leases.insert(
                            id,
                            OpenArtifact {
                                name: name.clone(),
                                grant: Some(grant),
                            },
                        );
                        ArtifactCode::Stored
                    }
                    ArtifactReply::Verdict(code) => code,
                };
                send_runner_verdict(tx, id, name, answer)?;
            }
            ClientMessage::RunnerArtifactData { lease, seq, bytes } => {
                if protocol < sentinel_protocol::negotiate::RUNNER_ARTIFACTS_MIN.0 {
                    return Err(Error::Protocol("runner artifact needs protocol 18"));
                }
                if bytes.len() > MAX_ARTIFACT_CHUNK_BYTES {
                    return Err(Error::Protocol("artifact chunk"));
                }
                let id = RunnerLeaseId::from_bytes(lease).map_err(|_| Error::Protocol("id"))?;
                if let Some(open) = artifacts.leases.get_mut(&id)
                    && open.grant.is_some()
                    && let Some(code) = handler.runner_artifact_data(worker, id, seq, &bytes)
                {
                    open.grant = None;
                    send_runner_verdict(tx, id, open.name.clone(), code)?;
                }
            }
            ClientMessage::RunnerArtifactEnd { lease, name } => {
                if protocol < sentinel_protocol::negotiate::RUNNER_ARTIFACTS_MIN.0 {
                    return Err(Error::Protocol("runner artifact needs protocol 18"));
                }
                let id = RunnerLeaseId::from_bytes(lease).map_err(|_| Error::Protocol("id"))?;
                match artifacts.leases.remove(&id) {
                    Some(open) => {
                        // An end naming another artifact, or none, is how a worker gives up a body it could not read.
                        if open.grant.is_some() {
                            let code = handler.runner_artifact_end(worker, id, &name);
                            send_runner_verdict(tx, id, open.name, code)?;
                        }
                    }
                    None if name.is_empty() => {}
                    None => send_runner_verdict(tx, id, name, ArtifactCode::Stale)?,
                }
            }
            ClientMessage::ActionsCache { repos } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                if protocol < sentinel_protocol::negotiate::ACTIONS_ACCOUNTING_MIN.0 {
                    return Err(Error::Protocol("actions accounting needs protocol 19"));
                }
                if repos.len() > sentinel_protocol::negotiate::MAX_ACTIONS_REPOS {
                    return Err(Error::Protocol("actions report"));
                }
                let mut parsed = Vec::with_capacity(repos.len());
                for (repo, bytes) in &repos {
                    let repo = RepoId::from_bytes(*repo).map_err(|_| Error::Protocol("id"))?;
                    parsed.push((repo, *bytes));
                }
                let evict = handler.actions_cache_reported(worker, &parsed);
                if !evict.is_empty() {
                    tx.send(&ServerMessage::ActionsEvict {
                        repos: evict.iter().map(|repo| *repo.as_bytes()).collect(),
                    })?;
                }
            }
            ClientMessage::Profile(profile) => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                if protocol < PROFILE_MIN.0 {
                    return Err(Error::Protocol("profile needs protocol 7"));
                }
                if *profiled && protocol < CACHE_CANCEL_MIN.0 {
                    return Err(Error::Protocol("second profile"));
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
                if protocol < PROFILE_MIN.0 {
                    return Err(Error::Protocol("transport needs protocol 7"));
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
                if protocol < PROFILE_MIN.0 {
                    return Err(Error::Protocol("cache needs protocol 7"));
                }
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
                if protocol < sentinel_protocol::negotiate::HANDOFF_MIN.0 {
                    return Err(Error::Protocol("handoff needs protocol 14"));
                }
                let Some(attempt) = well_formed_attempt(&attempt) else {
                    continue;
                };
                if from.len() > sentinel_protocol::limits::MAX_NAME_BYTES
                    || artifact.len() > sentinel_protocol::limits::MAX_ARTIFACT_NAME_BYTES
                {
                    continue;
                }
                let plan = handler.handoff_need(worker, attempt, &from, &artifact);
                handoffs.start(attempt, plan);
            }
            ClientMessage::HandoffCredit { attempt, frames } => {
                if protocol < HANDOFF_CREDIT_MIN.0 {
                    return Err(Error::Protocol("handoff credit needs protocol 20"));
                }
                if let Some(attempt) = well_formed_attempt(&attempt) {
                    handoffs.credit(attempt, frames);
                }
            }
            ClientMessage::CacheOffer(upload) => {
                if protocol < PROFILE_MIN.0 {
                    return Err(Error::Protocol("cache needs protocol 7"));
                }
                let attempt = upload.attempt;
                let id = attempt_id(attempt)?;
                if uploads.contains_key(&id) || uploads.len() >= MAX_CACHE_TRANSFERS {
                    send_cache_refused(tx, attempt, Refusal::Busy)?;
                    continue;
                }
                if upload.digest == DIGEST_AT_END && protocol < DIGEST_AT_END_MIN.0 {
                    send_cache_refused(tx, attempt, Refusal::Store)?;
                    continue;
                }
                match handler.cache_offer(worker, &upload) {
                    None => send_cache_refused(tx, attempt, Refusal::Denied)?,
                    Some(root) => match sentinel_cache::remote::Receiving::begin(
                        &root,
                        &upload,
                        handler.cache_budget(),
                    ) {
                        Ok(None) => {
                            tx.send(&ServerMessage::CacheEnd(End {
                                attempt,
                                digest: upload.digest,
                            }))?;
                        }
                        Ok(Some(receiving)) => {
                            tx.send(&ServerMessage::CacheGrant(receiving.grant(&upload)))?;
                            uploads.insert(id, (receiving, Instant::now()));
                        }
                        Err(code) => send_cache_refused(tx, attempt, code)?,
                    },
                }
            }
            ClientMessage::CachePush(push) => {
                if protocol < PROFILE_MIN.0 {
                    return Err(Error::Protocol("cache needs protocol 7"));
                }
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
                if protocol < PROFILE_MIN.0 {
                    return Err(Error::Protocol("cache needs protocol 7"));
                }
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
                if protocol < CACHE_CANCEL_MIN.0 {
                    return Err(Error::Protocol("cache cancel needs protocol 8"));
                }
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
    window: u32,
    live: HashMap<AttemptId, Arc<Flow>>,
    queue: Arc<Mutex<HandoffQueue>>,
}

impl Handoffs {
    fn new(sender: Sender, protocol: u16) -> Self {
        Self {
            sender,
            // A session without credit is sent the whole artifact at once.
            window: if protocol >= HANDOFF_CREDIT_MIN.0 {
                HANDOFF_WINDOW
            } else {
                u32::MAX
            },
            live: HashMap::new(),
            queue: Arc::default(),
        }
    }

    fn start(&mut self, attempt: AttemptId, plan: PlannedHandoff) {
        let flow = Arc::new(Flow {
            credit: Mutex::new(Credit {
                frames: self.window,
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
        queue.waiting.push_back(HandoffWork {
            attempt,
            flow,
            plan,
        });
        if queue.running == MAX_HANDOFF_STREAMS {
            return;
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

/// Ask a worker that is not the one reporting to give up the runner-mode caches of a tenant at its hard
/// threshold; it answers with an `ActionsCache` report once something was removed.
pub fn actions_evict(sender: &Sender, repos: &[RepoId]) -> Result<()> {
    if repos.is_empty() || repos.len() > sentinel_protocol::negotiate::MAX_ACTIONS_REPOS {
        return Err(Error::Protocol("actions evict"));
    }
    sender.send_bounded(
        &ServerMessage::ActionsEvict {
            repos: repos.iter().map(|repo| *repo.as_bytes()).collect(),
        },
        DISPATCH_WRITE_BOUND,
    )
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
    client: Arc<rustls::ClientConfig>,
    remote: Arc<LinkRemote>,
    transport: Option<TransportStats>,
    transport_source: Option<TransportSource>,
    load_source: Option<LoadSource>,
    beats: u64,
    ping_sent: Instant,
    remote_cache: bool,
    profile: Option<Profile>,
    availability_sent: u64,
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

pub fn connect(
    addr: SocketAddr,
    config: Arc<rustls::ClientConfig>,
    worker: WorkerId,
    name: &str,
    hello: Hello,
    enrollment: Option<&Secret>,
    capacity: Capacity,
) -> Result<Link> {
    let socket = TcpStream::connect_timeout(&addr, HEARTBEAT_DEADLINE)?;
    configure(&socket, HEARTBEAT_DEADLINE)?;
    let server_name = ServerName::try_from("sentinel").expect("static name");
    let mut conn = rustls::Connection::Client(
        ClientConnection::new(Arc::clone(&config), server_name)
            .map_err(|e| Error::Tls(e.to_string()))?,
    );
    handshake(&mut conn, &socket, HEARTBEAT_DEADLINE, None)?;
    let (tx, mut rx) = split(conn, socket)?;
    let enrollment = enrollment.map(sentinel_auth::token::format);
    let range = hello.protocol_min.0..=hello.protocol_max.0;
    tx.send(&ClientMessage::Hello {
        hello,
        worker: *worker.as_bytes(),
        name: name.to_owned(),
        enrollment,
        capacity,
    })?;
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
            client: config,
            remote: Arc::new(LinkRemote {
                control: tx,
                bulk: Mutex::new(BulkSlot::default()),
                fences: Mutex::new(HashMap::new()),
                router: Router::default(),
                handoffs: Router::default(),
                artifacts: Mutex::default(),
                protocol: negotiated.protocol.0,
            }),
            transport: None,
            transport_source: None,
            load_source: None,
            beats: 0,
            ping_sent: Instant::now(),
            remote_cache: true,
            profile: None,
            availability_sent: 0,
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
        | ServerMessage::Context2(_)
        | ServerMessage::Context3(_)
        | ServerMessage::Source { .. }
        | ServerMessage::CheckoutSource { .. }
        | ServerMessage::LogAck { .. }
        | ServerMessage::LogRefused { .. }
        | ServerMessage::LogEndAck { .. }
        | ServerMessage::ArtifactGrant { .. }
        | ServerMessage::ArtifactVerdict { .. }
        | ServerMessage::ArtifactHeld { .. }
        | ServerMessage::RunnerArtifactVerdict { .. }
        | ServerMessage::ActionsEvict { .. }
        | ServerMessage::CacheGrant(_)
        | ServerMessage::CacheChunk(_)
        | ServerMessage::CacheEnd(_)
        | ServerMessage::CacheRefused(_)
        | ServerMessage::Prefetch { .. }
        | ServerMessage::SecretBegin { .. }
        | ServerMessage::SecretChunk { .. }
        | ServerMessage::Handoff { .. }
        | ServerMessage::Cancel { .. }
        | ServerMessage::Context4(_)
        | ServerMessage::ContextOutputs { .. }
        | ServerMessage::RunnerScope { .. } => Err(Error::Protocol("message before welcome")),
    }
}

#[derive(Clone)]
pub struct Reporter {
    control: Sender,
    bulk: Option<Arc<LinkRemote>>,
    remote_cache: bool,
    protocol: u16,
}

impl Reporter {
    fn bulk_class(&self, message: &ClientMessage) -> Result<()> {
        self.bulk_routed(message).map(|_| ())
    }

    fn bulk_routed(&self, message: &impl Serialize) -> Result<Route> {
        match &self.bulk {
            Some(remote) => remote.send(message),
            None => self.control.send(message).map(|()| Route::default()),
        }
    }

    fn begin_artifact(
        &self,
        attempt: AttemptId,
        name: &str,
        message: &ClientMessage,
    ) -> Result<()> {
        match &self.bulk {
            Some(remote) => remote.begin_artifact(attempt, name, message),
            None => self.control.send(message),
        }
    }

    fn send_artifact(&self, attempt: AttemptId, message: &ClientMessage) -> Result<()> {
        match &self.bulk {
            Some(remote) => remote.send_artifact(attempt, message),
            None => self.control.send(message),
        }
    }

    pub fn route(&self) -> Route {
        self.bulk.as_ref().map(|r| r.route()).unwrap_or_default()
    }

    /// Fetches one handoff artifact from the controller into `sink`; a session without a bulk channel has none.
    pub fn fetch_handoff(
        &self,
        attempt: AttemptId,
        from: &str,
        artifact: &str,
        deadline: Instant,
        sink: &mut dyn HandoffSink,
    ) -> std::result::Result<(), HandoffError> {
        if self.protocol < sentinel_protocol::negotiate::HANDOFF_MIN.0 {
            return Err(HandoffError::Aborted);
        }
        match &self.bulk {
            Some(remote) => remote.fetch_handoff(attempt, from, artifact, deadline, sink),
            None => Err(HandoffError::Aborted),
        }
    }

    pub fn remote_cache(&self) -> Option<Arc<dyn sentinel_cache::remote::Remote>> {
        if !self.remote_cache {
            return None;
        }
        self.bulk
            .as_ref()
            .map(|remote| Arc::clone(remote) as Arc<dyn sentinel_cache::remote::Remote>)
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

    pub fn protocol(&self) -> u16 {
        self.protocol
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

    pub fn artifacts(&self) -> bool {
        self.protocol >= 4
    }

    /// Whether this session may offer digests before bodies; a body below protocol 12 is the only way to publish.
    pub fn digests(&self) -> bool {
        self.protocol >= DIGEST_FIRST_MIN.0
    }

    pub fn artifact_begin(&self, attempt: AttemptId, name: &str) -> Result<()> {
        if self.protocol < 4 {
            return Err(Error::Protocol("artifact needs protocol 4"));
        }
        if name.is_empty() || name.len() > MAX_ARTIFACT_NAME_BYTES {
            return Err(Error::Protocol("artifact name"));
        }
        self.begin_artifact(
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
        if self.protocol < DIGEST_FIRST_MIN.0 {
            return Err(Error::Protocol("artifact offer needs protocol 12"));
        }
        if name.is_empty() || name.len() > MAX_ARTIFACT_NAME_BYTES {
            return Err(Error::Protocol("artifact name"));
        }
        if let Some(what) = Offered::invalid(entries, "") {
            return Err(Error::Protocol(what));
        }
        self.send_artifact(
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
        self.send_artifact(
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
        self.send_artifact(
            attempt,
            &ClientMessage::ArtifactData {
                attempt: *attempt.as_bytes(),
                seq,
                bytes: bytes.to_vec(),
            },
        )
    }

    pub fn artifact_end(&self, attempt: AttemptId, name: &str) -> Result<()> {
        self.send_artifact(
            attempt,
            &ClientMessage::ArtifactEnd {
                attempt: *attempt.as_bytes(),
                name: name.to_string(),
            },
        )
    }

    /// Offer one sealed runner-mode artifact of `lease` to the controller: its name, its body's length and
    /// the digest the worker computed. The answer arrives as `RunnerArtifactVerdict`.
    pub fn runner_artifact_begin(
        &self,
        lease: [u8; 16],
        name: &str,
        bytes: u64,
        digest: [u8; 32],
    ) -> Result<()> {
        if self.protocol < sentinel_protocol::negotiate::RUNNER_ARTIFACTS_MIN.0 {
            return Err(Error::Protocol("runner artifact needs protocol 18"));
        }
        if name.is_empty() || name.len() > MAX_ARTIFACT_NAME_BYTES {
            return Err(Error::Protocol("artifact name"));
        }
        if bytes > MAX_ARTIFACT_BYTES {
            return Err(Error::Protocol("artifact size"));
        }
        self.bulk_class(&ClientMessage::RunnerArtifactBegin {
            lease,
            name: name.to_owned(),
            bytes,
            digest,
        })
    }

    /// One chunk of that body, in ascending `seq` order.
    pub fn runner_artifact_data(&self, lease: [u8; 16], seq: u32, bytes: &[u8]) -> Result<()> {
        if self.protocol < sentinel_protocol::negotiate::RUNNER_ARTIFACTS_MIN.0 {
            return Err(Error::Protocol("runner artifact needs protocol 18"));
        }
        if bytes.len() > MAX_ARTIFACT_CHUNK_BYTES {
            return Err(Error::Protocol("artifact chunk"));
        }
        self.bulk_class(&ClientMessage::RunnerArtifactData {
            lease,
            seq,
            bytes: bytes.to_vec(),
        })
    }

    /// Report what this worker's `actions/cache` tree holds per repository, in one frame. The controller
    /// answers with `ActionsEvict` only when a tenant must give its caches up.
    pub fn actions_cache(&self, repos: &[(RepoId, u64)]) -> Result<()> {
        if self.protocol < sentinel_protocol::negotiate::ACTIONS_ACCOUNTING_MIN.0 {
            return Err(Error::Protocol("actions accounting needs protocol 19"));
        }
        if repos.len() > sentinel_protocol::negotiate::MAX_ACTIONS_REPOS {
            return Err(Error::Protocol("actions report"));
        }
        self.control.send(&ClientMessage::ActionsCache {
            repos: repos
                .iter()
                .map(|(repo, bytes)| (*repo.as_bytes(), *bytes))
                .collect(),
        })
    }

    /// The body is complete; the controller commits the row and answers with the verdict that closes it.
    pub fn runner_artifact_end(&self, lease: [u8; 16], name: &str) -> Result<()> {
        if self.protocol < sentinel_protocol::negotiate::RUNNER_ARTIFACTS_MIN.0 {
            return Err(Error::Protocol("runner artifact needs protocol 18"));
        }
        self.bulk_class(&ClientMessage::RunnerArtifactEnd {
            lease,
            name: name.to_owned(),
        })
    }

    pub fn artifact_absent(&self, attempt: AttemptId, name: &str, reason: u8) -> Result<()> {
        if self.protocol < 4 {
            return Err(Error::Protocol("artifact needs protocol 4"));
        }
        let message = ClientMessage::ArtifactAbsent {
            attempt: *attempt.as_bytes(),
            name: name.to_string(),
            reason,
        };
        match &self.bulk {
            Some(remote) if remote.pinned(attempt, name).is_none() => {
                remote.begin_artifact(attempt, name, &message)
            }
            _ => self.send_artifact(attempt, &message),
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
    /// The boundary the lease's job may read and write, which the controller states once GitHub names
    /// the job. A sandbox that never receives one serves no cache or artifact call.
    fn runner_scoped(&self, _lease: [u8; 16], _scope: RunnerScopeWire) {}
    /// Leases the controller no longer counts as held: the runner stops and its sandbox goes.
    fn runner_stopped(&self, _lease: [u8; 16]) {}
    /// The leases this worker holds, for a controller that has to stop them after a lost session.
    fn runner_held(&self) -> Vec<[u8; 16]> {
        Vec::new()
    }
    fn no_spec(&self, attempt: AttemptId);
    fn bulk_detached(&self) {}
    fn log_acked(&self, attempt: AttemptId, through: u64);
    fn log_refused(&self, attempt: AttemptId);
    fn log_ended(&self, _attempt: AttemptId) {}
    fn artifact_granted(&self, _attempt: AttemptId, _name: &str) {}
    fn artifact_verdict(&self, _attempt: AttemptId, _name: &str, _code: ArtifactCode) {}
    fn artifact_held(&self, _attempt: AttemptId, _name: &str, _held: &[u32]) {}
    /// A runner-mode artifact's frame, answered by the controller: `Stored` grants the begin and closes a
    /// committed artifact; any other code fails it.
    fn runner_artifact_answered(&self, _lease: [u8; 16], _name: &str, _code: ArtifactCode) {}
    /// The controller asks this worker to give up its runner-mode caches for these repositories.
    fn actions_cache_evict(&self, _repos: &[[u8; 16]]) {}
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
}

impl Link {
    pub fn heartbeat_interval(&self) -> Duration {
        self.interval
    }

    pub fn send_profile(&mut self, profile: &Profile) -> Result<()> {
        if self.negotiated.protocol.0 < PROFILE_MIN.0 {
            return Ok(());
        }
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

    fn refresh_profile(&mut self, executor: &dyn Executor) -> Result<()> {
        if self.negotiated.protocol.0 < CACHE_CANCEL_MIN.0 {
            return Ok(());
        }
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
            .filter(|room| disk_moved(sent.0, *room));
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
        if self.negotiated.protocol.0 < PROFILE_MIN.0 {
            return Ok(());
        }
        self.transport = Some(stats.clone());
        self.tx.send(&ClientMessage::Transport(stats.clone()))
    }

    pub fn set_transport_source(&mut self, source: TransportSource) {
        self.transport_source = Some(source);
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

    pub fn bulk_dialer(&self) -> Option<BulkDialer> {
        (self.negotiated.protocol.0 >= PROFILE_MIN.0).then(|| BulkDialer {
            addr: self.addr,
            client: Arc::clone(&self.client),
            worker: self.worker,
            remote: Arc::clone(&self.remote),
        })
    }

    fn ping(&mut self, executor: &dyn Executor) -> Result<()> {
        self.refresh_profile(executor)?;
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
        })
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
            if let Some(source) = &self.transport_source {
                let fresh = source();
                stats.path = fresh.path;
                stats.helper_version = fresh.helper_version;
            }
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
                if self.negotiated.protocol.0 >= 10 {
                    self.remote.set_fence(offer.attempt, offer.fence);
                }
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
                if self.negotiated.protocol.0 < PREFETCH_MIN.0 {
                    return Err(Error::Protocol("prefetch needs protocol 9"));
                }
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
            ServerMessage::Cancel { attempts } => {
                if self.negotiated.protocol.0 < CANCEL_PUSH_MIN.0 {
                    return Err(Error::Protocol("cancel push needs protocol 11"));
                }
                if attempts.is_empty() || attempts.len() > MAX_CANCEL_PUSH {
                    return Err(Error::Protocol("cancel push"));
                }
                for attempt in ids(&attempts)? {
                    executor.cancel(attempt);
                }
                Ok(false)
            }
            ServerMessage::RunnerOffer(wire) => {
                if self.negotiated.protocol.0 < RUNNER_MIN.0 {
                    return Err(Error::Protocol("runner offer needs protocol 13"));
                }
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
                if self.negotiated.protocol.0 < RUNNER_MIN.0 {
                    return Err(Error::Protocol("runner configuration needs protocol 13"));
                }
                if config.is_empty() || config.len() > MAX_RUNNER_CONFIG_BYTES {
                    return Err(Error::Protocol("runner configuration"));
                }
                executor.runner_config(lease, config.into_vec());
                Ok(false)
            }
            ServerMessage::RunnerStop { leases } => {
                if self.negotiated.protocol.0 < RUNNER_MIN.0 {
                    return Err(Error::Protocol("runner stop needs protocol 13"));
                }
                if leases.is_empty() || leases.len() > MAX_LIST_ITEMS {
                    return Err(Error::Protocol("runner stop list"));
                }
                for lease in &leases {
                    RunnerLeaseId::from_bytes(*lease).map_err(|_| Error::Protocol("id"))?;
                    executor.runner_stopped(*lease);
                }
                Ok(false)
            }
            ServerMessage::RunnerScope { lease, scope } => {
                if self.negotiated.protocol.0 < ACTIONS_MIN.0 {
                    return Err(Error::Protocol("runner scope needs protocol 17"));
                }
                if Trust::from_u8(scope.trust).is_none()
                    || TenantId::from_bytes(scope.tenant).is_err()
                    || RepoId::from_bytes(scope.repo).is_err()
                {
                    return Err(Error::Protocol("runner scope"));
                }
                RunnerLeaseId::from_bytes(lease).map_err(|_| Error::Protocol("id"))?;
                executor.runner_scoped(lease, scope);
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
            bulk: (self.negotiated.protocol.0 >= PROFILE_MIN.0).then(|| Arc::clone(&self.remote)),
            remote_cache: self.remote_cache && self.negotiated.protocol.0 >= PROFILE_MIN.0,
            protocol: self.negotiated.protocol.0,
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
                if self.negotiated.protocol.0 >= 10 {
                    self.remote.retain_fences(&held);
                }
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
            if remote.protocol < 10 {
                return Err(Error::Protocol("secret delivery needs protocol 10"));
            }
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
            if remote.protocol < 10 {
                return Err(Error::Protocol("secret delivery needs protocol 10"));
            }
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
                let bundle: sentinel_protocol::secrets::DeliveryBundle =
                    postcard::from_bytes(assembly.bytes.as_slice())
                        .map_err(|_| Error::Protocol("secret bundle encoding"))?;
                if !bundle.valid() || bundle.is_empty() {
                    return Err(Error::Protocol("secret bundle invalid"));
                }
                state
                    .secret_bundles
                    .insert(attempt, (bundle, assembly.length));
            } else if assembly.bytes.len() == assembly.length {
                return Err(Error::Protocol("secret bundle missing final marker"));
            }
        }
        ServerMessage::Context(wire) => {
            let (attempt, context) = JobContext::from_wire(wire)?;
            state.contexts.insert(attempt, context);
        }
        ServerMessage::Context2(wire) => {
            let (attempt, context) = JobContext::from_wire2(wire)?;
            state.contexts.insert(attempt, context);
        }
        ServerMessage::Context3(wire) => {
            let (attempt, context) = JobContext::from_wire3(wire)?;
            state.contexts.insert(attempt, context);
        }
        ServerMessage::Context4(wire) => {
            let (attempt, context) = JobContext::from_wire4(wire)?;
            state.contexts.insert(attempt, context);
        }
        ServerMessage::ContextOutputs { attempt, outputs } => {
            let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
            let context = state
                .contexts
                .get_mut(&attempt)
                .ok_or(Error::Protocol("outputs without context"))?;
            context.outputs.extend(outputs);
            context.outputs = decode_outputs(std::mem::take(&mut context.outputs))?;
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
            if !access.well_formed() || !hex_revision(&revision) {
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
        ServerMessage::ActionsEvict { repos } => {
            if repos.len() > sentinel_protocol::negotiate::MAX_ACTIONS_REPOS {
                return Err(Error::Protocol("actions evict"));
            }
            executor.actions_cache_evict(&repos);
        }
        ServerMessage::RunnerArtifactVerdict { lease, name, code } => {
            if name.is_empty() || name.len() > MAX_ARTIFACT_NAME_BYTES {
                return Err(Error::Protocol("artifact name"));
            }
            executor.runner_artifact_answered(lease, &name, ArtifactCode::from_u8(code));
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
        | ServerMessage::RunnerScope { .. }
        | ServerMessage::Cancel { .. } => return Err(Error::Protocol("control message on bulk")),
    }
    Ok(())
}

const BULK_POLL: Duration = Duration::from_millis(500);

#[derive(Clone)]
pub struct BulkDialer {
    addr: SocketAddr,
    client: Arc<rustls::ClientConfig>,
    worker: WorkerId,
    remote: Arc<LinkRemote>,
}

impl BulkDialer {
    pub fn open(&self) -> Result<BulkLink> {
        let socket = TcpStream::connect_timeout(&self.addr, HEARTBEAT_DEADLINE)?;
        configure(&socket, HEARTBEAT_DEADLINE)?;
        let server_name = ServerName::try_from("sentinel").expect("static name");
        let mut conn = rustls::Connection::Client(
            ClientConnection::new(Arc::clone(&self.client), server_name)
                .map_err(|e| Error::Tls(e.to_string()))?,
        );
        handshake(&mut conn, &socket, HEARTBEAT_DEADLINE, None)?;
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
            match self.rx.recv_timeout::<ServerMessage>(BULK_POLL) {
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
            executor.artifact_verdict(attempt, &name, ArtifactCode::Store);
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
    sent.abs_diff(now) >= DISK_REFRESH_MIN_BYTES.max(sent / 16)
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

/// `host_id` over already-read machine and boot ids.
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
    use super::*;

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
        // A machine id alone is the key older workers stated; a boot id alone covers a container with no
        // machine id, and the two never collide with each other or with the joined key.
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

    fn tls_pair() -> (Sender, Receiver) {
        let ((client, _), (_, server)) = tls_ends();
        (client, server)
    }

    /// Both ends of one connection, the client's first.
    fn tls_ends() -> ((Sender, Receiver), (Sender, Receiver)) {
        let server_identity = crate::identity::Identity::generate("controller").unwrap();
        let pin = server_identity.fingerprint();
        let server = crate::tls::server_config(server_identity).unwrap();
        let client =
            crate::tls::client_config(crate::identity::Identity::generate("worker").unwrap(), pin)
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let mut conn = rustls::Connection::Server(ServerConnection::new(server).unwrap());
            handshake(&mut conn, &socket, HEARTBEAT_DEADLINE, None).unwrap();
            split(conn, socket).unwrap()
        });
        let socket = TcpStream::connect(addr).unwrap();
        let mut conn = rustls::Connection::Client(
            ClientConnection::new(client, ServerName::try_from("sentinel").unwrap()).unwrap(),
        );
        handshake(&mut conn, &socket, HEARTBEAT_DEADLINE, None).unwrap();
        (split(conn, socket).unwrap(), accept.join().unwrap())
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
            protocol: CACHE_CANCEL_MIN.0,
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
        let owned = postcard::to_allocvec(&ClientMessage::CachePush(Push {
            attempt: *attempt.as_bytes(),
            offset: 3 << 33,
            bytes: bytes.clone(),
        }))
        .unwrap();
        let borrowed = postcard::to_allocvec(&PushRef {
            attempt: attempt.as_bytes(),
            offset: 3 << 33,
            bytes: &bytes,
        })
        .unwrap();
        assert_eq!(owned, borrowed);
        assert!(matches!(
            postcard::from_bytes::<ClientMessage>(&borrowed).unwrap(),
            ClientMessage::CachePush(push) if push.offset == 3 << 33 && push.bytes == bytes
        ));
    }

    #[test]
    fn a_borrowed_log_frame_encodes_exactly_like_the_owned_message() {
        let attempt = AttemptId::new();
        let bytes = vec![7u8; 300];
        let owned = postcard::to_allocvec(&ClientMessage::Log {
            attempt: *attempt.as_bytes(),
            seq: 1 << 40,
            step: 3,
            stream: Stream::Stderr as u8,
            bytes: bytes.clone(),
        })
        .unwrap();
        let borrowed = postcard::to_allocvec(&LogRef {
            attempt: attempt.as_bytes(),
            seq: 1 << 40,
            step: 3,
            stream: Stream::Stderr as u8,
            bytes: &bytes,
        })
        .unwrap();
        assert_eq!(owned, borrowed);
        assert!(matches!(
            postcard::from_bytes::<ClientMessage>(&borrowed).unwrap(),
            ClientMessage::Log { seq, .. } if seq == 1 << 40
        ));
    }

    #[test]
    fn a_send_to_a_peer_that_never_reads_fails_within_the_write_timeout() {
        let server_identity = crate::identity::Identity::generate("controller").unwrap();
        let pin = server_identity.fingerprint();
        let server = crate::tls::server_config(server_identity).unwrap();
        let client =
            crate::tls::client_config(crate::identity::Identity::generate("worker").unwrap(), pin)
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let socket = TcpStream::connect(addr).unwrap();
            let mut conn = rustls::Connection::Client(
                ClientConnection::new(client, ServerName::try_from("sentinel").unwrap()).unwrap(),
            );
            handshake(&mut conn, &socket, HEARTBEAT_DEADLINE, None).unwrap();
            thread::sleep(Duration::from_secs(10));
            drop(socket);
        });
        let (socket, _) = listener.accept().unwrap();
        let mut conn = rustls::Connection::Server(ServerConnection::new(server).unwrap());
        handshake(&mut conn, &socket, HEARTBEAT_DEADLINE, None).unwrap();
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
        assert!(matches!(failed, Error::Lost | Error::Io(_)), "{failed}");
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
        let server = crate::tls::server_config(server_identity).unwrap();
        let client =
            crate::tls::client_config(crate::identity::Identity::generate("worker").unwrap(), pin)
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let socket = TcpStream::connect(addr).unwrap();
            let mut conn = rustls::Connection::Client(
                ClientConnection::new(client, ServerName::try_from("sentinel").unwrap()).unwrap(),
            );
            handshake(&mut conn, &socket, HEARTBEAT_DEADLINE, None).unwrap();
            thread::sleep(Duration::from_secs(10));
        });
        let (socket, _) = listener.accept().unwrap();
        let mut conn = rustls::Connection::Server(ServerConnection::new(server).unwrap());
        handshake(&mut conn, &socket, HEARTBEAT_DEADLINE, None).unwrap();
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
        assert!(matches!(failed, Error::Lost | Error::Io(_)), "{failed}");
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
        assert!(
            matches!(
                sent_rx.recv_timeout(Duration::from_millis(40)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ),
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

    fn context(tenant: Option<TenantId>, trust: Trust) -> JobContext {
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
            event: EventContext {
                name: "push".to_string(),
                ref_name: "refs/heads/main".to_string(),
                base_ref: None,
                pr_number: None,
                key: "main".to_string(),
            },
            cancelled: false,
            needs: vec![("build".to_string(), Outcome::Passed)],
            tenant,
            trust,
            reuse_fresh: false,
        }
    }

    #[test]
    fn context2_round_trip_keeps_tenant_and_trust() {
        let attempt = AttemptId::new();
        let tenant = TenantId::new();
        for trust in Trust::ALL {
            let expected = context(Some(tenant), trust);
            let (decoded_attempt, decoded) =
                JobContext::from_wire2(expected.to_wire2(attempt)).unwrap();
            assert_eq!(decoded_attempt, attempt);
            assert_eq!(decoded, expected);
        }
    }

    #[test]
    fn unprotected_jobs_downgrade_for_older_peers() {
        let job = context(None, Trust::Unprotected);
        for (protocol, want) in [
            (8u16, Trust::Unprotected),
            (7, Trust::PullRequest),
            (6, Trust::PullRequest),
        ] {
            let ServerMessage::Context2(wire) = context_message(protocol, &job, AttemptId::new())
            else {
                panic!("protocol {protocol} sends Context2");
            };
            assert_eq!(wire.trust, want.to_u8(), "protocol {protocol}");
        }
    }

    #[test]
    fn context2_absent_tenant_stays_absent() {
        let (.., decoded) =
            JobContext::from_wire2(context(None, Trust::PullRequest).to_wire2(AttemptId::new()))
                .unwrap();
        assert_eq!(decoded.tenant, None);
        assert_eq!(decoded.trust, Trust::PullRequest);
    }

    #[test]
    fn context2_rejects_unknown_trust_code() {
        let attempt = AttemptId::new();
        for bad in [3u8, 9, 255] {
            let mut wire = context(Some(TenantId::new()), Trust::Protected).to_wire2(attempt);
            wire.trust = bad;
            assert!(
                JobContext::from_wire2(wire).is_err(),
                "trust {bad} must not decode"
            );
        }
    }

    #[test]
    fn context2_rejects_oversized_needs() {
        let mut wire = context(None, Trust::Protected).to_wire2(AttemptId::new());
        wire.needs = vec![("x".to_string(), 0); MAX_LIST_ITEMS + 1];
        assert!(JobContext::from_wire2(wire).is_err());
    }

    #[test]
    fn context_v5_decode_defaults_to_pr_scope() {
        let wire_attempt = AttemptId::new();
        let (attempt, decoded) = JobContext::from_wire(
            context(Some(TenantId::new()), Trust::Protected).to_wire(wire_attempt),
        )
        .unwrap();
        assert_eq!(attempt, wire_attempt);
        assert_eq!(decoded.tenant, None);
        assert_eq!(decoded.trust, Trust::PullRequest);
        assert_eq!(decoded.needs, vec![("build".to_string(), Outcome::Passed)]);
    }

    #[test]
    fn context_message_follows_the_negotiated_protocol() {
        let attempt = AttemptId::new();
        let context = context(Some(TenantId::new()), Trust::Protected);
        for protocol in 1..=5 {
            assert!(
                matches!(
                    context_message(protocol, &context, attempt),
                    ServerMessage::Context(_)
                ),
                "protocol {protocol}"
            );
        }
        assert!(matches!(
            context_message(6, &context, attempt),
            ServerMessage::Context2(_)
        ));
        assert!(matches!(
            context_message(7, &context, attempt),
            ServerMessage::Context2(_)
        ));
        assert!(matches!(
            context_message(13, &context, attempt),
            ServerMessage::Context2(_)
        ));
        assert!(
            matches!(
                context_message(14, &context, attempt),
                ServerMessage::Context3(_)
            ),
            "protocol 14 carries the dependencies' declared outputs"
        );
    }

    #[test]
    fn a_context_past_the_output_bounds_is_refused_by_the_worker() {
        use sentinel_protocol::summary::{MAX_OUTPUT_RECORD_BYTES, MAX_OUTPUT_RECORDS};
        let attempt = AttemptId::new();
        let mut context = context(Some(TenantId::new()), Trust::Protected);
        context.outputs = vec![("build".into(), "version".into(), "1.2.3".into())];
        let ServerMessage::Context3(wire) = context_message(14, &context, attempt) else {
            panic!("protocol 14 sends Context3");
        };
        let (decoded_attempt, decoded) = JobContext::from_wire3(wire).unwrap();
        assert_eq!(decoded_attempt, attempt);
        assert_eq!(decoded.outputs, context.outputs);

        let too_big = vec![(
            "build".to_owned(),
            "version".to_owned(),
            "v".repeat(MAX_OUTPUT_RECORD_BYTES),
        )];
        assert!(decode_outputs(too_big).is_err(), "one value past its bound");
        let too_many: Vec<(String, String, String)> = (0..MAX_LIST_ITEMS * MAX_OUTPUT_RECORDS + 1)
            .map(|i| ("build".to_owned(), format!("n{i}"), "v".to_owned()))
            .collect();
        assert!(decode_outputs(too_many).is_err(), "a list past its bound");
    }

    #[test]
    fn wire_context2_survives_postcard() {
        let attempt = AttemptId::new();
        let message = context_message(
            6,
            &context(Some(TenantId::new()), Trust::Protected),
            attempt,
        );
        let bytes = postcard::to_allocvec(&message).unwrap();
        match postcard::from_bytes::<ServerMessage>(&bytes).unwrap() {
            ServerMessage::Context2(wire) => {
                let (decoded_attempt, decoded) = JobContext::from_wire2(wire).unwrap();
                assert_eq!(decoded_attempt, attempt);
                assert_eq!(decoded.trust, Trust::Protected);
                assert!(decoded.tenant.is_some());
            }
            _ => panic!("Context2 must decode"),
        }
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
        let payload = postcard::to_allocvec(&bundle).unwrap();
        vec![
            context_message(
                10,
                &context(Some(TenantId::new()), Trust::Protected),
                attempt,
            ),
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
                bytes: SecretBytes::copy_from(&payload),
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
            protocol: 10,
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
    // What a peer may send, and what a session ends over (docs/worker-link.md#sessions). A frame length
    // outside the bound, a second hello, a held list past its bound, a pong out of sequence and a push below
    // its protocol or past its bound are protocol violations, so the tests drive the wire themselves: the
    // Hello the worker would send, then what it never would.

    const MAX: u16 = sentinel_protocol::negotiate::SUPPORTED_MAX.0;

    fn hello_range(min: u16, max: u16) -> Hello {
        Hello {
            protocol_min: sentinel_protocol::negotiate::ProtocolVersion(min),
            protocol_max: sentinel_protocol::negotiate::ProtocolVersion(max),
            capabilities: sentinel_protocol::negotiate::Capabilities::REQUIRED,
            arch: sentinel_protocol::negotiate::Arch::X86_64,
            software: "boundary".into(),
        }
    }

    fn worker_hello() -> ClientMessage {
        ClientMessage::Hello {
            hello: hello_range(1, MAX),
            worker: *WorkerId::new().as_bytes(),
            name: "boundary".into(),
            enrollment: None,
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
        fn connect(addr: SocketAddr, config: Arc<rustls::ClientConfig>) -> Raw {
            let sock = TcpStream::connect(addr).unwrap();
            let mut conn = rustls::Connection::Client(
                ClientConnection::new(config, ServerName::try_from("sentinel").unwrap()).unwrap(),
            );
            handshake(&mut conn, &sock, HEARTBEAT_DEADLINE, None).unwrap();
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
            let body = postcard::to_allocvec(message).unwrap();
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
        fn spec(&self, _: WorkerId, _: AttemptId) -> Option<(JobContext, Vec<u8>)> {
            None
        }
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
            _: &str,
            hello: &Hello,
            _: Option<&Secret>,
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
        let server = crate::tls::server_config(identity).unwrap();
        let client =
            crate::tls::client_config(crate::identity::Identity::generate("raw").unwrap(), pin)
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let counted = Arc::new(Counted::default());
        let handler = Arc::clone(&counted);
        let served = thread::spawn(move || {
            let (socket, _) = listener.accept()?;
            match accept(socket, server, &AllAdmitted)? {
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
            let ping = postcard::to_allocvec(&ClientMessage::Ping {
                seq: 1,
                held: Vec::new(),
            })
            .unwrap();
            raw.frame(length, &ping);
            let ended = served.join().unwrap();
            assert!(
                matches!(&ended, Err(Error::Protocol(what)) if *what == "frame length"),
                "length {length}: {ended:?}"
            );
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
        assert!(
            matches!(&ended, Err(Error::Protocol(what)) if *what == "second hello"),
            "{ended:?}"
        );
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
        assert!(
            matches!(&ended, Err(Error::Protocol(what)) if *what == "held list"),
            "{ended:?}"
        );
        assert_eq!(
            counted.pings.load(Ordering::SeqCst),
            1,
            "the bound itself is served and only the excess is refused"
        );
    }

    /// Records the boundaries a controller states, and ends the session once it has seen one.
    struct Scoped {
        seen: std::sync::Mutex<Vec<([u8; 16], RunnerScopeWire)>>,
    }

    impl Default for Scoped {
        fn default() -> Self {
            Scoped {
                seen: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    impl Scoped {
        fn take(&self) -> Vec<([u8; 16], RunnerScopeWire)> {
            std::mem::take(&mut *self.seen.lock().unwrap())
        }
        fn seen(&self) -> bool {
            !self.seen.lock().unwrap().is_empty()
        }
    }

    impl Executor for Scoped {
        fn runner_scoped(&self, lease: [u8; 16], scope: RunnerScopeWire) {
            self.seen.lock().unwrap().push((lease, scope));
        }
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
        let server = crate::tls::server_config(identity).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let pushed = thread::spawn(move || {
            let Ok((socket, _)) = listener.accept() else {
                return;
            };
            let mut conn = rustls::Connection::Server(ServerConnection::new(server).unwrap());
            if handshake(&mut conn, &socket, HEARTBEAT_DEADLINE, None).is_err() {
                return;
            }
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
                    capabilities: sentinel_protocol::negotiate::Capabilities::REQUIRED,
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
            crate::tls::client_config(crate::identity::Identity::generate("w").unwrap(), pin)
                .unwrap();
        let outcome = match connect(
            addr,
            client,
            WorkerId::new(),
            "boundary",
            hello_range(1, MAX),
            None,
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
        assert!(
            matches!(&error, Error::Protocol(what) if *what == "pong sequence"),
            "{error}"
        );
    }

    #[test]
    fn a_prefetch_below_its_protocol_or_past_the_bound_ends_the_worker_session() {
        let hint = |count: usize| ServerMessage::Prefetch {
            images: vec!["alpine@sha256:0".into(); count],
        };
        let below = worker_outcome(PREFETCH_MIN.0 - 1, vec![hint(1)]);
        assert!(
            matches!(&below, Error::Protocol(what) if *what == "prefetch needs protocol 9"),
            "{below}"
        );
        let over = worker_outcome(MAX, vec![hint(MAX_PREFETCH_IMAGES + 1)]);
        assert!(
            matches!(&over, Error::Protocol(what) if *what == "prefetch hint"),
            "{over}"
        );
        let long = worker_outcome(
            MAX,
            vec![ServerMessage::Prefetch {
                images: vec!["a".repeat(MAX_PREFETCH_REFERENCE_BYTES + 1)],
            }],
        );
        assert!(
            matches!(&long, Error::Protocol(what) if *what == "prefetch hint"),
            "{long}"
        );
    }

    #[test]
    fn an_empty_cancel_push_ends_the_worker_session() {
        let error = worker_outcome(
            MAX,
            vec![ServerMessage::Cancel {
                attempts: Vec::new(),
            }],
        );
        assert!(
            matches!(&error, Error::Protocol(what) if *what == "cancel push"),
            "{error}"
        );
    }

    /// A boundary is the controller's statement, and a session that cannot carry it is never sent one:
    /// at protocol 17 the frame reaches the executor intact, below it the session ends instead.
    #[test]
    fn a_runner_scope_is_stated_at_its_protocol_only() {
        let (lease, tenant, repo) = (
            *RunnerLeaseId::new().as_bytes(),
            *sentinel_core::TenantId::new().as_bytes(),
            *sentinel_core::RepoId::new().as_bytes(),
        );
        let wire = RunnerScopeWire {
            tenant,
            repo,
            trust: 1,
            run: 7,
            job: 9,
        };
        let frame = || ServerMessage::RunnerScope { lease, scope: wire };
        let below = worker_outcome(ACTIONS_MIN.0 - 1, vec![frame()]);
        assert!(
            matches!(&below, Error::Protocol(what) if *what == "runner scope needs protocol 17"),
            "{below}"
        );

        let recorder = Scoped::default();
        let (addr, pin, pushed) = pushing_controller(ACTIONS_MIN.0, vec![frame()]);
        let client =
            crate::tls::client_config(crate::identity::Identity::generate("w").unwrap(), pin)
                .unwrap();
        let mut link = connect(
            addr,
            client,
            WorkerId::new(),
            "boundary",
            hello_range(1, MAX),
            None,
            Capacity {
                cpu_millis: 1_000,
                memory_bytes: 1 << 30,
            },
        )
        .expect("the pushing controller welcomes the worker");
        let outcome = link.run(&recorder, || recorder.seen());
        assert!(outcome.is_ok(), "{outcome:?}");
        let seen = recorder.take();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(seen[0], (lease, wire));
        let _ = pushed.join();
    }

    #[test]
    fn a_runner_lease_below_its_protocol_ends_the_worker_session() {
        let offer = ServerMessage::RunnerOffer(RunnerLeaseWire {
            lease: [1; 16],
            class: "linux".into(),
            lease_until_ms: 0,
            cpu_millis: 1_000,
            memory_bytes: 1 << 30,
        });
        let error = worker_outcome(RUNNER_MIN.0 - 1, vec![offer]);
        assert!(
            matches!(&error, Error::Protocol(what) if *what == "runner offer needs protocol 13"),
            "{error}"
        );
    }
}
