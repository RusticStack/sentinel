//! What the two ends say to each other: every message, what it carries, and how that is encoded.

use sentinel_cache::remote::{Chunk, End, Grant, Need, Push, Refused, Upload};
use sentinel_core::{
    AttemptId, Event, FailureClass, Fence, JobId, Outcome, RepoId, RunId, TenantId, UnixMillis,
};
use sentinel_pipeline::EventValues;
use sentinel_protocol::{
    bytes::Borrowed,
    cache::Trust,
    limits::{
        MAX_API_BODY_BYTES, MAX_ARTIFACT_BYTES, MAX_ARTIFACT_OFFER_ENTRIES,
        MAX_ARTIFACT_PATH_BYTES, MAX_LIST_ITEMS,
    },
    negotiate::{Hello, Negotiated, Profile, Rejected},
};
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

pub const SPEC_CHUNK_BYTES: usize = 48 * 1024;
/// The largest runner-mode just-in-time configuration a frame carries. GitHub's is a few kilobytes;
/// the bound is what stops a broken answer from becoming a frame nobody could write.
pub const MAX_RUNNER_CONFIG_BYTES: usize = 65_536;
pub const MAX_SPEC_BYTES: usize = MAX_API_BODY_BYTES;

pub const MAX_CACHE_CHUNK_BYTES: usize = sentinel_protocol::limits::MAX_CACHE_CHUNK_BYTES;
const _: () =
    assert!(SPEC_CHUNK_BYTES + 128 <= sentinel_protocol::limits::MAX_CONTROL_MESSAGE_BYTES);

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportStats {
    pub rtt_ns: Option<u64>,
    pub reconnects: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capacity {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
}

/// What a worker sends. Postcard numbers variants by position, so a variant is only ever appended.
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
    /// How many more pieces of the attempt's cache the worker has room for, beyond `FETCH_WINDOW` at the start.
    CacheTaken {
        attempt: [u8; 16],
        frames: u32,
    },
    /// The image of this worker's Windows jobs, first of all after the profile and on every change
    /// ([`sentinel_protocol::windows::WINDOWS_IMAGES`]).
    WindowsImage(sentinel_protocol::windows::Image),
    /// The update it was told of ended and it still runs what it ran, said after the profile and when it comes to know
    /// ([`sentinel_protocol::update::SELF_UPDATE`]).
    UpdateEnded(sentinel_protocol::update::Ended),
}

pub(super) struct LogRef<'a> {
    pub(super) attempt: &'a [u8; 16],
    pub(super) seq: u64,
    pub(super) step: u32,
    pub(super) stream: u8,
    pub(super) bytes: &'a [u8],
}

const LOG_VARIANT: u32 = 11;

pub(super) struct PushRef<'a> {
    pub(super) attempt: &'a [u8; 16],
    pub(super) offset: u64,
    pub(super) bytes: &'a [u8],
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
    /// How many more frames of the attempt's copy the controller has room for, beyond `COPY_WINDOW` at the start.
    CacheCredit {
        attempt: [u8; 16],
        frames: u32,
    },
    /// How long the job of the context sent just before usually takes, if that is known.
    ContextUsual {
        attempt: [u8; 16],
        ms: u64,
    },
    /// Activate the Windows image `image` with this key, once. How it goes is in what the worker says of the image.
    ActivateWindows {
        image: String,
        edition: String,
        key: sentinel_protocol::secrets::SecretBytes,
    },
    /// Update yourself to this version, now that nothing runs. What it is made of, the worker's machine checks itself.
    Update {
        number: u64,
        version: sentinel_protocol::update::Version,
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
                | ServerMessage::ActivateWindows { .. }
                | ServerMessage::CheckoutSource { .. }
        )
    }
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
    /// From its worker to its end, with the caches it usually has.
    pub usual: Option<std::time::Duration>,
}

/// A resolved revision as it travels: a full object id, so nothing else can be asked for by name.
pub(super) fn hex_revision(revision: &str) -> bool {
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
pub(super) const SOURCE_ACCESS_WINDOW: std::time::Duration =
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

    pub(super) fn from_wire(wire: WireContext) -> Result<(AttemptId, JobContext)> {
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
                usual: None,
            },
        ))
    }
}

/// Adds a frame of outputs to a context: at most every job in `needs` at its declared maximum, each value at the
/// schema's own bound. Outputs past this did not come from a controller this worker talks to, and are refused as a
/// whole.
pub(super) fn append_outputs(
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

    pub(super) fn from_wire(wire: WireOffer) -> Result<Offer> {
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

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use sentinel_protocol::logs::Stream;

    use super::*;
    use crate::{
        codec,
        session::tests::{context, encoded},
    };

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
}
