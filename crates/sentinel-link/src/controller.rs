//! The controller's end: the listener, the live sessions, and the loop that places work on them.
//!
//! Every accepted connection passes, in this order, a limit per address, the knock and the
//! certificate check of [`crate::tls`], and the hello. Nothing is written to a peer that fails the first two.
//!
//! The dispatcher wakes for new work, free capacity and cancels. While a job is queued or held it also looks every
//! [`RECONCILE_INTERVAL`], which is what notices leases and other times that ran out. Otherwise it rests until the store
//! changes or an approval runs out. The same pass closes the sessions of workers that were revoked and settles what they
//! held.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_auth::secret::Digest;
use sentinel_cache::remote::{Need, Upload};
use sentinel_core::{
    AttemptId, Event, Fence, JobId, PoolId, RepoId, RunId, RunnerLeaseId, TenantId, UnixMillis,
    WorkerId, vital,
};
use sentinel_github::apps::Apps;
use sentinel_protocol::limits::{MAX_ARTIFACT_BYTES, MAX_ARTIFACT_ENTRIES};
use sentinel_protocol::logs::Frame;
use sentinel_protocol::negotiate::{Hello, MAX_CANCEL_PUSH, MAX_PREFETCH_IMAGES, Profile};
use sentinel_store::{
    Store, Wake, approvals, artifacts, classes, dispatch, locks,
    logs::LogStore,
    objects::{self, Objects},
    retention,
    settings::PlacementOrder,
    skipped,
    sweep::Swept,
    workers,
};

use crate::{
    Error, Result, address, admission,
    identity::Identity,
    session::{
        self, Accepted, Admission, Admitted, ArtifactCode, ArtifactReply, Beat, BulkSession,
        Capacity, JobContext, LogVerdict, Offer, Rejection, Sender, SessionHandler, TransportStats,
    },
    tls::{self, Membership, Roster},
};

pub const RECONCILE_INTERVAL: Duration = Duration::from_secs(2);
/// The longest rest of a dispatcher with nothing to watch. Nothing is due then: it bounds what a mistake could cost.
const DISPATCH_REST: Duration = Duration::from_secs(60);
pub const PREFETCH_INTERVAL: Duration = Duration::from_millis(500);
/// How often it is looked whether a job waits for disk that a worker did not state. No part of placing a burst.
const DISK_ASK_INTERVAL: Duration = Duration::from_secs(5);
const _: () = assert!(
    dispatch::MAX_PREFETCH_HINTS <= MAX_PREFETCH_IMAGES,
    "a hint must fit the wire bound"
);
pub const MAX_SESSIONS: usize = 1024;
pub const MAX_PENDING: usize = 256;
const _: () = assert!(
    MAX_SESSIONS <= sentinel_store::logs::MAX_OPEN_WRITERS,
    "admission::LOG_FDS_PER_SESSION assumes one open log writer per session at most"
);

/// The open descriptors the controller needs to hold `sessions` worker sessions; the service raises its soft limit to this.
pub const fn descriptors_needed(sessions: usize) -> usize {
    admission::descriptors_for(sessions)
}
const SPEC_RESOLVERS: usize = 8;
const MAX_SPEC_QUEUE: usize = 4096;
const SPEC_ACK_WAIT: Duration = Duration::from_millis(dispatch::OFFER_ACK_MS as u64);
const SPEC_TRIES: u32 = 3;

const STORAGE_BATCH: i64 = 256;
const ORPHAN_SCAN_BUDGET: u32 = 4096;
const LOG_STAMP_ROUNDS: u32 = 16;
const LOG_EXPIRE_ROUNDS: u32 = 16;
const STORAGE_ROUNDS: u32 = 16;
const MAINTENANCE_RETRY_MS: i64 = 250;
/// The longest rest between two storage passes: they go by the wall clock, which can be set.
const MAINTENANCE_REST: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Upkeep {
    policy: Option<StoragePolicy>,
    stopped: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct StoragePolicy {
    pub interval_ms: i64,
}

/// What one maintenance pass removed: the artifacts whose retention had passed, the logs it expired and the
/// objects it reclaimed once nothing referenced them, with the bytes those objects held.
#[derive(Clone, Copy, Debug, Default)]
struct Removed {
    artifacts: u64,
    logs: u64,
    objects: u64,
    bytes: u64,
}

impl Removed {
    const fn any(self) -> bool {
        self.artifacts + self.logs + self.objects + self.bytes > 0
    }
}

impl std::ops::AddAssign for Removed {
    fn add_assign(&mut self, other: Removed) {
        self.artifacts += other.artifacts;
        self.logs += other.logs;
        self.objects += other.objects;
        self.bytes += other.bytes;
    }
}

/// The remote store's budget when none is configured: a tenth of the data file system, from 1 GiB up to the
/// maximum every storage budget shares.
/// The refusal an operator reads on the artifact row: what the tenant stores, the line it crossed, the bytes the
/// publication would have added and where the bytes already are. Bounded by `artifacts::MAX_FAILURE_BYTES`.
fn quota_refusal(standing: &retention::Standing, stored: &classes::Classes, bytes: u64) -> String {
    let mut top = stored.by_name();
    top.sort_unstable_by_key(|(_, held)| std::cmp::Reverse(*held));
    format!(
        "quota_exceeded: {} bytes stored of the {} byte hard threshold ({}% of a {} byte quota),          a {} byte artifact refused; largest classes {}={}, {}={}, {}={}",
        standing.used,
        standing.hard_bytes,
        standing.hard_percent,
        standing.quota_bytes,
        bytes,
        top[0].0,
        top[0].1,
        top[1].0,
        top[1].1,
        top[2].0,
        top[2].1,
    )
}

pub fn default_remote_cache_budget(total: u64) -> u64 {
    (total / 10).clamp(1 << 30, sentinel_cache::gc::MAX_BUDGET_BYTES)
}

#[derive(Debug, Default)]
pub struct Stats {
    pub admitted: AtomicU64,
    pub rejected: AtomicU64,
    pub offers: AtomicU64,
    pub acknowledged: AtomicU64,
    pub lapsed: AtomicU64,
    /// Rounds of the dispatcher.
    pub passes: AtomicU64,
    pub sessions_ended: AtomicU64,
    pub reports: AtomicU64,
    pub stale_reports: AtomicU64,
    pub log_frames: AtomicU64,
    pub log_refused: AtomicU64,
    pub expired: AtomicU64,
    pub queue_timeouts: AtomicU64,
    pub lock_timeouts: AtomicU64,
    pub abandoned: AtomicU64,
    pub artifacts: AtomicU64,
    pub bulk_attached: AtomicU64,
    pub bulk_refused: AtomicU64,
    pub cache_denied: AtomicU64,
    pub remote_cache_freed: AtomicU64,
    pub remote_cache_bytes: AtomicU64,
    pub shed: AtomicU64,
    pub handed_back: AtomicU64,
    pub placement_errors: AtomicU64,
    pub sweep_errors: AtomicU64,
    /// What the storage pass has removed since start: artifacts a retention passed, logs it expired, objects
    /// it reclaimed and the bytes those held. The pass's own report, so lowered retention is visible.
    pub artifacts_expired: AtomicU64,
    pub logs_expired: AtomicU64,
    pub objects_reclaimed: AtomicU64,
    pub bytes_reclaimed: AtomicU64,
    pub prefetch_hints: AtomicU64,
    pub cancels_pushed: AtomicU64,
    /// Sessions that ended with their worker revoked or uninstalled.
    pub revoked_sessions: AtomicU64,
    /// Hellos refused because the certificate belongs to a revoked or uninstalled worker.
    pub revoked_refused: AtomicU64,
    pub deferred_worker_messages: AtomicU64,
    pub deferred_dropped: AtomicU64,
    /// Runner-mode leases placed, runners registered, leases ended by their worker, registrations removed and
    /// GitHub jobs a reconciliation pass recovered.
    pub runner_placed: AtomicU64,
    pub runner_configured: AtomicU64,
    pub runner_ended: AtomicU64,
    pub runner_unregistered: AtomicU64,
    pub runner_recovered: AtomicU64,
}

#[derive(Clone)]
enum Deferred {
    Ack,
    Report {
        event: Event,
        summary: Option<Arc<Vec<u8>>>,
    },
    Verdict {
        event: Event,
        summary: Option<Arc<Vec<u8>>>,
    },
    Settled {
        settlement: Option<Arc<Vec<u8>>>,
    },
}

impl Deferred {
    /// Whether this is the same message again, not the next one of the attempt: a resend of a verdict the queue
    /// already holds adds nothing, while the phase after it has to wait its turn behind it.
    fn same(&self, other: &Deferred) -> bool {
        match (self, other) {
            (Deferred::Ack, Deferred::Ack) => true,
            (Deferred::Report { event: mine, .. }, Deferred::Report { event: theirs, .. }) => {
                mine == theirs
            }
            (Deferred::Verdict { .. }, Deferred::Verdict { .. })
            | (Deferred::Settled { .. }, Deferred::Settled { .. }) => true,
            _ => false,
        }
    }
}

#[derive(Clone)]
struct DeferredMessage {
    id: u64,
    worker: WorkerId,
    attempt: AttemptId,
    fence: Fence,
    what: Deferred,
    since: Instant,
}

#[derive(Default)]
struct DeferredQueue {
    items: VecDeque<DeferredMessage>,
}

impl DeferredQueue {
    fn holds(&self, attempt: AttemptId) -> bool {
        self.items.iter().any(|m| m.attempt == attempt)
    }

    fn push(&mut self, message: DeferredMessage) -> bool {
        if self.items.len() >= MAX_DEFERRED {
            return false;
        }
        self.items.push_back(message);
        true
    }

    fn head(&self) -> Option<DeferredMessage> {
        self.items.front().cloned()
    }

    fn settle(&mut self, id: u64) {
        if self.items.front().is_some_and(|m| m.id == id) {
            self.items.pop_front();
        }
    }

    fn waiting(&self, attempt: AttemptId, what: &Deferred) -> bool {
        self.items
            .iter()
            .any(|m| m.attempt == attempt && m.what.same(what))
    }

    fn attempts(&self) -> HashSet<AttemptId> {
        self.items.iter().map(|m| m.attempt).collect()
    }
}

const MAX_DEFERRED: usize = 256;
const DEFERRED_MAX_AGE: Duration = Duration::from_secs(300);

enum Received {
    /// The store took it.
    Applied,
    /// A verdict already waiting for this attempt; a resend adds nothing.
    Copy,
    /// Waits behind an earlier message of the attempt; `kept` is `false` when the full queue refused it.
    Queued { kept: bool },
    Transient {
        error: sentinel_store::Error,
        kept: bool,
    },
    /// The store refused it as stale: nothing changed.
    Stale,
}

fn receive_with(
    queue: &Mutex<DeferredQueue>,
    message: &DeferredMessage,
    apply: impl FnOnce(&DeferredMessage) -> sentinel_store::Result<()>,
) -> Received {
    {
        let mut q = queue.lock().unwrap_or_else(|p| p.into_inner());
        if q.holds(message.attempt) {
            if q.waiting(message.attempt, &message.what) {
                return Received::Copy;
            }
            return Received::Queued {
                kept: q.push(message.clone()),
            };
        }
    }
    match apply(message) {
        Ok(()) => Received::Applied,
        Err(error) if error.is_transient() => {
            let kept = queue
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(message.clone());
            Received::Transient { error, kept }
        }
        Err(_) => Received::Stale,
    }
}

enum Retried {
    Applied,
    Aged,
    Stale,
    Transient(sentinel_store::Error),
}

fn retry_with(
    queue: &Mutex<DeferredQueue>,
    max_age: Duration,
    mut apply: impl FnMut(&DeferredMessage) -> sentinel_store::Result<()>,
    mut each: impl FnMut(&DeferredMessage, &Retried),
) {
    loop {
        let head = queue.lock().unwrap_or_else(|p| p.into_inner()).head();
        let Some(message) = head else {
            return;
        };
        let outcome = if message.since.elapsed() >= max_age {
            Retried::Aged
        } else {
            match apply(&message) {
                Ok(()) => Retried::Applied,
                Err(e) if e.is_transient() => Retried::Transient(e),
                Err(_) => Retried::Stale,
            }
        };
        each(&message, &outcome);
        if matches!(outcome, Retried::Transient(_)) {
            return;
        }
        queue
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .settle(message.id);
    }
}

/// An attempt whose report waits for the database must not be expired before that report is applied.
fn shield(due: &mut Vec<(AttemptId, RunId, JobId)>, waiting: &HashSet<AttemptId>) {
    if !waiting.is_empty() {
        due.retain(|(attempt, _, _)| !waiting.contains(attempt));
    }
}

fn shield_stop(stop: &mut Vec<AttemptId>, waiting: &HashSet<AttemptId>) {
    if !waiting.is_empty() {
        stop.retain(|attempt| !waiting.contains(attempt));
    }
}

struct Peer {
    sender: Sender,
    addr: SocketAddr,
    pool: PoolId,
    generation: u64,
    cpu_millis: i64,
    memory_bytes: i64,
    disk_bytes: AtomicI64,
    load_ns: AtomicI64,
    cache_bytes: AtomicI64,
    /// The machine identity from the worker's profile; identities sharing one are one physical host.
    host: Mutex<Option<[u8; 16]>>,
    /// The last profile the store has, without its load.
    stated: Mutex<Option<Profile>>,
    /// Whether the session has stated the profile placement reads; set by the `profiled` handler.
    profiled: AtomicBool,
    seen_recorded_ms: AtomicI64,
    fingerprint: Digest,
    arch: sentinel_protocol::negotiate::Arch,
    transport: Mutex<Option<TransportStats>>,
    missing_images: Mutex<Vec<String>>,
    logging: Mutex<HashMap<AttemptId, (RunId, JobId)>>,
    bulk: Mutex<Option<Sender>>,
    prefetch_sent: Mutex<Option<Vec<String>>>,
    /// What the worker was told of other people's root on its machine. Absent until the first word after the welcome.
    exposed_sent: Mutex<Option<bool>>,
}

struct OpenFile {
    declared: u64,
    next_seq: u32,
    staging: objects::Staging,
}

/// One file of an in-flight artifact: the shape and digest the worker offered, and where its bytes came from.
struct Planned {
    path: String,
    mode: u32,
    len: u64,
    digest: objects::Digest,
    body: Captured,
}

enum Captured {
    /// Offered, body not arrived yet.
    Pending,
    /// The tenant already held these bytes: no body travelled and nothing was staged. A lease keeps the object
    /// from being reclaimed until the publication ends.
    Held,
    /// Staged here from the body the worker sent.
    Sent(objects::Staged),
}

struct InFlight {
    grant: u64,
    tenant: TenantId,
    run: RunId,
    job: sentinel_core::JobId,
    name: String,
    retain_secs: u64,
    class: Option<String>,
    done: Vec<Planned>,
    accounted: u64,
    /// Bytes the worker has offered, held ones included: its artifacts' logical size.
    offered_bytes: u64,
    /// The entry the next `ArtifactFile` belongs to.
    sending: usize,
    last_path: String,
    file: Option<OpenFile>,
    /// The offer's last batch has been seen; a later batch is refused rather than merged into a settled answer.
    offer_closed: bool,
    settled: bool,
}

impl InFlight {
    /// The next entry whose body is still to arrive.
    fn next_pending(&mut self) {
        while self.sending < self.done.len()
            && !matches!(self.done[self.sending].body, Captured::Pending)
        {
            self.sending += 1;
        }
    }
}

type Publication = Arc<Mutex<InFlight>>;

/// The publications in flight, and what they hold of each run's artifact budget. The lock never leaves this
/// module: settling a publication takes it, so a caller that could keep the guard could deadlock on itself.
mod publications {
    use std::{
        collections::{HashMap, hash_map::Entry},
        sync::{Arc, Mutex, MutexGuard},
    };

    use sentinel_core::{AttemptId, RunId};

    use super::{InFlight, Publication};

    #[derive(Default)]
    struct State {
        in_flight: HashMap<AttemptId, (u64, Publication)>,
        runs: HashMap<RunId, u64>,
        /// The last grant given out: no two publications share one, so a frame or a connection that outlived its
        /// publication cannot touch the attempt's next.
        grants: u64,
    }

    #[derive(Default)]
    pub(super) struct Publications(Mutex<State>);

    impl Publications {
        fn state(&self) -> MutexGuard<'_, State> {
            self.0.lock().unwrap_or_else(|p| p.into_inner())
        }

        pub(super) fn get(&self, attempt: AttemptId, grant: u64) -> Option<Publication> {
            let state = self.state();
            let (current, publication) = state.in_flight.get(&attempt)?;
            (*current == grant).then(|| Arc::clone(publication))
        }

        /// Whatever the attempt is publishing now.
        pub(super) fn current(&self, attempt: AttemptId) -> Option<Publication> {
            let state = self.state();
            state.in_flight.get(&attempt).map(|(_, p)| Arc::clone(p))
        }

        pub(super) fn open(&self, attempt: AttemptId, publication: InFlight) -> u64 {
            let mut state = self.state();
            state.grants += 1;
            let grant = state.grants;
            let publication = InFlight {
                grant,
                ..publication
            };
            state
                .in_flight
                .insert(attempt, (grant, Arc::new(Mutex::new(publication))));
            grant
        }

        /// What the publications in flight hold of the run's budget.
        pub(super) fn charged(&self, run: RunId) -> u64 {
            self.state().runs.get(&run).copied().unwrap_or(0)
        }

        /// Charges `bytes` to the run unless they would take it past `limit`, `committed` included.
        pub(super) fn charge(&self, run: RunId, bytes: u64, committed: u64, limit: u64) -> bool {
            let mut state = self.state();
            let held = state
                .runs
                .get(&run)
                .copied()
                .unwrap_or(0)
                .saturating_add(bytes);
            let fits = committed.saturating_add(held) <= limit;
            if fits && bytes > 0 {
                state.runs.insert(run, held);
            }
            fits
        }

        pub(super) fn close(&self, attempt: AttemptId, grant: u64, run: RunId, charged: u64) {
            let mut state = self.state();
            if let Entry::Occupied(open) = state.in_flight.entry(attempt)
                && open.get().0 == grant
            {
                open.remove();
            }
            if let Entry::Occupied(mut held) = state.runs.entry(run) {
                *held.get_mut() = held.get().saturating_sub(charged);
                if *held.get() == 0 {
                    held.remove();
                }
            }
        }
    }
}

use publications::Publications;

mod runners;

struct SpecRequest {
    worker: WorkerId,
    attempt: AttemptId,
    sender: Sender,
}

struct SpecDesk<T> {
    state: Mutex<DeskState<T>>,
}

struct DeskState<T> {
    running: usize,
    queue: VecDeque<((WorkerId, AttemptId), T)>,
    pending: HashSet<(WorkerId, AttemptId)>,
    per_worker: HashMap<WorkerId, usize>,
}

#[derive(Debug, PartialEq, Eq)]
enum Submitted {
    Start,
    Queued,
    Duplicate,
    Full,
}

impl<T> SpecDesk<T> {
    fn new() -> Self {
        SpecDesk {
            state: Mutex::new(DeskState {
                running: 0,
                queue: VecDeque::new(),
                pending: HashSet::new(),
                per_worker: HashMap::new(),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DeskState<T>> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn submit(&self, key: (WorkerId, AttemptId), request: T) -> Submitted {
        let mut state = self.lock();
        if state.pending.contains(&key) {
            return Submitted::Duplicate;
        }
        let queued = state.per_worker.get(&key.0).copied().unwrap_or(0);
        if state.queue.len() >= MAX_SPEC_QUEUE || queued >= dispatch::MAX_HELD_ATTEMPTS {
            return Submitted::Full;
        }
        state.pending.insert(key);
        *state.per_worker.entry(key.0).or_default() += 1;
        state.queue.push_back((key, request));
        if state.running < SPEC_RESOLVERS {
            state.running += 1;
            Submitted::Start
        } else {
            Submitted::Queued
        }
    }

    fn next(&self, done: Option<(WorkerId, AttemptId)>) -> Option<((WorkerId, AttemptId), T)> {
        let mut state = self.lock();
        if let Some(key) = done {
            state.pending.remove(&key);
        }
        match state.queue.pop_front() {
            Some((key, request)) => {
                if let Some(n) = state.per_worker.get_mut(&key.0) {
                    *n -= 1;
                    if *n == 0 {
                        state.per_worker.remove(&key.0);
                    }
                }
                Some((key, request))
            }
            None => {
                state.running -= 1;
                None
            }
        }
    }

    fn not_started(&self) {
        self.lock().running -= 1;
    }
}

struct Inner {
    me: std::sync::OnceLock<std::sync::Weak<Inner>>,
    source_apps: std::sync::OnceLock<Apps>,
    specs: SpecDesk<SpecRequest>,
    source_key: Mutex<Option<Arc<sentinel_auth::sealed::Key>>>,
    store: Arc<Store>,
    logs: Arc<LogStore>,
    objects: Arc<Objects>,
    publications: Publications,
    remote_budget: AtomicU64,
    /// The last UTC day whose per-tenant class snapshot is complete, and where an unfinished day's batches stop.
    snapshot_done: AtomicI64,
    snapshot_resume: Mutex<Option<(i64, [u8; 16])>>,
    maintenance: (Mutex<Upkeep>, Condvar),
    remote_cache: Mutex<Option<std::path::PathBuf>>,
    tls: tls::Server,
    fleet: Mutex<HashMap<WorkerId, Arc<Peer>>>,
    generation: AtomicU64,
    bell: Arc<Bell>,
    stop: AtomicBool,
    sessions: AtomicUsize,
    session_cap: usize,
    pending: admission::Pending,
    max_pending: AtomicUsize,
    handshake_ms: AtomicU64,
    stats: Stats,
    revocations: Mutex<(i64, i64)>,
    warned: [AtomicI64; 2],
    prefetch_at: Mutex<Option<Instant>>,
    disk_asked_at: Mutex<Option<Instant>>,
    cancel_hint: AtomicBool,
    deferred: Mutex<DeferredQueue>,
    next_deferred: AtomicU64,
    /// Wakes the runner-mode thread, once the deployment serves runner mode.
    runners: std::sync::OnceLock<runners::Desk>,
}

const WARN_INTERVAL_MS: i64 = 60_000;

/// The busy CPU time `Availability::load_ns` counts is measured over this window (the worker samples
/// `/proc/stat` for 100 ms), so `load_ns / LOAD_WINDOW_NS` is the number of busy cores.
const LOAD_WINDOW_NS: i64 = 100_000_000;
/// Placement ranks workers by when a reference job would finish on them: [`REFERENCE_JOB_MILLIS`] of CPU
/// and [`REFERENCE_WORK_NS`] of service with no contention. Only the ratios matter; neither is a claim
/// about real jobs.
const REFERENCE_JOB_MILLIS: i64 = 1_000;
const REFERENCE_WORK_NS: i128 = 10_000_000_000;
/// A host already fully used runs the reference job `1 / INTERFERENCE_DIVISOR` slower even before the
/// job oversubscribes it (memory bandwidth, disk and cache are shared).
const INTERFERENCE_DIVISOR: i64 = 16;
/// A warm cache of `CACHE_CREDIT_FULL_BYTES` or more is worth at most a tenth of the reference service
/// time. The credit is bounded on purpose: locality can offset a mild slowdown but never an
/// oversubscribed host, so cache affinity cannot strand work behind a saturated machine.
const CACHE_CREDIT_FULL_BYTES: i64 = 4 << 30;
const CACHE_CREDIT_MAX_NS: i128 = REFERENCE_WORK_NS / 10;

/// What the controller knows of one worker when it ranks it. `committed_millis` is the **host's**
/// commitment, not the identity's: the larger of what every connected identity on the host has been
/// offered and what the host measured busy (the two overlap, running attempts are inside the
/// measurement, so they are not added).
#[derive(Clone, Copy, Debug)]
struct Standing {
    cpu_millis: i64,
    memory_bytes: i64,
    committed_millis: i64,
    cache_bytes: i64,
}

fn busy_millis(load_ns: i64) -> i64 {
    load_ns.max(0) / (LOAD_WINDOW_NS / 1_000)
}

/// Nanoseconds until the reference job would finish if it started on this worker now, less the bounded
/// credit for a warm cache. Processor sharing: once the host's commitment plus the job exceeds its
/// cores, every core's share falls with it. Lower is better.
fn expected_finish_ns(standing: Standing) -> i64 {
    let cpu = i128::from(standing.cpu_millis.max(1));
    let committed = i128::from(standing.committed_millis.max(0));
    let after = committed + i128::from(REFERENCE_JOB_MILLIS);
    let slowdown_ppm = (after * 1_000_000 / cpu).max(1_000_000);
    let busy_ppm = committed.min(cpu) * 1_000_000 / cpu;
    let factor_ppm = slowdown_ppm + busy_ppm / i128::from(INTERFERENCE_DIVISOR);
    let service = REFERENCE_WORK_NS * factor_ppm / 1_000_000;
    let warm = i128::from(standing.cache_bytes.clamp(0, CACHE_CREDIT_FULL_BYTES));
    let credit = CACHE_CREDIT_MAX_NS * warm / i128::from(CACHE_CREDIT_FULL_BYTES);
    i64::try_from(service - credit).unwrap_or(i64::MAX)
}

/// Earliest expected finish first; among equals the smaller worker (best fit keeps the larger one free
/// for work only it can hold), then the smaller memory.
fn rank(standing: Standing) -> (i64, i64, i64) {
    (
        expected_finish_ns(standing),
        standing.cpu_millis,
        standing.memory_bytes,
    )
}

/// The first thing that puts one worker ahead of the next in the order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderFactor {
    /// A higher operator priority (only under [`PlacementOrder::Priority`]).
    Priority,
    /// An earlier expected finish.
    ExpectedFinish,
    /// Equal finish: the smaller worker, which keeps the larger one free.
    BestFit,
    /// Everything equal: the worker identifier, so the order is deterministic.
    Identity,
}

impl OrderFactor {
    pub fn as_str(self) -> &'static str {
        match self {
            OrderFactor::Priority => "priority",
            OrderFactor::ExpectedFinish => "expected_finish",
            OrderFactor::BestFit => "best_fit",
            OrderFactor::Identity => "identity",
        }
    }
}

/// One free worker as the next placement round orders it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ranked {
    pub worker: WorkerId,
    /// The priority the controller approved for the host (0 when it has none).
    pub priority: i32,
    pub expected_finish_ns: i64,
    /// Why this worker is ahead of the next one; `None` for the last.
    pub ahead_because: Option<OrderFactor>,
}

type OrderKey = (i32, (i64, i64, i64));

/// The sort key of one worker: the (negated) priority first under [`PlacementOrder::Priority`] and a
/// constant under [`PlacementOrder::Fastest`], then the speed rank. Lower sorts first.
fn order_key(order: PlacementOrder, priority: i32, standing: Standing) -> OrderKey {
    let lead = match order {
        PlacementOrder::Fastest => 0,
        PlacementOrder::Priority => priority.saturating_neg(),
    };
    (lead, rank(standing))
}

fn ahead_because(ahead: OrderKey, behind: OrderKey) -> OrderFactor {
    if ahead.0 != behind.0 {
        OrderFactor::Priority
    } else if (ahead.1).0 != (behind.1).0 {
        OrderFactor::ExpectedFinish
    } else if ((ahead.1).1, (ahead.1).2) != ((behind.1).1, (behind.1).2) {
        OrderFactor::BestFit
    } else {
        OrderFactor::Identity
    }
}

/// The order the next round uses, with the reason each worker is ahead of the next. The placement
/// pass sorts by the same [`order_key`], so this is the order, not a description of it.
fn ranking(order: PlacementOrder, entries: &[(WorkerId, i32, Standing)]) -> Vec<Ranked> {
    let mut keyed: Vec<(OrderKey, WorkerId, i32)> = entries
        .iter()
        .map(|(w, priority, standing)| (order_key(order, *priority, *standing), *w, *priority))
        .collect();
    keyed.sort_unstable_by_key(|(key, worker, _)| (*key, *worker));
    (0..keyed.len())
        .map(|i| Ranked {
            worker: keyed[i].1,
            priority: keyed[i].2,
            expected_finish_ns: (keyed[i].0.1).0,
            ahead_because: keyed
                .get(i + 1)
                .map(|next| ahead_because(keyed[i].0, next.0)),
        })
        .collect()
}

/// The size the controller offers a worker: the store's effective size (the report under the approved
/// ceilings), not the size its hello claimed. A worker the store has not listed yet keeps its hello.
fn effective_size(peer: &Peer, approved: Option<&dispatch::Approved>) -> dispatch::Capacity {
    match approved {
        Some(a) => dispatch::Capacity {
            cpu_millis: a.size.cpu_millis,
            memory_bytes: a.size.memory_bytes,
            disk_bytes: a.size.disk_bytes,
        },
        None => peer.size(),
    }
}

/// Per machine: the CPU its identities hold and the busy cores the machine measured. Identities are
/// grouped by machine over the whole fleet, busy sessions included: their attempts and their
/// measurements are still the host's.
fn host_commitments(
    fleet: &[(WorkerId, Arc<Peer>)],
    hosts: &HashMap<WorkerId, [u8; 16]>,
    held: &HashMap<WorkerId, i64>,
) -> (HashMap<[u8; 16], i64>, HashMap<[u8; 16], i64>) {
    let mut host_held: HashMap<[u8; 16], i64> = HashMap::new();
    let mut host_busy: HashMap<[u8; 16], i64> = HashMap::new();
    for (worker, peer) in fleet {
        let host = hosts[worker];
        *host_held.entry(host).or_default() += held.get(worker).copied().unwrap_or(0);
        let busy = host_busy.entry(host).or_default();
        *busy = (*busy).max(busy_millis(peer.load_ns.load(Ordering::Relaxed)));
    }
    (host_held, host_busy)
}

/// The machine key placement groups identities by: the reported host, or the worker itself when it
/// reported none (each such identity is accounted alone, as the store does).
fn host_key(worker: WorkerId, host: Option<[u8; 16]>) -> [u8; 16] {
    host.unwrap_or(*worker.as_bytes())
}

impl Peer {
    fn host(&self) -> Option<[u8; 16]> {
        *self.host.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Whether the next placement round may rank this session. Everything placement reads about a
    /// machine — which identities share it, how busy it measured, what cache it holds — is stated in
    /// its profile, so a session that has not sent one yet would be ranked as an idle machine of its own, and a
    /// second identity on that machine would take work in the same round. A worker sends its profile once it has
    /// read its welcome, so this is also what the other pushes wait for: none may overtake the welcome.
    fn ranked(&self) -> bool {
        self.profiled.load(Ordering::Acquire)
    }
}

struct Reach {
    pools: Vec<PoolReach>,
}

struct PoolReach {
    pool: PoolId,
    workers: usize,
    cpu: (i64, usize, i64),
    memory: (i64, usize, i64),
    disk: (i64, usize, i64),
}

fn top_two(top: &mut (i64, usize, i64), value: i64, index: usize) {
    if value > top.0 {
        *top = (value, index, top.0);
    } else if value > top.2 {
        top.2 = value;
    }
}

fn other_than(top: (i64, usize, i64), index: usize) -> i64 {
    if top.1 == index { top.2 } else { top.0 }
}

impl Peer {
    fn stated(&self) -> std::sync::MutexGuard<'_, Option<Profile>> {
        self.stated.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn size(&self) -> dispatch::Capacity {
        dispatch::Capacity {
            cpu_millis: self.cpu_millis,
            memory_bytes: self.memory_bytes,
            disk_bytes: self.disk_bytes.load(Ordering::Relaxed),
        }
    }
}

impl Reach {
    fn of(sizes: impl IntoIterator<Item = (PoolId, dispatch::Capacity)>) -> Reach {
        let mut pools: Vec<PoolReach> = Vec::new();
        for (index, (pool, size)) in sizes.into_iter().enumerate() {
            let at = match pools.iter().position(|r| r.pool == pool) {
                Some(at) => at,
                None => {
                    pools.push(PoolReach {
                        pool,
                        workers: 0,
                        cpu: (i64::MIN, usize::MAX, i64::MIN),
                        memory: (i64::MIN, usize::MAX, i64::MIN),
                        disk: (i64::MIN, usize::MAX, i64::MIN),
                    });
                    pools.len() - 1
                }
            };
            let r = &mut pools[at];
            r.workers += 1;
            top_two(&mut r.cpu, size.cpu_millis, index);
            top_two(&mut r.memory, size.memory_bytes, index);
            top_two(&mut r.disk, size.disk_bytes, index);
        }
        Reach { pools }
    }

    fn elsewhere(&self, index: usize, pool: PoolId) -> Option<dispatch::Capacity> {
        let r = self.pools.iter().find(|r| r.pool == pool)?;
        (r.workers > 1).then(|| dispatch::Capacity {
            cpu_millis: other_than(r.cpu, index),
            memory_bytes: other_than(r.memory, index),
            disk_bytes: other_than(r.disk, index),
        })
    }
}

/// What the dispatcher waits at between two passes.
#[derive(Default)]
struct Bell {
    told: Mutex<Told>,
    cv: Condvar,
}

#[derive(Default)]
struct Told {
    rung: bool,
    changed: bool,
    /// The dispatcher waits longer than [`RECONCILE_INTERVAL`], so a change has to wake it.
    resting: bool,
}

impl Bell {
    fn told(&self) -> std::sync::MutexGuard<'_, Told> {
        self.told.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Asks for a pass now.
    fn ring(&self) {
        self.told().rung = true;
        self.cv.notify_one();
    }

    /// Asks for a pass within [`RECONCILE_INTERVAL`] of the last one.
    fn changed(&self) {
        let mut told = self.told();
        told.changed = true;
        if told.resting {
            self.cv.notify_one();
        }
    }

    /// Waits `rest` after `last`, or less when asked. What was asked before the wait is not lost.
    fn wait(&self, last: Instant, rest: Duration) {
        let mut told = self.told();
        while !told.rung {
            let limit = if told.changed {
                rest.min(RECONCILE_INTERVAL)
            } else {
                rest
            };
            let left = limit.saturating_sub(last.elapsed());
            if left.is_zero() {
                break;
            }
            told.resting = limit > RECONCILE_INTERVAL;
            (told, _) = self
                .cv
                .wait_timeout(told, left)
                .unwrap_or_else(|p| p.into_inner());
        }
        *told = Told::default();
    }
}

impl Inner {
    fn wake(&self) {
        self.bell.ring();
    }

    fn write<T: Send + 'static>(
        &self,
        f: impl FnOnce(&sentinel_store::Transaction<'_>) -> sentinel_store::Result<T> + Send + 'static,
    ) -> Result<T> {
        self.store
            .writer()
            .write(f)
            .map_err(|_| Error::Internal("store write"))
    }

    /// A worker authenticated from `ip`: remember the source, and tell the store when it has not heard of it lately.
    fn vouch(&self, ip: IpAddr) {
        let Some(source) = self.pending.vouch(ip, Instant::now()) else {
            return;
        };
        let _ = self.write_store(move |tx| {
            sentinel_store::known_sources::record(
                tx,
                source,
                UnixMillis::now().0,
                admission::KNOWN_TTL.as_millis() as i64,
            )
        });
    }

    fn register(&self, worker: WorkerId, peer: Arc<Peer>) {
        let old = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(worker, peer);
        if let Some(old) = old {
            old.sender.close();
        }
        self.store.touched().worker(worker);
    }

    fn unregister(&self, worker: WorkerId, generation: u64) {
        let mut fleet = self.fleet.lock().unwrap_or_else(|p| p.into_inner());
        if fleet
            .get(&worker)
            .is_some_and(|p| p.generation == generation)
        {
            fleet.remove(&worker);
            drop(fleet);
            self.store.touched().worker(worker);
        }
    }

    fn serve(self: &Arc<Self>, socket: TcpStream, addr: SocketAddr) {
        let deadline = Duration::from_millis(self.handshake_ms.load(Ordering::Relaxed));
        let addr = SocketAddr::new(address::canonical(addr.ip()), addr.port());
        let outcome = session::accept_within(socket, &self.tls, &**self, deadline);
        self.pending.leave(addr.ip());
        let mut session = match outcome {
            Ok(Accepted::Control(session)) => {
                self.vouch(addr.ip());
                session
            }
            Ok(Accepted::Bulk(bulk)) => {
                self.vouch(addr.ip());
                self.serve_bulk(bulk);
                return;
            }
            Err(error) => {
                self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                if matches!(error, Error::Rejected(Rejection::Revoked)) {
                    self.stats.revoked_refused.fetch_add(1, Ordering::Relaxed);
                }
                return;
            }
        };
        self.stats.admitted.fetch_add(1, Ordering::Relaxed);
        let Admitted { worker, pool, .. } = session.admitted;
        let generation = self.generation.fetch_add(1, Ordering::Relaxed);
        let capacity = session.capacity();
        let peer = Arc::new(Peer {
            sender: session.sender(),
            addr,
            pool,
            generation,
            cpu_millis: i64::try_from(capacity.cpu_millis).unwrap_or(i64::MAX),
            memory_bytes: i64::try_from(capacity.memory_bytes).unwrap_or(i64::MAX),
            disk_bytes: AtomicI64::new(0),
            load_ns: AtomicI64::new(0),
            cache_bytes: AtomicI64::new(0),
            host: Mutex::new(None),
            stated: Mutex::new(None),
            profiled: AtomicBool::new(false),
            seen_recorded_ms: AtomicI64::new(0),
            fingerprint: session.fingerprint,
            arch: session.admitted.negotiated.arch,
            transport: Mutex::new(None),
            missing_images: Mutex::default(),
            logging: Mutex::new(HashMap::new()),
            bulk: Mutex::new(None),
            prefetch_sent: Mutex::new(None),
            exposed_sent: Mutex::new(None),
        });
        self.register(worker, Arc::clone(&peer));
        let revoked = || self.store.read(|c| workers::revoked(c, worker));
        // A revocation committed after the admission may have been swept before this session was in the fleet, and no
        // later pass would look for it. The same goes for a shutdown, which closes the sessions it finds there.
        if revoked().is_ok_and(|revoked| !revoked)
            && !self.stop.load(Ordering::Acquire)
            && session.welcome().is_ok()
            && self.state_exposure(worker, &peer)
        {
            self.wake();
            let _ = session.serve(&**self);
        }
        // Counted here because a revocation ends a session in several ways: the dispatcher closes it, its next heartbeat
        // is refused first, or it is never served.
        if revoked().unwrap_or(false) {
            self.stats.revoked_sessions.fetch_add(1, Ordering::Relaxed);
        }
        self.unregister(worker, generation);
        peer.sender.close();
        if let Some(bulk) = peer.bulk.lock().unwrap_or_else(|p| p.into_inner()).take() {
            bulk.close();
        }
        self.stats.sessions_ended.fetch_add(1, Ordering::Relaxed);
    }

    fn serve_bulk(self: &Arc<Self>, mut bulk: BulkSession) {
        let Some(peer) = self.peer(bulk.worker) else {
            self.stats.bulk_refused.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if !sentinel_auth::secret::digest_eq(&peer.fingerprint, &bulk.fingerprint) {
            self.stats.bulk_refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.stats.bulk_attached.fetch_add(1, Ordering::Relaxed);
        let sender = bulk.sender();
        if let Some(previous) = peer
            .bulk
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .replace(sender.clone())
        {
            previous.close();
        }
        let worker = bulk.worker;
        let alive = || {
            self.peer(worker)
                .is_some_and(|live| Arc::ptr_eq(&live, &peer))
        };
        // A session that ended before this connection was in its peer could not close it.
        if alive() {
            let _ = bulk.serve(&**self, &alive);
        }
        sender.close();
        self.stats.sessions_ended.fetch_add(1, Ordering::Relaxed);
    }

    fn write_store<T: Send + 'static>(
        &self,
        f: impl FnOnce(&sentinel_store::Transaction<'_>) -> sentinel_store::Result<T> + Send + 'static,
    ) -> sentinel_store::Result<T> {
        self.store.writer().write(f)
    }

    fn failed(&self, placement: bool, what: &'static str, error: &sentinel_store::Error) {
        let (counter, slot) = if placement {
            (&self.stats.placement_errors, &self.warned[0])
        } else {
            (&self.stats.sweep_errors, &self.warned[1])
        };
        let total = counter.fetch_add(1, Ordering::Relaxed) + 1;
        let now = UnixMillis::steady().0;
        let last = slot.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= WARN_INTERVAL_MS
            && slot
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(
                event = if placement {
                    "dispatch_placement_failed"
                } else {
                    "dispatch_sweep_failed"
                },
                stage = what,
                kind = error.kind(),
                total,
                "the dispatcher's store work failed; counted, retried next pass"
            );
        }
    }

    fn benign(error: &sentinel_store::Error) -> bool {
        matches!(
            error,
            sentinel_store::Error::Conflict | sentinel_store::Error::NotFound
        )
    }

    /// Returns whether every connected worker was told what it has to know.
    fn dispatch_pass(&self) -> bool {
        if self.cancel_hint.swap(false, Ordering::AcqRel) {
            self.cancel_push_pass();
        }
        self.retry_deferred();
        let now = UnixMillis::steady();
        match self
            .store
            .read(|c| dispatch::expired_scoped(c, now))
            .map(|mut due| {
                shield(&mut due, &self.deferred_attempts());
                due
            }) {
            Ok(due) if !due.is_empty() => {
                let ends: Vec<(AttemptId, bool)> = due
                    .iter()
                    .map(|&(attempt, run, job)| (attempt, self.logs.has_end(run, job, attempt)))
                    .collect();
                match self.write_store(move |tx| dispatch::expire_batch(tx, &ends, now)) {
                    Ok(swept) => {
                        self.stats
                            .expired
                            .fetch_add(swept.done as u64, Ordering::Relaxed);
                        self.swept("expire", swept);
                        for (attempt, _, _) in due {
                            self.logs.forget(attempt);
                            self.cancel_publication(attempt);
                        }
                    }
                    Err(e) => self.failed(false, "expire", &e),
                }
            }
            Ok(_) => {}
            Err(e) => self.failed(false, "expire", &e),
        }
        self.sweep(
            "queue_timeout",
            Some(&self.stats.queue_timeouts),
            self.store.read(|c| dispatch::any_queued_too_long(c, now)),
            move |tx| dispatch::sweep_queue_timeouts(tx, now),
        );
        self.sweep(
            "lock_wait",
            Some(&self.stats.lock_timeouts),
            self.store.read(|c| locks::any_overdue(c, now)),
            move |tx| locks::sweep_waits(tx, now),
        );
        self.sweep(
            "approval",
            None,
            self.store.read(|c| approvals::any_due(c, now)),
            move |tx| approvals::sweep_due(tx, now),
        );
        let deferred = self.deferred_attempts();
        self.sweep(
            "lapse",
            Some(&self.stats.lapsed),
            self.store
                .read(|c| dispatch::unacknowledged(c, now))
                .map(|due| due.iter().any(|attempt| !deferred.contains(attempt))),
            move |tx| dispatch::lapse_due(tx, now, |attempt| deferred.contains(&attempt)),
        );
        self.uninstall_pass();
        self.revocation_pass(now);
        let exposure_told = self.exposure_pass();
        self.placement_pass();
        self.disk_pass();
        self.prefetch_pass() && exposure_told
    }

    /// Writes only when a read found something due.
    fn sweep(
        &self,
        what: &'static str,
        counter: Option<&AtomicU64>,
        due: sentinel_store::Result<bool>,
        sweep: impl FnOnce(&sentinel_store::Transaction<'_>) -> sentinel_store::Result<Swept>
        + Send
        + 'static,
    ) {
        let swept = match due {
            Ok(false) => return,
            Ok(true) => self.write_store(sweep),
            Err(e) => Err(e),
        };
        match swept {
            Ok(swept) => {
                if let Some(counter) = counter {
                    counter.fetch_add(swept.done as u64, Ordering::Relaxed);
                }
                self.swept(what, swept);
            }
            Err(e) => self.failed(false, what, &e),
        }
    }

    /// One read for every connected worker; a failed read or send is left to the
    /// heartbeat, which repeats every pending cancel anyway.
    fn cancel_push_pass(&self) {
        let peers: Vec<(WorkerId, Arc<Peer>)> = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(_, p)| p.ranked())
            .map(|(w, p)| (*w, Arc::clone(p)))
            .collect();
        if peers.is_empty() {
            return;
        }
        let workers: Vec<WorkerId> = peers.iter().map(|(w, _)| *w).collect();
        let pending = match self.store.read(move |c| {
            workers
                .iter()
                .map(|&w| dispatch::cancel_pending(c, w))
                .collect::<sentinel_store::Result<Vec<_>>>()
        }) {
            Ok(pending) => pending,
            Err(e) => return self.failed(false, "cancel_push", &e),
        };
        for (attempts, (_, peer)) in pending.iter().zip(&peers) {
            for chunk in attempts.chunks(MAX_CANCEL_PUSH) {
                if session::cancel(&peer.sender, chunk).is_ok() {
                    self.stats
                        .cancels_pushed
                        .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                }
            }
        }
    }

    /// Tells a worker that was just welcomed whether other people can get root on its machine. Without that it gets no
    /// session: it would keep a tenant's files readable where it must not.
    fn state_exposure(&self, worker: WorkerId, peer: &Peer) -> bool {
        let mut sent = peer.exposed_sent.lock().unwrap_or_else(|p| p.into_inner());
        let Ok(marked) = self.store.read(workers::exposed) else {
            return false;
        };
        let exposed = marked.contains(&worker);
        *sent = Some(exposed);
        session::exposed(&peer.sender, exposed).is_ok()
    }

    /// Before placement, so that a job placed after a change runs under it.
    /// Returns whether every worker knows it.
    fn exposure_pass(&self) -> bool {
        let peers: Vec<(WorkerId, Arc<Peer>)> = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(w, p)| (*w, Arc::clone(p)))
            .collect();
        if peers.is_empty() {
            return true;
        }
        let marked = match self.store.read(workers::exposed) {
            Ok(marked) => marked,
            Err(e) => {
                self.failed(false, "exposure", &e);
                return false;
            }
        };
        let mut told = true;
        for (worker, peer) in peers {
            let mut sent = peer.exposed_sent.lock().unwrap_or_else(|p| p.into_inner());
            let exposed = marked.contains(&worker);
            if sent.is_some_and(|told| told != exposed) {
                if session::exposed(&peer.sender, exposed).is_ok() {
                    *sent = Some(exposed);
                } else {
                    told = false;
                }
            }
        }
        told
    }

    /// A worker states its disk only when it moved by [`session::disk_slack`]. Where a job may wait for no more than that,
    /// the worker is asked for the figure of now.
    fn disk_pass(&self) {
        let mut at = self.disk_asked_at.lock().unwrap_or_else(|p| p.into_inner());
        if at.is_some_and(|at| at.elapsed() < DISK_ASK_INTERVAL) {
            return;
        }
        let needs = match self.store.read(dispatch::disk_wanted) {
            Ok(needs) if needs.is_empty() => return,
            Ok(needs) => needs,
            Err(e) => return self.failed(true, "disk", &e),
        };
        *at = Some(Instant::now());
        let peers: Vec<(WorkerId, Arc<Peer>)> = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(_, p)| p.ranked())
            .map(|(w, p)| (*w, Arc::clone(p)))
            .collect();
        for (worker, peer) in peers {
            let free = match self.store.read(|c| dispatch::free_capacity(c, worker)) {
                Ok(free) => free.disk_bytes,
                Err(e) if Self::benign(&e) => continue,
                Err(e) => return self.failed(true, "disk", &e),
            };
            let stated = peer.disk_bytes.load(Ordering::Relaxed);
            let slack = session::disk_slack(stated.unsigned_abs());
            let most = free.saturating_add_unsigned(slack);
            if stated == 0 || needs.range(free + 1..=most).next().is_none() {
                continue;
            }
            // One that cannot be told now is asked the next time.
            if let Some(exposed) = *peer.exposed_sent.lock().unwrap_or_else(|p| p.into_inner()) {
                let _ = session::exposed(&peer.sender, exposed);
            }
        }
    }

    /// Returns whether every worker has the hints of now.
    fn prefetch_pass(&self) -> bool {
        let peers: Vec<(WorkerId, Arc<Peer>)> = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(_, p)| p.ranked())
            .map(|(w, p)| (*w, Arc::clone(p)))
            .collect();
        if peers.is_empty() {
            return true;
        }
        {
            let mut at = self.prefetch_at.lock().unwrap_or_else(|p| p.into_inner());
            if at.is_some_and(|at| at.elapsed() < PREFETCH_INTERVAL) {
                return false;
            }
            *at = Some(Instant::now());
        }
        let workers: Vec<WorkerId> = peers.iter().map(|(w, _)| *w).collect();
        let hints = match self
            .store
            .read(move |c| dispatch::prefetch_hints(c, &workers))
        {
            Ok(hints) => hints,
            Err(e) => {
                self.failed(true, "prefetch", &e);
                return false;
            }
        };
        let mut told = true;
        for ((_, images), (_, peer)) in hints.into_iter().zip(&peers) {
            // The names of other people's images are not for such a machine to hold when no job needs them.
            if *peer.exposed_sent.lock().unwrap_or_else(|p| p.into_inner()) == Some(true) {
                continue;
            }
            let mut sent = peer.prefetch_sent.lock().unwrap_or_else(|p| p.into_inner());
            if sent.as_ref() == Some(&images) {
                continue;
            }
            if session::prefetch(&peer.sender, &images).is_ok() {
                self.stats.prefetch_hints.fetch_add(1, Ordering::Relaxed);
                *sent = Some(images);
            } else {
                told = false;
            }
        }
        told
    }

    fn swept(&self, what: &'static str, swept: Swept) {
        if let Some(error) = &swept.error {
            self.stats
                .sweep_errors
                .fetch_add(swept.failed as u64 - 1, Ordering::Relaxed);
            self.failed(false, what, error);
        }
    }

    /// An uninstall is a drain plus a revoke once the accepted work has settled; the revocation pass
    /// that follows closes the session and fences whatever is left.
    fn uninstall_pass(&self) {
        match self.store.read(workers::uninstalling) {
            Ok(false) => {}
            Ok(true) => {
                if let Err(e) =
                    self.write_store(|tx| workers::settle_uninstalls(tx, UnixMillis::now()))
                {
                    self.failed(false, "uninstall", &e);
                }
            }
            Err(e) => self.failed(false, "uninstall", &e),
        }
    }

    fn revocation_pass(&self, now: UnixMillis) {
        let stamp = match self.store.read(dispatch::revocations) {
            Ok(stamp) => stamp,
            Err(e) => return self.failed(false, "revocation", &e),
        };
        if *self.revocations.lock().unwrap_or_else(|p| p.into_inner()) == stamp {
            return;
        }
        let connected: Vec<WorkerId> = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .copied()
            .collect();
        match self
            .store
            .read(move |c| dispatch::revoked_among(c, &connected))
        {
            Ok(revoked) => {
                for worker in revoked {
                    if let Some(peer) = self.peer(worker) {
                        peer.sender.close();
                    }
                }
            }
            Err(e) => return self.failed(false, "revocation", &e),
        }
        for _ in 0..16 {
            let logs = Arc::clone(&self.logs);
            match self.write_store(move |tx| dispatch::reconcile_revoked(tx, now, Some(&logs))) {
                Ok(swept) => {
                    let (done, failed) = (swept.done, swept.failed);
                    self.stats
                        .abandoned
                        .fetch_add(done as u64, Ordering::Relaxed);
                    self.swept("revocation", swept);
                    if done == 0 {
                        // An attempt that could not be settled keeps the stamp stale, so the next pass tries it again.
                        if failed == 0 {
                            *self.revocations.lock().unwrap_or_else(|p| p.into_inner()) = stamp;
                        }
                        return;
                    }
                }
                Err(e) => return self.failed(false, "revocation", &e),
            }
        }
    }

    fn placement_order(&self) -> PlacementOrder {
        self.store.settings().placement_order
    }

    /// The order the next placement round would use, from the same inputs and the same sort key as
    /// the pass, with the reason each free worker is ahead of the next. Read-only.
    fn placement_ranking(&self) -> Vec<Ranked> {
        let fleet: Vec<(WorkerId, Arc<Peer>)> = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(w, p)| (*w, Arc::clone(p)))
            .collect();
        let (held, approved) = match (
            self.store.read(dispatch::held_by_worker),
            self.store.read(dispatch::approved_by_worker),
        ) {
            (Ok(held), Ok(approved)) => (held, approved),
            _ => return Vec::new(),
        };
        let hosts: HashMap<WorkerId, [u8; 16]> = fleet
            .iter()
            .map(|(w, p)| (*w, host_key(*w, p.host())))
            .collect();
        let (host_held, host_busy) = host_commitments(&fleet, &hosts, &held);
        let entries: Vec<(WorkerId, i32, Standing)> = fleet
            .iter()
            .filter(|(_, p)| p.ranked())
            .map(|(w, p)| {
                let size = effective_size(p, approved.get(w));
                let host = hosts[w];
                (
                    *w,
                    approved.get(w).map_or(0, |a| a.priority),
                    Standing {
                        cpu_millis: size.cpu_millis,
                        memory_bytes: size.memory_bytes,
                        committed_millis: host_held
                            .get(&host)
                            .copied()
                            .unwrap_or(0)
                            .max(host_busy.get(&host).copied().unwrap_or(0)),
                        cache_bytes: p.cache_bytes.load(Ordering::Relaxed),
                    },
                )
            })
            .collect();
        ranking(self.placement_order(), &entries)
    }

    fn placement_pass(&self) {
        // A job whose output cannot be stored would only use capacity to find that out.
        if !self.objects.admission().is_none_or(|a| a.is_open()) {
            return;
        }
        let fleet: Vec<(WorkerId, Arc<Peer>)> = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(w, p)| (*w, Arc::clone(p)))
            .collect();
        // The candidates are the whole fleet that has stated what placement ranks, never the workers
        // an instant's sender check happened to pass: a snapshot that drops the session which is mid
        // frame offers its job to the next-ranked host instead, and, because a lease is not moved
        // once it is taken, the worker it dropped gets nothing for the rest of the round and the
        // burst it should have shared stays on one machine. A sender that is busy for the moment is
        // waited on by [`session::offer`], which bounds the wait.
        let mut peers: Vec<(WorkerId, Arc<Peer>)> = fleet
            .iter()
            .filter(|(_, p)| p.ranked())
            .map(|(w, p)| (*w, Arc::clone(p)))
            .collect();
        if peers.is_empty() {
            return;
        }
        match self.store.read(dispatch::any_ready) {
            Ok(true) => {}
            Ok(false) => return,
            Err(e) => return self.failed(true, "ready", &e),
        }
        let mut held = match self.store.read(dispatch::held_by_worker) {
            Ok(held) => held,
            Err(e) => return self.failed(true, "held", &e),
        };
        // The effective size and the approved priority come from the store on every pass, so a
        // ceiling lowered or a priority changed after a worker connected is used at once.
        let approved = match self.store.read(dispatch::approved_by_worker) {
            Ok(approved) => approved,
            Err(e) => return self.failed(true, "approved", &e),
        };
        peers.sort_unstable_by_key(|(worker, p)| {
            let size = effective_size(p, approved.get(worker));
            (size.cpu_millis, size.memory_bytes, *worker)
        });
        let sizes: Vec<dispatch::Capacity> = peers
            .iter()
            .map(|(w, p)| effective_size(p, approved.get(w)))
            .collect();
        let priorities: Vec<i32> = peers
            .iter()
            .map(|(w, _)| approved.get(w).map_or(0, |a| a.priority))
            .collect();
        let order = self.placement_order();
        let reach = Reach::of(
            peers
                .iter()
                .zip(&sizes)
                .map(|((_, p), size)| (p.pool, *size)),
        );
        let hosts: HashMap<WorkerId, [u8; 16]> = fleet
            .iter()
            .map(|(w, p)| (*w, host_key(*w, p.host())))
            .collect();
        let host_of: Vec<[u8; 16]> = peers.iter().map(|(w, _)| hosts[w]).collect();
        let mut active: Vec<usize> = (0..peers.len()).collect();
        for _ in 0..dispatch::MAX_HELD_ATTEMPTS {
            if active.is_empty() {
                return;
            }
            let (host_held, host_busy) = host_commitments(&fleet, &hosts, &held);
            active.sort_by_cached_key(|&i| {
                let (worker, peer) = &peers[i];
                let host = host_of[i];
                (
                    order_key(
                        order,
                        priorities[i],
                        Standing {
                            cpu_millis: sizes[i].cpu_millis,
                            memory_bytes: sizes[i].memory_bytes,
                            committed_millis: host_held
                                .get(&host)
                                .copied()
                                .unwrap_or(0)
                                .max(host_busy.get(&host).copied().unwrap_or(0)),
                            cache_bytes: peer.cache_bytes.load(Ordering::Relaxed),
                        },
                    ),
                    *worker,
                )
            });
            // One identity per machine per round: the next placement on a host is ranked again
            // against what this round just committed, so several identities on one host cannot
            // each take a job from the same stale view and oversubscribe it.
            let mut taken: HashSet<[u8; 16]> = HashSet::new();
            let round: Vec<(usize, WorkerId, PoolId, Option<dispatch::Capacity>)> = active
                .iter()
                .copied()
                .filter(|&i| taken.insert(host_of[i]))
                .map(|i| {
                    (
                        i,
                        peers[i].0,
                        peers[i].1.pool,
                        reach.elsewhere(i, peers[i].1.pool),
                    )
                })
                .collect();
            let now = UnixMillis::steady();
            let placed: Vec<(usize, Option<dispatch::Offer>)> = {
                let batch = round.clone();
                match self.write_store(move |tx| {
                    let mut placed = Vec::with_capacity(batch.len());
                    for (i, worker, pool, elsewhere) in batch {
                        let offer = dispatch::place_in_fleet(
                            tx,
                            worker,
                            pool,
                            elsewhere,
                            dispatch::DEFAULT_LEASE_MS,
                            now,
                        )?;
                        placed.push((i, offer));
                    }
                    Ok(placed)
                }) {
                    Ok(placed) => placed,
                    Err(e) => {
                        self.failed(true, "round", &e);
                        round
                            .into_iter()
                            .map(|(i, worker, pool, elsewhere)| {
                                let offer = self
                                    .write_store(move |tx| {
                                        dispatch::place_in_fleet(
                                            tx,
                                            worker,
                                            pool,
                                            elsewhere,
                                            dispatch::DEFAULT_LEASE_MS,
                                            now,
                                        )
                                    })
                                    .unwrap_or_else(|e| {
                                        self.failed(true, "place", &e);
                                        None
                                    });
                                (i, offer)
                            })
                            .collect()
                    }
                }
            };
            let mut done: Vec<usize> = Vec::new();
            for (i, offer) in placed {
                let Some(placed) = offer else {
                    done.push(i);
                    continue;
                };
                let (worker, peer) = &peers[i];
                let offer = Offer {
                    attempt: placed.attempt,
                    tenant: placed.tenant,
                    run: placed.run,
                    job: placed.job,
                    fence: placed.fence,
                    lease_until: placed.lease_until,
                    cpu_millis: placed.cpu_millis as u64,
                    memory_bytes: placed.memory_bytes as u64,
                    image_digest: placed.image.digest,
                    image_platform: placed.image.platform,
                    job_index: placed.job_index,
                };
                if let Err(sent) = session::offer(&peer.sender, &offer) {
                    let busy = session::is_busy(&sent);
                    let attempt = offer.attempt;
                    match self
                        .write_store(move |tx| dispatch::lapse(tx, attempt, UnixMillis::steady()))
                    {
                        Ok(()) => {}
                        Err(e) if Self::benign(&e) => {}
                        Err(e) => self.failed(false, "lapse", &e),
                    }
                    if !busy {
                        peer.sender.close();
                    }
                    done.push(i);
                    continue;
                }
                self.stats.offers.fetch_add(1, Ordering::Relaxed);
                *held.entry(*worker).or_insert(0) += placed.cpu_millis;
            }
            active.retain(|i| !done.contains(i));
        }
    }

    fn source_apps(&self) -> Apps {
        self.source_apps.get().cloned().unwrap_or_default()
    }

    /// Runs one maintenance pass; `false` when a backup holds the maintenance lock and nothing ran.
    fn storage_pass(&self, now: UnixMillis) -> bool {
        // A backup holds this while it snapshots and copies unpinned manifests/logs; the objects it names stay pinned after that hold ends.
        let Some(_maintenance) = self.objects.try_maintenance() else {
            return false;
        };
        let skipped = skipped::total();
        // A full batch means more is due: go on while the backlog lasts, a round at a time so the writer is free between them,
        // and leave what is left to the next pass.
        let mut removed = Removed::default();
        for _ in 0..STORAGE_ROUNDS {
            let objects = Arc::clone(&self.objects);
            let Ok((doomed, more, done)) = self.write(move |tx| {
                let batch = STORAGE_BATCH as u32;
                let uploads = objects.sweep_uploads(tx, now)?;
                let leases = objects.sweep_leases(tx, now)?;
                let (mut doomed, artifacts) =
                    artifacts::sweep_expired_counted(tx, &objects, now, STORAGE_BATCH)?;
                let reclaimed = objects.reclaim(tx, now, STORAGE_BATCH)?;
                let more = uploads >= batch
                    || leases >= batch
                    || artifacts as i64 >= STORAGE_BATCH
                    || i64::from(reclaimed.objects) >= STORAGE_BATCH;
                doomed.extend(reclaimed.doomed);
                Ok((
                    doomed,
                    more,
                    Removed {
                        artifacts: artifacts as u64,
                        objects: u64::from(reclaimed.objects),
                        bytes: reclaimed.bytes,
                        logs: 0,
                    },
                ))
            }) else {
                break;
            };
            removed += done;
            if !doomed.is_empty() {
                let _ = self.objects.unlink_all(self.store.writer(), doomed);
            }
            if !more {
                break;
            }
        }
        let objects = Arc::clone(&self.objects);
        if let Ok((doomed, _)) = self
            .store
            .read(move |c| objects.orphans(c, STORAGE_BATCH as u32, ORPHAN_SCAN_BUDGET))
            && !doomed.is_empty()
        {
            let _ = self.objects.unlink_all(self.store.writer(), doomed);
        }
        self.logs.close_idle(sentinel_store::logs::WRITER_IDLE);
        removed.logs = self.log_retention(now);
        self.class_snapshots(now);
        if removed.any() {
            self.stats
                .artifacts_expired
                .fetch_add(removed.artifacts, Ordering::Relaxed);
            self.stats
                .logs_expired
                .fetch_add(removed.logs, Ordering::Relaxed);
            self.stats
                .objects_reclaimed
                .fetch_add(removed.objects, Ordering::Relaxed);
            self.stats
                .bytes_reclaimed
                .fetch_add(removed.bytes, Ordering::Relaxed);
            tracing::info!(
                event = "storage_removed",
                artifacts = removed.artifacts,
                logs = removed.logs,
                objects = removed.objects,
                bytes = removed.bytes,
                "the storage pass removed what a retention had passed"
            );
        }
        let passed_over = skipped::total() - skipped;
        if passed_over > 0
            && let Some(row) = skipped::last()
        {
            tracing::warn!(
                event = "maintenance_rows_skipped",
                rows = passed_over,
                table = row.table,
                key = %row.key,
                "rows a maintenance batch could not read were passed over; the database or the named manifest needs inspection"
            );
        }
        true
    }

    /// Writes each tenant's snapshot for the current UTC day, a batch per writer transaction and up to
    /// `STORAGE_ROUNDS` batches a pass; a day larger than that resumes after its last key on the next pass, and a day
    /// already complete costs nothing until the date changes. A snapshot already there is kept, so a restart repeats no work
    /// that matters.
    fn class_snapshots(&self, now: UnixMillis) {
        let day = classes::day_of(now);
        if self.snapshot_done.load(Ordering::Relaxed) >= day {
            return;
        }
        let mut after = self
            .snapshot_resume
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .filter(|(resumed, _)| *resumed == day)
            .map(|(_, key)| key);
        for _ in 0..STORAGE_ROUNDS {
            let cursor = after;
            let Ok((seen, last)) = self
                .write(move |tx| classes::snapshot_day(tx, day, now, cursor, STORAGE_BATCH as u32))
            else {
                return;
            };
            if i64::from(seen) < STORAGE_BATCH {
                self.snapshot_done.store(day, Ordering::Relaxed);
                *self
                    .snapshot_resume
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = None;
                return;
            }
            after = last;
        }
        *self
            .snapshot_resume
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = after.map(|key| (day, key));
    }

    /// Expires the logs whose deadline passed and purges abandoned uploads; answers how many logs it expired.
    fn log_retention(&self, now: UnixMillis) -> u64 {
        let deployment = self.objects.deployment();
        if let Some(admission) = self.objects.admission() {
            admission.set_metadata_bytes(self.store.metadata_bytes());
        }
        // A row passed over for a damaged id still filled a batch slot, so it counts toward "full".
        let batch_full = |rows: usize, skipped: u64| {
            rows as i64 + (skipped::total() - skipped) as i64 >= STORAGE_BATCH
        };
        for _ in 0..LOG_STAMP_ROUNDS {
            let skipped = skipped::total();
            let Ok(rows) = self
                .store
                .read(|c| retention::unstamped(c, STORAGE_BATCH as u32))
            else {
                break;
            };
            let full = batch_full(rows.len(), skipped);
            if rows.is_empty() {
                break;
            }
            let sized: Vec<_> = rows
                .into_iter()
                .map(|r| {
                    let bytes = self.logs.stored_bytes(r.run, r.job, r.attempt);
                    (r, bytes)
                })
                .collect();
            if self
                .write(move |tx| retention::stamp(tx, &deployment, &sized))
                .is_err()
                || !full
            {
                break;
            }
        }
        let mut expired = 0;
        for _ in 0..LOG_EXPIRE_ROUNDS {
            let skipped = skipped::total();
            let Ok(due) = self
                .store
                .read(|c| retention::expiring(c, now, STORAGE_BATCH as u32))
            else {
                break;
            };
            let full = batch_full(due.len(), skipped);
            if due.is_empty() {
                break;
            }
            let Ok(done) = self.write(move |tx| retention::expire(tx, &due, now)) else {
                break;
            };
            expired += done.len() as u64;
            for log in done {
                let _ = self.logs.remove(log.run, log.job, log.attempt);
            }
            if !full {
                break;
            }
        }
        let store = &self.store;
        let _ = self.logs.sweep_dirs(STORAGE_BATCH as u32, |attempt| {
            store
                .read(|c| retention::log_gone(c, attempt))
                .unwrap_or(false)
        });
        for _ in 0..LOG_EXPIRE_ROUNDS {
            match self
                .write(move |tx| retention::purge_aborted_uploads(tx, now, STORAGE_BATCH as u32))
            {
                Ok(purged) if i64::from(purged) >= STORAGE_BATCH => {}
                _ => break,
            }
        }
        expired
    }

    fn maintenance_loop(&self) {
        let (upkeep, changed) = &self.maintenance;
        let mut last = 0;
        let mut now = upkeep.lock().unwrap_or_else(|p| p.into_inner());
        while !now.stopped && !self.stop.load(Ordering::Acquire) {
            let rest = if let Some(policy) = now.policy {
                let interval = policy.interval_ms.max(MAINTENANCE_RETRY_MS);
                let at = UnixMillis::now().0;
                let left = last + interval - at;
                if left <= 0 {
                    drop(now);
                    // A pass a backup kept out did not happen: it is tried again soon instead of a whole interval later.
                    last = if self.storage_pass(UnixMillis(at)) {
                        at
                    } else {
                        at - interval + MAINTENANCE_RETRY_MS
                    };
                    now = upkeep.lock().unwrap_or_else(|p| p.into_inner());
                    continue;
                }
                Duration::from_millis(left.unsigned_abs()).min(MAINTENANCE_REST)
            } else {
                MAINTENANCE_REST
            };
            now = changed
                .wait_timeout(now, rest)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
    }

    fn dispatch_loop(&self) {
        let bell = Arc::clone(&self.bell);
        let wake: Arc<Wake> = Arc::new(move || bell.changed());
        self.store.changes().watch(&wake);
        let mut rest = RECONCILE_INTERVAL;
        loop {
            self.bell.wait(Instant::now(), rest);
            if self.stop.load(Ordering::Acquire) {
                return;
            }
            // Before the pass, so that a commit it does not see ends the rest.
            self.store.changes().arm();
            let faults = self.faults();
            let told = self.dispatch_pass();
            self.stats.passes.fetch_add(1, Ordering::Relaxed);
            rest = if told && self.faults() == faults {
                self.time_to_next_pass()
            } else {
                RECONCILE_INTERVAL
            };
        }
    }

    fn faults(&self) -> u64 {
        let stats = &self.stats;
        stats.sweep_errors.load(Ordering::Relaxed) + stats.placement_errors.load(Ordering::Relaxed)
    }

    /// How long the dispatcher may rest while nothing changes.
    fn time_to_next_pass(&self) -> Duration {
        if !self.deferred_attempts().is_empty() {
            return RECONCILE_INTERVAL;
        }
        let next = self.store.read(|c| {
            Ok(if dispatch::any_in_motion(c)? {
                None
            } else {
                Some(approvals::next_due(c)?)
            })
        });
        match next {
            Ok(Some(None)) => DISPATCH_REST,
            Ok(Some(Some(due))) if due > UnixMillis::steady() => {
                let left = due.0.saturating_sub(UnixMillis::steady().0).max(1);
                Duration::from_millis(left.unsigned_abs()).min(DISPATCH_REST)
            }
            _ => RECONCILE_INTERVAL,
        }
    }
}

pub const REMOTE_SWEEP_INTERVAL: Duration = Duration::from_secs(10 * 60);

pub const OFFER_WINDOW_MS: i64 = 10 * 60 * 1000;

impl Inner {
    fn cache_authorize(
        &self,
        worker: WorkerId,
        attempt: [u8; 16],
        (tenant, repo, trust): ([u8; 16], [u8; 16], u8),
        released_since: Option<UnixMillis>,
    ) -> Option<std::path::PathBuf> {
        let root = self
            .remote_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let authorized = root.is_some()
            && AttemptId::from_bytes(attempt).is_ok_and(|attempt| {
                self.store
                    .read(|c| dispatch::cache_scope(c, worker, attempt, released_since))
                    .is_ok_and(|(job_tenant, job_repo, job_trust)| {
                        *job_tenant.as_bytes() == tenant
                            && *job_repo.as_bytes() == repo
                            && sentinel_protocol::cache::Trust::from_u8(trust)
                                .is_some_and(|t| job_trust.admits(t))
                    })
            });
        if !authorized {
            self.stats.cache_denied.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        root
    }

    fn peer(&self, worker: WorkerId) -> Option<Arc<Peer>> {
        self.fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&worker)
            .cloned()
    }

    fn holds(&self, worker: WorkerId, attempt: AttemptId) -> bool {
        self.store
            .read(|c| dispatch::is_held(c, worker, attempt))
            .unwrap_or(false)
    }

    fn log_scope(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
    ) -> std::result::Result<Option<(RunId, JobId)>, ()> {
        let Some(peer) = self.peer(worker) else {
            return Ok(None);
        };
        if let Some(scope) = peer
            .logging
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&attempt)
        {
            return Ok(Some(*scope));
        }
        let scope = match self.store.read(|c| {
            let tx = c.unchecked_transaction()?;
            dispatch::attempt_log_scope(&tx, worker, attempt)
        }) {
            Ok(scope) => scope,
            Err(sentinel_store::Error::NotFound) => return Ok(None),
            Err(_) => return Err(()),
        };
        peer.logging
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(attempt, scope);
        Ok(Some(scope))
    }

    fn log_has_end(&self, worker: WorkerId, attempt: AttemptId) -> bool {
        match self.log_scope(worker, attempt) {
            Ok(Some((run, job))) => self.logs.has_end(run, job, attempt),
            _ => false,
        }
    }

    fn released(&self, worker: WorkerId, attempt: AttemptId) {
        self.logs.forget(attempt);
        self.cancel_publication(attempt);
        if let Some(peer) = self.peer(worker) {
            peer.logging
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&attempt);
        }
    }

    /// Only a transient failure is kept: the worker sent its verdict once, so dropping it would lose the outcome.
    fn receive(&self, worker: WorkerId, attempt: AttemptId, fence: Fence, what: Deferred) {
        let message = DeferredMessage {
            id: self.next_deferred.fetch_add(1, Ordering::Relaxed),
            worker,
            attempt,
            fence,
            what,
            since: Instant::now(),
        };
        match receive_with(&self.deferred, &message, |m| self.apply(m)) {
            Received::Applied | Received::Copy => {}
            Received::Queued { kept } => self.counted(kept),
            Received::Transient { error, kept } => {
                self.failed(false, "worker_message", &error);
                self.counted(kept);
            }
            Received::Stale => self.stale(&message, false),
        }
    }

    fn apply(&self, m: &DeferredMessage) -> sentinel_store::Result<()> {
        let (worker, attempt, fence) = (m.worker, m.attempt, m.fence);
        match &m.what {
            Deferred::Ack => {
                self.write_store(move |tx| {
                    dispatch::acknowledge(tx, worker, attempt, fence, UnixMillis::steady())
                })?;
                self.stats.acknowledged.fetch_add(1, Ordering::Relaxed);
            }
            Deferred::Report { event, summary } => {
                let event = *event;
                let summary = summary.clone();
                // The marker on disk decides, not the worker. Read here, so the writer touches no file.
                let ended = matches!(
                    event,
                    Event::Passed | Event::AllowedFailure | Event::Failed(_)
                ) && self.log_has_end(worker, attempt);
                let state = self.write_store(move |tx| {
                    let state = dispatch::report(
                        tx,
                        worker,
                        attempt,
                        fence,
                        event,
                        summary.as_deref().map(Vec::as_slice),
                        UnixMillis::steady(),
                        None,
                    )?;
                    if ended {
                        dispatch::log_ended(tx, attempt)?;
                    }
                    Ok(state)
                })?;
                self.stats.reports.fetch_add(1, Ordering::Relaxed);
                // A job that runs again is back in the queue.
                if state.is_terminal() || state == sentinel_core::JobState::Queued {
                    self.released(worker, attempt);
                    self.wake();
                }
            }
            Deferred::Verdict { event, summary } => {
                let (event, summary) = (*event, summary.clone());
                let ended = self.log_has_end(worker, attempt);
                self.write_store(move |tx| {
                    let now = UnixMillis::steady();
                    let summary = summary.as_deref().map(Vec::as_slice);
                    dispatch::verdict(tx, worker, attempt, fence, event, summary, now)?;
                    if ended {
                        dispatch::log_ended(tx, attempt)?;
                    }
                    Ok(())
                })?;
                self.stats.reports.fetch_add(1, Ordering::Relaxed);
                self.released(worker, attempt);
                // For the jobs that waited for this one; the capacity comes with `Settled`.
                self.wake();
            }
            Deferred::Settled { settlement } => {
                let settlement = settlement.clone();
                let freed = self.write_store(move |tx| {
                    let settlement = settlement.as_deref().map(Vec::as_slice);
                    let now = UnixMillis::steady();
                    dispatch::settled(tx, worker, attempt, fence, settlement, now)
                })?;
                if freed {
                    self.wake();
                }
            }
        }
        Ok(())
    }

    fn stale(&self, m: &DeferredMessage, retried: bool) {
        if matches!(m.what, Deferred::Report { .. } | Deferred::Verdict { .. }) {
            self.stats.stale_reports.fetch_add(1, Ordering::Relaxed);
            if retried {
                self.released(m.worker, m.attempt);
                self.wake();
            }
        }
    }

    fn counted(&self, kept: bool) {
        let counter = if kept {
            self.bell.changed();
            &self.stats.deferred_worker_messages
        } else {
            &self.stats.deferred_dropped
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn retry_deferred(&self) {
        retry_with(
            &self.deferred,
            DEFERRED_MAX_AGE,
            |m| self.apply(m),
            |message, retried| match retried {
                Retried::Applied => {}
                Retried::Aged => {
                    self.stats.deferred_dropped.fetch_add(1, Ordering::Relaxed);
                }
                Retried::Stale => self.stale(message, true),
                Retried::Transient(e) => self.failed(false, "worker_message", e),
            },
        );
    }

    fn deferred_attempts(&self) -> HashSet<AttemptId> {
        self.deferred
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .attempts()
    }

    fn record_artifact(
        &self,
        f: &InFlight,
        attempt: AttemptId,
        state: artifacts::State,
        manifest_version: Option<u64>,
    ) {
        let (tenant, run, job) = (f.tenant, f.run, f.job);
        let name = f.name.clone();
        let class = f.class.clone();
        // Only a captured artifact keeps what it staged; a failed one discards it, so it holds
        // no bytes against the repository's quota.
        let captured = state == artifacts::State::Captured;
        let entries = if captured { f.done.len() as u64 } else { 0 };
        let bytes = if captured {
            f.done.iter().map(|p| p.len).sum::<u64>()
        } else {
            0
        };
        let retain_until = UnixMillis(
            UnixMillis::now()
                .0
                .saturating_add(f.retain_secs.saturating_mul(1000) as i64),
        );
        let _ = self.write(move |tx| {
            artifacts::record_class(
                tx,
                tenant,
                run,
                job,
                attempt,
                &name,
                class.as_deref(),
                state,
                manifest_version,
                entries,
                bytes,
                retain_until,
                UnixMillis::now(),
            )
        });
    }

    fn settle(&self, attempt: AttemptId, f: &mut InFlight) {
        if f.settled {
            return;
        }
        f.settled = true;
        self.publications
            .close(attempt, f.grant, f.run, f.accounted);
    }

    /// An attempt that ends or lapses takes its in-flight publication with it. A worker that dies mid-upload never
    /// sends the `ArtifactEnd` that would have settled it, so the staging file, its space charge and the run budget
    /// it held have to go with the attempt: they are nobody's artifact once it is over.
    fn cancel_publication(&self, attempt: AttemptId) {
        if let Some(publication) = self.publications.current(attempt) {
            self.cancel(attempt, &publication);
        }
    }

    fn cancel(&self, attempt: AttemptId, publication: &Publication) {
        let mut guard = publication.lock().unwrap_or_else(|p| p.into_inner());
        let f = &mut *guard;
        if f.settled {
            return;
        }
        self.settle(attempt, f);
        self.discard(attempt, f);
    }

    fn artifact_fail(
        &self,
        f: &mut InFlight,
        attempt: AttemptId,
        code: ArtifactCode,
    ) -> ArtifactCode {
        if f.settled {
            return ArtifactCode::Stale;
        }
        self.settle(attempt, f);
        if code != ArtifactCode::Stale {
            self.record_artifact(f, attempt, artifacts::State::Failed, None);
        }
        self.discard(attempt, f);
        code
    }

    /// The tenant's caches give way before its artifacts do. Every bundle of the tenant's repositories leaves the
    /// controller's store, least recently served first — the order the store's own byte-budget pass evicts in, so
    /// one policy governs both — and an entry a transfer is uploading survives it. Returns the bytes freed.
    fn evict_remote_cache(&self, tenant: TenantId) -> u64 {
        let root = self
            .remote_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let Some(root) = root else {
            return 0;
        };
        let Ok(repos) = self.store.read(|c| retention::repo_ids(c, tenant)) else {
            return 0;
        };
        if repos.is_empty() {
            return 0;
        }
        // The tenant's cache gives way entirely: nothing of it is kept while its artifacts are refused.
        let evicted = sentinel_cache::remote::evict_repos(
            &root,
            &repos,
            0,
            sentinel_cache::gc::DEFAULT_PASS_WORK,
        );
        if evicted.entries > 0 || evicted.errors > 0 {
            self.stats
                .remote_cache_freed
                .fetch_add(evicted.bytes, Ordering::Relaxed);
            tracing::info!(
                event = "tenant_cache_evicted",
                entries = evicted.entries,
                bytes = evicted.bytes,
                errors = evicted.errors,
                "a tenant at its hard storage threshold gave up its remote-cache bundles"
            );
        }
        evicted.bytes
    }

    /// The offered entries whose bytes the tenant already holds, each leased to this publication: the worker sends no
    /// body for them, so nothing may reclaim them before the manifest that references them is written.
    fn lease_held(&self, f: &InFlight, attempt: AttemptId) -> sentinel_store::Result<Vec<u32>> {
        let tenant = f.tenant;
        let found = self.store.read(|c| {
            let mut found = Vec::new();
            for (index, planned) in f.done.iter().enumerate() {
                if Objects::holds(c, tenant, planned.digest, planned.len)? {
                    found.push((index as u32, planned.digest, planned.len));
                }
            }
            Ok(found)
        })?;
        if found.is_empty() {
            return Ok(Vec::new());
        }
        let objects = Arc::clone(&self.objects);
        let holder = lease_holder(attempt, f.grant);
        self.write_store(move |tx| {
            let now = UnixMillis::now();
            let mut leased = Vec::with_capacity(found.len());
            for (index, digest, len) in found {
                if Objects::holds(tx, tenant, digest, len)? {
                    objects.lease(tx, tenant, digest, &holder, HELD_LEASE_MS, now)?;
                    leased.push(index);
                }
            }
            Ok(leased)
        })
    }

    /// Gives back what a settled publication holds in the store: its stages, and the leases on what the tenant
    /// already had.
    fn discard(&self, attempt: AttemptId, f: &mut InFlight) {
        f.file = None;
        let done = std::mem::take(&mut f.done);
        if done.iter().all(|p| matches!(p.body, Captured::Pending)) {
            return;
        }
        let objects = Arc::clone(&self.objects);
        let (tenant, holder) = (f.tenant, lease_holder(attempt, f.grant));
        let _ = self.write(move |tx| {
            for planned in done {
                match planned.body {
                    Captured::Sent(staged) => {
                        objects.discard(tx, staged)?;
                    }
                    Captured::Held => {
                        objects.release_lease(tx, tenant, planned.digest, &holder)?;
                    }
                    Captured::Pending => {}
                }
            }
            Ok(())
        });
    }
}

/// The answer to a worker that asks again about an artifact that is recorded: the session that should have told it ended
/// first. A row never changes.
fn already(state: artifacts::State) -> ArtifactCode {
    match state {
        artifacts::State::Captured => ArtifactCode::Stored,
        artifacts::State::Absent => ArtifactCode::Absent,
        artifacts::State::Failed => ArtifactCode::CaptureFailed,
    }
}

/// How long a held object outlives a controller that died with the publication; a live one releases it sooner.
const HELD_LEASE_MS: i64 = 24 * 3_600_000;

fn lease_holder(attempt: AttemptId, grant: u64) -> String {
    format!("artifact:{attempt}:{grant}")
}

fn spec_backoff(try_no: u32, attempt: AttemptId) -> Duration {
    let base = 100u64 << try_no.min(4);
    let quarter = base / 4;
    let noise = u64::from(attempt.as_bytes()[15] ^ attempt.as_bytes()[7]);
    Duration::from_millis(base - quarter + noise % (2 * quarter + 1))
}

impl Inner {
    fn resolve_specs(&self) {
        let mut done = None;
        while let Some((key, request)) = self.specs.next(done.take()) {
            self.serve_spec(&request);
            done = Some(key);
        }
    }

    fn no_spec(request: &SpecRequest) {
        let _ = request.sender.send(&session::ServerMessage::NoSpec {
            attempt: *request.attempt.as_bytes(),
        });
    }

    fn spec_gate(&self, request: &SpecRequest) -> Option<dispatch::SpecGate> {
        let (worker, attempt) = (request.worker, request.attempt);
        let started = Instant::now();
        let mut pause = Duration::from_millis(2);
        let mut faults = 0;
        loop {
            match self.store.read(|c| dispatch::spec_gate(c, worker, attempt)) {
                Ok(dispatch::SpecGate::Unacknowledged) => {
                    if started.elapsed() >= SPEC_ACK_WAIT {
                        return None;
                    }
                    thread::sleep(pause);
                    pause = (pause * 2).min(Duration::from_millis(100));
                }
                Ok(gate) => return Some(gate),
                Err(_) => {
                    faults += 1;
                    if faults >= SPEC_TRIES {
                        return None;
                    }
                    thread::sleep(spec_backoff(faults, attempt));
                }
            }
        }
    }

    fn settle_canceled(&self, request: &SpecRequest, fence: Fence) {
        let (worker, attempt) = (request.worker, request.attempt);
        if self
            .write(move |tx| dispatch::decline(tx, worker, attempt, fence, UnixMillis::steady()))
            .is_ok()
        {
            self.stats.handed_back.fetch_add(1, Ordering::Relaxed);
            self.wake();
            Self::no_spec(request);
        }
    }

    fn refuse_secrets(&self, request: &SpecRequest, seen: Option<String>) {
        let (worker, attempt) = (request.worker, request.attempt);
        let settled = self.write(move |tx| {
            let now = UnixMillis::steady();
            let Some(refusal) =
                sentinel_store::secrets::refuse_delivery(tx, worker, attempt, seen)?
            else {
                return Ok(None);
            };
            let summary = sentinel_protocol::summary::AttemptSummary {
                detail: refusal.detail,
                ..Default::default()
            };
            let bytes = summary
                .encode()
                .map_err(|_| sentinel_store::Error::InvalidInput("attempt summary"))?;
            dispatch::refuse(
                tx,
                worker,
                attempt,
                refusal.fence,
                refusal.class,
                &bytes,
                now,
            )
            .map(Some)
        });
        if let Ok(Some(state)) = settled {
            self.stats.reports.fetch_add(1, Ordering::Relaxed);
            if state.is_terminal() {
                self.released(worker, attempt);
                self.wake();
            }
        }
    }

    fn serve_spec(&self, request: &SpecRequest) {
        let (worker, attempt) = (request.worker, request.attempt);
        match self.spec_gate(request) {
            None => return,
            Some(dispatch::SpecGate::NotHeld) => return Self::no_spec(request),
            Some(dispatch::SpecGate::Canceled(fence)) => {
                return self.settle_canceled(request, fence);
            }
            Some(dispatch::SpecGate::Ready | dispatch::SpecGate::Unacknowledged) => {}
        }
        let key = self
            .source_key
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let apps = self.source_apps();
        let settings = self.store.settings();
        for try_no in 0..SPEC_TRIES {
            match resolve_spec(
                &self.store,
                key.clone(),
                &apps,
                &settings.source_destinations,
                worker,
                attempt,
            ) {
                Ok(spec) => {
                    // What cannot be put on the wire never will be: the worker is told so at once, or it would ask
                    // again until it hands the attempt back, and the job would be placed over and over.
                    if let Err(Error::Protocol(what)) =
                        send_resolved(&request.sender, attempt, spec)
                    {
                        tracing::warn!(
                            event = "spec_not_sent",
                            attempt = %attempt,
                            reason = what,
                            "the job's specification does not fit the worker link"
                        );
                        Self::no_spec(request);
                    }
                    return;
                }
                Err(fault @ (SpecFault::Refused | SpecFault::Denied(_))) => {
                    let seen = match fault {
                        SpecFault::Denied(seen) => Some(seen),
                        _ => None,
                    };
                    match self.spec_gate(request) {
                        Some(dispatch::SpecGate::Canceled(fence)) => {
                            self.settle_canceled(request, fence);
                        }
                        None => {}
                        Some(_) => {
                            self.refuse_secrets(request, seen);
                            Self::no_spec(request);
                        }
                    }
                    return;
                }
                Err(SpecFault::Transient) => {
                    if try_no + 1 < SPEC_TRIES {
                        thread::sleep(spec_backoff(try_no, attempt));
                    }
                }
            }
        }
    }
}

/// Worker certificates are judged against the store itself: a redemption or a revocation counts from the moment
/// its transaction commits, for one indexed read per handshake of a peer that knocked.
struct Enrolled(Arc<Store>);

impl Roster for Enrolled {
    fn membership(&self, fingerprint: &Digest) -> Option<Membership> {
        let revoked = self
            .0
            .read(|c| workers::certificate_revoked(c, fingerprint))
            .ok()?;
        Some(match revoked {
            Some(false) => Membership::Enrolled,
            Some(true) => Membership::Revoked,
            None => Membership::Unknown,
        })
    }
}

impl Admission for Inner {
    fn admit(
        &self,
        fingerprint: &Digest,
        worker: WorkerId,
        hello: &Hello,
        capacity: Capacity,
    ) -> std::result::Result<Admitted, Rejection> {
        let negotiated = sentinel_protocol::negotiate::negotiate(hello).map_err(Rejection::from)?;
        // The size itself is recorded with the profile.
        if i64::try_from(capacity.cpu_millis).is_err()
            || i64::try_from(capacity.memory_bytes).is_err()
        {
            return Err(Rejection::Capacity);
        }
        let known = match self.store.read(|c| workers::authenticate(c, fingerprint)) {
            Ok(known) => known,
            // The handshake found this certificate enrolled: it was revoked since, or its pool is not active.
            Err(sentinel_store::Error::NotFound) => {
                return Err(
                    match Enrolled(Arc::clone(&self.store)).membership(fingerprint) {
                        Some(Membership::Revoked) => Rejection::Revoked,
                        Some(Membership::Unknown) => Rejection::NotEnrolled,
                        Some(Membership::Enrolled) | None => Rejection::Unavailable,
                    },
                );
            }
            Err(_) => return Err(Rejection::Unavailable),
        };
        // A certificate belongs to one worker. A hello that carries it under another worker identifier is a
        // copy of the identity (or a confused host), not a reconnect.
        if known.id != worker || known.negotiated.arch != negotiated.arch {
            return Err(Rejection::Identity);
        }
        let id = known.id;
        let renegotiated = (known.negotiated != negotiated).then_some(negotiated);
        let software = workers::software_label(&hello.software)
            .filter(|s| known.software.as_deref() != Some(s.as_str()));
        if renegotiated.is_some() || software.is_some() {
            self.write(move |tx| {
                if let Some(negotiated) = renegotiated {
                    workers::renegotiate(tx, id, negotiated)?;
                }
                if let Some(software) = &software {
                    workers::record_software(tx, id, software)?;
                }
                Ok(())
            })
            .map_err(|_| Rejection::Unavailable)?;
        }
        Ok(Admitted {
            worker: known.id,
            pool: known.pool,
            negotiated,
        })
    }
}

impl SessionHandler for Inner {
    fn spec_requested(&self, worker: WorkerId, attempt: AttemptId, sender: Sender) {
        let request = SpecRequest {
            worker,
            attempt,
            sender,
        };
        if self.specs.submit((worker, attempt), request) == Submitted::Start {
            let me = self.me.get().and_then(std::sync::Weak::upgrade);
            let spawned = me.is_some_and(|me| {
                thread::Builder::new()
                    .name("sentinel-source".into())
                    .spawn(move || me.resolve_specs())
                    .is_ok()
            });
            if !spawned {
                self.specs.not_started();
            }
        }
    }
    fn ping(&self, worker: WorkerId, held: &[AttemptId]) -> Result<Beat> {
        let now = UnixMillis::steady();
        let wall = UnixMillis::now();
        let peer = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&worker)
            .cloned();
        let record_seen = peer.as_ref().is_some_and(|p| {
            let last = p.seen_recorded_ms.load(Ordering::Relaxed);
            wall.0.saturating_sub(last) >= workers::SEEN_RECORD_INTERVAL_MS
        });
        // A worker names an attempt until it is done with it. One read of its own index entries; a read that fails is
        // left to the next beat.
        let mut unnamed = self
            .store
            .read(|c| dispatch::settling(c, worker))
            .unwrap_or_default();
        unnamed.retain(|attempt| !held.contains(attempt));
        if held.is_empty() && unnamed.is_empty() && !record_seen {
            return Ok(Beat {
                lease_until: UnixMillis(now.0 + dispatch::DEFAULT_LEASE_MS),
                stop: Vec::new(),
                cancel: Vec::new(),
            });
        }
        let held = held.to_vec();
        let wanted = held.clone();
        let ((lease_until, mut stop), freed) = self.write(move |tx| {
            if record_seen {
                workers::seen(tx, worker, wall)?;
            }
            let freed = dispatch::free_unnamed(tx, &unnamed, now)?;
            let beat = dispatch::renew(tx, worker, &held, dispatch::DEFAULT_LEASE_MS, now)?;
            Ok((beat, freed))
        })?;
        if freed > 0 {
            self.wake();
        }
        let deferred = self.deferred_attempts();
        shield_stop(&mut stop, &deferred);
        if record_seen && let Some(peer) = peer {
            peer.seen_recorded_ms.store(wall.0, Ordering::Relaxed);
        }
        let cancel = if wanted.is_empty() {
            Vec::new()
        } else {
            self.store
                .read(|c| dispatch::cancel_requested(c, worker, &wanted))
                .map_err(|_| Error::Internal("store read"))?
        };
        Ok(Beat {
            lease_until,
            stop,
            cancel,
        })
    }

    fn acknowledged(&self, worker: WorkerId, attempt: AttemptId, fence: Fence) {
        self.receive(worker, attempt, fence, Deferred::Ack);
    }

    fn reported(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        fence: Fence,
        event: Event,
        summary: Option<Vec<u8>>,
    ) {
        self.receive(
            worker,
            attempt,
            fence,
            Deferred::Report {
                event,
                summary: summary.map(Arc::new),
            },
        );
    }

    fn verdict(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        fence: Fence,
        event: Event,
        summary: Option<Vec<u8>>,
    ) {
        let summary = summary.map(Arc::new);
        let what = Deferred::Verdict { event, summary };
        self.receive(worker, attempt, fence, what);
    }

    fn settled(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        fence: Fence,
        settlement: Option<Vec<u8>>,
    ) {
        let settlement = settlement.map(Arc::new);
        self.receive(worker, attempt, fence, Deferred::Settled { settlement });
    }

    fn abandoned(&self, worker: WorkerId, attempt: AttemptId, fence: Fence) {
        let ended = self.log_has_end(worker, attempt);
        let settled = self.write(move |tx| {
            let state = dispatch::abandon(tx, worker, attempt, fence, UnixMillis::steady(), None)?;
            if ended {
                dispatch::log_ended(tx, attempt)?;
            }
            Ok(state)
        });
        if settled.is_ok() {
            self.stats.abandoned.fetch_add(1, Ordering::Relaxed);
            self.released(worker, attempt);
            self.wake();
        } else {
            self.stats.stale_reports.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn runner_acked(&self, worker: WorkerId, lease: RunnerLeaseId, accepted: bool) {
        Inner::runner_acked(self, worker, lease, accepted);
    }

    fn runner_ended(&self, worker: WorkerId, lease: RunnerLeaseId) {
        Inner::runner_ended(self, worker, lease);
    }

    fn runner_held(&self, worker: WorkerId, leases: &[RunnerLeaseId]) {
        Inner::runner_held(self, worker, leases);
    }

    fn profiled(&self, worker: WorkerId, profile: &Profile, capacity: Capacity) -> Result<()> {
        let capacity = dispatch::Capacity {
            cpu_millis: i64::try_from(capacity.cpu_millis)
                .map_err(|_| Error::Protocol("capacity"))?,
            memory_bytes: i64::try_from(capacity.memory_bytes)
                .map_err(|_| Error::Protocol("capacity"))?,
            disk_bytes: i64::try_from(profile.disk_bytes)
                .map_err(|_| Error::Protocol("profile disk"))?,
        };
        let mut lasting = profile.clone();
        lasting.availability.load_ns = 0;
        let labels = profile.labels.clone();
        let images = profile.availability.images.clone();
        let host_id = (profile.host_id != [0u8; 16]).then_some(profile.host_id);
        let cache_bytes = (profile.availability.cache_bytes != 0)
            .then(|| i64::try_from(profile.availability.cache_bytes).unwrap_or(i64::MAX));
        let load_ns = (profile.availability.load_ns != 0)
            .then(|| i64::try_from(profile.availability.load_ns).unwrap_or(i64::MAX));
        let peer = self.peer(worker);
        if let Some(peer) = &peer {
            peer.disk_bytes
                .store(capacity.disk_bytes, Ordering::Relaxed);
            peer.load_ns.store(load_ns.unwrap_or(0), Ordering::Relaxed);
            peer.cache_bytes
                .store(cache_bytes.unwrap_or(0), Ordering::Relaxed);
            peer.missing_images
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone_from(&profile.availability.missing_images);
            // The store scopes the stated machine by architecture when it records it; the placement key
            // must be the same value, so it is scoped here too.
            *peer.host.lock().unwrap_or_else(|p| p.into_inner()) =
                host_id.map(|h| dispatch::scope_host(&h, peer.arch.as_str()));
            // A candidate before the store write, never after it: a round that ranks this session then
            // always has the machine and the load it stated, and hard admission reading a profile one
            // write behind delays a placement instead of ranking the machine wrong. Set after the write
            // instead, a round could see the committed profile in the store while a preempted session
            // thread had not yet published it here, and rank the machine as idle one of its own.
            peer.profiled.store(true, Ordering::Release);
            // The load of a busy machine changes with every beat. It only orders the workers, and placement has it now.
            if peer.stated().as_ref() == Some(&lasting) {
                return Ok(());
            }
        }
        self.write(move |tx| {
            dispatch::report_capacity(tx, worker, capacity)?;
            dispatch::report_profile(
                tx,
                worker,
                &dispatch::ReportedProfile {
                    labels: &labels,
                    host_id,
                    avail_images: &images,
                    cache_bytes,
                    load_ns,
                },
            )
        })
        .map_err(|_| Error::Internal("profile write"))?;
        if let Some(peer) = &peer {
            *peer.stated() = Some(lasting);
        }
        self.wake();
        Ok(())
    }

    fn transport(&self, worker: WorkerId, stats: &TransportStats) {
        if let Some(peer) = self.peer(worker) {
            *peer.transport.lock().unwrap_or_else(|p| p.into_inner()) = Some(stats.clone());
        }
    }

    /// The artifact a job this attempt needs published, as its own manifest states it: the same entries, digests
    /// and retention the publication decided, so a handoff makes no second copy of anything.
    fn handoff_need(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        from: &str,
        artifact: &str,
    ) -> std::result::Result<session::HandoffPlan, sentinel_protocol::handoff::Refusal> {
        use sentinel_protocol::handoff::Refusal;
        let (tenant, entries) = self
            .store
            .read(|conn| {
                let source = dispatch::handoff_source(
                    conn,
                    worker,
                    attempt,
                    from,
                    artifact,
                    UnixMillis::now(),
                )?;
                let manifest = self.objects.manifest(
                    conn,
                    source.tenant,
                    sentinel_store::objects::Kind::Artifact,
                    &source.manifest,
                    Some(source.version),
                )?;
                Ok((source.tenant, manifest.entries))
            })
            .map_err(|e| match e {
                sentinel_store::Error::Forbidden => Refusal::Denied,
                sentinel_store::Error::NotFound => Refusal::Absent,
                _ => Refusal::Unavailable,
            })?;
        let mut bytes = 0u64;
        let mut planned = Vec::with_capacity(entries.len());
        for entry in &entries {
            if entry.path.len() > sentinel_protocol::limits::MAX_ARTIFACT_PATH_BYTES {
                return Err(Refusal::Unavailable);
            }
            bytes = bytes.saturating_add(entry.len);
            planned.push(sentinel_protocol::handoff::Entry {
                path: entry.path.clone(),
                len: entry.len,
                digest: *entry.digest.as_bytes(),
                mode: entry.mode,
            });
        }
        if planned.len() > sentinel_protocol::handoff::MAX_ENTRIES
            || bytes > sentinel_protocol::handoff::MAX_BYTES
        {
            return Err(Refusal::Unavailable);
        }
        let objects = Arc::clone(&self.objects);
        Ok(session::HandoffPlan {
            entries: planned,
            bytes,
            open: Box::new(move |entry| {
                objects
                    .open_entry(
                        tenant,
                        sentinel_store::objects::Digest::from_bytes(entry.digest),
                    )
                    .map(|reader| Box::new(reader) as Box<dyn std::io::Read + Send>)
                    .map_err(|_| std::io::Error::other("entry unavailable"))
            }),
        })
    }

    fn cache_need(&self, worker: WorkerId, need: &Need) -> Option<std::path::PathBuf> {
        self.cache_authorize(
            worker,
            need.attempt,
            (need.tenant, need.repo, need.trust),
            None,
        )
    }

    fn cache_offer(&self, worker: WorkerId, upload: &Upload) -> Option<std::path::PathBuf> {
        let since = UnixMillis(UnixMillis::steady().0 - OFFER_WINDOW_MS);
        self.cache_authorize(
            worker,
            upload.attempt,
            (upload.tenant, upload.repo, upload.trust),
            Some(since),
        )
    }

    fn cache_budget(&self) -> u64 {
        self.remote_budget.load(Ordering::Relaxed)
    }

    fn log(&self, worker: WorkerId, attempt: AttemptId, frame: Frame) -> LogVerdict {
        let (run, job) = match self.log_scope(worker, attempt) {
            Ok(Some(scope)) => scope,
            Ok(None) => {
                self.stats.log_refused.fetch_add(1, Ordering::Relaxed);
                return LogVerdict::Refused;
            }
            Err(()) => return LogVerdict::Retry,
        };
        match self.logs.append_deferred(run, job, attempt, &frame) {
            Ok(sentinel_store::logs::Appended::Stored { through }) => {
                self.stats.log_frames.fetch_add(1, Ordering::Relaxed);
                LogVerdict::Stored(through)
            }
            Ok(sentinel_store::logs::Appended::Duplicate { through }) => {
                self.stats.log_frames.fetch_add(1, Ordering::Relaxed);
                LogVerdict::Acked(through)
            }
            // Gone for good and declared as a gap: the worker must not send it again, nor fail its job for it.
            Ok(sentinel_store::logs::Appended::Dropped { through }) => {
                self.stats.log_refused.fetch_add(1, Ordering::Relaxed);
                LogVerdict::Stored(through)
            }
            // A log no retry can repair refuses that one attempt; answering `Retry` would close the session, and
            // every other job of the worker with it, each time the frame came back.
            Err(
                sentinel_store::Error::Conflict
                | sentinel_store::Error::InvalidInput(_)
                | sentinel_store::Error::Corrupt(_),
            ) => {
                self.stats.log_refused.fetch_add(1, Ordering::Relaxed);
                LogVerdict::Refused
            }
            Err(_) => LogVerdict::Retry,
        }
    }

    fn log_sync(&self, _worker: WorkerId, attempt: AttemptId) -> bool {
        self.logs.sync(attempt).is_ok()
    }

    fn log_end(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        last_seq: u64,
        gaps: &[(u64, u64)],
    ) -> LogVerdict {
        let (run, job) = match self.log_scope(worker, attempt) {
            Ok(Some(scope)) => scope,
            Ok(None) => {
                self.stats.log_refused.fetch_add(1, Ordering::Relaxed);
                return LogVerdict::Refused;
            }
            Err(()) => return LogVerdict::Retry,
        };
        match self.logs.finish(run, job, attempt, last_seq, gaps) {
            Ok(()) => {
                // Answered only once this committed: the worker drops its copy of the log on the acknowledgement.
                if self
                    .write(move |tx| dispatch::log_ended(tx, attempt))
                    .is_err()
                {
                    return LogVerdict::Retry;
                }
                if let Some(peer) = self.peer(worker) {
                    peer.logging
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .remove(&attempt);
                }
                LogVerdict::Acked(last_seq)
            }
            Err(
                sentinel_store::Error::Conflict
                | sentinel_store::Error::InvalidInput(_)
                | sentinel_store::Error::Corrupt(_),
            ) => {
                self.stats.log_refused.fetch_add(1, Ordering::Relaxed);
                LogVerdict::Refused
            }
            Err(_) => LogVerdict::Retry,
        }
    }

    fn declined(&self, worker: WorkerId, attempt: AttemptId, fence: Fence) {
        if let Ok(state) = self
            .write(move |tx| dispatch::decline(tx, worker, attempt, fence, UnixMillis::steady()))
        {
            self.stats.lapsed.fetch_add(1, Ordering::Relaxed);
            self.stats.handed_back.fetch_add(1, Ordering::Relaxed);
            if state.is_terminal() {
                self.wake();
            }
        }
    }

    fn artifact_begin(&self, worker: WorkerId, attempt: AttemptId, name: &str) -> ArtifactReply {
        use crate::session::ArtifactReply::Verdict;
        if !self.holds(worker, attempt) {
            return Verdict(ArtifactCode::Stale);
        }
        let deployment = self.objects.deployment();
        let scope = self.store.read(|c| {
            let tx = c.unchecked_transaction()?;
            let (tenant, run, job, index) = dispatch::attempt_scope(&tx, worker, attempt)?;
            let spec = dispatch::spec_bytes(&tx, worker, attempt)?;
            let recorded = artifacts::state(&tx, attempt, name)?;
            let committed = artifacts::run_bytes(&tx, tenant, run)?;
            let repo_full = matches!(
                retention::check_run_repo(&tx, &deployment, tenant, run, 1),
                Err(sentinel_store::Error::QuotaExceeded)
            );
            // The tenant's own hard threshold, before the run's: a tenant that has no room for one more byte
            // refuses the artifact here, so a job that cannot store its output does not stream it first.
            let tenant_full =
                retention::standing(&tx, &deployment, tenant)?.state == retention::State::Hard;
            Ok((
                tenant,
                run,
                job,
                index,
                spec,
                recorded,
                committed,
                repo_full,
                tenant_full,
            ))
        });
        let Ok((tenant, run, job, index, spec, recorded, committed, repo_full, tenant_full)) =
            scope
        else {
            return Verdict(ArtifactCode::Stale);
        };
        if let Some(state) = recorded {
            return Verdict(already(state));
        }
        if tenant_full {
            self.evict_remote_cache(tenant);
            return Verdict(ArtifactCode::QuotaExceeded);
        }
        let Some(decl) = declaration(&spec, index, name) else {
            return Verdict(ArtifactCode::NotDeclared);
        };
        // One at a time per attempt: a worker that begins the next has given up on the one before it, which it may
        // have lost with a connection this side has not yet seen end.
        self.cancel_publication(attempt);
        if committed.saturating_add(self.publications.charged(run)) >= deployment.run_artifact_bytes
            || repo_full
            || self.objects.admission().is_some_and(|a| !a.is_open())
        {
            return Verdict(ArtifactCode::TooLarge);
        }
        ArtifactReply::Grant(self.publications.open(
            attempt,
            InFlight {
                grant: 0,
                tenant,
                run,
                job,
                name: name.to_string(),
                retain_secs: decl.retain_secs,
                class: decl.class.clone(),
                done: Vec::new(),
                accounted: 0,
                offered_bytes: 0,
                sending: 0,
                last_path: String::new(),
                file: None,
                offer_closed: false,
                settled: false,
            },
        ))
    }

    fn artifact_dropped(&self, _worker: WorkerId, attempt: AttemptId, grant: u64) {
        if let Some(publication) = self.publications.get(attempt, grant) {
            self.cancel(attempt, &publication);
        }
    }

    fn artifact_offer(
        &self,
        _worker: WorkerId,
        attempt: AttemptId,
        grant: u64,
        name: &str,
        entries: &[session::Offered],
        last: bool,
    ) -> session::ArtifactOfferReply {
        use session::ArtifactOfferReply::{Held, Verdict};
        let Some(publication) = self.publications.get(attempt, grant) else {
            return Verdict(ArtifactCode::Stale);
        };
        let mut guard = publication.lock().unwrap_or_else(|p| p.into_inner());
        let f = &mut *guard;
        if f.settled {
            return Verdict(ArtifactCode::Stale);
        }
        if f.name != name || f.offer_closed || f.file.is_some() {
            return Verdict(self.artifact_fail(f, attempt, ArtifactCode::Invalid));
        }
        if session::Offered::invalid(entries, &f.last_path).is_some()
            || f.done.len().saturating_add(entries.len()) > MAX_ARTIFACT_ENTRIES
        {
            return Verdict(self.artifact_fail(f, attempt, ArtifactCode::Invalid));
        }
        let offered = f
            .offered_bytes
            .saturating_add(entries.iter().map(|e| e.len).sum::<u64>());
        if offered > MAX_ARTIFACT_BYTES {
            return Verdict(self.artifact_fail(f, attempt, ArtifactCode::TooLarge));
        }
        f.done.extend(entries.iter().map(|entry| Planned {
            path: entry.path.clone(),
            mode: entry.mode & crate::session::ARTIFACT_MODE_BITS,
            len: entry.len,
            digest: objects::Digest::from_bytes(entry.digest),
            body: Captured::Pending,
        }));
        if let Some(entry) = entries.last() {
            f.last_path.clone_from(&entry.path);
        }
        f.offered_bytes = offered;
        if !last {
            return Held(Vec::new());
        }
        f.offer_closed = true;
        let Ok(held) = self.lease_held(f, attempt) else {
            return Verdict(self.artifact_fail(f, attempt, ArtifactCode::Store));
        };
        for index in &held {
            f.done[*index as usize].body = Captured::Held;
        }
        f.next_pending();
        let missing: u64 = f
            .done
            .iter()
            .filter(|p| matches!(p.body, Captured::Pending))
            .map(|p| p.len)
            .sum();
        // The run budget is the artifact's logical size; only the bytes that will actually be staged need room.
        let fits = missing == 0
            || self
                .objects
                .admission()
                .is_none_or(|a| a.check(missing).is_ok());
        if !fits {
            return Verdict(self.artifact_fail(f, attempt, ArtifactCode::TooLarge));
        }
        let run = f.run;
        let charged = f.offered_bytes;
        let committed = self
            .store
            .read(|c| artifacts::run_bytes(c, f.tenant, run))
            .unwrap_or(u64::MAX);
        let limit = self.objects.deployment().run_artifact_bytes;
        if !self.publications.charge(run, charged, committed, limit) {
            return Verdict(self.artifact_fail(f, attempt, ArtifactCode::TooLarge));
        }
        f.accounted += charged;
        Held(held)
    }

    fn artifact_file(
        &self,
        _worker: WorkerId,
        attempt: AttemptId,
        grant: u64,
        path: &str,
        len: u64,
        mode: u32,
    ) -> Option<ArtifactCode> {
        let Some(publication) = self.publications.get(attempt, grant) else {
            return Some(ArtifactCode::Stale);
        };
        let mut guard = publication.lock().unwrap_or_else(|p| p.into_inner());
        let f = &mut *guard;
        if f.settled {
            return Some(ArtifactCode::Stale);
        }
        if f.file.is_some() || !objects::valid_entry_path(path) {
            return Some(self.artifact_fail(f, attempt, ArtifactCode::Invalid));
        }
        let mode = mode & crate::session::ARTIFACT_MODE_BITS;
        // The offer has promised exactly these entries in this order, and its size is charged.
        let offered = f.offer_closed
            && f.done.get(f.sending).is_some_and(|planned| {
                planned.path == path
                    && planned.len == len
                    && planned.mode == mode
                    && matches!(planned.body, Captured::Pending)
            });
        if !offered {
            return Some(self.artifact_fail(f, attempt, ArtifactCode::Invalid));
        }
        let staging = match self.objects.stage_begin(f.tenant, len) {
            Ok(staging) => staging,
            Err(_) => return Some(self.artifact_fail(f, attempt, ArtifactCode::Store)),
        };
        let file = OpenFile {
            declared: len,
            next_seq: 0,
            staging,
        };
        if len == 0 {
            match self.objects.stage_seal(f.tenant, file.staging, 0) {
                Ok(staged) => {
                    f.done[f.sending].body = Captured::Sent(staged);
                    f.next_pending();
                }
                Err(_) => return Some(self.artifact_fail(f, attempt, ArtifactCode::Store)),
            }
        } else {
            f.file = Some(file);
        }
        None
    }

    fn artifact_data(
        &self,
        _worker: WorkerId,
        attempt: AttemptId,
        grant: u64,
        seq: u32,
        bytes: &[u8],
    ) -> Option<ArtifactCode> {
        let Some(publication) = self.publications.get(attempt, grant) else {
            return Some(ArtifactCode::Stale);
        };
        let mut guard = publication.lock().unwrap_or_else(|p| p.into_inner());
        let f = &mut *guard;
        if f.settled {
            return Some(ArtifactCode::Stale);
        }
        let Some(file) = f.file.as_mut() else {
            return Some(self.artifact_fail(f, attempt, ArtifactCode::Invalid));
        };
        if file.next_seq != seq
            || file.staging.written().saturating_add(bytes.len() as u64) > file.declared
        {
            return Some(self.artifact_fail(f, attempt, ArtifactCode::Invalid));
        }
        if self.objects.stage_write(&mut file.staging, bytes).is_err() {
            return Some(self.artifact_fail(f, attempt, ArtifactCode::Store));
        }
        file.next_seq += 1;
        if file.staging.written() == file.declared {
            let file = f.file.take().expect("open file checked");
            let staged = match self
                .objects
                .stage_seal(f.tenant, file.staging, file.declared)
            {
                Ok(staged) => staged,
                Err(_) => return Some(self.artifact_fail(f, attempt, ArtifactCode::Store)),
            };
            let index = f.sending;
            // The digest is verified against the offer, so a body that is not what the worker promised is
            // refused before any manifest can reference it.
            if f.done[index].digest != staged.digest() {
                f.done[index].body = Captured::Sent(staged);
                return Some(self.artifact_fail(f, attempt, ArtifactCode::Invalid));
            }
            f.done[index].body = Captured::Sent(staged);
            f.next_pending();
        }
        None
    }

    fn artifact_end(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        grant: u64,
        name: &str,
    ) -> ArtifactCode {
        let Some(publication) = self.publications.get(attempt, grant) else {
            return ArtifactCode::Stale;
        };
        // Checked once, at the commit, rather than on every chunk: an upload may begin within its attempt's lease
        // and finish after the attempt was released by a cancel, a lease loss, an abandon or a revoked worker. The
        // rows, objects and manifest it staged are nobody's artifact then, so it commits nothing.
        if !self.holds(worker, attempt) {
            let mut guard = publication.lock().unwrap_or_else(|p| p.into_inner());
            return self.artifact_fail(&mut guard, attempt, ArtifactCode::Stale);
        }
        let mut guard = publication.lock().unwrap_or_else(|p| p.into_inner());
        let f = &mut *guard;
        if f.settled {
            return ArtifactCode::Stale;
        }
        if f.name != name || !f.offer_closed || f.file.is_some() {
            return self.artifact_fail(f, attempt, ArtifactCode::Invalid);
        }
        // An offered body that never arrived is an incomplete artifact, not a short one.
        if f.done.iter().any(|p| matches!(p.body, Captured::Pending)) {
            return self.artifact_fail(f, attempt, ArtifactCode::Invalid);
        }
        self.settle(attempt, f);
        let holder = lease_holder(attempt, f.grant);
        let done = std::mem::take(&mut f.done);
        let (tenant, run, job, retain_secs) = (f.tenant, f.run, f.job, f.retain_secs);
        let class = f.class.clone();
        let artifact_name = std::mem::take(&mut f.name);
        drop(guard);
        let entries: Vec<objects::Entry> = done
            .iter()
            .map(|planned| objects::Entry {
                path: planned.path.clone(),
                digest: planned.digest,
                len: planned.len,
                mode: planned.mode,
            })
            .collect();
        let manifest = artifacts::manifest_name(job, &artifact_name);
        let retain_until = UnixMillis(
            UnixMillis::now()
                .0
                .saturating_add(retain_secs.saturating_mul(1000) as i64),
        );
        let mut staged: Vec<objects::Staged> = Vec::new();
        let mut leased: Vec<objects::Digest> = Vec::new();
        for planned in done {
            match planned.body {
                Captured::Sent(stage) => staged.push(stage),
                _ => leased.push(planned.digest),
            }
        }
        let objects = Arc::clone(&self.objects);
        let bytes = entries.iter().map(|e| e.len).sum::<u64>();
        let count = entries.len() as u64;
        let deployment = self.objects.deployment();
        // At the hard threshold the tenant's caches give way first, before the publication is answered: the
        // eviction runs outside the writer transaction, so a slow store can never hold up the single writer. The
        // state is read once here and checked again in the transaction, which is what decides.
        if matches!(
            self.store
                .read(|c| Ok(retention::standing(c, &deployment, tenant)?.state)),
            Ok(retention::State::Hard)
        ) {
            self.evict_remote_cache(tenant);
        }
        let Ok(manifest) =
            self.objects
                .stage_manifest(tenant, objects::Kind::Artifact, &manifest, &entries)
        else {
            return ArtifactCode::Store;
        };
        // One transaction: a crash mid-commit leaves only adoptable orphans; the stages stay pinned until it ends.
        self.write(move |tx| {
            for digest in &leased {
                objects.release_lease(tx, tenant, *digest, &holder)?;
            }
            // The repository quota binds at commit, not only when the artifact begins: the
            // begin check cannot know the size, and the single writer makes this one exact.
            let standing = retention::standing(tx, &deployment, tenant)?;
            if standing.used.saturating_add(bytes) > standing.hard_bytes && standing.hard_bytes > 0
            {
                for s in staged {
                    objects.discard(tx, s)?;
                }
                artifacts::record_refused(
                    tx,
                    tenant,
                    run,
                    job,
                    attempt,
                    &artifact_name,
                    class.as_deref(),
                    &quota_refusal(&standing, &classes::tenant(tx, tenant)?, bytes),
                    retain_until,
                    UnixMillis::now(),
                )?;
                return Ok(ArtifactCode::QuotaExceeded);
            }
            if matches!(
                retention::check_run_repo(tx, &deployment, tenant, run, bytes),
                Err(sentinel_store::Error::QuotaExceeded)
            ) {
                for s in staged {
                    objects.discard(tx, s)?;
                }
                artifacts::record_class(
                    tx,
                    tenant,
                    run,
                    job,
                    attempt,
                    &artifact_name,
                    class.as_deref(),
                    artifacts::State::Failed,
                    None,
                    0,
                    0,
                    retain_until,
                    UnixMillis::now(),
                )?;
                return Ok(ArtifactCode::TooLarge);
            }
            for s in &staged {
                objects.commit(tx, s)?;
            }
            let version = objects.commit_staged_manifest(tx, manifest)?;
            artifacts::record_class(
                tx,
                tenant,
                run,
                job,
                attempt,
                &artifact_name,
                class.as_deref(),
                artifacts::State::Captured,
                Some(version),
                count,
                bytes,
                retain_until,
                UnixMillis::now(),
            )?;
            Ok(ArtifactCode::Stored)
        })
        .inspect(|&code| {
            if code == ArtifactCode::Stored {
                self.stats.artifacts.fetch_add(1, Ordering::Relaxed);
            }
        })
        .unwrap_or(ArtifactCode::Store)
    }

    fn artifact_absent(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        grant: Option<u64>,
        name: &str,
        reason: u8,
    ) -> ArtifactCode {
        let publication = grant.and_then(|grant| self.publications.get(attempt, grant));
        let outcome = if reason == 0 {
            artifacts::State::Absent
        } else {
            artifacts::State::Failed
        };
        // A row is a row: an attempt released since its publication began records neither an absent nor a failed
        // artifact, and what it staged is discarded.
        if !self.holds(worker, attempt) {
            if let Some(publication) = publication {
                let mut guard = publication.lock().unwrap_or_else(|p| p.into_inner());
                return self.artifact_fail(&mut guard, attempt, ArtifactCode::Stale);
            }
            return ArtifactCode::Stale;
        }
        if let Some(publication) = publication {
            let mut guard = publication.lock().unwrap_or_else(|p| p.into_inner());
            let f = &mut *guard;
            if !f.settled {
                self.settle(attempt, f);
                self.record_artifact(f, attempt, outcome, None);
                self.discard(attempt, f);
                return if reason == 0 {
                    ArtifactCode::Absent
                } else {
                    ArtifactCode::CaptureFailed
                };
            }
        }
        let scope = self.store.read(|c| {
            let tx = c.unchecked_transaction()?;
            let (tenant, run, job, index) = dispatch::attempt_scope(&tx, worker, attempt)?;
            let spec = dispatch::spec_bytes(&tx, worker, attempt)?;
            let recorded = artifacts::state(&tx, attempt, name)?;
            Ok((tenant, run, job, index, spec, recorded))
        });
        let Ok((tenant, run, job, index, spec, recorded)) = scope else {
            return ArtifactCode::Stale;
        };
        if let Some(state) = recorded {
            return already(state);
        }
        let Some(decl) = declaration(&spec, index, name) else {
            return ArtifactCode::NotDeclared;
        };
        let retain_until = UnixMillis(
            UnixMillis::now()
                .0
                .saturating_add(decl.retain_secs.saturating_mul(1000) as i64),
        );
        let artifact_name = name.to_string();
        let recorded = self.write(move |tx| {
            artifacts::record(
                tx,
                tenant,
                run,
                job,
                attempt,
                &artifact_name,
                outcome,
                None,
                0,
                0,
                retain_until,
                UnixMillis::now(),
            )
        });
        match recorded {
            Ok(_) => {
                if reason == 0 {
                    ArtifactCode::Absent
                } else {
                    ArtifactCode::CaptureFailed
                }
            }
            Err(_) => ArtifactCode::Store,
        }
    }
}

/// What a job may publish under `name`: an artifact it declares, or the summaries its steps wrote.
fn declaration(spec: &[u8], index: u32, name: &str) -> Option<sentinel_pipeline::schema::Artifact> {
    if name == sentinel_protocol::step_summary::ARTIFACT {
        return Some(sentinel_pipeline::schema::Artifact::step_summaries());
    }
    let mut spec = sentinel_pipeline::RunSpec::decode(spec).ok()?;
    let job = spec.pipeline.jobs.get_mut(index as usize)?;
    std::mem::take(&mut job.spec.artifacts)
        .into_iter()
        .find(|artifact| artifact.name == name)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SpecFault {
    Refused,
    /// Refused, for a reason that the job's author can be told.
    Denied(String),
    Transient,
}

/// A job whose checkouts the controller is about to deliver: the run and tenant they belong to, the run's
/// own checkout as the manifest's first row, and every additional checkout with its grant already checked.
struct PendingJob {
    tenant: TenantId,
    run: RunId,
    primary: sentinel_store::sources::ResolvedSource,
    /// A manifest row for the run's own checkout is already recorded.
    recorded_primary: bool,
    pending: Vec<PendingCheckout>,
}

struct PendingCheckout {
    /// Its position among the job's checkouts; 0 is the run's own.
    index: u32,
    repo: RepoId,
    name: String,
    path: String,
    /// Absent for a private submodule: only its access is delivered.
    ref_name: Option<String>,
    history: String,
    /// The revision the run's manifest already records for it, which a rerun must resolve.
    recorded: Option<sentinel_store::sources::ResolvedSource>,
    binding: sentinel_intake::source::Binding,
}

/// One Git round trip that turns a checkout's ref into the commit the run records. Its own scratch directory
/// holds the access's helper files and is removed on every path.
fn resolve_checkout(
    checkout: &PendingCheckout,
    ref_name: &str,
    access: &sentinel_protocol::source::Access,
    attempt: AttemptId,
) -> std::result::Result<String, SpecFault> {
    let dir = std::env::temp_dir().join(format!("sentinel-resolve-{}-{}", attempt, checkout.index));
    let _ = std::fs::remove_dir_all(&dir);
    let created = {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)
    };
    if created.is_err() {
        return Err(SpecFault::Transient);
    }
    let asked = sentinel_git::ls_remote_ref(
        &dir,
        &checkout.binding.metadata.binding.remote,
        Some(access),
        ref_name,
        CHECKOUT_RESOLVE_TIMEOUT,
    );
    let _ = std::fs::remove_dir_all(&dir);
    match asked {
        // An annotated tag is peeled: the commit is what a run builds, not the tag object.
        Ok(sentinel_git::Asked { tip: Some(tip), .. }) => Ok(tip.peeled.unwrap_or(tip.oid)),
        // The ref the pipeline names no longer exists at its remote: nothing to substitute, so refuse.
        Ok(_) => Err(SpecFault::Refused),
        Err(error) => Err(checkout_fault(&error)),
    }
}

/// A remote that cannot be reached is asked again; one that answered "no" would answer the same.
fn checkout_fault(error: &sentinel_git::Error) -> SpecFault {
    use sentinel_git::{Cause, Error as Git};
    match error {
        Git::UnsupportedPlatform | Git::Preparation(_) => SpecFault::Refused,
        Git::Remote { cause, .. } if *cause != Cause::Network => SpecFault::Refused,
        _ => SpecFault::Transient,
    }
}

/// One checkout's ref resolved by one bounded `git ls-remote`, with no mirror and no history: nothing but
/// the tip is asked for.
const CHECKOUT_RESOLVE_TIMEOUT: Duration = Duration::from_secs(30);

impl From<sentinel_store::Error> for SpecFault {
    fn from(error: sentinel_store::Error) -> Self {
        use sentinel_store::Error as E;
        match error {
            E::NotFound
            | E::Forbidden
            | E::Conflict
            | E::Corrupt(_)
            | E::InvalidInput(_)
            | E::Transition(_)
            | E::Spec(_)
            | E::Unresolved => SpecFault::Refused,
            _ => SpecFault::Transient,
        }
    }
}

fn approved(destinations: &[String], binding: &sentinel_intake::source::Binding) -> bool {
    sentinel_store::sources::destination_approved(
        destinations,
        &binding.metadata.binding.remote,
        binding.forge.is_some(),
    )
}

fn resolve_spec(
    store: &Store,
    key: Option<Arc<sentinel_auth::sealed::Key>>,
    apps: &Apps,
    destinations: &[String],
    worker: WorkerId,
    attempt: AttemptId,
) -> std::result::Result<
    (
        JobContext,
        Vec<u8>,
        Option<sentinel_store::secrets::PreparedDelivery>,
    ),
    SpecFault,
> {
    use sentinel_store::{Error as StoreError, secrets, sources};
    let (mut context, bytes, binding, requires_secret_delivery, job) = store.read(|conn| {
        let tx = conn.unchecked_transaction()?;
        let c = dispatch::job_context(&tx, worker, attempt)?;
        let mut bytes = dispatch::spec_bytes(&tx, worker, attempt)?;
        let context = JobContext {
            source: None,
            source_valid_until: None,
            checkouts: Vec::new(),
            run: c.run,
            repo: c.repo,
            repo_name: c.repo_name,
            job: c.job,
            job_name: c.job_name,
            sha: c.sha,
            event: c.event,
            cancelled: c.cancelled,
            needs: c.needs,
            tenant: c.tenant,
            trust: c.trust,
            outputs: c.outputs,
            reuse_fresh: c.reuse_fresh,
            storage: sentinel_auth::storage::StorageKey::derive(
                key.as_deref(),
                worker.as_bytes(),
                c.tenant.as_bytes(),
            ),
        };
        let mut spec = sentinel_pipeline::RunSpec::decode(&bytes)
            .map_err(|_| StoreError::Corrupt("run spec"))?;
        let job_index = spec
            .pipeline
            .jobs
            .iter()
            .position(|job| job.name == context.job_name)
            .ok_or(StoreError::Corrupt("job spec index"))?;
        let requires_secret_delivery = spec.pipeline.jobs[job_index]
            .spec
            .requires_secret_delivery();
        let binding = match sentinel_intake::source::lookup_conn(&tx, context.repo)? {
            None => None,
            Some(binding) => {
                if !approved(destinations, &binding) {
                    return Err(StoreError::Forbidden);
                }
                let now = UnixMillis::steady();
                let (tenant, repo) = sources::attempt_repo(&tx, worker, attempt, now)?;
                if (tenant, repo) != (binding.tenant, binding.repo) {
                    return Err(StoreError::Forbidden);
                }
                sources::validate_source(&tx, repo, &spec.source)?;
                // A run recorded before the repository was renamed is fetched from where it is now.
                if spec.source.repo != binding.metadata.binding.remote {
                    spec.source
                        .repo
                        .clone_from(&binding.metadata.binding.remote);
                    bytes = spec.encode().map_err(StoreError::Spec)?;
                }
                Some(binding)
            }
        };
        // The run's own checkout is recorded as the manifest's first row, and each declared checkout is
        // looked up in the same transaction as the primary's grant: a repository this tenant does not hold,
        // one with no binding, or one the deployment's destination allowlist refuses is a refusal here.
        let (tenant, run) = (c.tenant, c.run);
        let job_spec = &spec.pipeline.jobs[job_index];
        let history = job_spec.spec.history.label();
        let primary = sources::ResolvedSource {
            job_index: job_index as u32,
            checkout_index: 0,
            repo: context.repo,
            name: context.repo_name.clone(),
            path: String::new(),
            ref_name: spec.source.ref_name.clone(),
            revision: spec.source.sha.clone(),
            history: history.clone(),
            resolved: UnixMillis::steady(),
        };
        let manifest = sources::job_manifest(&tx, tenant, run, job_index as u32)?;
        let mut pending = Vec::with_capacity(job_spec.spec.checkouts.len());
        for (position, declared) in job_spec.spec.checkouts.iter().enumerate() {
            let index = position as u32 + 1;
            let repo = sentinel_store::lookup::repo_by_name(&tx, tenant, &declared.repo)?;
            let binding =
                sentinel_intake::source::lookup_conn(&tx, repo)?.ok_or(StoreError::Forbidden)?;
            if !approved(destinations, &binding)
                || !binding.metadata.binding.allows(&declared.ref_name)
            {
                return Err(StoreError::Forbidden);
            }
            let recorded = manifest.iter().find(|row| row.checkout_index == index);
            if let Some(row) = recorded
                && (row.repo != repo || row.path != declared.path)
            {
                return Err(StoreError::Corrupt("run_sources"));
            }
            pending.push(PendingCheckout {
                index,
                repo,
                name: declared.repo.clone(),
                path: declared.path.clone(),
                ref_name: Some(declared.ref_name.clone()),
                history: declared.history.label(),
                recorded: recorded.cloned(),
                binding,
            });
        }
        for name in job_spec.spec.submodules.iter().flat_map(|s| &s.private) {
            let repo = sentinel_store::lookup::repo_by_name(&tx, tenant, name)?;
            let binding =
                sentinel_intake::source::lookup_conn(&tx, repo)?.ok_or(StoreError::Forbidden)?;
            if !approved(destinations, &binding) {
                return Err(StoreError::Forbidden);
            }
            pending.push(PendingCheckout {
                index: pending.len() as u32 + 1,
                repo,
                name: name.clone(),
                path: String::new(),
                ref_name: None,
                history: String::new(),
                recorded: None,
                binding,
            });
        }
        Ok((
            context,
            bytes,
            binding,
            requires_secret_delivery,
            PendingJob {
                tenant,
                run,
                primary,
                recorded_primary: !manifest.is_empty() && manifest[0].checkout_index == 0,
                pending,
            },
        ))
    })?;
    if let Some(binding) = binding {
        let access = sentinel_intake::source::issue(
            store,
            key.as_deref(),
            apps,
            &binding,
            UnixMillis::now(),
        )
        .map_err(|e| match e {
            sentinel_intake::source::Error::Unavailable(_) => SpecFault::Transient,
            sentinel_intake::source::Error::Refused(_) => SpecFault::Refused,
        })?;
        let (tenant, repo) = (binding.tenant, binding.repo);
        store.read(move |conn| {
            if sources::attempt_repo(conn, worker, attempt, UnixMillis::steady())? != (tenant, repo)
            {
                return Err(StoreError::Forbidden);
            }
            Ok(())
        })?;
        context.source = Some(access);
    }
    if !job.pending.is_empty() {
        let mut resolved = Vec::with_capacity(job.pending.len());
        let mut fresh = Vec::with_capacity(job.pending.len());
        for checkout in &job.pending {
            let access = sentinel_intake::source::issue(
                store,
                key.as_deref(),
                apps,
                &checkout.binding,
                UnixMillis::now(),
            )
            .map_err(|e| match e {
                sentinel_intake::source::Error::Unavailable(_) => SpecFault::Transient,
                sentinel_intake::source::Error::Refused(_) => SpecFault::Refused,
            })?;
            // One access serves both: the one Git round trip that resolves the ref, and the fetch the
            // worker makes with it.
            let revision = match (&checkout.recorded, &checkout.ref_name) {
                (Some(row), _) => Some(row.revision.clone()),
                (None, Some(name)) => Some(resolve_checkout(checkout, name, &access, attempt)?),
                (None, None) => None,
            };
            if checkout.recorded.is_none()
                && let Some(revision) = &revision
            {
                fresh.push(sources::ResolvedSource {
                    job_index: job.primary.job_index,
                    checkout_index: checkout.index,
                    repo: checkout.repo,
                    name: checkout.name.clone(),
                    path: checkout.path.clone(),
                    ref_name: checkout.ref_name.clone(),
                    revision: revision.clone(),
                    history: checkout.history.clone(),
                    resolved: UnixMillis::now(),
                });
            }
            resolved.push(session::CheckoutSource::at_arrival(
                checkout.index,
                checkout.repo,
                revision,
                checkout.recorded.is_some(),
                access,
            ));
        }
        let (tenant, run, primary, recorded_primary) = (
            job.tenant,
            job.run,
            job.primary.clone(),
            job.recorded_primary,
        );
        // The fence is rechecked in the same transaction that writes the manifest, so an attempt that lost
        // its lease records nothing.
        store.writer().write(move |tx| {
            if sources::attempt_repo(tx, worker, attempt, UnixMillis::steady())?.0 != tenant {
                return Err(StoreError::Forbidden);
            }
            if !recorded_primary {
                sources::record_resolution(tx, tenant, run, &primary)?;
            }
            for row in &fresh {
                sources::record_resolution(tx, tenant, run, row)?;
            }
            Ok(())
        })?;
        context.checkouts = resolved;
    }
    let prepared = if requires_secret_delivery {
        let Some(key) = key else {
            return Err(SpecFault::Refused);
        };
        let token = job_token(store, apps, worker, attempt)?;
        let (issued, ends) = token.map_or((None, None), |(issued, app)| {
            let secret = issued.secret.as_slice().to_vec();
            (Some(issued), Some((app, secret)))
        });
        match secrets::deliver(store, key, worker, attempt, issued, UnixMillis::now()) {
            Ok(prepared) => Some(prepared),
            Err(error) => {
                // Nothing recorded it for sure, so nothing else would end it.
                if let Some((app, secret)) = ends {
                    let secret = sentinel_protocol::secrets::SecretBytes::new(secret);
                    if let Ok(secret) = str::from_utf8(secret.as_slice()) {
                        let _ = app.revoke(secret);
                    }
                }
                return Err(error.into());
            }
        }
    } else {
        None
    };
    Ok((context, bytes, prepared))
}

/// The GitHub token a job declares, for its own repository and with exactly its permissions.
fn job_token(
    store: &Store,
    apps: &Apps,
    worker: WorkerId,
    attempt: AttemptId,
) -> std::result::Result<
    Option<(
        sentinel_store::job_tokens::Issued,
        Arc<sentinel_github::app::App>,
    )>,
    SpecFault,
> {
    let wanted = store.read(|conn| {
        sentinel_store::job_tokens::wanted(conn, worker, attempt, UnixMillis::steady())
    })?;
    let Some(wanted) = wanted else {
        return Ok(None);
    };
    let grant = &wanted.grant;
    let app = apps.app(grant.app).ok_or_else(|| {
        SpecFault::Denied("permissions: the repository's GitHub App is not in force".into())
    })?;
    let permissions: Vec<(&str, &str)> = wanted
        .permissions
        .iter()
        .map(|p| (p.scope.api(), p.access.as_str()))
        .collect();
    let mut token = app
        .job_token(
            grant.installation,
            grant.account,
            grant.repo,
            &wanted.remote,
            UnixMillis::now().0,
            &permissions,
        )
        .map_err(|error| match error {
            sentinel_github::Error::Refused(why) => {
                SpecFault::Denied(format!("permissions: no GitHub token: {why}"))
            }
            _ => SpecFault::Transient,
        })?;
    Ok(Some((
        sentinel_store::job_tokens::Issued {
            app: grant.app,
            expires_ms: token.expires_ms,
            secret: sentinel_protocol::secrets::SecretBytes::new(
                std::mem::take(&mut token.secret).into_bytes(),
            ),
        },
        app,
    )))
}

fn send_resolved(
    sender: &Sender,
    attempt: AttemptId,
    (mut context, bytes, delivery): (
        JobContext,
        Vec<u8>,
        Option<sentinel_store::secrets::PreparedDelivery>,
    ),
) -> Result<()> {
    use session::ServerMessage;
    if bytes.len() > session::MAX_SPEC_BYTES {
        return Err(Error::Protocol("spec size"));
    }
    session::send_context(sender, &mut context, attempt)?;
    if let Some(access) = context.source {
        sender.send(&ServerMessage::Source {
            attempt: *attempt.as_bytes(),
            access,
        })?;
    }
    for checkout in &context.checkouts {
        sender.send(&ServerMessage::CheckoutSource {
            attempt: *attempt.as_bytes(),
            index: checkout.index,
            repo: *checkout.repo.as_bytes(),
            revision: checkout.revision.clone(),
            recorded: checkout.recorded,
            access: checkout.access.clone(),
        })?;
    }
    if let Some(prepared) = delivery {
        use sentinel_protocol::secrets::{MAX_DELIVERY_BYTES, SecretBytes};
        let fence = prepared.fence;
        let payload = prepared.encoded;
        if payload.is_empty() || payload.len() > MAX_DELIVERY_BYTES {
            return sender.send(&ServerMessage::NoSpec {
                attempt: *attempt.as_bytes(),
            });
        }
        let length =
            u32::try_from(payload.len()).map_err(|_| Error::Protocol("secret bundle length"))?;
        sender.send(&ServerMessage::SecretBegin {
            attempt: *attempt.as_bytes(),
            fence: fence.0,
            length,
        })?;
        let chunks = payload.as_slice().chunks(session::SPEC_CHUNK_BYTES);
        let count = chunks.len();
        for (seq, chunk) in chunks.enumerate() {
            sender.send_sensitive(&ServerMessage::SecretChunk {
                attempt: *attempt.as_bytes(),
                fence: fence.0,
                seq: seq as u32,
                last: seq + 1 == count,
                bytes: SecretBytes::copy_from(chunk),
            })?;
        }
    }
    let chunks = bytes.chunks(session::SPEC_CHUNK_BYTES);
    let count = chunks.len();
    if count == 0 {
        return sender.send(&ServerMessage::Spec {
            attempt: *attempt.as_bytes(),
            seq: 0,
            last: true,
            bytes: Vec::new(),
        });
    }
    for (seq, chunk) in chunks.enumerate() {
        sender.send(&ServerMessage::Spec {
            attempt: *attempt.as_bytes(),
            seq: seq as u32,
            last: seq + 1 == count,
            bytes: chunk.to_vec(),
        })?;
    }
    Ok(())
}

pub struct Controller {
    inner: Arc<Inner>,
    addr: SocketAddr,
    /// A second handle on the listening socket, to wake the acceptor at shutdown.
    listener: TcpListener,
    fingerprint: Digest,
    reconciled: dispatch::Reconciled,
    acceptor: Option<thread::JoinHandle<()>>,
    dispatcher: Option<thread::JoinHandle<()>>,
    maintainer: Option<thread::JoinHandle<()>>,
}

impl Controller {
    /// The GitHub Apps that open sources. The set is shared: an App put into it later counts at once.
    pub fn set_source_apps(&self, apps: Apps) {
        let _ = self.inner.source_apps.set(apps);
    }
    pub fn set_source_key(&self, key: Arc<sentinel_auth::sealed::Key>) {
        *self
            .inner
            .source_key
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(key);
    }
    pub fn set_admission_limits(&self, pending: usize, handshake: Duration) {
        self.inner
            .max_pending
            .store(pending.max(1), Ordering::Relaxed);
        self.inner.handshake_ms.store(
            handshake.as_millis().clamp(1, u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
    }

    pub fn set_storage_policy(&self, policy: StoragePolicy) {
        let (upkeep, changed) = &self.inner.maintenance;
        upkeep.lock().unwrap_or_else(|p| p.into_inner()).policy = Some(policy);
        changed.notify_all();
    }

    pub fn set_remote_cache_budget(&self, bytes: u64) {
        self.inner.remote_budget.store(bytes, Ordering::Relaxed);
    }

    pub fn set_remote_cache(&self, root: std::path::PathBuf) {
        let first = self
            .inner
            .remote_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .replace(root)
            .is_none();
        if !first {
            return;
        }
        let watched = Arc::downgrade(&self.inner);
        let _ = vital::spawn("sentinel-remote-cache-gc", move || {
            loop {
                let Some(inner) = watched.upgrade() else {
                    return;
                };
                let root = inner
                    .remote_cache
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                if let Some(root) = root {
                    let swept = sentinel_cache::remote::sweep_store(
                        &root,
                        inner.remote_budget.load(Ordering::Relaxed),
                        sentinel_cache::gc::DEFAULT_PASS_WORK,
                        UnixMillis::now().0,
                    );
                    inner
                        .stats
                        .remote_cache_freed
                        .fetch_add(swept.bytes_freed, Ordering::Relaxed);
                    inner
                        .stats
                        .remote_cache_bytes
                        .store(swept.bytes, Ordering::Relaxed);
                    // A walk that stopped early saw only part of the store: its totals would understate every tenant.
                    if swept.complete
                        && let Err(e) = classes::report_remote_cache(&inner.store, &swept.repos)
                    {
                        tracing::warn!(
                            event = "remote_cache_usage_unreported",
                            error = %e,
                            "the remote cache store's per-tenant totals were not written; the previous figures stay"
                        );
                    }
                }
                drop(inner);
                thread::sleep(REMOTE_SWEEP_INTERVAL);
            }
        });
    }
    pub fn start(
        store: Arc<Store>,
        logs: Arc<LogStore>,
        objects: Arc<Objects>,
        identity: Identity,
        listen: SocketAddr,
    ) -> Result<Controller> {
        Self::start_on(store, logs, objects, identity, bind(listen)?)
    }

    /// Starts on a socket from [`bind`], so that a process can claim its address before it changes anything.
    pub fn start_on(
        store: Arc<Store>,
        logs: Arc<LogStore>,
        objects: Arc<Objects>,
        identity: Identity,
        listener: TcpListener,
    ) -> Result<Controller> {
        let session_cap = admission::session_cap(MAX_SESSIONS)?;
        if session_cap < MAX_SESSIONS {
            tracing::warn!(
                event = "session_cap_lowered",
                cap = session_cap,
                wanted = MAX_SESSIONS,
                needed = descriptors_needed(MAX_SESSIONS),
                "the open-files limit holds fewer worker sessions than the controller allows"
            );
        }
        let fingerprint = identity.fingerprint();
        let tls = tls::server(identity, Arc::new(Enrolled(Arc::clone(&store))))?;
        let reconcile_logs = Arc::clone(&logs);
        let reconciled = store
            .writer()
            .write(move |tx| {
                dispatch::reconcile_startup(tx, UnixMillis::steady(), Some(&reconcile_logs))
            })
            .map_err(|_| Error::Internal("startup reconciliation"))?;
        if let Some(kind) = reconciled.error {
            tracing::warn!(
                event = "startup_reconciliation_incomplete",
                failed = reconciled.failed,
                kind,
                "some attempts could not be settled at start; the dispatcher keeps trying them"
            );
        }
        let addr = listener.local_addr()?;
        let waker = listener.try_clone()?;
        let pending = admission::Pending::default();
        let wall = UnixMillis::now().0;
        // A failed read leaves every source a stranger until it connects, as before a restart was survivable.
        if let Ok(known) = store.read(|c| {
            sentinel_store::known_sources::load(c, wall, admission::KNOWN_TTL.as_millis() as i64)
        }) {
            pending.restore(
                known.into_iter().map(|(source, seen_ms)| {
                    (
                        source,
                        Duration::from_millis(
                            u64::try_from(wall.saturating_sub(seen_ms)).unwrap_or(0),
                        ),
                    )
                }),
                Instant::now(),
            );
        }
        let inner = Arc::new(Inner {
            me: std::sync::OnceLock::new(),
            source_apps: std::sync::OnceLock::new(),
            specs: SpecDesk::new(),
            source_key: Mutex::new(None),
            store,
            logs,
            objects,
            publications: Publications::default(),
            remote_budget: AtomicU64::new(sentinel_cache::remote::STORE_BUDGET_BYTES),
            snapshot_done: AtomicI64::new(-1),
            snapshot_resume: Mutex::new(None),
            maintenance: Default::default(),
            remote_cache: Mutex::new(None),
            tls,
            fleet: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(1),
            bell: Arc::default(),
            stop: AtomicBool::new(false),
            sessions: AtomicUsize::new(0),
            session_cap,
            pending,
            max_pending: AtomicUsize::new(MAX_PENDING),
            handshake_ms: AtomicU64::new(session::HANDSHAKE_DEADLINE.as_millis() as u64),
            stats: Stats::default(),
            revocations: Mutex::new((-1, -1)),
            warned: [AtomicI64::new(i64::MIN), AtomicI64::new(i64::MIN)],
            prefetch_at: Mutex::new(None),
            disk_asked_at: Mutex::new(None),
            cancel_hint: AtomicBool::new(false),
            deferred: Mutex::new(DeferredQueue::default()),
            next_deferred: AtomicU64::new(0),
            runners: std::sync::OnceLock::new(),
        });
        let _ = inner.me.set(Arc::downgrade(&inner));
        let acceptor = {
            let inner = Arc::clone(&inner);
            vital::spawn("sentinel-link-accept", move || {
                accept_loop(&inner, &listener)
            })?
        };
        let dispatcher = {
            let inner = Arc::clone(&inner);
            vital::spawn("sentinel-dispatch", move || inner.dispatch_loop())?
        };
        let maintainer = {
            let inner = Arc::clone(&inner);
            vital::spawn("sentinel-storage", move || inner.maintenance_loop())?
        };
        Ok(Controller {
            inner,
            addr,
            listener: waker,
            fingerprint,
            reconciled,
            acceptor: Some(acceptor),
            dispatcher: Some(dispatcher),
            maintainer: Some(maintainer),
        })
    }

    pub fn reconciled(&self) -> dispatch::Reconciled {
        self.reconciled
    }

    /// The most worker sessions admitted at once, as the open-files limit allows.
    pub fn session_cap(&self) -> usize {
        self.inner.session_cap
    }

    pub fn handle(&self) -> Handle {
        Handle(Arc::clone(&self.inner))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Network sources remembered as having authenticated a worker (restored from the store at start).
    pub fn known_sources(&self) -> usize {
        self.inner.pending.known()
    }

    pub fn fingerprint(&self) -> Digest {
        self.fingerprint
    }

    pub fn wake(&self) {
        self.inner.wake();
    }

    /// A cancel committed: push it to the workers holding its attempts on this wake, not their next beat.
    pub fn cancel_hint(&self) {
        self.inner.cancel_hint.store(true, Ordering::Release);
        self.inner.wake();
    }

    pub fn connected(&self) -> Vec<WorkerId> {
        self.inner
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .copied()
            .collect()
    }

    pub fn stats(&self) -> &Stats {
        &self.inner.stats
    }

    pub fn shutdown(mut self, timeout: Duration) -> bool {
        self.inner.stop.store(true, Ordering::Release);
        self.inner.wake();
        self.inner.wake_runners();
        wake_acceptor(&self.listener, self.addr);
        if let Some(handle) = self.acceptor.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.dispatcher.take() {
            let _ = handle.join();
        }
        {
            let (upkeep, changed) = &self.inner.maintenance;
            upkeep.lock().unwrap_or_else(|p| p.into_inner()).stopped = true;
            changed.notify_all();
        }
        let peers: Vec<Arc<Peer>> = self
            .inner
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect();
        for peer in peers {
            peer.sender.close();
        }
        let deadline = Instant::now() + timeout;
        let drained = loop {
            if self.inner.sessions.load(Ordering::Acquire) == 0 {
                break true;
            }
            if Instant::now() >= deadline {
                break false;
            }
            thread::sleep(Duration::from_millis(5));
        };
        // Last: a pass that waits for a backup must not keep the workers from hearing that the controller leaves.
        if let Some(handle) = self.maintainer.take() {
            let _ = handle.join();
        }
        drained
    }
}

/// Listens on `listen`. An address this host does not have yet, such as a VPN's before its interface is up at
/// boot, is listened on all the same: the kernel serves it from the moment it exists.
pub fn bind(listen: SocketAddr) -> std::io::Result<TcpListener> {
    match TcpListener::bind(listen) {
        #[cfg(target_os = "linux")]
        Err(error) if error.kind() == std::io::ErrorKind::AddrNotAvailable => {
            tracing::warn!(
                event = "link_address_absent",
                addr = %listen,
                "no interface of this host has the link's address yet; workers can connect once one does"
            );
            bind_absent(listen)
        }
        bound => bound,
    }
}

#[cfg(target_os = "linux")]
fn bind_absent(listen: SocketAddr) -> std::io::Result<TcpListener> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    const BACKLOG: libc::c_int = 1024;
    let check = |code: libc::c_int| {
        (code == 0)
            .then_some(())
            .ok_or_else(std::io::Error::last_os_error)
    };
    let (family, level, freebind) = match listen {
        SocketAddr::V4(_) => (libc::AF_INET, libc::IPPROTO_IP, libc::IP_FREEBIND),
        SocketAddr::V6(_) => (libc::AF_INET6, libc::IPPROTO_IPV6, libc::IPV6_FREEBIND),
    };
    // SAFETY: a plain system call without pointers.
    let fd = unsafe { libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and nothing else owns it.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let on: libc::c_int = 1;
    for (level, name) in [(libc::SOL_SOCKET, libc::SO_REUSEADDR), (level, freebind)] {
        // SAFETY: the option value is a live `c_int` and its size is passed with it.
        check(unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&raw const on).cast(),
                size_of_val(&on) as libc::socklen_t,
            )
        })?;
    }
    check(match listen {
        SocketAddr::V4(v4) => {
            let addr = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from(*v4.ip()).to_be(),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: `addr` is a live, fully set address of the length passed.
            unsafe {
                libc::bind(
                    socket.as_raw_fd(),
                    (&raw const addr).cast(),
                    size_of_val(&addr) as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let addr = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            // SAFETY: `addr` is a live, fully set address of the length passed.
            unsafe {
                libc::bind(
                    socket.as_raw_fd(),
                    (&raw const addr).cast(),
                    size_of_val(&addr) as libc::socklen_t,
                )
            }
        }
    })?;
    // SAFETY: a plain system call on a descriptor this function owns.
    check(unsafe { libc::listen(socket.as_raw_fd(), BACKLOG) })?;
    Ok(TcpListener::from(socket))
}

/// Ends a blocked `accept`. Connecting would not do on Linux: the address may be one this host does not have yet.
#[cfg(target_os = "linux")]
fn wake_acceptor(listener: &TcpListener, _: SocketAddr) {
    use std::os::fd::AsRawFd;
    // SAFETY: a plain system call on a descriptor that `listener` keeps open.
    unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) };
}

#[cfg(not(target_os = "linux"))]
fn wake_acceptor(_: &TcpListener, addr: SocketAddr) {
    let _ = TcpStream::connect_timeout(&addr, Duration::from_secs(1));
}

fn accept_loop(inner: &Arc<Inner>, listener: &TcpListener) {
    let mut failures = 0u32;
    loop {
        let accepted = listener.accept();
        if inner.stop.load(Ordering::Acquire) {
            return;
        }
        let (socket, addr) = match accepted {
            Ok(accepted) => {
                failures = 0;
                accepted
            }
            Err(error) => {
                if !admission::accept_error_is_peer_local(&error) {
                    thread::sleep(admission::accept_backoff(failures));
                    failures = failures.saturating_add(1);
                }
                continue;
            }
        };
        let ip = address::canonical(addr.ip());
        if inner.sessions.load(Ordering::Acquire) >= inner.session_cap
            || !inner.pending.enter(
                ip,
                inner.max_pending.load(Ordering::Relaxed),
                Instant::now(),
            )
        {
            inner.stats.shed.fetch_add(1, Ordering::Relaxed);
            drop(socket);
            continue;
        }
        inner.sessions.fetch_add(1, Ordering::AcqRel);
        let session = Arc::clone(inner);
        let spawned = thread::Builder::new()
            .name("sentinel-link-session".into())
            .spawn(move || {
                session.serve(socket, addr);
                session.sessions.fetch_sub(1, Ordering::AcqRel);
            });
        if spawned.is_err() {
            inner.pending.leave(ip);
            inner.sessions.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

#[derive(Clone)]
pub struct Handle(Arc<Inner>);

impl Handle {
    pub fn wake(&self) {
        self.0.wake();
    }

    /// An upload of `extra` bytes was refused for the tenant. When its own hard threshold is what the upload
    /// would pass, the tenant's caches give way first, so a retry once its workers reported the removal is
    /// admitted; a refusal from the deployment quota alone takes nothing from it.
    pub fn upload_refused(&self, tenant: TenantId, extra: u64) {
        let deployment = self.0.objects.deployment();
        let Ok(standing) = self
            .0
            .store
            .read(|c| retention::standing(c, &deployment, tenant))
        else {
            return;
        };
        if standing.hard_bytes > 0 && standing.used.saturating_add(extra) > standing.hard_bytes {
            self.0.evict_remote_cache(tenant);
        }
    }

    pub fn cancel_hint(&self) {
        self.0.cancel_hint.store(true, Ordering::Release);
        self.0.wake();
    }

    pub fn stats(&self) -> &Stats {
        &self.0.stats
    }

    /// The configured order of the free workers.
    pub fn placement_order(&self) -> PlacementOrder {
        self.0.placement_order()
    }

    /// The free workers in the order the next placement round uses, each with its approved priority,
    /// its expected finish and the first factor that puts it ahead of the next. It answers "why this
    /// host before that one"; whether a worker may take a given job is hard admission, explained per
    /// job by the queue's wait reasons.
    pub fn placement_ranking(&self) -> Vec<Ranked> {
        self.0.placement_ranking()
    }

    pub fn connected(&self) -> Vec<WorkerId> {
        self.0
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .copied()
            .collect()
    }

    pub fn transport(&self, worker: WorkerId) -> Option<TransportStats> {
        let peer = self
            .0
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&worker)
            .cloned()?;
        peer.transport
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn disconnect(&self, worker: WorkerId) -> bool {
        let peer = self
            .0
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&worker)
            .cloned();
        match peer {
            Some(peer) => {
                peer.sender.close();
                true
            }
            None => false,
        }
    }

    /// The live session of `worker`, if it has one.
    pub fn session(&self, worker: WorkerId) -> Option<Session> {
        let peer = self
            .0
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&worker)
            .cloned()?;
        Some(Session {
            source: peer.addr.ip(),
            ready: peer.cpu_millis > 0,
            missing_images: peer
                .missing_images
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
        })
    }
}

/// What the controller sees of one connected worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// The address it connects from.
    pub source: IpAddr,
    /// Whether it can run jobs: a worker whose runtime does not work states no capacity.
    pub ready: bool,
    /// Images it needs beside those that jobs name, and could not fetch or prepare at its last try.
    pub missing_images: Vec<String>,
}

impl std::fmt::Debug for Controller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Controller")
            .field("addr", &self.addr)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sweep that saw the revocation ran before the session was in the fleet, and it looks for it no more.
    #[test]
    fn a_worker_revoked_between_its_admission_and_its_registration_keeps_no_session() {
        use sentinel_protocol::negotiate::{Arch, Capabilities, SUPPORTED_MAX, SUPPORTED_MIN};
        use sentinel_store::{
            Durability,
            auth::Authority,
            tenancy::{self, PoolKind},
        };

        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
        let pool = PoolId::new();
        let secret = store
            .writer()
            .write(move |tx| {
                let now = UnixMillis::now();
                tenancy::create_pool(
                    tx,
                    Authority::HostLocal,
                    pool,
                    "builders",
                    PoolKind::Shared,
                    now,
                )?;
                workers::issue_enrollment(tx, Authority::HostLocal, pool, 60_000, now)
            })
            .unwrap()
            .secret;
        let (worker, identity) = (WorkerId::new(), Identity::generate("w").unwrap());
        crate::testing::enroll(&store, &secret, worker, &identity).unwrap();
        let controller = Controller::start(
            Arc::clone(&store),
            Arc::new(LogStore::open(dir.path().join("logs")).unwrap()),
            Arc::new(Objects::open(dir.path().join("objects")).unwrap()),
            Identity::generate("controller").unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();

        // Registration needs the fleet, so the session stops between its admission and there.
        let fleet = controller.inner.fleet.lock().unwrap();
        let endpoint = controller.local_addr().into();
        let client = crate::tls::client(identity, controller.fingerprint()).unwrap();
        let link = thread::spawn(move || {
            session::connect(
                &endpoint,
                &Default::default(),
                &client,
                worker,
                Hello {
                    protocol_min: SUPPORTED_MIN,
                    protocol_max: SUPPORTED_MAX,
                    capabilities: Capabilities::REQUIRED.union(Capabilities::OS_LINUX),
                    arch: Arch::X86_64,
                    software: "test".into(),
                },
                Capacity::default(),
            )
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while controller.stats().admitted.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "the worker was never admitted");
            thread::sleep(Duration::from_millis(1));
        }
        store
            .writer()
            .write(move |tx| workers::revoke(tx, Authority::HostLocal, worker, UnixMillis::now()))
            .unwrap();
        *controller.inner.revocations.lock().unwrap() = store.read(dispatch::revocations).unwrap();
        drop(fleet);

        let ended = || controller.stats().sessions_ended.load(Ordering::SeqCst) == 1;
        let deadline = Instant::now() + session::HEARTBEAT_DEADLINE / 3;
        while !ended() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(ended(), "the revoked worker still holds its session");
        assert!(link.join().unwrap().is_err());
    }

    #[test]
    fn only_an_unreachable_remote_is_asked_again_for_a_checkout() {
        use sentinel_git::{Cause, Error as Git};
        let remote = |cause| Git::Remote {
            cause,
            what: String::new(),
        };
        for again in [
            remote(Cause::Network),
            Git::Timeout("git ls-remote"),
            Git::Io(std::io::Error::other("disk")),
        ] {
            assert_eq!(checkout_fault(&again), SpecFault::Transient, "{again:?}");
        }
        for final_ in [
            remote(Cause::Auth),
            remote(Cause::RefMissing),
            remote(Cause::Other),
            Git::Preparation(String::new()),
        ] {
            assert_eq!(checkout_fault(&final_), SpecFault::Refused, "{final_:?}");
        }
    }

    fn size(cpu_millis: i64, memory_bytes: i64, disk_bytes: i64) -> dispatch::Capacity {
        dispatch::Capacity {
            cpu_millis,
            memory_bytes,
            disk_bytes,
        }
    }

    #[test]
    fn the_default_store_budget_is_a_tenth_of_the_disk_within_the_shared_bounds() {
        const GIB: u64 = 1 << 30;
        assert_eq!(default_remote_cache_budget(0), GIB);
        assert_eq!(default_remote_cache_budget(100 * GIB), 10 * GIB);
        assert_eq!(
            default_remote_cache_budget(u64::MAX),
            sentinel_cache::gc::MAX_BUDGET_BYTES
        );
    }

    #[test]
    fn reach_is_what_every_other_worker_of_the_pool_can_hold() {
        let (pool, other) = (PoolId::new(), PoolId::new());
        let reach = Reach::of([
            (pool, size(2_500, 2, 64)),
            (pool, size(5_000, 8, i64::MAX)),
            (other, size(64_000, 64, 64)),
            (pool, size(7_000, 16, 256)),
        ]);
        assert_eq!(reach.elsewhere(3, pool), Some(size(5_000, 8, i64::MAX)));
        assert_eq!(reach.elsewhere(0, pool), Some(size(7_000, 16, i64::MAX)));
        assert_eq!(reach.elsewhere(1, pool), Some(size(7_000, 16, 256)));
        assert_eq!(reach.elsewhere(2, other), None);
    }

    fn message(id: u64, attempt: AttemptId, what: Deferred) -> DeferredMessage {
        DeferredMessage {
            id,
            worker: WorkerId::new(),
            attempt,
            fence: Fence(1),
            what,
            since: Instant::now(),
        }
    }

    fn report() -> Deferred {
        Deferred::Report {
            event: Event::Passed,
            summary: None,
        }
    }

    #[test]
    fn deferred_messages_keep_their_order_protect_their_attempt_and_are_bounded() {
        let (a, b) = (AttemptId::new(), AttemptId::new());
        let mut queue = DeferredQueue::default();
        assert!(queue.push(message(1, a, Deferred::Ack)));
        assert!(queue.holds(a) && !queue.holds(b));
        assert_eq!(queue.attempts(), HashSet::from([a]));
        assert!(queue.push(message(2, a, report())));
        assert!(queue.push(message(3, b, report())));
        assert_eq!(queue.attempts(), HashSet::from([a, b]));
        assert_eq!(queue.head().map(|m| m.id), Some(1));
        queue.settle(2);
        assert_eq!(queue.head().map(|m| m.id), Some(1));
        queue.settle(1);
        assert_eq!(queue.head().map(|m| m.id), Some(2));
        queue.settle(2);
        queue.settle(3);
        assert!(queue.head().is_none() && !queue.holds(a));
        for id in 0..MAX_DEFERRED as u64 {
            assert!(queue.push(message(id, AttemptId::new(), report())));
        }
        assert!(!queue.push(message(u64::MAX, a, report())));
    }

    use sentinel_store::Error as StoreError;

    fn queue() -> Mutex<DeferredQueue> {
        Mutex::new(DeferredQueue::default())
    }

    fn ids(queue: &Mutex<DeferredQueue>) -> Vec<u64> {
        let q = queue.lock().unwrap();
        q.items.iter().map(|m| m.id).collect()
    }

    #[test]
    fn a_transient_store_error_keeps_the_message_and_a_stale_one_drops_it() {
        let errors: [fn() -> StoreError; 3] = [
            || StoreError::WriterUnavailable,
            || StoreError::WriteAmbiguous,
            || StoreError::Overloaded,
        ];
        for error in errors {
            let q = queue();
            let m = message(1, AttemptId::new(), report());
            let got = receive_with(&q, &m, |_| Err(error()));
            assert!(
                matches!(got, Received::Transient { kept: true, .. }),
                "{:?} is kept",
                error()
            );
            assert_eq!(ids(&q), vec![1]);
        }
        let q = queue();
        let got = receive_with(&q, &message(1, AttemptId::new(), report()), |_| {
            Err(StoreError::InvalidInput("stale"))
        });
        assert!(matches!(got, Received::Stale));
        assert!(ids(&q).is_empty(), "a stale message is not kept");
    }

    #[test]
    fn a_refused_report_is_retried_once_and_shields_its_attempt_until_then() {
        let q = queue();
        let (a, other) = (AttemptId::new(), AttemptId::new());
        let m = message(1, a, report());
        let got = receive_with(&q, &m, |_| Err(StoreError::WriterUnavailable));
        assert!(matches!(got, Received::Transient { kept: true, .. }));
        let due = |attempts: &[AttemptId]| -> Vec<(AttemptId, RunId, JobId)> {
            attempts
                .iter()
                .map(|&a| (a, RunId::new(), JobId::new()))
                .collect()
        };
        let mut sweep = due(&[a, other]);
        shield(&mut sweep, &q.lock().unwrap().attempts());
        assert_eq!(
            sweep.iter().map(|d| d.0).collect::<Vec<_>>(),
            vec![other],
            "only the attempt with a waiting verdict is shielded"
        );
        let got = receive_with(&q, &message(2, a, report()), |_| {
            panic!("a copy must not reach the store")
        });
        assert!(matches!(got, Received::Copy));
        assert_eq!(ids(&q), vec![1]);
        let next = Deferred::Report {
            event: Event::FinalizationStarted,
            summary: None,
        };
        let got = receive_with(&q, &message(3, a, next), |_| {
            panic!("a later event waits behind the one already queued")
        });
        assert!(matches!(got, Received::Queued { kept: true }));
        assert_eq!(ids(&q), vec![1, 3]);
        let applied = std::cell::RefCell::new(Vec::new());
        let seen = std::cell::RefCell::new(0);
        retry_with(
            &q,
            DEFERRED_MAX_AGE,
            |m| {
                applied.borrow_mut().push(m.id);
                Ok(())
            },
            |_, r| {
                assert!(matches!(r, Retried::Applied));
                *seen.borrow_mut() += 1;
            },
        );
        assert_eq!(
            *applied.borrow(),
            vec![1, 3],
            "the queued later event follows it"
        );
        assert_eq!(*seen.borrow(), 2);
        assert!(ids(&q).is_empty());
        let mut sweep = due(&[a]);
        shield(&mut sweep, &q.lock().unwrap().attempts());
        assert_eq!(sweep.len(), 1, "settled: the lease owns it again");
    }

    #[test]
    fn retries_keep_arrival_order_and_stop_at_a_store_that_is_still_down() {
        let q = queue();
        let a = AttemptId::new();
        let got = receive_with(&q, &message(1, a, Deferred::Ack), |_| {
            Err(StoreError::WriteAmbiguous)
        });
        assert!(matches!(got, Received::Transient { kept: true, .. }));
        let got = receive_with(&q, &message(2, a, report()), |_| {
            panic!("a report must wait for the acknowledgement before it")
        });
        assert!(matches!(got, Received::Queued { kept: true }));
        assert_eq!(ids(&q), vec![1, 2]);
        let calls = std::cell::RefCell::new(Vec::new());
        let transient = std::cell::RefCell::new(0);
        retry_with(
            &q,
            DEFERRED_MAX_AGE,
            |m| {
                calls.borrow_mut().push(m.id);
                Err(StoreError::Overloaded)
            },
            |_, r| {
                if matches!(r, Retried::Transient(_)) {
                    *transient.borrow_mut() += 1;
                }
            },
        );
        assert_eq!(*calls.borrow(), vec![1]);
        assert_eq!(*transient.borrow(), 1);
        assert_eq!(ids(&q), vec![1, 2]);
        retry_with(
            &q,
            DEFERRED_MAX_AGE,
            |m| {
                calls.borrow_mut().push(m.id);
                Ok(())
            },
            |_, _| {},
        );
        assert_eq!(*calls.borrow(), vec![1, 1, 2]);
        assert!(ids(&q).is_empty());
    }

    #[test]
    fn a_deferred_ack_is_shielded_from_lapse_and_stop_confirmation() {
        let q = queue();
        let (a, other) = (AttemptId::new(), AttemptId::new());
        let got = receive_with(&q, &message(1, a, Deferred::Ack), |_| {
            Err(StoreError::WriterUnavailable)
        });
        assert!(matches!(got, Received::Transient { kept: true, .. }));
        let mut due = vec![
            (a, RunId::new(), JobId::new()),
            (other, RunId::new(), JobId::new()),
        ];
        shield(&mut due, &q.lock().unwrap().attempts());
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].0, other);
        let mut stop = vec![a, other];
        shield_stop(&mut stop, &q.lock().unwrap().attempts());
        assert_eq!(stop, vec![other]);
    }

    #[test]
    fn a_retried_message_that_turns_out_stale_is_settled_as_stale() {
        let q = queue();
        let a = AttemptId::new();
        let _ = receive_with(&q, &message(1, a, report()), |_| {
            Err(StoreError::WriteAmbiguous)
        });
        let outcomes = std::cell::RefCell::new(Vec::new());
        retry_with(
            &q,
            DEFERRED_MAX_AGE,
            |_| Err(StoreError::InvalidInput("stale")),
            |m, r| {
                outcomes
                    .borrow_mut()
                    .push((m.attempt == a, matches!(r, Retried::Stale)))
            },
        );
        assert_eq!(*outcomes.borrow(), vec![(true, true)]);
        assert!(ids(&q).is_empty());
    }

    #[test]
    fn a_message_past_its_retry_window_is_dropped_unapplied() {
        let q = queue();
        let _ = receive_with(&q, &message(1, AttemptId::new(), report()), |_| {
            Err(StoreError::WriterUnavailable)
        });
        let aged = std::cell::RefCell::new(0);
        retry_with(
            &q,
            Duration::ZERO,
            |_| panic!("an aged message must not be applied"),
            |_, r| {
                if matches!(r, Retried::Aged) {
                    *aged.borrow_mut() += 1;
                }
            },
        );
        assert_eq!(*aged.borrow(), 1);
        assert!(ids(&q).is_empty());
    }

    #[test]
    fn a_full_queue_refuses_the_next_transient_message() {
        let q = queue();
        for id in 0..MAX_DEFERRED as u64 {
            let got = receive_with(&q, &message(id, AttemptId::new(), report()), |_| {
                Err(StoreError::WriterUnavailable)
            });
            assert!(matches!(got, Received::Transient { kept: true, .. }));
        }
        let got = receive_with(&q, &message(u64::MAX, AttemptId::new(), report()), |_| {
            Err(StoreError::WriterUnavailable)
        });
        assert!(matches!(got, Received::Transient { kept: false, .. }));
        assert_eq!(ids(&q).len(), MAX_DEFERRED);
    }

    fn standing(cpu_millis: i64, committed_millis: i64, cache_bytes: i64) -> Standing {
        Standing {
            cpu_millis,
            memory_bytes: 8 << 30,
            committed_millis,
            cache_bytes,
        }
    }

    #[test]
    fn measured_load_is_busy_cores_over_the_sampling_window() {
        assert_eq!(busy_millis(0), 0);
        assert_eq!(busy_millis(100_000_000), 1_000);
        assert_eq!(busy_millis(800_000_000), 8_000);
        assert_eq!(busy_millis(-5), 0);
    }

    #[test]
    fn the_sweep_ranks_workers_by_expected_finish() {
        let idle = standing(8_000, 0, 0);
        // A host with spare cores is slowed only by sharing; the idle one finishes first.
        assert!(rank(idle) < rank(standing(8_000, 4_000, 0)));
        // The same absolute commitment hurts the smaller host more.
        assert!(rank(standing(16_000, 8_000, 0)) < rank(standing(8_000, 8_000, 0)));
        // At equal finish the smaller worker goes first, keeping the larger one free.
        assert!(rank(standing(2_500, 0, 0)) < rank(idle));
        let mut bigger_memory = idle;
        bigger_memory.memory_bytes += 1;
        assert!(rank(idle) < rank(bigger_memory));
    }

    #[test]
    fn a_warm_cache_offsets_sharing_but_never_an_oversubscribed_host() {
        let idle = standing(8_000, 0, 0);
        // Warm and half busy still finishes before cold and idle...
        assert!(rank(standing(8_000, 4_000, 4 << 30)) < rank(idle));
        // ...and so does warm and full to the last core, since the job still gets a core of its own...
        assert!(rank(standing(8_000, 7_000, 4 << 30)) < rank(idle));
        // ...but once the job would oversubscribe the host, no amount of cache wins.
        assert!(rank(idle) < rank(standing(8_000, 8_000, 1 << 50)));
        assert!(rank(idle) < rank(standing(8_000, 20_000, 1 << 50)));
        // The credit is bounded by the warm size and saturates.
        assert!(rank(standing(8_000, 0, 1 << 30)) < rank(idle));
        assert!(rank(standing(8_000, 0, 4 << 30)) < rank(standing(8_000, 0, 1 << 30)));
        assert_eq!(
            expected_finish_ns(standing(8_000, 0, 4 << 30)),
            expected_finish_ns(standing(8_000, 0, i64::MAX))
        );
    }

    /// A valid identifier whose order is `n`'s.
    fn wrk(n: u8) -> WorkerId {
        let mut bytes = [0u8; 16];
        bytes[0] = n;
        bytes[6] = 0x40;
        bytes[8] = 0x80;
        WorkerId::from_bytes(bytes).unwrap()
    }

    fn order_of(order: PlacementOrder, entries: &[(WorkerId, i32, Standing)]) -> Vec<WorkerId> {
        ranking(order, entries)
            .into_iter()
            .map(|r| r.worker)
            .collect()
    }

    #[test]
    fn the_default_order_ignores_priority() {
        let idle = standing(8_000, 0, 0);
        let busy = standing(8_000, 4_000, 0);
        let entries = [(wrk(1), 100, busy), (wrk(2), -100, idle)];
        assert_eq!(
            order_of(PlacementOrder::Fastest, &entries),
            vec![wrk(2), wrk(1)],
            "the fastest eligible host goes first however it is ranked by the operator"
        );
        let ranked = ranking(PlacementOrder::Fastest, &entries);
        assert_eq!(ranked[0].ahead_because, Some(OrderFactor::ExpectedFinish));
        assert_eq!(ranked[1].ahead_because, None);
    }

    #[test]
    fn priority_overrides_speed_and_falls_back_to_speed_within_a_priority() {
        let idle = standing(8_000, 0, 0);
        let busy = standing(8_000, 4_000, 0);
        let entries = [
            (wrk(1), 0, idle),
            (wrk(2), 10, busy),
            (wrk(3), 10, idle),
            (wrk(4), -5, idle),
        ];
        let ranked = ranking(PlacementOrder::Priority, &entries);
        assert_eq!(
            ranked.iter().map(|r| r.worker).collect::<Vec<_>>(),
            vec![wrk(3), wrk(2), wrk(1), wrk(4)]
        );
        assert_eq!(
            ranked.iter().map(|r| r.ahead_because).collect::<Vec<_>>(),
            vec![
                Some(OrderFactor::ExpectedFinish),
                Some(OrderFactor::Priority),
                Some(OrderFactor::Priority),
                None
            ],
            "the busy priority-10 host is ahead of the idle neutral one because of priority, not speed"
        );
        assert_eq!(ranked[1].priority, 10);
        assert!(ranked[1].expected_finish_ns > ranked[2].expected_finish_ns);
    }

    #[test]
    fn equal_priority_and_finish_go_to_the_smaller_worker_then_the_identifier() {
        let small = standing(2_500, 0, 0);
        let large = standing(8_000, 0, 0);
        let order = PlacementOrder::Priority;
        // The smaller worker is first among equals, whatever the input order.
        for entries in [
            [(wrk(1), 7, large), (wrk(2), 7, small)],
            [(wrk(2), 7, small), (wrk(1), 7, large)],
        ] {
            let ranked = ranking(order, &entries);
            assert_eq!(ranked[0].worker, wrk(2));
            assert_eq!(ranked[0].ahead_because, Some(OrderFactor::BestFit));
        }
        let twins = [(wrk(9), 7, small), (wrk(3), 7, small)];
        let ranked = ranking(order, &twins);
        assert_eq!(ranked[0].worker, wrk(3));
        assert_eq!(ranked[0].ahead_because, Some(OrderFactor::Identity));
    }

    #[test]
    fn the_priority_bounds_order_without_overflow() {
        let idle = standing(8_000, 0, 0);
        let entries = [
            (wrk(1), -100, idle),
            (wrk(2), 100, idle),
            (wrk(3), i32::MIN, idle),
        ];
        assert_eq!(
            order_of(PlacementOrder::Priority, &entries),
            vec![wrk(2), wrk(1), wrk(3)]
        );
    }

    #[test]
    fn extreme_inputs_rank_without_overflow() {
        let huge = standing(i64::MAX, i64::MAX, i64::MAX);
        let tiny = standing(0, i64::MAX, i64::MIN);
        assert!(expected_finish_ns(huge) > 0);
        assert_eq!(expected_finish_ns(tiny), i64::MAX);
        assert!(rank(huge) < rank(tiny));
    }

    /// The ordering step of one placement round (the sort key of every free worker, then the sort) at
    /// the fleet size of `tests/fleet_sessions.rs`. Ignored because it measures time:
    /// `cargo test --release -p sentinel-link --lib ranking_cost -- --ignored --nocapture`.
    #[test]
    #[ignore = "ordering cost: cargo test --release -p sentinel-link --lib ranking_cost -- --ignored --nocapture"]
    fn ranking_cost_stays_microseconds_for_a_hundred_and_a_thousand_workers() {
        for (workers, bound_us) in [(100usize, 40u128), (1_000, 500)] {
            let entries: Vec<(WorkerId, i32, Standing)> = (0..workers)
                .map(|i| {
                    let n = i as i64;
                    let key = u32::try_from(i).unwrap().to_be_bytes();
                    let mut bytes = [0u8; 16];
                    bytes[..4].copy_from_slice(&key);
                    bytes[6] = 0x40;
                    bytes[8] = 0x80;
                    (
                        WorkerId::from_bytes(bytes).unwrap(),
                        i32::try_from(i % 7).unwrap() - 3,
                        standing(2_000 + (n % 5) * 2_000, (n % 9) * 500, (n % 4) * (1 << 30)),
                    )
                })
                .collect();
            for order in [PlacementOrder::Fastest, PlacementOrder::Priority] {
                let rounds = 200u32;
                let start = std::time::Instant::now();
                for _ in 0..rounds {
                    std::hint::black_box(ranking(order, std::hint::black_box(&entries)));
                }
                let per_round = start.elapsed() / rounds;
                println!(
                    "ranking_cost workers={workers} order={} per_round_ns={}",
                    order.as_str(),
                    per_round.as_nanos()
                );
                assert!(
                    per_round.as_micros() < bound_us,
                    "ordering {workers} workers took {per_round:?} per round"
                );
            }
        }
    }

    #[test]
    fn the_spec_desk_serves_a_burst_past_its_resolver_bound_in_order() {
        let desk = std::sync::Arc::new(SpecDesk::<usize>::new());
        let worker = WorkerId::new();
        let keys: Vec<(WorkerId, AttemptId)> =
            (0..20).map(|_| (worker, AttemptId::new())).collect();
        let mut starts = 0;
        for (i, key) in keys.iter().enumerate() {
            match desk.submit(*key, i) {
                Submitted::Start => starts += 1,
                Submitted::Queued => {}
                other => panic!("request {i} was {other:?}"),
            }
        }
        assert_eq!(starts, SPEC_RESOLVERS);
        assert_eq!(desk.submit(keys[3], 99), Submitted::Duplicate);
        let running = std::sync::Arc::new(AtomicUsize::new(0));
        let peak = std::sync::Arc::new(AtomicUsize::new(0));
        let served = std::sync::Arc::new(Mutex::new(Vec::new()));
        let threads: Vec<_> = (0..starts)
            .map(|_| {
                let (desk, running, peak, served) = (
                    std::sync::Arc::clone(&desk),
                    std::sync::Arc::clone(&running),
                    std::sync::Arc::clone(&peak),
                    std::sync::Arc::clone(&served),
                );
                thread::spawn(move || {
                    let mut done = None;
                    while let Some((key, i)) = desk.next(done.take()) {
                        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        thread::sleep(Duration::from_millis(5));
                        served.lock().unwrap().push(i);
                        running.fetch_sub(1, Ordering::SeqCst);
                        done = Some(key);
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let mut served = served.lock().unwrap().clone();
        served.sort_unstable();
        assert_eq!(served, (0..20).collect::<Vec<_>>());
        assert!(peak.load(Ordering::SeqCst) <= SPEC_RESOLVERS);
        assert_eq!(desk.submit(keys[3], 3), Submitted::Start);
        let desk = SpecDesk::<()>::new();
        for _ in 0..dispatch::MAX_HELD_ATTEMPTS {
            assert_ne!(desk.submit((worker, AttemptId::new()), ()), Submitted::Full);
        }
        assert_eq!(desk.submit((worker, AttemptId::new()), ()), Submitted::Full);
        assert_ne!(
            desk.submit((WorkerId::new(), AttemptId::new()), ()),
            Submitted::Full
        );
    }

    #[test]
    fn equal_largest_workers_hold_nothing_exclusive() {
        let pool = PoolId::new();
        let reach = Reach::of([(pool, size(7_000, 16, 256)), (pool, size(7_000, 16, 256))]);
        assert_eq!(reach.elsewhere(0, pool), Some(size(7_000, 16, 256)));
        assert_eq!(reach.elsewhere(1, pool), Some(size(7_000, 16, 256)));
    }
}
