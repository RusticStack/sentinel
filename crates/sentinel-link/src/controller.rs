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
    collections::HashMap,
    net::{IpAddr, SocketAddr, TcpListener},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_auth::secret::Digest;
use sentinel_core::{AttemptId, JobId, PoolId, RunId, TenantId, UnixMillis, WorkerId, vital};
use sentinel_github::apps::Apps;
use sentinel_protocol::negotiate::Profile;
use sentinel_store::{
    Store, classes, dispatch, logs::LogStore, objects::Objects, retention, settings::PlacementOrder,
};

use crate::{
    Error, Result, admission,
    identity::Identity,
    session::{self, Sender, TransportStats},
    tls,
};

mod deferred;
mod demand;
mod dispatcher;
mod handler;
mod listener;
mod placement;
mod publications;
mod publishing;
mod runners;
mod specs;
mod upkeep;

use deferred::DeferredQueue;
use dispatcher::Bell;
pub use dispatcher::RECONCILE_INTERVAL;
pub use handler::OFFER_WINDOW_MS;
pub use listener::bind;
use listener::{Enrolled, accept_loop, wake_acceptor};
pub use placement::{OrderFactor, PREFETCH_INTERVAL, Ranked};
use publications::Publications;
use specs::{SpecDesk, SpecRequest};
use upkeep::Upkeep;
pub use upkeep::{REMOTE_SWEEP_INTERVAL, StoragePolicy, default_remote_cache_budget};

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

struct Peer {
    sender: Sender,
    addr: SocketAddr,
    pool: PoolId,
    generation: u64,
    /// When the session began, by the steady clock.
    since: UnixMillis,
    cpu_millis: i64,
    memory_bytes: i64,
    disk_bytes: AtomicI64,
    load_ns: AtomicI64,
    cache_bytes: AtomicI64,
    /// The machine identity from the worker's profile; identities sharing one are one physical host.
    host: Mutex<Option<[u8; 16]>>,
    /// The last profile the store has, without its load.
    stated: Mutex<Option<Profile>>,
    /// The newest profile, while the store could not take it.
    unstated: Mutex<Option<(Profile, session::Capacity)>>,
    /// It did not take the last offer. It gets no other before its next beat, so that a worker which is short of disk or
    /// about to stop is not asked again and again.
    declined: AtomicBool,
    /// Whether the session has stated the profile placement reads; set by the `profiled` handler.
    profiled: AtomicBool,
    seen_recorded_ms: AtomicI64,
    fingerprint: Digest,
    arch: sentinel_protocol::negotiate::Arch,
    protocol: sentinel_protocol::negotiate::ProtocolVersion,
    transport: Mutex<Option<TransportStats>>,
    missing_images: Mutex<Vec<String>>,
    logging: Mutex<HashMap<AttemptId, (RunId, JobId)>>,
    bulk: Mutex<Option<Sender>>,
    prefetch_sent: Mutex<Option<Vec<String>>>,
    /// What the worker was told of other people's root on its machine. Absent until the first word after the welcome.
    exposed_sent: Mutex<Option<bool>>,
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
    demand: demand::Demand,
    pace: Arc<sentinel_cache::remote::Pace>,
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
    /// The release of this controller that the workers follow to.
    release: std::sync::OnceLock<sentinel_protocol::update::Version>,
    followed_at: Mutex<Instant>,
    cancel_hint: AtomicBool,
    deferred: Mutex<DeferredQueue>,
    next_deferred: AtomicU64,
    waiting_bytes: Arc<AtomicUsize>,
    /// Wakes the runner-mode thread, once the deployment serves runner mode.
    runners: std::sync::OnceLock<runners::Desk>,
}

const WARN_INTERVAL_MS: i64 = 60_000;

/// How long a start waits for a disk that does not answer.
const START_WAIT: Duration = Duration::from_secs(60);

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

    fn source_apps(&self) -> Apps {
        self.source_apps.get().cloned().unwrap_or_default()
    }
}

/// Settles what ended while no controller ran. A disk that stands still makes it wait: giving up would leave the workers
/// without a controller for even longer.
fn reconcile(store: &Store, logs: &Arc<LogStore>) -> Result<dispatch::Reconciled> {
    let deadline = Instant::now() + START_WAIT;
    loop {
        let (leases, logs) = (Arc::clone(store.leases()), Arc::clone(logs));
        let reconciled = store.writer().write(move |tx| {
            dispatch::reconcile_startup(tx, &leases, UnixMillis::steady(), Some(&logs))
        });
        match reconciled {
            Ok(reconciled) => return Ok(reconciled),
            Err(e) if e.is_transient() && Instant::now() < deadline => {}
            Err(_) => return Err(Error::Internal("startup reconciliation")),
        }
    }
}

impl Inner {
    fn peer(&self, worker: WorkerId) -> Option<Arc<Peer>> {
        self.fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&worker)
            .cloned()
    }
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
    releaser: thread::JoinHandle<()>,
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
    /// Has the workers follow to `version`, after `rest`. This controller runs it, and hands out its signed packages.
    pub fn set_release(&self, version: sentinel_protocol::update::Version, rest: Duration) {
        *self
            .inner
            .followed_at
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Instant::now() + rest;
        let _ = self.inner.release.set(version);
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
                    if swept.complete {
                        if let Err(e) = classes::report_remote_cache(&inner.store, &swept.repos) {
                            tracing::warn!(
                                event = "remote_cache_usage_unreported",
                                error = %e,
                                "the remote cache store's per-tenant totals were not written; the previous figures stay"
                            );
                        }
                        inner.objects.set_shared_cache(swept.repos);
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
        store.leases().suspend();
        let reconciled = reconcile(&store, &logs)?;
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
        // A failed read leaves every source a stranger until it connects.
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
            demand: demand::Demand::default(),
            pace: Arc::default(),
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
            release: std::sync::OnceLock::new(),
            followed_at: Mutex::new(Instant::now()),
            cancel_hint: AtomicBool::new(false),
            deferred: Mutex::new(DeferredQueue::default()),
            next_deferred: AtomicU64::new(0),
            waiting_bytes: Arc::default(),
            runners: std::sync::OnceLock::new(),
        });
        let _ = inner.me.set(Arc::downgrade(&inner));
        inner.store.leases().resume(UnixMillis::steady());
        let releaser = {
            let (inner, ends) = (Arc::clone(&inner), inner.store.leases().follow_ends());
            vital::spawn("sentinel-release", move || inner.release_loop(&ends))?
        };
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
            releaser,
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

    /// Runs `during` while the attempt's upload is as busy as it is when a file of it is being synced.
    #[cfg(feature = "testing")]
    pub fn while_upload_syncs<T>(&self, attempt: AttemptId, during: impl FnOnce() -> T) -> T {
        let upload = self.inner.publications.current(attempt);
        let upload = upload.expect("an upload in flight");
        let _busy = upload.lock().unwrap_or_else(|p| p.into_inner());
        during()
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
        // What a disk that stands still keeps it from is left to the next start.
        self.inner.store.leases().unfollow_ends();
        while !self.releaser.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        // Last: a pass that waits for a backup must not keep the workers from hearing that the controller leaves.
        if let Some(handle) = self.maintainer.take() {
            let _ = handle.join();
        }
        let leases = Arc::clone(self.inner.store.leases());
        let _ = self.inner.write(move |tx| leases.store(tx));
        drained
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
