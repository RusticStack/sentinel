use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_core::{AttemptId, Event, Fence, UnixMillis};
use sentinel_link::session::{
    ArtifactCode, Executor as LinkExecutor, JobContext, Offer, Offered, Reporter,
};
use sentinel_pipeline::RunSpec;
use sentinel_protocol::limits::MAX_LIST_ITEMS;

use crate::{
    Result,
    artifacts::{self, REPLY_TIMEOUT},
    attempt::{self, CacheNote, Cancel, Job, Report, Verdict},
    images::Images,
    logpipe::LogPipe,
    podman,
    recovery::{self, Leftover, Recovered},
    redact::Redactor,
    spool::{DEFAULT_SPOOL_QUOTA, DEFAULT_SPOOL_RESERVE, Refused, SpoolSpace},
};

#[derive(Debug)]
pub enum Notice {
    Started(AttemptId),
    Finished(AttemptId, Verdict),
    SpecRefused(AttemptId),
    HandedBack(AttemptId),
    Stopped(AttemptId),
    Canceled {
        attempt: AttemptId,
        forced: bool,
    },
    LeaseLost(Vec<AttemptId>),
    Abandoned {
        attempt: AttemptId,
        log_delivered: bool,
    },
    /// The runtime answers and nothing of a previous process is left running: the worker takes work from now on.
    Ready {
        runtime: podman::Runtime,
        recovered: Recovered,
    },
    /// The runtime does not answer, or what a previous process left could not be removed. The worker takes no
    /// work and tries again after `retry`.
    NotReady {
        error: String,
        retry: Duration,
    },
    MirrorsUnavailable(String),
    SpoolRefused {
        attempt: AttemptId,
        refused: Refused,
    },
    CachePublished {
        attempt: AttemptId,
        note: CacheNote,
    },
    CacheSwept(sentinel_cache::gc::GcStats),
    ImagesReclaimed(usize),
    CostlyCacheHit {
        attempt: AttemptId,
        name: String,
        costly: sentinel_cache::Costly,
        stats: sentinel_cache::Stats,
    },
    Availability(Availability),
    /// One attempt's cache figures, summed over its entries.
    CacheFigures(CacheTotals),
    OfferRefused {
        attempt: AttemptId,
        free_bytes: u64,
        floor_bytes: u64,
    },
    ShutDown {
        ended: usize,
        /// Attempts and runner sandboxes still up when the grace ran out.
        left: usize,
        handed_back: usize,
    },
    /// A tree an attempt left behind could not be removed (`what` is `workspace` or `sandbox`). The worker keeps
    /// retrying while it runs; the notice comes once per attempt, not once per retry.
    CleanupFailed {
        attempt: AttemptId,
        what: &'static str,
        error: String,
    },
    /// Workspaces that finished attempts left behind were removed while the worker ran.
    WorkspacesReaped(usize),
    /// A runner's guest is up and its listener is about to be handed the configuration: how the guest
    /// started and how long it took, the warm-start evidence runner mode is measured by (AR08). A
    /// container sandbox has no start mode and sends none.
    RunnerStarted {
        lease: sentinel_core::RunnerLeaseId,
        start: crate::microvm::StartReport,
    },
    /// One runner's sandbox ended: the container is gone and nothing writable of it survives.
    RunnerEnded {
        lease: sentinel_core::RunnerLeaseId,
        code: Option<i32>,
        canceled: bool,
    },
    /// A runner could not be started or ended badly. The lease is the controller's to end, and its
    /// idle bound does that when no `in_progress` delivery ever names the runner.
    RunnerFailed {
        lease: sentinel_core::RunnerLeaseId,
        error: String,
    },
    /// The storage guard did not see all of an attempt's storage, so the figures it acted on were lower bounds.
    StorageUnmeasured {
        attempt: AttemptId,
        unreadable: bool,
        timed_out: bool,
    },
}

pub fn admission_floor(total: u64) -> u64 {
    (total / 8).clamp(512 << 20, 2 << 30)
}

/// The scratch disk a host offers jobs out of `free` bytes on the data directory's file system: the free
/// space less the same reserve the admission floor keeps (an eighth, 512 MiB to 2 GiB).
pub fn job_disk_room(free: u64) -> u64 {
    free.saturating_sub(admission_floor(free))
}

fn admits(free: Option<u64>, floor: u64) -> bool {
    free.is_none_or(|free| free >= floor)
}

/// What one attempt's cache entries cost and did, summed; durations are monotonic nanoseconds, and a phase that
/// never ran adds nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheTotals {
    pub entries: u64,
    pub hits: u64,
    pub misses: u64,
    pub costly_hits: u64,
    pub lock_wait_ns: u64,
    pub clone_ns: u64,
    pub first_touch_ns: u64,
    pub commit_ns: u64,
    /// Bytes and copied bytes of the hits only: a miss restored nothing.
    pub restored_bytes: u64,
    pub copied_bytes: u64,
    pub staged_bytes: u64,
    pub dirty_bytes: u64,
}

impl CacheTotals {
    pub fn of(records: &[sentinel_protocol::summary::CacheRecord]) -> CacheTotals {
        let mut totals = CacheTotals::default();
        for r in records {
            totals.entries += 1;
            if r.outcome == "hit" {
                totals.hits += 1;
                totals.restored_bytes = totals.restored_bytes.saturating_add(r.bytes);
                totals.copied_bytes = totals.copied_bytes.saturating_add(r.copied_bytes);
            } else {
                totals.misses += 1;
            }
            totals.costly_hits += u64::from(r.costly_hit);
            let add = |sum: &mut u64, value: Option<u64>| {
                *sum = sum.saturating_add(value.unwrap_or(0));
            };
            add(&mut totals.lock_wait_ns, r.lock_wait_ns);
            add(&mut totals.clone_ns, r.clone_ns);
            add(&mut totals.first_touch_ns, r.first_touch_ns);
            add(&mut totals.commit_ns, r.commit_ns);
            add(&mut totals.staged_bytes, r.staged_bytes);
            add(&mut totals.dirty_bytes, r.dirty_bytes);
        }
        totals
    }
}

#[derive(Clone, Debug)]
pub struct Availability {
    /// The measured restore and rebuild cost per cache class, settled estimates only (docs/cache.md).
    pub cache_costs: [sentinel_cache::ClassFigures; sentinel_protocol::cache::Class::ALL.len()],
    pub images_held: Vec<String>,
    pub images_in_flight: usize,
    pub cache_entries: u64,
    pub cache_generations: u64,
    pub cache_bytes: u64,
    pub truncated: bool,
}

pub const DEFAULT_CANCEL_GRACE: Duration = Duration::from_secs(30);
pub const LEASE_GUARD: Duration = Duration::from_secs(5);
const LEASE: Duration = Duration::from_millis(sentinel_protocol::limits::LEASE_MS as u64);
const WATCHDOG_INTERVAL: Duration = Duration::from_secs(1);

/// The wait before a leftover the controller could not be told of is tried again.
const ABANDON_RETRY: Duration = Duration::from_secs(1);
pub const SPEC_RETRY: Duration = Duration::from_secs(10);
const REPORT_RESEND: Duration = Duration::from_secs(5);
const REPORT_KEEP: Duration = Duration::from_secs(600);
pub const SPEC_DEADLINE: Duration = Duration::from_secs(60);

struct Live {
    cancel: Cancel,
    logs: Arc<LogPipe>,
    canceling: bool,
    lost: bool,
    store: podman::Store,
}

struct Awaiting {
    offer: Offer,
    since: Instant,
    asked: Instant,
    declining: bool,
    /// A cancel arrived before the spec did: the attempt starts canceled.
    canceled: bool,
    secrets: Vec<sentinel_protocol::secrets::SecretBytes>,
}

pub(crate) fn valid_delivery(
    spec: &RunSpec,
    job_index: usize,
    bundle: &sentinel_protocol::secrets::DeliveryBundle,
) -> bool {
    use sentinel_protocol::secrets::TargetKind;
    let Some(job) = spec.pipeline.jobs.get(job_index).map(|job| &job.spec) else {
        return false;
    };
    if !bundle.valid() {
        return false;
    }
    if bundle
        .values
        .iter()
        .any(|value| value.expose().len() < crate::redact::MIN_SECRET_BYTES)
    {
        return false;
    }
    let mut expected = HashSet::with_capacity(
        job.steps
            .iter()
            .map(|step| step.secrets.len() + step.secret_files.len())
            .sum::<usize>()
            + usize::from(job.registry_auth.is_some()),
    );
    for (index, step) in job.steps.iter().enumerate() {
        for name in &step.secrets {
            expected.insert((index as u16, name.clone(), TargetKind::Environment));
        }
        for file in &step.secret_files {
            expected.insert((
                index as u16,
                file.name.clone(),
                TargetKind::File {
                    path: file.path.clone(),
                },
            ));
        }
    }
    if let Some(name) = &job.registry_auth {
        expected.insert((0, name.clone(), TargetKind::RegistryAuth));
    }
    if expected.len() != bundle.targets.len() {
        return false;
    }
    let mut seen = HashSet::with_capacity(expected.len());
    let mut referenced = vec![false; bundle.values.len()];
    for target in &bundle.targets {
        let key = (target.step, target.name.clone(), target.target.clone());
        if !expected.contains(&key) || !seen.insert(key) {
            return false;
        }
        let Some(value) = bundle.values.get(target.value as usize) else {
            return false;
        };
        referenced[target.value as usize] = true;
        match &target.target {
            TargetKind::Environment => {
                let bytes = value.expose();
                if std::str::from_utf8(bytes).is_err()
                    || bytes.iter().any(|b| matches!(*b, 0 | b'\n' | b'\r'))
                {
                    return false;
                }
            }
            TargetKind::File { .. } => {}
            TargetKind::RegistryAuth => {
                let Ok(auth) = serde_json::from_slice::<serde_json::Value>(value.expose()) else {
                    return false;
                };
                let Some(auth) = auth.as_object() else {
                    return false;
                };
                // Credential helpers and Docker config extensions could run helpers or add auth sources, so only the explicit auths map is accepted.
                if auth.len() != 1 || !auth.get("auths").is_some_and(serde_json::Value::is_object) {
                    return false;
                }
            }
        }
    }
    referenced.into_iter().all(|used| used)
}

#[cfg(test)]
mod secret_delivery_tests {
    use super::*;
    use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
    use sentinel_protocol::secrets::{DeliveryBundle, DeliveryTarget, DeliveryValue, TargetKind};

    fn spec() -> RunSpec {
        let yaml = "schema: 1\non: [push]\njobs:\n  build:\n    image: busybox\n    secrets: [TOKEN, CERT, OCI_AUTH]\n    registry_auth: OCI_AUTH\n    steps:\n      - id: test\n        run: echo test\n        secrets: [TOKEN]\n        secret_files: { CERT: tls/client.pem }\n";
        RunSpec::new(
            PinnedSource::new("https://example.test/repo.git", &"a".repeat(40), None).unwrap(),
            compile_str(yaml).unwrap(),
        )
        .unwrap()
    }

    fn bundle(token: &[u8], auth: &[u8], include_file: bool) -> DeliveryBundle {
        let mut targets = vec![
            DeliveryTarget {
                step: 0,
                name: "OCI_AUTH".into(),
                value: 0,
                target: TargetKind::RegistryAuth,
            },
            DeliveryTarget {
                step: 0,
                name: "TOKEN".into(),
                value: 1,
                target: TargetKind::Environment,
            },
        ];
        let mut values = vec![
            DeliveryValue::new(auth.to_vec()),
            DeliveryValue::new(token.to_vec()),
        ];
        if include_file {
            targets.push(DeliveryTarget {
                step: 0,
                name: "CERT".into(),
                value: 2,
                target: TargetKind::File {
                    path: "tls/client.pem".into(),
                },
            });
            values.push(DeliveryValue::new(b"certificate".to_vec()));
        }
        DeliveryBundle { values, targets }
    }

    #[test]
    fn only_the_exact_declared_targets_and_oci_auth_shape_are_accepted() {
        let spec = spec();
        let auth = br#"{"auths":{"ghcr.io":{"auth":"dG9rZW4="}}}"#;
        assert!(valid_delivery(&spec, 0, &bundle(b"token", auth, true)));
        assert!(!valid_delivery(&spec, 0, &bundle(b"token", auth, false)));
        assert!(!valid_delivery(&spec, 0, &bundle(b"123", auth, true)));
        assert!(!valid_delivery(
            &spec,
            0,
            &bundle(b"token\nINJECTED=x", auth, true)
        ));
        assert!(!valid_delivery(
            &spec,
            0,
            &bundle(b"token", br#"{"auths":[]}"#, true)
        ));
        assert!(!valid_delivery(
            &spec,
            0,
            &bundle(
                b"token",
                br#"{"auths":{},"credHelpers":{"ghcr.io":"secretservice"}}"#,
                true
            )
        ));

        let mut extra = bundle(b"token", auth, true);
        extra.targets.push(DeliveryTarget {
            step: 0,
            name: "OTHER".into(),
            value: 1,
            target: TargetKind::Environment,
        });
        assert!(!valid_delivery(&spec, 0, &extra));

        let mut duplicate = bundle(b"token", auth, true);
        duplicate.targets.push(duplicate.targets[1].clone());
        assert!(!valid_delivery(&spec, 0, &duplicate));

        let mut unreferenced = bundle(b"token", auth, true);
        unreferenced
            .values
            .push(DeliveryValue::new(b"extra".to_vec()));
        assert!(!valid_delivery(&spec, 0, &unreferenced));
    }
}

struct Unconfirmed {
    fence: Fence,
    event: Event,
    summary: Option<Vec<u8>>,
    first: Instant,
    sent: Instant,
}

fn forget_unconfirmed(unconfirmed: &mut HashMap<AttemptId, Unconfirmed>, now: Instant) {
    unconfirmed.retain(|_, u| now.saturating_duration_since(u.first) < REPORT_KEEP);
}

fn due_resends(
    unconfirmed: &mut HashMap<AttemptId, Unconfirmed>,
    now: Instant,
) -> Vec<(AttemptId, Fence, Event, Option<Vec<u8>>)> {
    let mut due = Vec::new();
    for (attempt, u) in unconfirmed.iter_mut() {
        if now.saturating_duration_since(u.sent) >= REPORT_RESEND {
            u.sent = now;
            due.push((*attempt, u.fence, u.event, u.summary.clone()));
        }
    }
    due
}

struct State {
    reporter: Option<Reporter>,
    unconfirmed: HashMap<AttemptId, Unconfirmed>,
    awaiting: HashMap<AttemptId, Awaiting>,
    /// Attempts whose spec arrived and whose live entry is not made yet, with whether a cancel came meanwhile.
    starting: HashMap<AttemptId, bool>,
    live: HashMap<AttemptId, Live>,
    pending: Vec<(AttemptId, Fence, Event, Option<Vec<u8>>)>,
    lease_deadline: Option<Instant>,
    cancel_grace: Duration,
    prepare_hold: Duration,
    network: podman::Network,
    runtime: attempt::Runtime,
    leftovers: Vec<Leftover>,
    recovering: HashMap<AttemptId, Arc<LogPipe>>,
    artifact_waits: HashMap<AttemptId, Arc<Watch>>,
    /// Runner-mode artifact publications the controller may still hold open, one per lease, from the begin to
    /// the verdict or the end of the session: the sandbox's `upload-artifact` waits on its own watch.
    runner_waits: HashMap<[u8; 16], Arc<Watch>>,
    draining: bool,
    /// Runner-mode leases this worker holds, with the configuration once the controller delivers it.
    /// AR03 starts the runner with it; nothing here writes it anywhere.
    runners: HashMap<[u8; 16], HeldRunner>,
    /// Runner sandboxes started and not yet destroyed, held or not: a shutdown waits for them as it does for
    /// attempts, and a leftover pass keeps away from them.
    sandboxes: HashSet<[u8; 16]>,
}

/// One ephemeral runner this worker has been given capacity for: the class reservation its offer
/// stated, and — once its configuration arrives — the sandbox it runs in. The configuration itself
/// is never kept here: it goes straight into the start, which hands it to the runner on its
/// standard input and wipes it afterwards.
struct HeldRunner {
    cpu_millis: u64,
    memory_bytes: u64,
    /// Set while the sandbox runs: stopping the lease stops it.
    running: Option<Arc<AtomicBool>>,
    /// The boundary the lease's job may read and write, once the controller states it. Absent, the
    /// sandbox's endpoint refuses every cache and artifact call rather than serving a guessed scope.
    scope: Option<sentinel_link::session::RunnerScopeWire>,
    /// This sandbox's own cache and artifact endpoint, up while its runner is (AR06).
    actions: Option<Arc<SandboxActions>>,
}

/// One sandbox's cache and artifact endpoint: its own authority, the anchor staged under its own
/// directory, and the listener its resolver answer names.
struct SandboxActions {
    endpoint: sentinel_actions::Endpoint,
}

impl SandboxActions {
    /// Binds the sandbox's endpoint and stages its anchor, on the first address of the worker's block
    /// this sandbox can have. One listener serves one boundary, so two live sandboxes are two
    /// addresses; a worker whose block is too small, or whose first address the host does not hold,
    /// serves nothing rather than serving two jobs through one scope.
    fn bind(
        root: &Path,
        dir: &Path,
        lease: [u8; 16],
        base: std::net::Ipv4Addr,
        publisher: Option<Arc<dyn sentinel_actions::Publisher>>,
    ) -> Option<(Self, std::net::Ipv4Addr)> {
        use std::net::{IpAddr, SocketAddr};
        let label = crate::runner::hex16(sentinel_core::RunnerLeaseId::from_bytes(lease).ok()?);
        let ca = sentinel_actions::SandboxCa::generate(&label).ok()?;
        fs::create_dir_all(dir).ok()?;
        ca.write_anchor(dir).ok()?;
        let store = Arc::new(sentinel_actions::Store::new(&root.join("actions")));
        for step in 0..crate::runner::ACTIONS_ADDRESSES {
            let octets = base.octets();
            let last = u32::from(octets[3]) + u32::from(step);
            if last > u32::from(u8::MAX) {
                break;
            }
            let address = std::net::Ipv4Addr::from([octets[0], octets[1], octets[2], last as u8]);
            let listener = SocketAddr::new(IpAddr::V4(address), crate::runner::ACTIONS_PORT);
            if let Ok(endpoint) = sentinel_actions::Endpoint::bind_with(
                &ca,
                Arc::clone(&store),
                listener,
                publisher.clone(),
            ) {
                return Some((SandboxActions { endpoint }, address));
            }
        }
        None
    }

    fn scope(&self, wire: &sentinel_link::session::RunnerScopeWire) {
        let Ok(tenant) = sentinel_core::TenantId::from_bytes(wire.tenant) else {
            return;
        };
        let Ok(repo) = sentinel_core::RepoId::from_bytes(wire.repo) else {
            return;
        };
        let Some(trust) = sentinel_protocol::cache::Trust::from_u8(wire.trust) else {
            return;
        };
        let arch = if cfg!(target_arch = "aarch64") {
            sentinel_protocol::negotiate::Arch::Aarch64
        } else {
            sentinel_protocol::negotiate::Arch::X86_64
        };
        self.endpoint.bind_scope(sentinel_actions::Scope::with_job(
            tenant, repo, trust, arch, wire.run, wire.job,
        ));
    }
}

/// What a sandbox's endpoint publishes to: the controller's artifact store, over the lease's own link.
/// One artifact at a time per lease, because one listener serves one boundary and a client uploads one
/// artifact at a time.
struct RunnerPublisher {
    inner: Arc<Inner>,
    lease: [u8; 16],
}

impl sentinel_actions::Publisher for RunnerPublisher {
    fn publish(&self, sealed: &sentinel_actions::Sealed<'_>) -> sentinel_actions::Published {
        self.inner.publish_runner(self.lease, sealed)
    }
}

/// The most runner leases one worker holds at once.
const MAX_RUNNERS: usize = 16;

/// Overwrite a credential in place and keep the store from being optimised away.
fn wipe(bytes: &mut Vec<u8>) {
    bytes.fill(0);
    core::hint::black_box(&mut *bytes);
    bytes.clear();
}

/// One artifact publication and the controller's answers to it. The gate makes each frame's check-and-send atomic
/// against a verdict closing the artifact.
struct Watch {
    /// Answers carry the artifact's name: one that arrives late belongs to a publication already given up.
    name: String,
    slot: Mutex<Slot>,
    cv: std::sync::Condvar,
    gate: Mutex<()>,
}

#[derive(Default)]
struct Slot {
    granted: bool,
    reply: Option<Reply>,
}

#[derive(Debug, PartialEq, Eq)]
enum Reply {
    Granted,
    Done(ArtifactCode),
    /// The offered entries this tenant already holds, index into the offer.
    Held(Vec<u32>),
}

impl Slot {
    fn done(&self) -> Option<ArtifactCode> {
        match self.reply {
            Some(Reply::Done(code)) => Some(code),
            _ => None,
        }
    }

    /// A verdict is final: nothing that arrives after it is an answer to this publication.
    fn put(&mut self, reply: Reply) {
        if self.done().is_some() {
            return;
        }
        if reply == Reply::Granted {
            self.granted = true;
        }
        self.reply = Some(reply);
    }
}

impl Watch {
    fn new(name: &str) -> Arc<Watch> {
        Arc::new(Watch {
            name: name.to_owned(),
            slot: Mutex::default(),
            cv: std::sync::Condvar::new(),
            gate: Mutex::default(),
        })
    }
    fn slot(&self) -> std::sync::MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(|p| p.into_inner())
    }
    fn resolve(&self, reply: Reply) {
        self.slot().put(reply);
        self.cv.notify_all();
    }
    /// The runner frames answer a begin and an end with the same code: the first `Stored` is the grant, and
    /// every other answer closes the publication. Returns whether it is closed.
    fn answer_runner(&self, code: ArtifactCode) -> bool {
        let mut slot = self.slot();
        let grant = code == ArtifactCode::Stored && !slot.granted;
        slot.put(if grant {
            Reply::Granted
        } else {
            Reply::Done(code)
        });
        let closed = slot.done().is_some();
        drop(slot);
        self.cv.notify_all();
        closed
    }
    fn done(&self) -> Option<ArtifactCode> {
        self.slot().done()
    }
    /// The next answer. A grant and a held list belong to one phase of the publication and are taken with the
    /// lock held, so the phase after it waits for its own answer; a verdict stays for whoever asks next.
    fn wait_reply(&self, timeout: Duration) -> Option<Reply> {
        let (mut slot, _) = self
            .cv
            .wait_timeout_while(self.slot(), timeout, |slot| slot.reply.is_none())
            .unwrap_or_else(|p| p.into_inner());
        match slot.done() {
            Some(code) => Some(Reply::Done(code)),
            None => slot.reply.take(),
        }
    }
    fn wait_done(&self, timeout: Duration) -> Option<ArtifactCode> {
        self.cv
            .wait_timeout_while(self.slot(), timeout, |slot| slot.done().is_none())
            .unwrap_or_else(|p| p.into_inner())
            .0
            .done()
    }
}

#[derive(Clone)]
pub struct Executor(Arc<Inner>);

impl std::ops::Deref for Executor {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

pub struct Inner {
    root: PathBuf,
    worker: sentinel_core::WorkerId,
    /// Set once the runtime answered and recovery cleared what a previous process left; no offer is taken before.
    ready: AtomicBool,
    /// The thread that gets the worker ready and then watches its leases. It ends only by a panic.
    watchdog: std::sync::OnceLock<thread::JoinHandle<()>>,
    images: Images,
    prefetch: crate::prefetch::Prefetcher,
    mirrors: Option<crate::checkout::Mirrors>,
    spool: Arc<SpoolSpace>,
    admission_floor: std::sync::atomic::AtomicU64,
    measured_disk: std::sync::atomic::AtomicBool,
    refusal_noted: Mutex<Option<Instant>>,
    /// What this worker states about runner mode, set once at start (no image: no runners at all).
    runner_policy: std::sync::OnceLock<crate::runner::Policy>,
    state: Mutex<State>,
    gc_lock: Mutex<sentinel_cache::gc::Cursor>,
    cache_bytes: std::sync::atomic::AtomicU64,
    cache_version: std::sync::atomic::AtomicU64,
    budgets: Mutex<StorageBudgets>,
    image_swept: Mutex<Option<std::time::Instant>>,
    leftover_swept: Mutex<Option<Instant>>,
    /// A leftover pass is running on its own thread, so the watchdog starts no second one and never waits for it.
    leftover_reaping: std::sync::atomic::AtomicBool,
    /// Attempts whose leftover tree already raised a notice, so a tree that stays stuck does not repeat it.
    leftover_reported: Mutex<HashSet<AttemptId>>,
    /// A sandbox removal failed since the last container pass, so a pass is worth its `podman ps`.
    sandbox_leak: std::sync::atomic::AtomicBool,
    notify: Box<dyn Fn(Notice) + Send + Sync>,
    costs: sentinel_cache::CostBook,
}

const REFUSAL_NOTICE_EVERY: Duration = Duration::from_secs(30);

/// The first and the longest wait between two tries to get the worker ready.
const READY_RETRY_MIN: Duration = Duration::from_secs(1);
const READY_RETRY_MAX: Duration = Duration::from_secs(60);

const IMAGE_SWEEP_EVERY: Duration = Duration::from_secs(60);

/// How often the worker retries the removal of trees that finished attempts left behind.
const LEFTOVER_SWEEP_EVERY: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageBudgets {
    pub cache_bytes: u64,
    pub mirror_bytes: u64,
    pub image_bytes: u64,
}

impl StorageBudgets {
    pub fn sized(total: u64) -> StorageBudgets {
        const GIB: u64 = 1 << 30;
        const MAX: u64 = sentinel_cache::gc::MAX_BUDGET_BYTES;
        StorageBudgets {
            cache_bytes: (total / 5).clamp(GIB, MAX),
            mirror_bytes: (total / 10).clamp(GIB, MAX),
            image_bytes: (total / 5).clamp(2 * GIB, MAX),
        }
    }
}

#[cfg(test)]
mod budget_tests {
    use super::StorageBudgets;

    #[test]
    fn budgets_follow_the_disk_and_stay_clamped() {
        const GIB: u64 = 1 << 30;
        let big = StorageBudgets::sized(1_000_000_000_000);
        assert_eq!(
            (big.cache_bytes, big.mirror_bytes, big.image_bytes),
            (50 * GIB, 50 * GIB, 50 * GIB)
        );
        assert_eq!(big.cache_bytes, sentinel_cache::gc::MAX_BUDGET_BYTES);
        let small = StorageBudgets::sized(100 * GIB);
        assert_eq!(
            (small.cache_bytes, small.mirror_bytes, small.image_bytes),
            (20 * GIB, 10 * GIB, 20 * GIB)
        );
        let tiny = StorageBudgets::sized(0);
        assert_eq!(
            (tiny.cache_bytes, tiny.mirror_bytes, tiny.image_bytes),
            (GIB, GIB, 2 * GIB)
        );
    }
}

#[cfg(test)]
mod admission_tests {
    use super::{admission_floor, admits};

    #[test]
    fn a_low_disk_refuses_and_an_unmeasured_one_does_not() {
        const GIB: u64 = 1 << 30;
        assert!(!admits(Some(GIB - 1), GIB));
        assert!(admits(Some(GIB), GIB));
        assert!(admits(Some(5 * GIB), GIB));
        assert!(!admits(Some(0), GIB));
        assert!(admits(None, GIB));
    }

    #[test]
    fn the_offered_scratch_disk_is_the_free_space_less_the_reserve() {
        const MIB: u64 = 1 << 20;
        const GIB: u64 = 1 << 30;
        assert_eq!(super::job_disk_room(0), 0);
        assert_eq!(super::job_disk_room(100 * MIB), 0);
        assert_eq!(super::job_disk_room(8 * GIB), 7 * GIB);
        assert_eq!(super::job_disk_room(100 * GIB), 98 * GIB);
    }

    #[test]
    fn the_floor_is_an_eighth_of_the_disk_within_bounds() {
        const MIB: u64 = 1 << 20;
        const GIB: u64 = 1 << 30;
        assert_eq!(admission_floor(0), 512 * MIB);
        assert_eq!(admission_floor(100 * GIB), 2 * GIB);
        assert_eq!(admission_floor(8 * GIB), GIB);
        assert_eq!(admission_floor(1_000_000_000_000), 2 * GIB);
    }
}

impl Default for StorageBudgets {
    fn default() -> Self {
        StorageBudgets {
            cache_bytes: sentinel_cache::gc::DEFAULT_BUDGET_BYTES,
            mirror_bytes: crate::checkout::MIRRORS_BUDGET_BYTES,
            image_bytes: 50 << 30,
        }
    }
}

impl Executor {
    /// Starts the executor. A runtime that does not answer, or a leftover that cannot be removed, does not fail
    /// it: the executor then exists without being ready, takes no work and keeps trying.
    pub fn start(
        root: PathBuf,
        worker: sentinel_core::WorkerId,
        notify: impl Fn(Notice) + Send + Sync + 'static,
        git_mirrors: bool,
    ) -> Result<Executor> {
        for dir in [
            crate::workspace::WORKSPACES_DIR,
            crate::checkout::MIRRORS_DIR,
            sentinel_cache::attach::ROOT_DIR,
            crate::spool::SPOOL_DIR,
            recovery::ATTEMPTS_DIR,
        ] {
            crate::private_dir_all(&root.join(dir))?;
        }
        let mirrors = if git_mirrors {
            match crate::checkout::Mirrors::open(&root.join(crate::checkout::MIRRORS_DIR)) {
                Ok(mirrors) => Some(mirrors),
                Err(error) => {
                    notify(Notice::MirrorsUnavailable(error.to_string()));
                    None
                }
            }
        } else {
            None
        };
        let images = Images::for_worker_data_dir(&root)?;
        let prefetch = crate::prefetch::Prefetcher::new(
            images.clone(),
            crate::prefetch::Bounds::default(),
            crate::prefetch::PodmanProbe::new(),
        );
        let executor =
            Executor::assemble(root, worker, images, prefetch, mirrors, Box::new(notify));
        // The first try is made here, so a healthy worker states its capacity in its first hello.
        let first = Inner::get_ready(&executor.0, READY_RETRY_MIN);
        let watched = Arc::downgrade(&executor.0);
        let watchdog = thread::Builder::new()
            .name("sentinel-lease-watchdog".into())
            .spawn(move || {
                let mut retry = first;
                let mut swept = false;
                loop {
                    thread::sleep(retry.unwrap_or(WATCHDOG_INTERVAL));
                    let Some(inner) = watched.upgrade() else {
                        return;
                    };
                    if let Some(waited) = retry {
                        retry = Inner::get_ready(&inner, (waited * 2).min(READY_RETRY_MAX));
                        continue;
                    }
                    swept = swept || Inner::first_sweep(&inner);
                    inner.watch_lease();
                    inner.watch_specs();
                    Inner::spawn_reaper(&inner);
                }
            })?;
        let _ = executor.watchdog.set(watchdog);
        Ok(executor)
    }

    fn assemble(
        root: PathBuf,
        worker: sentinel_core::WorkerId,
        images: Images,
        prefetch: crate::prefetch::Prefetcher,
        mirrors: Option<crate::checkout::Mirrors>,
        notify: Box<dyn Fn(Notice) + Send + Sync>,
    ) -> Executor {
        let spool = SpoolSpace::new(root.clone(), DEFAULT_SPOOL_RESERVE, DEFAULT_SPOOL_QUOTA);
        let floor = admission_floor(crate::spool::filesystem_bytes(&root).unwrap_or(0));
        Executor(Arc::new(Inner {
            root,
            worker,
            ready: AtomicBool::new(false),
            watchdog: std::sync::OnceLock::new(),
            images,
            prefetch,
            mirrors,
            spool,
            state: Mutex::new(State {
                reporter: None,
                unconfirmed: HashMap::new(),
                awaiting: HashMap::new(),
                starting: HashMap::new(),
                live: HashMap::new(),
                pending: Vec::new(),
                lease_deadline: None,
                cancel_grace: DEFAULT_CANCEL_GRACE,
                network: podman::Network::None,
                runtime: attempt::Runtime::default(),
                prepare_hold: Duration::ZERO,
                leftovers: Vec::new(),
                recovering: HashMap::new(),
                artifact_waits: HashMap::new(),
                runner_waits: HashMap::new(),
                draining: false,
                runners: HashMap::new(),
                sandboxes: HashSet::new(),
            }),
            admission_floor: std::sync::atomic::AtomicU64::new(floor),
            measured_disk: std::sync::atomic::AtomicBool::new(false),
            refusal_noted: Mutex::new(None),
            runner_policy: std::sync::OnceLock::new(),
            notify,
            gc_lock: Mutex::new(sentinel_cache::gc::Cursor::default()),
            cache_bytes: std::sync::atomic::AtomicU64::new(0),
            cache_version: std::sync::atomic::AtomicU64::new(0),
            budgets: Mutex::new(StorageBudgets::default()),
            image_swept: Mutex::new(None),
            leftover_swept: Mutex::new(None),
            leftover_reaping: std::sync::atomic::AtomicBool::new(false),
            leftover_reported: Mutex::new(HashSet::new()),
            sandbox_leak: std::sync::atomic::AtomicBool::new(false),
            costs: sentinel_cache::CostBook::new(),
        }))
    }

    pub fn set_spool_limits(&self, reserve: u64, quota: u64) {
        self.spool.set_limits(reserve, quota);
    }

    pub fn set_admission_floor(&self, bytes: u64) {
        self.admission_floor
            .store(bytes, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether the scratch disk offered to the controller follows the data directory's free space (`true`,
    /// the default for a worker whose operator states no `disk_bytes`) or stays the figure sent at connect.
    pub fn set_measured_disk(&self, measured: bool) {
        self.measured_disk
            .store(measured, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn shutdown(&self, grace: Duration) {
        for held in self.state().runners.values() {
            if let Some(cancel) = &held.running {
                cancel.store(true, Ordering::Release);
            }
        }
        let (waiting, live, reporter) = {
            let mut state = self.state();
            state.draining = true;
            let waiting: Vec<(AttemptId, Fence)> = state
                .awaiting
                .drain()
                .map(|(attempt, waiting)| (attempt, waiting.offer.fence))
                .collect();
            let live: Vec<(AttemptId, Cancel, podman::Store)> = state
                .live
                .iter_mut()
                .map(|(attempt, live)| {
                    live.canceling = true;
                    live.lost = true;
                    (*attempt, Arc::clone(&live.cancel), live.store.clone())
                })
                .collect();
            (waiting, live, state.reporter.clone())
        };
        let mut handed_back = 0;
        if let Some(reporter) = reporter {
            for (attempt, fence) in waiting {
                if reporter.decline(attempt, fence).is_ok() {
                    handed_back += 1;
                    (self.notify)(Notice::HandedBack(attempt));
                }
            }
        }
        for (_, cancel, _) in &live {
            cancel.store(true, Ordering::Release);
        }
        let root = &self.root;
        thread::scope(|scope| {
            for (attempt, _, store) in &live {
                scope.spawn(move || {
                    let _ = crate::sandbox::remove(root, *attempt, store);
                });
            }
        });
        // A runner's sandbox gets the same grace: its lifetime bound is enforced from this process, so a
        // guest or container left behind once the worker exits would have none.
        let until = Instant::now() + grace;
        let (left, sandboxes) = loop {
            let (left, sandboxes) = {
                let state = self.state();
                (state.live.len(), state.sandboxes.len())
            };
            if (left == 0 && sandboxes == 0) || Instant::now() >= until {
                break (left, sandboxes);
            }
            thread::sleep(Duration::from_millis(20));
        };
        (self.notify)(Notice::ShutDown {
            ended: live.len() - left.min(live.len()),
            left: left + sandboxes,
            handed_back,
        });
    }

    pub fn set_storage_budgets(&self, budgets: StorageBudgets) {
        *self.budgets.lock().unwrap_or_else(|p| p.into_inner()) = budgets;
    }

    pub fn set_cancel_grace(&self, grace: Duration) {
        self.state().cancel_grace = grace;
    }

    pub fn set_job_network(&self, network: podman::Network) {
        self.state().network = network;
    }

    /// What this worker states about the runners it starts: the image, pinned by digest, and the
    /// endpoints of its own a granted sandbox must not reach. Set once; absent, no offer is accepted.
    pub fn set_runner_policy(&self, policy: crate::runner::Policy) {
        let _ = self.runner_policy.set(policy);
    }

    /// The default executor and, where microVMs can run, their setup (plan 16.8 runtime selection).
    pub fn set_runtime(&self, runtime: attempt::Runtime) {
        self.state().runtime = runtime;
    }

    pub fn set_prepare_hold(&self, hold: Duration) {
        self.state().prepare_hold = hold;
    }

    pub fn register_secret(&self, attempt: AttemptId, value: &[u8]) -> bool {
        if value.is_empty() {
            return false;
        }
        let pipe = {
            let mut state = self.state();
            if let Some(waiting) = state.awaiting.get_mut(&attempt) {
                waiting
                    .secrets
                    .push(sentinel_protocol::secrets::SecretBytes::copy_from(value));
                return true;
            }
            match state.live.get(&attempt) {
                Some(live) => Arc::clone(&live.logs),
                None => return false,
            }
        };
        pipe.register_secret(value)
    }

    fn accept_spec(
        &self,
        attempt: AttemptId,
        context: JobContext,
        bytes: Vec<u8>,
        secret_bundle: sentinel_protocol::secrets::DeliveryBundle,
    ) {
        let waiting = {
            let mut state = self.state();
            if state.awaiting.get(&attempt).is_none_or(|w| w.declining) {
                return;
            }
            let waiting = state.awaiting.remove(&attempt).expect("checked present");
            // In one step with the removal, so a cancel never finds the attempt in neither place.
            state.starting.insert(attempt, waiting.canceled);
            waiting
        };
        let offer = waiting.offer;
        let job_index = offer.job_index as usize;
        let decoded = RunSpec::decode(&bytes);
        match decoded {
            Ok(spec) if valid_delivery(&spec, job_index, &secret_bundle) => {
                self.spawn(
                    offer,
                    spec,
                    context,
                    job_index,
                    waiting.secrets,
                    secret_bundle,
                );
            }
            _ => {
                self.state().starting.remove(&attempt);
                self.send(
                    attempt,
                    offer.fence,
                    Event::Failed(sentinel_core::FailureClass::Preparation),
                    None,
                )
            }
        }
    }

    fn spawn(
        &self,
        offer: Offer,
        spec: RunSpec,
        context: JobContext,
        job_index: usize,
        secrets: Vec<sentinel_protocol::secrets::SecretBytes>,
        secret_bundle: sentinel_protocol::secrets::DeliveryBundle,
    ) {
        let cancel: Cancel = Arc::new(AtomicBool::new(false));
        let logs = {
            let mut state = self.state();
            let mut redactor = Redactor::new();
            for secret in &secrets {
                redactor.register(secret.as_slice());
            }
            for value in &secret_bundle.values {
                redactor.register(value.expose());
            }
            match LogPipe::open_in(&self.spool, offer.attempt, redactor, state.reporter.clone()) {
                Ok(pipe) => Arc::new(pipe),
                Err(_) => {
                    state.starting.remove(&offer.attempt);
                    drop(state);
                    self.send(
                        offer.attempt,
                        offer.fence,
                        Event::Failed(sentinel_core::FailureClass::Publication),
                        None,
                    );
                    return;
                }
            }
        };
        {
            let mut state = self.state();
            let canceled = state.starting.remove(&offer.attempt).unwrap_or(false);
            if state.draining {
                drop(state);
                logs.discard();
                return;
            }
            cancel.store(canceled, Ordering::Release);
            state.live.insert(
                offer.attempt,
                Live {
                    cancel: Arc::clone(&cancel),
                    logs: Arc::clone(&logs),
                    canceling: false,
                    lost: false,
                    store: podman::Store::Shared,
                },
            );
        }
        let executor = Arc::clone(&self.0);
        // One guard: a second `self.state()` inside the literal would wait on the first, which lives to the end of
        // the statement.
        let (prepare_hold, network, runtime) = {
            let state = self.state();
            (state.prepare_hold, state.network, state.runtime.clone())
        };
        let cache_budget_bytes = self
            .budgets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .cache_bytes;
        // Decided once: the cancel, stop, lease-loss and shutdown paths run podman against this store, so the
        // attempt must run in the same one. A store that cannot be prepared fails the attempt; it never falls back.
        let Ok(store) = attempt::store_for(&self.root, &secret_bundle, context.tenant) else {
            self.state().live.remove(&offer.attempt);
            logs.discard();
            self.send(
                offer.attempt,
                offer.fence,
                Event::Failed(sentinel_core::FailureClass::Preparation),
                None,
            );
            return;
        };
        let context_fresh = context.reuse_fresh;
        let mut job = Job {
            worker: self.worker,
            attempt: offer.attempt,
            fence: offer.fence,
            job_index,
            digest: offer.image_digest.clone(),
            spec,
            context,
            images: self.images.clone(),
            caches: Vec::new(),
            reuse_seal: None,
            reuse_fresh: context_fresh,
            cache_budget_bytes,
            mirrors: self.mirrors.clone(),
            prepare_hold,
            network,
            runtime,
            secret_bundle,
            store: store.clone(),
        };
        if let Some(live) = self.state().live.get_mut(&offer.attempt) {
            live.store = store.clone();
        }
        // A crash after this point must leave a marker for recovery, so an unwritable marker means the attempt must not start.
        if recovery::mark(&self.root, offer.attempt, offer.fence).is_err() {
            self.state().live.remove(&offer.attempt);
            logs.discard();
            self.send(
                offer.attempt,
                offer.fence,
                Event::Failed(sentinel_core::FailureClass::Publication),
                None,
            );
            return;
        }
        let unstarted = Arc::clone(&logs);
        let spawned = thread::Builder::new()
            .name(format!("sentinel-attempt-{}", offer.attempt))
            .spawn(move || {
                let (attempt, fence) = (job.attempt, job.fence);
                (executor.notify)(Notice::Started(attempt));
                let pipe = Arc::clone(&logs);
                let output: Arc<dyn attempt::Output> = logs;
                let sink: Arc<dyn artifacts::Sink> = executor.clone();
                // A panic must not leave the attempt held and renewed: tear it down and report a runtime failure.
                let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    attempt::run(
                        &executor.root,
                        &mut job,
                        &*executor,
                        output,
                        Arc::clone(&sink),
                        &cancel,
                    )
                }));
                let verdict = match ran {
                    Ok((verdict, _)) => verdict,
                    Err(_) => {
                        cancel.store(true, Ordering::Release);
                        let _ = crate::sandbox::remove(&executor.root, attempt, &store);
                        if let Err(error) = crate::workspace::remove_attempt_dirs(
                            &executor
                                .root
                                .join(crate::workspace::WORKSPACES_DIR)
                                .join(attempt.to_string()),
                        ) {
                            executor.cleanup_failed(attempt, "workspace", &error.to_string());
                        }
                        if attempt::Output::complete(&*pipe) {
                            recovery::mark_ended(&executor.root, attempt);
                        }
                        executor.send(
                            attempt,
                            fence,
                            Event::Failed(sentinel_core::FailureClass::Runtime),
                            None,
                        );
                        Verdict::Failed(
                            sentinel_core::FailureClass::Runtime,
                            "the attempt thread panicked".into(),
                        )
                    }
                };
                let delivered = {
                    let mut state = executor.state();
                    state.live.remove(&job.attempt);
                    state.artifact_waits.remove(&job.attempt);
                    !state.pending.iter().any(|p| p.0 == job.attempt)
                };
                if delivered {
                    recovery::unmark(&executor.root, job.attempt);
                }
                let refused = pipe.refusals();
                if refused.total() > 0 {
                    (executor.notify)(Notice::SpoolRefused {
                        attempt: job.attempt,
                        refused,
                    });
                }
                (executor.notify)(Notice::Finished(job.attempt, verdict));
                executor.sweep_caches();
            });
        if spawned.is_err() {
            self.state().live.remove(&offer.attempt);
            recovery::unmark(&self.root, offer.attempt);
            unstarted.discard();
            self.send(
                offer.attempt,
                offer.fence,
                Event::Failed(sentinel_core::FailureClass::Runtime),
                None,
            );
        }
    }
}

impl Inner {
    /// One try to get the worker ready: probe the runtime and clear what a previous process left. An attempt whose
    /// container still runs must not be run again beside it, so nothing is accepted before this succeeds. Returns
    /// `retry`, the wait before the next try, unless the worker is ready.
    fn get_ready(inner: &Arc<Inner>, retry: Duration) -> Option<Duration> {
        let settled = podman::probe().and_then(|runtime| {
            let (recovered, leftovers) = recovery::recover(&inner.root, inner.worker)?;
            Ok((runtime, recovered, leftovers))
        });
        let (runtime, recovered, leftovers) = match settled {
            Ok(settled) => settled,
            Err(error) => {
                (inner.notify)(Notice::NotReady {
                    error: error.to_string(),
                    retry,
                });
                return Some(retry);
            }
        };
        inner.state().leftovers = leftovers;
        inner.ready.store(true, Ordering::Release);
        (inner.notify)(Notice::Ready { runtime, recovered });
        None
    }

    /// The first cache and image sweep, on a thread of its own. It waits for the settings that come after the start:
    /// with the budgets not stated and the runner image not named, it would remove what the operator keeps.
    fn first_sweep(inner: &Arc<Inner>) -> bool {
        if inner.runner_policy.get().is_none() {
            return false;
        }
        let watched = Arc::downgrade(inner);
        let _ = thread::Builder::new()
            .name("sentinel-cache-gc".into())
            .spawn(move || {
                if let Some(inner) = watched.upgrade() {
                    inner.sweep_caches();
                }
            });
        true
    }

    /// Whether the thread that watches this executor's leases still runs. Without it a lost lease is not noticed.
    pub fn watched(&self) -> bool {
        self.watchdog
            .get()
            .is_some_and(|watchdog| !watchdog.is_finished())
    }

    /// Runs one runner sandbox to its end and removes it, whatever the outcome. The configuration
    /// is handed over on the runner's standard input and wiped before this returns; the sandbox
    /// goes whether the runner finished, was canceled or failed to start.
    fn run_sandbox(
        &self,
        lease: sentinel_core::RunnerLeaseId,
        plan: crate::runner::Sandboxed,
        mut config: Vec<u8>,
        cancel: Arc<AtomicBool>,
    ) {
        let outcome = plan.start(&config, &cancel, &|start| {
            (self.notify)(Notice::RunnerStarted {
                lease,
                start: start.clone(),
            })
        });
        wipe(&mut config);
        let removed = plan.destroy();
        if removed.is_err() {
            self.sandbox_leak.store(true, Ordering::Release);
        }
        (self.notify)(match (outcome, removed) {
            (Ok(exit), Ok(())) => Notice::RunnerEnded {
                lease,
                code: exit.code,
                canceled: exit.canceled,
            },
            (Ok(_), Err(remove)) => Notice::RunnerFailed {
                lease,
                error: format!("the runner ended, but not its sandbox: {remove}"),
            },
            (Err(error), Err(remove)) => Notice::RunnerFailed {
                lease,
                error: format!("{error}; and its sandbox: {remove}"),
            },
            (Err(error), Ok(())) => Notice::RunnerFailed {
                lease,
                error: error.to_string(),
            },
        });
        // The lease stays held until the controller stops it: the `completed` delivery ends it, and
        // the idle bound covers a runner nobody handed a job to.
    }

    /// The measured cache costs the costly-hit rule reads; a cold-rebuild measurement is recorded here.
    pub fn costs(&self) -> &sentinel_cache::CostBook {
        &self.costs
    }

    /// The registry pull-through cache every pull from now on names. Set once at start, before any offer
    /// is accepted: an attempt that begins without one pulls directly, as a worker without a cache does.
    pub fn set_registry_cache(&self, cache: sentinel_registry::PullThrough) {
        self.images.set_registry_cache(cache);
    }

    pub fn images(&self) -> &Images {
        &self.images
    }

    pub fn prefetcher(&self) -> &crate::prefetch::Prefetcher {
        &self.prefetch
    }

    pub fn spool_used(&self) -> u64 {
        self.spool.used()
    }

    pub fn attempts_live(&self) -> usize {
        let state = self.state();
        state.live.len() + state.awaiting.len()
    }

    pub fn leftovers_pending(&self) -> usize {
        self.state().leftovers.len()
    }

    pub fn state_is_idle(&self) -> bool {
        let state = self.state();
        state.live.is_empty() && state.awaiting.is_empty()
    }

    pub fn pending_reports(&self) -> usize {
        self.state().pending.len()
    }

    /// Hands what a previous process left to the controller, one at a time: whatever a lost session interrupts
    /// stays in the state for the next one.
    fn abandon_leftovers(&self) {
        loop {
            let (leftover, reporter) = {
                let mut state = self.state();
                let Some(reporter) = state.reporter.clone() else {
                    return;
                };
                let Some(leftover) = state.leftovers.pop() else {
                    return;
                };
                (leftover, reporter)
            };
            let delivered = if leftover.spooled {
                match LogPipe::recover(&self.spool, leftover.attempt, Some(reporter.clone())) {
                    Ok(pipe) => {
                        let pipe = Arc::new(pipe);
                        self.state()
                            .recovering
                            .insert(leftover.attempt, Arc::clone(&pipe));
                        let ok = attempt::Output::complete(&*pipe);
                        self.state().recovering.remove(&leftover.attempt);
                        if ok {
                            recovery::mark_ended(&self.root, leftover.attempt);
                        }
                        ok
                    }
                    Err(_) => false,
                }
            } else {
                leftover.ended
            };
            if reporter.abandon(leftover.attempt, leftover.fence).is_err() {
                self.state().leftovers.push(leftover);
                // The next session may be attached already, with its own pass over what was left then.
                thread::sleep(ABANDON_RETRY);
                continue;
            }
            recovery::unmark(&self.root, leftover.attempt);
            (self.notify)(Notice::Abandoned {
                attempt: leftover.attempt,
                log_delivered: delivered,
            });
        }
    }

    fn sweep_images(&self, budget: u64) {
        {
            let mut swept = self.image_swept.lock().unwrap_or_else(|p| p.into_inner());
            if swept.is_some_and(|at| at.elapsed() < IMAGE_SWEEP_EVERY) {
                return;
            }
            *swept = Some(std::time::Instant::now());
        }
        let mut removed = 0usize;
        // Cached microVM root file systems count against the same budget as Podman's images: Podman's go
        // first, against what the guest images leave; the guest images then give back whatever still does
        // not fit, least recently used first.
        let guests = crate::microvm::guest_images(&self.root);
        let guest_total: u64 = guests.iter().map(|g| g.bytes).sum();
        let podman_budget = budget.saturating_sub(guest_total);
        let mut podman_left = 0u64;
        // The runner image stays: in the store its containers start from, or as the disk its guests boot from.
        let runner = self
            .runner_policy
            .get()
            .and_then(|policy| Some((policy.sandbox, policy.image.as_ref()?.as_str())));
        for store in podman::Store::all(&self.root) {
            let Ok(images) = podman::list_images(&store) else {
                continue;
            };
            let mut left: u64 = images.iter().map(|i| i.bytes).sum();
            for id in self
                .images
                .reclaimable(&images, podman_budget, || match runner {
                    Some((crate::runner::Sandbox::Container, image))
                        if store == podman::Store::Shared =>
                    {
                        podman::image_id(&store, image)
                    }
                    _ => None,
                })
            {
                if podman::remove_image(&store, &id) {
                    removed += 1;
                    left = left
                        .saturating_sub(images.iter().find(|i| i.id == id).map_or(0, |i| i.bytes));
                }
            }
            podman_left = podman_left.max(left);
        }
        let over = crate::images::guest_overage(guest_total, podman_left, budget);
        let pinned = runner
            .filter(|(sandbox, _)| *sandbox == crate::runner::Sandbox::Microvm)
            .and_then(|(_, image)| image.split_once('@'))
            .map(|(_, digest)| digest);
        for key in self.images.reclaimable_guests(&guests, over, pinned) {
            removed += usize::from(crate::microvm::remove_guest_image(&self.root, &key));
        }
        crate::microvm::sweep_guest_orphans(&self.root);
        if removed > 0 {
            (self.notify)(Notice::ImagesReclaimed(removed));
        }
    }

    fn sweep_caches(&self) {
        let mut cursor = match self.gc_lock.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return,
        };
        let budgets = *self.budgets.lock().unwrap_or_else(|p| p.into_inner());
        let stats = sentinel_cache::gc::resume(
            &self.root.join(sentinel_cache::CACHE_DIR),
            budgets.cache_bytes,
            sentinel_cache::gc::DEFAULT_PASS_WORK,
            &mut cursor,
        );
        drop(cursor);
        if let Some(mirrors) = &self.mirrors {
            let _ = mirrors.sweep(budgets.mirror_bytes);
        }
        self.sweep_images(budgets.image_bytes);
        if self
            .cache_bytes
            .swap(stats.estimated_bytes, std::sync::atomic::Ordering::Relaxed)
            != stats.estimated_bytes
        {
            self.cache_version
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        (self.notify)(Notice::Availability(Availability {
            cache_costs: self.costs.figures(),
            images_held: self.images.held(),
            images_in_flight: self.images.in_flight(),
            cache_entries: stats.entries_seen,
            cache_generations: stats.generations_seen,
            cache_bytes: stats.estimated_bytes,
            truncated: stats.truncated,
        }));
        if stats.did_work() {
            (self.notify)(Notice::CacheSwept(stats));
        }
    }

    /// Records a tree an attempt could not remove: one notice per attempt, and a container pass is armed.
    fn cleanup_failed(&self, attempt: AttemptId, what: &'static str, error: &str) {
        if what == "sandbox" {
            self.sandbox_leak
                .store(true, std::sync::atomic::Ordering::Release);
        }
        let first = what != "workspace"
            || self
                .leftover_reported
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(attempt);
        if first {
            (self.notify)(Notice::CleanupFailed {
                attempt,
                what,
                error: error.to_owned(),
            });
        }
    }

    /// Whether `attempt` may still have a workspace or a container in progress in this process.
    fn is_active(&self, attempt: AttemptId) -> bool {
        let state = self.state();
        state.live.contains_key(&attempt)
            || state.awaiting.contains_key(&attempt)
            || state.starting.contains_key(&attempt)
    }

    /// Whether the lease, in hex, may still have a sandbox or a directory in progress in this process.
    fn is_runner_active(&self, lease: &str) -> bool {
        let state = self.state();
        state
            .runners
            .keys()
            .chain(&state.sandboxes)
            .filter_map(|lease| sentinel_core::RunnerLeaseId::from_bytes(*lease).ok())
            .any(|held| crate::runner::hex16(held) == lease)
    }

    /// Whether a leftover pass is due, and if so claims it: at most one pass at a time, and at most one per
    /// [`LEFTOVER_SWEEP_EVERY`]. The claim is released by [`ReapDone`].
    fn claim_leftover_pass(&self) -> bool {
        use std::sync::atomic::Ordering::AcqRel;
        let mut swept = self
            .leftover_swept
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if swept.is_some_and(|at| at.elapsed() < LEFTOVER_SWEEP_EVERY) {
            return false;
        }
        if self.leftover_reaping.swap(true, AcqRel) {
            return false;
        }
        *swept = Some(Instant::now());
        true
    }

    /// The leftover pass, at most every [`LEFTOVER_SWEEP_EVERY`]: a tree a finished attempt could not remove would
    /// otherwise hold its disk until the next start, and a worker short of disk refuses the very offers whose
    /// attempts would have run the sweep. Started on a thread of its own when one is due. Removing a large or hostile tree can
    /// take minutes, and the watchdog loop that calls this also notices a lost lease and answers spec waits,
    /// so it never waits for the pass. The thread holds the executor only weakly.
    fn spawn_reaper(inner: &Arc<Inner>) {
        if !inner.claim_leftover_pass() {
            return;
        }
        let watched = Arc::downgrade(inner);
        let spawned = thread::Builder::new()
            .name("sentinel-leftover-reaper".into())
            .spawn(move || {
                if let Some(inner) = watched.upgrade() {
                    let _done = ReapDone(&inner);
                    inner.reap_leftovers();
                }
            });
        if spawned.is_err() {
            // No thread now: release the claim; the pass is due again after the interval.
            drop(ReapDone(inner));
        }
    }

    /// Removes the workspaces and job `/tmp` directories of attempts that are no longer running, the directories
    /// of runners that are not either, and the containers of both after a failed removal. Notices name what of an
    /// attempt could not be removed, once.
    fn reap_leftovers(&self) {
        let Ok(reaped) =
            crate::workspace::reap_leftovers(&self.root, |attempt| self.is_active(attempt))
        else {
            return;
        };
        if reaped.removed > 0 {
            (self.notify)(Notice::WorkspacesReaped(reaped.removed));
        }
        for (attempt, error) in &reaped.failed {
            self.cleanup_failed(*attempt, "workspace", error);
        }
        // What is gone is forgotten, so a later failure of the same attempt is reported again.
        self.leftover_reported
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|attempt| reaped.failed.iter().any(|(failed, _)| failed == attempt));
        self.reap_containers();
        crate::runner::reap_dirs(&self.root, |lease| self.is_runner_active(lease));
    }

    /// Removes the containers of finished attempts and runners that an earlier removal failed to remove: an exited
    /// container pins its image, so image reclaim would skip it for good. Costs a `podman ps` only after such
    /// a failure.
    fn reap_containers(&self) {
        use std::sync::atomic::Ordering::{AcqRel, Release};
        if !self.sandbox_leak.swap(false, AcqRel) {
            return;
        }
        let mut clean = true;
        for store in podman::Store::all(&self.root) {
            let Ok(names) = podman::names_in(self.worker, &store) else {
                clean = false;
                continue;
            };
            for name in names {
                // Listed before asked about, as for workspaces: a container of an attempt that is not active
                // when asked belongs to no step in progress.
                let active = match podman::attempt_of(&name) {
                    Some(attempt) => self.is_active(attempt),
                    None => crate::runner::lease_of(&name)
                        .is_some_and(|lease| self.is_runner_active(lease)),
                };
                if active {
                    continue;
                }
                clean &= podman::remove_named(&name, &store).is_ok();
            }
        }
        if !clean {
            self.sandbox_leak.store(true, Release);
        }
    }

    fn watch_lease(&self) {
        let lost: Vec<(AttemptId, Cancel, podman::Store)> = {
            let mut state = self.state();
            let Some(deadline) = state.lease_deadline else {
                return;
            };
            if Instant::now() < deadline || state.live.is_empty() {
                return;
            }
            state.lease_deadline = None;
            state
                .live
                .iter_mut()
                .map(|(id, live)| {
                    live.canceling = true;
                    live.lost = true;
                    (*id, Arc::clone(&live.cancel), live.store.clone())
                })
                .collect()
        };
        for (attempt, cancel, store) in &lost {
            cancel.store(true, Ordering::Release);
            let _ = crate::sandbox::remove(&self.root, *attempt, store);
        }
        (self.notify)(Notice::LeaseLost(
            lost.into_iter().map(|(a, _, _)| a).collect(),
        ));
    }

    fn watch_specs(&self) {
        let (reporter, ask, give_back) = {
            let mut state = self.state();
            let Some(reporter) = state.reporter.clone() else {
                return;
            };
            let (mut ask, mut give_back) = (Vec::new(), Vec::new());
            for (attempt, waiting) in state.awaiting.iter_mut() {
                if waiting.declining || waiting.since.elapsed() >= SPEC_DEADLINE {
                    waiting.declining = true;
                    give_back.push((*attempt, waiting.offer.fence));
                } else if waiting.asked.elapsed() >= SPEC_RETRY {
                    waiting.asked = Instant::now();
                    ask.push(*attempt);
                }
            }
            (reporter, ask, give_back)
        };
        for attempt in ask {
            let _ = reporter.need_spec(attempt);
        }
        for (attempt, fence) in give_back {
            if reporter.decline(attempt, fence).is_ok() {
                self.state().awaiting.remove(&attempt);
                (self.notify)(Notice::HandedBack(attempt));
            }
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn pipe(&self, attempt: AttemptId) -> Option<Arc<LogPipe>> {
        let state = self.state();
        state
            .live
            .get(&attempt)
            .map(|l| Arc::clone(&l.logs))
            .or_else(|| state.recovering.get(&attempt).cloned())
    }

    fn send(&self, attempt: AttemptId, fence: Fence, event: Event, summary: Option<Vec<u8>>) {
        let mut state = self.state();
        if state.live.get(&attempt).is_some_and(|live| live.lost) {
            return;
        }
        let sent = match (&state.reporter, &summary) {
            (Some(reporter), Some(summary)) => reporter
                .finish(attempt, fence, event, summary.clone())
                .is_ok(),
            (Some(reporter), None) => reporter.report(attempt, fence, event).is_ok(),
            (None, _) => false,
        };
        if matches!(event, Event::Passed | Event::Failed(_)) {
            let now = Instant::now();
            state.unconfirmed.insert(
                attempt,
                Unconfirmed {
                    fence,
                    event,
                    summary: summary.clone(),
                    first: now,
                    sent: now,
                },
            );
        }
        if !sent {
            state.pending.push((attempt, fence, event, summary));
        }
    }

    fn resend_unconfirmed(&self) {
        let (reporter, due) = {
            let mut state = self.state();
            let now = Instant::now();
            forget_unconfirmed(&mut state.unconfirmed, now);
            let Some(reporter) = state.reporter.clone() else {
                return;
            };
            (reporter, due_resends(&mut state.unconfirmed, now))
        };
        for (attempt, fence, event, summary) in due {
            let _ = match summary {
                Some(bytes) => reporter.finish(attempt, fence, event, bytes),
                None => reporter.report(attempt, fence, event),
            };
        }
    }

    fn stream(
        &self,
        attempt: AttemptId,
        send: impl FnOnce(&Reporter) -> std::result::Result<(), sentinel_link::Error>,
    ) -> bool {
        let Some(watch) = self.state().artifact_waits.get(&attempt).cloned() else {
            return false;
        };
        let _gate = watch.gate.lock().unwrap_or_else(|p| p.into_inner());
        if watch.done().is_some() {
            return false;
        }
        let Some(reporter) = self.state().reporter.clone() else {
            watch.resolve(Reply::Done(ArtifactCode::Store));
            return false;
        };
        if send(&reporter).is_err() {
            watch.resolve(Reply::Done(ArtifactCode::Store));
            return false;
        }
        true
    }
}

impl Report for Inner {
    fn event(&self, attempt: AttemptId, fence: Fence, event: Event) {
        self.send(attempt, fence, event, None);
    }
    fn finish(&self, attempt: AttemptId, fence: Fence, event: Event, summary: Vec<u8>) {
        self.send(attempt, fence, event, Some(summary));
    }
    fn cache_note(&self, attempt: AttemptId, note: CacheNote) {
        (self.notify)(Notice::CachePublished { attempt, note });
    }
    fn cleanup_failed(&self, attempt: AttemptId, what: &'static str, error: &str) {
        Inner::cleanup_failed(self, attempt, what, error);
    }
    fn storage_unmeasured(&self, attempt: AttemptId, unreadable: bool, timed_out: bool) {
        (self.notify)(Notice::StorageUnmeasured {
            attempt,
            unreadable,
            timed_out,
        });
    }
    fn costly_hit(
        &self,
        attempt: AttemptId,
        name: &str,
        costly: sentinel_cache::Costly,
        stats: &sentinel_cache::Stats,
    ) {
        (self.notify)(Notice::CostlyCacheHit {
            attempt,
            name: name.to_owned(),
            costly,
            stats: *stats,
        });
    }
    fn cache_records(
        &self,
        _attempt: AttemptId,
        records: &[sentinel_protocol::summary::CacheRecord],
    ) {
        (self.notify)(Notice::CacheFigures(CacheTotals::of(records)));
    }
    fn fetch_handoff(
        &self,
        attempt: AttemptId,
        from: &str,
        artifact: &str,
        deadline: std::time::Instant,
        sink: &mut dyn sentinel_link::session::HandoffSink,
    ) -> std::result::Result<(), sentinel_link::session::HandoffError> {
        let reporter = self.state().reporter.clone();
        match reporter {
            Some(reporter) => reporter.fetch_handoff(attempt, from, artifact, deadline, sink),
            None => Err(sentinel_link::session::HandoffError::Aborted),
        }
    }
    fn remote(&self) -> Option<std::sync::Arc<dyn sentinel_cache::remote::Remote>> {
        self.state()
            .reporter
            .as_ref()
            .and_then(Reporter::remote_cache)
    }
    fn cost_book(&self) -> Option<&sentinel_cache::CostBook> {
        Some(&self.costs)
    }
}

impl Inner {
    /// Publish one sealed runner-mode artifact: offer it, stream the sealed blob, close it, and answer
    /// what the controller decided. `Stored` means the tenant holds a row for the bytes; anything else
    /// fails the sandbox's upload, which is how a refused artifact is a visible failure rather than a file
    /// only this host keeps.
    fn publish_runner(
        &self,
        lease: [u8; 16],
        sealed: &sentinel_actions::Sealed<'_>,
    ) -> sentinel_actions::Published {
        use sentinel_actions::Published;
        use std::io::Read as _;
        let watch = Watch::new(sealed.name);
        let reporter = {
            let mut state = self.state();
            let Some(reporter) = state.reporter.clone() else {
                return Published::Refused("store");
            };
            // The controller ends the whole session on a second begin for a lease, so an artifact it may
            // still hold open refuses this one here.
            let std::collections::hash_map::Entry::Vacant(open) = state.runner_waits.entry(lease)
            else {
                return Published::Refused("store");
            };
            if reporter
                .runner_artifact_begin(lease, sealed.name, sealed.len, sealed.digest)
                .is_err()
            {
                return Published::Refused("store");
            }
            open.insert(Arc::clone(&watch));
            reporter
        };
        match watch.wait_reply(REPLY_TIMEOUT) {
            Some(Reply::Granted) => {}
            Some(Reply::Done(code)) => return published(code),
            _ => return Published::Refused("store"),
        }
        // A body that cannot be read to its end is closed short: the controller checks its length and digest,
        // refuses it and drops the stage, so the verdict covers a local fault too.
        if let Ok(mut file) = std::fs::File::open(sealed.path) {
            let mut buf = vec![0u8; sentinel_protocol::limits::MAX_ARTIFACT_CHUNK_BYTES];
            let mut seq = 0u32;
            loop {
                let got = match file.read(&mut buf) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Ok(0) | Err(_) => break,
                    Ok(got) => got,
                };
                if let Some(code) = watch.done() {
                    return published(code);
                }
                if reporter
                    .runner_artifact_data(lease, seq, &buf[..got])
                    .is_err()
                {
                    return Published::Refused("store");
                }
                seq += 1;
            }
        }
        if let Some(code) = watch.done() {
            return published(code);
        }
        if reporter.runner_artifact_end(lease, sealed.name).is_err() {
            return Published::Refused("store");
        }
        published(
            watch
                .wait_done(REPLY_TIMEOUT)
                .unwrap_or(ArtifactCode::Store),
        )
    }

    /// Ends a publication the controller never answered. It is closed there too: the controller admits one artifact
    /// per attempt, and a begin that finds this one still open ends the session.
    fn give_up(&self, attempt: AttemptId, name: &str) {
        let reporter = {
            let mut state = self.state();
            state.artifact_waits.remove(&attempt);
            state.reporter.clone()
        };
        if let Some(reporter) = reporter {
            let _ = reporter.artifact_absent(attempt, name, 1);
        }
    }

    /// The watch an answer about `name` belongs to.
    fn artifact_watch(&self, attempt: AttemptId, name: &str) -> Option<Arc<Watch>> {
        self.state()
            .artifact_waits
            .get(&attempt)
            .filter(|watch| watch.name == name)
            .cloned()
    }

    /// What this worker's runner-mode cache tree holds, per repository: the sum of every file under
    /// `actions/cache/<repo>`, which is the figure the tenant's `actions_cache` class is charged.
    fn actions_bytes(&self) -> Vec<(sentinel_core::RepoId, u64)> {
        let root = self.root.join("actions").join("cache");
        let Ok(entries) = std::fs::read_dir(&root) else {
            return Vec::new();
        };
        let mut out: Vec<(sentinel_core::RepoId, u64)> = Vec::new();
        for entry in entries.flatten() {
            let Some(repo) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<sentinel_core::RepoId>().ok())
            else {
                continue;
            };
            let bytes = directory_bytes(&entry.path(), 0);
            if bytes > 0 {
                out.push((repo, bytes));
            }
        }
        // A report larger than the frame admits is refused whole rather than truncated, so the class keeps its
        // last figure instead of a partial one.
        out.truncate(sentinel_protocol::negotiate::MAX_ACTIONS_REPOS + 1);
        out
    }

    /// Tell the controller what those bytes are now. A session that predates the accounting has no frame
    /// for it and keeps its caches uncharged, exactly as before protocol 19.
    fn report_actions(&self) {
        let reporter = self.state().reporter.clone();
        if let Some(reporter) = reporter {
            let _ = reporter.actions_cache(&self.actions_bytes());
        }
    }

    /// Give up the runner-mode caches of these repositories, because their tenant stands at its hard
    /// threshold. A repository whose sandbox is still running keeps its entries: a live job's inputs are
    /// never deleted under it, and its own report after the job ends gives them up then. Nothing removed is
    /// nothing to report: a report that names the same bytes would only be answered with the same eviction.
    fn evict_actions(&self, repos: &[[u8; 16]]) {
        let live: Vec<[u8; 16]> = self
            .state()
            .runners
            .values()
            .filter(|held| held.running.is_some())
            .filter_map(|held| held.scope.as_ref().map(|scope| scope.repo))
            .collect();
        let mut removed = false;
        for repo in repos {
            if live.contains(repo) {
                continue;
            }
            let Some(repo) = sentinel_core::RepoId::from_bytes(*repo).ok() else {
                continue;
            };
            removed |= std::fs::remove_dir_all(
                self.root
                    .join("actions")
                    .join("cache")
                    .join(repo.to_string()),
            )
            .is_ok();
        }
        if removed {
            self.report_actions();
        }
    }
}

/// What a directory holds, in bytes: its files and everything under them, symlinks never followed.
fn directory_bytes(path: &Path, depth: u32) -> u64 {
    if depth > 8 {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            total = total.saturating_add(directory_bytes(&entry.path(), depth + 1));
        } else if let Ok(meta) = entry.metadata() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// What one controller verdict means to the sandbox's upload: only `Stored` is a success, and every other
/// code names why the tenant cannot hold the artifact.
fn published(code: sentinel_link::session::ArtifactCode) -> sentinel_actions::Published {
    use sentinel_link::session::ArtifactCode;
    match code {
        ArtifactCode::Stored => sentinel_actions::Published::Stored,
        ArtifactCode::QuotaExceeded => sentinel_actions::Published::Refused("quota_exceeded"),
        ArtifactCode::TooLarge => sentinel_actions::Published::Refused("too_large"),
        ArtifactCode::Duplicate => sentinel_actions::Published::Refused("duplicate"),
        ArtifactCode::Invalid => sentinel_actions::Published::Refused("invalid"),
        _ => sentinel_actions::Published::Refused("store"),
    }
}

impl artifacts::Sink for Inner {
    fn capable(&self) -> bool {
        self.state()
            .reporter
            .as_ref()
            .is_some_and(Reporter::artifacts)
    }

    fn begin(&self, attempt: AttemptId, name: &str) -> Option<ArtifactCode> {
        let watch = Watch::new(name);
        let reporter = {
            let mut state = self.state();
            let reporter = state.reporter.clone();
            match &reporter {
                Some(r) if r.artifacts() => {
                    state.artifact_waits.insert(attempt, Arc::clone(&watch));
                }
                _ => return Some(ArtifactCode::Stale),
            }
            reporter
        };
        if reporter
            .expect("capability checked")
            .artifact_begin(attempt, name)
            .is_err()
        {
            self.state().artifact_waits.remove(&attempt);
            return Some(ArtifactCode::Store);
        }
        match watch.wait_reply(REPLY_TIMEOUT) {
            Some(Reply::Granted) => None,
            Some(Reply::Done(code)) => {
                self.state().artifact_waits.remove(&attempt);
                Some(code)
            }
            _ => {
                self.give_up(attempt, name);
                Some(ArtifactCode::Store)
            }
        }
    }

    fn digests(&self) -> bool {
        self.state()
            .reporter
            .as_ref()
            .is_some_and(Reporter::digests)
    }

    fn offer(&self, attempt: AttemptId, name: &str, entries: &[Offered], last: bool) -> bool {
        self.stream(attempt, |reporter| {
            reporter.artifact_offer(attempt, name, entries, last)
        })
    }

    fn held(&self, attempt: AttemptId, name: &str) -> std::result::Result<Vec<u32>, ArtifactCode> {
        let Some(watch) = self.state().artifact_waits.get(&attempt).cloned() else {
            return Err(ArtifactCode::Stale);
        };
        match watch.wait_reply(REPLY_TIMEOUT) {
            Some(Reply::Held(held)) => Ok(held),
            Some(Reply::Done(code)) => {
                self.state().artifact_waits.remove(&attempt);
                Err(code)
            }
            _ => {
                self.give_up(attempt, name);
                Err(ArtifactCode::Store)
            }
        }
    }

    fn file(&self, attempt: AttemptId, path: &str, len: u64, mode: u32) -> bool {
        self.stream(attempt, |reporter| {
            reporter.artifact_file(attempt, path, len, mode)
        })
    }

    fn data(&self, attempt: AttemptId, seq: u32, bytes: &[u8]) -> bool {
        self.stream(attempt, |reporter| {
            reporter.artifact_data(attempt, seq, bytes)
        })
    }

    fn end(&self, attempt: AttemptId, name: &str) -> ArtifactCode {
        let Some(watch) = self.state().artifact_waits.get(&attempt).cloned() else {
            return ArtifactCode::Stale;
        };
        {
            let _gate = watch.gate.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(code) = watch.done() {
                self.state().artifact_waits.remove(&attempt);
                return code;
            }
            match self.state().reporter.clone() {
                Some(reporter) => {
                    if reporter.artifact_end(attempt, name).is_err() {
                        watch.resolve(Reply::Done(ArtifactCode::Store));
                    }
                }
                None => watch.resolve(Reply::Done(ArtifactCode::Store)),
            }
        }
        let code = watch
            .wait_done(REPLY_TIMEOUT)
            .unwrap_or(ArtifactCode::Store);
        self.state().artifact_waits.remove(&attempt);
        code
    }

    fn absent(&self, attempt: AttemptId, name: &str, reason: u8) -> ArtifactCode {
        let watch = {
            let mut state = self.state();
            match state.artifact_waits.get(&attempt) {
                Some(watch) => Arc::clone(watch),
                None => {
                    if state.reporter.is_none() {
                        return ArtifactCode::Stale;
                    }
                    let watch = Watch::new(name);
                    state.artifact_waits.insert(attempt, Arc::clone(&watch));
                    watch
                }
            }
        };
        {
            let _gate = watch.gate.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(code) = watch.done() {
                self.state().artifact_waits.remove(&attempt);
                return code;
            }
            match self.state().reporter.clone() {
                Some(reporter) => {
                    if reporter.artifact_absent(attempt, name, reason).is_err() {
                        watch.resolve(Reply::Done(ArtifactCode::Store));
                    }
                }
                None => watch.resolve(Reply::Done(ArtifactCode::Store)),
            }
        }
        let code = watch
            .wait_done(REPLY_TIMEOUT)
            .unwrap_or(ArtifactCode::Store);
        self.state().artifact_waits.remove(&attempt);
        code
    }

    fn settle(&self, attempt: AttemptId, _name: &str) -> ArtifactCode {
        let Some(watch) = self.state().artifact_waits.get(&attempt).cloned() else {
            return ArtifactCode::Store;
        };
        let code = watch
            .wait_done(REPLY_TIMEOUT)
            .unwrap_or(ArtifactCode::Store);
        self.state().artifact_waits.remove(&attempt);
        code
    }
}

impl LinkExecutor for Executor {
    fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    fn availability(&self) -> Option<(u64, sentinel_protocol::negotiate::Availability)> {
        let version = self.images.version().wrapping_add(
            self.cache_version
                .load(std::sync::atomic::Ordering::Relaxed),
        );
        Some((
            version,
            sentinel_protocol::negotiate::Availability {
                images: self
                    .images
                    .held_keys(sentinel_protocol::limits::MAX_LIST_ITEMS),
                cache_bytes: self.cache_bytes.load(std::sync::atomic::Ordering::Relaxed),
                load_ns: 0,
            },
        ))
    }

    fn disk_room(&self) -> Option<u64> {
        if !self
            .measured_disk
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return None;
        }
        crate::spool::free_bytes(&self.root).map(job_disk_room)
    }

    fn prefetch(&self, images: &[String]) {
        self.prefetch.hint(images);
    }

    /// A worker that states no runner image, or one the class's reservation does not fit, declines
    /// the offer: nothing is registered at GitHub until the answer is written, so declining costs
    /// nothing and a runner lease never lands on a machine that cannot start it.
    fn runner_offered(&self, lease: &sentinel_link::session::RunnerLeaseWire) -> bool {
        let Some(policy) = self.runner_policy.get() else {
            return false;
        };
        if !self.ready() || !policy.admits(lease.cpu_millis, lease.memory_bytes) {
            return false;
        }
        let mut state = self.state();
        if state.draining || state.runners.len() >= MAX_RUNNERS || state.reporter.is_none() {
            return false;
        }
        // A microVM runner on a worker whose microVM setup is absent or failed its check would be
        // registered at GitHub and never come online, so it is declined before anything is asked for.
        if policy.sandbox == crate::runner::Sandbox::Microvm && state.runtime.microvm.is_none() {
            return false;
        }
        state.runners.insert(
            lease.lease,
            HeldRunner {
                cpu_millis: lease.cpu_millis,
                memory_bytes: lease.memory_bytes,
                running: None,
                scope: None,
                actions: None,
            },
        );
        true
    }

    /// The one configuration a lease gets. It is spent immediately: the sandbox is built from what
    /// the offer stated, started on its own thread with the configuration on the runner's standard
    /// input, and the bytes are wiped when the runner ends. A configuration this worker cannot use
    /// is wiped here and the lease is dropped, so nothing can start later from it.
    fn runner_config(&self, lease: [u8; 16], mut config: Vec<u8>) {
        let (image, guard, address, sandbox) = match self.runner_policy.get() {
            Some(policy) => match &policy.image {
                Some(image) => (
                    image.clone(),
                    policy.guard.clone(),
                    policy.actions,
                    policy.sandbox,
                ),
                None => {
                    wipe(&mut config);
                    return;
                }
            },
            None => {
                wipe(&mut config);
                return;
            }
        };
        let Some(address) = address else {
            // A worker that states no endpoint address starts no runner: its cache and artifacts would
            // go to GitHub's storage, which is what AR06 exists to prevent.
            wipe(&mut config);
            return;
        };
        let id = match sentinel_core::RunnerLeaseId::from_bytes(lease) {
            Ok(id) => id,
            Err(_) => {
                wipe(&mut config);
                return;
            }
        };
        let state = self.state();
        let network = state.network;
        let setup = match sandbox {
            crate::runner::Sandbox::Container => None,
            crate::runner::Sandbox::Microvm => state.runtime.microvm.clone(),
        };
        // What the sandbox is built from, read under the lock and then carried: the configuration is
        // spent in one go, so nothing below needs a borrow of the held set.
        let (cpu_millis, memory_bytes, scope) = match state.runners.get(&lease) {
            // A lease this worker no longer holds is not asked about: the configuration is a
            // credential, and one it cannot use is dropped rather than kept.
            None => {
                drop(state);
                wipe(&mut config);
                return;
            }
            Some(held) if held.running.is_some() => {
                drop(state);
                wipe(&mut config);
                return;
            }
            Some(held) => (held.cpu_millis, held.memory_bytes, held.scope),
        };
        drop(state);
        let limits = podman::Limits {
            cpu_millis: u32::try_from(cpu_millis).unwrap_or(u32::MAX),
            memory_bytes,
            pids: crate::runner::PIDS,
            disk_bytes: 0,
            lifetime_secs: 0,
        };
        let dir = crate::runner::dir_of(&self.root, id);
        let publisher = Some(Arc::new(RunnerPublisher {
            inner: Arc::clone(&self.0),
            lease: *id.as_bytes(),
        }) as Arc<dyn sentinel_actions::Publisher>);
        let Some((actions, address)) =
            SandboxActions::bind(&self.root, &dir, lease, address, publisher)
                .map(|(actions, address)| (Arc::new(actions), address))
        else {
            wipe(&mut config);
            (self.notify)(Notice::RunnerFailed {
                lease: id,
                error: "the sandbox's cache and artifact endpoint could not be bound".to_owned(),
            });
            self.state().runners.remove(&lease);
            return;
        };
        // A boundary that arrived before the configuration is applied now, so a job's first cache
        // call is already inside it.
        if let Some(scope) = scope {
            actions.scope(&scope);
        }
        let wiring = crate::runner::Actions {
            address,
            anchor: crate::runner::Actions::anchor_of(&dir),
        };
        let grant = crate::runner::Grant {
            network,
            guard: &guard,
            actions: Some(&wiring),
        };
        let built = match (sandbox, setup) {
            (crate::runner::Sandbox::Container, _) => {
                crate::runner::Plan::new(&self.root, self.worker, id, &image, limits, &grant)
                    .map(crate::runner::Sandboxed::Container)
            }
            (crate::runner::Sandbox::Microvm, Some(setup)) => {
                crate::runner::guest::Plan::new(&self.root, setup, id, &image, limits, &grant)
                    .map(crate::runner::Sandboxed::Microvm)
            }
            // The setup went away between the offer and the configuration: nothing to start in.
            (crate::runner::Sandbox::Microvm, None) => Err(crate::Error::Preparation(
                "runner sandbox: no microVM setup".into(),
            )),
        };
        let plan = match built {
            Ok(plan) => plan,
            // A sandbox this worker cannot build is a lease it cannot serve: the configuration is
            // wiped and the lease dropped, so nothing can start from it later.
            Err(_) => {
                wipe(&mut config);
                self.state().runners.remove(&lease);
                return;
            }
        };
        let cancel = Arc::new(AtomicBool::new(false));
        {
            let mut state = self.state();
            let Some(held) = state.runners.get_mut(&lease) else {
                drop(state);
                wipe(&mut config);
                return;
            };
            held.running = Some(Arc::clone(&cancel));
            held.actions = Some(Arc::clone(&actions));
            state.sandboxes.insert(lease);
        }
        let inner = Arc::clone(&self.0);
        let spawned = thread::Builder::new()
            .name(plan.name().to_owned())
            .spawn(move || {
                let _endpoint = actions;
                inner.run_sandbox(id, plan, config, cancel);
                inner.state().sandboxes.remove(&lease);
            });
        if spawned.is_err() {
            // No thread, no runner: the configuration is wiped and the lease is dropped, so the
            // controller's idle bound retires it rather than leaving it live.
            (self.notify)(Notice::RunnerFailed {
                lease: id,
                error: "the worker could not start a thread for the runner".to_owned(),
            });
            let mut state = self.state();
            state.sandboxes.remove(&lease);
            state.runners.remove(&lease);
        }
    }

    /// The boundary the lease's job may read and write, stated by the controller once GitHub names the
    /// job. It reaches the sandbox's endpoint immediately when one is up, and is remembered when the
    /// configuration has not arrived yet.
    fn runner_scoped(&self, lease: [u8; 16], scope: sentinel_link::session::RunnerScopeWire) {
        let mut state = self.state();
        let Some(held) = state.runners.get_mut(&lease) else {
            return;
        };
        held.scope = Some(scope);
        if let Some(actions) = &held.actions {
            actions.scope(&scope);
        }
    }

    fn runner_stopped(&self, lease: [u8; 16]) {
        let held = self.state().runners.remove(&lease);
        if let Some(cancel) = held.and_then(|h| h.running) {
            cancel.store(true, Ordering::Release);
        }
        // The sandbox is over, so what its tenant's cache tree holds is settled: report it, which is also
        // what asks the controller whether those bytes must give way.
        self.report_actions();
    }

    fn actions_cache_evict(&self, repos: &[[u8; 16]]) {
        self.evict_actions(repos);
    }

    fn runner_held(&self) -> Vec<[u8; 16]> {
        self.state().runners.keys().copied().collect()
    }

    fn offered(&self, offer: &Offer) -> bool {
        if !self.ready() {
            return false;
        }
        let state = self.state();
        if state.live.contains_key(&offer.attempt) || state.awaiting.contains_key(&offer.attempt) {
            return true;
        }
        if state.draining
            || state.live.len() + state.awaiting.len() >= MAX_LIST_ITEMS
            || state.reporter.is_none()
        {
            return false;
        }
        drop(state);
        let floor = self
            .admission_floor
            .load(std::sync::atomic::Ordering::Relaxed);
        let free = crate::spool::free_bytes(&self.root);
        if !admits(free, floor) {
            let mut noted = self.refusal_noted.lock().unwrap_or_else(|p| p.into_inner());
            if noted.is_none_or(|at| at.elapsed() >= REFUSAL_NOTICE_EVERY) {
                *noted = Some(Instant::now());
                drop(noted);
                (self.notify)(Notice::OfferRefused {
                    attempt: offer.attempt,
                    free_bytes: free.unwrap_or(0),
                    floor_bytes: floor,
                });
            }
            return false;
        }
        let mut state = self.state();
        if state.draining
            || state.live.len() + state.awaiting.len() >= MAX_LIST_ITEMS
            || state.reporter.is_none()
        {
            return false;
        }
        let now = Instant::now();
        if state.lease_deadline.is_none() {
            state.lease_deadline = Some(now + LEASE.saturating_sub(LEASE_GUARD));
        }
        state.awaiting.insert(
            offer.attempt,
            Awaiting {
                offer: offer.clone(),
                since: now,
                asked: now,
                declining: false,
                canceled: false,
                secrets: Vec::new(),
            },
        );
        true
    }

    fn accepted(&self, attempt: AttemptId) {
        let reporter = {
            let mut state = self.state();
            let Some(waiting) = state.awaiting.get_mut(&attempt) else {
                return;
            };
            waiting.asked = Instant::now();
            state.reporter.clone()
        };
        if let Some(reporter) = reporter {
            let _ = reporter.need_spec(attempt);
        }
    }

    fn stop(&self, attempt: AttemptId) {
        let (live, confirmed_only) = {
            let mut state = self.state();
            let confirmed = state.unconfirmed.remove(&attempt).is_some();
            let waiting = state.awaiting.remove(&attempt).is_some();
            let live = state
                .live
                .get(&attempt)
                .map(|l| (Arc::clone(&l.cancel), l.store.clone()));
            let only = confirmed && !waiting && live.is_none();
            (live, only)
        };
        if confirmed_only {
            return;
        }
        if let Some((cancel, store)) = live {
            cancel.store(true, Ordering::Release);
            let spawned = thread::Builder::new()
                .name(format!("sentinel-stop-{attempt}"))
                .spawn({
                    let (store, root) = (store.clone(), self.root.clone());
                    move || {
                        let _ = crate::sandbox::remove(&root, attempt, &store);
                    }
                });
            if spawned.is_err() {
                let _ = crate::sandbox::remove(&self.root, attempt, &store);
            }
        }
        (self.notify)(Notice::Stopped(attempt));
    }

    fn cancel(&self, attempt: AttemptId) {
        let (cancel, grace, store) = {
            let mut state = self.state();
            let grace = state.cancel_grace;
            match state.live.get_mut(&attempt) {
                Some(live) if !live.canceling => {
                    live.canceling = true;
                    (Arc::clone(&live.cancel), grace, live.store.clone())
                }
                Some(_) => return,
                None => {
                    // Offered and accepted, or its spec arrived and it is starting: the cancel is kept, so the
                    // attempt starts canceled instead of running a job the controller already gave up on.
                    if let Some(waiting) = state.awaiting.get_mut(&attempt) {
                        waiting.canceled = true;
                    } else if let Some(canceled) = state.starting.get_mut(&attempt) {
                        *canceled = true;
                    }
                    return;
                }
            }
        };
        // Desired state is set first, so a step that ends by itself meanwhile is still reported as canceled.
        cancel.store(true, Ordering::Release);
        let executor = Arc::clone(&self.0);
        let spawned = thread::Builder::new()
            .name(format!("sentinel-cancel-{attempt}"))
            .spawn(move || {
                let outcome = crate::sandbox::terminate(&executor.root, attempt, &store, grace);
                match outcome {
                    Ok(podman::Terminated::Graceful | podman::Terminated::Forced) => {
                        let forced = matches!(outcome, Ok(podman::Terminated::Forced));
                        (executor.notify)(Notice::Canceled { attempt, forced });
                    }
                    Ok(podman::Terminated::Gone) | Err(_) => {
                        if let Some(live) = executor.state().live.get_mut(&attempt) {
                            live.canceling = false;
                        }
                    }
                }
            });
        if spawned.is_err()
            && let Some(live) = self.state().live.get_mut(&attempt)
        {
            live.canceling = false;
        }
    }

    fn held(&self) -> Vec<AttemptId> {
        let state = self.state();
        state
            .live
            .keys()
            .chain(state.awaiting.keys())
            .chain(state.unconfirmed.keys())
            .copied()
            .collect()
    }

    fn renewed(&self, until: UnixMillis) {
        self.renewed_at(until, Instant::now());
    }

    /// Monotonic time only: wall-clock skew between the hosts must neither kill live work early nor let it outlive its expiry.
    fn renewed_at(&self, _until: UnixMillis, sent: Instant) {
        self.state().lease_deadline = Some(sent + LEASE.saturating_sub(LEASE_GUARD));
        self.resend_unconfirmed();
    }

    fn attached(&self, reporter: Reporter) {
        self.report_actions();
        let (leftovers, pending, pipes) = {
            let mut state = self.state();
            state.reporter = Some(reporter.clone());
            (
                !state.leftovers.is_empty(),
                std::mem::take(&mut state.pending),
                state
                    .live
                    .values()
                    .map(|l| Arc::clone(&l.logs))
                    .collect::<Vec<_>>(),
            )
        };
        for pipe in pipes {
            pipe.attached(reporter.clone());
        }
        if leftovers {
            let executor = Arc::clone(&self.0);
            // Without a thread they stay for the next session.
            let _ = thread::Builder::new()
                .name("sentinel-recovery".into())
                .spawn(move || executor.abandon_leftovers());
        }
        for (attempt, fence, event, summary) in pending {
            let sent = match &summary {
                Some(bytes) => reporter
                    .finish(attempt, fence, event, bytes.clone())
                    .is_ok(),
                None => reporter.report(attempt, fence, event).is_ok(),
            };
            if !sent {
                self.state().pending.push((attempt, fence, event, summary));
            } else if summary.is_some() || matches!(event, Event::Passed | Event::Failed(_)) {
                recovery::unmark(&self.root, attempt);
            }
        }
        let awaiting: Vec<AttemptId> = {
            let mut state = self.state();
            let now = Instant::now();
            state
                .awaiting
                .iter_mut()
                .filter(|(_, waiting)| !waiting.declining)
                .map(|(attempt, waiting)| {
                    waiting.asked = now;
                    *attempt
                })
                .collect()
        };
        for attempt in awaiting {
            let _ = reporter.need_spec(attempt);
        }
    }

    fn bulk_detached(&self) {
        let pipes: Vec<Arc<LogPipe>> = self
            .state()
            .live
            .values()
            .map(|l| Arc::clone(&l.logs))
            .collect();
        for pipe in pipes {
            pipe.resync();
        }
    }

    fn detached(&self) {
        let (pipes, watches): (Vec<Arc<LogPipe>>, Vec<Arc<Watch>>) = {
            let mut state = self.state();
            state.reporter = None;
            (
                state.live.values().map(|l| Arc::clone(&l.logs)).collect(),
                std::mem::take(&mut state.artifact_waits)
                    .into_values()
                    .chain(std::mem::take(&mut state.runner_waits).into_values())
                    .collect(),
            )
        };
        for pipe in pipes {
            pipe.detached();
        }
        for watch in watches {
            watch.resolve(Reply::Done(ArtifactCode::Store));
        }
    }

    fn artifact_granted(&self, attempt: AttemptId, name: &str) {
        if let Some(watch) = self.artifact_watch(attempt, name) {
            let _gate = watch.gate.lock().unwrap_or_else(|p| p.into_inner());
            watch.resolve(Reply::Granted);
        }
    }

    fn artifact_held(&self, attempt: AttemptId, name: &str, held: &[u32]) {
        if let Some(watch) = self.artifact_watch(attempt, name) {
            watch.resolve(Reply::Held(held.to_vec()));
        }
    }

    fn artifact_verdict(&self, attempt: AttemptId, name: &str, code: ArtifactCode) {
        if let Some(watch) = self.artifact_watch(attempt, name) {
            let _gate = watch.gate.lock().unwrap_or_else(|p| p.into_inner());
            watch.resolve(Reply::Done(code));
        }
    }

    fn runner_artifact_answered(&self, lease: [u8; 16], name: &str, code: ArtifactCode) {
        let mut state = self.state();
        if let std::collections::hash_map::Entry::Occupied(open) = state.runner_waits.entry(lease)
            && open.get().name == name
            && open.get().answer_runner(code)
        {
            open.remove();
        }
    }

    fn log_acked(&self, attempt: AttemptId, through: u64) {
        if let Some(pipe) = self.pipe(attempt) {
            pipe.acked(through);
        }
    }

    fn log_refused(&self, attempt: AttemptId) {
        if let Some(pipe) = self.pipe(attempt) {
            pipe.refused();
        }
    }

    fn log_ended(&self, attempt: AttemptId) {
        if let Some(pipe) = self.pipe(attempt) {
            pipe.end_acked();
        }
    }

    fn spec(&self, attempt: AttemptId, context: JobContext, bytes: Vec<u8>) {
        self.accept_spec(
            attempt,
            context,
            bytes,
            sentinel_protocol::secrets::DeliveryBundle::empty(),
        );
    }

    fn spec_with_secrets(
        &self,
        attempt: AttemptId,
        context: JobContext,
        bytes: Vec<u8>,
        secrets: sentinel_protocol::secrets::DeliveryBundle,
    ) {
        self.accept_spec(attempt, context, bytes, secrets);
    }

    fn fence_of(&self, attempt: AttemptId) -> Option<Fence> {
        self.state()
            .awaiting
            .get(&attempt)
            .filter(|waiting| !waiting.declining)
            .map(|waiting| waiting.offer.fence)
    }

    fn no_spec(&self, attempt: AttemptId) {
        let Some(waiting) = self.state().awaiting.remove(&attempt) else {
            return;
        };
        if !waiting.declining {
            self.send(
                attempt,
                waiting.offer.fence,
                Event::Failed(sentinel_core::FailureClass::Preparation),
                None,
            );
        }
        (self.notify)(Notice::SpecRefused(attempt));
    }
}

/// Releases the claim on the leftover pass when the pass ends, however it ends, and counts the interval from
/// the end: a pass longer than the interval is not followed at once by another.
struct ReapDone<'a>(&'a Inner);

impl ReapDone<'_> {
    fn release(&self) {
        self.0
            .leftover_reaping
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

impl Drop for ReapDone<'_> {
    fn drop(&mut self) {
        *self
            .0
            .leftover_swept
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
        self.release();
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        for live in self.state().live.values() {
            live.cancel.store(true, Ordering::Release);
        }
    }
}

#[cfg(test)]
#[path = "../tests/support/live.rs"]
mod live;

#[cfg(test)]
mod publication_tests;

#[cfg(test)]
mod tests {
    use super::live::{DIGEST, IMAGE, Live, eventually, require_podman};
    use super::*;
    use sentinel_core::{FailureClass, JobState, Outcome};

    fn record(outcome: &str) -> sentinel_protocol::summary::CacheRecord {
        sentinel_protocol::summary::CacheRecord {
            name: "deps".into(),
            class: 1,
            outcome: outcome.into(),
            lookup_ns: Some(1),
            lock_wait_ns: None,
            clone_ns: None,
            first_touch_ns: None,
            files: 0,
            bytes: 0,
            copied_bytes: 0,
            reflink: false,
            commit_ns: None,
            staged_bytes: None,
            reused_bytes: None,
            dirty_bytes: None,
            publish: None,
            costly_hit: false,
            remote_ns: None,
            remote_bytes: 0,
            remote_from: None,
        }
    }

    #[test]
    fn cache_totals_sum_hits_misses_and_only_the_phases_that_ran() {
        let mut hit = record("hit");
        hit.lock_wait_ns = Some(5);
        hit.clone_ns = Some(7);
        hit.first_touch_ns = Some(11);
        hit.bytes = 1000;
        hit.copied_bytes = 400;
        hit.costly_hit = true;
        hit.commit_ns = Some(13);
        hit.staged_bytes = Some(300);
        hit.dirty_bytes = Some(120);
        let mut miss = record("absent");
        miss.bytes = 99;
        miss.copied_bytes = 99;
        miss.commit_ns = Some(17);
        let totals = CacheTotals::of(&[hit, miss, record("hit")]);
        assert_eq!(
            totals,
            CacheTotals {
                entries: 3,
                hits: 2,
                misses: 1,
                costly_hits: 1,
                lock_wait_ns: 5,
                clone_ns: 7,
                first_touch_ns: 11,
                commit_ns: 30,
                restored_bytes: 1000,
                copied_bytes: 400,
                staged_bytes: 300,
                dirty_bytes: 120,
            },
            "a miss restored nothing, so its bytes are not restored bytes"
        );
        assert_eq!(CacheTotals::of(&[]), CacheTotals::default());
    }

    #[test]
    #[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
    fn a_panicking_attempt_is_torn_down_and_reported() {
        require_podman();
        let (live, executor) = Live::start(|dir, worker| {
            Executor::start(dir.to_path_buf(), worker, |_| {}, false).unwrap()
        });
        let yaml = format!(
            "schema: 1\non: [push]\njobs:\n  work:\n    image: {IMAGE}@{DIGEST}\n    resources: {{ cpu: 1, memory: 128MiB }}\n    steps:\n      - id: first\n        run: 'echo before the panic'\n      - id: {}\n        run: 'sleep 300'\n",
            attempt::PANIC_STEP
        );
        let (run, jobs) = live.enqueue(&yaml);
        let job = jobs[0];
        eventually("the job ended", Duration::from_secs(120), || {
            matches!(live.job(job).state, JobState::Terminal(_))
        });
        let row = live.job(job);
        assert_eq!(
            (row.state, row.failure_class),
            (
                JobState::Terminal(Outcome::InfraFailed),
                Some(FailureClass::Runtime)
            )
        );
        eventually("the container removed", Duration::from_secs(30), || {
            podman::owned(live.worker).unwrap().is_empty()
        });
        eventually("nothing held", Duration::from_secs(30), || {
            executor.state_is_idle()
        });
        assert!(
            crate::workspace::Workspace::leftovers(&live.worker_dir)
                .unwrap()
                .is_empty()
        );
        let attempt = live.attempt(job).unwrap();
        let tail = live.logs.tail(run, job, attempt, 0, 100, None).unwrap();
        assert!(tail.complete, "the log was closed");
        assert!(
            tail.frames
                .iter()
                .any(|f| String::from_utf8_lossy(&f.bytes).contains("before the panic"))
        );
        eventually(
            "the marker and the spool gone",
            Duration::from_secs(30),
            || {
                recovery::leftovers(&live.worker_dir).unwrap().is_empty()
                    && crate::spool::Spool::leftovers(&live.worker_dir)
                        .unwrap()
                        .is_empty()
            },
        );
        live.stop();
    }

    #[test]
    #[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
    fn a_shutdown_ends_the_running_attempt_without_reporting_it() {
        require_podman();
        let (live, executor) = Live::start(|dir, worker| {
            Executor::start(dir.to_path_buf(), worker, |_| {}, false).unwrap()
        });
        let yaml = format!(
            "schema: 1\non: [push]\njobs:\n  work:\n    image: {IMAGE}@{DIGEST}\n    resources: {{ cpu: 1, memory: 128MiB }}\n    steps:\n      - id: wait\n        run: 'echo started; sleep 300'\n"
        );
        let (run, jobs) = live.enqueue(&yaml);
        let job = jobs[0];
        eventually("the step started", Duration::from_secs(120), || {
            live.printed(run, job, "started")
        });
        assert!(!podman::owned(live.worker).unwrap().is_empty());
        executor.shutdown(Duration::from_secs(60));
        assert!(
            podman::owned(live.worker).unwrap().is_empty(),
            "the container survived the shutdown"
        );
        assert_eq!(executor.attempts_live(), 0);
        assert!(
            crate::workspace::Workspace::leftovers(&live.worker_dir)
                .unwrap()
                .is_empty()
        );
        assert!(
            !matches!(live.job(job).state, JobState::Terminal(_)),
            "a leaving worker reported a verdict"
        );
        live.stop();
    }

    fn unconfirmed(sent: Instant, summary: Option<Vec<u8>>) -> Unconfirmed {
        Unconfirmed {
            fence: Fence(3),
            event: Event::Passed,
            summary,
            first: sent,
            sent,
        }
    }

    #[test]
    fn an_unconfirmed_verdict_is_resent_on_its_interval_with_its_summary() {
        let (a, b) = (AttemptId::new(), AttemptId::new());
        let t0 = Instant::now();
        let mut map = HashMap::new();
        map.insert(a, unconfirmed(t0, Some(b"summary".to_vec())));
        map.insert(b, unconfirmed(t0 + Duration::from_secs(3), None));
        assert!(due_resends(&mut map, t0 + REPORT_RESEND - Duration::from_millis(1)).is_empty());
        let due = due_resends(&mut map, t0 + REPORT_RESEND);
        assert_eq!(due.len(), 1);
        let (attempt, fence, event, summary) = &due[0];
        assert_eq!(
            (*attempt, *fence, *event, summary.as_deref()),
            (a, Fence(3), Event::Passed, Some(&b"summary"[..]))
        );
        assert!(due_resends(&mut map, t0 + REPORT_RESEND + Duration::from_secs(1)).is_empty());
        let later = due_resends(&mut map, t0 + REPORT_RESEND * 2);
        let mut got: Vec<_> = later.iter().map(|d| d.0).collect();
        got.sort_by_key(|id| id.as_bytes().to_vec());
        let mut want = vec![a, b];
        want.sort_by_key(|id| id.as_bytes().to_vec());
        assert_eq!(got, want);
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn an_unconfirmed_verdict_is_kept_until_its_keep_window_ends() {
        let a = AttemptId::new();
        let t0 = Instant::now();
        let mut map = HashMap::new();
        map.insert(a, unconfirmed(t0, None));
        forget_unconfirmed(&mut map, t0 + REPORT_KEEP - Duration::from_secs(1));
        assert!(map.contains_key(&a), "still held and renewing its lease");
        forget_unconfirmed(&mut map, t0 + REPORT_KEEP);
        assert!(map.is_empty());
    }
}

/// The executor without a Podman: enough of it to exercise its own bookkeeping.
#[cfg(test)]
mod bookkeeping_tests {
    use std::path::Path;

    use super::*;
    use sentinel_core::{JobId, RepoId, RunId, TenantId};
    use sentinel_link::session::EventContext;
    use sentinel_pipeline::{PinnedSource, compile_str};
    use sentinel_protocol::{
        cache::Trust,
        secrets::{DeliveryBundle, DeliveryTarget, DeliveryValue, TargetKind},
    };

    pub(super) fn executor(root: &Path) -> (Executor, Arc<Mutex<Vec<String>>>) {
        for dir in [
            crate::workspace::WORKSPACES_DIR,
            crate::spool::SPOOL_DIR,
            recovery::ATTEMPTS_DIR,
        ] {
            crate::private_dir_all(&root.join(dir)).unwrap();
        }
        let notices = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&notices);
        let images = Images::with_download(|_, _, _, _, _, _| Ok(false));
        let prefetch = crate::prefetch::Prefetcher::new(
            images.clone(),
            crate::prefetch::Bounds::default(),
            crate::prefetch::PodmanProbe::new(),
        );
        let executor = Executor::assemble(
            root.to_path_buf(),
            sentinel_core::WorkerId::new(),
            images,
            prefetch,
            None,
            Box::new(move |notice| {
                let line = match notice {
                    Notice::WorkspacesReaped(n) => format!("reaped {n}"),
                    Notice::CleanupFailed { attempt, what, .. } => {
                        format!("failed {what} {attempt}")
                    }
                    other => format!("{other:?}"),
                };
                seen.lock().unwrap().push(line);
            }),
        );
        executor.ready.store(true, Ordering::Release);
        (executor, notices)
    }

    /// The watchdog's decision to run a pass, with the pass run on the calling thread.
    fn reap_due_now(executor: &Executor) {
        if executor.claim_leftover_pass() {
            let _done = ReapDone(executor);
            executor.reap_leftovers();
        }
    }

    fn plant(root: &Path, attempt: AttemptId) {
        let ws = crate::workspace::Workspace::create(root, attempt).unwrap();
        ws.create_tmp().unwrap();
        std::fs::write(ws.path().join("f"), b"x").unwrap();
    }

    fn exists(root: &Path, attempt: AttemptId) -> bool {
        let parent = root.join(crate::workspace::WORKSPACES_DIR);
        parent.join(attempt.to_string()).exists() || parent.join(format!("{attempt}.tmp")).exists()
    }

    #[test]
    fn a_directory_left_by_a_finished_runner_is_reaped_by_the_running_worker() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        let [left, held, ending] = [(); 3].map(|()| sentinel_core::RunnerLeaseId::new());
        let checkout = |lease| crate::runner::dir_of(dir.path(), lease).join("work");
        for lease in [left, held, ending] {
            crate::private_dir_all(&checkout(lease)).unwrap();
        }
        executor.state().runners.insert(
            *held.as_bytes(),
            HeldRunner {
                cpu_millis: 1_000,
                memory_bytes: 1 << 30,
                running: None,
                scope: None,
                actions: None,
            },
        );
        // Its lease is over, its sandbox is still being removed.
        executor.state().sandboxes.insert(*ending.as_bytes());
        reap_due_now(&executor);
        assert!(!crate::runner::dir_of(dir.path(), left).exists());
        assert!(checkout(held).exists());
        assert!(checkout(ending).exists());
    }

    #[test]
    fn a_workspace_left_by_a_finished_attempt_is_reaped_by_the_running_worker() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, notices) = executor(dir.path());
        let (left, running) = (AttemptId::new(), AttemptId::new());
        plant(dir.path(), left);
        plant(dir.path(), running);
        // An attempt between its spec arriving and its live entry has no workspace yet, but is not a leftover either.
        executor.state().starting.insert(running, false);
        executor.reap_leftovers();
        assert!(!exists(dir.path(), left), "the leftover stayed");
        assert!(
            exists(dir.path(), running),
            "an attempt in progress lost its workspace"
        );
        assert_eq!(*notices.lock().unwrap(), vec!["reaped 1".to_string()]);
        // Once it is no longer in progress its tree is a leftover like any other.
        executor.state().starting.remove(&running);
        executor.reap_leftovers();
        assert!(!exists(dir.path(), running));
    }

    #[test]
    fn a_leftover_that_cannot_be_removed_is_reported_once_and_retried() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, notices) = executor(dir.path());
        let stuck = AttemptId::new();
        // A file where the workspace should be cannot be removed as a tree, whoever runs the test.
        let path = dir
            .path()
            .join(crate::workspace::WORKSPACES_DIR)
            .join(stuck.to_string());
        std::fs::write(&path, b"x").unwrap();
        executor.reap_leftovers();
        executor.reap_leftovers();
        assert_eq!(
            *notices.lock().unwrap(),
            vec![format!("failed workspace {stuck}")],
            "one notice per attempt, not per retry"
        );
        // Whatever held it is gone: the next pass removes it and forgets the failure, so a new one is reported.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        executor.reap_leftovers();
        assert!(!path.exists());
        std::fs::write(&path, b"x").unwrap();
        executor.reap_leftovers();
        assert_eq!(notices.lock().unwrap().len(), 3);
    }

    #[test]
    fn the_leftover_pass_is_rate_limited_but_runs_the_first_time() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        let (first, second) = (AttemptId::new(), AttemptId::new());
        plant(dir.path(), first);
        reap_due_now(&executor);
        assert!(!exists(dir.path(), first));
        plant(dir.path(), second);
        reap_due_now(&executor);
        assert!(
            exists(dir.path(), second),
            "a second pass ran inside the interval"
        );
    }

    #[test]
    fn a_pass_in_progress_is_never_joined_by_a_second_one_and_the_watchdog_does_not_wait() {
        use std::sync::atomic::Ordering::Acquire;
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        let left = AttemptId::new();
        plant(dir.path(), left);
        // A long pass holds the claim (as a deletion of millions of files would) ...
        assert!(executor.claim_leftover_pass());
        *executor.leftover_swept.lock().unwrap() = None;
        // ... so the watchdog's tick returns at once, starts nothing, and leaves the tree for the running pass.
        Inner::spawn_reaper(&executor.0);
        assert!(exists(dir.path(), left), "a second pass started");
        assert!(executor.leftover_reaping.load(Acquire));
        // When the pass ends, the claim is released and the interval counts from that moment.
        drop(ReapDone(&executor));
        assert!(!executor.leftover_reaping.load(Acquire));
        assert!(
            !executor.claim_leftover_pass(),
            "the interval restarts at the end of a pass"
        );
    }

    #[test]
    fn the_watchdog_hands_a_due_pass_to_a_thread_of_its_own() {
        use std::sync::atomic::Ordering::Acquire;
        let dir = tempfile::tempdir().unwrap();
        let (executor, notices) = executor(dir.path());
        let left = AttemptId::new();
        plant(dir.path(), left);
        Inner::spawn_reaper(&executor.0);
        let until = Instant::now() + Duration::from_secs(20);
        while (exists(dir.path(), left) || executor.leftover_reaping.load(Acquire))
            && Instant::now() < until
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(!exists(dir.path(), left), "the pass never ran");
        assert_eq!(*notices.lock().unwrap(), vec!["reaped 1".to_string()]);
        // Not due again inside the interval.
        let again = AttemptId::new();
        plant(dir.path(), again);
        Inner::spawn_reaper(&executor.0);
        thread::sleep(Duration::from_millis(100));
        assert!(exists(dir.path(), again));
    }

    #[test]
    fn a_failed_workspace_removal_reported_by_an_attempt_is_not_repeated_by_the_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, notices) = executor(dir.path());
        let attempt = AttemptId::new();
        Report::cleanup_failed(&*executor, attempt, "workspace", "busy");
        let path = dir
            .path()
            .join(crate::workspace::WORKSPACES_DIR)
            .join(attempt.to_string());
        std::fs::write(&path, b"x").unwrap();
        executor.reap_leftovers();
        assert_eq!(
            *notices.lock().unwrap(),
            vec![format!("failed workspace {attempt}")]
        );
    }

    #[test]
    fn a_failed_sandbox_removal_arms_the_container_pass_and_a_workspace_failure_does_not() {
        use std::sync::atomic::Ordering::Acquire;
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        Report::cleanup_failed(&*executor, AttemptId::new(), "workspace", "busy");
        assert!(!executor.sandbox_leak.load(Acquire));
        Report::cleanup_failed(&*executor, AttemptId::new(), "sandbox", "podman rm");
        assert!(executor.sandbox_leak.load(Acquire));
    }

    #[test]
    fn the_panic_cleanup_removes_the_job_tmp_with_the_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let attempt = AttemptId::new();
        plant(dir.path(), attempt);
        assert!(exists(dir.path(), attempt));
        crate::workspace::remove_attempt_dirs(
            &dir.path()
                .join(crate::workspace::WORKSPACES_DIR)
                .join(attempt.to_string()),
        )
        .unwrap();
        assert!(
            !exists(dir.path(), attempt),
            "the job /tmp outlived its workspace"
        );
    }

    fn spec() -> RunSpec {
        let yaml = "schema: 1\non: [push]\njobs:\n  build:\n    image: busybox\n    secrets: [OCI_AUTH]\n    registry_auth: OCI_AUTH\n    steps:\n      - id: test\n        run: echo test\n";
        RunSpec::new(
            PinnedSource::new("file:///nowhere", &"a".repeat(40), None).unwrap(),
            compile_str(yaml).unwrap(),
        )
        .unwrap()
    }

    fn context(tenant: Option<TenantId>) -> JobContext {
        JobContext {
            outputs: Vec::new(),
            source: None,
            source_valid_until: None,
            checkouts: Vec::new(),
            run: RunId::new(),
            repo: RepoId::new(),
            repo_name: "app".into(),
            job: JobId::new(),
            job_name: "build".into(),
            sha: "a".repeat(40),
            event: EventContext {
                name: "push".into(),
                ref_name: "main".into(),
                base_ref: None,
                pr_number: None,
                key: "k".into(),
            },
            cancelled: false,
            needs: Vec::new(),
            tenant,
            trust: Trust::Protected,
            reuse_fresh: false,
        }
    }

    fn registry_bundle() -> DeliveryBundle {
        DeliveryBundle {
            values: vec![DeliveryValue::new(b"{\"auths\":{}}".to_vec())],
            targets: vec![DeliveryTarget {
                step: 0,
                name: "OCI_AUTH".into(),
                value: 0,
                target: TargetKind::RegistryAuth,
            }],
        }
    }

    #[test]
    fn a_store_that_cannot_be_decided_fails_the_attempt_and_never_runs_it_in_the_shared_one() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        let offer = Offer {
            attempt: AttemptId::new(),
            tenant: TenantId::new(),
            run: RunId::new(),
            job: JobId::new(),
            fence: Fence(1),
            lease_until: UnixMillis(i64::MAX),
            cpu_millis: 1000,
            memory_bytes: 128 << 20,
            image_digest: format!("sha256:{}", "0".repeat(64)),
            image_platform: "linux/amd64".into(),
            job_index: 0,
        };
        let attempt = offer.attempt;
        // Registry credentials need the tenant's own store, and this job's context names no tenant.
        executor.spawn(
            offer,
            spec(),
            context(None),
            0,
            Vec::new(),
            registry_bundle(),
        );
        let state = executor.state();
        assert!(
            state.live.is_empty(),
            "an attempt that cannot get its store must not run"
        );
        assert!(state.pending.iter().any(|(id, _, event, _)| {
            *id == attempt
                && matches!(
                    event,
                    Event::Failed(sentinel_core::FailureClass::Preparation)
                )
        }));
        assert!(
            recovery::leftovers(dir.path()).unwrap().is_empty(),
            "no marker for an attempt that never started"
        );
        drop(state);
        assert!(
            crate::spool::Spool::leftovers(dir.path())
                .unwrap()
                .is_empty(),
            "the spool of an attempt that never started stayed until the next process start"
        );
    }

    #[test]
    fn an_offer_that_arrives_while_draining_leaves_no_spool_behind() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        executor.state().draining = true;
        let offer = Offer {
            attempt: AttemptId::new(),
            tenant: TenantId::new(),
            run: RunId::new(),
            job: JobId::new(),
            fence: Fence(1),
            lease_until: UnixMillis(i64::MAX),
            cpu_millis: 1000,
            memory_bytes: 128 << 20,
            image_digest: format!("sha256:{}", "0".repeat(64)),
            image_platform: "linux/amd64".into(),
            job_index: 0,
        };
        executor.spawn(
            offer,
            spec(),
            context(None),
            0,
            Vec::new(),
            registry_bundle(),
        );
        assert!(executor.state().live.is_empty());
        assert!(
            crate::spool::Spool::leftovers(dir.path())
                .unwrap()
                .is_empty()
        );
    }
}
