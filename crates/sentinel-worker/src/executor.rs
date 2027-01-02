//! A report made without a session waits in memory for the next one. An attempt the worker gives up itself (lost lease,
//! shutdown) is not reported: the controller settles it by expiry, as it would after a crash.

use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_core::{AttemptId, Event, Fence, UnixMillis};
use sentinel_link::session::{
    ArtifactCode, Capacity, Executor as LinkExecutor, JobContext, Offer, Offered, Reporter,
};
use sentinel_pipeline::{RunSpec, schema::Os};
use sentinel_protocol::negotiate::Capabilities;
use sentinel_protocol::{
    limits::MAX_LIST_ITEMS,
    summary::{AttemptSummary, Settlement},
};

use crate::{
    Result,
    artifacts::{self, REPLY_TIMEOUT},
    attempt::{self, CacheNote, Cancel, Job, Report, Verdict},
    host::Isolation,
    images::Images,
    logpipe::{Courier, LogPipe, Word as LogWord},
    podman,
    recovery::{self, Leftover, Recovered},
    redact::Redactor,
    room::{self, Bound, Promise, ROOM},
    seals::Seals,
    spool::{DEFAULT_SPOOL_QUOTA, DEFAULT_SPOOL_RESERVE, Refused, SpoolSpace},
};

#[derive(Debug)]
pub enum Notice {
    Started(AttemptId),
    Finished(AttemptId, Verdict),
    SpecRefused(AttemptId),
    /// Whether this worker takes Windows jobs from now on, or why not.
    Windows(std::result::Result<(), String>),
    /// An activation that was asked for ended without a verdict on the image: why.
    WindowsNotActivated(String),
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
    /// The machine gives jobs other memory bounds than this worker set. Said once.
    OtherBounds(String),
    /// A microVM booted although a snapshot was wanted, and why. Said once an hour for guests of the same kind.
    ColdStart {
        attempt: AttemptId,
        why: String,
    },
    /// Podman's whole error, mirrors and proxies included. What the job is told leaves those out.
    PullFailed(String),
    /// What this machine may not keep any more is gone. It took no job until then.
    Wiped,
    /// It is not, so this machine takes no job; the worker tries again.
    WipeFailed(String),
    /// On a machine where others have root a file of a tenant without a job is still open, so the tenant's directory
    /// could not be locked.
    StillReadable,
    /// Something else of a tenant without a job, such as its private images, could not be removed there; and why.
    StillThere(String),
    /// The machine is one where others have root, and its file system cannot encrypt.
    KeepsNothing,
    /// It can, but the kernel did not take a tenant's key, so this time nothing of the tenant is kept.
    KeyRefused,
    /// Containers here cannot be shown a cache through an overlay, so every job gets a copy of its own; and why.
    CachesCopied(String),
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
    /// So many files and snapshots of microVMs, which a former version of the worker made, were removed at the start.
    FormerRemoved(usize),
    /// What a store holds is not known, so nothing of it goes, however full the disk is.
    ImagesUnread(String),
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
    /// What an attempt left behind could not be removed (`what` is `workspace` or `sandbox`). The worker keeps
    /// retrying while it runs. The notice comes once for a workspace, and once for each reason in a row for a sandbox.
    CleanupFailed {
        attempt: AttemptId,
        what: &'static str,
        error: String,
    },
    /// Where the processes of an attempt's container are is not known, so only Podman can end it.
    ContainerUnseen(AttemptId),
    /// The sandbox of an attempt could not be removed for [`STUCK_AFTER`].
    SandboxStuck {
        attempt: AttemptId,
        error: String,
    },
    /// Workspaces that finished attempts left behind were removed while the worker ran.
    WorkspacesReaped(usize),
    /// A runner's guest is up and its listener is about to be handed the configuration: how the guest
    /// started and how long it took, the warm-start evidence runner mode is measured by. A
    /// container sandbox has no start mode and sends none.
    RunnerStarted {
        lease: sentinel_core::RunnerLeaseId,
        start: crate::microvm::StartReport,
    },
    /// Runners can start from the image from now on; how long that took.
    RunnerImageReady(Duration),
    /// They cannot, and every runner offer is declined until a try after `retry` succeeds.
    RunnerImageUnusable {
        error: String,
        retry: Duration,
    },
    /// One runner's sandbox ended: the container is gone and nothing writable of it survives.
    RunnerEnded {
        lease: sentinel_core::RunnerLeaseId,
        code: Option<i32>,
        canceled: bool,
    },
    /// A runner could not be started or ended badly.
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

/// Free space below which every offer is refused. An offer does not state the job's disk, so this protects the file
/// system and does not fit the job: that is the controller's part.
pub fn admission_floor(total: u64) -> u64 {
    (total / 8).clamp(512 << 20, 2 << 30)
}

/// The scratch disk a host offers jobs out of `free` bytes on the data directory's file system: the free
/// space less the [`admission_floor`].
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
/// How long before the controller could expire the lease this worker gives up its attempts.
pub const LEASE_GUARD: Duration = Duration::from_secs(5);
const LEASE: Duration = Duration::from_millis(sentinel_protocol::limits::LEASE_MS as u64);
const WATCHDOG_INTERVAL: Duration = Duration::from_secs(1);

/// How long a job that was to end at once may take before the controller is told what it still holds. That costs a
/// session, and most are gone before.
const WITHHOLD_AFTER: Duration = Duration::from_secs(5);

/// The wait before a leftover the controller could not be told of is tried again.
const ABANDON_RETRY: Duration = Duration::from_secs(1);
pub const SPEC_RETRY: Duration = Duration::from_secs(10);
const REPORT_RESEND: Duration = Duration::from_secs(5);
const REPORT_KEEP: Duration = Duration::from_secs(600);
pub const SPEC_DEADLINE: Duration = Duration::from_secs(60);

struct Live {
    fence: Fence,
    cancel: Cancel,
    /// The word that a step began is out, or on its way.
    stepped: bool,
    logs: Arc<LogPipe>,
    canceling: bool,
    lost: bool,
    /// The verdict is out: what still runs here is this worker's own cleanup, which no cancel and no lost lease is
    /// about.
    settling: bool,
    /// Since when the controller may give its capacity to others although processes of it may still run here.
    overdue: Option<Instant>,
    /// What it asked for.
    asked: Capacity,
    /// What of its containers takes memory.
    footprint: Option<podman::Footprint>,
    store: podman::Store,
    /// What it may take of this machine.
    memory: Promise,
}

impl Live {
    /// Ends the job at once, whatever Podman does: it may wait for the lock of its store for longer than the lease has
    /// left. The sandbox is still to be removed, from the store that is returned; a microVM ends with that. `None` when
    /// somebody is at it already.
    fn end(&mut self) -> Option<podman::Store> {
        self.canceling = true;
        self.cancel.store(true, Ordering::Release);
        if let Some(footprint) = &self.footprint {
            footprint.kill();
        }
        if self.overdue.is_some() {
            return None;
        }
        self.overdue = Some(Instant::now());
        Some(self.store.clone())
    }
}

/// Why an attempt never started here.
struct Unprepared {
    class: sentinel_core::FailureClass,
    summary: Option<Vec<u8>>,
}

impl Unprepared {
    fn of(class: sentinel_core::FailureClass) -> Unprepared {
        let summary = None;
        Unprepared { class, summary }
    }

    fn because(detail: String) -> Unprepared {
        let summary = AttemptSummary {
            detail,
            ..AttemptSummary::default()
        };
        Unprepared {
            class: sentinel_core::FailureClass::Preparation,
            summary: summary.encode().ok(),
        }
    }
}

struct Awaiting {
    offer: Offer,
    since: Instant,
    asked: Instant,
    declining: bool,
    /// A cancel arrived before the spec did: the attempt starts canceled.
    canceled: bool,
    secrets: Vec<sentinel_protocol::secrets::SecretBytes>,
    memory: Promise,
}

/// Why a delivery cannot be used, or `None`. It names the secret and never shows its value.
pub(crate) fn refused_delivery(
    spec: &RunSpec,
    job_index: usize,
    bundle: &sentinel_protocol::secrets::DeliveryBundle,
) -> Option<String> {
    use sentinel_protocol::secrets::TargetKind;
    let mismatch = || Some("the delivered secrets are not the ones the job declares".to_owned());
    let Some(job) = spec.pipeline.jobs.get(job_index).map(|job| &job.spec) else {
        return mismatch();
    };
    if !bundle.valid() {
        return mismatch();
    }
    let mut expected = HashSet::with_capacity(
        job.steps
            .iter()
            .map(|step| step.secrets.len() + step.secret_files.len())
            .sum::<usize>()
            + usize::from(job.registry_auth.is_some())
            + usize::from(!job.permissions.is_empty()),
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
    if !job.permissions.is_empty() {
        expected.insert((
            0,
            sentinel_protocol::secrets::TOKEN_NAME.to_owned(),
            TargetKind::Token,
        ));
    }
    if expected.len() != bundle.targets.len() {
        return mismatch();
    }
    let mut seen = HashSet::with_capacity(expected.len());
    let mut referenced = vec![false; bundle.values.len()];
    for target in &bundle.targets {
        let key = (target.step, target.name.clone(), target.target.clone());
        if !expected.contains(&key) || !seen.insert(key) {
            return mismatch();
        }
        let Some(value) = bundle.values.get(target.value as usize) else {
            return mismatch();
        };
        referenced[target.value as usize] = true;
        let bytes = value.expose();
        let fault = if bytes.len() < crate::redact::MIN_SECRET_BYTES {
            Some(format!(
                "shorter than {} bytes",
                crate::redact::MIN_SECRET_BYTES
            ))
        } else {
            match &target.target {
                // Line breaks are safe: the value reaches the step between single quotes (`write_export`).
                TargetKind::Environment | TargetKind::Token
                    if bytes.contains(&0) || std::str::from_utf8(bytes).is_err() =>
                {
                    Some("not text, which only a secret file can hold".to_owned())
                }
                TargetKind::RegistryAuth if !registry_auth_shape(bytes) => {
                    Some("not a registry login of the form {\"auths\": {…}}".to_owned())
                }
                TargetKind::Environment
                | TargetKind::File { .. }
                | TargetKind::RegistryAuth
                | TargetKind::Token => None,
            }
        };
        if let Some(fault) = fault {
            return Some(format!("secret {}: {fault}", target.name));
        }
    }
    if referenced.into_iter().all(|used| used) {
        None
    } else {
        mismatch()
    }
}

/// Credential helpers and Docker config extensions could run helpers or add auth sources, so only the explicit auths
/// map is accepted.
fn registry_auth_shape(bytes: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(bytes).is_ok_and(|auth| {
        auth.as_object().is_some_and(|auth| {
            auth.len() == 1 && auth.get("auths").is_some_and(serde_json::Value::is_object)
        })
    })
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

    fn accepted(spec: &RunSpec, bundle: &DeliveryBundle) -> bool {
        refused_delivery(spec, 0, bundle).is_none()
    }

    #[test]
    fn only_the_exact_declared_targets_and_oci_auth_shape_are_accepted() {
        let spec = spec();
        let auth = br#"{"auths":{"ghcr.io":{"auth":"dG9rZW4="}}}"#;
        assert!(accepted(&spec, &bundle(b"token", auth, true)));
        assert!(!accepted(&spec, &bundle(b"token", auth, false)));
        assert!(!accepted(&spec, &bundle(b"123", auth, true)));
        assert!(accepted(
            &spec,
            &bundle(b"-----BEGIN KEY-----\r\nAAAA\n", auth, true)
        ));
        assert!(!accepted(
            &spec,
            &bundle(b"token", br#"{"auths":[]}"#, true)
        ));
        assert!(!accepted(
            &spec,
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
        assert!(!accepted(&spec, &extra));

        let mut duplicate = bundle(b"token", auth, true);
        duplicate.targets.push(duplicate.targets[1].clone());
        assert!(!accepted(&spec, &duplicate));

        let mut unreferenced = bundle(b"token", auth, true);
        unreferenced
            .values
            .push(DeliveryValue::new(b"extra".to_vec()));
        assert!(!accepted(&spec, &unreferenced));
    }
}

/// What this worker says about an attempt, in the order it happens.
#[derive(Clone, Debug, PartialEq)]
enum Word {
    /// A phase of the job, or its end when nothing of it is left here.
    Report(Event, Option<Vec<u8>>),
    /// The end of the job, with its remains still to put away.
    Verdict(Event, Option<Vec<u8>>),
    /// The remains are gone.
    Settled(Option<Vec<u8>>),
}

impl Word {
    fn ends_the_job(&self) -> bool {
        matches!(
            self,
            Word::Report(Event::Passed | Event::AllowedFailure | Event::Failed(_), _)
                | Word::Verdict(..)
        )
    }

    fn say(self, reporter: &Reporter, attempt: AttemptId, fence: Fence) -> bool {
        match self {
            Word::Report(event, None) => reporter.report(attempt, fence, event),
            Word::Report(event, Some(summary)) => reporter.finish(attempt, fence, event, summary),
            Word::Verdict(event, summary) => reporter.verdict(attempt, fence, event, summary),
            Word::Settled(settlement) => reporter.settled(attempt, fence, settlement),
        }
        .is_ok()
    }
}

struct Unconfirmed {
    fence: Fence,
    word: Word,
    first: Instant,
    sent: Instant,
}

fn forget_unconfirmed(unconfirmed: &mut HashMap<AttemptId, Unconfirmed>, now: Instant) {
    unconfirmed.retain(|_, u| now.saturating_duration_since(u.first) < REPORT_KEEP);
}

fn due_resends(
    unconfirmed: &mut HashMap<AttemptId, Unconfirmed>,
    now: Instant,
) -> Vec<(AttemptId, Fence, Word)> {
    let mut due = Vec::new();
    for (attempt, u) in unconfirmed.iter_mut() {
        if now.saturating_duration_since(u.sent) >= REPORT_RESEND {
            u.sent = now;
            due.push((*attempt, u.fence, u.word.clone()));
        }
    }
    due
}

/// The removal of what a machine must not keep once others can get root on it, and of what it has no use for once
/// they cannot.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cleaning {
    Done,
    /// No offer is taken from here on. It starts when the last job has ended.
    Due,
    Running,
}

struct State {
    reporter: Option<Reporter>,
    unconfirmed: HashMap<AttemptId, Unconfirmed>,
    awaiting: HashMap<AttemptId, Awaiting>,
    /// From the moment the spec arrived.
    live: HashMap<AttemptId, Live>,
    pending: Vec<(AttemptId, Fence, Word)>,
    lease_deadline: Option<Instant>,
    cancel_grace: Duration,
    prepare_hold: Option<attempt::Hold>,
    network: podman::Network,
    runtime: attempt::Runtime,
    leftovers: Vec<Leftover>,
    recovering: HashMap<AttemptId, Arc<LogPipe>>,
    artifact_waits: HashMap<AttemptId, Arc<Watch>>,
    draining: bool,
    /// Other people can get root on this machine, as the controller said last. Absent until it said so once.
    exposed: Option<bool>,
    cleaning: Cleaning,
    /// Runner-mode leases this worker holds. A lease stays here until nothing of its sandbox is left, because
    /// the controller gives its capacity away once this worker stops naming it.
    runners: HashMap<[u8; 16], HeldRunner>,
    /// The overdue attempts whose share the capacity of this session leaves out.
    withheld: HashSet<AttemptId>,
    /// The memory it leaves out for machines that are no job's.
    spared: u64,
}

impl State {
    /// The controller places jobs by the capacity the session stated. While that includes what an overdue attempt still
    /// holds, any offer may be for that room, and none says so.
    fn overcommitted(&self) -> bool {
        self.live
            .iter()
            .any(|(attempt, live)| live.overdue.is_some() && !self.withheld.contains(attempt))
    }

    /// What a job that asks for `memory` bytes may take, before it is known how it wants to run.
    fn most(&self, memory: u64) -> u64 {
        match self.runtime.default {
            Some(Isolation::Microvm) => crate::microvm::most(memory, false),
            _ => crate::memory::most(memory),
        }
    }

    fn takes_offers(&self) -> bool {
        !self.draining
            && self.cleaning == Cleaning::Done
            && self.live.len() + self.awaiting.len() < MAX_LIST_ITEMS
            && self.reporter.is_some()
            && !self.overcommitted()
    }
}

/// One ephemeral runner this worker has been given capacity for: the class reservation its offer
/// stated, and — once its configuration arrives — the sandbox it runs in. The configuration itself
/// is never kept here: it goes straight into the start, which hands it to the runner on its
/// standard input and wipes it afterwards.
struct HeldRunner {
    cpu_millis: u64,
    memory_bytes: u64,
    lifetime_secs: u64,
    /// What it may take of this machine.
    _memory: Promise,
    /// Set from the start of the sandbox until it is gone: stopping the lease stops it.
    running: Option<Arc<AtomicBool>>,
}

/// The most runner leases one worker holds at once.
const MAX_RUNNERS: usize = 16;

/// The first and the longest wait before the removal of a sandbox is tried again.
const REMOVAL_RETRY_MIN: Duration = Duration::from_secs(1);
const REMOVAL_RETRY_MAX: Duration = Duration::from_secs(60);

/// How long a sandbox that cannot be removed is only this worker's own trouble.
const STUCK_AFTER: Duration = Duration::from_secs(10 * 60);

/// A sandbox whose removal failed: how it is found, and what was said about it.
#[derive(Clone, Debug)]
pub struct Stuck {
    store: podman::Store,
    /// Its container is in a pod, which goes with it.
    pod: bool,
    since: Instant,
    reason: String,
    told: bool,
}

impl Stuck {
    pub(crate) fn new(store: podman::Store, pod: bool) -> Stuck {
        Stuck {
            store,
            pod,
            since: Instant::now(),
            reason: String::new(),
            told: false,
        }
    }
}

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

/// What updates the program on this machine: not the worker, which has no right to.
pub trait Updater: Send + Sync {
    fn ask(&self, request: sentinel_protocol::update::Request);
    /// How the last update ended, if not with the new release. Asked with every heartbeat.
    fn ended(&self) -> Option<sentinel_protocol::update::Ended>;
}

/// How far the activation of the Windows image is that the controller asked for last.
#[derive(Default)]
struct Activation {
    running: bool,
    /// Why it left the image as it was.
    failed: Option<String>,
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
    images: Images,
    prefetch: crate::prefetch::Prefetcher,
    mirrors: Option<crate::checkout::Mirrors>,
    tenants: Arc<crate::tenants::Tenants>,
    spool: Arc<SpoolSpace>,
    admission_floor: std::sync::atomic::AtomicU64,
    measured_disk: std::sync::atomic::AtomicBool,
    refusal_noted: Mutex<Option<Instant>>,
    /// When the Windows image was last looked at, and why it takes no jobs.
    windows_seen: Mutex<Option<(Instant, std::result::Result<(), String>)>>,
    activation: Mutex<Activation>,
    updater: std::sync::OnceLock<Box<dyn Updater>>,
    /// The memory of an image build on this machine, as it was when the image was last looked at.
    image_build: std::sync::atomic::AtomicU64,
    /// What this worker states about runner mode, set once at start (no image: no runners at all).
    runner_policy: std::sync::OnceLock<crate::runner::Policy>,
    /// The runner image is not ready to start from yet: every offer is declined.
    runner_waits: AtomicBool,
    /// Never held over the disk: whoever keeps the lease takes it.
    state: Mutex<State>,
    courier: Courier,
    wiping: Mutex<()>,
    /// Parked while the worker has nothing to watch. Absent until it runs.
    watchdog: std::sync::OnceLock<thread::Thread>,
    /// Told of every new session.
    linked: std::sync::Condvar,
    gc_lock: Mutex<sentinel_cache::gc::Cursor>,
    cache_bytes: std::sync::atomic::AtomicU64,
    cache_version: std::sync::atomic::AtomicU64,
    budgets: Mutex<StorageBudgets>,
    image_sweep: Mutex<()>,
    image_swept: Mutex<Option<std::time::Instant>>,
    /// The last sweep left more images than the budget, because they were too fresh, or did not look.
    images_over: std::sync::atomic::AtomicBool,
    leftover_swept: Mutex<Option<Instant>>,
    /// A leftover pass is running on its own thread, so the watchdog starts no second one and never waits for it.
    leftover_reaping: std::sync::atomic::AtomicBool,
    /// Attempts whose leftover tree already raised a notice, so a tree that stays stuck does not repeat it.
    leftover_reported: Mutex<HashSet<AttemptId>>,
    /// Attempts whose sandbox is being removed, so that nobody else tries meanwhile.
    removing: Mutex<HashSet<AttemptId>>,
    removed: std::sync::Condvar,
    /// Sandboxes that take no memory any more and could not be removed. The leftover pass tries them again.
    stuck: Mutex<HashMap<AttemptId, Stuck>>,
    notify: Box<dyn Fn(Notice) + Send + Sync>,
    costs: sentinel_cache::CostBook,
    seals: Seals,
    /// Set before the worker is ready.
    overlays: std::sync::atomic::AtomicBool,
    /// It was said that the caches of organizations are copied.
    copies: std::sync::atomic::AtomicBool,
    /// The kinds of guest whose cold start was told, and when.
    cold_starts: Mutex<HashMap<String, Instant>>,
}

/// How often a publication that waits for a new session looks whether its attempt still counts.
const RESUME_CHECK: Duration = Duration::from_secs(1);
/// What an interrupted publication waits while there is a session: it may be the one that is ending, and a publication may
/// begin again only a few times.
const RESUME_PAUSE: Duration = Duration::from_millis(250);

const REFUSAL_NOTICE_EVERY: Duration = Duration::from_secs(30);

const COLD_START_EVERY: Duration = Duration::from_secs(3600);
const MAX_COLD_STARTS: usize = 256;
const RUNNER_IMAGE_RETRY: Duration = Duration::from_secs(60);

/// The first and the longest wait between two tries to get the worker ready.
const READY_RETRY_MIN: Duration = Duration::from_secs(1);
const READY_RETRY_MAX: Duration = Duration::from_secs(60);

const IMAGE_SWEEP_EVERY: Duration = Duration::from_secs(60);
/// How long the removal of an image gives way to jobs that are being prepared.
const CLEARING_PATIENCE: Duration = Duration::from_secs(30);
/// Between the removals of two images.
const CLEARING_PAUSE: Duration = Duration::from_secs(1);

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
    pub fn set_updater(&self, updater: Box<dyn Updater>) {
        let _ = self.updater.set(updater);
    }

    /// Starts the executor. A runtime that does not answer, or a leftover that cannot be removed, does not fail
    /// it: the executor then exists without being ready, takes no work and keeps trying.
    pub fn start(
        root: PathBuf,
        worker: sentinel_core::WorkerId,
        notify: impl Fn(Notice) + Send + Sync + 'static,
        git_mirrors: bool,
    ) -> Result<Executor> {
        crate::open_to_jobs(&root)?;
        for dir in [
            crate::workspace::WORKSPACES_DIR,
            crate::checkout::MIRRORS_DIR,
            sentinel_cache::attach::ROOT_DIR,
            crate::spool::SPOOL_DIR,
            recovery::ATTEMPTS_DIR,
        ] {
            crate::private_dir_all(&root.join(dir))?;
        }
        // Not `root`: it also holds the key of this machine.
        crate::selinux::open_to_containers([
            root.join(crate::workspace::WORKSPACES_DIR).as_path(),
            &root.join(sentinel_cache::attach::ROOT_DIR),
        ])?;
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
        let notify = Arc::new(notify);
        let images = Images::telling(crate::images::prepare_anonymous_authfile(&root)?, {
            let notify = Arc::clone(&notify);
            move |error| notify(Notice::PullFailed(error))
        });
        let prefetch = crate::prefetch::Prefetcher::new(
            images.clone(),
            crate::prefetch::Bounds::default(),
            crate::prefetch::PodmanProbe::new(),
        );
        let executor = Executor::assemble(
            root,
            worker,
            images,
            prefetch,
            mirrors,
            Box::new(move |notice| notify(notice)),
        )?;
        // The first try is made here, so a healthy worker states its capacity in its first hello.
        let first = Inner::get_ready(&executor.0, READY_RETRY_MIN);
        let watched = Arc::downgrade(&executor.0);
        let watchdog = sentinel_core::vital::spawn("sentinel-lease-watchdog", move || {
            let mut retry = first;
            let mut swept = false;
            let mut rest = WATCHDOG_INTERVAL;
            loop {
                match retry {
                    Some(waited) => thread::sleep(waited),
                    None => thread::park_timeout(rest),
                }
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
                Inner::spawn_cleaning(&inner);
                Inner::spawn_reaper(&inner);
                rest = if swept {
                    inner.watchdog_rest()
                } else {
                    WATCHDOG_INTERVAL
                };
            }
        })?;
        let _ = executor.watchdog.set(watchdog.thread().clone());
        Ok(executor)
    }

    fn assemble(
        root: PathBuf,
        worker: sentinel_core::WorkerId,
        images: Images,
        prefetch: crate::prefetch::Prefetcher,
        mirrors: Option<crate::checkout::Mirrors>,
        notify: Box<dyn Fn(Notice) + Send + Sync>,
    ) -> Result<Executor> {
        let courier = Courier::start({
            let root = root.clone();
            move |attempt| recovery::unmark(&root, attempt)
        })?;
        let spool = SpoolSpace::new(root.clone(), DEFAULT_SPOOL_RESERVE, DEFAULT_SPOOL_QUOTA);
        let floor = admission_floor(crate::spool::filesystem_bytes(&root).unwrap_or(0));
        Ok(Executor(Arc::new(Inner {
            courier,
            tenants: crate::tenants::Tenants::new(root.clone()),
            root,
            worker,
            ready: AtomicBool::new(false),
            images,
            prefetch,
            mirrors,
            spool,
            state: Mutex::new(State {
                reporter: None,
                unconfirmed: HashMap::new(),
                awaiting: HashMap::new(),
                live: HashMap::new(),
                pending: Vec::new(),
                lease_deadline: None,
                cancel_grace: DEFAULT_CANCEL_GRACE,
                network: podman::Network::None,
                runtime: attempt::Runtime::default(),
                prepare_hold: None,
                leftovers: Vec::new(),
                recovering: HashMap::new(),
                artifact_waits: HashMap::new(),
                draining: false,
                exposed: None,
                cleaning: Cleaning::Done,
                runners: HashMap::new(),
                withheld: HashSet::new(),
                spared: 0,
            }),
            admission_floor: std::sync::atomic::AtomicU64::new(floor),
            measured_disk: std::sync::atomic::AtomicBool::new(false),
            refusal_noted: Mutex::new(None),
            windows_seen: Mutex::new(None),
            activation: Mutex::default(),
            updater: std::sync::OnceLock::new(),
            image_build: std::sync::atomic::AtomicU64::new(0),
            runner_policy: std::sync::OnceLock::new(),
            runner_waits: AtomicBool::new(false),
            notify,
            wiping: Mutex::default(),
            linked: std::sync::Condvar::new(),
            gc_lock: Mutex::new(sentinel_cache::gc::Cursor::default()),
            cache_bytes: std::sync::atomic::AtomicU64::new(0),
            cache_version: std::sync::atomic::AtomicU64::new(0),
            budgets: Mutex::new(StorageBudgets::default()),
            image_sweep: Mutex::default(),
            image_swept: Mutex::new(None),
            images_over: std::sync::atomic::AtomicBool::new(false),
            leftover_swept: Mutex::new(None),
            watchdog: std::sync::OnceLock::new(),
            leftover_reaping: std::sync::atomic::AtomicBool::new(false),
            leftover_reported: Mutex::new(HashSet::new()),
            removing: Mutex::new(HashSet::new()),
            removed: std::sync::Condvar::new(),
            stuck: Mutex::new(HashMap::new()),
            costs: sentinel_cache::CostBook::new(),
            seals: Seals::default(),
            overlays: std::sync::atomic::AtomicBool::new(false),
            copies: std::sync::atomic::AtomicBool::new(false),
            cold_starts: Mutex::default(),
        })))
    }

    pub fn set_spool_limits(&self, reserve: u64, quota: u64) {
        self.spool.set_limits(reserve, quota);
    }

    pub fn set_admission_floor(&self, bytes: u64) {
        self.admission_floor
            .store(bytes, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether the scratch disk offered to the controller follows the data directory's free space or stays the figure
    /// sent at connect.
    pub fn set_measured_disk(&self, measured: bool) {
        self.measured_disk
            .store(measured, std::sync::atomic::Ordering::Relaxed);
    }

    /// Ends every attempt without reporting it: a report would record a cancel that nobody asked for. Needs the session
    /// still up, because offers that wait for their run spec are handed back over it.
    pub fn shutdown(&self, grace: Duration) {
        for held in self.state().runners.values() {
            if let Some(cancel) = &held.running {
                cancel.store(true, Ordering::Release);
            }
        }
        let (mut unbegun, mut begun, live, reporter) = {
            let mut state = self.state();
            let state = &mut *state;
            state.draining = true;
            let mut unbegun: Vec<(AttemptId, Fence)> = state
                .awaiting
                .drain()
                .map(|(attempt, waiting)| (attempt, waiting.offer.fence))
                .collect();
            let mut begun = Vec::new();
            let live: Vec<(AttemptId, Option<podman::Store>)> = state
                .live
                .iter_mut()
                .map(|(attempt, live)| {
                    let judged = state.unconfirmed.contains_key(attempt);
                    // From here on no word of its own gets out, so none can say that a step began after all.
                    if !live.settling && !live.lost && !judged {
                        let list = if live.stepped {
                            &mut begun
                        } else {
                            &mut unbegun
                        };
                        list.push((*attempt, live.fence));
                    }
                    live.lost |= !live.settling;
                    (*attempt, live.end())
                })
                .collect();
            (unbegun, begun, live, state.reporter.clone())
        };
        // At once: the job can start elsewhere while its remains are put away here.
        unbegun.retain(|(attempt, fence)| {
            let told = |reporter: &Reporter| reporter.decline(*attempt, *fence).is_ok();
            let back = reporter.as_ref().is_some_and(told);
            if back {
                (self.notify)(Notice::HandedBack(*attempt));
            }
            back
        });
        let handed_back = unbegun.len();
        let ended = live
            .iter()
            .filter(|(attempt, _)| !unbegun.iter().any(|(back, _)| back == attempt))
            .count();
        for (attempt, store) in live {
            if let Some(store) = store {
                Inner::remove_beside(&self.0, attempt, store);
            }
        }
        // A runner's sandbox gets the same grace: its lifetime bound is enforced from this process, so a
        // guest or container left behind once the worker exits would have none.
        let until = Instant::now() + grace;
        let (left, sandboxes) = loop {
            let (left, sandboxes, gone, reporter) = {
                let state = self.state();
                let sandboxes = state.runners.values().filter(|r| r.running.is_some());
                let connected = state.reporter.is_some();
                let gone: Vec<(AttemptId, Fence)> = begun
                    .extract_if(.., |(attempt, _)| {
                        connected && !state.live.contains_key(attempt)
                    })
                    .collect();
                (
                    state.live.len(),
                    sandboxes.count(),
                    gone,
                    state.reporter.clone(),
                )
            };
            // Nothing of it runs any more, so the controller need not wait for its lease to run out.
            if let Some(reporter) = reporter {
                for (attempt, fence) in gone {
                    let _ = reporter.abandon(attempt, fence);
                }
            }
            if (left == 0 && sandboxes == 0) || Instant::now() >= until {
                break (left, sandboxes);
            }
            thread::sleep(Duration::from_millis(20));
        };
        crate::microvm::stop_templates(&self.root);
        // What the last jobs left is still being locked. The next start locks what does not make it.
        self.tenants
            .settle(until.saturating_duration_since(Instant::now()));
        (self.notify)(Notice::ShutDown {
            ended: ended - left.min(ended),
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

    /// Gets the runner image ready to start from ([`crate::runner::Policy::prepare`]) on a thread of its own, and
    /// declines every runner offer until it is.
    pub fn prepare_runner_image(&self) {
        self.runner_waits.store(true, Ordering::Release);
        let watched = Arc::downgrade(&self.0);
        let spawned = thread::Builder::new()
            .name("sentinel-runner-image".into())
            .spawn(move || {
                while let Some(inner) = watched.upgrade() {
                    // What a previous process left is removed first, by the same labels.
                    if !inner.ready.load(Ordering::Acquire) {
                        drop(inner);
                        thread::sleep(READY_RETRY_MIN);
                        continue;
                    }
                    let started = Instant::now();
                    let Some(policy) = inner.runner_policy.get() else {
                        return;
                    };
                    let made = inner
                        .runner_engine(&Cancel::default())
                        .and_then(|()| policy.prepare(&inner.root, inner.worker));
                    if let Some(image) = &policy.image {
                        let engine = inner
                            .images
                            .missing()
                            .contains(&crate::microvm::ENGINE_IMAGE.into());
                        inner
                            .images
                            .note_missing(image.as_str(), made.is_err() && !engine);
                    }
                    match made {
                        Ok(()) => {
                            inner.runner_waits.store(false, Ordering::Release);
                            (inner.notify)(Notice::RunnerImageReady(started.elapsed()));
                            return;
                        }
                        Err(error) => (inner.notify)(Notice::RunnerImageUnusable {
                            error: error.to_string(),
                            retry: RUNNER_IMAGE_RETRY,
                        }),
                    }
                    drop(inner);
                    thread::sleep(RUNNER_IMAGE_RETRY);
                }
            });
        if let Err(error) = spawned {
            (self.notify)(Notice::RunnerImageUnusable {
                error: error.to_string(),
                retry: Duration::MAX,
            });
        }
    }

    pub fn set_runtime(&self, runtime: attempt::Runtime) {
        self.state().runtime = runtime;
    }

    pub fn set_prepare_hold(&self, hold: Duration) {
        self.state().prepare_hold = Some(Arc::new(move |waited| waited < hold));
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

    /// Runs on the thread that reads the connection, so everything that may wait for the disk is left to the attempt's
    /// own thread. The attempt is held, and can be canceled, stopped and lost, from here on.
    fn accept_spec(
        &self,
        attempt: AttemptId,
        context: JobContext,
        bytes: Vec<u8>,
        secret_bundle: sentinel_protocol::secrets::DeliveryBundle,
    ) {
        let (offer, cancel, logs) = {
            let mut state = self.state();
            if state.awaiting.get(&attempt).is_none_or(|w| w.declining) {
                return;
            }
            let waiting = state.awaiting.remove(&attempt).expect("checked present");
            let mut redactor = Redactor::new();
            for secret in &waiting.secrets {
                redactor.register(secret.as_slice());
            }
            for value in &secret_bundle.values {
                redactor.register(value.expose());
            }
            let cancel: Cancel = Arc::new(AtomicBool::new(waiting.canceled));
            let logs = Arc::new(LogPipe::unopened(attempt, redactor, state.reporter.clone()));
            state.live.insert(
                attempt,
                Live {
                    fence: waiting.offer.fence,
                    cancel: Arc::clone(&cancel),
                    stepped: false,
                    logs: Arc::clone(&logs),
                    canceling: false,
                    lost: false,
                    settling: false,
                    overdue: None,
                    asked: Capacity {
                        cpu_millis: waiting.offer.cpu_millis,
                        memory_bytes: waiting.offer.memory_bytes,
                    },
                    footprint: None,
                    store: podman::Store::Shared,
                    memory: waiting.memory,
                },
            );
            (waiting.offer, cancel, logs)
        };
        let fence = offer.fence;
        let executor = Arc::clone(&self.0);
        let spawned = thread::Builder::new()
            .name(format!("sentinel-attempt-{attempt}"))
            .spawn(move || {
                let prepared = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    executor.prepare(&offer, context, &bytes, secret_bundle, &logs)
                }))
                .unwrap_or_else(|_| Err(Unprepared::of(sentinel_core::FailureClass::Runtime)));
                // Lost or given back meanwhile: it is not begun, and nobody waits for a word about it.
                let wanted = || {
                    let state = executor.state();
                    state.live.get(&attempt).is_some_and(|live| !live.lost)
                };
                match prepared {
                    Ok(job) if !wanted() => {
                        drop(job);
                        logs.discard();
                        recovery::unmark(&executor.root, attempt);
                        executor.state().live.remove(&attempt);
                    }
                    Ok(job) => Inner::run_attempt(&executor, job, &cancel, &logs),
                    Err(why) => {
                        logs.discard();
                        let event = Event::Failed(why.class);
                        executor.send(attempt, fence, event, why.summary);
                        executor.state().live.remove(&attempt);
                    }
                }
            });
        if spawned.is_err() {
            let event = Event::Failed(sentinel_core::FailureClass::Runtime);
            self.send(attempt, fence, event, None);
            self.state().live.remove(&attempt);
        }
    }
}

impl Inner {
    /// Everything an attempt needs on this worker's disk before it may start.
    fn prepare(
        &self,
        offer: &Offer,
        context: JobContext,
        bytes: &[u8],
        secret_bundle: sentinel_protocol::secrets::DeliveryBundle,
        logs: &LogPipe,
    ) -> std::result::Result<Job, Unprepared> {
        use sentinel_core::FailureClass::{Preparation, Publication};
        let job_index = offer.job_index as usize;
        let spec = RunSpec::decode(bytes)
            .map_err(|_| Unprepared::because("this worker cannot read the run spec".to_owned()))?;
        if let Some(detail) = refused_delivery(&spec, job_index, &secret_bundle) {
            return Err(Unprepared::because(detail));
        }
        logs.open_spool(&self.spool)
            .map_err(|_| Unprepared::of(Publication))?;
        let runs_on = &spec.pipeline.jobs[job_index].spec.runs_on;
        // One guard: a second `self.state()` inside the literal would wait on the first, which lives to the end of
        // the statement.
        let (prepare_hold, network, mut runtime, exposed) = {
            let mut state = self.state();
            // A job that this worker cannot run is refused later, with the reason.
            if let Ok(isolation) = state.runtime.for_job(runs_on)
                && let Some(live) = state.live.get_mut(&offer.attempt)
            {
                let windows = runs_on.os == Some(Os::Windows);
                live.memory.becomes(match isolation {
                    Isolation::Microvm => crate::microvm::most(offer.memory_bytes, windows),
                    Isolation::Container => crate::memory::most(offer.memory_bytes),
                });
            }
            (
                state.prepare_hold.clone(),
                state.network.clone(),
                state.runtime.clone(),
                state.exposed == Some(true),
            )
        };
        runtime.overlays = self.overlays.load(Ordering::Acquire);
        let cache_budget_bytes = self
            .budgets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .cache_bytes;
        // On an exposed machine the tenant's directory comes first: it is also what keeps the tenant's image store.
        let home = if exposed {
            self.tenants.enter(&context.storage).map(Some)
        } else {
            Ok(None)
        };
        if self.tenants.plain() {
            (self.notify)(Notice::KeyRefused);
        }
        let home = home.map_err(|_| Unprepared::of(Preparation))?;
        if let Some(home) = &home
            && let Some(tried) = home.overlays()
        {
            runtime.overlays = tried.is_ok();
            if let Err(why) = tried
                && !self.copies.swap(true, Ordering::AcqRel)
            {
                (self.notify)(Notice::CachesCopied(why.clone()));
            }
        }
        // Decided once: the cancel, stop, lease-loss and shutdown paths run podman against this store, so the
        // attempt must run in the same one. A store that cannot be prepared fails the attempt; it never falls back.
        let store = attempt::store_for(&self.root, &secret_bundle, &context.storage)
            .map_err(|_| Unprepared::of(Preparation))?;
        let context_fresh = context.reuse_fresh;
        let job = Job {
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
            mirrors: match (&self.mirrors, &home) {
                (Some(_), Some(home)) => home.mirrors().ok(),
                (mirrors, _) => mirrors.clone(),
            },
            home,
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
        recovery::mark(&self.root, offer.attempt, offer.fence)
            .map_err(|_| Unprepared::of(Publication))?;
        Ok(job)
    }

    /// Runs a prepared attempt to its end, on its own thread.
    fn run_attempt(executor: &Arc<Inner>, mut job: Job, cancel: &Cancel, pipe: &Arc<LogPipe>) {
        let store = job.store.clone();
        let (attempt, fence) = (job.attempt, job.fence);
        (executor.notify)(Notice::Started(attempt));
        let output: Arc<dyn attempt::Output> = Arc::<LogPipe>::clone(pipe);
        let sink: Arc<dyn artifacts::Sink> = executor.clone();
        // A panic must not leave the attempt held and renewed: tear it down and report a runtime failure.
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::microvm::make_room(&executor.root);
            attempt::run(
                &executor.root,
                &mut job,
                &**executor,
                output,
                Arc::clone(&sink),
                cancel,
            )
        }));
        let verdict = match ran {
            Ok((verdict, _)) => verdict,
            Err(_) => {
                cancel.store(true, Ordering::Release);
                executor.remove_sandbox(attempt, store.clone());
                if let Err(error) = crate::workspace::remove_attempt_dirs(
                    &job.home(&executor.root)
                        .join(crate::workspace::WORKSPACES_DIR)
                        .join(attempt.to_string()),
                ) {
                    executor.cleanup_failed(attempt, "workspace", &error.to_string());
                }
                if attempt::Output::complete(&**pipe) {
                    recovery::mark_ended(&executor.root, attempt);
                }
                executor.send(
                    attempt,
                    fence,
                    Event::Failed(sentinel_core::FailureClass::Runtime),
                    None,
                );
                // The verdict was out already when the panic came after it.
                executor.say(attempt, fence, Word::Settled(None));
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
        // Its place closes here, and before the sweep that counts what was sealed.
        drop(job);
        executor.sweep_caches();
        executor.clean();
        // Last, because it gives way to jobs, and nothing else is to wait for that.
        executor.sweep_images(executor.image_budget());
    }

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
        let overlays = podman::mounts_overlays(&inner.root);
        inner.overlays.store(overlays.is_ok(), Ordering::Release);
        if let Err(why) = overlays {
            (inner.notify)(Notice::CachesCopied(why));
        }
        inner.state().leftovers = leftovers;
        inner.know_images();
        inner.ready.store(true, Ordering::Release);
        (inner.notify)(Notice::Ready { runtime, recovered });
        None
    }

    /// What cannot be read now is learned again from the jobs that use it.
    fn know_images(&self) {
        let shared = podman::Store::Shared;
        let stored = podman::graph_of(&shared)
            .and_then(|graph| podman::stored(&shared, &graph))
            .unwrap_or_default();
        let mut guests = crate::microvm::guest_images(&self.root);
        guests.retain(crate::microvm::is_shared);
        self.images.know(&self.root, &stored, &guests);
    }

    /// The first cache and image sweep. It waits for the settings that come after the start: with the budgets not
    /// stated and the runner image not named, it would remove what the operator keeps.
    fn first_sweep(inner: &Arc<Inner>) -> bool {
        let known = inner.runner_policy.get().is_some();
        if known {
            Inner::sweep_beside(inner, true);
        }
        known
    }

    /// A sweep on a thread of its own. In the `first` one, what a former setup of the microVMs left goes before the budget is
    /// looked at, or images would have to make room for it.
    fn sweep_beside(inner: &Arc<Inner>, first: bool) {
        let watched = Arc::downgrade(inner);
        let _ = thread::Builder::new()
            .name("sentinel-cache-gc".into())
            .spawn(move || {
                if let Some(inner) = watched.upgrade() {
                    if first {
                        let (microvm, windows) = {
                            let state = inner.state();
                            (state.runtime.microvm.clone(), state.runtime.windows.clone())
                        };
                        let removed = microvm.map_or(0, |setup| {
                            crate::microvm::remove_former(&inner.root, &setup).unwrap_or(0)
                        }) + windows
                            .map_or(0, |windows| windows.remove_former(&inner.root).unwrap_or(0));
                        if removed > 0 {
                            (inner.notify)(Notice::FormerRemoved(removed));
                        }
                    }
                    inner.sweep_caches();
                    inner.sweep_images(inner.image_budget());
                }
            });
    }

    /// Gets the Docker engine that a runner's guest boots with; a container has none.
    fn runner_engine(&self, cancel: &Cancel) -> Result<()> {
        match self.runner_policy.get() {
            Some(policy) if policy.sandbox == crate::runner::Sandbox::Microvm => {
                self.images.pull_engine(&self.root, cancel)
            }
            _ => Ok(()),
        }
    }

    fn spawn_cleaning(inner: &Arc<Inner>) {
        if !inner.may_clean() {
            return;
        }
        let watched = Arc::downgrade(inner);
        // Without a thread it is due at the next look.
        let _ = thread::Builder::new()
            .name("sentinel-wipe".into())
            .spawn(move || {
                if let Some(inner) = watched.upgrade() {
                    inner.clean();
                }
            });
    }

    fn may_clean(&self) -> bool {
        let state = self.state();
        state.cleaning == Cleaning::Due
            && state.live.is_empty()
            && state.awaiting.is_empty()
            && self.tenants.is_empty()
    }

    /// Wipes what the machine may not keep, if that is due and no job is left that uses it.
    fn clean(&self) {
        // One at a time, and never one that was overtaken by another change.
        let _one = self.wiping.lock().unwrap_or_else(|p| p.into_inner());
        while self.may_clean() {
            let exposed = {
                let mut state = self.state();
                state.cleaning = Cleaning::Running;
                state.exposed == Some(true)
            };
            let wiped = self.tenants.wipe(exposed);
            {
                let mut state = self.state();
                if state.cleaning == Cleaning::Running {
                    state.cleaning = if wiped.is_ok() {
                        Cleaning::Done
                    } else {
                        Cleaning::Due
                    };
                }
            }
            match wiped {
                Ok(()) => (self.notify)(Notice::Wiped),
                Err(error) => {
                    (self.notify)(Notice::WipeFailed(error.to_string()));
                    return;
                }
            }
        }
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
        crate::microvm::make_room(&self.root);
        let outcome = self.runner_engine(&cancel).and_then(|()| {
            plan.start(&config, &cancel, &|start| {
                (self.notify)(Notice::RunnerStarted {
                    lease,
                    start: start.clone(),
                })
            })
        });
        wipe(&mut config);
        let removed = plan.destroy();
        let gone = removed.is_ok();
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
        if !gone {
            self.until(&mut || {
                let removed = plan.destroy();
                if let Err(error) = &removed {
                    (self.notify)(Notice::RunnerFailed {
                        lease,
                        error: format!("its sandbox is still there: {error}"),
                    });
                }
                removed.is_ok()
            });
        }
        self.runner_gone(lease);
    }

    /// Tries `remove` until it says that this was enough, with longer and longer pauses. What a sandbox reserved stays
    /// taken meanwhile. What is left when this process ends, the next start removes before it takes work.
    fn until(&self, remove: &mut dyn FnMut() -> bool) {
        let mut pause = REMOVAL_RETRY_MIN;
        while !remove() {
            let since = Instant::now();
            // A worker that shuts down has little time left for it.
            while since.elapsed()
                < if self.state().draining {
                    REMOVAL_RETRY_MIN
                } else {
                    pause
                }
            {
                thread::sleep(Duration::from_millis(250));
            }
            pause = (pause * 2).min(REMOVAL_RETRY_MAX);
        }
    }

    /// Only the holder removes the sandbox of this attempt. `None` when somebody else is at it and `wait` is false.
    fn removal_of(&self, attempt: AttemptId, wait: bool) -> Option<impl Sized + '_> {
        let removing = || self.removing.lock().unwrap_or_else(|p| p.into_inner());
        let mut busy = removing();
        while !busy.insert(attempt) {
            if !wait {
                return None;
            }
            busy = self.removed.wait(busy).unwrap_or_else(|p| p.into_inner());
        }
        Some(std::mem::DropGuard::new((), move |()| {
            removing().remove(&attempt);
            self.removed.notify_all();
        }))
    }

    /// Says why a sandbox is still there, and again when it has been for long.
    fn still_there(&self, attempt: AttemptId, stuck: &mut Stuck, error: &crate::Error) {
        let error = error.to_string();
        if stuck.reason != error {
            self.cleanup_failed(attempt, "sandbox", &error);
            stuck.reason.clone_from(&error);
        }
        if !stuck.told && stuck.since.elapsed() >= STUCK_AFTER {
            stuck.told = true;
            (self.notify)(Notice::SandboxStuck { attempt, error });
        }
    }

    fn stuck(&self) -> std::sync::MutexGuard<'_, HashMap<AttemptId, Stuck>> {
        self.stuck.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Tries once more to remove each sandbox that is left over.
    fn reap_sandboxes(&self) {
        let left = self.stuck().clone();
        for (attempt, mut stuck) in left {
            let Some(_only) = self.removal_of(attempt, false) else {
                continue;
            };
            match crate::sandbox::remove(&self.root, attempt, &stuck.store, stuck.pod) {
                Ok(()) => {
                    self.stuck().remove(&attempt);
                }
                Err(error) => {
                    self.still_there(attempt, &mut stuck, &error);
                    self.stuck().insert(attempt, stuck);
                }
            }
        }
    }

    fn remove_sandbox(&self, attempt: AttemptId, store: podman::Store) {
        let footprint = self
            .state()
            .live
            .get(&attempt)
            .and_then(|live| live.footprint.clone());
        Report::remove(
            self,
            attempt,
            Stuck::new(store.clone(), false),
            &mut || crate::sandbox::remove(&self.root, attempt, &store, false),
            &|| crate::sandbox::spent(&self.root, attempt, footprint.as_ref()),
        );
    }

    /// Removes the sandbox of an attempt that [`Live::end`] has ended, on a thread of its own: the callers also watch the
    /// leases of every other attempt. Without a thread it is tried once, and the next stop order tries again.
    fn remove_beside(inner: &Arc<Inner>, attempt: AttemptId, store: podman::Store) {
        let over = move |inner: &Inner| {
            if let Some(live) = inner.state().live.get_mut(&attempt) {
                live.overdue = None;
            }
        };
        let work = {
            let (inner, store) = (Arc::clone(inner), store.clone());
            move || {
                inner.remove_sandbox(attempt, store);
                over(&inner);
            }
        };
        let spawned = thread::Builder::new()
            .name(format!("sentinel-stop-{attempt}"))
            .spawn(work);
        if spawned.is_err() {
            if let Err(error) = crate::sandbox::remove(&inner.root, attempt, &store, false) {
                inner.cleanup_failed(attempt, "sandbox", &error.to_string());
            }
            over(inner);
        }
    }

    /// Ends a lease whose sandbox never was.
    fn runner_failed(&self, lease: sentinel_core::RunnerLeaseId, error: String) {
        (self.notify)(Notice::RunnerFailed { lease, error });
        self.runner_gone(lease);
    }

    /// Nothing of the lease's sandbox is left: its capacity is the controller's again. A report the link loses
    /// is repaired by the next heartbeat, which names the leases still held.
    fn runner_gone(&self, lease: sentinel_core::RunnerLeaseId) {
        let reporter = {
            let mut state = self.state();
            state.runners.remove(lease.as_bytes());
            state.reporter.clone()
        };
        if let Some(reporter) = reporter {
            let _ = reporter.runner_ended(*lease.as_bytes());
        }
    }

    /// The measured cache costs the costly-hit rule reads; a cold-rebuild measurement is recorded here.
    pub fn costs(&self) -> &sentinel_cache::CostBook {
        &self.costs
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

    fn image_budget(&self) -> u64 {
        let budgets = self.budgets.lock().unwrap_or_else(|p| p.into_inner());
        budgets.image_bytes
    }

    fn sweep_images(&self, budget: u64) {
        self.sweep_stores(budget, &podman::Store::all(&self.root));
    }

    fn sweep_stores(&self, budget: u64, stores: &[podman::Store]) {
        // One that gives way to jobs can take longer than the time until the next is due.
        let _alone = match self.image_sweep.try_lock() {
            Ok(alone) => alone,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return,
        };
        {
            let mut swept = self.image_swept.lock().unwrap_or_else(|p| p.into_inner());
            if swept.is_some_and(|at| at.elapsed() < IMAGE_SWEEP_EVERY) {
                self.images_over.store(true, Ordering::Release);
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
        let mut unread = None;
        // The runner image stays: in the store its containers start from, or as the disk its guests boot from.
        let runner = self
            .runner_policy
            .get()
            .and_then(|policy| Some((policy.sandbox, policy.image.as_ref()?.as_str())));
        for store in stores {
            let pinned = || match runner {
                Some((crate::runner::Sandbox::Container, image))
                    if *store == podman::Store::Shared =>
                {
                    podman::image_id(store, image)
                }
                _ => None,
            };
            match self.reclaim(store, podman_budget, pinned) {
                Ok((gone, left)) => {
                    removed += gone;
                    podman_left = podman_left.max(left);
                }
                Err(error) => unread = Some(error.to_string()),
            }
        }
        let over = crate::images::guest_overage(guest_total, podman_left, budget);
        let pinned = runner
            .filter(|(sandbox, _)| *sandbox == crate::runner::Sandbox::Microvm)
            .and_then(|(_, image)| image.split_once('@'))
            .map(|(_, digest)| digest);
        let mut guests_left = guest_total;
        for key in self.images.reclaimable_guests(&guests, over, pinned) {
            if crate::microvm::remove_guest_image(&self.root, &key) {
                removed += 1;
                guests_left -= guests.iter().find(|g| g.key == key).map_or(0, |g| g.bytes);
            }
        }
        self.images_over.store(
            unread.is_some() || guests_left.saturating_add(podman_left) > budget,
            Ordering::Release,
        );
        if let Some(error) = unread {
            (self.notify)(Notice::ImagesUnread(error));
        }
        crate::microvm::sweep_guest_orphans(&self.root);
        if removed > 0 {
            (self.notify)(Notice::ImagesReclaimed(removed));
        }
    }

    /// Removes images from a store one at a time, each chosen by what is there and used just then. Podman holds the store's
    /// lock while it deletes one, so between two of them there is room for the jobs. Returns how many went and what is left.
    fn reclaim(
        &self,
        store: &podman::Store,
        budget: u64,
        pinned: impl Fn() -> Option<String>,
    ) -> Result<(usize, u64)> {
        let look = || podman::stored(store, &podman::graph_of(store)?);
        let mut left = look()?.bytes();
        let mut removed = 0;
        let mut tried = HashSet::new();
        while left > budget && tried.len() < crate::images::MAX_IMAGE_REMOVALS {
            if !tried.is_empty() {
                thread::sleep(CLEARING_PAUSE);
            }
            let Some(_turn) = podman::clearing(store, CLEARING_PATIENCE) else {
                break;
            };
            let Ok(stored) = look() else { break };
            left = stored.bytes();
            let Some(id) = self.images.reclaimable(&stored, budget, &tried, &pinned) else {
                break;
            };
            if podman::remove_image(store, &id) {
                removed += 1;
                left = look().map_or(left, |stored| stored.bytes());
            }
            tried.insert(id);
        }
        Ok((removed, left))
    }

    /// Whether images have to be looked at again although no attempt ends. A worker whose disk they fill is offered no
    /// job, so the sweep after a job would never come.
    fn images_due(&self) -> bool {
        self.images_over.load(Ordering::Acquire)
            && self
                .image_swept
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_some_and(|at| at.elapsed() >= crate::images::IMAGE_KEEP)
            && self.images_over.swap(false, Ordering::AcqRel)
    }

    /// Says once what of a tenant without a job stays readable.
    fn say_left(&self) {
        if self.tenants.stuck() {
            (self.notify)(Notice::StillReadable);
        }
        if let Some(why) = self.tenants.unremoved() {
            (self.notify)(Notice::StillThere(why));
        }
    }

    fn sweep_caches(&self) {
        let mut cursor = match self.gc_lock.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return,
        };
        let budgets = *self.budgets.lock().unwrap_or_else(|p| p.into_inner());
        let mut stats = sentinel_cache::gc::resume(
            &self.root.join(sentinel_cache::CACHE_DIR),
            budgets.cache_bytes,
            sentinel_cache::gc::DEFAULT_PASS_WORK,
            &mut cursor,
        );
        drop(cursor);
        if let Some(mirrors) = &self.mirrors {
            let _ = mirrors.sweep(budgets.mirror_bytes);
        }
        if self.state().exposed == Some(true) {
            stats.estimated_bytes += self
                .tenants
                .sweep(budgets.cache_bytes, budgets.mirror_bytes);
            self.say_left();
        }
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

    /// Says what an attempt could not remove: a workspace once.
    fn cleanup_failed(&self, attempt: AttemptId, what: &'static str, error: &str) {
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
        state.live.contains_key(&attempt) || state.awaiting.contains_key(&attempt)
    }

    /// Whether the lease, in hex, may still have a sandbox or a directory in progress in this process.
    fn is_runner_active(&self, lease: &str) -> bool {
        let state = self.state();
        state
            .runners
            .keys()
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

    /// Removes the workspaces and job `/tmp` directories of attempts that are no longer running, the directories of
    /// runners that are not either, and the sandboxes that are left over.
    /// Notices name what of an attempt could not be removed, once.
    fn reap_leftovers(&self) {
        self.tenants.again();
        self.say_left();
        let reap = |home: &std::path::Path| {
            crate::workspace::reap_leftovers(home, |attempt| self.is_active(attempt))
        };
        let Ok(mut reaped) = reap(&self.root) else {
            return;
        };
        for home in self.tenants.open() {
            if let Ok(more) = reap(home.dir()) {
                reaped.removed += more.removed;
                reaped.failed.extend(more.failed);
            }
        }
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
        self.reap_sandboxes();
        crate::runner::reap_dirs(&self.root, |lease| self.is_runner_active(lease));
    }

    /// Ends every attempt once no renewal came in time, before the controller can expire them, so a job never runs in
    /// two places. The controller settles them by expiry; a report from here would be stale.
    fn watch_lease(self: &Arc<Self>) {
        let lost: Vec<(AttemptId, Option<podman::Store>)> = {
            let mut state = self.state();
            let Some(deadline) = state.lease_deadline else {
                return;
            };
            let covered = |live: &Live| !live.settling && !live.lost;
            if Instant::now() < deadline || !state.live.values().any(covered) {
                return;
            }
            state.lease_deadline = None;
            state
                .live
                .iter_mut()
                .filter(|(_, live)| covered(live))
                .map(|(id, live)| {
                    live.lost = true;
                    (*id, live.end())
                })
                .collect()
        };
        (self.notify)(Notice::LeaseLost(lost.iter().map(|(a, _)| *a).collect()));
        for (attempt, store) in lost {
            if let Some(store) = store {
                Inner::remove_beside(self, attempt, store);
            }
        }
    }

    /// How long nothing can need the watchdog: until the next leftover pass, unless there is a job or a wipe to watch.
    /// Whoever adds the first of those wakes it.
    fn watchdog_rest(&self) -> Duration {
        let state = self.state();
        if !(state.live.is_empty() && state.awaiting.is_empty()) || state.cleaning != Cleaning::Done
        {
            return WATCHDOG_INTERVAL;
        }
        drop(state);
        self.leftover_swept
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .map_or(Duration::ZERO, |at| {
                LEFTOVER_SWEEP_EVERY.saturating_sub(at.elapsed())
            })
            .max(WATCHDOG_INTERVAL)
    }

    /// Takes an offer. From here on there is a lease to lose and a spec to ask for again.
    fn await_spec(
        &self,
        mut state: std::sync::MutexGuard<'_, State>,
        offer: Offer,
        memory: Promise,
    ) {
        let now = Instant::now();
        let holds = !state.awaiting.is_empty() || state.live.values().any(|live| !live.settling);
        // A deadline that covers nothing may be from before the connection was lost, and the spec, which has a
        // connection of its own, can be here before the first renewal of this one.
        if !holds || state.lease_deadline.is_none() {
            state.lease_deadline = Some(now + LEASE.saturating_sub(LEASE_GUARD));
        }
        state.awaiting.insert(
            offer.attempt,
            Awaiting {
                offer,
                since: now,
                asked: now,
                declining: false,
                canceled: false,
                secrets: Vec::new(),
                memory,
            },
        );
        drop(state);
        self.wake_watchdog();
    }

    /// The memory of a job that was given to this worker, unless a machine that has to come to its end needs it.
    fn promise(&self, state: &State, bytes: u64) -> Option<Promise> {
        // The command that builds or changes an image is a process of its own.
        let build = match &state.runtime.windows {
            Some(_) => room::image_build(&self.root),
            None => 0,
        };
        ROOM.promise(bytes, build, Bound::here)
    }

    /// The memory of machines that are no job's and come to their end whatever jobs there are.
    fn spared(&self) -> u64 {
        let activation = self.activation.lock().unwrap_or_else(|p| p.into_inner());
        let takes = match activation.running {
            true => crate::microvm::windows::activation_takes(),
            false => 0,
        };
        takes.saturating_add(self.image_build.load(Ordering::Acquire))
    }

    fn wake_watchdog(&self) {
        if let Some(watchdog) = self.watchdog.get() {
            watchdog.unpark();
        }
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
        self.say(attempt, fence, Word::Report(event, summary));
    }

    fn say(&self, attempt: AttemptId, fence: Fence, word: Word) {
        let mut state = self.state();
        if let Some(live) = state.live.get_mut(&attempt) {
            // A job ends once: what goes wrong after its verdict is this worker's business.
            if live.lost || (live.settling && word.ends_the_job()) {
                return;
            }
            live.settling |= matches!(word, Word::Verdict(..));
            live.stepped |= matches!(word, Word::Report(Event::StepsStarted, _));
        }
        let sent = state
            .reporter
            .as_ref()
            .is_some_and(|reporter| word.clone().say(reporter, attempt, fence));
        if word.ends_the_job() {
            let now = Instant::now();
            state.unconfirmed.insert(
                attempt,
                Unconfirmed {
                    fence,
                    word: word.clone(),
                    first: now,
                    sent: now,
                },
            );
        }
        if !sent {
            state.pending.push((attempt, fence, word));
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
        for (attempt, fence, word) in due {
            word.say(&reporter, attempt, fence);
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
            watch.resolve(Reply::Done(ArtifactCode::Interrupted));
            return false;
        };
        if send(&reporter).is_err() {
            watch.resolve(Reply::Done(ArtifactCode::Interrupted));
            return false;
        }
        true
    }
}

/// Whether the cold start of such a guest is told now. With more kinds than the list holds, the new ones stay untold.
fn cold_start_is_due(told: &mut HashMap<String, Instant>, shape: String, now: Instant) -> bool {
    told.retain(|_, at| now.duration_since(*at) < COLD_START_EVERY);
    let due = told.len() < MAX_COLD_STARTS && !told.contains_key(&shape);
    if due {
        told.insert(shape, now);
    }
    due
}

impl Report for Inner {
    fn event(&self, attempt: AttemptId, fence: Fence, event: Event) {
        self.send(attempt, fence, event, None);
    }
    fn finish(&self, attempt: AttemptId, fence: Fence, event: Event, summary: Vec<u8>) {
        self.send(attempt, fence, event, Some(summary));
    }
    fn verdict(&self, attempt: AttemptId, fence: Fence, event: Event, summary: Option<Vec<u8>>) {
        self.say(attempt, fence, Word::Verdict(event, summary));
    }
    fn settled(&self, attempt: AttemptId, fence: Fence, settlement: Settlement) {
        self.say(attempt, fence, Word::Settled(settlement.encode().ok()));
    }
    fn seals(&self) -> Option<&Seals> {
        Some(&self.seals)
    }
    fn other_bounds(&self, found: &str) {
        static SAID: std::sync::Once = std::sync::Once::new();
        SAID.call_once(|| (self.notify)(Notice::OtherBounds(found.to_owned())));
    }
    fn cold_start(&self, attempt: AttemptId, shape: String, why: &str) {
        let mut told = self.cold_starts.lock().unwrap_or_else(|p| p.into_inner());
        let due = cold_start_is_due(&mut told, shape, Instant::now());
        drop(told);
        if due {
            let why = why.to_owned();
            (self.notify)(Notice::ColdStart { attempt, why });
        }
    }
    fn cache_note(&self, attempt: AttemptId, note: CacheNote) {
        (self.notify)(Notice::CachePublished { attempt, note });
    }
    fn cleanup_failed(&self, attempt: AttemptId, what: &'static str, error: &str) {
        Inner::cleanup_failed(self, attempt, what, error);
    }
    fn remove(
        &self,
        attempt: AttemptId,
        mut stuck: Stuck,
        remove: &mut dyn FnMut() -> Result<()>,
        spent: &dyn Fn() -> bool,
    ) {
        let _only = self.removal_of(attempt, true);
        self.until(&mut || {
            let Err(error) = remove() else {
                // The container alone is not its pod.
                self.stuck()
                    .retain(|left, known| *left != attempt || (known.pod && !stuck.pod));
                return true;
            };
            self.still_there(attempt, &mut stuck, &error);
            let spent = spent();
            if spent {
                self.stuck()
                    .entry(attempt)
                    .and_modify(|known| known.pod |= stuck.pod)
                    .or_insert_with(|| stuck.clone());
            }
            spent
        });
    }
    fn runs_in(&self, attempt: AttemptId, footprint: Option<podman::Footprint>) {
        let Some(footprint) = footprint else {
            return (self.notify)(Notice::ContainerUnseen(attempt));
        };
        if let Some(live) = self.state().live.get_mut(&attempt) {
            live.footprint = Some(footprint);
            if live.overdue.is_some() {
                let _ = live.end();
            }
        }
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
}

impl Inner {
    /// The sandbox this worker's policy gives a lease.
    fn runner_plan(
        &self,
        lease: sentinel_core::RunnerLeaseId,
        limits: podman::Limits,
        network: podman::Network,
        setup: Option<Arc<crate::microvm::Setup>>,
    ) -> Result<crate::runner::Sandboxed> {
        use crate::runner::{Plan, Sandbox, Sandboxed, guest};
        let unusable = |what: &str| crate::Error::Preparation(format!("runner sandbox: {what}"));
        let policy = self.runner_policy.get();
        let policy = policy.ok_or_else(|| unusable("no policy"))?;
        let image = policy.image.as_ref().ok_or_else(|| unusable("no image"))?;
        match policy.sandbox {
            Sandbox::Container => Plan::new(&self.root, self.worker, lease, image, limits, network)
                .map(Sandboxed::Container),
            Sandbox::Microvm => {
                let setup = setup.ok_or_else(|| unusable("no microVM setup"))?;
                guest::Plan::new(
                    &self.root,
                    setup,
                    self.worker,
                    lease,
                    image,
                    limits,
                    network,
                )
                .map(Sandboxed::Microvm)
            }
        }
    }
}

impl artifacts::Sink for Inner {
    fn capable(&self) -> bool {
        self.state().reporter.is_some()
    }

    fn begin(&self, attempt: AttemptId, name: &str) -> Option<ArtifactCode> {
        let watch = Watch::new(name);
        let reporter = {
            let mut state = self.state();
            let Some(reporter) = state.reporter.clone() else {
                return Some(ArtifactCode::Interrupted);
            };
            state.artifact_waits.insert(attempt, Arc::clone(&watch));
            reporter
        };
        if reporter.artifact_begin(attempt, name).is_err() {
            self.state().artifact_waits.remove(&attempt);
            return Some(ArtifactCode::Interrupted);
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

    fn offer(&self, attempt: AttemptId, name: &str, entries: &[Offered], last: bool) -> bool {
        self.stream(attempt, |reporter| {
            reporter.artifact_offer(attempt, name, entries, last)
        })
    }

    fn held(&self, attempt: AttemptId, name: &str) -> std::result::Result<Vec<u32>, ArtifactCode> {
        let Some(watch) = self.state().artifact_waits.get(&attempt).cloned() else {
            return Err(ArtifactCode::Interrupted);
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
            return ArtifactCode::Interrupted;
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
                        watch.resolve(Reply::Done(ArtifactCode::Interrupted));
                    }
                }
                None => watch.resolve(Reply::Done(ArtifactCode::Interrupted)),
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
                        return ArtifactCode::Interrupted;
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
                        watch.resolve(Reply::Done(ArtifactCode::Interrupted));
                    }
                }
                None => watch.resolve(Reply::Done(ArtifactCode::Interrupted)),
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
            return ArtifactCode::Interrupted;
        };
        let code = watch
            .wait_done(REPLY_TIMEOUT)
            .unwrap_or(ArtifactCode::Store);
        self.state().artifact_waits.remove(&attempt);
        code
    }

    fn resume(&self, attempt: AttemptId) -> bool {
        let mut state = self.state();
        let mut waited = false;
        loop {
            // A lost lease cancels the attempt too, so this ends with it.
            if !state
                .live
                .get(&attempt)
                .is_some_and(|live| !live.cancel.load(Ordering::Acquire))
            {
                return false;
            }
            let linked = state.reporter.is_some();
            if linked && waited {
                return true;
            }
            waited = true;
            (state, _) = self
                .linked
                .wait_timeout(state, if linked { RESUME_PAUSE } else { RESUME_CHECK })
                .unwrap_or_else(|p| p.into_inner());
        }
    }
}

impl LinkExecutor for Executor {
    fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// An image can be built, replaced or run out while the worker runs.
    fn unable(&self) -> Capabilities {
        const LOOK_AGAIN: Duration = Duration::from_secs(30);
        // Its machines and those of jobs would share the memory, and its end exchanges the disk.
        if self
            .activation
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .running
        {
            return Capabilities::OS_WINDOWS;
        }
        let mut seen = self.windows_seen.lock().unwrap_or_else(|p| p.into_inner());
        let due = seen
            .as_ref()
            .is_none_or(|(at, _)| at.elapsed() >= LOOK_AGAIN);
        if due && let Some(windows) = self.state().runtime.windows.clone() {
            let found = windows.check(&self.root, UnixMillis::now()).map(|_| ());
            if seen.as_ref().is_none_or(|(_, before)| *before != found) {
                (self.notify)(Notice::Windows(found.clone()));
            }
            *seen = Some((Instant::now(), found));
            self.image_build
                .store(room::image_build(&self.root), Ordering::Release);
        }
        match &*seen {
            Some((_, Err(_))) => Capabilities::OS_WINDOWS,
            _ => Capabilities(0),
        }
    }

    fn update(&self, request: sentinel_protocol::update::Request) {
        if let Some(updater) = self.updater.get() {
            updater.ask(request);
        }
    }

    fn update_ended(&self) -> Option<sentinel_protocol::update::Ended> {
        self.updater.get()?.ended()
    }

    fn windows_image(&self) -> Option<sentinel_protocol::windows::Image> {
        let windows = self.state().runtime.windows.clone()?;
        let activation = self.activation.lock().unwrap_or_else(|p| p.into_inner());
        let mut said = windows.said(&self.root, UnixMillis::now())?;
        said.activating = activation.running;
        if activation.running {
            said.refusal = Some("it is being activated".into());
        }
        said.failed.clone_from(&activation.failed);
        Some(said)
    }

    fn activate_windows(
        &self,
        image: String,
        edition: String,
        key: sentinel_protocol::secrets::SecretBytes,
    ) {
        let (windows, network) = {
            let state = self.state();
            (state.runtime.windows.clone(), state.network.clone())
        };
        let Some(windows) = windows else { return };
        let mut activation = self.activation.lock().unwrap_or_else(|p| p.into_inner());
        if activation.running {
            return;
        }
        let inner = Arc::clone(&self.0);
        let key = crate::microvm::windows::Key { edition, key };
        let spawned = thread::Builder::new()
            .name("sentinel-windows".into())
            .spawn(move || {
                let ended = windows.activate(&inner.root, &image, &key, network);
                drop(key);
                let failed = ended.err().map(|error| error.to_string());
                if let Some(why) = &failed {
                    (inner.notify)(Notice::WindowsNotActivated(why.clone()));
                }
                let mut activation = inner.activation.lock().unwrap_or_else(|p| p.into_inner());
                *activation = Activation {
                    running: false,
                    failed,
                };
                // Whether it takes jobs is looked at again now.
                *inner.windows_seen.lock().unwrap_or_else(|p| p.into_inner()) = None;
            });
        *activation = Activation {
            running: spawned.is_ok(),
            failed: spawned
                .err()
                .map(|error| format!("no thread for it: {error}")),
        };
    }

    fn withhold(&self) -> Capacity {
        let mut state = self.state();
        let overdue: Vec<(AttemptId, Capacity)> = state
            .live
            .iter()
            .filter(|(_, live)| live.overdue.is_some())
            .map(|(attempt, live)| (*attempt, live.asked))
            .collect();
        state.withheld = overdue.iter().map(|(attempt, _)| *attempt).collect();
        state.spared = self.spared();
        let spared = Capacity {
            cpu_millis: 0,
            memory_bytes: state.spared,
        };
        drop(state);
        overdue
            .into_iter()
            .fold(spared, |sum, (attempt, asked)| Capacity {
                cpu_millis: sum.cpu_millis.saturating_add(asked.cpu_millis),
                memory_bytes: sum.memory_bytes.saturating_add(
                    crate::microvm::reserved(&self.root, attempt, asked.memory_bytes)
                        .unwrap_or(asked.memory_bytes),
                ),
            })
    }

    fn withholds_otherwise(&self) -> bool {
        let state = self.state();
        let since = |attempt| state.live.get(attempt).and_then(|live| live.overdue);
        state.spared != self.spared()
            || state
                .withheld
                .iter()
                .any(|attempt| since(attempt).is_none())
            || state.live.iter().any(|(attempt, live)| {
                live.overdue
                    .is_some_and(|since| since.elapsed() >= WITHHOLD_AFTER)
                    && !state.withheld.contains(attempt)
            })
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
                missing_images: self.images.missing(),
            },
        ))
    }

    fn disk_room(&self) -> Option<u64> {
        if self.images_due() {
            Inner::sweep_beside(&self.0, false);
        }
        if !self
            .measured_disk
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return None;
        }
        crate::spool::free_bytes(&self.root).map(job_disk_room)
    }

    fn exposed(&self, exposed: bool) {
        // Said again after a reconnect. The private images on the disk are then those of the jobs that run.
        if self.state().exposed == Some(exposed) {
            return;
        }
        let unclean = self.tenants.unclean(exposed);
        {
            let mut state = self.state();
            let before = state.exposed.replace(exposed);
            // A job of before the change still puts things where they lay then.
            let busy = !state.live.is_empty();
            let changed = before.unwrap_or(false) != exposed;
            if unclean || (changed && busy) {
                state.cleaning = Cleaning::Due;
            } else if state.cleaning == Cleaning::Due {
                // Taken back before it began.
                state.cleaning = Cleaning::Done;
            }
        }
        if exposed && !self.tenants.encrypts() {
            (self.notify)(Notice::KeepsNothing);
        }
        Inner::spawn_cleaning(&self.0);
        self.wake_watchdog();
    }

    fn prefetch(&self, images: &[String]) {
        self.prefetch.hint(images);
    }

    /// A worker that states no runner image or whose image is not ready, one the class's reservation does not fit, or
    /// one short of disk declines the offer. Nothing is registered at GitHub until the answer is written, so declining costs
    /// nothing and a runner lease never lands on a machine that cannot start it.
    fn runner_offered(&self, lease: &sentinel_link::session::RunnerLeaseWire) -> bool {
        let Some(policy) = self.runner_policy.get() else {
            return false;
        };
        let floor = self
            .admission_floor
            .load(std::sync::atomic::Ordering::Relaxed);
        if !self.ready()
            || self.runner_waits.load(Ordering::Acquire)
            || !policy.admits(lease.cpu_millis, lease.memory_bytes)
            || !admits(crate::spool::free_bytes(&self.root), floor)
        {
            return false;
        }
        let mut state = self.state();
        if state.runners.contains_key(&lease.lease) {
            return true;
        }
        if state.draining
            || state.runners.len() >= MAX_RUNNERS
            || state.reporter.is_none()
            || state.overcommitted()
        {
            return false;
        }
        // A microVM runner on a worker whose microVM setup is absent or failed its check would be
        // registered at GitHub and never come online, so it is declined before anything is asked for.
        if policy.sandbox == crate::runner::Sandbox::Microvm && state.runtime.microvm.is_none() {
            return false;
        }
        let most = match policy.sandbox {
            crate::runner::Sandbox::Microvm => crate::microvm::most(lease.memory_bytes, false),
            crate::runner::Sandbox::Container => crate::memory::most(lease.memory_bytes),
        };
        let Some(memory) = self.promise(&state, most) else {
            return false;
        };
        state.runners.insert(
            lease.lease,
            HeldRunner {
                cpu_millis: lease.cpu_millis,
                memory_bytes: lease.memory_bytes,
                lifetime_secs: lease.lifetime_secs,
                _memory: memory,
                running: None,
            },
        );
        true
    }

    /// The one configuration a lease gets. It is spent immediately: the sandbox is built from what
    /// the offer stated and started on its own thread, which hands the configuration to the runner and
    /// wipes it. A configuration this worker cannot use is wiped here and the lease reported over.
    fn runner_config(&self, lease: [u8; 16], mut config: Vec<u8>) {
        let Ok(id) = sentinel_core::RunnerLeaseId::from_bytes(lease) else {
            wipe(&mut config);
            return;
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let planned = {
            let mut state = self.state();
            let (network, setup) = (state.network.clone(), state.runtime.microvm.clone());
            let draining = state.draining;
            match state.runners.get_mut(&lease) {
                // Not held any more, or already spent: a second configuration starts nothing.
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
                Some(_) if draining => None,
                Some(held) => {
                    held.running = Some(Arc::clone(&cancel));
                    let limits = podman::Limits {
                        cpu_millis: u32::try_from(held.cpu_millis).unwrap_or(u32::MAX),
                        memory_bytes: held.memory_bytes,
                        pids: crate::runner::PIDS,
                        disk_bytes: crate::runner::DISK_BYTES,
                        lifetime_secs: held.lifetime_secs,
                    };
                    Some((limits, network, setup))
                }
            }
        };
        let Some((limits, network, setup)) = planned else {
            wipe(&mut config);
            self.runner_failed(id, "the worker is shutting down".to_owned());
            return;
        };
        let inner = Arc::clone(&self.0);
        let spawned = thread::Builder::new()
            .name(format!("sentinel-runner-{id}"))
            .spawn(
                move || match inner.runner_plan(id, limits, network, setup) {
                    Ok(plan) => inner.run_sandbox(id, plan, config, cancel),
                    Err(error) => {
                        wipe(&mut config);
                        inner.runner_failed(id, error.to_string());
                    }
                },
            );
        // The closure, and the configuration with it, is gone with the failed start.
        if let Err(error) = spawned {
            self.runner_failed(id, format!("no thread for the runner: {error}"));
        }
    }

    /// Ends a lease. A running sandbox is stopped and reports itself once it is gone; a lease still waiting
    /// for its configuration has nothing to remove.
    fn runner_stopped(&self, lease: [u8; 16]) {
        let Ok(id) = sentinel_core::RunnerLeaseId::from_bytes(lease) else {
            return;
        };
        let running = match self.state().runners.get(&lease) {
            None => return,
            Some(held) => held.running.clone(),
        };
        match running {
            Some(cancel) => cancel.store(true, Ordering::Release),
            None => self.runner_gone(id),
        }
    }

    fn runner_held(&self) -> Option<Vec<[u8; 16]>> {
        self.runner_policy.get()?.image.as_ref()?;
        Some(self.state().runners.keys().copied().collect())
    }

    fn offered(&self, offer: &Offer) -> bool {
        if !self.ready() {
            return false;
        }
        let state = self.state();
        if state.live.contains_key(&offer.attempt) || state.awaiting.contains_key(&offer.attempt) {
            return true;
        }
        if !state.takes_offers() {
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
        let state = self.state();
        if !state.takes_offers() {
            return false;
        }
        let Some(memory) = self.promise(&state, state.most(offer.memory_bytes)) else {
            return false;
        };
        self.await_spec(state, offer.clone(), memory);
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
                .get_mut(&attempt)
                .filter(|live| !live.settling)
                .map(Live::end);
            let settling = state.live.contains_key(&attempt) && live.is_none();
            let only = settling || (confirmed && !waiting && live.is_none());
            (live, only)
        };
        if confirmed_only {
            return;
        }
        if let Some(store) = live.flatten() {
            Inner::remove_beside(&self.0, attempt, store);
        }
        (self.notify)(Notice::Stopped(attempt));
    }

    fn cancel(&self, attempt: AttemptId) {
        let (cancel, grace, store) = {
            let mut state = self.state();
            let grace = state.cancel_grace;
            match state.live.get_mut(&attempt) {
                Some(live) if !live.canceling && !live.settling => {
                    live.canceling = true;
                    (Arc::clone(&live.cancel), grace, live.store.clone())
                }
                Some(_) => return,
                None => {
                    // Offered and accepted: the cancel is kept, so the attempt starts canceled instead of running a
                    // job the controller already gave up on.
                    if let Some(waiting) = state.awaiting.get_mut(&attempt) {
                        waiting.canceled = true;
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
                    // Nothing was signalled, for one because a step was still starting: the next heartbeat names the
                    // attempt again, and that cancel has to try again.
                    Ok(podman::Terminated::Gone) => {
                        if let Some(live) = executor.state().live.get_mut(&attempt) {
                            live.canceling = false;
                        }
                    }
                    // It had its time to end by itself.
                    Err(error) => {
                        executor.cleanup_failed(attempt, "sandbox", &error.to_string());
                        executor.remove_sandbox(attempt, store);
                        (executor.notify)(Notice::Canceled {
                            attempt,
                            forced: true,
                        });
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
            .iter()
            // Named again, a lost attempt would get its lease back and its job would look as if it ran.
            .filter(|(_, live)| !live.lost)
            .map(|(attempt, _)| attempt)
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
        self.linked.notify_all();
        for pipe in pipes {
            self.courier
                .tell(&pipe, LogWord::Attached(reporter.clone()));
        }
        if leftovers {
            let executor = Arc::clone(&self.0);
            // Without a thread they stay for the next session.
            let _ = thread::Builder::new()
                .name("sentinel-recovery".into())
                .spawn(move || executor.abandon_leftovers());
        }
        for (attempt, fence, word) in pending {
            if !word.clone().say(&reporter, attempt, fence) {
                self.state().pending.push((attempt, fence, word));
            } else if word.ends_the_job() {
                self.courier.unmark(attempt);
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
            self.courier.tell(&pipe, LogWord::Resync);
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
                    .collect(),
            )
        };
        for pipe in pipes {
            self.courier.tell(&pipe, LogWord::Detached);
        }
        for watch in watches {
            watch.resolve(Reply::Done(ArtifactCode::Interrupted));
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

    fn log_acked(&self, attempt: AttemptId, through: u64) {
        if let Some(pipe) = self.pipe(attempt) {
            self.courier.tell(&pipe, LogWord::Acked(through));
        }
    }

    fn log_refused(&self, attempt: AttemptId) {
        if let Some(pipe) = self.pipe(attempt) {
            self.courier.tell(&pipe, LogWord::Refused);
        }
    }

    fn log_ended(&self, attempt: AttemptId) {
        if let Some(pipe) = self.pipe(attempt) {
            self.courier.tell(&pipe, LogWord::Ended);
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
        // Its threads hold the images, and through them whoever is told of a failed pull.
        self.prefetch.stop();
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

    #[test]
    fn a_cold_start_is_told_once_an_hour_for_each_kind_of_guest() {
        let (mut told, now) = (HashMap::new(), Instant::now());
        let mut due =
            |shape: &str, after: Duration| cold_start_is_due(&mut told, shape.into(), now + after);
        assert!(due("small", Duration::ZERO));
        assert!(!due("small", COLD_START_EVERY - Duration::from_secs(1)));
        assert!(due("large", Duration::from_secs(1)));
        assert!(due("small", COLD_START_EVERY));
        assert!(!due("small", COLD_START_EVERY * 2 - Duration::from_secs(1)));
        for n in 0..MAX_COLD_STARTS * 2 {
            due(&n.to_string(), COLD_START_EVERY);
        }
        assert!(told.len() <= MAX_COLD_STARTS);
    }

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
    fn a_shutdown_ends_the_running_attempt_and_says_that_it_was_cut_off() {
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
        eventually("the job ended", Duration::from_secs(5), || {
            matches!(live.job(job).state, JobState::Terminal(_))
        });
        assert_eq!(
            live.job(job).state,
            JobState::Terminal(Outcome::InfraFailed),
            "it was cut off, which is neither its verdict nor a cancel"
        );
        live.stop();
    }

    #[test]
    #[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
    fn a_shutdown_gives_back_at_once_what_has_begun_no_step() {
        require_podman();
        let (live, executor) = Live::start(|dir, worker| {
            Executor::start(dir.to_path_buf(), worker, |_| {}, false).unwrap()
        });
        executor.set_prepare_hold(Duration::from_secs(120));
        let yaml = format!(
            "schema: 1\non: [push]\njobs:\n  work:\n    image: {IMAGE}@{DIGEST}\n    resources: {{ cpu: 1, memory: 128MiB }}\n    steps:\n      - id: say\n        run: 'echo ran'\n"
        );
        let (_, jobs) = live.enqueue(&yaml);
        eventually("it prepares", Duration::from_secs(60), || {
            live.job(jobs[0]).state == JobState::Preparing
        });
        let began = Instant::now();
        executor.shutdown(Duration::from_secs(60));
        // It may be offered here again for a moment, and is not taken.
        eventually("the queue", Duration::from_secs(5), || {
            live.job(jobs[0]).state == JobState::Queued
        });
        assert!(
            began.elapsed() < Duration::from_secs(20),
            "not by its lease"
        );
        assert!(podman::owned(live.worker).unwrap().is_empty());
        assert!(recovery::leftovers(&live.worker_dir).unwrap().is_empty());
        live.stop();
    }

    fn unconfirmed(sent: Instant, summary: Option<Vec<u8>>) -> Unconfirmed {
        Unconfirmed {
            fence: Fence(3),
            word: Word::Verdict(Event::Passed, summary),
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
        assert_eq!(
            due[0],
            (
                a,
                Fence(3),
                Word::Verdict(Event::Passed, Some(b"summary".to_vec()))
            )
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
    use std::{path::Path, sync::atomic::AtomicUsize};

    use super::*;
    use sentinel_core::{JobId, RepoId, RunId, TenantId};
    use sentinel_pipeline::EventValues;
    use sentinel_pipeline::{PinnedSource, compile_str};
    use sentinel_protocol::{
        cache::Trust,
        secrets::{DeliveryBundle, DeliveryTarget, DeliveryValue, TargetKind},
    };

    #[test]
    fn a_worker_full_of_fresh_images_looks_again_though_it_gets_no_job() {
        let root = tempfile::tempdir().unwrap();
        let (executor, notices) = executor(root.path());
        let images = root.path().join(crate::microvm::DIR).join("images");
        std::fs::create_dir_all(&images).unwrap();
        let marker = images.join(format!("{}.json", "a".repeat(32)));
        std::fs::write(
            &marker,
            r#"{"format":1,"digest":"sha256:a","image_id":"a","rootfs_bytes":100,"env":[],"user":""}"#,
        )
        .unwrap();
        let later = |by: Duration| {
            *executor.image_swept.lock().unwrap() = Instant::now().checked_sub(by);
        };
        executor.sweep_stores(1, &[]);
        assert!(marker.exists(), "an attempt may be about to boot from it");
        assert!(!executor.images_due(), "it is as fresh as before");
        later(crate::images::IMAGE_KEEP);
        assert!(executor.images_due());
        assert!(!executor.images_due(), "one look, not one per ping");

        std::fs::File::options()
            .write(true)
            .open(&marker)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - crate::images::IMAGE_KEEP)
            .unwrap();
        later(crate::images::IMAGE_KEEP);
        executor.sweep_stores(1, &[]);
        assert!(!marker.exists());
        later(crate::images::IMAGE_KEEP);
        assert!(
            !executor.images_due(),
            "an idle worker within its budget rests"
        );

        // A sweep that came too soon to look does not know.
        later(Duration::ZERO);
        executor.sweep_stores(1, &[]);
        later(crate::images::IMAGE_KEEP);
        assert!(executor.images_due());

        // Neither does one that cannot read a store.
        let file = root.path().join("file");
        std::fs::write(&file, "").unwrap();
        let broken = podman::Store::Private {
            graph: file.join("graph"),
            run: file.join("run"),
            names: None,
        };
        executor.sweep_stores(u64::MAX, &[broken]);
        later(crate::images::IMAGE_KEEP);
        assert!(executor.images_due());
        let told = notices.lock().unwrap();
        assert!(
            told.iter().any(|n| n.starts_with("ImagesUnread")),
            "{told:?}"
        );
    }

    #[test]
    #[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
    fn as_many_images_go_as_have_to_one_at_a_time_and_beside_a_job_that_starts() {
        const IMAGE: &str = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";
        let root = tempfile::tempdir().unwrap();
        let key = sentinel_auth::storage::StorageKey::from_bytes([0x1b; 32]);
        let store = podman::Store::private(root.path(), &key).unwrap();
        let podman::Store::Private { graph, .. } = &store else {
            unreachable!("a private store")
        };
        let authfile = crate::images::prepare_anonymous_authfile(root.path()).unwrap();
        let never = AtomicBool::new(false);
        podman::pull(IMAGE, &authfile, &store, Duration::from_secs(600), &never).unwrap();
        let podman = |args: &[&str]| {
            let mut cmd = podman::podman_in(&store);
            let ran = cmd.args(args).output().unwrap();
            assert!(ran.status.success(), "{args:?}: {ran:?}");
        };
        let _gone = std::mem::DropGuard::new((), |()| {
            let _ = podman::remove_store(&store);
        });
        for name in ["one", "two", "three"] {
            let image = store.image(IMAGE);
            let mut run = vec!["run", "--network=none", "--name", name, &*image];
            run.extend(["dd", "if=/dev/urandom", "of=/more", "bs=1M", "count=3"]);
            podman(&run);
            podman(&["commit", name, &format!("localhost/{name}")]);
            podman(&["rm", name]);
        }
        let look = || podman::stored(&store, graph).unwrap();
        let all = look();
        assert_eq!(all.images.len(), 4);
        // Podman lists the newest first. The pulled one came last here, so it stays longest.
        let hour = Duration::from_secs(3_600);
        for (at, image) in all.images.iter().enumerate() {
            std::fs::File::open(graph.join("overlay-images").join(&image.id))
                .unwrap()
                .set_modified(std::time::SystemTime::now() - hour * (9 - at as u32))
                .unwrap();
        }
        let (executor, _) = executor(root.path());
        let within = all.bytes() - (4 << 20);
        assert_eq!(executor.reclaim(&store, all.bytes(), || None).unwrap().0, 0);

        let began = Instant::now();
        let start = podman::turn(&store, &never, &|| {}).unwrap();
        let (removed, left) = thread::scope(|scope| {
            let sweep = scope.spawn(|| executor.reclaim(&store, within, || None).unwrap());
            thread::sleep(Duration::from_secs(2));
            assert_eq!(look().images.len(), 4, "a container starts");
            drop(start);
            sweep.join().unwrap()
        });
        assert_eq!(
            removed, 2,
            "one does not free enough and three are not needed"
        );
        assert!(began.elapsed() >= Duration::from_secs(2) + CLEARING_PAUSE);
        let kept = look();
        assert_eq!(kept.bytes(), left);
        let ids = |stored: &podman::Stored| -> Vec<String> {
            stored.images.iter().map(|image| image.id.clone()).collect()
        };
        assert_eq!(ids(&kept), ids(&all)[2..]);
    }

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
        let images = Images::with_download(|_, _, _, _, _| Ok(false));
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
        )
        .unwrap();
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

    pub(super) fn live(executor: &Executor, attempt: AttemptId) -> Cancel {
        let spool = SpoolSpace::new(&executor.root, 0, u64::MAX);
        let logs = LogPipe::open_in(&spool, attempt, Redactor::new(), None).unwrap();
        let cancel = Cancel::default();
        executor.state().live.insert(
            attempt,
            Live {
                fence: Fence(1),
                cancel: Arc::clone(&cancel),
                stepped: false,
                logs: Arc::new(logs),
                canceling: false,
                lost: false,
                settling: false,
                overdue: None,
                asked: Capacity {
                    cpu_millis: 1000,
                    memory_bytes: 1 << 30,
                },
                footprint: None,
                store: podman::Store::Shared,
                memory: no_memory(),
            },
        );
        cancel
    }

    fn no_memory() -> Promise {
        ROOM.promise(0, 0, Bound::here).unwrap()
    }

    fn offer(attempt: AttemptId, tenant: TenantId) -> Offer {
        Offer {
            attempt,
            tenant,
            run: RunId::new(),
            job: JobId::new(),
            fence: Fence(1),
            lease_until: UnixMillis(i64::MAX),
            cpu_millis: 1000,
            memory_bytes: 128 << 20,
            image_digest: format!("sha256:{}", "0".repeat(64)),
            image_platform: "linux/amd64".into(),
            job_index: 0,
        }
    }

    /// Waits until no attempt's thread has one to end.
    fn ended(executor: &Executor) {
        let began = Instant::now();
        while !executor.state().live.is_empty() {
            assert!(began.elapsed() < Duration::from_secs(20), "still held");
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// The thread that reads the connection is the one that keeps the lease.
    fn at_once(what: &str, act: impl FnOnce()) {
        let began = Instant::now();
        act();
        let took = began.elapsed();
        assert!(took < Duration::from_secs(1), "{what} waited {took:?}");
    }

    #[test]
    fn a_disk_that_stands_still_while_an_attempt_starts_holds_up_neither_the_link_nor_the_watchdog()
    {
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        let attempt = AttemptId::new();
        // Opening it to write waits for a reader, as the marker's sync waits for the disk.
        let marker = dir
            .path()
            .join(recovery::ATTEMPTS_DIR)
            .join(attempt.to_string());
        let made = std::process::Command::new("mkfifo").arg(&marker).status();
        assert!(made.unwrap().success());

        executor.await_spec(
            executor.state(),
            offer(attempt, TenantId::new()),
            no_memory(),
        );
        let spec = {
            let yaml = format!(
                "schema: 1\non: [push]\njobs:\n  a:\n    image: alpine@sha256:{}\n    steps:\n      - id: s\n        run: 'true'\n",
                "0".repeat(64)
            );
            let sha = "0123456789abcdef0123456789abcdef01234567";
            let source = PinnedSource::new("https://github.com/o/r.git", sha, None).unwrap();
            RunSpec::new(source, compile_str(&yaml).unwrap())
                .unwrap()
                .encode()
                .unwrap()
        };
        at_once("the spec", || {
            executor.spec(attempt, context(TenantId::new()), spec);
        });
        for _ in 0..3 {
            thread::sleep(Duration::from_millis(100));
            at_once("a beat", || {
                assert_eq!(executor.held(), [attempt]);
                executor.renewed(UnixMillis(0));
            });
        }
        at_once("another offer", || {
            executor.offered(&offer(AttemptId::new(), TenantId::new()));
        });
        at_once("the watchdog", || {
            executor.0.watch_lease();
            executor.watch_specs();
        });
        at_once("a lost connection", || executor.detached());
        at_once("a lost lease", || {
            executor.state().lease_deadline = Some(Instant::now());
            executor.0.watch_lease();
        });
        assert!(
            executor.state().live[&attempt]
                .cancel
                .load(Ordering::Acquire)
        );

        std::fs::read(&marker).unwrap();
        ended(&executor);
        assert!(said(&executor).is_empty(), "a lost attempt has no verdict");
    }

    #[test]
    fn a_late_answer_leaves_only_what_is_left_since_the_beat_was_sent() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        let cancel = live(&executor, AttemptId::new());
        let ago = |time| Instant::now().checked_sub(time).unwrap();
        let limit = LEASE - LEASE_GUARD;
        executor.renewed_at(UnixMillis(i64::MAX), ago(limit - Duration::from_secs(5)));
        executor.0.watch_lease();
        assert!(!cancel.load(Ordering::Acquire));
        executor.renewed_at(UnixMillis(i64::MAX), ago(limit));
        executor.0.watch_lease();
        assert!(cancel.load(Ordering::Acquire), "its time was up");
    }

    #[test]
    fn what_the_controller_says_of_a_log_waits_for_the_pipe_and_not_the_connection_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        let attempt = AttemptId::new();
        live(&executor, attempt);
        let pipe = executor.pipe(attempt).unwrap();
        for _ in 0..3 {
            attempt::Output::write(
                &*pipe,
                0,
                sentinel_protocol::logs::Stream::Stdout,
                b"line\n",
            );
        }
        pipe.stalled(|| {
            at_once("the connection", || {
                for through in 1..=3 {
                    executor.log_acked(attempt, through);
                }
                executor.log_ended(attempt);
                executor.bulk_detached();
                executor.detached();
            });
        });
        // It has to be told that the log ended, or this waits for a minute.
        at_once("the end", || {
            assert!(attempt::Output::complete(&*pipe));
        });
    }

    #[test]
    fn the_watchdog_rests_without_a_job_and_an_offer_or_a_wipe_wakes_it() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        executor.watchdog.set(thread::current()).unwrap();
        let woken = || {
            let parked = Instant::now();
            thread::park_timeout(Duration::from_secs(20));
            parked.elapsed() < Duration::from_secs(10)
        };
        *executor.leftover_swept.lock().unwrap() = Some(Instant::now());
        let rest = executor.watchdog_rest();
        assert!(
            rest > LEFTOVER_SWEEP_EVERY / 2 && rest <= LEFTOVER_SWEEP_EVERY,
            "{rest:?}"
        );

        let attempt = AttemptId::new();
        executor.await_spec(
            executor.state(),
            offer(attempt, TenantId::new()),
            no_memory(),
        );
        assert!(woken(), "an offer has a lease to watch");
        assert_eq!(executor.watchdog_rest(), WATCHDOG_INTERVAL);
        executor.state().awaiting.clear();
        live(&executor, attempt);
        assert_eq!(executor.watchdog_rest(), WATCHDOG_INTERVAL);

        executor.exposed(true);
        assert!(woken(), "a wipe waits for the last job");
        executor.state().live.clear();
        assert_eq!(executor.watchdog_rest(), WATCHDOG_INTERVAL);
        executor.clean();
        assert!(executor.watchdog_rest() > WATCHDOG_INTERVAL);
    }

    #[test]
    fn a_wipe_that_keeps_failing_is_tried_again_at_the_pace_of_the_watchdog() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, notices) = executor(dir.path());
        std::fs::write(dir.path().join("cache"), b"not a directory").unwrap();
        *executor.leftover_swept.lock().unwrap() = Some(Instant::now());
        executor.watchdog.set(thread::current()).unwrap();
        executor.state().exposed = Some(true);
        executor.state().cleaning = Cleaning::Due;
        let began = Instant::now();
        while began.elapsed() < 3 * WATCHDOG_INTERVAL {
            Inner::spawn_cleaning(&executor.0);
            thread::park_timeout(executor.watchdog_rest());
        }
        let notices = notices.lock().unwrap();
        let failed = notices.iter().filter(|n| n.contains("WipeFailed")).count();
        assert!((2..=4).contains(&failed), "{failed}: {:?}", notices.first());
    }

    #[test]
    fn an_executor_that_is_gone_leaves_no_thread_that_fetches_images() {
        const SOON: Duration = Duration::from_secs(10);
        let dir = tempfile::tempdir().unwrap();
        let held = Arc::new(());
        let inside = Arc::clone(&held);
        let images = Images::with_download(move |_, _, _, _, _| {
            let _ = &inside;
            Ok(false)
        });
        let prefetch = crate::prefetch::Prefetcher::new(
            images.clone(),
            crate::prefetch::Bounds::default(),
            crate::prefetch::PodmanProbe::new(),
        );
        let executor = Executor::assemble(
            dir.path().to_path_buf(),
            sentinel_core::WorkerId::new(),
            images,
            prefetch,
            None,
            Box::new(|_| {}),
        )
        .unwrap();
        executor.prefetch(&[format!("{}@{}", super::live::IMAGE, super::live::DIGEST)]);
        assert!(Arc::strong_count(&held) > 1);
        drop(executor);
        super::live::eventually("the thread is gone", SOON, || Arc::strong_count(&held) == 1);
    }

    #[test]
    fn a_worker_without_a_usable_windows_image_says_so_once_and_offers_no_windows() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, notices) = executor(dir.path());
        assert_eq!(executor.unable(), Capabilities(0), "nothing is set up");
        executor.state().runtime.windows = Some(Arc::new(crate::microvm::windows::Windows {
            cloud_hypervisor: dir.path().join("cloud-hypervisor"),
            firmware: dir.path().join("CLOUDHV.fd"),
            agent: dir.path().join("sentinel-agent.exe"),
            image: "server".into(),
            trial: true,
        }));
        let refusals = || {
            let notices = notices.lock().unwrap();
            notices.iter().filter(|n| n.contains("Windows(Err")).count()
        };
        for _ in 0..3 {
            assert_eq!(executor.unable(), Capabilities::OS_WINDOWS);
        }
        assert_eq!(refusals(), 1);
        let long_ago = Instant::now().checked_sub(Duration::from_secs(60)).unwrap();
        executor.windows_seen.lock().unwrap().as_mut().unwrap().0 = long_ago;
        assert_eq!(executor.unable(), Capabilities::OS_WINDOWS);
        assert_eq!(refusals(), 1, "the same reason is not told again");
    }

    #[test]
    fn why_an_image_was_not_activated_is_told_to_the_journal() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, notices) = executor(dir.path());
        executor.state().runtime.windows = Some(Arc::new(crate::microvm::windows::Windows {
            cloud_hypervisor: dir.path().join("cloud-hypervisor"),
            firmware: dir.path().join("CLOUDHV.fd"),
            agent: dir.path().join("sentinel-agent.exe"),
            image: "server".into(),
            trial: true,
        }));
        let key = sentinel_protocol::secrets::SecretBytes::new(b"AAAAA-BBBBB".to_vec());
        executor.activate_windows("sha256:a".into(), "ServerDatacenter".into(), key);
        super::live::eventually("the activation has ended", Duration::from_secs(10), || {
            !executor.activation.lock().unwrap().running
        });
        let failed = executor.activation.lock().unwrap().failed.clone().unwrap();
        let notices = notices.lock().unwrap();
        let told = format!("WindowsNotActivated({failed:?})");
        assert!(notices.contains(&told), "{notices:?}");
    }

    #[test]
    fn an_image_that_is_being_activated_takes_no_jobs_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        *executor.windows_seen.lock().unwrap() = Some((Instant::now(), Ok(())));
        assert_eq!(executor.unable(), Capabilities(0));
        assert_eq!(executor.withhold(), Capacity::default());
        executor.activation.lock().unwrap().running = true;
        assert_eq!(executor.unable(), Capabilities::OS_WINDOWS);
        // Its memory is not offered to other jobs meanwhile.
        assert!(executor.withholds_otherwise());
        let taken = crate::microvm::windows::activation_takes();
        assert_eq!(executor.withhold().memory_bytes, taken);
        assert!(!executor.withholds_otherwise());
        executor.activation.lock().unwrap().running = false;
        assert_eq!(executor.unable(), Capabilities(0));
        assert!(executor.withholds_otherwise());
        assert_eq!(executor.withhold(), Capacity::default());
    }

    fn said(executor: &Executor) -> Vec<Word> {
        let state = executor.state();
        state
            .pending
            .iter()
            .map(|(_, _, word)| word.clone())
            .collect()
    }

    #[test]
    fn after_its_verdict_an_attempt_is_held_but_neither_stopped_nor_judged_again() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, notices) = executor(dir.path());
        let attempt = AttemptId::new();
        let cancel = live(&executor, attempt);
        executor.verdict(attempt, Fence(1), Event::Passed, None);
        assert_eq!(
            executor.held(),
            [attempt, attempt],
            "settling and unconfirmed"
        );

        // The controller stops naming the attempt once it has the verdict, and the lease may run out meanwhile.
        executor.stop(attempt);
        assert_eq!(executor.held(), [attempt], "until nothing of it is left");
        executor.cancel(attempt);
        executor.state().lease_deadline = Some(Instant::now());
        executor.0.watch_lease();
        assert!(
            !cancel.load(Ordering::Acquire),
            "its caches are still being sealed"
        );
        assert!(notices.lock().unwrap().is_empty());

        executor.send(
            attempt,
            Fence(1),
            Event::Failed(sentinel_core::FailureClass::Runtime),
            None,
        );
        executor.settled(attempt, Fence(1), Settlement::default());
        let settled = Word::Settled(Settlement::default().encode().ok());
        assert_eq!(
            said(&executor),
            [Word::Verdict(Event::Passed, None), settled]
        );
    }

    #[test]
    fn a_machine_that_becomes_exposed_takes_no_job_until_the_last_one_has_ended_and_all_is_wiped() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        let cached = dir.path().join("cache/scope");
        std::fs::create_dir_all(&cached).unwrap();
        let attempt = AttemptId::new();
        live(&executor, attempt);
        let cleaning = || executor.state().cleaning;

        executor.exposed(false);
        assert!(cleaning() == Cleaning::Done && cached.exists());
        executor.exposed(true);
        executor.clean();
        assert!(
            cleaning() == Cleaning::Due,
            "a job still uses what is there"
        );
        assert!(cached.exists());
        executor.state().live.clear();
        executor.clean();
        assert!(cleaning() == Cleaning::Done && !cached.exists());

        // Told the same again, as after every reconnect.
        executor.exposed(true);
        assert!(cleaning() == Cleaning::Done);
        // The private images of a job that runs are no reason to turn the next one away.
        let images = dir.path().join(podman::STORES_DIR).join("tenant");
        std::fs::create_dir_all(&images).unwrap();
        live(&executor, attempt);
        executor.exposed(true);
        assert!(cleaning() == Cleaning::Done);
        executor.state().live.clear();
        std::fs::remove_dir(images).unwrap();
        // A job of before the change leaves its cache where it lay then, even if nothing is there yet.
        executor.exposed(false);
        live(&executor, attempt);
        executor.exposed(true);
        assert!(cleaning() == Cleaning::Due);
    }

    #[test]
    fn a_running_attempt_is_stopped_by_a_lost_lease() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        let (running, settling) = (AttemptId::new(), AttemptId::new());
        let cancels = [running, settling].map(|attempt| live(&executor, attempt));
        executor.verdict(settling, Fence(1), Event::Passed, None);
        executor.state().lease_deadline = Some(Instant::now());
        executor.0.watch_lease();
        assert_eq!(
            cancels.map(|cancel| cancel.load(Ordering::Acquire)),
            [true, false]
        );
    }

    #[test]
    fn a_deadline_from_before_the_offer_does_not_end_its_job() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        let first = AttemptId::new();
        executor.state().lease_deadline = Some(Instant::now());
        executor.await_spec(executor.state(), offer(first, TenantId::new()), no_memory());
        executor.state().awaiting.clear();
        let cancel = live(&executor, first);
        executor.0.watch_lease();
        assert!(!cancel.load(Ordering::Acquire));

        // One that covers a job stays, whatever else is offered.
        executor.state().lease_deadline = Some(Instant::now());
        executor.await_spec(
            executor.state(),
            offer(AttemptId::new(), TenantId::new()),
            no_memory(),
        );
        executor.0.watch_lease();
        assert!(cancel.load(Ordering::Acquire));
    }

    #[test]
    fn an_attempt_whose_lease_was_lost_is_not_named_again() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        let attempt = AttemptId::new();
        live(&executor, attempt);
        executor.state().lease_deadline = Some(Instant::now());
        assert_eq!(executor.held(), [attempt]);
        executor.0.watch_lease();
        assert!(executor.held().is_empty());
    }

    #[test]
    fn a_job_that_does_not_end_is_left_out_of_the_capacity_and_nothing_else_is() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        let share = |cpu_millis, memory_bytes| Capacity {
            cpu_millis,
            memory_bytes,
        };
        let [stuck, runs] = [(); 2].map(|()| AttemptId::new());
        live(&executor, stuck);
        live(&executor, runs);
        assert_eq!(executor.withhold(), Capacity::default());

        let ended = |ago| {
            executor.state().live.get_mut(&stuck).unwrap().overdue = Instant::now().checked_sub(ago)
        };
        ended(Duration::ZERO);
        assert!(executor.state().overcommitted());
        assert!(
            !executor.withholds_otherwise(),
            "it ends in a moment as a rule"
        );
        ended(WITHHOLD_AFTER);
        assert!(executor.withholds_otherwise());

        assert_eq!(executor.withhold(), share(1000, 1 << 30));
        assert!(!executor.state().overcommitted() && !executor.withholds_otherwise());
        let vm = dir.path().join("microvm/vms").join(stuck.to_string());
        std::fs::create_dir_all(vm).unwrap();
        let reserved = sentinel_protocol::microvm::reserved_bytes(1 << 30);
        assert_eq!(executor.withhold(), share(1000, reserved));

        executor.state().live.remove(&stuck);
        assert!(executor.withholds_otherwise(), "its share comes back");
        assert_eq!(executor.withhold(), Capacity::default());
        assert!(!executor.withholds_otherwise());
    }

    #[test]
    fn a_directory_left_by_a_finished_runner_is_reaped_by_the_running_worker() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        let [left, held] = [(); 2].map(|()| sentinel_core::RunnerLeaseId::new());
        let checkout = |lease| crate::runner::dir_of(dir.path(), lease).join("work");
        for lease in [left, held] {
            crate::private_dir_all(&checkout(lease)).unwrap();
        }
        executor.state().runners.insert(
            *held.as_bytes(),
            HeldRunner {
                cpu_millis: 1_000,
                memory_bytes: 1 << 30,
                lifetime_secs: 60,
                _memory: no_memory(),
                running: None,
            },
        );
        reap_due_now(&executor);
        assert!(!crate::runner::dir_of(dir.path(), left).exists());
        assert!(checkout(held).exists());
    }

    #[test]
    fn a_workspace_left_by_a_finished_attempt_is_reaped_by_the_running_worker() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, notices) = executor(dir.path());
        let (left, running) = (AttemptId::new(), AttemptId::new());
        plant(dir.path(), left);
        plant(dir.path(), running);
        // An attempt between its spec arriving and its live entry has no workspace yet, but is not a leftover either.
        live(&executor, running);
        executor.reap_leftovers();
        assert!(!exists(dir.path(), left), "the leftover stayed");
        assert!(
            exists(dir.path(), running),
            "an attempt in progress lost its workspace"
        );
        assert_eq!(*notices.lock().unwrap(), vec!["reaped 1".to_string()]);
        // Once it is no longer in progress its tree is a leftover like any other.
        executor.state().live.remove(&running);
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
    fn an_attempt_is_held_until_its_sandbox_takes_no_memory_and_the_rest_is_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, notices) = executor(dir.path());
        let attempt = AttemptId::new();
        let (tries, inside) = (AtomicUsize::new(0), AtomicBool::new(false));
        let mut refuse = || {
            assert!(!inside.swap(true, Ordering::AcqRel), "two at a time");
            thread::sleep(Duration::from_millis(50));
            inside.store(false, Ordering::Release);
            tries.fetch_add(1, Ordering::AcqRel);
            Err(crate::Error::Runtime("database is locked".into()))
        };
        let mut refuse_too = refuse;
        let stuck = || Stuck::new(podman::Store::Shared, false);
        let spent = || tries.load(Ordering::Acquire) >= 3;
        let began = Instant::now();
        thread::scope(|scope| {
            scope.spawn(|| executor.remove(attempt, stuck(), &mut refuse, &spent));
            scope.spawn(|| executor.remove(attempt, stuck(), &mut refuse_too, &spent));
        });
        assert!(began.elapsed() >= REMOVAL_RETRY_MIN * 3, "the pause grows");
        assert_eq!(
            tries.load(Ordering::Acquire),
            4,
            "the second asks for itself"
        );
        let said = format!("failed sandbox {attempt}");
        assert_eq!(*notices.lock().unwrap(), vec![said; 2], "a reason once");
        assert_eq!(executor.stuck().len(), 1, "it is not forgotten");

        let gone = |pod| {
            let stuck = Stuck::new(podman::Store::Shared, pod);
            executor.remove(attempt, stuck, &mut || Ok(()), &|| unreachable!());
        };
        executor.stuck().get_mut(&attempt).unwrap().pod = true;
        gone(false);
        assert_eq!(executor.stuck().len(), 1, "its services are still there");
        gone(true);
        assert!(executor.stuck().is_empty());
    }

    #[test]
    fn a_sandbox_that_stays_is_said_once_more_after_ten_minutes() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, notices) = executor(dir.path());
        let attempt = AttemptId::new();
        let mut stuck = Stuck::new(podman::Store::Shared, false);
        let error = crate::Error::Runtime("database is locked".into());
        executor.still_there(attempt, &mut stuck, &error);
        assert_eq!(notices.lock().unwrap().len(), 1);
        stuck.since = Instant::now().checked_sub(STUCK_AFTER).unwrap();
        executor.still_there(attempt, &mut stuck, &error);
        executor.still_there(attempt, &mut stuck, &error);
        let notices = notices.lock().unwrap();
        assert_eq!(notices.len(), 2, "{notices:?}");
        assert!(notices[1].contains("SandboxStuck"), "{notices:?}");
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

    fn context(tenant: TenantId) -> JobContext {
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
            event: EventValues {
                name: "push".into(),
                ref_name: "main".into(),
                key: "k".into(),
                ..Default::default()
            },
            cancelled: false,
            needs: Vec::new(),
            tenant,
            trust: Trust::Protected,
            reuse_fresh: false,
            storage: Default::default(),
            usual: None,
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
        let (attempt, tenant) = (AttemptId::new(), TenantId::new());
        executor.await_spec(executor.state(), offer(attempt, tenant), no_memory());
        // Registry credentials need the tenant's own store, and a file stands where its directory belongs.
        std::fs::write(dir.path().join(crate::podman::STORES_DIR), b"").unwrap();
        executor.accept_spec(
            attempt,
            context(tenant),
            spec().encode().unwrap(),
            registry_bundle(),
        );
        ended(&executor);
        let state = executor.state();
        assert!(
            state.live.is_empty(),
            "an attempt that cannot get its store must not run"
        );
        assert!(state.pending.iter().any(|(id, _, word)| {
            *id == attempt
                && matches!(
                    word,
                    Word::Report(Event::Failed(sentinel_core::FailureClass::Preparation), _)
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
    fn a_secret_that_cannot_be_delivered_fails_the_attempt_by_its_name_and_never_shows_its_value() {
        let yaml = "schema: 1\non: [push]\njobs:\n  build:\n    image: busybox\n    secrets: [TOKEN]\n    steps:\n      - { id: test, run: echo test, secrets: [TOKEN] }\n";
        let spec = RunSpec::new(
            PinnedSource::new("file:///nowhere", &"a".repeat(40), None).unwrap(),
            compile_str(yaml).unwrap(),
        )
        .unwrap()
        .encode()
        .unwrap();
        for (value, reason) in [
            (&b"xyz"[..], "secret TOKEN: shorter than 4 bytes"),
            (
                b"xyz\0xyz",
                "secret TOKEN: not text, which only a secret file can hold",
            ),
            (
                b"xyz\xffxyz",
                "secret TOKEN: not text, which only a secret file can hold",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (executor, _) = executor(dir.path());
            let (attempt, tenant) = (AttemptId::new(), TenantId::new());
            executor.await_spec(executor.state(), offer(attempt, tenant), no_memory());
            executor.accept_spec(
                attempt,
                context(tenant),
                spec.clone(),
                DeliveryBundle {
                    values: vec![DeliveryValue::new(value.to_vec())],
                    targets: vec![DeliveryTarget {
                        step: 0,
                        name: "TOKEN".into(),
                        value: 0,
                        target: TargetKind::Environment,
                    }],
                },
            );
            ended(&executor);
            let state = executor.state();
            let (_, _, word) = state
                .pending
                .iter()
                .find(|(id, ..)| *id == attempt)
                .expect("the attempt was reported");
            let Word::Report(event, Some(summary)) = word else {
                panic!("the failure says why and leaves nothing to put away: {word:?}");
            };
            assert_eq!(
                *event,
                Event::Failed(sentinel_core::FailureClass::Preparation)
            );
            let summary = AttemptSummary::decode(summary).unwrap();
            assert_eq!(summary.detail, reason);
        }
    }

    #[test]
    fn a_spec_that_arrives_while_draining_leaves_no_spool_behind() {
        let dir = tempfile::tempdir().unwrap();
        let (executor, _) = executor(dir.path());
        let (attempt, tenant) = (AttemptId::new(), TenantId::new());
        executor.await_spec(executor.state(), offer(attempt, tenant), no_memory());
        executor.shutdown(Duration::ZERO);
        executor.accept_spec(
            attempt,
            context(tenant),
            spec().encode().unwrap(),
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
