//! One attempt, from its workspace to its verdict. What follows the steps has an order: artifacts are captured while
//! the workspace is there, the sandbox ends before its caches are sealed, and the terminal report comes after both,
//! so the controller knows every artifact's fate when the attempt ends.

use std::{
    cell::{Cell, RefCell},
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use sentinel_auth::storage::StorageKey;
use sentinel_cache::Beside;
use sentinel_core::{AttemptId, Event, FailureClass, Fence, WorkerId};
use sentinel_link::session::JobContext;
use sentinel_pipeline::{RunSpec, compile::CompiledJob, expr::EvalError, run::render_variables};
use sentinel_protocol::{
    cache::Class,
    logs::Stream,
    negotiate::Arch,
    step_summary,
    summary::{
        AttemptSummary, CacheRecord, MAX_CACHE_RECORDS, SettlePhases, Settlement, StepOutcome,
        StepRecord,
    },
};

#[path = "attempt/output_exchange.rs"]
mod output_exchange;
use output_exchange::{OutputDirectory, OutputExchange};
#[path = "attempt/added_path.rs"]
mod added_path;
#[path = "attempt/step_summaries.rs"]
mod step_summaries;
#[cfg(target_os = "linux")]
mod windows;
use step_summaries::SummaryDirectory;

use crate::{
    Error, Result, artifacts,
    checkout::{self, CHECKOUT_TIMEOUT},
    context::WorkerContext,
    executor::Stuck,
    host::Isolation,
    images::Images,
    job_token::JobToken,
    microvm,
    outputs::Unread,
    podman::{self, Container, DEFAULT_PIDS_LIMIT, Limits},
    recovery,
    sandbox::{Caches, NotCopied, Sandbox},
    seals::Seals,
    services::{Services, State},
    sources::Checkout,
    workspace::Workspace,
};

#[cfg(test)]
pub(crate) const PANIC_STEP: &str = "panic-injected";

pub struct Job {
    pub worker: WorkerId,
    pub attempt: AttemptId,
    pub fence: Fence,
    pub job_index: usize,
    pub digest: String,
    pub spec: RunSpec,
    pub context: JobContext,
    pub secret_bundle: sentinel_protocol::secrets::DeliveryBundle,
    pub images: Images,
    pub caches: Vec<sentinel_cache::attach::Attached>,
    /// The task-result entry this attempt seals once it passes, when the job opts into reuse and the key
    /// resolved. Never set when a result was served, and never set when nothing of the job ran.
    pub reuse_seal: Option<Box<sentinel_cache::attach::Attached>>,
    /// The run asked for fresh execution of every task, so this attempt ignores any sealed result.
    pub reuse_fresh: bool,
    pub cache_budget_bytes: u64,
    pub mirrors: Option<checkout::Mirrors>,
    /// On a machine where others have root: the directory of this job's tenant, open while it runs.
    pub home: Option<Arc<crate::tenants::Place>>,
    pub prepare_hold: Option<Hold>,
    pub network: podman::Network,
    pub runtime: Runtime,
    /// The image store the attempt runs in, decided once by the executor ([`store_for`]).
    pub store: podman::Store,
}

impl Job {
    /// Where its workspace, caches and mirrors are.
    pub(crate) fn home<'a>(&'a self, root: &'a Path) -> &'a Path {
        self.home.as_ref().map_or(root, |home| home.dir())
    }

    pub(crate) fn cache_root(&self, root: &Path) -> PathBuf {
        self.home(root).join(sentinel_cache::CACHE_DIR)
    }
}

/// Keeps a job between its checkout and its caches for as long as it answers true to the time waited so far.
pub type Hold = Arc<dyn Fn(std::time::Duration) -> bool + Send + Sync>;

/// What a worker runs jobs on: its default executor and, where microVMs can run, their setup.
#[derive(Clone, Debug, Default)]
pub struct Runtime {
    pub default: Option<Isolation>,
    pub microvm: Option<Arc<microvm::Setup>>,
    /// The Windows machines this worker starts; whether their image takes jobs is asked for each.
    pub windows: Option<Arc<microvm::windows::Windows>>,
    /// Whether containers here can be shown a sealed cache through an overlay ([`podman::mounts_overlays`]). The host can then
    /// also keep what a microVM changed as the upper layer of one.
    pub overlays: bool,
}

impl Runtime {
    /// The executor for a job: the isolation it states, else the worker's default (a container when unset). A Windows
    /// job is refused: in a Linux sandbox its commands could pass without having run on Windows.
    pub fn for_job(&self, runs_on: &sentinel_pipeline::schema::RunsOn) -> Result<Isolation> {
        use sentinel_pipeline::schema::{Isolation as Stated, Os};
        if runs_on.os == Some(Os::Windows) {
            return match runs_on.isolation {
                Some(Stated::Native) => Err(Error::Preparation(
                    "this worker runs no Windows job without isolation".into(),
                )),
                _ if self.windows.is_none() => Err(Error::Preparation(
                    "this worker has no Windows machines".into(),
                )),
                _ => Ok(Isolation::Microvm),
            };
        }
        match runs_on.isolation {
            Some(Stated::Microvm) => Ok(Isolation::Microvm),
            Some(Stated::Container) => Ok(Isolation::Container),
            Some(Stated::Native) => Err(Error::Preparation(
                "this worker runs no job without isolation".into(),
            )),
            None => Ok(self.default.unwrap_or(Isolation::Container)),
        }
    }
}

pub const SECRET_FILES_MOUNT: &str = "/run/sentinel-secrets";
pub const SECRET_ENV_MOUNT: &str = "/run/sentinel-env";

pub fn secret_root(root: &Path) -> PathBuf {
    crate::runtime_dir(root).join("secret-delivery")
}

/// The image store an attempt runs in: the shared one, or its tenant's own when it carries registry credentials.
/// The executor decides this once per attempt ([`Job::store`]) and every later call to Podman for the attempt,
/// from the cancel paths too, uses that one.
pub fn store_for(
    root: &Path,
    bundle: &sentinel_protocol::secrets::DeliveryBundle,
    names: &StorageKey,
) -> Result<podman::Store> {
    let private = bundle.targets.iter().any(|target| {
        matches!(
            target.target,
            sentinel_protocol::secrets::TargetKind::RegistryAuth
        )
    });
    if !private {
        return Ok(podman::Store::Shared);
    }
    podman::Store::private(root, names)
}

struct SecretDirectory {
    attempt_dir: PathBuf,
    files_dir: PathBuf,
    env_dir: PathBuf,
}

impl SecretDirectory {
    fn create(root: &Path, attempt: AttemptId, tenant: &[u8; 16]) -> Result<Self> {
        let base = secret_root(root);
        create_delivery_root(&base)?;
        let attempt_dir = base.join(attempt.to_string());
        create_private_dir(&attempt_dir, false)?;
        let files_dir = attempt_dir.join("files");
        let env_dir = attempt_dir.join("env");
        let result = (|| {
            crate::selinux::keep_to_tenant(&attempt_dir, tenant)?;
            create_mounted_dir(&files_dir)?;
            create_mounted_dir(&env_dir)?;
            Ok(())
        })();
        if let Err(error) = result {
            let _ = fs::remove_dir_all(&attempt_dir);
            return Err(error);
        }
        Ok(Self {
            attempt_dir,
            files_dir,
            env_dir,
        })
    }

    fn write_registry_auth(&self, value: &[u8]) -> Result<PathBuf> {
        let path = self.attempt_dir.join("registry-auth.json");
        let mut file = create_secret_file(&path)?;
        file.write_all(value)?;
        Ok(path)
    }
}

impl Drop for SecretDirectory {
    fn drop(&mut self) {
        wipe_file(&self.attempt_dir.join("registry-auth.json"));
        let _ = fs::remove_dir_all(&self.attempt_dir);
    }
}

struct StepSecrets {
    env_file: Option<PathBuf>,
    files: Vec<PathBuf>,
    directories: Vec<PathBuf>,
}

impl Drop for StepSecrets {
    fn drop(&mut self) {
        if let Some(path) = &self.env_file {
            wipe_file(path);
            let _ = fs::remove_file(path);
        }
        for path in &self.files {
            wipe_file(path);
            let _ = fs::remove_file(path);
        }
        for dir in self.directories.iter().rev() {
            let _ = fs::remove_dir(dir);
        }
    }
}

/// Takes the artifacts this job declared from the jobs it needs, before any step runs: the bytes are the
/// producer's own publication, verified against the digests it recorded, and written to their paths in the
/// workspace, or in the directory the job named. A handoff that cannot be taken fails preparation — the artifact is an input the job declared, not an
/// optional result — and a cancelled attempt stops between them.
fn take_handoffs(job: &Job, report: &dyn Report, workspace: &Path, cancel: &Cancel) -> Result<()> {
    let compiled = &job.spec.pipeline.jobs[job.job_index].spec;
    if compiled.handoff.is_empty() {
        return Ok(());
    }
    let budget = Duration::from_secs((compiled.timeout_secs / 4).clamp(30, 900));
    for declaration in &compiled.handoff {
        if cancel.load(Ordering::Acquire) {
            return Err(Error::Preparation("canceled".into()));
        }
        let into = match &declaration.into {
            Some(into) => crate::handoff::create(workspace, into)?,
            None => workspace.to_owned(),
        };
        let mut sink = crate::handoff::Writer::new(into);
        let deadline = Instant::now() + budget;
        report
            .fetch_handoff(
                job.attempt,
                &declaration.from,
                &declaration.artifact,
                deadline,
                &mut sink,
            )
            .map_err(|e| {
                let named = format!("handoff `{}/{}`", declaration.from, declaration.artifact);
                match sink.refused() {
                    Some(why) => Error::Repository(format!("{named}: {why}")),
                    None => Error::Preparation(format!("{named}: {}", e.reason())),
                }
            })?;
    }
    Ok(())
}

/// Whether the attempt needs an output directory: a step of its job declares an output, the job re-exports one, a job
/// it needs published outputs for it to read, or a variable takes its value from the run.
fn declares_outputs(compiled: &CompiledJob, reads_dependencies: bool) -> bool {
    reads_dependencies
        || compiled.spec.reads_run_values()
        || !compiled.spec.outputs.is_empty()
        || compiled
            .spec
            .steps
            .iter()
            .any(|step| !step.outputs.is_empty())
}

/// `base` in the private runtime of the worker, for files that containers read.
pub(crate) fn create_delivery_root(base: &Path) -> Result<()> {
    if let Some(runtime) = base.parent() {
        create_private_dir(runtime, true)?;
    }
    create_private_dir(base, true)?;
    crate::selinux::open_to_containers([base])
}

pub(crate) fn create_private_dir(path: &Path, allow_existing: bool) -> Result<()> {
    // Created owner-only in one step, so a secret directory never shows the umask's mode.
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => {}
        Err(error) if allow_existing && error.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(path)?;
            if !meta.is_dir() || meta.file_type().is_symlink() {
                return Err(Error::Preparation("secret directory".into()));
            }
        }
        Err(error) => return Err(error.into()),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub(crate) fn create_mounted_dir(path: &Path) -> Result<()> {
    fs::create_dir(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// A directory of an attempt that something before may have made already.
fn ensure_mounted_dir(path: &Path) -> Result<()> {
    match create_mounted_dir(path) {
        Err(Error::Io(ref e)) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        made => made,
    }
}

/// Where SELinux is on, keeps the files of an attempt from other organizations. The directories beside the workspace are
/// made here for it: what is in one before it has its label would not have it.
fn keep_to_tenant(workspace: &Path, tenant: &[u8; 16]) -> Result<()> {
    if !crate::selinux::on() {
        return Ok(());
    }
    crate::selinux::keep_to_tenant(workspace, tenant)?;
    for beside in [
        crate::workspace::tmp_beside(workspace),
        crate::workspace::outputs_beside(workspace),
        crate::workspace::overlays_beside(workspace),
    ] {
        create_mounted_dir(&beside)?;
        crate::selinux::keep_to_tenant(&beside, tenant)?;
    }
    Ok(())
}

fn create_secret_file(path: &Path) -> Result<std::fs::File> {
    create_file_mode(path, 0o600)
}

/// Readable by everyone, because a step may run as the image's own user. The attempt's directory above it is the
/// worker's alone, so no other account of the host gets this far.
pub(crate) fn create_mounted_file(path: &Path) -> Result<std::fs::File> {
    create_file_mode(path, 0o644)
}

fn create_file_mode(path: &Path, mode: u32) -> Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(file)
}

pub(crate) fn push_export(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    out.extend_from_slice(b"export ");
    out.extend_from_slice(name.as_bytes());
    out.push(b'=');
    push_quoted(out, value);
    out.push(b'\n');
}

/// One shell word, whatever the bytes are.
fn push_quoted(out: &mut Vec<u8>, value: &[u8]) {
    out.push(b'\'');
    for &byte in value {
        if byte == b'\'' {
            out.extend_from_slice(b"'\\''");
        } else {
            out.push(byte);
        }
    }
    out.push(b'\'');
}

pub(crate) fn write_export(file: &mut std::fs::File, name: &str, value: &[u8]) -> Result<()> {
    let mut line = Vec::with_capacity(name.len() + value.len() + 12);
    push_export(&mut line, name, value);
    let written = file.write_all(&line);
    line.fill(0);
    written?;
    Ok(())
}

/// The step's command with the exports it must see sourced first: its secrets' environment file and the outputs
/// its earlier steps wrote. Both are written by the worker, so neither can be spoofed by the pipeline.
fn wrap_with_env(argv: Vec<String>, step: Option<usize>, values: bool) -> Vec<String> {
    let mut script = String::with_capacity(96);
    if let Some(step) = step {
        script.push_str(". ");
        script.push_str(SECRET_ENV_MOUNT);
        script.push_str("/step-");
        script.push_str(&step.to_string());
        script.push_str(".sh && ");
    }
    if values {
        script.push_str(". ");
        script.push_str(crate::outputs::VALUES_MOUNT);
        script.push('/');
        script.push_str(crate::outputs::VALUES);
        script.push_str(" && ");
    }
    script.push_str("exec \"$@\"");
    let mut wrapped = Vec::with_capacity(argv.len() + 4);
    wrapped.push("/bin/sh".to_owned());
    wrapped.push("-c".to_owned());
    wrapped.push(script);
    wrapped.push("sentinel-step".to_owned());
    wrapped.extend(argv);
    wrapped
}

pub(crate) fn wipe_file(path: &Path) {
    use std::io::{Seek, SeekFrom};
    let Ok(mut file) = OpenOptions::new().write(true).open(path) else {
        return;
    };
    let Ok(length) = file.metadata().map(|meta| meta.len()) else {
        return;
    };
    let zeros = [0u8; 8192];
    let mut left = length;
    while left > 0 {
        let n = usize::try_from(left.min(zeros.len() as u64)).unwrap_or(zeros.len());
        if file.write_all(&zeros[..n]).is_err() {
            break;
        }
        left -= n as u64;
    }
    let _ = file.seek(SeekFrom::Start(0));
}

fn materialize_step_secrets(
    directory: &SecretDirectory,
    bundle: &sentinel_protocol::secrets::DeliveryBundle,
    step: usize,
    token: Option<&JobToken>,
) -> Result<StepSecrets> {
    use sentinel_protocol::secrets::TargetKind;
    let mut cleanup = StepSecrets {
        env_file: None,
        files: Vec::new(),
        directories: Vec::new(),
    };
    let mut has_env = false;
    for target in &bundle.targets {
        let mine = target.step as usize == step && target.target == TargetKind::Environment;
        if mine || target.target == TargetKind::Token {
            has_env = true;
            break;
        }
    }
    let env_path = has_env.then(|| directory.env_dir.join(format!("step-{step}.sh")));
    if let Some(path) = &env_path {
        cleanup.env_file = Some(path.clone());
    }
    let mut env_file = match &env_path {
        Some(path) => Some(create_mounted_file(path)?),
        None => None,
    };
    for target in &bundle.targets {
        if target.step as usize != step && target.target != TargetKind::Token {
            continue;
        }
        let value = bundle
            .values
            .get(target.value as usize)
            .ok_or_else(|| Error::Preparation("secret target index".into()))?
            .expose();
        match &target.target {
            TargetKind::Environment => {
                let file = env_file
                    .as_mut()
                    .ok_or_else(|| Error::Preparation("secret env file".into()))?;
                write_export(file, &target.name, value)?;
            }
            TargetKind::File { path } => {
                let path = directory.files_dir.join(path);
                let parent = path
                    .parent()
                    .ok_or_else(|| Error::Preparation("secret file path".into()))?;
                let mut current = directory.files_dir.clone();
                let relative_parent = parent
                    .strip_prefix(&directory.files_dir)
                    .map_err(|_| Error::Preparation("secret file path".into()))?;
                for component in relative_parent.components() {
                    current.push(component);
                    match fs::create_dir(&current) {
                        Ok(()) => {
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt;
                                fs::set_permissions(&current, fs::Permissions::from_mode(0o755))?;
                            }
                            cleanup.directories.push(current.clone());
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                            let meta = fs::symlink_metadata(&current)?;
                            if !meta.is_dir() || meta.file_type().is_symlink() {
                                return Err(Error::Preparation("secret file parent".into()));
                            }
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                cleanup.files.push(path.clone());
                create_mounted_file(&path)?.write_all(value)?;
            }
            TargetKind::Token => {
                let (Some(file), Some(token)) = (env_file.as_mut(), token) else {
                    return Err(Error::Preparation("job token".into()));
                };
                token.write(file, value)?;
            }
            TargetKind::RegistryAuth => continue,
        }
    }
    Ok(cleanup)
}

pub trait Report: Send + Sync {
    fn event(&self, attempt: AttemptId, fence: Fence, event: Event);
    /// The end of an attempt this worker has nothing left of.
    fn finish(&self, attempt: AttemptId, fence: Fence, event: Event, summary: Vec<u8>);
    /// The outcome of an attempt, as soon as it is decided: the job's processes are gone, its log is delivered and
    /// its artifacts are settled. The attempt goes on reserving its share of the machine until [`Report::settled`].
    fn verdict(&self, attempt: AttemptId, fence: Fence, event: Event, summary: Option<Vec<u8>>) {
        match summary {
            Some(summary) => self.finish(attempt, fence, event, summary),
            None => self.event(attempt, fence, event),
        }
    }
    /// The sandbox and the workspace are gone and the caches are sealed.
    fn settled(&self, _attempt: AttemptId, _fence: Fence, _settlement: Settlement) {}
    /// Which cache entries finished attempts are still publishing.
    fn seals(&self) -> Option<&Seals> {
        None
    }
    fn cache_note(&self, _attempt: AttemptId, _note: CacheNote) {}
    fn costly_hit(
        &self,
        _attempt: AttemptId,
        _name: &str,
        _costly: sentinel_cache::Costly,
        _stats: &sentinel_cache::Stats,
    ) {
    }
    /// The attempt's cache figures, once per attempt that declared a cache entry.
    fn cache_records(&self, _attempt: AttemptId, _records: &[CacheRecord]) {}
    /// Takes one artifact of a job this attempt needs from the controller, writing it through `sink`.
    fn fetch_handoff(
        &self,
        _attempt: AttemptId,
        _from: &str,
        _artifact: &str,
        _deadline: Instant,
        _sink: &mut dyn sentinel_link::session::HandoffSink,
    ) -> std::result::Result<(), sentinel_link::session::HandoffError> {
        Err(sentinel_link::session::HandoffError::Aborted)
    }
    fn remote(&self) -> Option<Arc<dyn sentinel_cache::remote::Remote>> {
        None
    }
    /// A job's sandbox has other memory bounds than this worker gave it.
    fn other_bounds(&self, _found: &str) {}
    /// A microVM booted although a snapshot was wanted, and `why` there was none to use. `shape` tells what its guest was
    /// made of.
    fn cold_start(&self, _attempt: AttemptId, _shape: String, _why: &str) {}
    /// The worker's measured restore and rebuild costs; without one the fixed default rule applies.
    fn cost_book(&self) -> Option<&sentinel_cache::CostBook> {
        None
    }
    /// What the attempt left could not be removed: `what` names it (`workspace`, `sandbox`). The executor
    /// retries the removal of a workspace while the process lives (`executor::Inner::reap_leftovers`).
    fn cleanup_failed(&self, _attempt: AttemptId, _what: &'static str, _error: &str) {}
    /// Has the attempt's sandbox removed. The executor returns once it is gone, or once it takes no memory any more
    /// (`spent`), so that the attempt is held until then; what is left then it finds by `stuck`.
    fn remove(
        &self,
        attempt: AttemptId,
        _stuck: Stuck,
        remove: &mut dyn FnMut() -> Result<()>,
        _spent: &dyn Fn() -> bool,
    ) {
        if let Err(error) = remove() {
            self.cleanup_failed(attempt, "sandbox", &error.to_string());
        }
    }
    /// The attempt's container has started. Without a footprint only Podman can end it and say that it is gone.
    fn runs_in(&self, _attempt: AttemptId, _footprint: Option<podman::Footprint>) {}
    /// The storage guard did not see all of the attempt's storage: part of it was unreadable, or a sample ran
    /// out of its time budget. The figures it acted on were lower bounds.
    fn storage_unmeasured(&self, _attempt: AttemptId, _unreadable: bool, _timed_out: bool) {}
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheNote {
    pub name: String,
    pub outcome: CacheOutcome,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CacheOutcome {
    Sealed {
        generation: String,
        bytes: u64,
        reused_bytes: u64,
    },
    Skipped(&'static str),
    Failed(String),
}

pub trait Output: Send + Sync {
    fn write(&self, step: u32, stream: Stream, bytes: &[u8]);
    fn complete(&self) -> bool;
    fn step_done(&self, _step: u32) {}
    fn redact(&self, text: String) -> String {
        text
    }
    fn excerpt(&self, stderr: &[u8]) -> String {
        crate::redact::excerpt(stderr)
    }
}

pub struct NoOutput;
impl Output for NoOutput {
    fn write(&self, _: u32, _: Stream, _: &[u8]) {}
    fn complete(&self) -> bool {
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Passed,
    /// Every step ended, and one failed that may.
    AllowedFailure,
    Failed(FailureClass, String),
}

impl Verdict {
    /// Whether the job came to its end, so that what it made is its result.
    fn completed(&self) -> bool {
        !matches!(self, Verdict::Failed(..))
    }
}

pub type Cancel = Arc<AtomicBool>;

fn ns(started: Instant) -> Option<u64> {
    Some(started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64)
}

pub fn run(
    root: &Path,
    job: &mut Job,
    report: &dyn Report,
    output: Arc<dyn Output>,
    sink: Arc<dyn artifacts::Sink>,
    cancel: &Cancel,
) -> (Verdict, AttemptSummary) {
    report.event(job.attempt, job.fence, Event::PreparationStarted);
    let remote = report.remote();
    let mut summary = AttemptSummary {
        network: Some(job.network.is_egress()),
        ..AttemptSummary::default()
    };
    let doing = Cell::new("making its workspace");
    let prepared = prepare(
        root,
        job,
        report,
        &*output,
        cancel,
        &mut summary,
        remote.as_deref(),
        &doing,
    )
    // What the system says alone leaves open what it was asked for.
    .map_err(|error| match &error {
        Error::Io(said) => Error::Preparation(format!("{}: {said}", doing.get())),
        _ => error,
    });
    // Judged once, before publication rewrites the carrier's stats, so the notice and the summary agree.
    let costly: Vec<Option<sentinel_cache::Costly>> = job
        .caches
        .iter()
        .map(|attached| {
            let verdict = match report.cost_book() {
                Some(book) => {
                    let verdict = attached.costly_hit_with(book);
                    book.observe(attached);
                    verdict
                }
                None => attached.costly_hit(),
            };
            if let Some(costly) = verdict {
                report.costly_hit(job.attempt, &attached.name, costly, &attached.stats);
            }
            verdict
        })
        .collect();
    let mut unready = None;
    let prepared = match prepared {
        Ok(Prepared::Executed(executed)) => {
            unready = await_services(executed.services.as_ref(), cancel, &mut summary);
            match unready.take_if(|(class, _)| *class == FailureClass::Preparation) {
                // Not the job's doing, and no step ran: it ends as any other preparation that failed, with nothing left,
                // so that it can run again.
                Some((_, why)) => {
                    executed.discard(report, job.attempt, &job.store);
                    Err(Error::Runtime(why))
                }
                None => Ok(Prepared::Executed(executed)),
            }
        }
        prepared => prepared,
    };
    let (verdict, remains) = match prepared {
        Err(e) => {
            if output.complete() {
                recovery::mark_ended(root, job.attempt);
            }
            let verdict = if cancel.load(Ordering::Acquire) {
                Verdict::Failed(FailureClass::Canceled, "canceled during preparation".into())
            } else {
                let class = match e {
                    Error::Repository(_) => FailureClass::CommandFailed,
                    _ => FailureClass::Preparation,
                };
                Verdict::Failed(class, e.to_string())
            };
            (verdict, None)
        }
        Ok(prepared) => {
            report.event(job.attempt, job.fence, Event::StepsStarted);
            let started = Instant::now();
            let mut publications = artifacts::StepPublications::default();
            let mut written = Vec::new();
            let (verdict, mut remains) = match prepared {
                // A served result runs nothing: no step, no container, no cache restore. The declared trees
                // are already in the workspace, so finalization publishes artifacts from them.
                Prepared::Served { workspace, record } => {
                    summary.reuse = Some(record);
                    let remains = Remains {
                        workspace,
                        sandbox: None,
                        services: None,
                        sources: None,
                        served: true,
                        synced: true,
                        keeps_caches: false,
                    };
                    (Verdict::Passed, remains)
                }
                Prepared::Executed(executed) => {
                    let verdict = execute(
                        job,
                        report,
                        &executed.sandbox,
                        executed.workspace.path(),
                        executed.secret_directory.as_ref(),
                        executed.outputs.as_ref(),
                        executed.summaries.as_ref(),
                        executed.services.as_ref(),
                        unready,
                        &output,
                        &sink,
                        &mut publications,
                        cancel,
                        &mut summary,
                    );
                    // A canceled attempt's microVM may be gone; a container's files are still here.
                    if executed.summaries.is_some() || !cancel.load(Ordering::Acquire) {
                        match step_summaries::collect(
                            &executed.sandbox,
                            executed.summaries.as_ref(),
                            &summary.steps,
                            &*output,
                        ) {
                            Ok(texts) => written = texts,
                            Err(e) => add_note(
                                &mut summary.detail,
                                &format!("reading the summaries of the steps: {e}"),
                            ),
                        }
                    }
                    let PreparedExecution {
                        workspace,
                        sandbox,
                        services,
                        secret_directory,
                        outputs: _,
                        summaries: _,
                        checkout,
                    } = *executed;
                    drop(secret_directory);
                    let remains = Remains {
                        workspace,
                        sandbox: Some(sandbox),
                        services,
                        sources: checkout,
                        served: false,
                        synced: true,
                        keeps_caches: false,
                    };
                    (verdict, remains)
                }
            };
            summary.steps_ns = ns(started);
            report.event(job.attempt, job.fence, Event::FinalizationStarted);
            let started = Instant::now();
            let declared = job
                .spec
                .pipeline
                .jobs
                .get(job.job_index)
                .map(|j| j.spec.artifacts.as_slice())
                .unwrap_or(&[]);
            let workspace = remains.workspace.path();
            // A step-triggered publication reads the workspace, so it is joined before either the sync-out or
            // the sandbox teardown can move what it is reading.
            let mut running = false;
            let mut lost_caches = false;
            let mut unsound = false;
            let step_failure = publications.settle(
                declared,
                &job.spec.pipeline.jobs[job.job_index].spec.steps,
                verdict.completed(),
            );
            if let Some(sandbox) = &remains.sandbox {
                let paths: Vec<String> = declared
                    .iter()
                    .filter(|decl| artifacts::due(decl, verdict.completed()))
                    .flat_map(|a| a.paths.iter().cloned())
                    .collect();
                match sandbox.sync_out(workspace, &paths) {
                    Ok(ended) if sandbox.keeps(&stored_caches(job, &verdict)) => {
                        remains.keeps_caches = ended;
                        lost_caches = !ended;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        remains.synced = false;
                        add_note(
                            &mut summary.detail,
                            &format!("copying results out of the microVM: {e}"),
                        );
                    }
                }
                // After the copy, which reads the caches too.
                unsound = !sandbox.caches_are_sound();
                if unsound {
                    withdraw(job, &job.cache_root(root));
                }
                // From here nothing of the job runs: what is published is what its last step left, and a verdict
                // never overtakes a process that could still act for the job. A VM that has caches to hand over is
                // already without one, and goes on for the copy alone, which the verdict does not wait for.
                if !remains.keeps_caches
                    && let Err(error) = sandbox.halt()
                {
                    report.cleanup_failed(job.attempt, "sandbox", &error.to_string());
                    remains.synced = false;
                    running = true;
                }
            }
            // Both run: a step-triggered publication that failed says nothing about the declarations the verdict
            // decides, and they publish here whether or not it did.
            let passed = verdict.completed();
            let captured = if remains.synced {
                capture_artifacts(job.attempt, workspace, declared, passed, &*sink)
            } else {
                settle_artifacts(declared, passed, |decl| {
                    artifacts::withhold(decl, &*sink, job.attempt)
                })
            };
            if lost_caches {
                remains.synced = false;
                add_note(
                    &mut summary.detail,
                    "its caches are not stored: a process of the job did not end",
                );
            }
            if !written.is_empty()
                && !matches!(
                    step_summaries::publish(workspace, &written, &*sink, job.attempt),
                    Ok(artifacts::Outcome::Published)
                )
            {
                add_note(
                    &mut summary.detail,
                    "the summaries of the steps could not be stored",
                );
            }
            let published = output.complete();
            if published {
                recovery::mark_ended(root, job.attempt);
            }
            summary.finalize_ns = ns(started);
            let verdict = match (verdict, published, step_failure.or(captured)) {
                (verdict @ Verdict::Failed(..), _, _) => verdict,
                (_, false, _) => Verdict::Failed(
                    FailureClass::Publication,
                    "log frames were not acknowledged in time".into(),
                ),
                (_, _, Some((class, why))) => Verdict::Failed(class, why),
                (_, _, None) if unsound => Verdict::Failed(
                    FailureClass::Runtime,
                    "a cache changed on the worker while the job read it".into(),
                ),
                (_, _, None) if running => Verdict::Failed(
                    FailureClass::Runtime,
                    "the job's processes could not be stopped".into(),
                ),
                (verdict, _, _) => verdict,
            };
            (verdict, Some(remains))
        }
    };
    // Job-printed values and the machine's own directories can reach these strings: neither leaves the attempt.
    let clean = |text| crate::pull_error::without_own_directories(output.redact(text), root);
    let verdict = match verdict {
        Verdict::Failed(class, why) => Verdict::Failed(class, clean(why)),
        passed => passed,
    };
    if !summary.detail.is_empty() {
        summary.detail = clean(std::mem::take(&mut summary.detail));
    }
    if let Some(finalizer) = &mut summary.finalizer
        && !finalizer.annotation.is_empty()
    {
        finalizer.annotation = clean(std::mem::take(&mut finalizer.annotation));
    }
    let event = match &verdict {
        Verdict::Passed => Event::Passed,
        Verdict::AllowedFailure => Event::AllowedFailure,
        Verdict::Failed(class, why) => {
            summary.detail = failure_detail(why, &summary.detail);
            Event::Failed(*class)
        }
    };
    summary.caches = cache_figures(job, &costly);
    if let Some(book) = report.cost_book()
        && matches!(verdict, Verdict::Passed)
    {
        book.observe_run(&job.caches, summary.steps_ns.unwrap_or(0));
    }
    let encoded = summary.encode();
    let Some(remains) = remains else {
        if !summary.caches.is_empty() {
            report.cache_records(job.attempt, &summary.caches);
        }
        match encoded {
            Ok(bytes) => report.finish(job.attempt, job.fence, event, bytes),
            Err(_) => report.event(job.attempt, job.fence, event),
        }
        return (verdict, summary);
    };
    // Announced before the verdict, which lets the jobs that need this one start.
    let sealing = report.seals().map(|seals| {
        let entries = job
            .caches
            .iter()
            .filter(|attached| remains.synced && cache_worthy(&verdict, attached.scope.class))
            .map(|attached| attached.entry_dir(&job.cache_root(root)))
            .collect();
        let steps = Duration::from_nanos(summary.steps_ns.unwrap_or(0));
        let (run, name) = (job.context.run, &job.context.job_name);
        seals.announce(job.attempt, run, name, entries, steps)
    });
    report.verdict(job.attempt, job.fence, event, encoded.ok());
    let started = Instant::now();
    let (sealed, phases) = settle(root, job, &verdict, report, remains, cancel);
    drop(sealing);
    summary.settle_ns = ns(started);
    summary.settle_phases = phases;
    summary.caches = cache_figures(job, &costly);
    if !summary.caches.is_empty() {
        report.cache_records(job.attempt, &summary.caches);
    }
    report.settled(
        job.attempt,
        job.fence,
        Settlement {
            caches: summary.caches.clone(),
            settle_ns: summary.settle_ns,
            phases,
        },
    );
    offer_caches(root, job, &sealed, remote.as_deref(), cancel);
    (verdict, summary)
}

fn cache_figures(job: &Job, costly: &[Option<sentinel_cache::Costly>]) -> Vec<CacheRecord> {
    job.caches
        .iter()
        .zip(costly)
        .take(MAX_CACHE_RECORDS)
        .map(|(attached, costly)| cache_record(attached, costly.is_some()))
        .collect()
}

/// Adds to what the summary says beside the verdict; an earlier note stays.
fn add_note(detail: &mut String, note: &str) {
    if !detail.is_empty() {
        detail.push_str("; ");
    }
    detail.push_str(note);
}

fn failure_detail(why: &str, notes: &str) -> String {
    if notes.is_empty() {
        why.chars().take(500).collect()
    } else {
        format!("{why} ({notes})").chars().take(500).collect()
    }
}

/// Attempts whose checkout thread started, so a test can assert that one never did.
#[cfg(test)]
static CHECKOUTS_STARTED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[allow(clippy::too_many_arguments)]
fn prepare(
    root: &Path,
    job: &mut Job,
    report: &dyn Report,
    output: &dyn Output,
    cancel: &Cancel,
    summary: &mut AttemptSummary,
    remote: Option<&dyn sentinel_cache::remote::Remote>,
    doing: &Cell<&'static str>,
) -> Result<Prepared> {
    let _preparing = podman::preparing();
    let compiled = job
        .spec
        .pipeline
        .jobs
        .get(job.job_index)
        .ok_or_else(|| Error::Preparation("job index outside the spec".into()))?;
    let image = sentinel_pipeline::run::ImageRef::parse(&compiled.spec.image)
        .map_err(|_| Error::Preparation("image reference".into()))?;
    let image = format!("{}@{}", image.repository(), job.digest);
    let declared = compiled.spec.cache.clone();
    // The job's additional checkouts: what the pipeline declares, matched to the accesses the controller
    // delivered by the index it sent.
    let declared_checkouts = compiled.spec.checkouts.clone();
    let history = compiled.spec.history;
    let (with_submodules, lfs) = (compiled.spec.submodules.is_some(), compiled.spec.lfs);
    let resources = compiled.spec.resources;
    let timeout_secs = compiled.spec.timeout_secs;
    let isolation = job.runtime.for_job(&compiled.spec.runs_on)?;
    let windows = match compiled.spec.runs_on.os {
        Some(sentinel_pipeline::schema::Os::Windows) => job.runtime.windows.clone(),
        _ => None,
    };
    let image = match &windows {
        // Its caches belong to this very image, as those of a container do to its digest.
        Some(windows) => {
            let found = windows.check(root, sentinel_core::UnixMillis::now());
            found.map_err(Error::Preparation)?.id
        }
        None => image,
    };
    let docker = compiled.spec.docker;
    let engine = docker.then_some(microvm::ENGINE_IMAGE);
    let _named = job.images.name(
        &[Some(image.as_str()), engine]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>(),
    );
    let tenant = *job.context.tenant.as_bytes();
    let workspace = Workspace::create(job.home(root), job.attempt)?;
    if let Err(error) = keep_to_tenant(workspace.path(), &tenant) {
        discard_workspace(report, job.attempt, workspace);
        return Err(error);
    }
    let secret_directory = if job.secret_bundle.is_empty() {
        None
    } else {
        match SecretDirectory::create(root, job.attempt, &tenant) {
            Ok(directory) => Some(directory),
            Err(error) => {
                discard_workspace(report, job.attempt, workspace);
                return Err(error);
            }
        }
    };
    let exchanges_outputs = declares_outputs(compiled, !job.context.outputs.is_empty());
    let has_token = !compiled.spec.permissions.is_empty();
    let mut served: Option<sentinel_protocol::summary::ReuseRecord> = None;
    let mut checkout: Option<Checkout> = None;
    let mut services: Option<(Services, podman::Mount)> = None;
    let outcome: Result<Option<Started>> = (|| {
        // Everything that can fail on a plain error happens before the checkout thread exists: a return after
        // the spawn would destroy the workspace under a git process still writing into it.
        let registry_auth = job.secret_bundle.targets.iter().find(|target| {
            matches!(
                target.target,
                sentinel_protocol::secrets::TargetKind::RegistryAuth
            )
        });
        let has_registry_auth = registry_auth.is_some();
        let (authfile, credential) = match registry_auth {
            Some(target) => {
                let value = job
                    .secret_bundle
                    .values
                    .get(target.value as usize)
                    .ok_or_else(|| Error::Preparation("registry auth target".into()))?
                    .expose();
                let directory = secret_directory
                    .as_ref()
                    .ok_or_else(|| Error::Preparation("registry auth directory".into()))?;
                (
                    directory.write_registry_auth(value)?,
                    *blake3::hash(value).as_bytes(),
                )
            }
            None => (job.images.anonymous_authfile().to_path_buf(), [0; 32]),
        };
        let limits = Limits {
            cpu_millis: resources.cpu_millis,
            memory_bytes: resources.memory_bytes,
            pids: DEFAULT_PIDS_LIMIT,
            disk_bytes: resources.disk_bytes,
            lifetime_secs: timeout_secs.max(1),
        };
        let wanted = wanted_services(job)?;
        doing.set("starting its services");
        if !wanted.is_empty() {
            let hosts = crate::services::hosts_mount(workspace.path(), &wanted)?;
            let setting = crate::services::Setting {
                worker: job.worker,
                attempt: job.attempt,
                tenant: *job.context.tenant.as_bytes(),
                store: job.store.clone(),
                network: job.network.clone(),
                limits,
                images: job.images.clone(),
                authfile: authfile.clone(),
                credential,
                hosts: hosts.clone(),
                system: podman::system_mounts(root, &job.network)?,
                logs: crate::step_files::service_logs(root, job.attempt, &tenant)?,
            };
            services = Some((Services::start(setting, wanted)?, hosts));
        }
        doing.set("checking out its source");
        let checkout_began = SystemTime::now();
        let spawned = std::thread::Builder::new()
            .name(format!("sentinel-checkout-{}", job.attempt))
            .spawn({
                let path = workspace.path().to_path_buf();
                let source = job.spec.source.clone();
                let access = job.context.source.clone();
                let valid_until = job.context.source_valid_until;
                let mirrors = job
                    .mirrors
                    .as_ref()
                    .map(|mirrors| mirrors.named_by(&job.context.storage));
                let home = job.home.clone();
                let repo = job.context.repo;
                let lease = job.attempt.to_string();
                let declared = declared_checkouts;
                let extras = job.context.checkouts.clone();
                let cancel = Arc::clone(cancel);
                let for_windows = windows.is_some();
                move || -> Result<(checkout::Outcome, Option<u64>)> {
                    #[cfg(test)]
                    CHECKOUTS_STARTED
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push(lease.clone());
                    // The checkout may outlive an attempt that gives up on it.
                    let _home = home;
                    let canceled = Arc::clone(&cancel);
                    let all = || {
                        let started = Instant::now();
                        // One deadline covers the run's own checkout and every additional one, so a job can
                        // never fetch past the checkout budget by declaring more repositories.
                        let deadline = started + CHECKOUT_TIMEOUT;
                        let outcome = checkout::checkout_mirrored(
                            &path,
                            mirrors.as_ref(),
                            &repo,
                            &source,
                            access.as_ref(),
                            valid_until,
                            history,
                            &lease,
                            deadline.saturating_duration_since(Instant::now()),
                        )?;
                        if has_token {
                            crate::job_token::name_origin(&path, &source.repo)?;
                        }
                        if lfs {
                            let store = mirrors.as_ref().and_then(|mirrors| mirrors.lfs(&repo));
                            checkout::lfs(
                                &path,
                                &source.repo,
                                access.as_ref(),
                                store.as_deref(),
                                &canceled,
                                deadline,
                            )?;
                        }
                        // The accesses of private submodules follow those of the declared checkouts.
                        let (extras, private) = extras.split_at(declared.len().min(extras.len()));
                        for extra in extras {
                            let index = extra.index as usize;
                            // The controller numbers its frames from 1: 0 is the run's own checkout.
                            let declaration = index
                                .checked_sub(1)
                                .and_then(|position| declared.get(position))
                                .ok_or_else(|| {
                                    Error::Preparation("checkout index outside the spec".into())
                                })?;
                            let destination =
                                crate::workspace::checkout_dir(&path, &declaration.path)?;
                            let extra_source = sentinel_pipeline::PinnedSource::new(
                                &extra.access.binding.remote,
                                extra.revision.as_deref().unwrap_or_default(),
                                Some(&declaration.ref_name),
                            )
                            .map_err(|_| Error::Preparation("checkout revision".into()))?;
                            checkout::checkout_extra(
                                &destination,
                                mirrors.as_ref(),
                                &extra.repo,
                                &extra_source,
                                &extra.access,
                                Some(extra.valid_until),
                                declaration.history,
                                extra.recorded,
                                &format!("{lease}-{index}"),
                                deadline.saturating_duration_since(Instant::now()),
                            )?;
                        }
                        if with_submodules {
                            checkout::submodules(
                                &path,
                                &source.repo,
                                private,
                                mirrors.as_ref(),
                                &lease,
                                &canceled,
                                deadline,
                            )?;
                        }
                        Ok((outcome, ns(started)))
                    };
                    sentinel_git::windows_scope(for_windows, || {
                        sentinel_git::cancel_scope(cancel, all)
                    })
                }
            })
            .map_err(|_| Error::Preparation("checkout thread could not start".into()))?;
        let mut co = Some(spawned);
        if let Some(hold) = &job.prepare_hold {
            let since = Instant::now();
            while hold(since.elapsed()) && !cancel.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        if cancel.load(Ordering::Acquire) {
            let _ = join_checkout(&mut co, summary);
            return Err(Error::Preparation("canceled".into()));
        }
        if co.as_ref().is_some_and(|co| co.is_finished()) {
            join_checkout(&mut co, summary)?;
        }
        let waits = || {
            output.write(0, Stream::Stderr, b"Waiting: this worker is preparing an image, and starts no container until it is done.\n");
        };
        if windows.is_none() {
            // Looking for the image has to wait as well, and a pull may take as long as it likes.
            drop(podman::turn(&job.store, cancel, &waits)?);
        }
        let started = Instant::now();
        // Held until the guest runs, so that it cannot go in between.
        let guest = matches!(isolation, Isolation::Microvm)
            .then(|| (job.images).ready_guest(root, &image, credential, &job.store))
            .flatten();
        let pulled = match &guest {
            _ if windows.is_some() => Ok(true),
            Some(_) => Ok(true),
            None => job.images.pull_for_tenant(
                &image,
                *job.context.tenant.as_bytes(),
                credential,
                &authfile,
                &job.store,
                podman::IMAGE_PULL_TIMEOUT,
                cancel,
            ),
        };
        let services_pulled = match &services {
            Some((services, _)) if has_registry_auth => services.pulled(cancel),
            _ => Ok(()),
        };
        if has_registry_auth {
            wipe_file(&authfile);
            let _ = fs::remove_file(&authfile);
        }
        if windows.is_none()
            && let Ok(present) = &pulled
        {
            summary.image_pull_ns = ns(started);
            summary.image_present = Some(*present);
        }
        let checked_out = join_checkout(&mut co, summary);
        if cancel.load(Ordering::Acquire) {
            return Err(Error::Preparation("canceled".into()));
        }
        checked_out?;
        doing.set("fetching its image");
        pulled?;
        services_pulled?;
        doing.set("fetching the artifacts it takes");
        take_handoffs(job, report, workspace.path(), cancel)?;
        if services.is_some() && !matches!(isolation, Isolation::Container) {
            return Err(Error::Preparation(
                "services run beside a job in a container only".into(),
            ));
        }
        let platform = platform_of(&job.spec, job.job_index);
        doing.set("restoring its caches");
        // The result decision comes before a cache is restored or a container exists: a served result runs
        // nothing at all, and the job's own caches have nothing to feed it.
        match crate::reuse::prepare(root, job, workspace.path(), &image, isolation, platform)? {
            crate::reuse::Decision::Served(hit) => {
                served = Some(hit.record);
                return Ok(None);
            }
            crate::reuse::Decision::Execute { seal, note } => {
                job.reuse_seal = seal;
                if crate::reuse::declared(job).is_some()
                    && !matches!(note, crate::reuse::Note::Miss)
                {
                    summary.detail = format!("task-result reuse: {}", note.as_str());
                }
            }
        }
        let store = job.store.clone();
        let mut mounts = restore_caches(
            root,
            job,
            &declared,
            workspace.path(),
            &image,
            remote,
            report.seals(),
            job.runtime.overlays,
            cancel,
        );
        checkout = date_sources(&job.caches, workspace.path());
        renew_sources(
            &job.caches,
            workspace.path(),
            checkout.as_mut(),
            checkout_began,
        )?;
        let (mut files, mut env) = (false, false);
        for target in &job.secret_bundle.targets {
            match target.target {
                sentinel_protocol::secrets::TargetKind::File { .. } => files = true,
                sentinel_protocol::secrets::TargetKind::Environment
                | sentinel_protocol::secrets::TargetKind::Token => env = true,
                sentinel_protocol::secrets::TargetKind::RegistryAuth => {}
            }
        }
        // A Windows machine gets them as variables, step by step.
        if (files || env) && windows.is_none() {
            let directory = secret_directory
                .as_ref()
                .ok_or_else(|| Error::Preparation("secret directory".into()))?;
            if files {
                mounts.push(podman::Mount {
                    host: directory.files_dir.clone(),
                    container: SECRET_FILES_MOUNT.into(),
                    read_only: true,
                    overlay: None,
                });
            }
            if env {
                mounts.push(podman::Mount {
                    host: directory.env_dir.clone(),
                    container: SECRET_ENV_MOUNT.into(),
                    read_only: true,
                    overlay: None,
                });
            }
        }
        doing.set("making the files of its steps");
        let outputs = match isolation {
            _ if !exchanges_outputs => None,
            Isolation::Container => {
                let directory = OutputDirectory::create(workspace.path())?;
                mounts.extend(directory.mounts());
                Some(OutputExchange::Host(directory))
            }
            Isolation::Microvm => Some(OutputExchange::Guest),
        };
        let mut summaries = None;
        if matches!(isolation, Isolation::Container) {
            let (directory, mount) = SummaryDirectory::create(workspace.path())?;
            mounts.push(mount);
            summaries = Some(directory);
            // The job's `/tmp` lives on the workspace disk, under the same disk budget, not in memory.
            mounts.push(podman::Mount {
                host: workspace.create_tmp()?,
                container: podman::TMP_MOUNT.into(),
                read_only: false,
                overlay: None,
            });
            mounts.push(match &services {
                Some((_, hosts)) => hosts.clone(),
                None => podman::hosts_mount(root)?,
            });
        }
        let started = Instant::now();
        let pod = match &services {
            Some((services, _)) => Some(services.pod(cancel)?),
            None => None,
        };
        doing.set("starting its sandbox");
        // A guest does not start in the store, and building its image first can take minutes.
        let turn = podman::turn(&store, cancel, &waits)?;
        let _turn = matches!(isolation, Isolation::Container).then_some(turn);
        let sandbox = match isolation {
            Isolation::Container => {
                let container = Container::start_canceled(
                    root,
                    job.worker,
                    job.attempt,
                    &image,
                    limits,
                    workspace.path(),
                    &mounts,
                    &store,
                    job.network.clone(),
                    pod,
                    job.context.tenant.as_bytes(),
                    cancel,
                )?;
                if let Some(bounds) = &container.other_bounds {
                    report.other_bounds(bounds);
                }
                Sandbox::Container(Box::new(container))
            }
            Isolation::Microvm if let Some(windows) = &windows => {
                let vm = microvm::windows::start(
                    root,
                    windows,
                    job.attempt,
                    limits,
                    workspace.path(),
                    &mounts,
                    job.network.clone(),
                    cancel,
                )?;
                summary.guest_image = Some(vm.guest_image().clone());
                // For the operator alone: it tells what others take of this machine.
                if let Some(why) = &vm.start_report().fallback {
                    let shape = format!("{image} {} {}", limits.cpu_millis, limits.memory_bytes);
                    report.cold_start(job.attempt, shape, why);
                }
                if let Some(checkout) = &mut checkout {
                    checkout.recheck(workspace.path());
                    vm.note_sources()?;
                }
                Sandbox::Vm(Box::new(vm))
            }
            Isolation::Microvm => {
                let setup = job.runtime.microvm.as_deref().ok_or_else(|| {
                    Error::Preparation("this worker has no microVM executor".into())
                })?;
                if engine.is_some() {
                    job.images.pull_engine(root, cancel)?;
                }
                let vm = microvm::Vm::start_canceled(
                    root,
                    setup,
                    job.worker,
                    job.attempt,
                    &image,
                    engine,
                    limits,
                    workspace.path(),
                    &mounts,
                    &store,
                    job.network.clone(),
                    cancel,
                )?;
                if let Some(bounds) = &vm.start_report().other_bounds {
                    report.other_bounds(bounds);
                }
                // For the operator alone: it tells what others take of this machine.
                if let Some(why) = &vm.start_report().fallback {
                    let shape = format!(
                        "{image} {} {} {} {} {}",
                        limits.cpu_millis,
                        limits.memory_bytes,
                        limits.disk_bytes,
                        job.network.is_egress(),
                        engine.is_some()
                    );
                    report.cold_start(job.attempt, shape, why);
                }
                if let Some(why) = &vm.start_report().caches_copied {
                    add_note(
                        &mut summary.detail,
                        &format!(
                            "its caches were copied into the microVM, which takes longer: {why}"
                        ),
                    );
                }
                // The digest the guest ran is the one it was built and checked against.
                summary.guest_image = Some(vm.guest_image().clone());
                if let Some(checkout) = &mut checkout {
                    checkout.recheck(workspace.path());
                    vm.note_sources()?;
                }
                Sandbox::Vm(Box::new(vm))
            }
        };
        if matches!(sandbox, Sandbox::Container(_)) {
            report.runs_in(job.attempt, sandbox.footprint().cloned());
        }
        summary.container_start_ns = ns(started);
        Ok(Some(Started {
            sandbox,
            outputs,
            summaries,
        }))
    })();
    match outcome {
        Ok(Some(started)) => Ok(Prepared::Executed(Box::new(PreparedExecution {
            workspace,
            sandbox: started.sandbox,
            services: services.map(|(services, _)| services),
            secret_directory,
            outputs: started.outputs,
            summaries: started.summaries,
            checkout,
        }))),
        Ok(None) => match served {
            Some(record) => Ok(Prepared::Served { workspace, record }),
            None => {
                discard_workspace(report, job.attempt, workspace);
                Err(Error::Preparation("result decision".into()))
            }
        },
        Err(e) => {
            if let Some((services, _)) = services {
                remove_services(report, job.attempt, &job.store, services, None);
            } else if matches!(e, Error::Unremoved(_)) || microvm::exists(root, job.attempt) {
                report.remove(
                    job.attempt,
                    Stuck::new(job.store.clone(), false),
                    &mut || crate::sandbox::remove(root, job.attempt, &job.store, false),
                    &|| crate::sandbox::spent(root, job.attempt, None),
                );
            }
            discard_workspace(report, job.attempt, workspace);
            Err(e)
        }
    }
}

/// The services the job declares, each with the image its spec pins.
fn wanted_services(job: &Job) -> Result<Vec<crate::services::Wanted>> {
    let declared = &job.spec.pipeline.jobs[job.job_index].spec.services;
    let images = job.spec.services.get(job.job_index);
    let job_timeout = job.spec.pipeline.jobs[job.job_index].spec.timeout_secs;
    let images = images.map_or_default(Vec::as_slice);
    declared
        .iter()
        .enumerate()
        .map(|(index, service)| {
            let pinned = images
                .get(index)
                .and_then(|image| Some((image.repository(), image.digest.as_ref()?)));
            let (repository, digest) = pinned.ok_or_else(|| {
                Error::Preparation(format!("service {}: image reference", service.name))
            })?;
            Ok(crate::services::Wanted {
                name: service.name.clone(),
                image: format!("{repository}@{digest}"),
                env: service.env.clone(),
                command: service.command.clone(),
                ready: service.ready.clone(),
                timeout: Duration::from_secs(service.timeout_secs.min(job_timeout)),
            })
        })
        .collect()
}

/// Waits for the services once everything else is prepared, and answers why the steps cannot run.
fn await_services(
    services: Option<&Services>,
    cancel: &Cancel,
    summary: &mut AttemptSummary,
) -> Option<(FailureClass, String)> {
    let services = services?;
    let started = Instant::now();
    match services.ready(cancel) {
        Ok(()) => {
            summary.services_ns = ns(started);
            None
        }
        Err(_) if cancel.load(Ordering::Acquire) => Some((
            FailureClass::Canceled,
            "canceled before the services were ready".into(),
        )),
        Err(failed) => Some((failed.class, failed.why)),
    }
}

type CheckoutThread = std::thread::JoinHandle<Result<(checkout::Outcome, Option<u64>)>>;

fn join_checkout(co: &mut Option<CheckoutThread>, summary: &mut AttemptSummary) -> Result<()> {
    let Some(handle) = co.take() else {
        return Ok(());
    };
    let done = handle
        .join()
        .unwrap_or_else(|_| Err(Error::Preparation("checkout thread failed".into())));
    let (outcome, taken) = done?;
    summary.checkout_ns = taken;
    summary.checkout_fetch_ns = Some(outcome.checkout.fetch_ns);
    summary.checkout_materialize_ns = Some(outcome.checkout.materialize_ns);
    summary.checkout_route = Some(outcome.route);
    if let Some(why) = outcome.fallback_reason {
        summary.detail = format!("checkout fell back: {why}");
    }
    Ok(())
}

/// The machine a job's caches are for.
fn platform_of(spec: &RunSpec, job: usize) -> sentinel_cache::Platform {
    let os = spec
        .pipeline
        .jobs
        .get(job)
        .and_then(|job| job.spec.runs_on.os);
    sentinel_cache::Platform {
        os: match os {
            Some(sentinel_pipeline::schema::Os::Windows) => sentinel_cache::Os::Windows,
            _ => sentinel_cache::Os::Linux,
        },
        arch: if cfg!(target_arch = "aarch64") {
            Arch::Aarch64
        } else {
            Arch::X86_64
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn restore_caches(
    root: &Path,
    job: &mut Job,
    declared: &[sentinel_pipeline::schema::Cache],
    workspace: &Path,
    image: &str,
    remote: Option<&dyn sentinel_cache::remote::Remote>,
    seals: Option<&Seals>,
    overlays: bool,
    cancel: &Cancel,
) -> Vec<podman::Mount> {
    if declared.is_empty() {
        return Vec::new();
    }
    let job_timeout = job
        .spec
        .pipeline
        .jobs
        .get(job.job_index)
        .map(|j| Duration::from_secs(j.spec.timeout_secs.max(1)))
        .unwrap_or(Duration::ZERO);
    let remote = remote.map(|source| sentinel_cache::remote::Policy {
        source,
        attempt: *job.attempt.as_bytes(),
        deadline: sentinel_cache::remote::Policy::deadline_for(job_timeout, job.context.usual),
        cancel,
        budget_bytes: job.cache_budget_bytes,
    });
    let context = WorkerContext::new(&job.context, &job.spec, workspace);
    let cache_root = job.cache_root(root);
    // A guest mounts what it is shown itself. A Docker engine could not keep its data there.
    let views = job.spec.pipeline.jobs.get(job.job_index).is_some_and(|j| {
        !j.spec.docker && matches!(job.runtime.for_job(&j.spec.runs_on), Ok(Isolation::Microvm))
    });
    let overlay = (overlays || views).then(|| crate::workspace::overlays_beside(workspace));
    let env = sentinel_cache::restore::Context {
        cache_root: &cache_root,
        workspace,
        workspace_mount: podman::WORKSPACE_MOUNT,
        backend: sentinel_cache::clone::detect(&cache_root),
        compiled: &[],
        overlay: overlay.as_deref(),
        views,
    };
    let tenant = job.context.tenant;
    let platform = platform_of(&job.spec, job.job_index);
    let toolchain = sentinel_cache::Scope::toolchain_digest(image.as_bytes());
    let owner = job.attempt.to_string();
    let began = Instant::now();
    let restore = |env: &sentinel_cache::restore::Context<'_>,
                   decl: &sentinel_pipeline::schema::Cache| {
        if cancel.load(Ordering::Acquire) {
            return None;
        }
        let scope = sentinel_cache::Scope::new(
            tenant,
            job.context.repo,
            decl.class,
            job.context.trust,
            platform,
            toolchain,
            &decl.name,
        )
        .ok()?
        .named_by(&job.context.storage);
        if crate::selinux::on() {
            let dir = scope.dir(&cache_root);
            crate::private_dir_all(&dir).ok()?;
            crate::selinux::keep_to_tenant(&dir, tenant.as_bytes()).ok()?;
        }
        let key = decl
            .key
            .render(&context, sentinel_cache::attach::MAX_KEY_BYTES)
            .ok();
        let entry = key.as_ref().map(|key| {
            let key = sentinel_cache::attach::entry_key(decl.class, key);
            scope.entry_dir(&cache_root, key)
        });
        if let (Some(seals), Some(entry)) = (seals, &entry) {
            let needs = job.context.needs.iter().map(|(name, _)| name.as_str());
            seals.wait(job.context.run, needs, entry, began, cancel);
            if !entry.join(sentinel_cache::scope::CURRENT_NAME).exists() {
                seals.wait_for_first(entry, began, cancel);
            }
        }
        Some(sentinel_cache::restore::restore_remote(
            env, decl, key, scope, &owner, remote,
        ))
    };
    // Compiler output first: it decides which times the dependencies beside it get.
    let of = |compiler: bool| {
        declared
            .iter()
            .filter(move |decl| (decl.class == Class::Compiler) == compiler)
    };
    let mut compiled = of(true)
        .filter_map(|decl| restore(&env, decl))
        .collect::<Vec<_>>();
    let mut others = {
        let env = sentinel_cache::restore::Context {
            compiled: &compiled,
            ..env
        };
        of(false)
            .filter_map(|decl| restore(&env, decl))
            .collect::<Vec<_>>()
    };
    let caches = if others.is_empty() {
        compiled
    } else {
        others.append(&mut compiled);
        others.sort_by_key(|attached| declared.iter().position(|d| d.name == attached.name));
        others
    };
    job.caches = caches;
    job.caches
        .iter()
        .flat_map(|a| a.targets.iter())
        .filter(|t| t.mount || t.overlay.is_some())
        .map(|t| podman::Mount {
            host: t.dir.clone(),
            container: t.container.clone(),
            read_only: false,
            overlay: t.overlay.clone(),
        })
        .collect()
}

/// Gives the sources that the restored compiler output was built from the times they had then, so that only what
/// changed is built again. Restored dependencies that were not beside that output leave every source new: such a
/// tree may hold outputs of its own, built from who knows which sources.
fn date_sources(caches: &[sentinel_cache::attach::Attached], workspace: &Path) -> Option<Checkout> {
    if !caches.iter().any(|c| c.scope.class == Class::Compiler) {
        return None;
    }
    let mut checkout = Checkout::read(workspace)?;
    let hits = |compiler: bool| {
        caches.iter().filter_map(move |c| match &c.outcome {
            sentinel_cache::Outcome::Hit(hit) if (c.scope.class == Class::Compiler) == compiler => {
                Some((c, &hit.manifest))
            }
            _ => None,
        })
    };
    let built: Option<Vec<_>> = hits(true)
        .map(|(compiled, _)| {
            hits(false)
                .all(|(_, manifest)| compiled.basis.with(&manifest.files_digest).is_some())
                .then_some(compiled.basis.sources.as_ref())
                .flatten()
        })
        .collect();
    checkout.date(workspace, &built.unwrap_or_default());
    Some(checkout)
}

/// Whatever class a cache has, it may hold outputs that a tool compares with the sources.
fn renew_sources(
    caches: &[sentinel_cache::attach::Attached],
    workspace: &Path,
    checkout: Option<&mut Checkout>,
    began: SystemTime,
) -> Result<()> {
    let Some(newest) = caches.iter().filter_map(|c| c.newest).max() else {
        return Ok(());
    };
    let dirs = caches.iter().flat_map(|c| &c.targets);
    let dirs = dirs.map(|target| target.dir.clone()).collect();
    crate::sources::renew_all(workspace, checkout, began, newest, &dirs)
        .map_err(|e| Error::Preparation(format!("file times: {e}")))
}

#[allow(clippy::too_many_arguments)]
fn execute(
    job: &Job,
    report: &dyn Report,
    container: &Sandbox,
    workspace: &Path,
    secret_directory: Option<&SecretDirectory>,
    exchange: Option<&OutputExchange>,
    summaries: Option<&SummaryDirectory>,
    services: Option<&Services>,
    unready: Option<(FailureClass, String)>,
    output: &Arc<dyn Output>,
    sink: &Arc<dyn artifacts::Sink>,
    publications: &mut artifacts::StepPublications,
    cancel: &Cancel,
    summary: &mut AttemptSummary,
) -> Verdict {
    // What every later step is given, by environment variable: the outputs of the jobs this one needs, then those
    // of its own steps as they pass.
    let mut exported: Vec<(String, Option<String>)> = job
        .context
        .outputs
        .iter()
        .map(|(from, name, value)| {
            (
                crate::outputs::env_name(Some(from), name),
                Some(value.clone()),
            )
        })
        .collect();
    // What this job's own steps wrote, by the name they declared.
    let mut own: Vec<(String, String)> = Vec::new();
    let windows = container.is_windows();
    let at = |path: &str| {
        if windows {
            windows::place(path)
        } else {
            path.to_owned()
        }
    };
    let mut extra = vec![
        ("SENTINEL_RUN".to_owned(), job.context.run.to_string()),
        ("SENTINEL_JOB".to_owned(), job.context.job.to_string()),
        ("SENTINEL_ATTEMPT".to_owned(), job.attempt.to_string()),
        ("SENTINEL_SHA".to_owned(), job.spec.source.sha.clone()),
        ("SENTINEL_WORKSPACE".to_owned(), at(podman::WORKSPACE_MOUNT)),
        ("CI".to_owned(), "true".to_owned()),
    ];
    if exchange.is_some() {
        extra.push((
            crate::outputs::FILE_VAR.to_owned(),
            at(&format!(
                "{}/{}",
                crate::outputs::MOUNT,
                crate::outputs::FILE
            )),
        ));
    }
    // Every step gets its own two behind them, and the finalizer none.
    let of_the_job = extra.len();
    // What the steps put on the `PATH` of those after them.
    let mut dirs: Vec<String> = Vec::new();
    let compiled = &job.spec.pipeline.jobs[job.job_index].spec;
    let token = match JobToken::of(&job.spec.source.repo, &compiled.permissions) {
        Ok(token) => token,
        Err(error) => return Verdict::Failed(FailureClass::Preparation, error.to_string()),
    };
    // A VM works on its own copy of the workspace: before `hash_files` reads one, bring back what the steps
    // that already ran changed there. Nothing ran before the first step, and a container shares the directory.
    let ran = AtomicBool::new(false);
    let publications = RefCell::new(publications);
    let refresh = |patterns: &[&str]| {
        if !ran.load(Ordering::Acquire) || matches!(container, Sandbox::Container(_)) {
            return Ok(());
        }
        // The files are replaced, and an upload may still be reading them.
        publications.borrow_mut().wait();
        container.pull_workspace(workspace, patterns)
    };
    let failed = std::cell::Cell::new(false);
    let context = WorkerContext::new(&job.context, &job.spec, workspace)
        .with_refresh(&refresh)
        .with_steps(&failed);
    let mut oom_seen = container.oom_kills().unwrap_or(0);
    let mut course = Course::new(Duration::from_secs(compiled.timeout_secs.max(1)));
    if let Some(why) = unready {
        course.end(why);
    }
    // A container's workspace has no kernel quota: the guard measures it and stops the container once it passes
    // the declared disk. A microVM's scratch disk is the bound there.
    let outputs = Some(crate::workspace::outputs_beside(workspace));
    let own_guard;
    let guard = match services {
        // Its services were being measured already.
        Some(services) => Some(services.guard_with(container.storage(workspace, outputs))),
        None => {
            let limit = compiled.resources.disk_bytes;
            own_guard = container.guard_storage_with(workspace, limit, outputs);
            own_guard.as_ref()
        }
    };
    let over_disk = |index: usize| {
        guard.and_then(|g| {
            g.exceeded().map(|used| {
                (
                    FailureClass::CommandFailed,
                    if g.too_deep() {
                        too_deep(index)
                    } else {
                        disk_exceeded(index, used, compiled.resources.disk_bytes)
                    },
                )
            })
        })
    };
    for (index, step) in compiled.steps.iter().enumerate() {
        let mut record = StepRecord {
            index: index as u32,
            id: step.id.clone(),
            outcome: StepOutcome::NotRun,
            allowed: false,
            duration_ns: None,
        };
        // Only a condition that asks how the steps before went lets a step run after a failure.
        if course.over
            || (course.failure.is_some()
                && !step
                    .condition
                    .as_ref()
                    .is_some_and(sentinel_pipeline::expr::Expr::uses_status_function))
        {
            summary.steps.push(record);
            continue;
        }
        #[cfg(test)]
        if step.id == PANIC_STEP {
            panic!("injected panic before step {index}");
        }
        if cancel.load(Ordering::Acquire) {
            summary.steps.push(record);
            course.end((
                FailureClass::Canceled,
                format!("canceled before step {index}"),
            ));
            continue;
        }
        if let Some(over) = over_disk(index) {
            summary.steps.push(record);
            course.end(over);
            continue;
        }
        if let Some(condition) = &step.condition {
            failed.set(course.failure.is_some());
            match condition.eval(&context).map(|v| v.as_condition()) {
                Ok(Some(true)) => {}
                Ok(Some(false)) => {
                    record.outcome = StepOutcome::Skipped;
                    summary.steps.push(record);
                    continue;
                }
                Ok(None) => {
                    summary.steps.push(record);
                    course.fail((
                        FailureClass::CommandFailed,
                        format!("step {index} `if` did not evaluate to a boolean"),
                    ));
                    continue;
                }
                Err(e) => {
                    summary.steps.push(record);
                    course.fail((class_of(&e), format!("step {index} `if`: {}", describe(&e))));
                    continue;
                }
            }
        }
        let Some(mut command) = job.spec.step_command(job.job_index, index) else {
            summary.steps.push(record);
            course.fail((
                FailureClass::Preparation,
                format!("step {index} outside the spec"),
            ));
            continue;
        };
        // Rendered for every step, as a condition is: the text must be this step's own, whatever ran before it.
        let mut sourced = match render_variables(&command.values, &context) {
            Ok(values) => values,
            Err(e) => {
                summary.steps.push(record);
                course.fail((class_of(&e.error), format!("step {index} {e}")));
                continue;
            }
        };
        sourced.extend_from_slice(&exported);
        // The values the step reads and the file it writes are put in place before it starts, so a step never sees
        // what a step that has not run wrote.
        if let Some(exchange) = exchange
            && let Err(e) = exchange.prepare(container, if windows { &[] } else { &sourced })
        {
            summary.steps.push(record);
            course.fail((
                FailureClass::Preparation,
                format!("step {index} output directory: {e}"),
            ));
            continue;
        }
        let remaining = course.remaining().as_secs().max(1);
        // Then a timeout is the job's and not the step's own.
        let last = remaining < command.timeout_secs;
        command.timeout_secs = command.timeout_secs.min(remaining);
        let started = Instant::now();
        let secret_step = !command.secrets.is_empty() || !command.secret_files.is_empty();
        let mut given = Vec::new();
        let step_secrets = if !secret_step && token.is_none() {
            None
        } else if windows {
            let secrets = match secret_step {
                true => container.clear_strays().map(|_| ()),
                false => Ok(()),
            };
            let secrets = secrets.and_then(|()| {
                windows::secrets(&job.secret_bundle, index, token.as_ref(), &command)
            });
            match secrets {
                Ok(secrets) => given = secrets,
                Err(e) => {
                    summary.steps.push(record);
                    course.fail((FailureClass::Preparation, format!("step {index}: {e}")));
                    continue;
                }
            }
            None
        } else {
            let Some(directory) = secret_directory else {
                summary.steps.push(record);
                course.fail((
                    FailureClass::Preparation,
                    format!("step {index} secret directory is unavailable"),
                ));
                continue;
            };
            // Clear strays before materializing secrets: no earlier process may watch them. The token is every step's, so
            // for it alone what an earlier step left running stays.
            if secret_step && let Err(e) = container.clear_strays() {
                record.outcome = StepOutcome::Runtime;
                summary.steps.push(record);
                course.fail((FailureClass::Runtime, format!("step {index}: {e}")));
                continue;
            }
            match materialize_step_secrets(directory, &job.secret_bundle, index, token.as_ref()) {
                // A VM has file systems of its own: the step's secrets go in now and come out after it.
                Ok(paths) => match container.deliver_secrets(&[
                    (&directory.files_dir, SECRET_FILES_MOUNT),
                    (&directory.env_dir, SECRET_ENV_MOUNT),
                ]) {
                    Ok(()) => Some(paths),
                    Err(_) => {
                        let _ = container.retract_secrets();
                        summary.steps.push(record);
                        course.fail((
                            FailureClass::Preparation,
                            format!("step {index} secret delivery failed"),
                        ));
                        continue;
                    }
                },
                Err(_) => {
                    summary.steps.push(record);
                    course.fail((
                        FailureClass::Preparation,
                        format!("step {index} secret delivery failed"),
                    ));
                    continue;
                }
            }
        };
        let secret_env = step_secrets.as_ref().is_some_and(|s| s.env_file.is_some());
        let values = exchange.is_some() && !sourced.is_empty() && !windows;
        if secret_env || values {
            command.argv = wrap_with_env(
                std::mem::take(&mut command.argv),
                secret_env.then_some(index),
                values,
            );
        }
        let output_sink: crate::process::Sink = {
            let output = Arc::clone(output);
            let step_index = index as u32;
            Arc::new(move |stream, bytes: &[u8]| output.write(step_index, stream, bytes))
        };
        extra.truncate(of_the_job);
        for (variable, file) in [
            (step_summary::FILE_VAR, step_summary::file(index)),
            (added_path::FILE_VAR, added_path::file(index)),
        ] {
            let file = at(&format!("{}/{file}", step_summary::MOUNT));
            extra.push((variable.to_owned(), file));
        }
        let with_given;
        let extra = if windows {
            given.extend(sourced);
            with_given = windows::variables(&mut command, &extra, given);
            &with_given
        } else {
            &extra
        };
        let exec = container.exec_streaming(
            &command,
            extra,
            &added_path::for_step(&dirs, secret_step),
            Some(output_sink),
        );
        ran.store(true, Ordering::Release);
        let cleared = if secret_step
            && exec.as_ref().is_ok_and(|exit| !exit.timed_out)
            && !cancel.load(Ordering::Acquire)
        {
            container.clear_strays().map(|_| ())
        } else {
            Ok(())
        };
        // Taken out of the guest even when the step timed out; a canceled attempt's VM is going anyway.
        let retracted = if step_secrets.is_some() && !cancel.load(Ordering::Acquire) {
            container.retract_secrets()
        } else {
            Ok(())
        };
        drop(step_secrets);
        output.step_done(index as u32);
        let exit = match exec.and_then(|exit| cleared.and(retracted).map(|()| exit)) {
            Ok(exit) => exit,
            Err(e) => {
                record.duration_ns = ns(started);
                // A cancel takes the sandbox away under a step that does not stop when asked to.
                if cancel.load(Ordering::Acquire) {
                    record.outcome = StepOutcome::Signaled { signal: 0 };
                    summary.steps.push(record);
                    course.end((FailureClass::Canceled, format!("step {index} canceled")));
                    continue;
                }
                // The guard ended the container under the running step: that is the disk limit, not a fault.
                if let Some(over) = over_disk(index) {
                    record.outcome = StepOutcome::Failed { code: -1 };
                    summary.steps.push(record);
                    course.end(over);
                    continue;
                }
                record.outcome = StepOutcome::Runtime;
                summary.steps.push(record);
                let lost = container.lost();
                summary.machine_lost = lost.is_some();
                let why = lost.map_or_else(|| format!("step {index}: {e}"), str::to_owned);
                course.end((FailureClass::Runtime, why));
                continue;
            }
        };
        record.duration_ns = ns(started);
        // Read whatever the step's end was: a kill it survived, or that a timeout followed, is reported too, and is
        // never counted against a later step. A canceled attempt's sandbox may be gone.
        let killed = if cancel.load(Ordering::Acquire) {
            0
        } else {
            let before = oom_seen;
            oom_seen = container.oom_kills().unwrap_or(before);
            // More than any count: the container went with it.
            if oom_seen == u64::MAX {
                u64::from(before != oom_seen)
            } else {
                oom_seen.saturating_sub(before)
            }
        };
        summary.oom_kills = summary
            .oom_kills
            .saturating_add(u32::try_from(killed).unwrap_or(u32::MAX));
        let oom = killed > 0;
        let (mut outcome, mut why) = if cancel.load(Ordering::Acquire) {
            (
                StepOutcome::Signaled {
                    signal: exit.signal.unwrap_or(0),
                },
                Some((FailureClass::Canceled, format!("step {index} canceled"))),
            )
        } else if let Some(over) = over_disk(index) {
            (StepOutcome::Failed { code: -1 }, Some(over))
        } else if exit.timed_out {
            (
                StepOutcome::TimedOut,
                Some((
                    FailureClass::ExecutionTimeout,
                    format!("step {index} exceeded {} s", command.timeout_secs),
                )),
            )
        } else if exit.signal.is_some() || exit.code != Some(0) {
            if oom {
                (
                    StepOutcome::OutOfMemory,
                    Some((
                        FailureClass::OutOfMemory,
                        format!("step {index} exceeded the memory limit"),
                    )),
                )
            } else if let Some(signal) = exit.signal {
                (
                    StepOutcome::Signaled { signal },
                    Some((
                        FailureClass::CommandSignaled,
                        format!("step {index} died from signal {signal}"),
                    )),
                )
            } else {
                let code = exit.code.unwrap_or(-1);
                (
                    StepOutcome::Failed { code },
                    Some((
                        FailureClass::CommandFailed,
                        format!("step {index} exited with {code}"),
                    )),
                )
            }
        } else {
            (StepOutcome::Passed, None)
        };
        if oom && outcome != StepOutcome::OutOfMemory {
            let killed = match killed {
                1 => "a process".to_owned(),
                n => format!("{n} processes"),
            };
            match &mut why {
                Some((_, why)) => {
                    why.push_str(&format!(
                        "; before that the kernel killed {killed} of it for memory"
                    ));
                }
                None => add_note(
                    &mut summary.detail,
                    &format!(
                        "the kernel killed {killed} of step {index} for memory, and the step went on"
                    ),
                ),
            }
            // Whoever reads a green step has to see it too: what it printed may lack what that process had to say.
            output.write(
                index as u32,
                Stream::Stderr,
                format!("--- the kernel killed {killed} of this step for lack of memory\n")
                    .as_bytes(),
            );
            output.step_done(index as u32);
        }
        if outcome == StepOutcome::Passed
            && !cancel.load(Ordering::Acquire)
            && (index + 1 < compiled.steps.len() || compiled.finalize.is_some())
        {
            match added_path::take(&mut dirs, container, summaries, index) {
                Ok(Ok(())) => {}
                Ok(Err(reason)) => {
                    outcome = StepOutcome::Failed { code: -1 };
                    why = Some((
                        FailureClass::CommandFailed,
                        format!("step {index} {reason}"),
                    ));
                }
                Err(error) => {
                    outcome = StepOutcome::Runtime;
                    why = Some((FailureClass::Runtime, format!("step {index}: {error}")));
                }
            }
        }
        // What the step declared and wrote is read as soon as it ends, so the steps after it see it. A value is
        // plain text and public within the tenant, so one that repeats a delivered secret fails the step instead.
        if outcome == StepOutcome::Passed
            && !cancel.load(Ordering::Acquire)
            && let Some(exchange) = exchange
        {
            let declared = &compiled.steps[index].outputs;
            let read = exchange
                .read(container)
                .and_then(|bytes| Ok(crate::outputs::parse(&bytes, declared)?));
            match read {
                Ok(values) => {
                    for (name, value) in values {
                        if output.redact(value.clone()) != value {
                            let violation = crate::outputs::Violation::Secret(name);
                            outcome = StepOutcome::Failed { code: -1 };
                            why = Some((
                                FailureClass::CommandFailed,
                                format!("step {index} {}", violation.reason()),
                            ));
                            break;
                        }
                        exported.push((crate::outputs::env_name(None, &name), Some(value.clone())));
                        own.push((name, value));
                    }
                }
                Err(Unread::Violation(violation)) => {
                    outcome = StepOutcome::Failed { code: -1 };
                    why = Some((
                        FailureClass::CommandFailed,
                        format!("step {index} {}", violation.reason()),
                    ));
                }
                Err(Unread::Runtime(error)) => {
                    outcome = StepOutcome::Runtime;
                    why = Some((FailureClass::Runtime, format!("step {index}: {error}")));
                }
            }
        }
        record.outcome = outcome;
        // Only what the step itself did is allowed: not a cancel, a fault of the machine, or a limit of the job.
        record.allowed = step.may_fail
            && match why {
                Some((FailureClass::ExecutionTimeout, _)) => !last,
                Some((
                    FailureClass::CommandFailed
                    | FailureClass::CommandSignaled
                    | FailureClass::OutOfMemory,
                    _,
                )) => over_disk(index).is_none(),
                _ => false,
            };
        if record.allowed {
            course.allowed = true;
        } else if let Some(why) = why {
            course.fail(why);
        }
        summary.steps.push(record);
        if outcome == StepOutcome::Passed
            && !cancel.load(Ordering::Acquire)
            && let Ok(step) = u8::try_from(index)
        {
            let published = publish_step_artifacts(
                job.attempt,
                compiled,
                step,
                workspace,
                sink,
                &publications,
                &refresh,
            );
            if let Err(e) = published {
                add_note(
                    &mut summary.detail,
                    &format!("copying step {index}'s results out of the microVM: {e}"),
                );
            }
        }
    }
    if let Some(services) = services
        && !cancel.load(Ordering::Acquire)
    {
        let states = services.states();
        summary.services_ended = states
            .iter()
            .filter(|(_, state)| state.ended())
            .map(|(name, _)| (*name).to_owned())
            .collect();
        let shown = |state: &State| course.failure.is_some() || state.ended();
        if states.iter().any(|(_, state)| shown(state)) {
            // Below what the step that failed the job said last: a failure often has its reason there.
            let failed = |record: &&StepRecord| record.outcome.is_failure() && !record.allowed;
            let ran = |record: &&StepRecord| {
                !matches!(record.outcome, StepOutcome::NotRun | StepOutcome::Skipped)
            };
            let steps = &summary.steps;
            let step = steps
                .iter()
                .find(failed)
                .or_else(|| steps.iter().rfind(ran));
            let step = step.map_or(0, |record| record.index);
            services.logs(&states, shown, |bytes| {
                output.write(step, Stream::Stderr, bytes)
            });
            output.step_done(step);
        }
    }
    if let Some(g) = guard
        && (g.unreadable() || g.timed_out())
    {
        report.storage_unmeasured(job.attempt, g.unreadable(), g.timed_out());
    }
    // The job's own outputs, in declaration order: only those a passed step wrote are in `own`.
    summary.outputs = compiled
        .outputs
        .iter()
        .filter_map(|name| {
            own.iter()
                .find(|(written, _)| written == name)
                .map(|(_, value)| (name.clone(), value.clone()))
        })
        .collect();
    extra.truncate(of_the_job);
    let tools = added_path::for_step(&dirs, false);
    summary.finalizer = finalize_step(
        job,
        |command| {
            let values = render_variables(&command.values, &context)
                .map_err(|e| Error::Preparation(e.to_string()))?;
            if windows {
                let extra = windows::variables(command, &extra, values);
                return container.exec_streaming(command, &extra, &tools, None);
            }
            if let Some(exchange) = exchange
                && !values.is_empty()
            {
                exchange.prepare(container, &values)?;
                command.argv = wrap_with_env(std::mem::take(&mut command.argv), None, true);
            }
            container.exec_streaming(command, &extra, &tools, None)
        },
        cancel,
        course.deadline,
    );
    match course.failure {
        None if course.allowed => Verdict::AllowedFailure,
        None => Verdict::Passed,
        Some((class, why)) => Verdict::Failed(class, why),
    }
}

/// How the steps of a job went so far. The first failure is the job's: what a later step does never replaces it.
struct Course {
    failure: Option<(FailureClass, String)>,
    /// A step failed that may.
    allowed: bool,
    /// No step can run any more, whatever its condition says.
    over: bool,
    deadline: Instant,
}

impl Course {
    fn new(timeout: Duration) -> Course {
        Course {
            failure: None,
            allowed: false,
            over: false,
            deadline: Instant::now() + timeout,
        }
    }

    /// The steps that run after a failure get time also when the job has none left.
    fn fail(&mut self, why: (FailureClass, String)) {
        if self.failure.is_none() {
            self.failure = Some(why);
            let after = Duration::from_secs(sentinel_pipeline::schema::AFTER_FAILURE_SECS);
            self.deadline = self.deadline.max(Instant::now() + after);
        }
    }

    /// A failure that also took the sandbox, or a cancellation.
    fn end(&mut self, why: (FailureClass, String)) {
        self.failure.get_or_insert(why);
        self.over = true;
    }

    fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
}

/// Runs the job's bounded finalizer, and answers only what it did: it never decides the verdict, never fences,
/// never releases the lease and never decides a container is gone. A cancelled attempt does not run it at all, so
/// the job's cancellation ends on the worker's own authoritative path and nothing here can extend it.
fn finalize_step(
    job: &Job,
    run: impl FnOnce(&mut sentinel_pipeline::run::StepCommand) -> Result<podman::Exit>,
    cancel: &Cancel,
    job_deadline: Instant,
) -> Option<sentinel_protocol::summary::FinalizerRecord> {
    use sentinel_protocol::summary::{FinalizerRecord, MAX_ANNOTATION_BYTES};
    let mut command = job.spec.finalize_command(job.job_index)?;
    let record = |outcome, duration_ns, annotation: &str| FinalizerRecord {
        outcome,
        duration_ns,
        annotation: annotation
            .chars()
            .scan(0usize, |used, c| {
                *used += c.len_utf8();
                (*used <= MAX_ANNOTATION_BYTES).then_some(c)
            })
            .collect(),
    };
    if cancel.load(Ordering::Acquire) {
        return Some(record(
            StepOutcome::Skipped,
            None,
            "not run: the attempt was canceled",
        ));
    }
    // The finalizer is bounded by its own timeout and by what is left of the job's, so it cannot run the job past
    // its budget even when the steps ended early.
    let remaining = job_deadline.saturating_duration_since(Instant::now());
    command.timeout_secs = command
        .timeout_secs
        .min(remaining.as_secs().max(1))
        .min(sentinel_pipeline::schema::MAX_FINALIZE_SECS);
    let started = Instant::now();
    let exit = run(&mut command);
    let duration_ns = ns(started);
    Some(match exit {
        Err(error) => record(
            StepOutcome::Runtime,
            duration_ns,
            &format!("finalizer could not run: {error}"),
        ),
        Ok(exit) if exit.timed_out => record(
            StepOutcome::TimedOut,
            duration_ns,
            &format!(
                "finalizer exceeded its {} s bound and was stopped",
                command.timeout_secs
            ),
        ),
        Ok(exit) if cancel.load(Ordering::Acquire) => record(
            StepOutcome::Signaled {
                signal: exit.signal.unwrap_or(0),
            },
            duration_ns,
            "finalizer was stopped with the attempt",
        ),
        Ok(exit) => match (exit.signal, exit.code) {
            (None, Some(0)) => record(StepOutcome::Passed, duration_ns, ""),
            (Some(signal), _) => record(
                StepOutcome::Signaled { signal },
                duration_ns,
                &format!("finalizer died from signal {signal}"),
            ),
            (None, code) => {
                let code = code.unwrap_or(-1);
                record(
                    StepOutcome::Failed { code },
                    duration_ns,
                    &format!("finalizer exited with {code}"),
                )
            }
        },
    })
}

/// Publishes the artifacts declared behind `step` now that it completed, so the steps after it run during the
/// upload. A microVM's workspace is pulled out first: the publication reads the host's copy, so when that fails
/// the artifacts fail with it, and the error says why.
fn publish_step_artifacts(
    attempt: AttemptId,
    compiled: &sentinel_pipeline::schema::Job,
    step: u8,
    workspace: &Path,
    sink: &Arc<dyn artifacts::Sink>,
    publications: &RefCell<&mut artifacts::StepPublications>,
    pull: &dyn Fn(&[&str]) -> Result<()>,
) -> Result<()> {
    // Two passes over at most `MAX_ARTIFACTS` declarations: the pull needs every path first, because one upload
    // at a time is what the controller admits.
    let mut patterns: Vec<&str> = Vec::new();
    for decl in &compiled.artifacts {
        if decl.when.step() == Some(step) {
            patterns.extend(decl.paths.iter().map(String::as_str));
        }
    }
    if patterns.is_empty() {
        return Ok(());
    }
    let pulled = pull(&patterns);
    let mut publications = publications.borrow_mut();
    for (index, decl) in compiled.artifacts.iter().enumerate() {
        if decl.when.step() == Some(step) {
            match &pulled {
                Ok(()) => publications.publish(index, decl, workspace, sink, attempt),
                Err(_) => publications.withhold(index, decl, &**sink, attempt),
            }
        }
    }
    pulled
}

pub fn capture_artifacts(
    attempt: AttemptId,
    workspace: &Path,
    declared: &[sentinel_pipeline::schema::Artifact],
    passed: bool,
    sink: &dyn artifacts::Sink,
) -> Option<artifacts::Missing> {
    settle_artifacts(declared, passed, |decl| {
        artifacts::capture(workspace, decl, sink, attempt)
    })
}

/// Settles every declaration the verdict decides, and answers what the attempt must report when a required one
/// did not publish.
fn settle_artifacts(
    declared: &[sentinel_pipeline::schema::Artifact],
    passed: bool,
    settle: impl Fn(&sentinel_pipeline::schema::Artifact) -> artifacts::Outcome,
) -> Option<artifacts::Missing> {
    let mut failed = None;
    for decl in declared {
        if !artifacts::due(decl, passed) {
            continue;
        }
        let outcome = settle(decl);
        if decl.required && outcome != artifacts::Outcome::Published {
            failed.get_or_insert_with(|| artifacts::required_missing(decl, outcome));
        }
    }
    failed
}

/// The verdict text for a step stopped because the workspace passed the job's declared disk. The failure class
/// stays `command_failed` (the job's own writes did it); this text is what names the limit.
fn disk_exceeded(step: usize, used: u64, limit: u64) -> String {
    format!(
        "step {step} exceeded the job's disk limit: the workspace, /tmp and the files of its services held {used} bytes of the {limit} declared as resources.disk"
    )
}

/// The verdict text for a step stopped because a directory tree in the workspace or `/tmp` nests deeper than the
/// storage guard can follow, so the bytes below that level cannot be counted against the declared disk.
fn too_deep(step: usize) -> String {
    format!(
        "step {step} exceeded the job's disk limit: a directory tree in the workspace or /tmp nests deeper than the {} levels the storage guard follows, so its size cannot be bounded",
        crate::quota::MAX_DEPTH
    )
}

/// What the pipeline or the files at hand make impossible is the job's own failure, as a command's is.
fn class_of(error: &EvalError) -> FailureClass {
    match error {
        EvalError::HashFiles(e) if !e.is_of_the_files() => FailureClass::Preparation,
        _ => FailureClass::CommandFailed,
    }
}

fn describe(error: &EvalError) -> String {
    match error {
        EvalError::Unresolved { needs, .. } => {
            format!("value not known to this run (needs {needs:?} context)")
        }
        EvalError::TypeMismatch { expected, found } => {
            format!("expected {expected}, found {found}")
        }
        EvalError::HashFiles(e) => format!("hash_files: {e}"),
    }
}

/// A failed job still seals what its tools check on their own before they trust it. Nothing checks a dependency
/// tree, and the key that names it stands for a finished install.
fn cache_worthy(verdict: &Verdict, class: Class) -> bool {
    match verdict {
        Verdict::Passed => true,
        // The step that failed may be the one that fills the cache.
        Verdict::AllowedFailure => matches!(class, Class::Downloads | Class::Compiler),
        Verdict::Failed(failure, _) => {
            matches!(class, Class::Downloads | Class::Compiler)
                && matches!(
                    failure,
                    FailureClass::CommandFailed
                        | FailureClass::CommandSignaled
                        | FailureClass::OutOfMemory
                )
        }
    }
}

fn attached(job: &Job) -> impl Iterator<Item = &sentinel_cache::attach::Attached> {
    job.caches
        .iter()
        .chain(job.reuse_seal.iter().map(Box::as_ref))
}

/// Where in the workspace a cache is, unless it is mounted elsewhere.
fn view(target: &sentinel_cache::attach::Target) -> Option<String> {
    let rel = target.dir.strip_prefix(&target.root).ok();
    let rel = rel.and_then(Path::to_str).filter(|rel| !rel.is_empty())?;
    (!target.mount).then(|| rel.to_owned())
}

/// Whether this verdict stores the cache, and nothing has kept it from that yet.
fn stores(verdict: &Verdict, attached: &sentinel_cache::attach::Attached) -> bool {
    cache_worthy(verdict, attached.scope.class) && attached.stats.committed.is_none()
}

/// Leaves out the caches that took too long not long ago, before anything of them is copied.
fn skip_slow_caches(job: &mut Job, verdict: &Verdict, cache_root: &Path, report: &dyn Report) {
    for attached in &mut job.caches {
        if cache_worthy(verdict, attached.scope.class)
            && sentinel_cache::publish::too_slow(&attached.entry_dir(cache_root))
        {
            too_slow(job.attempt, attached, report);
        }
    }
}

fn too_slow(
    attempt: AttemptId,
    attached: &mut sentinel_cache::attach::Attached,
    report: &dyn Report,
) {
    let why = sentinel_cache::publish::SkipReason::TooSlow;
    attached.stats.committed = Some(sentinel_cache::Committed::Skipped(why));
    report.cache_note(
        attempt,
        CacheNote {
            name: attached.name.clone(),
            outcome: CacheOutcome::Skipped(why.as_str()),
        },
    );
}

/// Has the calling thread leave the processor to the rest of the worker, for good.
fn yield_thread() {
    // SAFETY: the call takes numbers only. On Linux the process id 0 stands for the calling thread alone.
    unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 19) };
}

/// What this verdict stores.
fn stored_caches(job: &Job, verdict: &Verdict) -> Caches {
    let mut stored = Caches::default();
    for one in attached(job)
        .filter(|attached| stores(verdict, attached))
        .map(trees)
    {
        stored.views.extend(one.views);
        stored.mounts.extend(one.mounts);
    }
    stored
}

fn trees(attached: &sentinel_cache::attach::Attached) -> Caches {
    let mut trees = Caches::default();
    for target in &attached.targets {
        if target.mount {
            trees.mounts.push(target.dir.clone());
        } else {
            trees.views.extend(view(target));
        }
    }
    trees
}

/// The caches this verdict stores in the order in which they leave a microVM: the small ones first, so that a huge one
/// costs only itself when the time runs out. How large a cache is that was not restored is unknown until it is copied;
/// compiler output is mostly the largest.
fn smallest_first(job: &Job, verdict: &Verdict) -> Vec<usize> {
    let mut order: Vec<usize> = (0..job.caches.len())
        .filter(|index| stores(verdict, &job.caches[*index]))
        .collect();
    order.sort_by_key(|index| {
        let attached = &job.caches[*index];
        (
            attached.stats.bytes == 0,
            attached.stats.bytes,
            attached.scope.class == Class::Compiler,
        )
    });
    order
}

/// Has no other job get what this one was given: which of its caches changed is not known, and within a boot nobody reads
/// them against their digests again.
fn withdraw(job: &Job, cache_root: &Path) {
    for attached in &job.caches {
        // One that stays because the disk refuses is found out again by the next job that is shown it.
        let _ = attached.withdraw(cache_root);
    }
}

struct PutAway<'a> {
    report: &'a dyn Report,
    cancel: &'a Cancel,
    /// When all of it has to be over.
    until: Instant,
}

/// Brings the caches this verdict stores out of a sandbox that still has them, and stops it. Each comes whole or is not
/// stored: a cache of half a tree would pass for a whole one. Returns whether the trees of the job's result came too.
fn bring_caches(
    job: &mut Job,
    verdict: &Verdict,
    sandbox: &Sandbox,
    workspace: &Path,
    cache_root: &Path,
    away: &PutAway,
    phases: &mut SettlePhases,
) -> bool {
    let order = smallest_first(job, verdict);
    let mut wanted: Vec<Caches> = order
        .iter()
        .map(|index| trees(&job.caches[*index]))
        .collect();
    let result = job.reuse_seal.as_deref();
    wanted.extend(result.filter(|result| stores(verdict, result)).map(trees));
    let started = Instant::now();
    let brought = sandbox.bring_caches(workspace, &wanted, away.cancel, away.until);
    phases.copy_out_ns = ns(started);
    let started = Instant::now();
    // The copy was all it was up for. A failure is reported when the sandbox is removed.
    let _ = sandbox.halt();
    phases.halt_ns = ns(started);
    if let Some(why) = brought.stopped {
        if why == NotCopied::Changed {
            withdraw(job, cache_root);
        }
        let left = order.get(brought.whole..).unwrap_or_default();
        leave_behind(job, left, why, cache_root, away.report);
    }
    brought.whole == wanted.len()
}

/// Notes of `left` that they were not copied out of the microVM. Only the first was being copied: when the time was too
/// short for it, the others may well fit next time, when that one is left out.
fn leave_behind(
    job: &mut Job,
    left: &[usize],
    stopped: NotCopied,
    cache_root: &Path,
    report: &dyn Report,
) {
    for (at, index) in left.iter().enumerate() {
        let attached = &mut job.caches[*index];
        let why = if at == 0 { stopped } else { NotCopied::Behind };
        if why == NotCopied::Late {
            sentinel_cache::publish::note_too_slow(&attached.entry_dir(cache_root));
            too_slow(job.attempt, attached, report);
            continue;
        }
        attached.stats.committed = Some(sentinel_cache::Committed::Failed(why.as_str()));
        report.cache_note(
            job.attempt,
            CacheNote {
                name: attached.name.clone(),
                outcome: CacheOutcome::Failed(why.to_string()),
            },
        );
    }
}

fn cache_record(attached: &sentinel_cache::attach::Attached, costly_hit: bool) -> CacheRecord {
    let stats = &attached.stats;
    let (staged, reused, dirty, publish) = match stats.committed {
        Some(sentinel_cache::Committed::Sealed {
            staged_bytes,
            reused_bytes,
        }) => (
            Some(staged_bytes),
            Some(reused_bytes),
            Some(staged_bytes.saturating_sub(reused_bytes)),
            Some("sealed".to_owned()),
        ),
        Some(sentinel_cache::Committed::Skipped(why)) => {
            (None, None, None, Some(why.as_str().to_owned()))
        }
        Some(sentinel_cache::Committed::Failed(why)) => (None, None, None, Some(why.to_owned())),
        None => (None, None, None, None),
    };
    CacheRecord {
        name: attached.name.clone(),
        class: attached.scope.class.to_u8(),
        outcome: match &attached.outcome {
            sentinel_cache::Outcome::Hit(_) => "hit".to_owned(),
            sentinel_cache::Outcome::Miss(miss) => miss.as_str().to_owned(),
        },
        lookup_ns: stats.lookup_ns,
        lock_wait_ns: stats.lock_wait_ns,
        clone_ns: stats.clone_ns,
        first_touch_ns: stats.first_touch_ns,
        files: stats.files,
        bytes: stats.bytes,
        copied_bytes: stats.copied_bytes,
        reflink: stats.reflink,
        commit_ns: stats.commit_ns,
        staged_bytes: staged,
        reused_bytes: reused,
        dirty_bytes: dirty,
        publish,
        costly_hit,
        remote_ns: stats.remote_ns,
        remote_bytes: stats.remote_bytes,
        remote_from: stats.remote_from,
    }
}

fn publish_caches(
    root: &Path,
    job: &mut Job,
    verdict: &Verdict,
    sources: Option<sentinel_cache::Sources>,
    finished: bool,
    away: &PutAway,
) -> Vec<SealedCache> {
    let PutAway {
        report,
        cancel,
        until,
    } = *away;
    let mut sealed = Vec::new();
    if job.caches.is_empty() {
        return sealed;
    }
    let cache_root = job.cache_root(root);
    let canceled = || cancel.load(Ordering::Acquire);
    let mut basis = sentinel_cache::Basis {
        sources,
        beside: Vec::new(),
    };
    // The caches that are not compiler output, each with the generation the job left, and what the compiler output that
    // the job was given was built beside.
    let mut beside: Vec<(usize, String)> = Vec::new();
    let mut restored: Vec<(usize, sentinel_cache::Basis)> = Vec::new();
    // Compiler output last: its record names what it was built beside.
    let mut order: Vec<usize> = (0..job.caches.len()).collect();
    order.sort_by_key(|index| job.caches[*index].scope.class == Class::Compiler);
    for index in order {
        let attached = &mut job.caches[index];
        if !stores(verdict, attached) {
            continue;
        }
        attached.finished = finished;
        let compiler = attached.scope.class == Class::Compiler;
        if compiler {
            restored.push((index, std::mem::replace(&mut attached.basis, basis.clone())));
        }
        let started = Instant::now();
        let committed = sentinel_cache::publish::commit_with_budget(
            &cache_root,
            job.cache_budget_bytes,
            attached,
            job.context.trust,
            sentinel_core::UnixMillis::now(),
            sentinel_cache::publish::Deadline::by_size(until),
            &canceled,
        );
        attached.stats.commit_ns = ns(started);
        if let Some(seals) = report.seals() {
            seals.release(job.attempt, &attached.entry_dir(&cache_root));
        }
        let outcome = match committed {
            Ok(sentinel_cache::publish::Published::Sealed {
                generation,
                bytes,
                reused_bytes,
                listing,
                ..
            }) => {
                if !compiler {
                    basis.beside.push(Beside { listing, at: None });
                    beside.push((index, generation.clone()));
                }
                attached.stats.committed = Some(sentinel_cache::Committed::Sealed {
                    staged_bytes: bytes,
                    reused_bytes,
                });
                sealed.push(SealedCache {
                    index,
                    generation: generation.clone(),
                });
                CacheOutcome::Sealed {
                    generation,
                    bytes,
                    reused_bytes,
                }
            }
            Ok(sentinel_cache::publish::Published::Skipped(why)) => {
                if !compiler
                    && why == sentinel_cache::publish::SkipReason::Unchanged
                    && let sentinel_cache::Outcome::Hit(hit) = &attached.outcome
                {
                    basis.beside.push(Beside {
                        listing: hit.manifest.files_digest,
                        at: attached.at,
                    });
                    beside.extend(attached.generation.clone().map(|name| (index, name)));
                }
                attached.stats.committed = Some(sentinel_cache::Committed::Skipped(why));
                CacheOutcome::Skipped(why.as_str())
            }
            Err(sentinel_cache::publish::PublishError::TimedOut) => {
                too_slow(job.attempt, attached, report);
                continue;
            }
            Err(e) => {
                attached.stats.committed = Some(sentinel_cache::Committed::Failed(e.as_str()));
                CacheOutcome::Failed(e.to_string())
            }
        };
        report.cache_note(
            job.attempt,
            CacheNote {
                name: attached.name.clone(),
                outcome,
            },
        );
    }
    for (index, basis) in &restored {
        let output = &job.caches[*index];
        if sealed.iter().any(|cache| cache.index == *index) {
            for (used, generation) in &beside {
                let used = &job.caches[*used];
                let _ = sentinel_cache::gc::note_use(&cache_root, output, used, generation);
            }
        } else if output.is_current(&cache_root) {
            let known = job.caches.iter().filter_map(|used| match &used.outcome {
                sentinel_cache::Outcome::Hit(hit) => {
                    basis.with(&hit.manifest.files_digest)?;
                    Some((used, used.generation.as_ref()?))
                }
                sentinel_cache::Outcome::Miss(_) => None,
            });
            for (used, generation) in known {
                let _ = sentinel_cache::gc::note_use(&cache_root, output, used, generation);
            }
        }
    }
    sealed
}

struct PreparedExecution {
    workspace: Workspace,
    sandbox: Sandbox,
    services: Option<Services>,
    secret_directory: Option<SecretDirectory>,
    outputs: Option<OutputExchange>,
    /// Absent for a microVM.
    summaries: Option<SummaryDirectory>,
    /// Kept when the job declares a compiler cache.
    checkout: Option<Checkout>,
}

impl PreparedExecution {
    /// Removes everything again before a step ran.
    fn discard(self, report: &dyn Report, attempt: AttemptId, store: &podman::Store) {
        remove_sandbox(report, attempt, store, Some(self.sandbox), self.services);
        discard_workspace(report, attempt, self.workspace);
    }
}

/// The sandbox a job runs in, with what it needs beside it.
struct Started {
    sandbox: Sandbox,
    outputs: Option<OutputExchange>,
    summaries: Option<SummaryDirectory>,
}

/// What preparation produced: a sandbox to run in, or a result already served into the workspace.
enum Prepared {
    Executed(Box<PreparedExecution>),
    Served {
        workspace: Workspace,
        record: sentinel_protocol::summary::ReuseRecord,
    },
}

/// What an attempt leaves behind when its verdict is decided.
struct Remains {
    workspace: Workspace,
    sandbox: Option<Sandbox>,
    services: Option<Services>,
    sources: Option<Checkout>,
    /// The declared trees were restored from a sealed result, so there is nothing to seal again.
    served: bool,
    /// The host has what the steps left, or `keeps_caches`. A cache sealed from a view that could not be brought back
    /// would hold a truncated tree, so none is published then.
    synced: bool,
    /// The caches are still in the sandbox, which is up for nothing else.
    keeps_caches: bool,
}

/// Puts away what the job left, after its verdict: nothing here can change the outcome, and a crash costs a cache
/// entry and leaves a workspace for the next start to remove.
fn settle(
    root: &Path,
    job: &mut Job,
    verdict: &Verdict,
    report: &dyn Report,
    remains: Remains,
    cancel: &Cancel,
) -> (Vec<SealedCache>, SettlePhases) {
    let Remains {
        workspace,
        sandbox,
        services,
        sources,
        served,
        synced,
        keeps_caches,
    } = remains;
    let mut phases = SettlePhases::default();
    let cache_root = job.cache_root(root);
    let until = Instant::now() + sentinel_cache::publish::PUT_AWAY_TIMEOUT;
    // The controller has given the job's cores to others with the verdict.
    yield_thread();
    if let Some(sandbox) = sandbox.as_ref().filter(|_| keeps_caches) {
        sandbox.yield_cpu();
    }
    let stores = !job.caches.is_empty() || job.reuse_seal.is_some();
    if let Some(services) = services.as_ref().filter(|_| stores) {
        // Nobody uses them any more, and storing can take long. A failure is reported when they are removed.
        let started = Instant::now();
        let _ = services.halt();
        phases.services_ns = ns(started);
    }
    let away = PutAway {
        report,
        cancel,
        until,
    };
    skip_slow_caches(job, verdict, &cache_root, report);
    // Asked before the guest stops. Without an answer every source counts as new.
    let sources = sources
        .filter(|_| (synced || keeps_caches) && cache_worthy(verdict, Class::Compiler))
        .and_then(|mut checkout| {
            let started = Instant::now();
            let told = sandbox
                .as_ref()
                .filter(|_| keeps_caches)
                .and_then(|sandbox| sandbox.touched_sources(&mut |name| checkout.touched(name)));
            let sources = match told {
                None => Some(checkout.finish(workspace.path())),
                Some(told) => told.is_ok().then(|| checkout.into_sources()),
            };
            phases.sources_ns = ns(started);
            sources
        });
    // What did not come out of a guest is marked, and left out below.
    let (synced, result_synced) = match &sandbox {
        Some(sandbox) if keeps_caches => {
            let workspace = workspace.path();
            let result = bring_caches(
                job,
                verdict,
                sandbox,
                workspace,
                &cache_root,
                &away,
                &mut phases,
            );
            (true, result)
        }
        _ => (synced, synced),
    };
    // Before the sandbox is removed, which can take long: when `synced`, all its processes were seen to have ended before
    // the verdict, and nothing else can write to what is sealed here: a service has nothing of the workspace. Sealing only
    // reads it.
    let storing = Instant::now();
    let sealed = if synced {
        // A job can hand an open file to a service, which still runs. What came out of a guest is the worker's alone.
        let finished = services.is_none() || keeps_caches;
        publish_caches(root, job, verdict, sources, finished, &away)
    } else {
        Vec::new()
    };
    // A result that ran is sealed here, over the declared trees, for the next run. A failed attempt seals none, so
    // it leaves nothing a later run could mistake for a passing result.
    if result_synced && !served && cache_worthy(verdict, Class::Results) {
        publish_result(root, job, &away);
    } else {
        job.reuse_seal = None;
    }
    phases.store_ns = ns(storing).filter(|_| stores);
    let started = Instant::now();
    remove_sandbox(report, job.attempt, &job.store, sandbox, services);
    phases.remove_sandbox_ns = ns(started);
    let started = Instant::now();
    discard_workspace(report, job.attempt, workspace);
    phases.remove_workspace_ns = ns(started);
    (sealed, phases)
}

/// The job's container is in the pod of its services and goes with it.
fn remove_sandbox(
    report: &dyn Report,
    attempt: AttemptId,
    store: &podman::Store,
    sandbox: Option<Sandbox>,
    services: Option<Services>,
) {
    if let Some(services) = services {
        remove_services(report, attempt, store, services, sandbox.as_ref());
    } else if let Some(sandbox) = sandbox {
        report.remove(
            attempt,
            Stuck::new(store.clone(), false),
            &mut || sandbox.remove(),
            &|| sandbox.spent(),
        );
    }
}

fn remove_services(
    report: &dyn Report,
    attempt: AttemptId,
    store: &podman::Store,
    mut services: Services,
    sandbox: Option<&Sandbox>,
) {
    // Its cgroup may be gone before a removal fails, and with it the names of services that started last.
    if let Some(footprint) = sandbox.and_then(Sandbox::footprint) {
        footprint.ids();
    }
    report.remove(
        attempt,
        Stuck::new(store.clone(), true),
        &mut || services.remove(),
        &|| sandbox.is_some_and(Sandbox::spent),
    );
}

/// Seals this attempt's task result, so the next run of the same task serves it instead of running.
fn publish_result(root: &Path, job: &mut Job, away: &PutAway) {
    let PutAway {
        report,
        cancel,
        until,
    } = *away;
    let Some(attached) = job.reuse_seal.take() else {
        return;
    };
    let cache_root = job.cache_root(root);
    let deadline = sentinel_cache::publish::Deadline::by_size(until);
    let canceled = || cancel.load(Ordering::Acquire);
    let outcome = match sentinel_cache::publish::commit_with_budget(
        &cache_root,
        job.cache_budget_bytes,
        &attached,
        job.context.trust,
        sentinel_core::UnixMillis::now(),
        deadline,
        &canceled,
    ) {
        Ok(sentinel_cache::publish::Published::Sealed {
            generation, bytes, ..
        }) => CacheOutcome::Sealed {
            generation,
            bytes,
            reused_bytes: 0,
        },
        Ok(sentinel_cache::publish::Published::Skipped(why)) => CacheOutcome::Skipped(why.as_str()),
        Err(e) => CacheOutcome::Failed(e.to_string()),
    };
    report.cache_note(
        job.attempt,
        CacheNote {
            name: attached.name.clone(),
            outcome,
        },
    );
}

/// Removes an attempt's workspace and the directories beside it; what stays behind is reported, and the executor retries it.
fn discard_workspace(report: &dyn Report, attempt: AttemptId, workspace: Workspace) {
    if let Err(error) = workspace.destroy() {
        report.cleanup_failed(attempt, "workspace", &error.to_string());
    }
}

struct SealedCache {
    index: usize,
    generation: String,
}

fn offer_caches(
    root: &Path,
    job: &Job,
    sealed: &[SealedCache],
    remote: Option<&dyn sentinel_cache::remote::Remote>,
    cancel: &Cancel,
) {
    let Some(source) = remote else {
        return;
    };
    if sealed.is_empty() {
        return;
    }
    let cache_root = job.cache_root(root);
    let deadline = Instant::now() + sentinel_cache::remote::OFFER_BUDGET;
    let canceled = || cancel.load(Ordering::Acquire);
    for entry in sealed {
        let Some(attached) = job.caches.get(entry.index) else {
            continue;
        };
        let _ = sentinel_cache::remote::offer_generation(
            &cache_root,
            attached,
            &entry.generation,
            *job.attempt.as_bytes(),
            source,
            deadline,
            &canceled,
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "attempt/output_provisioning.rs"]
mod output_provisioning;
#[cfg(all(test, target_os = "linux"))]
#[path = "attempt/secret_provisioning.rs"]
mod secret_provisioning;

#[cfg(test)]
mod tests {
    use std::{fs, sync::Mutex};

    use sentinel_core::{JobId, RepoId, RunId};
    use sentinel_pipeline::EventValues;
    use sentinel_pipeline::{PinnedSource, RunSpec, compile_str};
    use sentinel_protocol::cache::Trust;

    use super::*;

    fn away<'a>(report: &'a Notes, cancel: &'a Cancel) -> PutAway<'a> {
        PutAway {
            report,
            cancel,
            until: Instant::now() + Duration::from_secs(60),
        }
    }

    #[test]
    fn a_windows_job_never_falls_back_to_a_linux_sandbox() {
        use sentinel_pipeline::schema::{Isolation as Stated, Os, RunsOn};

        let runtime = Runtime {
            default: Some(Isolation::Microvm),
            ..Runtime::default()
        };
        let chosen = |os, isolation| {
            runtime.for_job(&RunsOn {
                os,
                isolation,
                ..RunsOn::default()
            })
        };
        for isolation in [None, Some(Stated::Microvm), Some(Stated::Native)] {
            let error = chosen(Some(Os::Windows), isolation).unwrap_err();
            assert!(error.to_string().contains("Windows"), "{error}");
        }
        let equipped = Runtime {
            windows: Some(Arc::new(crate::microvm::windows::Windows {
                cloud_hypervisor: "/none".into(),
                firmware: "/none".into(),
                agent: "/none".into(),
                image: "server".into(),
                trial: false,
            })),
            default: Some(Isolation::Container),
            ..Runtime::default()
        };
        let chosen_there = |os, isolation| {
            equipped.for_job(&RunsOn {
                os,
                isolation,
                ..RunsOn::default()
            })
        };
        for isolation in [None, Some(Stated::Microvm)] {
            let isolation = chosen_there(Some(Os::Windows), isolation).unwrap();
            assert_eq!(isolation, Isolation::Microvm);
        }
        assert!(chosen_there(Some(Os::Windows), Some(Stated::Native)).is_err());
        assert_eq!(chosen_there(None, None).unwrap(), Isolation::Container);
        assert!(chosen(None, Some(Stated::Native)).is_err());
        assert_eq!(chosen(Some(Os::Linux), None).unwrap(), Isolation::Microvm);
        assert_eq!(
            chosen(None, Some(Stated::Container)).unwrap(),
            Isolation::Container
        );
    }

    #[test]
    fn delivered_env_and_files_live_outside_workspace_and_are_removed_after_step() {
        use sentinel_protocol::secrets::{
            DeliveryBundle, DeliveryTarget, DeliveryValue, TargetKind,
        };

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("worker");
        let workspace = root.join("workspaces").join("attempt");
        fs::create_dir_all(&workspace).unwrap();
        let attempt = AttemptId::new();
        let attempt_dir = secret_root(&root).join(attempt.to_string());
        let directory = SecretDirectory::create(&root, attempt, &[0; 16]).unwrap();
        let bundle = DeliveryBundle {
            values: vec![
                DeliveryValue::new(b"a-token-value".to_vec()),
                DeliveryValue::new(b"certificate-bytes".to_vec()),
            ],
            targets: vec![
                DeliveryTarget {
                    step: 0,
                    name: "TOKEN".into(),
                    value: 0,
                    target: TargetKind::Environment,
                },
                DeliveryTarget {
                    step: 0,
                    name: "CERT".into(),
                    value: 1,
                    target: TargetKind::File {
                        path: "tls/client.pem".into(),
                    },
                },
            ],
        };
        let paths = materialize_step_secrets(&directory, &bundle, 0, None).unwrap();
        let env = paths.env_file.as_ref().unwrap().clone();
        let cert = directory.files_dir.join("tls/client.pem");
        assert!(env.starts_with(secret_root(&root)));
        assert!(cert.starts_with(secret_root(&root)));
        assert!(!env.starts_with(&workspace));
        assert!(!cert.starts_with(&workspace));
        assert_eq!(fs::read(&env).unwrap(), b"export TOKEN='a-token-value'\n");
        assert_eq!(fs::read(&cert).unwrap(), b"certificate-bytes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&attempt_dir), 0o700);
            assert_eq!(mode(&secret_root(&root)), 0o700);
            assert_eq!(mode(&directory.files_dir), 0o755);
            assert_eq!(mode(&directory.files_dir.join("tls")), 0o755);
            assert_eq!(mode(&cert), 0o644);
            assert_eq!(mode(&env), 0o644);
        }

        drop(paths);
        assert!(!env.exists());
        assert!(!cert.exists());
        drop(directory);
        assert!(!attempt_dir.exists());
    }

    #[test]
    fn env_targets_reach_the_step_exactly_through_the_wrapper() {
        use sentinel_protocol::secrets::{
            DeliveryBundle, DeliveryTarget, DeliveryValue, TargetKind,
        };
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("worker");
        fs::create_dir_all(&root).unwrap();
        let directory = SecretDirectory::create(&root, AttemptId::new(), &[0; 16]).unwrap();
        let tricky = "it's $HOME `id` \"q\" \\n x  é\nexport INJECTED='1'\r\n\n";
        let big = "b".repeat(sentinel_protocol::secrets::MAX_SECRET_BYTES);
        let bundle = DeliveryBundle {
            values: vec![
                DeliveryValue::new(tricky.as_bytes().to_vec()),
                DeliveryValue::new(big.as_bytes().to_vec()),
            ],
            targets: vec![
                DeliveryTarget {
                    step: 3,
                    name: "TRICKY".into(),
                    value: 0,
                    target: TargetKind::Environment,
                },
                DeliveryTarget {
                    step: 3,
                    name: "BIG".into(),
                    value: 1,
                    target: TargetKind::Environment,
                },
            ],
        };
        let paths = materialize_step_secrets(&directory, &bundle, 3, None).unwrap();
        let env = paths.env_file.clone().unwrap();
        let argv = wrap_with_env(
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "printf '%s' \"$TRICKY\" > \"$0\"; printf '%s' \"${#BIG}${INJECTED-}\" > \"$0.len\"".into(),
                temp.path().join("seen").display().to_string(),
            ],
            Some(3),
            false,
        );
        assert!(
            argv.iter()
                .all(|a| !a.contains("$HOME `id`") && !a.contains(&big))
        );
        let script = argv[2].replace(SECRET_ENV_MOUNT, &directory.env_dir.display().to_string());
        let status = std::process::Command::new(&argv[0])
            .arg(&argv[1])
            .arg(script)
            .args(&argv[3..])
            .env_clear()
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(
            fs::read_to_string(temp.path().join("seen")).unwrap(),
            tricky
        );
        assert_eq!(
            fs::read_to_string(temp.path().join("seen.len")).unwrap(),
            big.len().to_string()
        );
        drop(paths);
        assert!(!env.exists());
    }

    #[test]
    fn a_failure_keeps_the_checkout_fallback_reason() {
        assert_eq!(
            failure_detail("step 0 exited with 1", ""),
            "step 0 exited with 1"
        );
        let detail = failure_detail(
            "step 0 exited with 1",
            "checkout fell back: git mirror: lock wait",
        );
        assert_eq!(
            detail,
            "step 0 exited with 1 (checkout fell back: git mirror: lock wait)"
        );
        assert_eq!(failure_detail(&"x".repeat(600), "y").chars().count(), 500);
    }

    #[test]
    fn publication_follows_whether_the_commands_ran() {
        let all = [
            Class::Downloads,
            Class::Compiler,
            Class::Dependencies,
            Class::Results,
        ];
        for class in all {
            assert!(cache_worthy(&Verdict::Passed, class), "{class:?}");
        }
        for class in [
            FailureClass::CommandFailed,
            FailureClass::CommandSignaled,
            FailureClass::OutOfMemory,
        ] {
            let failed = Verdict::Failed(class, String::new());
            assert_eq!(
                all.map(|cache| cache_worthy(&failed, cache)),
                [true, true, false, false],
                "{class:?}"
            );
        }
        for class in [
            FailureClass::ExecutionTimeout,
            FailureClass::Canceled,
            FailureClass::Preparation,
            FailureClass::Runtime,
            FailureClass::Publication,
            FailureClass::LeaseExpired,
            FailureClass::WorkerLost,
            FailureClass::Reconciled,
            FailureClass::QueueTimeout,
        ] {
            let failed = Verdict::Failed(class, String::new());
            assert_eq!(
                all.map(|cache| cache_worthy(&failed, cache)),
                [false; 4],
                "{class:?}"
            );
        }
    }

    fn spec() -> RunSpec {
        let yaml = "schema: 1\non: [push]\njobs:\n  main:\n    image: example.test/i:1@sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n    resources: { cpu: 1, memory: 128MiB }\n    cache:\n      - name: deps\n        key: deps-${{ hash_files('f.lock') }}\n        paths: [vendor, /opt/cc]\n    steps: [{ id: s, run: 'true' }]\n";
        RunSpec::new(
            PinnedSource::new("file:///nowhere", &"a".repeat(40), Some("main")).unwrap(),
            compile_str(yaml).unwrap(),
        )
        .unwrap()
    }

    fn job(spec: RunSpec) -> Job {
        Job {
            worker: WorkerId::new(),
            attempt: AttemptId::new(),
            fence: Fence(1),
            job_index: 0,
            digest: "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
                .into(),
            spec,
            context: JobContext {
                source: None,
                source_valid_until: None,
                checkouts: Vec::new(),
                run: RunId::new(),
                repo: RepoId::new(),
                repo_name: "app".into(),
                job: JobId::new(),
                job_name: "main".into(),
                sha: "a".repeat(40),
                event: EventValues {
                    name: "push".into(),
                    ref_name: "main".into(),
                    key: "k".into(),
                    ..Default::default()
                },
                cancelled: false,
                needs: Vec::new(),
                tenant: sentinel_core::TenantId::new(),
                trust: Trust::Protected,
                outputs: Vec::new(),
                reuse_fresh: false,
                storage: Default::default(),
                usual: None,
            },
            images: Images::with_download(|_, _, _, _, _| Ok(false)),
            caches: Vec::new(),
            reuse_seal: None,
            reuse_fresh: false,
            cache_budget_bytes: sentinel_cache::gc::DEFAULT_BUDGET_BYTES,
            mirrors: None,
            home: None,
            prepare_hold: None,
            network: podman::Network::None,
            runtime: Default::default(),
            secret_bundle: sentinel_protocol::secrets::DeliveryBundle::empty(),
            store: crate::podman::Store::Shared,
        }
    }

    #[test]
    fn a_cache_miss_still_leaves_writable_targets_and_populates_job() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("worker"), temp.path().join("ws"));
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("f.lock"), b"locked").unwrap();
        let mut job = job(spec());
        let declared = job.spec.pipeline.jobs[0].spec.cache.clone();
        let image = format!("example.test/i@{}", job.digest);
        let mounts = restore_caches(
            &root,
            &mut job,
            &declared,
            &ws,
            &image,
            None,
            None,
            false,
            &Cancel::default(),
        );

        assert_eq!(job.caches.len(), 1);
        let attached = &job.caches[0];
        assert_eq!(attached.name, "deps");
        assert!(
            attached.key.starts_with("deps-") && attached.key.len() > 5,
            "the key rendered through hash_files: {:?}",
            attached.key
        );
        assert_eq!(
            attached.outcome,
            sentinel_cache::Outcome::Miss(sentinel_cache::Miss::Absent)
        );
        assert_eq!(attached.targets.len(), 2);
        let vendor = ws.join("vendor");
        assert!(vendor.is_dir());
        fs::write(vendor.join("fresh"), b"x").unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].container, "/opt/cc");
        assert_eq!(mounts[0].host, attached.targets[1].dir);
        assert!(mounts[0].host.is_dir());

        let record = cache_record(attached, attached.costly_hit().is_some());
        assert_eq!(record.name, "deps");
        assert_eq!(
            record.class,
            sentinel_protocol::cache::Class::Dependencies.to_u8()
        );
        assert_eq!(record.outcome, "absent");
        assert!(record.lookup_ns.is_some());
        assert!(record.clone_ns.is_none() && record.first_touch_ns.is_none());
        assert!(record.commit_ns.is_none() && record.publish.is_none());
        assert!(!record.costly_hit);
    }

    #[test]
    fn a_job_waits_once_for_all_caches_of_the_jobs_it_needs_and_then_starts_without() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("worker"), temp.path().join("ws"));
        fs::create_dir_all(&ws).unwrap();
        let caches: String = (0..sentinel_pipeline::schema::MAX_CACHES)
            .map(|n| format!("      - {{ name: c{n}, key: k, paths: [v{n}] }}\n"))
            .collect();
        let yaml = format!(
            "schema: 1\non: [push]\njobs:\n  main:\n    image: example.test/i:1@sha256:{}\n    resources: {{ cpu: 1, memory: 128MiB }}\n    cache:\n{caches}    steps: [{{ id: s, run: 'true' }}]\n",
            "0".repeat(64)
        );
        let source = PinnedSource::new("file:///nowhere", &"a".repeat(40), Some("main")).unwrap();
        let mut job = job(RunSpec::new(source, compile_str(&yaml).unwrap()).unwrap());
        job.context.needs = vec![("install".into(), sentinel_core::Outcome::Passed)];
        let declared = job.spec.pipeline.jobs[0].spec.cache.clone();
        let patience = Duration::from_millis(500);
        let seals = Seals::with_patience(patience);
        let restore = |job: &mut Job, seals: Option<&Seals>| {
            let began = Instant::now();
            let cancel = Cancel::default();
            restore_caches(&root, job, &declared, &ws, "i", None, seals, false, &cancel);
            began.elapsed()
        };
        restore(&mut job, None);
        let cache_root = job.cache_root(&root);
        let entries = job.caches.iter().map(|c| c.entry_dir(&cache_root));
        let _sealing = seals.announce(
            AttemptId::new(),
            job.context.run,
            "install",
            entries.collect(),
            Duration::ZERO,
        );
        let waited = restore(&mut job, Some(&seals));
        assert!(
            waited >= patience && waited < patience * 3,
            "one patience for all of them: {waited:?}"
        );
        assert_eq!(job.caches.len(), declared.len());
        for attached in &job.caches {
            assert_eq!(
                attached.outcome,
                sentinel_cache::Outcome::Miss(sentinel_cache::Miss::Absent)
            );
        }
    }

    #[test]
    fn a_registry_auth_failure_ends_prepare_before_any_checkout_starts() {
        use sentinel_protocol::secrets::{
            DeliveryBundle, DeliveryTarget, DeliveryValue, TargetKind,
        };
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("worker");
        fs::create_dir_all(&root).unwrap();
        let mut job = job(spec());
        // The target names a value the bundle does not hold: the registry-auth step fails after the secret
        // directory exists, which is where a full disk or a failed write would fail it.
        job.secret_bundle = DeliveryBundle {
            values: vec![DeliveryValue::new(b"{\"auths\":{}}".to_vec())],
            targets: vec![DeliveryTarget {
                step: 0,
                name: "AUTH".into(),
                value: 9,
                target: TargetKind::RegistryAuth,
            }],
        };
        let attempt = job.attempt;
        let cancel: Cancel = Arc::new(AtomicBool::new(false));
        let mut summary = AttemptSummary::default();
        let prepared = prepare(
            &root,
            &mut job,
            &Notes::default(),
            &NoOutput,
            &cancel,
            &mut summary,
            None,
            &Cell::new(""),
        );
        assert!(prepared.is_err());
        assert!(
            !CHECKOUTS_STARTED
                .lock()
                .unwrap()
                .contains(&attempt.to_string()),
            "a checkout thread was left running while the workspace was destroyed"
        );
        assert!(Workspace::leftovers(&root).unwrap().is_empty());
        assert!(!secret_root(&root).join(attempt.to_string()).exists());
    }

    #[test]
    fn the_image_of_an_attempt_stays_as_long_as_it_is_being_prepared() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("worker");
        fs::create_dir_all(&root).unwrap();
        let mut job = job(spec());
        let stored = crate::podman::Stored {
            images: vec![crate::podman::StoredImage {
                id: "i".into(),
                containers: 0,
                digests: vec![job.digest.clone()],
                arrived: SystemTime::now() - crate::images::IMAGE_KEEP * 2,
                layers: vec![0],
            }],
            layers: vec![1],
        };
        let images = job.images.clone();
        let next = move || images.reclaimable(&stored, 0, &Default::default(), || None);
        assert_eq!(next().as_deref(), Some("i"));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let cancel = Cancel::default();
        job.prepare_hold = Some(Arc::new({
            let (next, seen, cancel) = (next.clone(), Arc::clone(&seen), Arc::clone(&cancel));
            move |_| {
                seen.lock().unwrap().push(next());
                // Before the pull, which counts as a use.
                cancel.store(true, Ordering::Release);
                false
            }
        }));
        let _ = prepare(
            &root,
            &mut job,
            &Notes::default(),
            &NoOutput,
            &cancel,
            &mut AttemptSummary::default(),
            None,
            &Cell::new(""),
        );
        assert_eq!(*seen.lock().unwrap(), [None]);
        assert_eq!(next().as_deref(), Some("i"));
    }

    #[test]
    fn a_fault_of_the_machine_says_what_was_being_done() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("worker");
        fs::write(&root, "").unwrap();
        let (verdict, _) = run(
            &root,
            &mut job(spec()),
            &Notes::default(),
            Arc::new(NoOutput),
            Arc::new(artifacts::NoSink),
            &Cancel::default(),
        );
        let Verdict::Failed(FailureClass::Preparation, why) = verdict else {
            panic!("{verdict:?}");
        };
        assert!(
            why.starts_with("preparation: making its workspace: "),
            "{why}"
        );
    }

    #[test]
    fn a_workspace_that_cannot_be_removed_is_reported_not_dropped() {
        let temp = tempfile::tempdir().unwrap();
        let attempt = AttemptId::new();
        let workspace = Workspace::create(temp.path(), attempt).unwrap();
        // A file where the directory should be cannot be removed as a tree, whoever runs the test.
        fs::remove_dir(workspace.path()).unwrap();
        fs::write(workspace.path(), b"x").unwrap();
        let notes = Notes::default();
        discard_workspace(&notes, attempt, workspace);
        let cleanups = notes.cleanups.lock().unwrap();
        assert_eq!(cleanups.len(), 1);
        assert_eq!((cleanups[0].0, cleanups[0].1), (attempt, "workspace"));

        // A workspace that is removed reports nothing.
        let fine = Workspace::create(temp.path(), AttemptId::new()).unwrap();
        let quiet = Notes::default();
        discard_workspace(&quiet, attempt, fine);
        assert!(quiet.cleanups.lock().unwrap().is_empty());
    }

    #[derive(Default)]
    struct Notes {
        cleanups: Mutex<Vec<(AttemptId, &'static str, String)>>,
        cache_notes: Mutex<Vec<CacheNote>>,
        costly: Mutex<Vec<(String, sentinel_cache::Costly)>>,
        remote: Mutex<Option<Arc<dyn sentinel_cache::remote::Remote>>>,
        seals: Seals,
    }
    impl Report for Notes {
        fn seals(&self) -> Option<&Seals> {
            Some(&self.seals)
        }
        fn event(&self, _: AttemptId, _: Fence, _: Event) {}
        fn finish(&self, _: AttemptId, _: Fence, _: Event, _: Vec<u8>) {}
        fn cache_note(&self, _: AttemptId, note: CacheNote) {
            self.cache_notes.lock().unwrap().push(note);
        }
        fn costly_hit(
            &self,
            _: AttemptId,
            name: &str,
            costly: sentinel_cache::Costly,
            _: &sentinel_cache::Stats,
        ) {
            self.costly.lock().unwrap().push((name.to_owned(), costly));
        }
        fn fetch_handoff(
            &self,
            _attempt: AttemptId,
            _from: &str,
            _artifact: &str,
            _deadline: Instant,
            _sink: &mut dyn sentinel_link::session::HandoffSink,
        ) -> std::result::Result<(), sentinel_link::session::HandoffError> {
            Err(sentinel_link::session::HandoffError::Aborted)
        }
        fn remote(&self) -> Option<Arc<dyn sentinel_cache::remote::Remote>> {
            self.remote.lock().unwrap().clone()
        }
        fn cleanup_failed(&self, attempt: AttemptId, what: &'static str, error: &str) {
            self.cleanups
                .lock()
                .unwrap()
                .push((attempt, what, error.to_owned()));
        }
    }

    #[derive(Default)]
    struct Recorder {
        offered: Mutex<Vec<(String, u64)>>,
    }
    impl sentinel_cache::remote::Remote for Recorder {
        fn fetch(
            &self,
            _: &sentinel_cache::remote::Need,
            _: Instant,
            _: &mut dyn sentinel_cache::remote::Sink,
        ) -> std::result::Result<(), sentinel_cache::remote::Refusal> {
            Err(sentinel_cache::remote::Refusal::NoBundle)
        }
        fn offer(
            &self,
            upload: &sentinel_cache::remote::Upload,
            _: Instant,
            source: &mut dyn std::io::Read,
        ) -> std::result::Result<[u8; 32], sentinel_cache::remote::Refusal> {
            let mut bytes = Vec::new();
            source
                .read_to_end(&mut bytes)
                .map_err(|_| sentinel_cache::remote::Refusal::Store)?;
            assert_eq!(bytes.len() as u64, upload.total);
            self.offered
                .lock()
                .unwrap()
                .push((upload.key.clone(), bytes.len() as u64));
            Ok(*blake3::hash(&bytes).as_bytes())
        }
    }

    #[test]
    fn publish_stamps_commit_stats_and_the_record_carries_them() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("worker"), temp.path().join("ws"));
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("f.lock"), b"locked").unwrap();
        let mut job = job(spec());
        let declared = job.spec.pipeline.jobs[0].spec.cache.clone();
        let image = format!("example.test/i@{}", job.digest);
        restore_caches(
            &root,
            &mut job,
            &declared,
            &ws,
            &image,
            None,
            None,
            false,
            &Cancel::default(),
        );
        fs::write(ws.join("vendor/lib"), b"new").unwrap();
        let notes = Notes::default();
        let flag: Cancel = Arc::new(AtomicBool::new(false));
        let sealed = publish_caches(
            &root,
            &mut job,
            &Verdict::Passed,
            None,
            true,
            &away(&notes, &flag),
        );
        assert_eq!(sealed.len(), 1, "one sealed generation is one offer");
        assert_eq!(sealed[0].index, 0);
        assert!(sealed[0].generation.starts_with("gen-"));

        let attached = &job.caches[0];
        assert!(attached.stats.commit_ns.is_some());
        assert!(matches!(
            attached.stats.committed,
            Some(sentinel_cache::Committed::Sealed {
                staged_bytes: 3,
                reused_bytes: 0
            })
        ));
        let record = cache_record(attached, attached.costly_hit().is_some());
        assert_eq!(record.publish.as_deref(), Some("sealed"));
        assert_eq!(record.staged_bytes, Some(3));
        assert_eq!(record.reused_bytes, Some(0));
        assert_eq!(record.dirty_bytes, Some(3));
        assert!(matches!(
            notes.cache_notes.lock().unwrap().as_slice(),
            [CacheNote {
                outcome: CacheOutcome::Sealed { .. },
                ..
            }]
        ));
    }

    #[test]
    fn a_job_right_behind_the_first_one_finds_the_cache_that_one_is_still_sealing() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("worker");
        let notes = Notes::default();
        let restore = |job: &mut Job, ws: &Path| {
            fs::create_dir_all(ws).unwrap();
            fs::write(ws.join("f.lock"), b"locked").unwrap();
            let declared = job.spec.pipeline.jobs[0].spec.cache.clone();
            let image = format!("example.test/i@{}", job.digest);
            restore_caches(
                &root,
                job,
                &declared,
                ws,
                &image,
                None,
                Some(&notes.seals),
                false,
                &Cancel::default(),
            );
        };
        let (mut first, mut second) = (job(spec()), job(spec()));
        second.context.tenant = first.context.tenant;
        second.context.repo = first.context.repo;
        let ws = temp.path().join("first");
        restore(&mut first, &ws);
        fs::write(ws.join("vendor/lib"), b"new").unwrap();
        let entry = first.caches[0].entry_dir(&root.join(sentinel_cache::CACHE_DIR));
        let run = first.context.run;
        let (began, steps) = (Instant::now(), Duration::from_secs(400));
        // Held to the end, as while the first job's sandbox and workspace are still being removed.
        let _sealing = notes
            .seals
            .announce(first.attempt, run, "build", vec![entry], steps);
        std::thread::scope(|scope| {
            scope.spawn(|| restore(&mut second, &temp.path().join("second")));
            std::thread::sleep(Duration::from_millis(200));
            let flag: Cancel = Arc::new(AtomicBool::new(false));
            publish_caches(
                &root,
                &mut first,
                &Verdict::Passed,
                None,
                true,
                &away(&notes, &flag),
            );
        });
        assert!(began.elapsed() < steps / 8);
        std::assert_matches!(second.caches[0].outcome, sentinel_cache::Outcome::Hit(_));
    }

    #[test]
    fn publish_uses_the_attempt_cache_budget() {
        const BUDGET: u64 = 1 << 30;

        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("worker"), temp.path().join("ws"));
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("f.lock"), b"locked").unwrap();
        let mut job = job(spec());
        job.cache_budget_bytes = BUDGET;
        let declared = job.spec.pipeline.jobs[0].spec.cache.clone();
        let image = format!("example.test/i@{}", job.digest);
        restore_caches(
            &root,
            &mut job,
            &declared,
            &ws,
            &image,
            None,
            None,
            false,
            &Cancel::default(),
        );
        let huge = fs::File::create(ws.join("vendor/lib")).unwrap();
        huge.set_len(BUDGET / 4 + 1).unwrap();
        let notes = Notes::default();
        let flag: Cancel = Arc::new(AtomicBool::new(false));
        let sealed = publish_caches(
            &root,
            &mut job,
            &Verdict::Passed,
            None,
            true,
            &away(&notes, &flag),
        );

        assert!(sealed.is_empty());
        assert!(matches!(
            job.caches[0].stats.committed,
            Some(sentinel_cache::Committed::Failed(_))
        ));
        assert!(matches!(
            notes.cache_notes.lock().unwrap().as_slice(),
            [CacheNote {
                outcome: CacheOutcome::Failed(_),
                ..
            }]
        ));
    }

    #[test]
    fn a_cache_that_took_too_long_is_left_out_and_the_job_says_so() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("worker"), temp.path().join("ws"));
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("f.lock"), b"locked").unwrap();
        let mut job = job(spec());
        let declared = job.spec.pipeline.jobs[0].spec.cache.clone();
        let image = format!("example.test/i@{}", job.digest);
        restore_caches(
            &root,
            &mut job,
            &declared,
            &ws,
            &image,
            None,
            None,
            false,
            &Cancel::default(),
        );
        fs::write(ws.join("vendor/lib"), b"new").unwrap();
        assert_ne!(stored_caches(&job, &Verdict::Passed), Caches::default());
        let notes = Notes::default();
        let cache_root = root.join(sentinel_cache::CACHE_DIR);
        sentinel_cache::publish::note_too_slow(&job.caches[0].entry_dir(&cache_root));
        skip_slow_caches(&mut job, &Verdict::Passed, &cache_root, &notes);

        assert_eq!(
            stored_caches(&job, &Verdict::Passed),
            Caches::default(),
            "nothing of it is copied out of a microVM"
        );
        let sealed = publish_caches(
            &root,
            &mut job,
            &Verdict::Passed,
            None,
            true,
            &away(&notes, &Cancel::default()),
        );
        assert!(sealed.is_empty());
        let record = cache_record(&job.caches[0], false);
        assert_eq!(record.publish.as_deref(), Some("too_slow"));
    }

    #[test]
    fn a_huge_cache_leaves_a_microvm_last_and_costs_only_itself() {
        let temp = tempfile::tempdir().unwrap();
        let mut job = job(spec());
        let mut other = job_caches(&temp);
        let mut third = job_caches(&temp);
        let mut first = job_caches(&temp);
        (first.name, first.stats.bytes) = ("huge".into(), 1 << 34);
        first.key = "huge".into();
        (other.name, other.stats.bytes) = ("small".into(), 1 << 20);
        third.name = "new".into();
        job.caches = vec![third, first, other];
        assert_eq!(smallest_first(&job, &Verdict::Passed), [2, 1, 0]);

        let notes = Notes::default();
        leave_behind(&mut job, &[1, 0], NotCopied::Late, temp.path(), &notes);
        let publish = |at: usize| cache_record(&job.caches[at], false).publish;
        assert_eq!(publish(1).as_deref(), Some("too_slow"));
        assert_eq!(publish(0).as_deref(), Some("behind_another"));
        assert_eq!(publish(2), None);
        let paused =
            |at: usize| sentinel_cache::publish::too_slow(&job.caches[at].entry_dir(temp.path()));
        assert!(paused(1) && !paused(0) && !paused(2));
        assert_eq!(smallest_first(&job, &Verdict::Passed), [2]);
    }

    /// A cache as a job has it that found none.
    fn job_caches(temp: &tempfile::TempDir) -> sentinel_cache::attach::Attached {
        let (root, ws) = (temp.path().join("worker"), temp.path().join("ws"));
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("f.lock"), b"locked").unwrap();
        let mut job = job(spec());
        let declared = job.spec.pipeline.jobs[0].spec.cache.clone();
        let image = format!("example.test/i@{}", job.digest);
        restore_caches(
            &root,
            &mut job,
            &declared,
            &ws,
            &image,
            None,
            None,
            false,
            &Cancel::default(),
        );
        job.caches.remove(0)
    }

    /// Grants a total and moves nothing: only the size gate in front of the transfer is under test.
    struct Granting(u64);
    impl sentinel_cache::remote::Remote for Granting {
        fn fetch(
            &self,
            need: &sentinel_cache::remote::Need,
            _: Instant,
            sink: &mut dyn sentinel_cache::remote::Sink,
        ) -> std::result::Result<(), sentinel_cache::remote::Refusal> {
            sink.plan(&sentinel_cache::remote::Grant {
                attempt: need.attempt,
                total: self.0,
                offset: 0,
                prefix: [0; 32],
                digest: [1; 32],
            })
        }
        fn offer(
            &self,
            _: &sentinel_cache::remote::Upload,
            _: Instant,
            _: &mut dyn std::io::Read,
        ) -> std::result::Result<[u8; 32], sentinel_cache::remote::Refusal> {
            Err(sentinel_cache::remote::Refusal::Store)
        }
    }

    #[test]
    fn restore_refuses_a_bundle_past_the_attempt_cache_budget() {
        const BUDGET: u64 = 64 << 20;

        let offered = sentinel_cache::remote::max_bundle_bytes(BUDGET) + 1;
        for (budget, want) in [
            (
                BUDGET,
                sentinel_cache::Outcome::Miss(sentinel_cache::Miss::Invalid),
            ),
            // A roomier budget lets the same grant past the size gate; this fake then proves nothing.
            (
                sentinel_cache::gc::DEFAULT_BUDGET_BYTES,
                sentinel_cache::Outcome::Miss(sentinel_cache::Miss::Corrupt),
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let (root, ws) = (temp.path().join("worker"), temp.path().join("ws"));
            fs::create_dir_all(&ws).unwrap();
            fs::write(ws.join("f.lock"), b"locked").unwrap();
            let mut job = job(spec());
            job.cache_budget_bytes = budget;
            let declared = job.spec.pipeline.jobs[0].spec.cache.clone();
            let image = format!("example.test/i@{}", job.digest);
            let source = Granting(offered);
            restore_caches(
                &root,
                &mut job,
                &declared,
                &ws,
                &image,
                Some(&source),
                None,
                false,
                &Cancel::default(),
            );
            assert_eq!(job.caches[0].outcome, want, "budget {budget}");
        }
    }

    /// The job is canceled while its first cache is on the way.
    struct Canceling<'a>(&'a AtomicBool, std::sync::atomic::AtomicU32);

    impl sentinel_cache::remote::Remote for Canceling<'_> {
        fn fetch(
            &self,
            _: &sentinel_cache::remote::Need,
            _: Instant,
            sink: &mut dyn sentinel_cache::remote::Sink,
        ) -> std::result::Result<(), sentinel_cache::remote::Refusal> {
            self.1.fetch_add(1, Ordering::Relaxed);
            assert!(!sink.canceled());
            self.0.store(true, Ordering::Release);
            assert!(sink.canceled());
            Err(sentinel_cache::remote::Refusal::Aborted)
        }
        fn offer(
            &self,
            _: &sentinel_cache::remote::Upload,
            _: Instant,
            _: &mut dyn std::io::Read,
        ) -> std::result::Result<[u8; 32], sentinel_cache::remote::Refusal> {
            Err(sentinel_cache::remote::Refusal::Store)
        }
    }

    #[test]
    fn a_canceled_job_fetches_no_further_cache() {
        let yaml = "schema: 1\non: [push]\njobs:\n  main:\n    image: example.test/i:1\n    cache:\n      - {name: one, key: one, paths: [one]}\n      - {name: two, key: two, paths: [two]}\n    steps: [{id: build, run: make}]\n";
        let source = PinnedSource::new("file:///nowhere", &"a".repeat(40), Some("main")).unwrap();
        let mut job = job(RunSpec::new(source, compile_str(yaml).unwrap()).unwrap());
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("worker"), temp.path().join("ws"));
        fs::create_dir_all(&ws).unwrap();
        let declared = job.spec.pipeline.jobs[0].spec.cache.clone();
        let cancel = Cancel::default();
        let source = Canceling(&cancel, 0.into());
        restore_caches(
            &root,
            &mut job,
            &declared,
            &ws,
            "i",
            Some(&source),
            None,
            false,
            &cancel,
        );
        assert_eq!(source.1.load(Ordering::Relaxed), 1);
        assert_eq!(job.caches.len(), 1);
    }

    #[test]
    fn a_sealed_generation_is_offered_only_when_a_transport_exists() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("worker"), temp.path().join("ws"));
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("f.lock"), b"locked").unwrap();
        let mut job = job(spec());
        let declared = job.spec.pipeline.jobs[0].spec.cache.clone();
        let image = format!("example.test/i@{}", job.digest);
        restore_caches(
            &root,
            &mut job,
            &declared,
            &ws,
            &image,
            None,
            None,
            false,
            &Cancel::default(),
        );
        fs::write(ws.join("vendor/lib"), b"new").unwrap();
        let notes = Notes::default();
        let flag: Cancel = Arc::new(AtomicBool::new(false));
        let sealed = publish_caches(
            &root,
            &mut job,
            &Verdict::Passed,
            None,
            true,
            &away(&notes, &flag),
        );
        let generation = sealed[0].generation.clone();

        offer_caches(&root, &job, &sealed, None, &flag);
        assert!(job.caches[0].stats.committed.is_some());

        let recorder = Arc::new(Recorder::default());
        let transport: &dyn sentinel_cache::remote::Remote = recorder.as_ref();
        offer_caches(&root, &job, &sealed, Some(transport), &flag);
        let offered = recorder.offered.lock().unwrap();
        assert_eq!(offered.len(), 1);
        assert!(offered[0].0.starts_with("deps-"), "{}", offered[0].0);
        let offered_len = offered[0].1;
        drop(offered);

        let attached = &job.caches[0];
        let gen_dir = attached
            .scope
            .entry_dir(
                &root.join(sentinel_cache::CACHE_DIR),
                sentinel_cache::attach::entry_key(attached.scope.class, &attached.key),
            )
            .join(&generation);
        let expected = 40
            + fs::read(gen_dir.join(sentinel_cache::scope::MANIFEST_NAME))
                .unwrap()
                .len() as u64
            + fs::read(gen_dir.join(sentinel_cache::scope::FILES_NAME))
                .unwrap()
                .len() as u64
            + 3;
        assert_eq!(offered_len, expected);
    }

    /// A checkout of `body` committed as `src`, and a job that keeps `vendor` and `target` for it.
    fn built(temp: &Path, ws: &str, body: &str) -> PathBuf {
        let git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(dir)
                .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{args:?}: {out:?}");
        };
        let origin = temp.join("origin");
        if !origin.exists() {
            fs::create_dir(&origin).unwrap();
            git(&origin, &["init", "-q", "."]);
            fs::write(origin.join("f.lock"), b"locked").unwrap();
        }
        fs::write(origin.join("src"), body).unwrap();
        git(&origin, &["add", "-A"]);
        git(&origin, &["commit", "-q", "--allow-empty", "-m", "x"]);
        git(temp, &["clone", "-q", "origin", ws]);
        temp.join(ws)
    }

    #[test]
    fn a_changed_source_is_newer_than_every_restored_output_and_an_unchanged_one_is_not() {
        const TICK: Duration = Duration::from_millis(50);
        let yaml = "schema: 1\non: [push]\njobs:\n  main:\n    image: example.test/i:1\n    cache:\n      - {name: out, class: compiler, key: \"out-${{ hash_files('f.lock') }}\", paths: [target]}\n      - {name: deps, key: \"deps-${{ hash_files('f.lock') }}\", paths: [vendor]}\n    steps: [{id: build, run: make}]\n";
        let spec = RunSpec::new(
            PinnedSource::new("file:///nowhere", &"a".repeat(40), Some("main")).unwrap(),
            compile_str(yaml).unwrap(),
        )
        .unwrap();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("worker");
        let mut job = job(spec);
        let declared = job.spec.pipeline.jobs[0].spec.cache.clone();
        let image = format!("example.test/i@{}", job.digest);
        let (notes, flag) = (Notes::default(), Cancel::default());
        let time = |ws: &Path, rel: &str| fs::metadata(ws.join(rel)).unwrap().modified().unwrap();
        let mut run = |ws: &str, body: &str, build: bool, publish: &[Class]| {
            let began = SystemTime::now();
            let ws = built(temp.path(), ws, body);
            restore_caches(
                &root,
                &mut job,
                &declared,
                &ws,
                &image,
                None,
                None,
                false,
                &Cancel::default(),
            );
            let names: Vec<_> = job.caches.iter().map(|c| c.name.as_str()).collect();
            assert_eq!(names, ["out", "deps"], "declaration order is kept");
            let mut checkout = date_sources(&job.caches, &ws).unwrap();
            renew_sources(&job.caches, &ws, Some(&mut checkout), began).unwrap();
            std::thread::sleep(TICK);
            if build {
                fs::write(ws.join("vendor/lib"), body).unwrap();
                fs::write(ws.join("target/app"), body).unwrap();
            }
            job.caches.retain(|c| publish.contains(&c.scope.class));
            let sources = Some(checkout.finish(&ws));
            publish_caches(
                &root,
                &mut job,
                &Verdict::Passed,
                sources,
                true,
                &away(&notes, &flag),
            );
            std::thread::sleep(TICK);
            ws
        };
        let both = [Class::Compiler, Class::Dependencies];

        run("cold", "v1", true, &both);
        let ws = run("unchanged", "v1", false, &both);
        assert!(time(&ws, "src") < time(&ws, "target/app"), "stays warm");
        assert!(time(&ws, "vendor/lib") <= time(&ws, "target/app"));

        let ws = run("edited", "v2", true, &[Class::Compiler]);
        assert!(time(&ws, "src") < time(&ws, "target/app"), "just rebuilt");
        assert_eq!(fs::read(ws.join("target/app")).unwrap(), b"v2");

        // The dependencies of that build were never sealed, so what is restored is not what it was built with.
        let ws = run("other-dependencies", "v2", false, &[]);
        assert_eq!(fs::read(ws.join("vendor/lib")).unwrap(), b"v1");
        assert!(time(&ws, "vendor/lib") > time(&ws, "target/app"));
        assert!(time(&ws, "src") > time(&ws, "vendor/lib"));

        let ws = run("reverted", "v1", false, &[]);
        assert!(time(&ws, "src") > time(&ws, "target/app"), "is built again");
    }

    /// What is restored can be younger than the checkout: from a job that still ran then, or from a machine whose clock
    /// is ahead. And BusyBox compares whole seconds, so that output of just before looks as new as the checkout.
    #[test]
    fn a_changed_source_is_newer_than_what_was_built_after_its_checkout() {
        let second = |ws: &Path, rel: &str| {
            use std::os::unix::fs::MetadataExt;
            fs::symlink_metadata(ws.join(rel)).unwrap().mtime()
        };
        for class in ["compiler", "dependencies"] {
            for ahead in [-100, 0, 10, 1_200] {
                let temp = tempfile::tempdir().unwrap();
                let root = temp.path().join("worker");
                let yaml = format!(
                    "schema: 1\non: [push]\njobs:\n  main:\n    image: example.test/i:1\n    cache:\n      - {{name: out, class: {class}, key: \"out-${{{{ hash_files('f.lock') }}}}\", paths: [target]}}\n    steps: [{{id: build, run: make}}]\n"
                );
                let spec = RunSpec::new(
                    PinnedSource::new("file:///nowhere", &"a".repeat(40), Some("main")).unwrap(),
                    compile_str(&yaml).unwrap(),
                )
                .unwrap();
                let mut job = job(spec);
                let declared = job.spec.pipeline.jobs[0].spec.cache.clone();
                let image = format!("example.test/i@{}", job.digest);
                let (notes, flag) = (Notes::default(), Cancel::default());
                let restore = |job: &mut Job, ws: &Path, began| {
                    restore_caches(&root, job, &declared, ws, &image, None, None, false, &flag);
                    let mut checkout = date_sources(&job.caches, ws);
                    renew_sources(&job.caches, ws, checkout.as_mut(), began).unwrap();
                    checkout
                };

                let first = built(temp.path(), "first", "v1");
                let checkout = restore(&mut job, &first, SystemTime::now());
                let into_second = |at: SystemTime| {
                    at.duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .subsec_millis()
                };
                while !(200..600).contains(&into_second(SystemTime::now())) {
                    std::thread::sleep(Duration::from_millis(10));
                }
                let began = SystemTime::now();
                let later = built(temp.path(), "later", "v2");
                std::os::unix::fs::symlink("src", later.join("link")).unwrap();
                fs::write(first.join("target/app"), "v1").unwrap();
                let written = match u64::try_from(ahead) {
                    Ok(ahead) => SystemTime::now() + Duration::from_millis(ahead),
                    Err(_) => began - Duration::from_millis(100),
                };
                for dated in ["target/app", "target"] {
                    let dated = fs::File::open(first.join(dated)).unwrap();
                    dated.set_modified(written).unwrap();
                }
                let sources = checkout.map(|c| c.finish(&first));
                publish_caches(
                    &root,
                    &mut job,
                    &Verdict::Passed,
                    sources,
                    true,
                    &away(&notes, &flag),
                );

                let checkout = restore(&mut job, &later, began);
                let case = format!("{class}, {ahead} ms ahead");
                assert_eq!(fs::read(later.join("target/app")).unwrap(), b"v1", "{case}");
                for new in ["src", "link", ".git/HEAD"] {
                    let (source, output) = (second(&later, new), second(&later, "target/app"));
                    assert!(source > output, "{case}: {new} {source} {output}");
                }
                let unchanged = second(&later, "f.lock") <= second(&later, "target/app");
                assert_eq!(unchanged, class == "compiler", "{case}");
                let now = SystemTime::now();
                assert!(fs::metadata(later.join("src")).unwrap().modified().unwrap() <= now);

                // The new time is on record, so the next build of the same source has nothing to do.
                if let Some(checkout) = checkout {
                    let sources = checkout.finish(&later);
                    assert!(sources.files.iter().all(|s| s.mtime != 0), "{case}");
                }
            }
        }
    }

    #[test]
    fn only_a_cache_that_is_stored_is_brought_back() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("worker"), temp.path().join("ws"));
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("f.lock"), b"locked").unwrap();
        let mut job = job(spec());
        let declared = job.spec.pipeline.jobs[0].spec.cache.clone();
        restore_caches(
            &root,
            &mut job,
            &declared,
            &ws,
            "example.test/i",
            None,
            None,
            false,
            &Cancel::default(),
        );
        let mounted = job.caches[0].targets.iter().find(|t| t.mount).unwrap();
        let mounted = mounted.dir.clone();
        let failed = Verdict::Failed(FailureClass::CommandFailed, String::new());
        assert_eq!(
            stored_caches(&job, &Verdict::Passed),
            Caches {
                views: vec!["vendor".into()],
                mounts: vec![mounted.clone()],
            }
        );
        assert_eq!(stored_caches(&job, &failed), Caches::default());
        // What its tools check themselves is stored after a failed command too.
        job.caches[0].scope.class = Class::Compiler;
        assert_eq!(stored_caches(&job, &failed).mounts, [mounted]);
    }

    #[test]
    fn a_failed_job_seals_no_dependencies() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("worker"), temp.path().join("ws"));
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("f.lock"), b"locked").unwrap();
        let mut job = job(spec());
        let declared = job.spec.pipeline.jobs[0].spec.cache.clone();
        let image = format!("example.test/i@{}", job.digest);
        restore_caches(
            &root,
            &mut job,
            &declared,
            &ws,
            &image,
            None,
            None,
            false,
            &Cancel::default(),
        );
        fs::write(ws.join("vendor/lib"), b"half an install").unwrap();
        let (notes, flag) = (Notes::default(), Cancel::default());
        let failed = Verdict::Failed(FailureClass::CommandFailed, String::new());
        assert!(
            publish_caches(&root, &mut job, &failed, None, true, &away(&notes, &flag)).is_empty()
        );
        restore_caches(
            &root,
            &mut job,
            &declared,
            &ws,
            &image,
            None,
            None,
            false,
            &Cancel::default(),
        );
        assert_eq!(
            job.caches[0].outcome,
            sentinel_cache::Outcome::Miss(sentinel_cache::Miss::Absent)
        );
    }

    #[test]
    fn a_hit_that_paid_full_copy_records_the_flag() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("worker"), temp.path().join("ws"));
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("f.lock"), b"locked").unwrap();
        let mut job = job(spec());
        let declared = job.spec.pipeline.jobs[0].spec.cache.clone();
        let image = format!("example.test/i@{}", job.digest);
        restore_caches(
            &root,
            &mut job,
            &declared,
            &ws,
            &image,
            None,
            None,
            false,
            &Cancel::default(),
        );
        let attached = &mut job.caches[0];
        attached.outcome = sentinel_cache::Outcome::Hit(Box::new(sentinel_cache::Hit {
            manifest: sentinel_cache::Manifest::writing(
                &attached.scope,
                &attached.key,
                attached.compat.clone(),
                attached.paths(),
            ),
            bytes: 100,
        }));
        attached.stats.reflink = true;
        attached.stats.bytes = 100;
        attached.stats.copied_bytes = 100;
        assert_eq!(
            attached.costly_hit(),
            Some(sentinel_cache::Costly::CopiedAll)
        );
        let record = cache_record(attached, attached.costly_hit().is_some());
        assert!(record.costly_hit);
        assert_eq!(record.outcome, "hit");
    }

    fn spec_compiler() -> RunSpec {
        let yaml = "schema: 1\non: [push]\njobs:\n  main:\n    image: example.test/i:1@sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n    resources: { cpu: 1, memory: 128MiB }\n    cache:\n      - name: cc\n        class: compiler\n        key: cc-normal-${{ hash_files('f.lock') }}\n        paths: [ccache]\n    steps: [{ id: build, run: 'cc -c a.c' }, { id: test, run: './run-tests' }]\n";
        RunSpec::new(
            PinnedSource::new("file:///nowhere", &"a".repeat(40), Some("main")).unwrap(),
            compile_str(yaml).unwrap(),
        )
        .unwrap()
    }

    fn seal_compiler(
        root: &Path,
        job: &Job,
        ws: &Path,
        decl: &sentinel_pipeline::schema::Cache,
        files: &[(&str, &[u8])],
    ) {
        use sentinel_cache::{
            manifest::{DirEntry, FileEntry, FilesBlob, Manifest},
            scope::{self, Os, Platform, Scope},
        };
        let platform = Platform {
            os: Os::Linux,
            arch: if cfg!(target_arch = "aarch64") {
                Arch::Aarch64
            } else {
                Arch::X86_64
            },
        };
        let image = format!("example.test/i@{}", job.digest);
        let scope = Scope::new(
            job.context.tenant,
            job.context.repo,
            decl.class,
            job.context.trust,
            platform,
            Scope::toolchain_digest(image.as_bytes()),
            &decl.name,
        )
        .unwrap();
        let context = WorkerContext::new(&job.context, &job.spec, ws);
        let key = decl
            .key
            .render(&context, sentinel_cache::attach::MAX_KEY_BYTES)
            .unwrap();
        let compat = sentinel_cache::attach::declared_compat(decl, &key, platform);
        let cache_root = root.join(sentinel_cache::attach::ROOT_DIR);
        let entry = scope.entry_dir(
            &cache_root,
            sentinel_cache::attach::entry_key(decl.class, &key),
        );
        let name = scope::gen_name(1_700_000_000_000, 0x00ab_cdef);
        let gdir = entry.join(&name);
        let mut entries = Vec::new();
        let mut total = 0u64;
        for (rel, body) in files {
            let path = gdir.join("payload/0").join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, body).unwrap();
            entries.push(FileEntry {
                path: format!("payload/0/{rel}"),
                size: body.len() as u64,
                digest: Scope::toolchain_digest(body),
                mode: 0o644,
                mtime: 0,
            });
            total += body.len() as u64;
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        let dirs = ["payload/0", "payload/0/obj"].map(|path| DirEntry {
            path: path.to_owned(),
            mtime: 0,
        });
        let blob = FilesBlob {
            entries,
            dirs: dirs.into(),
            ..FilesBlob::default()
        };
        fs::write(gdir.join(scope::FILES_NAME), blob.encode()).unwrap();
        let mut manifest = Manifest::writing(
            &scope,
            &key,
            compat,
            sentinel_cache::attach::paths_digest(decl.paths.iter().map(String::as_str)),
        );
        manifest.bytes = total;
        manifest.files = blob.entries.len() as u32;
        manifest.files_digest = blob.digest();
        manifest.seal(sentinel_core::UnixMillis(1_700_000_000_001));
        fs::write(gdir.join(scope::MANIFEST_NAME), manifest.encode()).unwrap();
        fs::write(entry.join(scope::CURRENT_NAME), format!("{name}\n")).unwrap();
    }

    fn attached_with(
        outcome: sentinel_cache::Outcome,
        stats: sentinel_cache::Stats,
    ) -> sentinel_cache::attach::Attached {
        use sentinel_cache::{
            Scope,
            scope::{Os, Platform},
        };
        let platform = Platform {
            os: Os::Linux,
            arch: if cfg!(target_arch = "aarch64") {
                Arch::Aarch64
            } else {
                Arch::X86_64
            },
        };
        let scope = Scope::new(
            sentinel_core::TenantId::new(),
            RepoId::new(),
            sentinel_protocol::cache::Class::Compiler,
            Trust::Protected,
            platform,
            Scope::toolchain_digest(b"image"),
            "cc",
        )
        .unwrap();
        let compat = sentinel_cache::manifest::Compat::Compiler {
            flags: String::new(),
        };
        sentinel_cache::attach::Attached {
            name: "cc".to_owned(),
            key: "cc-normal-ab".to_owned(),
            generation: None,
            outcome,
            refused: false,
            basis: Default::default(),
            at: None,
            keeps: false,
            newest: None,
            targets: Vec::new(),
            finished: false,
            lease: None,
            scope,
            compat,
            stats,
        }
    }

    #[test]
    fn a_hydration_reports_what_the_transfer_cost_and_a_local_hit_reports_none() {
        let remote = sentinel_cache::Stats {
            files: 12,
            bytes: 4_096,
            lookup_ns: Some(7),
            remote_ns: Some(1_500_000),
            remote_bytes: 2_048,
            remote_from: Some(1_024),
            ..sentinel_cache::Stats::default()
        };
        let record = cache_record(
            &attached_with(
                sentinel_cache::Outcome::Miss(sentinel_cache::Miss::Absent),
                remote,
            ),
            false,
        );
        assert_eq!(record.outcome, "absent");
        assert_eq!(record.remote_ns, Some(1_500_000));
        assert_eq!(record.remote_bytes, 2_048);
        assert_eq!(record.remote_from, Some(1_024));

        // A transfer that ran and did not finish reports its cost too: that is the case the pilots record.
        let aborted = sentinel_cache::Stats {
            remote_ns: Some(900_000),
            remote_bytes: 512,
            ..sentinel_cache::Stats::default()
        };
        let record = cache_record(
            &attached_with(
                sentinel_cache::Outcome::Miss(sentinel_cache::Miss::Unavailable),
                aborted,
            ),
            false,
        );
        assert_eq!(record.outcome, "unavailable");
        assert_eq!(record.remote_ns, Some(900_000));
        assert_eq!(record.remote_bytes, 512);
        assert_eq!(record.remote_from, None);

        let local = cache_record(
            &attached_with(
                sentinel_cache::Outcome::Miss(sentinel_cache::Miss::Absent),
                sentinel_cache::Stats::default(),
            ),
            false,
        );
        assert_eq!(local.remote_ns, None);
        assert_eq!(local.remote_bytes, 0);
        assert_eq!(local.remote_from, None);
    }

    #[test]
    fn a_cache_hit_restores_bytes_and_never_touches_the_step_plan() {
        let temp = tempfile::tempdir().unwrap();
        let (root, ws) = (temp.path().join("worker"), temp.path().join("ws"));
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("f.lock"), b"locked").unwrap();
        let mut job = job(spec_compiler());
        let declared = job.spec.pipeline.jobs[0].spec.cache.clone();
        let image = format!("example.test/i@{}", job.digest);
        seal_compiler(&root, &job, &ws, &declared[0], &[("obj/a.o", b"object")]);

        let mounts = restore_caches(
            &root,
            &mut job,
            &declared,
            &ws,
            &image,
            None,
            None,
            false,
            &Cancel::default(),
        );

        assert_eq!(job.caches.len(), 1);
        let attached = &job.caches[0];
        assert!(
            matches!(attached.outcome, sentinel_cache::Outcome::Hit(_)),
            "the sealed stem must serve the moved tail: {:?}",
            attached.outcome
        );
        assert_eq!(
            fs::read(ws.join("ccache/obj/a.o")).unwrap(),
            b"object",
            "the hit materialized real bytes into the job's view"
        );
        assert!(mounts.is_empty(), "a relative path needs no bind mount");
        assert_eq!(job.spec, spec_compiler());
        let steps = &job.spec.pipeline.jobs[0].spec.steps;
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].id, "build");
        assert_eq!(steps[1].id, "test");
    }
}
