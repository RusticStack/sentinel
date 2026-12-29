use std::fmt;

use serde::{Deserialize, Serialize};

use sentinel_protocol::{cache::Class, handoff::in_git_dir};

use crate::{
    expr::{Expr, Part, Phase, Template, Value},
    input::{
        InputKind, InputSpec, InputValue, Inputs, MAX_CHOICE_BYTES, MAX_CHOICE_VALUES,
        MAX_INPUT_DESCRIPTION_BYTES, MAX_INPUT_STRING_BYTES, MAX_INPUTS, valid_input_name,
    },
    paths::{MAX_PATH_PATTERN_BYTES, MAX_PATH_PATTERNS},
    permissions::{Access, Permission, Scope, TOKEN_VARIABLES},
    policy::{MAX_REF_PATTERN_BYTES, MAX_REF_PATTERNS, RefFilter, Triggers, valid_pattern},
    yaml::Node,
};

pub const SCHEMA_VERSION: i64 = 1;

pub const MAX_PIPELINES: usize = 16;
pub const MAX_JOBS: usize = 64;
pub const MAX_STEPS_PER_JOB: usize = 64;
pub const MAX_NEEDS: usize = 32;
pub const MAX_ENV_VARS: usize = 64;
pub const MAX_SERVICE_VARIABLE_BYTES: usize = 32 << 10;
pub const MAX_CACHES: usize = 8;
pub const MAX_ARTIFACTS: usize = 8;
pub const MAX_PATHS: usize = 32;
pub const MAX_LABELS: usize = 8;
pub const MAX_CHECKOUTS: usize = 8;
pub const MAX_CHECKOUT_DEPTH: u32 = 10_000;
/// A repository's name in its tenant, as the API stores it.
pub const MAX_REPO_NAME_BYTES: usize = 256;
pub const MAX_SECRETS: usize = 16;
pub const MAX_LOCKS: usize = 4;
pub const MAX_LOCK_NAME_BYTES: usize = 128;
/// A job's matrix: at most four axes of at most sixteen values each, and at most thirty-two
/// combinations — each cell is a job of its own, with its own container, budget and check. Past the
/// bound the document is refused, never truncated. Not `workflow::MAX_MATRIX_AXES`: that bounds what
/// the analyzer will inventory in a GitHub workflow, never what Sentinel will run.
pub const MAX_AXES: usize = 4;
pub const MAX_AXIS_VALUES: usize = 16;
pub const MAX_CELLS_PER_JOB: usize = 32;
/// What the axes may multiply to before `exclude` takes combinations away.
pub const MAX_COMBINATIONS: usize = 256;
/// One declared matrix value, before it renders into a job name, check name or container image.
pub const MAX_MATRIX_VALUE_BYTES: usize = 64;
/// The services one job may have beside it, and how long one may take to answer its health check.
pub const MAX_SERVICES: usize = 8;
pub const MAX_SERVICE_ARGUMENTS: usize = 64;
/// What a job may ask before it goes on, and how long it waits for the answer.
pub const MAX_ASK_BYTES: usize = 200;
pub const DEFAULT_APPROVAL_SECS: u64 = 7 * 24 * 60 * 60;
pub const MAX_APPROVAL_SECS: u64 = 30 * 24 * 60 * 60;
pub const MAX_SERVICE_SECS: u64 = 10 * 60;
pub const DEFAULT_SERVICE_SECS: u64 = 60;
pub const MAX_REUSE_INPUTS: usize = 16;
pub const MAX_REUSE_PATHS: usize = 8;
pub const MAX_RUN_BYTES: usize = 4096;
pub const MAX_ID_BYTES: usize = 64;
pub const MAX_CLASS_NAME: usize = 32;
pub const MAX_TIMEOUT_SECS: u64 = 24 * 60 * 60;
pub const DEFAULT_JOB_TIMEOUT_SECS: u64 = 60 * 60;
/// How long a job waits for an external resource it declares no `wait` for.
pub const DEFAULT_LOCK_WAIT_SECS: u64 = 10 * 60;
/// The outputs one step may declare, and the most a job's steps may declare together.
pub const MAX_STEP_OUTPUTS: usize = 8;
pub const MAX_JOB_OUTPUTS: usize = 8;
pub const MAX_OUTPUTS: usize = 16;
pub const MAX_OUTPUT_NAME_BYTES: usize = MAX_ID_BYTES;
/// The bytes one declared output value may hold once the step wrote it.
pub const MAX_OUTPUT_BYTES: usize = 1024;
/// The artifacts one job may take from the jobs it needs.
pub const MAX_HANDOFF: usize = 8;
/// What the steps that run after a failure get together, when less of the job's own time is left.
pub const AFTER_FAILURE_SECS: u64 = 10 * 60;
/// A finalizer's own bound, independent of the job's timeout.
pub const MAX_FINALIZE_SECS: u64 = 5 * 60;
pub const DEFAULT_FINALIZE_SECS: u64 = 60;
/// The `when` value that publishes an artifact behind a named step: `step:<id>`.
pub const STEP_TRIGGER_PREFIX: &str = "step:";

/// The workspace directory the worker owns (`sentinel_cache::attach::PRIVATE_DIR`): cache views live in it,
/// so no declared outcome may name it.
pub const PRIVATE_WORKSPACE_DIR: &str = ".sentinel-cache";
/// Where a job has its workspace.
const WORKSPACE: &str = "/workspace";

/// One pipeline of a document: what `on:`/`concurrency:`/`jobs:` state at the top level, or one
/// entry of `pipelines:`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pipeline {
    pub on: Triggers,
    pub concurrency: Option<Concurrency>,
    pub inputs: Inputs,
    /// The files whose change this pipeline is about; empty means any.
    pub paths: Vec<String>,
    pub jobs: Vec<(String, DeclaredJob)>,
}

/// A job as the document declares it: the job itself and the matrix it expands over.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredJob {
    pub job: Job,
    /// Empty means the job is one job. Otherwise the pipeline expands it into one job per combination,
    /// and `matrix.<axis>` inside the job reads the combination's value.
    pub matrix: Matrix,
}

/// The combinations a job runs over: every one of the axes' values, without those `exclude` matches, and then one
/// for each entry of `include`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Matrix {
    /// Every name `matrix.<name>` reads. Without axes of its own a matrix has those its `include` names, and no
    /// values here.
    pub axes: Vec<MatrixAxis>,
    /// Whole combinations, in the order of the axes.
    pub include: Vec<Vec<Value>>,
    /// Each takes away the combinations that have all of these values.
    pub exclude: Vec<Vec<(String, Value)>>,
}

impl Matrix {
    pub fn is_empty(&self) -> bool {
        self.axes.is_empty()
    }

    /// The axes with every value they take anywhere, which is what an expression is checked against.
    fn values(&self) -> Vec<MatrixAxis> {
        let mut axes = self.axes.clone();
        for combination in &self.include {
            for (axis, value) in axes.iter_mut().zip(combination) {
                axis.values.push(value.clone());
            }
        }
        axes
    }
}

/// One axis of a job's matrix: the name `matrix.<name>` reads, and the values it takes, in the order
/// the document states them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixAxis {
    pub name: String,
    pub values: Vec<Value>,
}

/// Everything one `.sentinel.yml` declares: the unnamed pipeline of schema 1, and any named ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Document {
    pub default: Option<Pipeline>,
    /// Ascending by name, so compilation and identity never depend on declaration order.
    pub named: Vec<(String, Pipeline)>,
}

impl Document {
    pub fn is_empty(&self) -> bool {
        self.default.is_none() && self.named.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Concurrency {
    pub group: Template,
    pub cancel_in_progress: bool,
}

/// One named external resource — a database, a staging host, a device — a job needs to itself.
///
/// This is not a concurrency group. A group orders the runs of one repository and lets a younger run
/// supersede an older one; a lock holds a thing outside Sentinel for one job at a time, across every
/// repository of the tenant, and it is released when the attempt holding it ends, is cancelled or
/// lets its lease lapse.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lock {
    pub name: String,
    /// How long the job may wait for the resource before it fails naming it.
    pub wait_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Job {
    pub image: String,
    pub needs: Vec<String>,
    pub condition: Option<Expr>,
    /// The files whose change this job is about; empty means any.
    pub paths: Vec<String>,
    pub runs_on: RunsOn,
    pub resources: Resources,
    pub timeout_secs: u64,
    pub env: Vec<(String, Template)>,
    pub workdir: Option<String>,
    pub steps: Vec<Step>,
    pub cache: Vec<Cache>,
    pub artifacts: Vec<Artifact>,
    /// Named things outside Sentinel this job needs to itself while it runs. Not in the encoded spec: the store writes
    /// one `job_locks` row per resource when it creates the run, and no worker has to understand a lock.
    #[serde(skip)]
    pub locks: Vec<Lock>,
    /// The steps may run again after an infrastructure fault cut them off or lost their result. Kept as `locks` are:
    /// only the store reads it.
    #[serde(skip)]
    pub repeatable: bool,
    /// A failure of the job does not fail the run. Kept as `locks` are: only the store reads it.
    #[serde(skip)]
    pub may_fail: bool,
    /// Somebody has to let the job go on before it is queued. Kept as `locks` are: only the store reads it.
    #[serde(skip)]
    pub approval: Option<Approval>,
    /// The job has a Docker engine of its own. It then runs in a microVM: `runs_on` says so whatever the document did.
    pub docker: bool,
    /// Values never appear in YAML; the worker injects a secret only if the repository was granted it.
    pub secrets: Vec<String>,
    /// Never exposed to a step: it authorizes only this job's image pull.
    pub registry_auth: Option<String>,
    /// What the job's GitHub token may do, ascending by scope. Empty: the job gets no token.
    pub permissions: Vec<Permission>,
    /// The step outputs other jobs may read, each declared by one of this job's steps.
    pub outputs: Vec<String>,
    pub handoff: Vec<Handoff>,
    /// Runs once the job's steps have ended; it cannot change the verdict.
    pub finalize: Option<Finalize>,
    /// How much history of the run's own repository the job's checkout needs.
    pub history: History,
    /// The run's own checkout includes its submodules.
    pub submodules: Option<Submodules>,
    /// Files the repository keeps in Git LFS have their content.
    pub lfs: bool,
    /// Additional repositories fetched into the workspace beside the run's own checkout.
    pub checkouts: Vec<Checkout>,
    /// Opt-in task-result reuse. Absent, the job always executes.
    pub reuse: Option<Reuse>,
    /// Containers that run beside the job, reached by name. A job with any states container isolation.
    pub services: Vec<Service>,
}

/// The question a job waits on until a person answers it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub ask: String,
    pub by: Approvers,
    /// Whoever caused the run may not answer.
    pub not_author: bool,
    /// How long it may stay without an answer before the job ends.
    pub timeout_secs: u64,
}

/// Who may answer: everybody who may run the repository's jobs, or of those only the organization's administrators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approvers {
    Members,
    Admins,
}

impl Approvers {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Members => "members",
            Self::Admins => "admins",
        }
    }
}

/// A server a job needs while it runs, such as a database, in a container of its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    /// The host name the job reaches it by.
    pub name: String,
    pub image: String,
    pub env: Vec<(String, String)>,
    /// What the image starts with instead of its own command; its entry point stays. Empty for the image's own.
    pub command: Vec<String>,
    /// A shell command in the service's container that succeeds once it can be used. Without one it counts as ready
    /// when it has started.
    pub ready: Option<String>,
    /// How long it may take until then.
    pub timeout_secs: u64,
}

/// A job's opt-in to reusing its own result. The key covers every declared input, the command, the declared
/// environment, the resolved image digest and the toolchain identity, so editing anything the pipeline
/// declares for the job changes the key; anything it does not declare is refused by the loader rather than
/// guessed at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reuse {
    /// `hash_files` patterns: the job's declared inputs, by digest.
    pub inputs: Vec<String>,
    /// Workspace trees the job's result consists of, captured recursively. Not the `outputs` values a step
    /// writes and a dependent job reads: those are text, and a job that declares either cannot opt in.
    pub paths: Vec<String>,
}

/// How much history a checkout fetches: the pinned tree alone, the whole reachable past, or a bounded depth.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum History {
    #[default]
    Shallow = 0,
    Full = 1,
    Depth(u32) = 2,
}

impl History {
    /// The `--depth` value Git is given, or `None` for the whole history.
    pub const fn depth(self) -> Option<u32> {
        match self {
            History::Shallow => Some(1),
            History::Full => None,
            History::Depth(n) => Some(n),
        }
    }

    /// The value the source manifest and the HTTP contract state: `shallow`, `full`, or the depth.
    pub fn label(self) -> String {
        match self {
            History::Shallow => "shallow".to_owned(),
            History::Full => "full".to_owned(),
            History::Depth(n) => n.to_string(),
        }
    }
}

/// One repository a job fetches into its workspace. The run's own repository is the implicit primary
/// checkout at the workspace root; every other checkout states where it lands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkout {
    /// The repository's name among the run's tenant's repositories. It can never name a remote.
    pub repo: String,
    /// Destination inside the workspace, a normalised relative path.
    pub path: String,
    /// The branch or tag whose commit the checkout resolves.
    pub ref_name: String,
    pub history: History,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Submodules {
    /// Repositories of the run's tenant whose own access fetches the submodules at their addresses. Every other
    /// submodule is fetched without a credential.
    pub private: Vec<String>,
}

impl Job {
    /// The repositories of the run's tenant the job reads besides its own, with every one it checks out first.
    pub fn repositories(&self) -> impl Iterator<Item = &String> {
        let private = self.submodules.iter().flat_map(|s| &s.private);
        self.checkouts.iter().map(|c| &c.repo).chain(private)
    }

    /// Every variable the job declares, for itself, for a step and for its finalizer.
    pub fn declared_env(&self) -> impl Iterator<Item = &(String, Template)> {
        self.env
            .iter()
            .chain(self.steps.iter().flat_map(|step| &step.env))
            .chain(self.finalize.iter().flat_map(|finalize| &finalize.env))
    }

    /// Whether a variable of the job takes its value from the run.
    pub fn reads_run_values(&self) -> bool {
        self.declared_env()
            .any(|(_, value)| value.literal().is_none())
    }

    pub fn requires_secret_delivery(&self) -> bool {
        self.registry_auth.is_some()
            || !self.permissions.is_empty()
            || self
                .steps
                .iter()
                .any(|step| !step.secrets.is_empty() || !step.secret_files.is_empty())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunsOn {
    pub arch: Option<Arch>,
    pub labels: Vec<String>,
    /// `None` keeps the pre-microVM meaning: Linux, on whatever executor the worker runs.
    pub os: Option<Os>,
    pub isolation: Option<Isolation>,
}

impl RunsOn {
    /// Whether the job states an OS or isolation; such a job needs a worker that advertises them.
    pub fn states_runtime(&self) -> bool {
        self.os.is_some() || self.isolation.is_some()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Os {
    Linux = 0,
    Windows = 1,
}

impl Os {
    pub const fn as_str(self) -> &'static str {
        match self {
            Os::Linux => "linux",
            Os::Windows => "windows",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Isolation {
    Container = 0,
    Microvm = 1,
    Native = 2,
}

impl Isolation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Isolation::Container => "container",
            Isolation::Microvm => "microvm",
            Isolation::Native => "native",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Arch {
    Amd64 = 0,
    Arm64 = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resources {
    pub cpu_millis: u32,
    pub memory_bytes: u64,
    pub disk_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    pub id: String,
    pub run: String,
    pub condition: Option<Expr>,
    pub shell: Shell,
    pub env: Vec<(String, Template)>,
    pub secrets: Vec<String>,
    pub secret_files: Vec<SecretFile>,
    pub workdir: Option<String>,
    pub timeout_secs: Option<u64>,
    /// When the step fails the job goes on, and ends as an allowed failure instead of passed.
    pub may_fail: bool,
    /// Names this step writes into its output file; each value is bounded and plain text.
    pub outputs: Vec<String>,
}

/// A bounded step that runs when the job ends, on the attempt's own container and workspace. It cannot change the
/// verdict: what it does is an annotation on the attempt's record, and nothing else.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finalize {
    pub run: String,
    pub shell: Shell,
    pub env: Vec<(String, Template)>,
    pub workdir: Option<String>,
    pub timeout_secs: u64,
}

/// An artifact of an earlier job, taken into this job's workspace before its steps run. The bytes are the
/// producer's own publication, verified against its digests; no copy of the artifact is made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handoff {
    /// The job that published it; it must be one of this job's `needs`.
    pub from: String,
    pub artifact: String,
    /// The workspace directory the entries are placed under, each with its whole path; the workspace itself without one.
    pub into: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFile {
    pub name: String,
    pub path: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Shell {
    #[default]
    Sh = 0,
    Bash = 1,
    /// Windows PowerShell, which every Windows has.
    Powershell = 2,
    /// PowerShell 7 and newer.
    Pwsh = 3,
}

/// What a Windows job's `image` holds. Its machine is started from what the worker's operator built, which no registry has;
/// pinned already, so nobody asks one.
pub const WINDOWS_IMAGE: &str =
    "windows@sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// A job's `image` for people.
pub fn shown_image(image: &str) -> &str {
    if image == WINDOWS_IMAGE {
        "windows"
    } else {
        image
    }
}

/// The shell a step or a finalizer names, or its system's own.
fn shell(path: &str, node: Option<&Node>, os: Option<Os>) -> Result<Shell> {
    let windows = os == Some(Os::Windows);
    let stated = node.map(|n| expect_str(path, n, 16)).transpose()?;
    let expected = if windows {
        "expected powershell, pwsh or bash: this job runs on Windows"
    } else {
        "expected sh or bash"
    };
    Ok(match (stated, windows) {
        (None, false) | (Some("sh"), false) => Shell::Sh,
        (None, true) | (Some("powershell"), true) => Shell::Powershell,
        (Some("pwsh"), true) => Shell::Pwsh,
        (Some("bash"), _) => Shell::Bash,
        _ => return Err(err(path, SchemaErrorKind::Invalid(expected.into()))),
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cache {
    pub name: String,
    pub class: Class,
    pub key: Template,
    pub paths: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub name: String,
    pub paths: Vec<String>,
    pub when: ArtifactWhen,
    pub retain_secs: u64,
    pub required: bool,
    /// The deployment's retention class, by name; `None` takes the deployment's default class.
    pub class: Option<String>,
}

impl Artifact {
    /// What every job may publish without declaring it: the summaries its steps wrote.
    pub fn step_summaries() -> Self {
        Self {
            name: sentinel_protocol::step_summary::ARTIFACT.to_owned(),
            paths: vec!["*.md".to_owned()],
            when: ArtifactWhen::Always,
            retain_secs: sentinel_protocol::step_summary::RETAIN_SECS,
            required: false,
            class: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ArtifactWhen {
    #[default]
    Success = 0,
    Failure = 1,
    Always = 2,
    /// Publishes at the end of this step, by its index in the job, while later steps keep running. The loader
    /// resolves the declared step id here, so an artifact can only name a step the job has.
    Step(u8) = 3,
}

impl ArtifactWhen {
    /// The step this artifact publishes behind, if it is not matched against the job's verdict.
    pub const fn step(self) -> Option<u8> {
        match self {
            ArtifactWhen::Step(index) => Some(index),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourcePolicy {
    pub default: Resources,
    pub min: Resources,
    pub max: Resources,
}

impl ResourcePolicy {
    pub const DEFAULT: ResourcePolicy = ResourcePolicy {
        default: Resources {
            cpu_millis: 2_000,
            memory_bytes: 4 << 30,
            disk_bytes: 10 << 30,
        },
        min: Resources {
            cpu_millis: 250,
            memory_bytes: 128 << 20,
            disk_bytes: 1 << 30,
        },
        max: Resources {
            cpu_millis: 64_000,
            memory_bytes: 256 << 30,
            disk_bytes: 1000 << 30,
        },
    };
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaError {
    pub path: String,
    pub kind: SchemaErrorKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchemaErrorKind {
    UnsupportedSchema {
        found: Option<i64>,
    },
    UnknownKey(String),
    Missing,
    WrongType {
        expected: &'static str,
        found: &'static str,
    },
    Invalid(String),
    TooMany {
        limit: usize,
    },
    Empty,
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.path)?;
        match &self.kind {
            SchemaErrorKind::UnsupportedSchema { found: Some(v) } => {
                write!(
                    f,
                    "schema {v} is not supported; this build accepts {SCHEMA_VERSION}"
                )
            }
            SchemaErrorKind::UnsupportedSchema { found: None } => {
                write!(f, "`schema: {SCHEMA_VERSION}` is required")
            }
            SchemaErrorKind::UnknownKey(k) => write!(f, "unknown key `{k}`"),
            SchemaErrorKind::Missing => f.write_str("required"),
            SchemaErrorKind::WrongType { expected, found } => {
                write!(f, "expected {expected}, found {found}")
            }
            SchemaErrorKind::Invalid(msg) => f.write_str(msg),
            SchemaErrorKind::TooMany { limit } => write!(f, "more than {limit} entries"),
            SchemaErrorKind::Empty => f.write_str("must not be empty"),
        }
    }
}
impl std::error::Error for SchemaError {}

type Result<T> = std::result::Result<T, SchemaError>;

fn err(path: &str, kind: SchemaErrorKind) -> SchemaError {
    SchemaError {
        path: path.to_owned(),
        kind,
    }
}

/// `seen` is a 64-bit set, so `Map::new` caps mappings at 64 entries.
struct Map<'a> {
    path: &'a str,
    entries: &'a [(String, Node)],
    seen: u64,
}

impl<'a> Map<'a> {
    fn new(path: &'a str, node: &'a Node) -> Result<Self> {
        match node {
            Node::Map(entries) => {
                if entries.len() > 64 {
                    return Err(err(path, SchemaErrorKind::TooMany { limit: 64 }));
                }
                Ok(Self {
                    path,
                    entries,
                    seen: 0,
                })
            }
            other => Err(err(
                path,
                SchemaErrorKind::WrongType {
                    expected: "mapping",
                    found: other.kind(),
                },
            )),
        }
    }

    fn take(&mut self, key: &str) -> Option<&'a Node> {
        let (i, entry) = self
            .entries
            .iter()
            .enumerate()
            .find(|(_, (k, _))| k == key)?;
        self.seen |= 1 << i;
        Some(&entry.1)
    }

    fn child(&self, key: &str) -> String {
        if self.path.is_empty() {
            key.to_owned()
        } else {
            format!("{}.{}", self.path, key)
        }
    }

    fn finish(self) -> Result<()> {
        for (i, (k, _)) in self.entries.iter().enumerate() {
            if self.seen & (1 << i) == 0 {
                return Err(err(self.path, SchemaErrorKind::UnknownKey(k.clone())));
            }
        }
        Ok(())
    }
}

fn expect_str<'a>(path: &str, node: &'a Node, max: usize) -> Result<&'a str> {
    match node {
        Node::Str(s) if s.is_empty() => Err(err(path, SchemaErrorKind::Empty)),
        Node::Str(s) if s.len() > max => Err(err(
            path,
            SchemaErrorKind::Invalid(format!("longer than {max} bytes")),
        )),
        Node::Str(s) => Ok(s),
        other => Err(err(
            path,
            SchemaErrorKind::WrongType {
                expected: "string",
                found: other.kind(),
            },
        )),
    }
}

fn expect_bool(path: &str, node: &Node) -> Result<bool> {
    match node {
        Node::Bool(b) => Ok(*b),
        other => Err(err(
            path,
            SchemaErrorKind::WrongType {
                expected: "boolean",
                found: other.kind(),
            },
        )),
    }
}

fn expect_seq<'a>(path: &str, node: &'a Node, max: usize) -> Result<&'a [Node]> {
    match node {
        Node::Seq(items) if items.is_empty() => Err(err(path, SchemaErrorKind::Empty)),
        Node::Seq(items) if items.len() > max => {
            Err(err(path, SchemaErrorKind::TooMany { limit: max }))
        }
        Node::Seq(items) => Ok(items),
        other => Err(err(
            path,
            SchemaErrorKind::WrongType {
                expected: "sequence",
                found: other.kind(),
            },
        )),
    }
}

fn string_list(path: &str, node: &Node, max: usize, item_max: usize) -> Result<Vec<String>> {
    let items = expect_seq(path, node, max)?;
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        out.push(expect_str(&format!("{path}[{i}]"), item, item_max)?.to_owned());
    }
    Ok(out)
}

/// ```yaml
/// on: [push, tag]                    # every ref of those kinds
/// on:
///   push: {branches: [main, "release/*"]}
///   tag: {tags: ["v*"]}
///   pull_request: {branches: [main]}
///   merge_group: {branches: [main]}
///   delete: {branches: ["feature/**"], tags: ["v*"]}
///   manual: true
///   schedule: true
/// ```
fn parse_triggers(path: &str, node: &Node) -> Result<Triggers> {
    let mut triggers = Triggers::default();
    match node {
        Node::Seq(items) => {
            if items.is_empty() {
                return Err(err(path, SchemaErrorKind::Empty));
            }
            if items.len() > 7 {
                return Err(err(path, SchemaErrorKind::TooMany { limit: 7 }));
            }
            for (i, item) in items.iter().enumerate() {
                let p = format!("{path}[{i}]");
                let kind = expect_str(&p, item, 16)?;
                let kind = match kind {
                    "push" => &mut triggers.push,
                    "pull_request" => &mut triggers.pull_request,
                    "merge_group" => &mut triggers.merge_group,
                    "tag" => &mut triggers.tag,
                    "delete" => &mut triggers.delete,
                    "schedule" => {
                        if triggers.schedule {
                            return Err(err(
                                &p,
                                SchemaErrorKind::Invalid("duplicate trigger".into()),
                            ));
                        }
                        triggers.schedule = true;
                        continue;
                    }
                    "manual" => {
                        if triggers.manual {
                            return Err(err(
                                &p,
                                SchemaErrorKind::Invalid("duplicate trigger".into()),
                            ));
                        }
                        triggers.manual = true;
                        continue;
                    }
                    _ => {
                        return Err(err(
                            &p,
                            SchemaErrorKind::Invalid(
                                "expected push, pull_request, merge_group, tag, delete, manual or schedule"
                                    .into(),
                            ),
                        ));
                    }
                };
                if kind.is_some() {
                    return Err(err(
                        &p,
                        SchemaErrorKind::Invalid("duplicate trigger".into()),
                    ));
                }
                *kind = Some(RefFilter::default());
            }
            Ok(triggers)
        }
        Node::Map(_) => {
            let mut map = Map::new(path, node)?;
            if let Some(n) = map.take("push") {
                triggers.push = Some(ref_filter(&map.child("push"), n, &[RefKind::Branch])?);
            }
            if let Some(n) = map.take("pull_request") {
                triggers.pull_request = Some(ref_filter(
                    &map.child("pull_request"),
                    n,
                    &[RefKind::Branch],
                )?);
            }
            if let Some(n) = map.take("merge_group") {
                triggers.merge_group = Some(ref_filter(
                    &map.child("merge_group"),
                    n,
                    &[RefKind::Branch],
                )?);
            }
            if let Some(n) = map.take("tag") {
                triggers.tag = Some(ref_filter(&map.child("tag"), n, &[RefKind::Tag])?);
            }
            if let Some(n) = map.take("delete") {
                let kinds = [RefKind::Branch, RefKind::Tag];
                triggers.delete = Some(ref_filter(&map.child("delete"), n, &kinds)?);
            }
            if let Some(n) = map.take("schedule") {
                let p = map.child("schedule");
                if !expect_bool(&p, n)? {
                    return Err(err(
                        &p,
                        SchemaErrorKind::Invalid("`schedule: true` or omit the key".into()),
                    ));
                }
                triggers.schedule = true;
            }
            if let Some(n) = map.take("manual") {
                let p = map.child("manual");
                if !expect_bool(&p, n)? {
                    return Err(err(
                        &p,
                        SchemaErrorKind::Invalid("`manual: true` or omit the key".into()),
                    ));
                }
                triggers.manual = true;
            }
            map.finish()?;
            if triggers.is_empty() {
                return Err(err(
                    path,
                    SchemaErrorKind::Invalid("declares no trigger".into()),
                ));
            }
            Ok(triggers)
        }
        other => Err(err(
            path,
            SchemaErrorKind::WrongType {
                expected: "sequence or mapping",
                found: other.kind(),
            },
        )),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RefKind {
    Branch,
    Tag,
}

impl RefKind {
    const fn accepted_key(self) -> &'static str {
        match self {
            Self::Branch => "branches",
            Self::Tag => "tags",
        }
    }
}

fn ref_filter(path: &str, node: &Node, kinds: &[RefKind]) -> Result<RefFilter> {
    let mut filter = RefFilter::default();
    let mut map = match node {
        Node::Null => return Ok(filter),
        Node::Map(_) => Map::new(path, node)?,
        other => {
            return Err(err(
                path,
                SchemaErrorKind::WrongType {
                    expected: "mapping",
                    found: other.kind(),
                },
            ));
        }
    };
    for kind in kinds {
        let Some(n) = map.take(kind.accepted_key()) else {
            continue;
        };
        let p = map.child(kind.accepted_key());
        let patterns = string_list(&p, n, MAX_REF_PATTERNS, MAX_REF_PATTERN_BYTES)?;
        for (i, pattern) in patterns.iter().enumerate() {
            valid_pattern(pattern).map_err(|why| {
                err(
                    &format!("{p}[{i}]"),
                    SchemaErrorKind::Invalid(why.to_string()),
                )
            })?;
        }
        match kind {
            RefKind::Branch => filter.branches = patterns,
            RefKind::Tag => filter.tags = patterns,
        }
    }
    map.finish()?;
    Ok(filter)
}

pub fn valid_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_ID_BYTES
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

/// An artifact class name: what a deployment may define (`artifact_classes.name`).
pub fn valid_class_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_CLASS_NAME
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

fn expect_id<'a>(path: &str, node: &'a Node) -> Result<&'a str> {
    let s = expect_str(path, node, MAX_ID_BYTES)?;
    if !valid_id(s) {
        return Err(err(
            path,
            SchemaErrorKind::Invalid(
                "must match [a-z0-9][a-z0-9_-]* and be at most 64 bytes".into(),
            ),
        ));
    }
    Ok(s)
}

pub fn parse_duration_secs(s: &str) -> Option<u64> {
    let mut total: u64 = 0;
    let mut num: u64 = 0;
    let mut have_digit = false;
    let mut any = false;
    for c in s.bytes() {
        match c {
            b'0'..=b'9' => {
                num = num.checked_mul(10)?.checked_add((c - b'0') as u64)?;
                have_digit = true;
            }
            b's' | b'm' | b'h' | b'd' if have_digit => {
                let mult = match c {
                    b's' => 1,
                    b'm' => 60,
                    b'h' => 3600,
                    _ => 86400,
                };
                total = total.checked_add(num.checked_mul(mult)?)?;
                num = 0;
                have_digit = false;
                any = true;
            }
            _ => return None,
        }
    }
    if have_digit || !any {
        return None;
    }
    Some(total)
}

pub fn parse_bytes(s: &str) -> Option<u64> {
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit())?);
    let n: u64 = num.parse().ok()?;
    let mult: u64 = match unit {
        "MiB" => 1 << 20,
        "GiB" => 1 << 30,
        _ => return None,
    };
    n.checked_mul(mult)
}

fn condition(path: &str, node: &Node, inputs: &Inputs, matrix: &[MatrixAxis]) -> Result<Expr> {
    let s = expect_str(path, node, crate::expr::MAX_EXPR_BYTES)?;
    let inner = s
        .trim()
        .strip_prefix("${{")
        .and_then(|r| r.strip_suffix("}}"))
        .unwrap_or(s);
    let e = Expr::parse(inner).map_err(|e| {
        err(
            path,
            SchemaErrorKind::Invalid(format!("invalid expression {e}")),
        )
    })?;
    if matches!(e, Expr::Call(crate::expr::Func::Cancelled, _)) {
        return Err(err(
            path,
            SchemaErrorKind::Invalid(
                "is never true: nothing starts in a cancelled run. A running step gets a TERM and 30 seconds to clean up"
                    .into(),
            ),
        ));
    }
    // Type errors are rejected here, so a condition can never fail with a type error at run time.
    e.check_condition_with(inputs, matrix)
        .map_err(|m| err(path, SchemaErrorKind::Invalid(m)))?;
    Ok(e)
}

fn template(path: &str, node: &Node, max: usize) -> Result<Template> {
    let s = expect_str(path, node, max)?;
    Template::parse(s).map_err(|e| {
        err(
            path,
            SchemaErrorKind::Invalid(format!("invalid template {e}")),
        )
    })
}

fn timeout(path: &str, node: &Node) -> Result<u64> {
    let s = expect_str(path, node, 32)?;
    match parse_duration_secs(s) {
        Some(0) | None => Err(err(
            path,
            SchemaErrorKind::Invalid("expected a positive duration such as 20m or 1h30m".into()),
        )),
        Some(secs) if secs > MAX_TIMEOUT_SECS => Err(err(
            path,
            SchemaErrorKind::Invalid(format!("exceeds the maximum of {MAX_TIMEOUT_SECS} seconds")),
        )),
        Some(secs) => Ok(secs),
    }
}

/// A value may hold expressions, which is how a job says which facts of its run it reads: only those are set and only
/// those are part of its reuse key.
fn env(
    path: &str,
    node: &Node,
    inputs: &Inputs,
    matrix: &[MatrixAxis],
) -> Result<Vec<(String, Template)>> {
    variables(path, node, |s| {
        if !s.contains("${{") {
            return Ok(s.into());
        }
        let value = Template::parse(s).map_err(|e| format!("invalid template {e}"))?;
        value.check_variable(inputs, matrix)?;
        Ok(value)
    })
}

/// A service starts before anything about the event is read, so what it is given holds matrix values at most.
fn service_value(s: &str) -> std::result::Result<String, String> {
    let value = Template::parse(s).map_err(|e| format!("invalid template {e}"))?;
    let known = value.parts.iter().all(|part| match part {
        Part::Lit(_) => true,
        Part::Expr(Expr::Path(p)) => p.len() == 2 && p[0] == "matrix",
        Part::Expr(_) => false,
    });
    if !known {
        return Err(
            "a service's env and command take no expression but `${{ matrix.NAME }}`".to_owned(),
        );
    }
    one_line(s)?;
    Ok(s.to_owned())
}

/// The arguments of a service: a list, or words between spaces. No shell reads them, so a line that only a shell
/// would take apart as it was meant is refused.
fn service_command(path: &str, node: &Node) -> Result<Vec<String>> {
    let argument = |path: &str, text: &str| {
        service_value(text).map_err(|message| err(path, SchemaErrorKind::Invalid(message)))
    };
    if let Node::Str(line) = node {
        if line.contains(['\'', '"', '\\', '$']) {
            return Err(err(
                path,
                SchemaErrorKind::Invalid(
                    "no shell reads a service's command: write one with quotes or `$` as a list of its arguments"
                        .into(),
                ),
            ));
        }
        let words: Vec<Node> = line
            .split_whitespace()
            .map(|word| Node::Str(word.to_owned()))
            .collect();
        return service_command(path, &Node::Seq(words));
    }
    expect_seq(path, node, MAX_SERVICE_ARGUMENTS)?
        .iter()
        .enumerate()
        .map(|(i, item)| {
            let path = format!("{path}[{i}]");
            match item {
                Node::Int(i) => argument(&path, &i.to_string()),
                item => argument(&path, expect_str(&path, item, MAX_SERVICE_VARIABLE_BYTES)?),
            }
        })
        .collect()
}

/// Podman reads a service's variables from a file with one in each line, and no longer lines than this.
pub(crate) fn one_line(value: &str) -> std::result::Result<(), String> {
    if value.len() > MAX_SERVICE_VARIABLE_BYTES || value.contains(['\n', '\r', '\0']) {
        return Err(format!(
            "a value for a service is one line of at most {MAX_SERVICE_VARIABLE_BYTES} bytes"
        ));
    }
    Ok(())
}

fn variables<T>(
    path: &str,
    node: &Node,
    value: impl Fn(&str) -> std::result::Result<T, String>,
) -> Result<Vec<(String, T)>> {
    let mut map = Map::new(path, node)?;
    if map.entries.len() > MAX_ENV_VARS {
        return Err(err(
            path,
            SchemaErrorKind::TooMany {
                limit: MAX_ENV_VARS,
            },
        ));
    }
    let mut out = Vec::with_capacity(map.entries.len());
    for (k, v) in map.entries {
        let child = map.child(k);
        let valid = !k.is_empty()
            && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && !k.as_bytes()[0].is_ascii_digit();
        if !valid {
            return Err(err(
                &child,
                SchemaErrorKind::Invalid(
                    "environment names must match [A-Za-z_][A-Za-z0-9_]*".into(),
                ),
            ));
        }
        let value = match v {
            Node::Str(s) => value(s),
            Node::Int(i) => value(&i.to_string()),
            Node::Bool(b) => value(&b.to_string()),
            other => {
                return Err(err(
                    &child,
                    SchemaErrorKind::WrongType {
                        expected: "string",
                        found: other.kind(),
                    },
                ));
            }
        };
        let value = value.map_err(|m| err(&child, SchemaErrorKind::Invalid(m)))?;
        map.take(k);
        out.push((k.clone(), value));
    }
    map.finish()?;
    Ok(out)
}

fn resources(path: &str, node: Option<&Node>, policy: &ResourcePolicy) -> Result<Resources> {
    let mut r = policy.default;
    let Some(node) = node else { return Ok(r) };
    let mut map = Map::new(path, node)?;
    if let Some(cpu) = map.take("cpu") {
        let child = map.child("cpu");
        r.cpu_millis = match cpu {
            Node::Int(n) if *n > 0 && *n <= 1024 => (*n as u32) * 1000,
            Node::Str(s) => {
                // Plain ASCII digits only: u32::from_str would accept a leading '+', and fractions must not truncate.
                let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
                let digits = |t: &str| t.bytes().all(|b| b.is_ascii_digit());
                let w: u32 = Some(whole)
                    .filter(|w| !w.is_empty() && digits(w))
                    .and_then(|w| w.parse().ok())
                    .filter(|w| *w <= 1024)
                    .ok_or_else(|| {
                        err(
                            &child,
                            SchemaErrorKind::Invalid("expected cores, e.g. 4 or \"0.5\"".into()),
                        )
                    })?;
                let f: u32 = if frac.is_empty() && !s.ends_with('.') {
                    0
                } else if !frac.is_empty() && frac.len() <= 3 && digits(frac) {
                    let value: u32 = frac.parse().unwrap_or(0);
                    value * 10u32.pow(3 - frac.len() as u32)
                } else {
                    return Err(err(
                        &child,
                        SchemaErrorKind::Invalid(
                            "at most millicore precision (three decimals)".into(),
                        ),
                    ));
                };
                w * 1000 + f
            }
            _ => {
                return Err(err(
                    &child,
                    SchemaErrorKind::Invalid("expected cores, e.g. 4 or \"0.5\"".into()),
                ));
            }
        };
    }
    for (key, slot) in [("memory", &mut r.memory_bytes), ("disk", &mut r.disk_bytes)] {
        if let Some(n) = map.take(key) {
            let child = map.child(key);
            let s = expect_str(&child, n, 32)?;
            *slot = parse_bytes(s).ok_or_else(|| {
                err(
                    &child,
                    SchemaErrorKind::Invalid("expected a size such as 8GiB or 512MiB".into()),
                )
            })?;
        }
    }
    map.finish()?;
    let check = |name: &str, v: u64, lo: u64, hi: u64| {
        if v < lo || v > hi {
            Err(err(
                &format!("{path}.{name}"),
                SchemaErrorKind::Invalid(format!("must be between {lo} and {hi}")),
            ))
        } else {
            Ok(())
        }
    };
    check(
        "cpu",
        r.cpu_millis as u64,
        policy.min.cpu_millis as u64,
        policy.max.cpu_millis as u64,
    )?;
    check(
        "memory",
        r.memory_bytes,
        policy.min.memory_bytes,
        policy.max.memory_bytes,
    )?;
    check(
        "disk",
        r.disk_bytes,
        policy.min.disk_bytes,
        policy.max.disk_bytes,
    )?;
    Ok(r)
}

fn step(
    path: &str,
    node: &Node,
    inputs: &Inputs,
    matrix: &[MatrixAxis],
    os: Option<Os>,
) -> Result<Step> {
    let mut map = Map::new(path, node)?;
    let id = map
        .take("id")
        .ok_or_else(|| err(&format!("{path}.id"), SchemaErrorKind::Missing))
        .and_then(|n| expect_id(&map.child("id"), n))?
        .to_owned();
    let run = map
        .take("run")
        .ok_or_else(|| err(&format!("{path}.run"), SchemaErrorKind::Missing))
        .and_then(|n| expect_str(&map.child("run"), n, MAX_RUN_BYTES))?
        .to_owned();
    let condition = match map.take("if") {
        Some(n) => Some(condition(&map.child("if"), n, inputs, matrix)?),
        None => None,
    };
    let shell = shell(&map.child("shell"), map.take("shell"), os)?;
    let env = match map.take("env") {
        Some(n) => env(&map.child("env"), n, inputs, matrix)?,
        None => Vec::new(),
    };
    let secrets = match map.take("secrets") {
        None => Vec::new(),
        Some(n) => secret_names(&map.child("secrets"), n)?,
    };
    let secret_files = match map.take("secret_files") {
        None => Vec::new(),
        Some(n) => {
            let child = map.child("secret_files");
            let entries = match n {
                Node::Map(entries) if !entries.is_empty() => entries,
                Node::Map(_) => return Err(err(&child, SchemaErrorKind::Empty)),
                other => {
                    return Err(err(
                        &child,
                        SchemaErrorKind::WrongType {
                            expected: "mapping",
                            found: other.kind(),
                        },
                    ));
                }
            };
            if entries.len() > MAX_SECRETS {
                return Err(err(&child, SchemaErrorKind::TooMany { limit: MAX_SECRETS }));
            }
            let mut files = Vec::with_capacity(entries.len());
            for (name, path_node) in entries {
                let name_path = format!("{child}.{name}");
                validate_secret_name(&name_path, name)?;
                files.push(SecretFile {
                    name: name.clone(),
                    path: relative_path(&name_path, path_node)?,
                });
            }
            files
        }
    };
    let workdir = match map.take("workdir") {
        Some(n) => Some(relative_path(&map.child("workdir"), n)?),
        None => None,
    };
    let timeout_secs = match map.take("timeout") {
        Some(n) => Some(timeout(&map.child("timeout"), n)?),
        None => None,
    };
    let outputs = match map.take("outputs") {
        None => Vec::new(),
        Some(n) => output_names(&map.child("outputs"), n, MAX_STEP_OUTPUTS)?,
    };
    let may_fail = match map.take("may_fail") {
        None => false,
        Some(n) => expect_bool(&map.child("may_fail"), n)?,
    };
    map.finish()?;
    Ok(Step {
        may_fail,
        id,
        run,
        condition,
        shell,
        env,
        secrets,
        secret_files,
        workdir,
        timeout_secs,
        outputs,
    })
}

/// The names a step, a job or a finalizer declares as outputs: ids, distinct, at most `max` of them.
fn output_names(path: &str, node: &Node, max: usize) -> Result<Vec<String>> {
    let items = expect_seq(path, node, max)?;
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let p = format!("{path}[{i}]");
        let name = expect_id(&p, item)?;
        if out.iter().any(|existing| existing == name) {
            return Err(err(&p, SchemaErrorKind::Invalid("duplicate output".into())));
        }
        out.push(name.to_owned());
    }
    Ok(out)
}

/// One DNS label, so that every resolver and URL parser takes it for a host name.
fn valid_host_label(s: &str) -> bool {
    let edge = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    s.len() <= 63
        && edge(s.as_bytes().first())
        && edge(s.as_bytes().last())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn approval(path: &str, node: &Node) -> Result<Approval> {
    let mut map = Map::new(path, node)?;
    let ask_path = map.child("ask");
    let ask = map
        .take("ask")
        .ok_or_else(|| err(&ask_path, SchemaErrorKind::Missing))
        .and_then(|n| expect_str(&ask_path, n, MAX_ASK_BYTES))?
        .trim();
    let ask = Some(ask)
        .filter(|ask| !ask.contains(char::is_control))
        .and_then(|ask| sentinel_core::text::line(ask, MAX_ASK_BYTES))
        .ok_or_else(|| {
            err(
                &ask_path,
                SchemaErrorKind::Invalid("expected one line that asks whether to go on".into()),
            )
        })?;
    let by = match map.take("by") {
        None => Approvers::Admins,
        Some(n) => match expect_str(&map.child("by"), n, 16)? {
            "members" => Approvers::Members,
            "admins" => Approvers::Admins,
            _ => {
                return Err(err(
                    &map.child("by"),
                    SchemaErrorKind::Invalid("expected members or admins".into()),
                ));
            }
        },
    };
    let not_author = match map.take("not_author") {
        None => false,
        Some(n) => expect_bool(&map.child("not_author"), n)?,
    };
    let timeout_secs = match map.take("timeout") {
        None => DEFAULT_APPROVAL_SECS,
        Some(n) => expect_str(&map.child("timeout"), n, 32)
            .ok()
            .and_then(parse_duration_secs)
            .filter(|secs| (1..=MAX_APPROVAL_SECS).contains(secs))
            .ok_or_else(|| {
                err(
                    &map.child("timeout"),
                    SchemaErrorKind::Invalid(
                        "expected a duration such as 12h or 7d, at most 30d".into(),
                    ),
                )
            })?,
    };
    map.finish()?;
    Ok(Approval {
        ask,
        by,
        not_author,
        timeout_secs,
    })
}

fn services(path: &str, node: &Node) -> Result<Vec<Service>> {
    let mut map = Map::new(path, node)?;
    if map.entries.len() > MAX_SERVICES {
        return Err(err(
            path,
            SchemaErrorKind::TooMany {
                limit: MAX_SERVICES,
            },
        ));
    }
    let mut out = Vec::with_capacity(map.entries.len());
    for (name, node) in map.entries {
        let child = map.child(name);
        // The job's own names: a service would take them away from it.
        if !valid_host_label(name)
            || name == "localhost"
            || name == sentinel_protocol::agent::HOST_NAME
        {
            return Err(err(
                &child,
                SchemaErrorKind::Invalid(
                    "a service's name is the host name the job reaches it by: at most 63 of [a-z0-9-], \
no dash at either end, not localhost or sentinel"
                        .into(),
                ),
            ));
        }
        map.take(name);
        let mut fields = Map::new(&child, node)?;
        let image = image(&fields.child("image"), fields.take("image"))?;
        let env = match fields.take("env") {
            Some(n) => variables(&fields.child("env"), n, service_value)?,
            None => Vec::new(),
        };
        let command = match fields.take("command") {
            Some(n) => service_command(&fields.child("command"), n)?,
            None => Vec::new(),
        };
        let ready = match fields.take("ready") {
            Some(n) => Some(expect_str(&fields.child("ready"), n, MAX_RUN_BYTES)?.to_owned()),
            None => None,
        };
        let timeout_secs = match fields.take("timeout") {
            Some(n) => timeout(&fields.child("timeout"), n)?,
            None => DEFAULT_SERVICE_SECS,
        };
        if timeout_secs > MAX_SERVICE_SECS {
            return Err(err(
                &fields.child("timeout"),
                SchemaErrorKind::Invalid(format!(
                    "exceeds the {MAX_SERVICE_SECS} seconds a service may take to be ready"
                )),
            ));
        }
        fields.finish()?;
        out.push(Service {
            name: name.clone(),
            image,
            env,
            command,
            ready,
            timeout_secs,
        });
    }
    map.finish()?;
    Ok(out)
}

/// The finalizer a job states: `run` and nothing the verdict could come from. It takes no outputs, no secrets and
/// no `if`: what it does is an annotation, so it declares nothing a later step or job could read.
fn finalize(
    path: &str,
    node: &Node,
    inputs: &Inputs,
    matrix: &[MatrixAxis],
    os: Option<Os>,
) -> Result<Finalize> {
    let mut map = Map::new(path, node)?;
    let run_path = map.child("run");
    let run = map
        .take("run")
        .ok_or_else(|| err(&run_path, SchemaErrorKind::Missing))
        .and_then(|n| expect_str(&run_path, n, MAX_RUN_BYTES))?
        .to_owned();
    let shell = shell(&map.child("shell"), map.take("shell"), os)?;
    let env = match map.take("env") {
        Some(n) => env(&map.child("env"), n, inputs, matrix)?,
        None => Vec::new(),
    };
    let workdir = match map.take("workdir") {
        Some(n) => Some(relative_path(&map.child("workdir"), n)?),
        None => None,
    };
    let timeout_secs = match map.take("timeout") {
        None => DEFAULT_FINALIZE_SECS,
        Some(n) => timeout(&map.child("timeout"), n)?,
    };
    if timeout_secs > MAX_FINALIZE_SECS {
        return Err(err(
            &map.child("timeout"),
            SchemaErrorKind::Invalid(format!(
                "exceeds the {MAX_FINALIZE_SECS} seconds a finalizer is bounded to"
            )),
        ));
    }
    map.finish()?;
    Ok(Finalize {
        run,
        shell,
        env,
        workdir,
        timeout_secs,
    })
}

fn handoffs(path: &str, node: &Node, needs: &[String]) -> Result<Vec<Handoff>> {
    let items = expect_seq(path, node, MAX_HANDOFF)?;
    let mut out: Vec<Handoff> = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let p = format!("{path}[{i}]");
        let mut map = Map::new(&p, item)?;
        let from_path = map.child("from");
        let from = map
            .take("from")
            .ok_or_else(|| err(&from_path, SchemaErrorKind::Missing))
            .and_then(|n| expect_id(&from_path, n))?
            .to_owned();
        let artifact_path = map.child("artifact");
        let artifact = map
            .take("artifact")
            .ok_or_else(|| err(&artifact_path, SchemaErrorKind::Missing))
            .and_then(|n| expect_id(&artifact_path, n))?
            .to_owned();
        let into_path = map.child("into");
        let into = match map.take("into") {
            Some(n) if expect_str(&into_path, n, 256)? != "." => {
                Some(relative_path(&into_path, n)?)
            }
            _ => None,
        };
        if into.as_deref().is_some_and(in_git_dir) {
            return Err(err(
                &into_path,
                SchemaErrorKind::Invalid(
                    "a handoff may not be placed in a `.git` directory".into(),
                ),
            ));
        }
        map.finish()?;
        if !needs.contains(&from) {
            return Err(err(
                &from_path,
                SchemaErrorKind::Invalid(
                    "a handoff may only name a job listed in this job's `needs`".into(),
                ),
            ));
        }
        if out.iter().any(|h| h.from == from && h.artifact == artifact) {
            return Err(err(
                &p,
                SchemaErrorKind::Invalid("duplicate handoff of the same artifact".into()),
            ));
        }
        out.push(Handoff {
            from,
            artifact,
            into,
        });
    }
    Ok(out)
}

fn validate_secret_name(path: &str, name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_ID_BYTES
        || bytes[0].is_ascii_digit()
        || name == "CI"
        || name.starts_with("SENTINEL_")
        || !bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(err(
            path,
            SchemaErrorKind::Invalid("secret names must match [A-Z_][A-Z0-9_]*".into()),
        ));
    }
    Ok(())
}

fn secret_names(path: &str, node: &Node) -> Result<Vec<String>> {
    let items = expect_seq(path, node, MAX_SECRETS)?;
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let p = format!("{path}[{i}]");
        let name = expect_str(&p, item, MAX_ID_BYTES)?;
        validate_secret_name(&p, name)?;
        if out.iter().any(|existing| existing == name) {
            return Err(err(&p, SchemaErrorKind::Invalid("duplicate secret".into())));
        }
        out.push(name.to_owned());
    }
    Ok(out)
}

/// ```yaml
/// permissions: {contents: write, packages: read}
/// ```
fn permissions(path: &str, node: &Node) -> Result<Vec<Permission>> {
    let mut map = Map::new(path, node)?;
    if map.entries.is_empty() {
        return Err(err(path, SchemaErrorKind::Empty));
    }
    let mut out = Vec::with_capacity(map.entries.len());
    for scope in Scope::ALL {
        let Some(node) = map.take(scope.as_str()) else {
            continue;
        };
        let child = map.child(scope.as_str());
        let access = match expect_str(&child, node, 16)? {
            "read" => Access::Read,
            "write" if scope.writable() => Access::Write,
            "write" => {
                return Err(err(
                    &child,
                    SchemaErrorKind::Invalid(
                        "only read: Sentinel publishes its results with the same App, and a job that writes here could change them"
                            .into(),
                    ),
                ));
            }
            _ => {
                return Err(err(
                    &child,
                    SchemaErrorKind::Invalid("expected read or write".into()),
                ));
            }
        };
        out.push(Permission { scope, access });
    }
    map.finish()?;
    Ok(out)
}

pub fn valid_relative_path(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.starts_with('/')
        && !s.contains('\\')
        && !s.contains('\0')
        && !s.contains("//")
        && !s.ends_with('/')
        && s.split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

pub fn valid_cache_path(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix('/') {
        !rest.is_empty() && valid_relative_path(rest)
    } else {
        valid_relative_path(s)
    }
}

fn relative_path(path: &str, node: &Node) -> Result<String> {
    let s = expect_str(path, node, 256)?;
    if !valid_relative_path(s) {
        return Err(err(
            path,
            SchemaErrorKind::Invalid("must be a normalised relative path without `..`".into()),
        ));
    }
    Ok(s.to_owned())
}

fn cache(path: &str, node: &Node) -> Result<Cache> {
    let mut map = Map::new(path, node)?;
    let name = map
        .take("name")
        .ok_or_else(|| err(&format!("{path}.name"), SchemaErrorKind::Missing))
        .and_then(|n| expect_id(&map.child("name"), n))?
        .to_owned();
    let class = match map.take("class") {
        None => Class::Dependencies,
        Some(n) => {
            let child = map.child("class");
            let s = expect_str(&child, n, 16)?;
            Class::of_name(s).ok_or_else(|| {
                err(
                    &child,
                    SchemaErrorKind::Invalid("expected downloads, dependencies or compiler".into()),
                )
            })?
        }
    };
    let key_path = map.child("key");
    let key = map
        .take("key")
        .ok_or_else(|| err(&key_path, SchemaErrorKind::Missing))
        .and_then(|n| template(&key_path, n, 256))?;
    let paths_path = map.child("paths");
    let paths = map
        .take("paths")
        .ok_or_else(|| err(&paths_path, SchemaErrorKind::Missing))
        .and_then(|n| string_list(&paths_path, n, MAX_PATHS, 256))?;
    for (i, p) in paths.iter().enumerate() {
        if !valid_cache_path(p) {
            return Err(err(
                &format!("{paths_path}[{i}]"),
                SchemaErrorKind::Invalid("must be a normalised path without `..`".into()),
            ));
        }
    }
    map.finish()?;
    Ok(Cache {
        name,
        class,
        key,
        paths,
    })
}

/// Two caches that hold the same files would each be stored with what the other one restored, and which of them a job
/// then finds would be left to chance.
fn caches_lie_apart(path: &str, caches: &[Cache]) -> Result<()> {
    let absolute = |path: &str| match path.starts_with('/') {
        true => path.to_owned(),
        false => format!("{WORKSPACE}/{path}"),
    };
    let mut seen: Vec<(String, &str, &str)> = Vec::new();
    for (i, cache) in caches.iter().enumerate() {
        for (j, declared) in cache.paths.iter().enumerate() {
            let full = absolute(declared);
            let within = |inner: &str, outer: &str| {
                inner
                    .strip_prefix(outer)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            };
            if let Some((_, name, other)) = seen
                .iter()
                .find(|(other, ..)| within(&full, other) || within(other, &full))
            {
                return Err(err(
                    &format!("{path}[{i}].paths[{j}]"),
                    SchemaErrorKind::Invalid(format!(
                        "`{declared}` of cache `{}` and `{other}` of cache `{name}` hold the same files; the paths must not contain one another",
                        cache.name
                    )),
                ));
            }
            seen.push((full, &cache.name, declared));
        }
    }
    Ok(())
}

fn artifact(path: &str, node: &Node, steps: &[Step]) -> Result<Artifact> {
    let mut map = Map::new(path, node)?;
    let name = map
        .take("name")
        .ok_or_else(|| err(&format!("{path}.name"), SchemaErrorKind::Missing))
        .and_then(|n| expect_id(&map.child("name"), n))?
        .to_owned();
    let paths_path = map.child("paths");
    let paths = map
        .take("paths")
        .ok_or_else(|| err(&paths_path, SchemaErrorKind::Missing))
        .and_then(|n| string_list(&paths_path, n, MAX_PATHS, 256))?;
    for (i, p) in paths.iter().enumerate() {
        if !valid_relative_path(p) {
            return Err(err(
                &format!("{paths_path}[{i}]"),
                SchemaErrorKind::Invalid("must be a normalised relative path without `..`".into()),
            ));
        }
    }
    let when = match map.take("when") {
        None => ArtifactWhen::Success,
        Some(n) => {
            let child = map.child("when");
            let value = expect_str(&child, n, MAX_ID_BYTES + STEP_TRIGGER_PREFIX.len())?;
            match value {
                "success" => ArtifactWhen::Success,
                "failure" => ArtifactWhen::Failure,
                "always" => ArtifactWhen::Always,
                _ => match value.strip_prefix(STEP_TRIGGER_PREFIX) {
                    // Resolved here, so a step trigger names a step the job has and the worker compares an index.
                    Some(id) => match steps.iter().position(|step| step.id == id) {
                        Some(index) => ArtifactWhen::Step(index as u8),
                        None => {
                            return Err(err(
                                &child,
                                SchemaErrorKind::Invalid(format!(
                                    "names no step of this job: `{id}`"
                                )),
                            ));
                        }
                    },
                    None => {
                        return Err(err(
                            &child,
                            SchemaErrorKind::Invalid(
                                "expected success, failure, always or step:<id>".into(),
                            ),
                        ));
                    }
                },
            }
        }
    };
    let retain_secs = match map.take("retain") {
        None => 7 * 24 * 3600,
        Some(n) => {
            let child = map.child("retain");
            let s = expect_str(&child, n, 16)?;
            let days = s
                .strip_suffix('d')
                .and_then(|d| d.parse::<u64>().ok())
                .filter(|d| (1..=365).contains(d))
                .ok_or_else(|| {
                    err(
                        &child,
                        SchemaErrorKind::Invalid("expected 1d to 365d".into()),
                    )
                })?;
            days * 24 * 3600
        }
    };
    let required = match map.take("required") {
        None => false,
        Some(n) => expect_bool(&map.child("required"), n)?,
    };
    let class = match map.take("class") {
        None => None,
        Some(n) => {
            let child = map.child("class");
            let name = expect_str(&child, n, MAX_CLASS_NAME)?;
            if !valid_class_name(name) {
                return Err(err(
                    &child,
                    SchemaErrorKind::Invalid(
                        "expected 1-32 lowercase letters, digits, `_` or `-`".into(),
                    ),
                ));
            }
            Some(name.to_owned())
        }
    };
    map.finish()?;
    Ok(Artifact {
        name,
        paths,
        when,
        retain_secs,
        required,
        class,
    })
}

/// ```yaml
/// checkout:
///   history: full
///   repositories:
///     - {repo: tools, path: vendor/tools, ref: refs/heads/main, history: {depth: 50}}
///   submodules: {private: [engine]}     # or true
///   lfs: true
/// ```
///
/// The run's own repository is the implicit primary checkout at the workspace root; `history` states
/// how much of it the job needs. The primary has no remote or revision here: the run pins those.
fn checkout(path: &str, node: &Node) -> Result<Sources> {
    let mut map = Map::new(path, node)?;
    let history = match map.take("history") {
        None => History::Shallow,
        Some(n) => history(&map.child("history"), n)?,
    };
    let checkouts = match map.take("repositories") {
        None => Vec::new(),
        Some(n) => {
            let child = map.child("repositories");
            expect_seq(&child, n, MAX_CHECKOUTS)?
                .iter()
                .enumerate()
                .map(|(i, n)| repository(&format!("{child}[{i}]"), n))
                .collect::<Result<Vec<_>>>()?
        }
    };
    let submodules = match map.take("submodules") {
        None => None,
        Some(n) => submodules(&map.child("submodules"), n, MAX_CHECKOUTS - checkouts.len())?,
    };
    let lfs = match map.take("lfs") {
        None => false,
        Some(n) => expect_bool(&map.child("lfs"), n)?,
    };
    map.finish()?;
    for (i, extra) in checkouts.iter().enumerate() {
        let path = format!("{}.repositories[{i}].path", path);
        if extra.path == GIT_DIR || extra.path.starts_with(".git/") {
            return Err(err(
                &path,
                SchemaErrorKind::Invalid(
                    "a checkout may not be placed in the checkout's own .git".into(),
                ),
            ));
        }
        for (earlier, first) in checkouts[..i].iter().zip(0..) {
            let nested = |outer: &str, inner: &str| {
                inner
                    .strip_prefix(outer)
                    .is_some_and(|rest| rest.starts_with('/'))
            };
            if earlier.path == extra.path
                || nested(&earlier.path, &extra.path)
                || nested(&extra.path, &earlier.path)
            {
                return Err(err(
                    &path,
                    SchemaErrorKind::Invalid(format!(
                        "overlaps checkouts.repositories[{first}].path"
                    )),
                ));
            }
        }
    }
    Ok(Sources {
        history,
        checkouts,
        submodules,
        lfs,
    })
}

#[derive(Default)]
struct Sources {
    history: History,
    checkouts: Vec<Checkout>,
    submodules: Option<Submodules>,
    lfs: bool,
}

/// `left` is how many repositories the job may still name.
fn submodules(path: &str, node: &Node, left: usize) -> Result<Option<Submodules>> {
    if matches!(node, Node::Bool(_)) {
        return Ok(expect_bool(path, node)?.then(Submodules::default));
    }
    let mut map = Map::new(path, node)?;
    let child = map.child("private");
    let private = map
        .take("private")
        .ok_or_else(|| err(&child, SchemaErrorKind::Missing))
        .and_then(|n| string_list(&child, n, left, MAX_REPO_NAME_BYTES))?;
    map.finish()?;
    for (i, name) in private.iter().enumerate() {
        repo_name(&format!("{child}[{i}]"), name)?;
    }
    Ok(Some(Submodules { private }))
}

/// The name of a repository of the run's own tenant. `owner/name`, as GitHub writes it, would be found nowhere, and only
/// once the job starts.
fn repo_name(path: &str, name: &str) -> Result<()> {
    let why = match name.rsplit_once('/') {
        Some((_, name)) => {
            format!("must be the repository's name in this organization, without its owner: {name}")
        }
        None if name.is_empty() || name.bytes().any(|b| b < 32 || b == 127) => {
            "must name a repository of the run's tenant".into()
        }
        None => return Ok(()),
    };
    Err(err(path, SchemaErrorKind::Invalid(why)))
}

const GIT_DIR: &str = ".git";

fn repository(path: &str, node: &Node) -> Result<Checkout> {
    let mut map = Map::new(path, node)?;
    let repo_path = format!("{path}.repo");
    let repo = map
        .take("repo")
        .ok_or_else(|| err(&repo_path, SchemaErrorKind::Missing))
        .and_then(|n| expect_str(&repo_path, n, MAX_REPO_NAME_BYTES))?;
    repo_name(&repo_path, repo)?;
    let destination_path = format!("{path}.path");
    let destination = map
        .take("path")
        .ok_or_else(|| err(&destination_path, SchemaErrorKind::Missing))
        .and_then(|n| relative_path(&destination_path, n))?;
    let ref_path = format!("{path}.ref");
    let ref_name = map
        .take("ref")
        .ok_or_else(|| err(&ref_path, SchemaErrorKind::Missing))
        .and_then(|n| expect_str(&ref_path, n, MAX_REF_PATTERN_BYTES))?;
    if !valid_exact_ref(ref_name) {
        return Err(err(
            &ref_path,
            SchemaErrorKind::Invalid(
                "must be an exact refs/heads/ or refs/tags/ name, without a wildcard".into(),
            ),
        ));
    }
    let history = match map.take("history") {
        None => History::Shallow,
        Some(n) => history(&map.child("history"), n)?,
    };
    map.finish()?;
    Ok(Checkout {
        repo: repo.to_owned(),
        path: destination,
        ref_name: ref_name.to_owned(),
        history,
    })
}

/// A branch or tag a checkout resolves: the same grammar as an allowed ref, and never a pattern.
fn valid_exact_ref(reference: &str) -> bool {
    sentinel_protocol::source::valid_ref_pattern(reference) && !reference.contains('*')
}

fn history(path: &str, node: &Node) -> Result<History> {
    match node {
        Node::Str(s) if s == "shallow" => Ok(History::Shallow),
        Node::Str(s) if s == "full" => Ok(History::Full),
        Node::Map(_) => {
            let mut map = Map::new(path, node)?;
            let depth_path = format!("{path}.depth");
            let depth = map
                .take("depth")
                .ok_or_else(|| err(&depth_path, SchemaErrorKind::Missing))
                .and_then(|n| match n {
                    Node::Int(value) if (1..=i64::from(MAX_CHECKOUT_DEPTH)).contains(value) => {
                        Ok(*value as u32)
                    }
                    Node::Int(_) => Err(err(
                        &depth_path,
                        SchemaErrorKind::Invalid(format!(
                            "must be between 1 and {MAX_CHECKOUT_DEPTH}"
                        )),
                    )),
                    other => Err(err(
                        &depth_path,
                        SchemaErrorKind::WrongType {
                            expected: "integer",
                            found: other.kind(),
                        },
                    )),
                })?;
            map.finish()?;
            Ok(History::Depth(depth))
        }
        other => Err(err(
            path,
            SchemaErrorKind::Invalid(format!(
                "expected shallow, full or {{depth: N}}, found {}",
                other.kind()
            )),
        )),
    }
}

fn runs_on(path: &str, node: &Node) -> Result<RunsOn> {
    let mut map = Map::new(path, node)?;
    let arch = match map.take("arch") {
        None => None,
        Some(n) => Some(match expect_str(&map.child("arch"), n, 8)? {
            "amd64" => Arch::Amd64,
            "arm64" => Arch::Arm64,
            _ => {
                return Err(err(
                    &map.child("arch"),
                    SchemaErrorKind::Invalid("expected amd64 or arm64".into()),
                ));
            }
        }),
    };
    let labels = match map.take("labels") {
        None => Vec::new(),
        Some(n) => {
            let child = map.child("labels");
            let labels = string_list(&child, n, MAX_LABELS, MAX_ID_BYTES)?;
            for (i, l) in labels.iter().enumerate() {
                if !valid_id(l) {
                    return Err(err(
                        &format!("{child}[{i}]"),
                        SchemaErrorKind::Invalid("labels must match [a-z0-9][a-z0-9_-]*".into()),
                    ));
                }
            }
            labels
        }
    };
    let os = match map.take("os") {
        None => None,
        Some(n) => Some(match expect_str(&map.child("os"), n, 8)? {
            "linux" => Os::Linux,
            "windows" => Os::Windows,
            _ => {
                return Err(err(
                    &map.child("os"),
                    SchemaErrorKind::Invalid("expected linux or windows".into()),
                ));
            }
        }),
    };
    let isolation = match map.take("isolation") {
        None => None,
        Some(n) => Some(match expect_str(&map.child("isolation"), n, 12)? {
            "container" => Isolation::Container,
            "microvm" => Isolation::Microvm,
            "native" => Isolation::Native,
            _ => {
                return Err(err(
                    &map.child("isolation"),
                    SchemaErrorKind::Invalid("expected container, microvm or native".into()),
                ));
            }
        }),
    };
    // Linux jobs run in a container or a microVM; Windows jobs in a Windows guest or natively.
    let linux = os != Some(Os::Windows);
    match isolation {
        Some(Isolation::Native) if linux => {
            return Err(err(
                &map.child("isolation"),
                SchemaErrorKind::Invalid(
                    "native isolation is for Windows jobs (os: windows)".into(),
                ),
            ));
        }
        Some(Isolation::Container) if !linux => {
            return Err(err(
                &map.child("isolation"),
                SchemaErrorKind::Invalid(
                    "Windows jobs run in a microVM or natively, not in a container".into(),
                ),
            ));
        }
        _ => {}
    }
    map.finish()?;
    Ok(RunsOn {
        arch,
        labels,
        os,
        isolation,
    })
}

pub fn valid_image(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes().all(|b| (0x21..=0x7E).contains(&b))
        && !s.starts_with('-')
        && !s.contains("..")
}

/// A job's matrix: one entry per axis, each naming the values `matrix.<axis>` takes, and the combinations to add
/// and to leave out.
fn matrix(path: &str, node: &Node) -> Result<Matrix> {
    let mut map = Map::new(path, node)?;
    if map.entries.is_empty() {
        return Err(err(path, SchemaErrorKind::Empty));
    }
    let include = map.take("include");
    let exclude = map.take("exclude");
    let mut axes = Vec::new();
    for (name, node) in map.entries {
        if name == "include" || name == "exclude" {
            continue;
        }
        let axis = format!("{path}.{name}");
        axis_name(&axis, name)?;
        let items = expect_seq(&axis, node, MAX_AXIS_VALUES)?;
        let mut values = Vec::with_capacity(items.len());
        for (i, item) in items.iter().enumerate() {
            values.push(matrix_value(&format!("{axis}[{i}]"), item)?);
        }
        map.take(name);
        axes.push(MatrixAxis {
            name: name.clone(),
            values,
        });
    }
    let combinations = |child: &str, node: &Node| -> Result<Vec<Vec<(String, Value)>>> {
        expect_seq(child, node, MAX_CELLS_PER_JOB)?
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let at = format!("{child}[{i}]");
                let entry = Map::new(&at, n)?;
                if entry.entries.is_empty() {
                    return Err(err(&at, SchemaErrorKind::Empty));
                }
                entry
                    .entries
                    .iter()
                    .map(|(name, value)| {
                        let at = format!("{at}.{name}");
                        axis_name(&at, name)?;
                        Ok((name.clone(), matrix_value(&at, value)?))
                    })
                    .collect()
            })
            .collect()
    };
    let exclude_path = format!("{path}.exclude");
    let exclude = match exclude {
        None => Vec::new(),
        Some(n) => combinations(&exclude_path, n)?,
    };
    for (i, entry) in exclude.iter().enumerate() {
        if let Some((name, _)) = entry
            .iter()
            .find(|(name, _)| !axes.iter().any(|axis| axis.name == *name))
        {
            return Err(err(
                &format!("{exclude_path}[{i}].{name}"),
                SchemaErrorKind::Invalid("names no axis of this matrix".into()),
            ));
        }
    }
    let include_path = format!("{path}.include");
    let entries = match include {
        None => Vec::new(),
        Some(n) => combinations(&include_path, n)?,
    };
    if axes.is_empty()
        && let Some(first) = entries.first()
    {
        axes = first
            .iter()
            .map(|(name, _)| MatrixAxis {
                name: name.clone(),
                values: Vec::new(),
            })
            .collect();
    }
    if axes.len() > MAX_AXES {
        return Err(err(path, SchemaErrorKind::TooMany { limit: MAX_AXES }));
    }
    let mut include = Vec::with_capacity(entries.len());
    for (i, entry) in entries.into_iter().enumerate() {
        let whole = entry.len() == axes.len();
        let row: Option<Vec<Value>> = axes
            .iter()
            .map(|axis| {
                entry
                    .iter()
                    .find(|(name, _)| *name == axis.name)
                    .map(|(_, value)| value.clone())
            })
            .collect();
        match row {
            Some(row) if whole => include.push(row),
            _ => {
                let names: Vec<&str> = axes.iter().map(|axis| axis.name.as_str()).collect();
                return Err(err(
                    &format!("{include_path}[{i}]"),
                    SchemaErrorKind::Invalid(format!(
                        "is one more combination, so it states a value for each of {} and nothing else",
                        names.join(", ")
                    )),
                ));
            }
        }
    }
    Ok(Matrix {
        axes,
        include,
        exclude,
    })
}

fn axis_name(at: &str, name: &str) -> Result<()> {
    if valid_id(name) {
        return Ok(());
    }
    Err(err(
        at,
        SchemaErrorKind::Invalid(
            "matrix axis names must match [a-z0-9][a-z0-9_-]* and be at most 64 bytes".into(),
        ),
    ))
}

/// It renders into a job name and a check name, so it stays on one line.
fn matrix_value(at: &str, node: &Node) -> Result<Value> {
    match node {
        Node::Str(s)
            if s.is_empty()
                || s.len() > MAX_MATRIX_VALUE_BYTES
                || s.contains(['\n', '\r', '\t']) =>
        {
            Err(err(
                at,
                SchemaErrorKind::Invalid(format!(
                    "a matrix value is 1 to {MAX_MATRIX_VALUE_BYTES} bytes on one line"
                )),
            ))
        }
        Node::Str(s) => Ok(Value::Str(s.clone())),
        Node::Int(i) => Ok(Value::Int(*i)),
        Node::Bool(b) => Ok(Value::Bool(*b)),
        other => Err(err(
            at,
            SchemaErrorKind::WrongType {
                expected: "string, integer or boolean",
                found: other.kind(),
            },
        )),
    }
}

/// An image naming a matrix value is an OCI reference only once the cell has rendered it; any other must be one here.
fn image(path: &str, node: Option<&Node>) -> Result<String> {
    let image = node
        .ok_or_else(|| err(path, SchemaErrorKind::Missing))
        .and_then(|n| expect_str(path, n, 256))?;
    let names_matrix = image.contains("${{")
        && Template::parse(image).is_ok_and(|t| {
            let mut used = Vec::new();
            t.referenced_matrix(&mut used);
            !used.is_empty()
        });
    if !names_matrix && !valid_image(image) {
        return Err(err(
            path,
            SchemaErrorKind::Invalid("must be an OCI image reference".into()),
        ));
    }
    Ok(image.to_owned())
}

fn job(path: &str, node: &Node, policy: &ResourcePolicy, inputs: &Inputs) -> Result<DeclaredJob> {
    let mut map = Map::new(path, node)?;
    let matrix = match map.take("matrix") {
        None => Matrix::default(),
        Some(n) => matrix(&map.child("matrix"), n)?,
    };
    let axes = matrix.values();
    let stated_image = map.take("image");
    let needs = match map.take("needs") {
        None => Vec::new(),
        Some(n) => {
            let child = map.child("needs");
            let items = expect_seq(&child, n, MAX_NEEDS)?;
            let mut out = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                out.push(expect_id(&format!("{child}[{i}]"), item)?.to_owned());
            }
            out
        }
    };
    let condition = match map.take("if") {
        Some(n) => Some(condition(&map.child("if"), n, inputs, &axes)?),
        None => None,
    };
    let paths = paths(&mut map)?;
    let mut runs_on = match map.take("runs_on") {
        None => RunsOn::default(),
        Some(n) => runs_on(&map.child("runs_on"), n)?,
    };
    let image_path = map.child("image");
    let image = match stated_image {
        Some(_) if runs_on.os == Some(Os::Windows) => {
            return Err(err(
                &image_path,
                SchemaErrorKind::Invalid(
                    "a Windows job names no image: it runs in the one its worker's operator built, and `runs_on.labels` choose between workers"
                        .into(),
                ),
            ));
        }
        None if runs_on.os == Some(Os::Windows) => WINDOWS_IMAGE.to_owned(),
        stated => image(&image_path, stated)?,
    };
    let resources = resources(&map.child("resources"), map.take("resources"), policy)?;
    let timeout_secs = match map.take("timeout") {
        None => DEFAULT_JOB_TIMEOUT_SECS,
        Some(n) => timeout(&map.child("timeout"), n)?,
    };
    let env = match map.take("env") {
        Some(n) => env(&map.child("env"), n, inputs, &axes)?,
        None => Vec::new(),
    };
    let workdir = match map.take("workdir") {
        Some(n) => Some(relative_path(&map.child("workdir"), n)?),
        None => None,
    };
    let Sources {
        history,
        checkouts,
        submodules,
        lfs,
    } = match map.take("checkout") {
        None => Sources::default(),
        Some(n) => checkout(&map.child("checkout"), n)?,
    };
    let steps_path = map.child("steps");
    let steps = map
        .take("steps")
        .ok_or_else(|| err(&steps_path, SchemaErrorKind::Missing))
        .and_then(|n| expect_seq(&steps_path, n, MAX_STEPS_PER_JOB))?
        .iter()
        .enumerate()
        .map(|(i, n)| step(&format!("{steps_path}[{i}]"), n, inputs, &axes, runs_on.os))
        .collect::<Result<Vec<_>>>()?;
    let cache = match map.take("cache") {
        None => Vec::new(),
        Some(n) => {
            let child = map.child("cache");
            expect_seq(&child, n, MAX_CACHES)?
                .iter()
                .enumerate()
                .map(|(i, n)| cache(&format!("{child}[{i}]"), n))
                .collect::<Result<Vec<_>>>()?
        }
    };
    caches_lie_apart(&map.child("cache"), &cache)?;
    let secrets = match map.take("secrets") {
        None => Vec::new(),
        Some(n) => secret_names(&map.child("secrets"), n)?,
    };
    let locks = match map.take("locks") {
        None => Vec::new(),
        Some(n) => locks(&map.child("locks"), n)?,
    };
    let repeatable = match map.take("repeatable") {
        None => false,
        Some(n) => expect_bool(&map.child("repeatable"), n)?,
    };
    let may_fail = match map.take("may_fail") {
        None => false,
        Some(n) => expect_bool(&map.child("may_fail"), n)?,
    };
    let approval = match map.take("approval") {
        None => None,
        Some(n) => Some(approval(&map.child("approval"), n)?),
    };
    let docker = match map.take("docker") {
        None => false,
        Some(n) => expect_bool(&map.child("docker"), n)?,
    };
    if docker {
        let linux = runs_on.os.is_none_or(|os| os == Os::Linux);
        let amd64 = runs_on.arch.is_none_or(|arch| arch == Arch::Amd64);
        let vm = runs_on
            .isolation
            .is_none_or(|stated| stated == Isolation::Microvm);
        if !(linux && amd64 && vm) {
            return Err(err(
                &map.child("docker"),
                SchemaErrorKind::Invalid(
                    "a Docker engine controls the machine it runs on, so a job has one only in a virtual machine of its own: leave out `isolation`, or say `isolation: microvm`; this needs an x86_64 Linux worker with KVM"
                        .into(),
                ),
            ));
        }
        runs_on.isolation = Some(Isolation::Microvm);
    }
    let registry_auth = match map.take("registry_auth") {
        None => None,
        Some(n) => {
            let path = map.child("registry_auth");
            let name = expect_str(&path, n, MAX_ID_BYTES)?;
            validate_secret_name(&path, name)?;
            Some(name.to_owned())
        }
    };
    if registry_auth
        .as_ref()
        .is_some_and(|name| !secrets.iter().any(|declared| declared == name))
    {
        return Err(err(
            &map.child("registry_auth"),
            SchemaErrorKind::Invalid("registry_auth must be declared by the job's secrets".into()),
        ));
    }
    let permissions = match map.take("permissions") {
        None => Vec::new(),
        Some(n) => permissions(&map.child("permissions"), n)?,
    };
    if !permissions.is_empty()
        && let Some(name) = TOKEN_VARIABLES.into_iter().find(|name| {
            job_env_has_name(&env, name)
                || steps.iter().any(|step| {
                    job_env_has_name(&step.env, name)
                        || step.secrets.iter().any(|secret| secret == name)
                })
        })
    {
        return Err(err(
            &map.child("permissions"),
            SchemaErrorKind::Invalid(format!(
                "the job's token is in {name}, which the job sets itself"
            )),
        ));
    }
    for (step_index, step) in steps.iter().enumerate() {
        let path = format!("{steps_path}[{step_index}]");
        for name in step
            .secrets
            .iter()
            .chain(step.secret_files.iter().map(|f| &f.name))
        {
            if !secrets.iter().any(|declared| declared == name) {
                return Err(err(
                    &path,
                    SchemaErrorKind::Invalid("step secrets must be declared by the job".into()),
                ));
            }
            if name == "CI"
                || name.starts_with("SENTINEL_")
                || job_env_has_name(&env, name)
                || step.env.iter().any(|(env_name, _)| env_name == name)
            {
                return Err(err(
                    &path,
                    SchemaErrorKind::Invalid(
                        "secret target conflicts with a reserved or ordinary environment variable"
                            .into(),
                    ),
                ));
            }
        }
        for (i, file) in step.secret_files.iter().enumerate() {
            if step.secret_files[..i].iter().any(|previous| {
                previous.path == file.path
                    || previous
                        .path
                        .strip_prefix(&file.path)
                        .is_some_and(|suffix| suffix.starts_with('/'))
                    || file
                        .path
                        .strip_prefix(&previous.path)
                        .is_some_and(|suffix| suffix.starts_with('/'))
            }) {
                return Err(err(
                    &path,
                    SchemaErrorKind::Invalid("overlapping secret file paths".into()),
                ));
            }
        }
    }
    let artifacts = match map.take("artifacts") {
        None => Vec::new(),
        Some(n) => {
            let child = map.child("artifacts");
            expect_seq(&child, n, MAX_ARTIFACTS)?
                .iter()
                .enumerate()
                .map(|(i, n)| artifact(&format!("{child}[{i}]"), n, &steps))
                .collect::<Result<Vec<_>>>()?
        }
    };
    // One output name means one value in the job: a later step reads `version`, and two steps writing it would
    // make which one it reads depend on the order nobody declared.
    let mut outputs_seen: Vec<&str> = Vec::new();
    let mut declared: usize = 0;
    for (step_index, step) in steps.iter().enumerate() {
        for (i, name) in step.outputs.iter().enumerate() {
            if outputs_seen.contains(&name.as_str()) {
                return Err(err(
                    &format!("{steps_path}[{step_index}].outputs[{i}]"),
                    SchemaErrorKind::Invalid("duplicate output".into()),
                ));
            }
            outputs_seen.push(name);
        }
        declared += step.outputs.len();
    }
    if declared > MAX_OUTPUTS {
        return Err(err(
            &steps_path,
            SchemaErrorKind::Invalid(format!(
                "declares more than {MAX_OUTPUTS} outputs across its steps"
            )),
        ));
    }
    let outputs_path = map.child("outputs");
    let outputs = match map.take("outputs") {
        None => Vec::new(),
        Some(n) => {
            let names = output_names(&outputs_path, n, MAX_JOB_OUTPUTS)?;
            for (i, name) in names.iter().enumerate() {
                if !outputs_seen.contains(&name.as_str()) {
                    return Err(err(
                        &format!("{outputs_path}[{i}]"),
                        SchemaErrorKind::Invalid(
                            "a job output must be declared by one of the job's steps".into(),
                        ),
                    ));
                }
            }
            names
        }
    };
    let finalize = match map.take("finalize") {
        None => None,
        Some(n) => Some(finalize(
            &map.child("finalize"),
            n,
            inputs,
            &axes,
            runs_on.os,
        )?),
    };
    let handoff = match map.take("handoff") {
        None => Vec::new(),
        Some(n) => handoffs(&map.child("handoff"), n, &needs)?,
    };
    let services = match map.take("services") {
        None => Vec::new(),
        Some(n) => services(&map.child("services"), n)?,
    };
    if !services.is_empty() {
        if docker {
            return Err(err(
                &map.child("services"),
                SchemaErrorKind::Invalid(
                    "a job with `docker` runs in a microVM, and services run beside a container: start them with `docker compose` instead"
                        .into(),
                ),
            ));
        }
        // Said here, so that placement and the worker's default follow it as they follow a job that states it.
        if runs_on.os == Some(Os::Windows)
            || *runs_on.isolation.get_or_insert(Isolation::Container) != Isolation::Container
        {
            return Err(err(
                &map.child("services"),
                SchemaErrorKind::Invalid(
                    "services run beside a job in a container: leave out `isolation: microvm` and `os: windows`"
                        .into(),
                ),
            ));
        }
        // What a service holds is not among the inputs a result is known by.
        if map.entries.iter().any(|(key, _)| key == "reuse") {
            return Err(err(
                &map.child("services"),
                SchemaErrorKind::Invalid(
                    "a job with services cannot reuse an earlier result: remove `reuse`".into(),
                ),
            ));
        }
    }
    let reuse = match map.take("reuse") {
        None => None,
        Some(n) => {
            let child = map.child("reuse");
            let declared = reuse(
                &child,
                n,
                &Shapes {
                    condition: &condition,
                    outputs: &outputs,
                    handoff: &handoff,
                    checkouts: &checkouts,
                    submodules: submodules.is_some(),
                    finalize: &finalize,
                    steps: &steps,
                    artifacts: &artifacts,
                    secrets: &secrets,
                    permissions: &permissions,
                    docker,
                },
            )?;
            Some(declared)
        }
    };
    if runs_on.os == Some(Os::Windows) {
        let without = |name: &str, why: &str| {
            Err(err(&map.child(name), SchemaErrorKind::Invalid(why.into())))
        };
        if reuse.is_some() {
            return without(
                "reuse",
                "a Windows job cannot reuse an earlier result: remove `reuse`",
            );
        }
        if registry_auth.is_some() {
            return without(
                "registry_auth",
                "a Windows job has no image from a registry",
            );
        }
        if steps.iter().any(|step| !step.secret_files.is_empty()) {
            return without(
                "steps",
                "a Windows job gets its secrets as variables only: use `secrets` instead of `secret_files`",
            );
        }
    }
    map.finish()?;
    Ok(DeclaredJob {
        job: Job {
            image,
            needs,
            condition,
            paths,
            runs_on,
            resources,
            timeout_secs,
            env,
            workdir,
            steps,
            cache,
            artifacts,
            locks,
            repeatable,
            may_fail,
            approval,
            docker,
            secrets,
            registry_auth,
            permissions,
            outputs,
            handoff,
            finalize,
            history,
            submodules,
            lfs,
            checkouts,
            reuse,
            services,
        },
        matrix,
    })
}

/// ```yaml
/// reuse:
///   inputs: [Cargo.toml, Cargo.lock, "crates/**/src/**.rs"]   # by digest, in the key
///   paths: [target/release]                                   # directories the result consists of
/// ```
///
/// Reuse is opt-in and narrow on purpose: a task whose inputs the document cannot name completely is not
/// reusable, so every shape that would make the key a guess is refused here instead of at the worker.
/// The shapes of one job a reuse declaration has to be judged against: everything that would make a key
/// incomplete or a served result behave differently from a run.
struct Shapes<'a> {
    condition: &'a Option<Expr>,
    outputs: &'a [String],
    handoff: &'a [Handoff],
    checkouts: &'a [Checkout],
    submodules: bool,
    finalize: &'a Option<Finalize>,
    steps: &'a [Step],
    artifacts: &'a [Artifact],
    secrets: &'a [String],
    permissions: &'a [Permission],
    docker: bool,
}

fn reuse(path: &str, node: &Node, shapes: &Shapes<'_>) -> Result<Reuse> {
    let mut map = Map::new(path, node)?;
    let inputs_path = map.child("inputs");
    let inputs = map
        .take("inputs")
        .ok_or_else(|| err(&inputs_path, SchemaErrorKind::Missing))
        .and_then(|n| string_list(&inputs_path, n, MAX_REUSE_INPUTS, 256))?;
    for (i, pattern) in inputs.iter().enumerate() {
        if !valid_hash_pattern(pattern) {
            return Err(err(
                &format!("{inputs_path}[{i}]"),
                SchemaErrorKind::Invalid(
                    "must be a relative hash_files pattern without `..`, an empty segment or a leading `/`"
                        .into(),
                ),
            ));
        }
    }
    let paths_path = map.child("paths");
    let paths = map
        .take("paths")
        .ok_or_else(|| err(&paths_path, SchemaErrorKind::Missing))
        .and_then(|n| string_list(&paths_path, n, MAX_REUSE_PATHS, 256))?;
    for (i, output) in paths.iter().enumerate() {
        if !valid_relative_path(output) {
            return Err(err(
                &format!("{paths_path}[{i}]"),
                SchemaErrorKind::Invalid(
                    "must be a normalised relative workspace directory without `..`".into(),
                ),
            ));
        }
        // The worker keeps cache and result views in one private workspace directory; a path declared
        // inside it could never be captured, so it is refused here instead of silently never reusing.
        if output.split('/').next() == Some(PRIVATE_WORKSPACE_DIR) {
            return Err(err(
                &format!("{paths_path}[{i}]"),
                SchemaErrorKind::Invalid(format!(
                    "must not be inside `{PRIVATE_WORKSPACE_DIR}`, which the worker owns"
                )),
            ));
        }
    }
    map.finish()?;
    // A secret value is never read into a key, so a job that needs one cannot state a complete identity.
    if let Some(name) = shapes.secrets.first() {
        return Err(err(
            path,
            SchemaErrorKind::Invalid(format!(
                "a job that opts into reuse cannot declare secrets: `{name}` has no place in the key"
            )),
        ));
    }
    if !shapes.permissions.is_empty() {
        return Err(err(
            path,
            SchemaErrorKind::Invalid(
                "a job that opts into reuse cannot declare permissions: what it does with a token is not in its result"
                    .into(),
            ),
        ));
    }
    if shapes.docker {
        return Err(err(
            path,
            SchemaErrorKind::Invalid(
                "a job that opts into reuse cannot have `docker`: the images it pulls are not in the key"
                    .into(),
            ),
        ));
    }
    // A served result cannot evaluate a condition, because nothing of the job runs to reach it.
    if shapes.condition.is_some() {
        return Err(err(
            path,
            SchemaErrorKind::Invalid(
                "a job that opts into reuse cannot state `if`; a served result is never re-decided"
                    .into(),
            ),
        ));
    }
    if let Some(step) = shapes.steps.iter().find(|step| step.condition.is_some()) {
        return Err(err(
            path,
            SchemaErrorKind::Invalid(format!(
                "a job that opts into reuse cannot state a step `if`, found one on `{}`",
                step.id
            )),
        ));
    }
    // A result is reused as passed, so nothing of the job that made it may have failed.
    if let Some(step) = shapes.steps.iter().find(|step| step.may_fail) {
        return Err(err(
            path,
            SchemaErrorKind::Invalid(format!(
                "a job that opts into reuse cannot have a step that may fail, found `{}`",
                step.id
            )),
        ));
    }
    // A step-triggered artifact publishes as its step completes, and a served result has no such completion.
    if shapes
        .artifacts
        .iter()
        .any(|artifact| artifact.when.step().is_some())
    {
        return Err(err(
            path,
            SchemaErrorKind::Invalid(
                "a job that opts into reuse cannot publish an artifact behind `when: step:<id>`"
                    .into(),
            ),
        ));
    }
    // A declared output is a value a step writes and a dependent job reads; nothing of a served job runs to
    // write one, so the jobs that need this one would read nothing.
    if let Some(name) = shapes.outputs.first() {
        return Err(err(
            path,
            SchemaErrorKind::Invalid(format!(
                "a job that opts into reuse cannot declare output `{name}`; no step of a served job runs to write it"
            )),
        ));
    }
    // A handoff is an artifact of another job, brought into this workspace before its steps run: it is an
    // input the key cannot name, so a result sealed with one could be served for different bytes.
    if let Some(handoff) = shapes.handoff.first() {
        return Err(err(
            path,
            SchemaErrorKind::Invalid(format!(
                "a job that opts into reuse cannot take a handoff, found `{}` of `{}`; the bytes it brings are not in the key",
                handoff.artifact, handoff.from
            )),
        ));
    }
    // An additional checkout names a branch, and the commit it resolves to for a run is not in the key.
    if let Some(extra) = shapes.checkouts.first() {
        return Err(err(
            path,
            SchemaErrorKind::Invalid(format!(
                "a job that opts into reuse cannot check out another repository, found one at `{}`; the commit it brings is not in the key",
                extra.path
            )),
        ));
    }
    if shapes.submodules {
        return Err(err(
            path,
            SchemaErrorKind::Invalid(
                "a job that opts into reuse cannot check out submodules: the commits they are at are not in the key"
                    .into(),
            ),
        ));
    }
    // A finalizer runs once the steps have ended, and a served job runs none of them.
    if shapes.finalize.is_some() {
        return Err(err(
            path,
            SchemaErrorKind::Invalid(
                "a job that opts into reuse cannot declare `finalize`; a served result runs no finalizer"
                    .into(),
            ),
        ));
    }
    Ok(Reuse { inputs, paths })
}

/// Whether a string is a `hash_files` pattern the resolver accepts: relative, no empty segment, no `..`.
/// Globs are the resolver's business; a pattern that matches nothing is a runtime miss, not a schema error.
fn valid_hash_pattern(pattern: &str) -> bool {
    !pattern.is_empty()
        && pattern.len() <= 256
        && !pattern.starts_with('/')
        && pattern
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

/// ```yaml
/// locks: [db/staging]                              # shorthand for the default wait
/// locks:
///   - {name: db/staging, wait: 30m}
/// ```
fn locks(path: &str, node: &Node) -> Result<Vec<Lock>> {
    let items = expect_seq(path, node, MAX_LOCKS)?;
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let at = format!("{path}[{i}]");
        let (name, wait) = match item {
            Node::Str(_) => (expect_str(&at, item, MAX_LOCK_NAME_BYTES)?, None),
            Node::Map(_) => {
                let mut map = Map::new(&at, item)?;
                let name_path = map.child("name");
                let name = map
                    .take("name")
                    .ok_or_else(|| err(&name_path, SchemaErrorKind::Missing))
                    .and_then(|n| expect_str(&name_path, n, MAX_LOCK_NAME_BYTES))?;
                let wait = match map.take("wait") {
                    None => None,
                    Some(n) => Some(wait_bound(&map.child("wait"), n)?),
                };
                map.finish()?;
                (name, wait)
            }
            other => {
                return Err(err(
                    &at,
                    SchemaErrorKind::WrongType {
                        expected: "string",
                        found: other.kind(),
                    },
                ));
            }
        };
        if !valid_lock_name(name) {
            return Err(err(
                &at,
                SchemaErrorKind::Invalid(
                    "must name a resource in [A-Za-z0-9._:/-], at most 128 bytes, without a leading, \
trailing or doubled `/`"
                        .into(),
                ),
            ));
        }
        if out.iter().any(|lock: &Lock| lock.name == name) {
            return Err(err(
                &at,
                SchemaErrorKind::Invalid(format!("duplicate lock `{name}`")),
            ));
        }
        out.push(Lock {
            name: name.to_owned(),
            wait_secs: wait.unwrap_or(DEFAULT_LOCK_WAIT_SECS),
        });
    }
    Ok(out)
}

fn wait_bound(path: &str, node: &Node) -> Result<u64> {
    let s = expect_str(path, node, 32)?;
    match parse_duration_secs(s) {
        Some(0) | None => Err(err(
            path,
            SchemaErrorKind::Invalid("expected a positive duration such as 20m or 1h30m".into()),
        )),
        Some(secs) if secs > MAX_TIMEOUT_SECS => Err(err(
            path,
            SchemaErrorKind::Invalid(format!("exceeds the maximum of {MAX_TIMEOUT_SECS} seconds")),
        )),
        Some(secs) => Ok(secs),
    }
}

/// A resource name identifies a thing outside Sentinel, so it is literal: no template, no expansion.
fn valid_lock_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_LOCK_NAME_BYTES
        && !s.starts_with('/')
        && !s.ends_with('/')
        && !s.contains("//")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-' | b'/'))
}

fn job_env_has_name(env: &[(String, Template)], name: &str) -> bool {
    env.iter().any(|(env_name, _)| env_name == name)
}

/// ```yaml
/// inputs:
///   target: {type: string, max_length: 40}          # required of a manual dispatch
///   tag: {type: string, max_length: 40, default: "", description: What to deploy}
///   worker_count: {type: integer, min: 1, max: 8, default: 2}
///   full: {type: boolean, default: false}
///   profile: {type: choice, values: [debug, release], default: debug}
/// ```
fn inputs(path: &str, node: &Node) -> Result<Inputs> {
    let map = Map::new(path, node)?;
    if map.entries.is_empty() {
        return Err(err(path, SchemaErrorKind::Empty));
    }
    if map.entries.len() > MAX_INPUTS {
        return Err(err(path, SchemaErrorKind::TooMany { limit: MAX_INPUTS }));
    }
    let mut out: Vec<(String, InputSpec)> = Vec::with_capacity(map.entries.len());
    for (name, node) in map.entries {
        let child = map.child(name);
        if !valid_input_name(name) {
            return Err(err(
                &child,
                SchemaErrorKind::Invalid(
                    "input names must match [a-z][a-z0-9_]* and be at most 32 bytes".into(),
                ),
            ));
        }
        if out.iter().any(|(existing, _)| existing == name) {
            return Err(err(
                &child,
                SchemaErrorKind::Invalid("duplicate input".into()),
            ));
        }
        out.push((name.clone(), input(&child, node)?));
    }
    Ok(Inputs::new(out))
}

fn input(path: &str, node: &Node) -> Result<InputSpec> {
    let mut map = Map::new(path, node)?;
    let type_path = map.child("type");
    let declared = map
        .take("type")
        .ok_or_else(|| err(&type_path, SchemaErrorKind::Missing))?;
    let kind = match expect_str(&type_path, declared, 16)? {
        "string" => {
            let max_path = map.child("max_length");
            let max_length = map
                .take("max_length")
                .ok_or_else(|| err(&max_path, SchemaErrorKind::Missing))
                .and_then(|n| expect_int(&max_path, n, 1, MAX_INPUT_STRING_BYTES as i64))?
                as u16;
            let min_path = map.child("min_length");
            let min_length = match map.take("min_length") {
                None => 0,
                Some(n) => expect_int(&min_path, n, 0, max_length as i64)? as u16,
            };
            InputKind::Str {
                min_length,
                max_length,
            }
        }
        "choice" => {
            let values_path = map.child("values");
            let values = map
                .take("values")
                .ok_or_else(|| err(&values_path, SchemaErrorKind::Missing))
                .and_then(|n| string_list(&values_path, n, MAX_CHOICE_VALUES, MAX_CHOICE_BYTES))?;
            for (i, value) in values.iter().enumerate() {
                if values[..i].iter().any(|previous| previous == value) {
                    return Err(err(
                        &format!("{values_path}[{i}]"),
                        SchemaErrorKind::Invalid("duplicate value".into()),
                    ));
                }
            }
            InputKind::Choice { values }
        }
        "boolean" => InputKind::Bool,
        "integer" => {
            let min_path = map.child("min");
            let min = map
                .take("min")
                .ok_or_else(|| err(&min_path, SchemaErrorKind::Missing))
                .and_then(|n| expect_literal_int(&min_path, n))?;
            let max_path = map.child("max");
            let max = map
                .take("max")
                .ok_or_else(|| err(&max_path, SchemaErrorKind::Missing))
                .and_then(|n| expect_literal_int(&max_path, n))?;
            if min >= max {
                return Err(err(
                    &max_path,
                    SchemaErrorKind::Invalid("must be greater than the minimum".into()),
                ));
            }
            InputKind::Int { min, max }
        }
        _ => {
            return Err(err(
                &type_path,
                SchemaErrorKind::Invalid("expected string, choice, boolean or integer".into()),
            ));
        }
    };
    let default = match map.take("default") {
        None => None,
        Some(n) => {
            let default_path = map.child("default");
            let value = match (&kind, n) {
                (InputKind::Str { .. } | InputKind::Choice { .. }, Node::Str(s)) => {
                    InputValue::Str(s.clone())
                }
                (InputKind::Bool, Node::Bool(b)) => InputValue::Bool(*b),
                (InputKind::Int { .. }, Node::Int(i)) => InputValue::Int(*i),
                _ => {
                    return Err(err(
                        &default_path,
                        SchemaErrorKind::WrongType {
                            expected: match kind.type_name() {
                                "string" => "string",
                                "choice" => "string",
                                "boolean" => "boolean",
                                _ => "integer",
                            },
                            found: n.kind(),
                        },
                    ));
                }
            };
            if !kind.holds(&value) {
                return Err(err(
                    &default_path,
                    SchemaErrorKind::Invalid(format!("must be {}", kind.bound())),
                ));
            }
            Some(value)
        }
    };
    let description_path = map.child("description");
    let description = match map.take("description") {
        None => None,
        Some(n) => {
            let text = expect_str(&description_path, n, MAX_INPUT_DESCRIPTION_BYTES)?;
            if text.contains(char::is_control) {
                return Err(err(
                    &description_path,
                    SchemaErrorKind::Invalid("must be one line of text".into()),
                ));
            }
            Some(text.to_owned())
        }
    };
    map.finish()?;
    Ok(InputSpec {
        kind,
        default,
        description,
    })
}

fn expect_int(path: &str, node: &Node, lo: i64, hi: i64) -> Result<i64> {
    match expect_literal_int(path, node) {
        Ok(v) if v >= lo && v <= hi => Ok(v),
        Ok(_) => Err(err(
            path,
            SchemaErrorKind::Invalid(format!("must be between {lo} and {hi}")),
        )),
        Err(e) => Err(e),
    }
}

fn expect_literal_int(path: &str, node: &Node) -> Result<i64> {
    match node {
        Node::Int(v) => Ok(*v),
        other => Err(err(
            path,
            SchemaErrorKind::WrongType {
                expected: "integer",
                found: other.kind(),
            },
        )),
    }
}

/// The patterns themselves are judged by the compiler, once matrix values are in them.
fn paths(map: &mut Map<'_>) -> Result<Vec<String>> {
    let Some(node) = map.take("paths") else {
        return Ok(Vec::new());
    };
    let path = map.child("paths");
    let patterns = string_list(&path, node, MAX_PATH_PATTERNS, MAX_PATH_PATTERN_BYTES)?;
    if patterns.is_empty() {
        return Err(err(&path, SchemaErrorKind::Empty));
    }
    Ok(patterns)
}

/// The `on`, `concurrency`, `inputs`, `paths` and `jobs` of one pipeline, at the document's root or under
/// `pipelines.<name>`.
fn pipeline(map: &mut Map<'_>, policy: &ResourcePolicy) -> Result<Pipeline> {
    let on = match map.take("on") {
        None => return Err(err(&map.child("on"), SchemaErrorKind::Missing)),
        Some(node) => parse_triggers(&map.child("on"), node)?,
    };
    let concurrency = match map.take("concurrency") {
        None => None,
        Some(n) => {
            let path = map.child("concurrency");
            let mut c = Map::new(&path, n)?;
            let group = c
                .take("group")
                .ok_or_else(|| err(&format!("{path}.group"), SchemaErrorKind::Missing))
                .and_then(|n| template(&format!("{path}.group"), n, 256))?;
            if group.min_phase() > Phase::Dispatch {
                return Err(err(
                    &format!("{path}.group"),
                    SchemaErrorKind::Invalid(
                        "may only use event, repo, run and inputs context (no needs or hash_files)"
                            .into(),
                    ),
                ));
            }
            let cancel_in_progress = match c.take("cancel_in_progress") {
                None => false,
                Some(n) => expect_bool(&format!("{path}.cancel_in_progress"), n)?,
            };
            c.finish()?;
            Some(Concurrency {
                group,
                cancel_in_progress,
            })
        }
    };
    let inputs = match map.take("inputs") {
        None => Inputs::default(),
        Some(n) => inputs(&map.child("inputs"), n)?,
    };
    let paths = paths(map)?;
    let jobs = match map.take("jobs") {
        None => return Err(err(&map.child("jobs"), SchemaErrorKind::Missing)),
        Some(n) => {
            let jobs_path = map.child("jobs");
            let jobs_map = Map::new(&jobs_path, n)?;
            if jobs_map.entries.is_empty() {
                return Err(err(&jobs_path, SchemaErrorKind::Empty));
            }
            if jobs_map.entries.len() > MAX_JOBS {
                return Err(err(
                    &jobs_path,
                    SchemaErrorKind::TooMany { limit: MAX_JOBS },
                ));
            }
            let mut out = Vec::with_capacity(jobs_map.entries.len());
            for (name, node) in jobs_map.entries {
                let path = format!("{jobs_path}.{name}");
                if !valid_id(name) {
                    return Err(err(
                        &path,
                        SchemaErrorKind::Invalid(
                            "job names must match [a-z0-9][a-z0-9_-]* and be at most 64 bytes"
                                .into(),
                        ),
                    ));
                }
                out.push((name.clone(), job(&path, node, policy, &inputs)?));
            }
            out
        }
    };
    Ok(Pipeline {
        on,
        concurrency,
        inputs,
        paths,
        jobs,
    })
}

pub fn decode(root: &Node, policy: &ResourcePolicy) -> Result<Document> {
    let mut map = Map::new("", root)?;
    match map.take("schema") {
        Some(Node::Int(v)) if *v == SCHEMA_VERSION => {}
        Some(Node::Int(v)) => {
            return Err(err(
                "schema",
                SchemaErrorKind::UnsupportedSchema { found: Some(*v) },
            ));
        }
        _ => {
            return Err(err(
                "schema",
                SchemaErrorKind::UnsupportedSchema { found: None },
            ));
        }
    }
    let named = match map.take("pipelines") {
        None => Vec::new(),
        Some(n) => {
            let pipes = Map::new("pipelines", n)?;
            if pipes.entries.is_empty() {
                return Err(err("pipelines", SchemaErrorKind::Empty));
            }
            if pipes.entries.len() > MAX_PIPELINES {
                return Err(err(
                    "pipelines",
                    SchemaErrorKind::TooMany {
                        limit: MAX_PIPELINES,
                    },
                ));
            }
            let mut out: Vec<(String, Pipeline)> = Vec::with_capacity(pipes.entries.len());
            for (name, node) in pipes.entries {
                let path = format!("pipelines.{name}");
                if !valid_id(name) {
                    return Err(err(
                        &path,
                        SchemaErrorKind::Invalid(
                            "pipeline names must match [a-z0-9][a-z0-9_-]* and be at most 64 bytes"
                                .into(),
                        ),
                    ));
                }
                let mut inner = Map::new(&path, node)?;
                let compiled = pipeline(&mut inner, policy)?;
                inner.finish()?;
                out.push((name.clone(), compiled));
            }
            out.sort_by(|a, b| a.0.cmp(&b.0));
            out
        }
    };
    // The unnamed pipeline of schema 1: absent only when the document declares named ones. Any of
    // its keys means the root is that pipeline, and `pipeline` reports whichever one is missing.
    let has_default = map.entries.iter().any(|(key, _)| {
        matches!(
            key.as_str(),
            "on" | "concurrency" | "inputs" | "paths" | "jobs"
        )
    });
    let default = if has_default {
        Some(pipeline(&mut map, policy)?)
    } else {
        None
    };
    map.finish()?;
    if default.is_none() && named.is_empty() {
        return Err(err(
            "pipelines",
            SchemaErrorKind::Invalid("declares no pipeline".into()),
        ));
    }
    Ok(Document { default, named })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job_with(
        checkout: &str,
    ) -> std::result::Result<crate::compile::CompiledPipeline, crate::Error> {
        let text = format!(
            "schema: 1\non: [push]\njobs:\n  a:\n    image: busybox\n    {checkout}\n    steps:\n      - id: s\n        run: echo\n"
        );
        crate::compile_str(&text)
    }

    #[test]
    fn a_checkout_cannot_escape_the_workspace() {
        for path in [
            "../outside",
            "/etc",
            "vendor/../../etc",
            "vendor//x",
            "vendor/",
            "./vendor",
            "vendor/./x",
            r"vendor\x",
            ".git/hooks",
        ] {
            let error = job_with(&format!(
                "checkout: {{repositories: [{{repo: shared, path: '{path}', ref: refs/heads/main}}]}}"
            ))
            .expect_err(path);
            assert!(
                matches!(&error, crate::Error::Schema(e) if e.path.contains("path")),
                "{path}: {error}"
            );
        }
    }

    #[test]
    fn a_checkout_can_have_submodules_and_files_from_git_lfs() {
        let spec = |text: &str| job_with(text).map(|p| p.jobs[0].spec.clone());
        let plain = spec("checkout: {submodules: false}").unwrap();
        assert_eq!((plain.submodules, plain.lfs), (None, false));
        let all = spec("checkout: {submodules: true, lfs: true}").unwrap();
        assert_eq!(all.submodules, Some(Submodules::default()));
        assert!(all.lfs);
        let named = spec("checkout: {submodules: {private: [engine]}, repositories: [{repo: shared, path: x, ref: refs/heads/main}]}").unwrap();
        assert!(named.repositories().eq(["shared", "engine"]));
        for bad in [
            "checkout: {submodules: recursive}",
            "checkout: {submodules: {}}",
            "checkout: {submodules: {private: ['']}}",
            "checkout: {submodules: {private: [acme/engine]}}",
            "checkout: {submodules: {private: [a, b, c, d, e, f, g, h, i]}}",
            "checkout: {lfs: 1}",
            "checkout: {submodules: true}\n    reuse: {inputs: [Cargo.lock], paths: [dist]}",
        ] {
            assert!(spec(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_checkout_names_a_repository_an_exact_ref_and_a_history() {
        let ok = job_with(
            "checkout: {repositories: [{repo: shared, path: vendor/shared, ref: refs/heads/main}]}",
        )
        .unwrap();
        let extra = &ok.jobs[0].spec.checkouts[0];
        assert_eq!(
            (extra.history, extra.path.as_str()),
            (History::Shallow, "vendor/shared")
        );
        assert_eq!(ok.jobs[0].spec.history, History::Shallow);
        for (case, expected) in [
            (
                "checkout: {repositories: [{repo: shared, path: vendor, ref: 'refs/tags/v*'}]}",
                "ref",
            ),
            (
                "checkout: {repositories: [{repo: shared, path: vendor, ref: main}]}",
                "ref",
            ),
            (
                "checkout: {repositories: [{repo: shared, path: vendor}]}",
                "ref",
            ),
            (
                "checkout: {repositories: [{path: vendor, ref: refs/heads/main}]}",
                "repo",
            ),
            (
                "checkout: {repositories: [{repo: 'a\u{7}b', path: vendor, ref: refs/heads/main}]}",
                "repo",
            ),
            (
                "checkout: {repositories: [{repo: acme/shared, path: vendor, ref: refs/heads/main}]}",
                "repo",
            ),
            (
                "checkout: {repositories: [{repo: shared, ref: refs/heads/main}]}",
                "path",
            ),
            (
                "checkout: {repositories: [{repo: shared, path: vendor, ref: refs/heads/main, extra: 1}]}",
                "repositories[0]",
            ),
            ("checkout: {depth: 4}", "checkout"),
        ] {
            let error = job_with(case).expect_err(case);
            assert!(
                matches!(&error, crate::Error::Schema(e) if e.path.contains(expected)),
                "{case}: {error}"
            );
        }
    }

    #[test]
    fn a_checkout_history_is_shallow_full_or_a_bounded_depth() {
        let history = |value: &str| {
            job_with(&format!(
                "checkout: {{repositories: [{{repo: shared, path: vendor, ref: refs/heads/main, history: {value}}}]}}"
            ))
            .map(|p| p.jobs[0].spec.checkouts[0].history)
        };
        assert_eq!(history("full"), Ok(History::Full));
        assert_eq!(history("shallow"), Ok(History::Shallow));
        assert_eq!(history("{depth: 25}"), Ok(History::Depth(25)));
        assert_eq!(History::Depth(25).depth(), Some(25));
        assert_eq!(History::Full.depth(), None);
        for bad in [
            "{depth: 0}",
            "{depth: 10001}",
            "{depth: -1}",
            "{depth: '2'}",
            "{}",
            "deep",
        ] {
            assert!(history(bad).is_err(), "{bad}");
        }
        let primary = job_with("checkout: {history: full}").unwrap();
        assert_eq!(primary.jobs[0].spec.history, History::Full);
        assert!(primary.jobs[0].spec.checkouts.is_empty());
    }

    #[test]
    fn two_checkouts_cannot_share_or_nest_a_destination() {
        for repositories in [
            "[{repo: a, path: vendor/x, ref: refs/heads/main}, {repo: b, path: vendor/x, ref: refs/heads/main}]",
            "[{repo: a, path: vendor, ref: refs/heads/main}, {repo: b, path: vendor/x, ref: refs/heads/main}]",
            "[{repo: a, path: vendor/x, ref: refs/heads/main}, {repo: b, path: vendor, ref: refs/heads/main}]",
        ] {
            let error = job_with(&format!("checkout: {{repositories: {repositories}}}"))
                .expect_err(repositories);
            assert!(
                matches!(&error, crate::Error::Schema(e) if e.path.ends_with(".path")),
                "{repositories}: {error}"
            );
        }
        let ok = job_with(
            "checkout: {repositories: [{repo: a, path: vendor/a, ref: refs/heads/main}, {repo: b, path: vendor/b, ref: refs/heads/main}]}",
        )
        .unwrap();
        assert_eq!(ok.jobs[0].spec.checkouts.len(), 2);
        let too_many: Vec<String> = (0..9)
            .map(|i| format!("{{repo: r{i}, path: p{i}, ref: refs/heads/main}}"))
            .collect();
        assert!(
            job_with(&format!(
                "checkout: {{repositories: [{}]}}",
                too_many.join(", ")
            ))
            .is_err()
        );
    }

    #[test]
    fn durations_and_sizes() {
        assert_eq!(parse_duration_secs("20m"), Some(1200));
        assert_eq!(parse_duration_secs("1h30m"), Some(5400));
        assert_eq!(parse_duration_secs("90s"), Some(90));
        assert_eq!(parse_duration_secs("20"), None);
        assert_eq!(parse_duration_secs("m"), None);
        assert_eq!(parse_duration_secs("1d"), Some(86_400));
        assert_eq!(parse_duration_secs(""), None);
        assert_eq!(parse_bytes("8GiB"), Some(8 << 30));
        assert_eq!(parse_bytes("512MiB"), Some(512 << 20));
        assert_eq!(parse_bytes("8GB"), None);
        assert_eq!(parse_bytes("GiB"), None);
        assert_eq!(parse_bytes("99999999999999GiB"), None);
    }

    #[test]
    fn a_job_names_what_its_token_may_do() {
        let doc = |job: &str| {
            format!(
                "schema: 1\non: [push]\njobs:\n  a:\n    image: busybox\n{job}    steps:\n      - id: s\n        run: make\n"
            )
        };
        let given = |job: &str| {
            crate::compile_str(&doc(job))
                .map(|pipeline| pipeline.jobs[0].spec.clone())
                .map_err(|e| e.to_string())
        };
        assert_eq!(given("").unwrap().permissions, []);
        let job = given("    permissions: {pull-requests: write, contents: read}\n").unwrap();
        assert!(job.requires_secret_delivery());
        let named: Vec<String> = job.permissions.iter().map(ToString::to_string).collect();
        assert_eq!(named, ["contents: read", "pull-requests: write"]);
        for (job, why) in [
            ("    permissions: {}\n", "permissions"),
            ("    permissions: write-all\n", "mapping"),
            ("    permissions: {contents: admin}\n", "read or write"),
            ("    permissions: {id-token: write}\n", "id-token"),
            (
                "    permissions: {administration: write}\n",
                "administration",
            ),
            ("    permissions: {checks: write}\n", "only read"),
            ("    permissions: {statuses: write}\n", "only read"),
            (
                "    permissions: {contents: read}\n    env: {GH_TOKEN: x}\n",
                "GH_TOKEN",
            ),
            (
                "    permissions: {contents: read}\n    reuse: {inputs: [a], paths: [b]}\n",
                "cannot declare permissions",
            ),
        ] {
            let error = given(job).unwrap_err();
            assert!(error.contains(why), "{job}: {error}");
        }
    }

    #[test]
    fn identifiers_and_paths() {
        assert!(valid_id("test-1_a"));
        assert!(!valid_id("Test"));
        assert!(!valid_id("-x"));
        assert!(!valid_id(&"a".repeat(65)));
        assert!(valid_relative_path("target/release/app"));
        assert!(!valid_relative_path("/abs"));
        assert!(!valid_relative_path("a/../b"));
        assert!(!valid_relative_path("a//b"));
        assert!(!valid_relative_path("a/"));
        assert!(!valid_relative_path("./a"));
        assert!(valid_cache_path("/usr/local/cargo/registry"));
        assert!(!valid_cache_path("/"));
        assert!(!valid_cache_path("/../etc"));
        assert!(valid_image("rust:1-bookworm"));
        assert!(valid_image("ghcr.io/o/i@sha256:abc"));
        assert!(!valid_image("a b"));
    }

    #[test]
    fn runs_on_os_and_isolation_parse_and_must_agree() {
        let doc = |runs_on: &str| {
            let image = if runs_on.contains("windows") {
                ""
            } else {
                "    image: busybox\n"
            };
            format!(
                "schema: 1\non: [push]\njobs:\n  a:\n{image}    runs_on: {runs_on}\n    steps:\n      - id: s\n        run: echo\n"
            )
        };
        let runs_on =
            |text: &str| crate::compile_str(&doc(text)).map(|p| p.jobs[0].spec.runs_on.clone());
        let r = runs_on("{os: windows, isolation: microvm}").unwrap();
        assert_eq!(
            (r.os, r.isolation),
            (Some(Os::Windows), Some(Isolation::Microvm))
        );
        let r = runs_on("{os: windows, isolation: native}").unwrap();
        assert_eq!(r.isolation, Some(Isolation::Native));
        let r = runs_on("{isolation: container}").unwrap();
        assert_eq!((r.os, r.isolation), (None, Some(Isolation::Container)));
        assert!(r.states_runtime());
        assert!(!runs_on("{labels: [a]}").unwrap().states_runtime());
        for bad in [
            "{os: macos}",
            "{isolation: vm}",
            "{isolation: native}",
            "{os: linux, isolation: native}",
            "{os: windows, isolation: container}",
        ] {
            assert!(runs_on(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_windows_job_has_its_own_shells_and_no_image() {
        let compile = |job: &str, step: &str| {
            crate::compile_str(&format!(
                "schema: 1\non: [push]\njobs:\n  a:\n    runs_on: {{os: windows}}\n{job}    steps:\n      - id: s\n        run: echo\n{step}"
            ))
            .map(|p| p.jobs[0].spec.clone())
            .map_err(|e| e.to_string())
        };
        let plain = compile("", "").unwrap();
        assert_eq!(plain.steps[0].shell, Shell::Powershell);
        assert_eq!(shown_image(&plain.image), "windows");
        assert_eq!(shown_image("rust:1"), "rust:1");
        assert!(
            crate::run::ImageRef::parse(&plain.image)
                .unwrap()
                .is_pinned()
        );
        for (name, shell) in [
            ("powershell", Shell::Powershell),
            ("pwsh", Shell::Pwsh),
            ("bash", Shell::Bash),
        ] {
            let job = compile("", &format!("        shell: {name}\n")).unwrap();
            assert_eq!(job.steps[0].shell, shell);
        }
        let finalizer = compile("    finalize: {run: echo}\n", "").unwrap();
        assert_eq!(finalizer.finalize.unwrap().shell, Shell::Powershell);
        for (job, step, says) in [
            ("    image: busybox\n", "", "names no image"),
            ("", "        shell: sh\n", "powershell"),
            ("", "        shell: cmd\n", "powershell"),
            ("    docker: true\n", "", "Docker"),
            ("    reuse: {inputs: [a], paths: [b]}\n", "", "reuse"),
            ("    secrets: [T]\n    registry_auth: T\n", "", "registry"),
            (
                "    secrets: [T]\n",
                "        secret_files: {T: t}\n",
                "variables only",
            ),
            (
                "    env: {Path: '${{ event.ref }}'}\n",
                "",
                "takes no value",
            ),
        ] {
            let why = compile(job, step).unwrap_err();
            assert!(why.contains(says), "{job}{step}: {why}");
        }
        let linux = "schema: 1\non: [push]\njobs:\n  a:\n    image: busybox\n    steps:\n      - id: s\n        run: echo\n        shell: pwsh\n";
        assert!(crate::compile_str(linux).is_err());
    }

    #[test]
    fn a_stated_runtime_changes_the_digest_and_an_unstated_one_does_not() {
        let plain = "schema: 1\non: [push]\njobs:\n  a:\n    image: busybox\n    runs_on: {labels: [a]}\n    steps:\n      - id: s\n        run: echo\n";
        let stated = plain.replace("{labels: [a]}", "{labels: [a], isolation: microvm}");
        let other = plain.replace("{labels: [a]}", "{labels: [a], isolation: container}");
        let d = |t: &str| crate::compile_str(t).unwrap().digest;
        assert_ne!(d(plain), d(&stated));
        assert_ne!(d(&stated), d(&other));
        assert_eq!(d(plain), d(plain));
    }

    #[test]
    fn secret_file_targets_must_not_overlap() {
        for files in [
            "        secret_files:\n          TOKEN: config\n          OTHER: config/token\n",
            "        secret_files:\n          TOKEN: config/token\n          OTHER: config\n",
        ] {
            let doc = format!(
                "schema: 1\non: [push]\njobs:\n  a:\n    image: busybox\n    secrets: [TOKEN, OTHER]\n    steps:\n      - id: s\n        run: echo\n{files}"
            );
            let error = crate::compile_str(&doc).unwrap_err();
            assert!(error.to_string().contains("overlapping secret file paths"));
        }
    }

    #[test]
    fn registry_auth_alone_requires_secret_delivery() {
        let pipeline = crate::compile_str(
            "schema: 1\non: [push]\njobs:\n  image:\n    image: ghcr.io/acme/app\n    secrets: [OCI_AUTH]\n    registry_auth: OCI_AUTH\n    steps:\n      - id: build\n        run: make\n",
        )
        .unwrap();
        assert!(pipeline.jobs[0].spec.requires_secret_delivery());

        let pipeline = crate::compile_str(
            "schema: 1\non: [push]\njobs:\n  build:\n    image: busybox\n    steps:\n      - id: test\n        run: test\n",
        )
        .unwrap();
        assert!(!pipeline.jobs[0].spec.requires_secret_delivery());
    }

    #[test]
    fn a_multibyte_core_fraction_is_a_schema_error_not_a_panic() {
        let doc = |cpu: &str| {
            format!(
                "schema: 1\non: [push]\njobs:\n  a:\n    image: busybox\n    resources: {{ cpu: \"{cpu}\" }}\n    steps:\n      - id: s\n        run: echo\n"
            )
        };
        assert!(crate::compile_str(&doc("1.éé")).is_err());
        assert!(crate::compile_str(&doc("0.€")).is_err());
        assert!(crate::compile_str(&doc("0.5")).is_ok());
    }

    #[test]
    fn core_strings_are_plain_digits_with_at_most_millicore_precision() {
        let cpu_millis = |cpu: &str| {
            let doc = format!(
                "schema: 1
on: [push]
jobs:
  a:
    image: busybox
    resources: {{ cpu: \"{cpu}\" }}
    steps:
      - id: s
        run: echo
"
            );
            crate::compile_str(&doc).map(|p| p.jobs[0].spec.resources.cpu_millis)
        };
        for (text, millis) in [
            ("4", 4000),
            ("0.5", 500),
            ("0.25", 250),
            ("1.05", 1050),
            ("2.500", 2500),
        ] {
            assert_eq!(cpu_millis(text).unwrap(), millis, "{text}");
        }
        for text in [
            "+4", "0.+5", "0.5555", "0.2501", "1.", ".5", "-1", "0.5 ", "1_0",
        ] {
            assert!(cpu_millis(text).is_err(), "{text}");
        }
    }

    fn cache_of(text: &str) -> std::result::Result<Cache, crate::Error> {
        let doc = format!(
            "schema: 1\non: [push]\njobs:\n  a:\n    image: busybox\n    cache:\n{text}    steps:\n      - id: s\n        run: echo\n"
        );
        crate::compile_str(&doc).map(|p| p.jobs[0].spec.cache[0].clone())
    }

    #[test]
    fn a_cache_path_inside_another_is_refused_with_both() {
        let two = |one: &str, two: &str| {
            cache_of(&format!(
                "      - {{ name: one, key: k, paths: [{one}] }}\n      - {{ name: two, key: k, paths: [{two}] }}\n"
            ))
        };
        for (outer, inner) in [
            ("/cache/a", "/cache/a/b"),
            ("/cache/a/b", "/cache/a"),
            ("/cache/a", "/cache/a"),
            ("vendor", "vendor/deep/er"),
            ("/workspace/vendor/deep", "vendor"),
        ] {
            let error = two(outer, inner).unwrap_err().to_string();
            for part in [
                "cache[1].paths[0]",
                &format!("`{inner}` of cache `two`"),
                &format!("`{outer}` of cache `one`"),
            ] {
                assert!(error.contains(part), "{error}");
            }
        }
        for (one, other) in [
            ("/cache/a", "/cache/ab"),
            ("vendor", "/vendor"),
            ("web/node_modules", "node_modules"),
        ] {
            two(one, other).unwrap();
        }
        let error = cache_of("      - { name: c, key: k, paths: [a, a/b] }\n").unwrap_err();
        assert!(error.to_string().contains("cache[0].paths[1]"), "{error}");
    }

    #[test]
    fn cache_class_parses_or_defaults() {
        let default =
            cache_of("      - name: c\n        key: k\n        paths: [target]\n").unwrap();
        assert_eq!(default.class, Class::Dependencies);
        for (word, class) in [
            ("downloads", Class::Downloads),
            ("dependencies", Class::Dependencies),
            ("compiler", Class::Compiler),
        ] {
            let c = cache_of(&format!(
                "      - name: c\n        class: {word}\n        key: k\n        paths: [target]\n"
            ))
            .unwrap();
            assert_eq!(c.class, class, "{word}");
        }
        let error = cache_of(
            "      - name: c\n        class: everything\n        key: k\n        paths: [target]\n",
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("expected downloads, dependencies or compiler"),
            "{error}"
        );
        assert!(
            cache_of(
                "      - name: c\n        class: 3\n        key: k\n        paths: [target]\n"
            )
            .is_err()
        );
        let dup = cache_of(
            "      - name: c\n        class: compiler\n        class: downloads\n        key: k\n        paths: [target]\n",
        );
        assert!(dup.is_err(), "a second `class` key must not pass");
        let unknown = cache_of(
            "      - name: c\n        klass: compiler\n        key: k\n        paths: [target]\n",
        );
        assert!(
            unknown
                .unwrap_err()
                .to_string()
                .contains("unknown key `klass`")
        );
    }
}
