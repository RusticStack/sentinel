use std::time::Duration;

use clap::{Args, Subcommand};
use serde_json::Value;

use crate::client::{self, Client, ClientArgs, Error, Output};

mod actions_import;
mod artifacts;
mod fleet;
mod logs;
mod runs;
mod secrets;

pub const MAX_ITEMS: usize = 10_000;
const PAGE: usize = 500;
const DEFAULT_ITEMS: usize = 20;

#[derive(Args, Debug)]
pub struct RunArgs {
    #[command(flatten)]
    pub client: ClientArgs,
    #[command(subcommand)]
    pub command: RunCommand,
}

/// `--limit`, `--after`, `--all` for listings that page.
#[derive(Args, Clone, Debug, Default)]
pub struct Paging {
    /// Items to list (default 20, at most 10000)
    #[arg(long, conflicts_with = "all")]
    pub limit: Option<usize>,
    /// Start after this item (the `next` of a previous listing)
    #[arg(long, value_name = "CURSOR")]
    pub after: Option<String>,
    /// Every item, page by page, up to 10000
    #[arg(long)]
    pub all: bool,
}

impl Paging {
    /// How many items to print at most.
    fn cap(&self) -> Result<usize, Error> {
        match (self.all, self.limit) {
            (true, _) => Ok(MAX_ITEMS),
            (false, None) => Ok(DEFAULT_ITEMS),
            (false, Some(n)) if (1..=MAX_ITEMS).contains(&n) => Ok(n),
            (false, Some(_)) => Err(Error::usage(format!(
                "--limit must be 1..{MAX_ITEMS}; use --all for everything"
            ))),
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum RunCommand {
    /// Start a run of a commit of a repository, or of a pipeline file sent along
    Dispatch {
        /// Tenant slug (default: the profile's context)
        #[arg(long, value_name = "SLUG")]
        tenant: Option<String>,
        #[arg(long)]
        repo: String,
        /// A pipeline file to run instead of the commit's own; its jobs get no GitHub token
        #[arg(long, value_name = "FILE", requires_all = ["source", "sha"])]
        pipeline: Option<std::path::PathBuf>,
        /// Clone URL or path the workers fetch from (default: the repository's source)
        #[arg(long)]
        source: Option<String>,
        /// Full commit SHA to check out (default: the newest commit of the ref)
        #[arg(long)]
        sha: Option<String>,
        /// Branch, or full name of a ref, that the commit is on (default: the default branch)
        #[arg(long)]
        r#ref: Option<String>,
        /// Named pipeline of the file to run; required when it declares several
        #[arg(long)]
        name: Option<String>,
        /// Input value as NAME=VALUE, repeated; `true`/`false` are booleans, digits an integer and
        /// anything else the string it was typed as
        #[arg(long = "input", value_name = "NAME=VALUE")]
        inputs: Vec<String>,
        /// Idempotency key so a retried dispatch creates one run
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// A run and its jobs
    Status { run: String },
    /// Runs of a repository, newest first
    List {
        /// Tenant slug (default: the profile's context)
        #[arg(long, value_name = "SLUG")]
        tenant: Option<String>,
        #[arg(long)]
        repo: String,
        #[command(flatten)]
        paging: Paging,
    },
    /// What the steps of a run wrote about themselves, as Markdown
    Summary {
        run: String,
        /// Only this job
        #[arg(long, value_name = "NAME")]
        job: Option<String>,
    },
    /// Record cancellation for a run
    Cancel { run: String },
    /// Let a job go on that waits for an approval
    Approve {
        run: String,
        /// Which job, when several of the run wait
        #[arg(long, value_name = "NAME")]
        job: Option<String>,
        /// Which question, as `run status` shows it. Needed once the job has asked more than once
        #[arg(long, value_name = "MS")]
        asked: Option<i64>,
    },
    /// Refuse a job that waits for an approval: it ends canceled
    Refuse {
        run: String,
        /// Which job, when several of the run wait
        #[arg(long, value_name = "NAME")]
        job: Option<String>,
        /// Only the question asked then, as `run status` shows it. Without it, what the job asks now
        #[arg(long, value_name = "MS")]
        asked: Option<i64>,
        /// Why; everybody who may see the run reads it
        #[arg(long, value_name = "TEXT")]
        reason: String,
    },
    /// Wait until a run finishes: exit 0 passed, 8 not passed, 7 deadline
    Wait {
        run: String,
        /// Give up after this long, such as 90s, 10m or 1h (default: no limit)
        #[arg(long, value_name = "DURATION")]
        timeout: Option<String>,
    },
}

#[derive(Args, Debug)]
pub struct StatusArgs {
    #[command(flatten)]
    pub client: ClientArgs,
    pub run: String,
}

#[derive(Args, Debug)]
pub struct WaitArgs {
    #[command(flatten)]
    pub client: ClientArgs,
    pub run: String,
    /// Give up after this long, such as 90s, 10m or 1h (default: no limit)
    #[arg(long, value_name = "DURATION")]
    pub timeout: Option<String>,
}

#[derive(Args, Debug)]
pub struct JobArgs {
    #[command(flatten)]
    pub client: ClientArgs,
    #[command(subcommand)]
    pub command: JobCommand,
}

#[derive(Subcommand, Debug)]
pub enum JobCommand {
    /// Record cancellation for one job
    Cancel { job: String },
    /// A new attempt of a finished job
    Rerun { job: String },
}

#[derive(Args, Debug)]
pub struct LogArgs {
    #[command(flatten)]
    pub client: ClientArgs,
    #[command(subcommand)]
    pub command: LogCommand,
}

#[derive(Subcommand, Debug)]
pub enum LogCommand {
    /// The log of a run's job or of an attempt
    ///
    /// Of a run it is the job somebody comes for: the first that failed, and of that only the step that failed; while
    /// the run goes on, the job that has run the longest.
    Show {
        /// A run or an attempt
        #[arg(value_name = "RUN|ATTEMPT")]
        target: String,
        /// This job of the run
        #[arg(long, value_name = "NAME")]
        job: Option<String>,
        /// The logs of all jobs of the run, those that failed first
        #[arg(long, conflicts_with_all = ["job", "step", "failed", "follow"])]
        all: bool,
        /// Wait for what comes until the log is complete, and for a job that has not started
        #[arg(long)]
        follow: bool,
        /// Only this step, by its id or its place from 0
        #[arg(long, value_name = "STEP")]
        step: Option<String>,
        /// Only the step that failed
        #[arg(long, conflicts_with_all = ["step", "follow"])]
        failed: bool,
        /// The time of day in UTC before each line
        #[arg(long)]
        times: bool,
    },
    /// Find a literal string in an attempt's log
    Search {
        attempt: String,
        /// The literal to find (1..256 bytes, case-sensitive)
        #[arg(long)]
        text: String,
        /// Matching lines to print (default 100, at most 10000)
        #[arg(long)]
        limit: Option<usize>,
    },
}

#[derive(Args, Debug)]
pub struct WorkersArgs {
    #[command(flatten)]
    pub client: ClientArgs,
    #[command(subcommand)]
    pub command: WorkersCommand,
}

#[derive(Subcommand, Debug)]
pub enum WorkersCommand {
    /// Pools and workers a tenant may use, with connection state
    List {
        /// Tenant slug (default: the profile's context)
        #[arg(long, value_name = "SLUG")]
        tenant: Option<String>,
    },
    /// Stop one worker taking new attempts (platform admin)
    Drain { worker: String },
    /// Offer a drained worker work again (platform admin)
    Undrain { worker: String },
}

#[derive(Args, Debug)]
pub struct QueueArgs {
    #[command(flatten)]
    pub client: ClientArgs,
    /// Tenant slug (default: the profile's context)
    #[arg(long, value_name = "SLUG")]
    pub tenant: Option<String>,
    /// Waiting jobs to show (default 100, at most 500); the total is still reported
    #[arg(long)]
    pub limit: Option<usize>,
}

#[derive(Args, Debug)]
pub struct ArtifactArgs {
    #[command(flatten)]
    pub client: ClientArgs,
    #[command(subcommand)]
    pub command: ArtifactCommand,
}

#[derive(Subcommand, Debug)]
pub enum ArtifactCommand {
    /// Every artifact of a run
    List { run: String },
    /// One artifact and its manifest
    Show { run: String, artifact: String },
    /// Download one manifest entry, or every entry, checking each one's length and digest
    Download {
        run: String,
        artifact: String,
        /// The entry's path inside the artifact
        #[arg(long, conflicts_with = "all")]
        path: Option<String>,
        /// Every entry of the artifact, written under --out DIR at its manifest path
        #[arg(long)]
        all: bool,
        /// Where to write: one file with --path, a directory with --all
        #[arg(long, value_name = "PATH")]
        out: std::path::PathBuf,
        /// Tenant slug that owns the run (default: the one the server names)
        #[arg(long, value_name = "SLUG")]
        tenant: Option<String>,
    },
    /// Mint a short-lived download URL for one entry or the whole artifact archive
    Link {
        run: String,
        artifact: String,
        /// The entry's path inside the artifact; omit for a whole archive
        #[arg(long, conflicts_with = "format")]
        entry: Option<String>,
        /// Whole-artifact archive format: tar (default) or zip
        #[arg(long, value_name = "FORMAT")]
        format: Option<String>,
        /// Link lifetime in seconds (1 to 3600)
        #[arg(long, value_name = "SECS", default_value_t = 300)]
        expires: u64,
    },
    /// Record an artifact of a run from a local file or directory
    Upload {
        run: String,
        /// The artifact's name; the run holds it once and never twice
        name: String,
        /// A regular file, or a directory whose regular files become the entries at their relative paths
        #[arg(long, value_name = "PATH")]
        path: std::path::PathBuf,
        /// Tenant slug that owns the run's objects (default: the one the server names)
        #[arg(long, value_name = "SLUG")]
        tenant: Option<String>,
        /// Artifact class recorded for it (default: the tenant's standard class)
        #[arg(long, value_name = "CLASS")]
        class: Option<String>,
        /// Retention in seconds for the artifact
        #[arg(long, value_name = "SECS")]
        retain: Option<u64>,
        /// File mode recorded for every entry, in octal (default 644)
        #[arg(long, value_name = "MODE")]
        mode: Option<String>,
    },
}

#[derive(Args, Debug)]
pub struct CacheArgs {
    #[command(flatten)]
    pub client: ClientArgs,
    #[command(subcommand)]
    pub command: CacheCommand,
}

#[derive(Subcommand, Debug)]
pub enum CacheCommand {
    /// Cache records of one attempt
    Show { attempt: String },
}

#[derive(Debug)]
pub enum Invocation {
    Run(RunArgs),
    Status(StatusArgs),
    Wait(WaitArgs),
    Job(JobArgs),
    Log(LogArgs),
    Workers(WorkersArgs),
    Queue(QueueArgs),
    Artifact(ArtifactArgs),
    Cache(CacheArgs),
    Secret(SecretArgs),
}

#[derive(Args, Debug)]
pub struct SecretArgs {
    #[command(flatten)]
    pub client: ClientArgs,
    #[command(subcommand)]
    pub command: SecretCommand,
}

#[derive(Subcommand, Debug)]
pub enum SecretCommand {
    /// Create or replace a secret using hidden prompt, stdin or a protected file
    Set {
        name: String,
        #[command(flatten)]
        scope: SecretScopeArgs,
        #[arg(long, conflicts_with = "stdin")]
        file: Option<std::path::PathBuf>,
        #[arg(long, conflicts_with = "file")]
        stdin: bool,
        /// Expected current version (0 creates); omitted means read then compare-and-set
        #[arg(long)]
        if_version: Option<u64>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Replace an existing secret at exactly this current version
    Rotate {
        name: String,
        #[command(flatten)]
        scope: SecretScopeArgs,
        #[arg(long, conflicts_with = "stdin")]
        file: Option<std::path::PathBuf>,
        #[arg(long, conflicts_with = "file")]
        stdin: bool,
        #[arg(long, required = true)]
        if_version: u64,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// List metadata only
    List {
        #[command(flatten)]
        scope: SecretScopeArgs,
    },
    /// Describe one secret without retrieving its value
    Describe {
        name: String,
        #[command(flatten)]
        scope: SecretScopeArgs,
    },
    /// Atomically import literal NAME=value records from an env file
    Import {
        #[command(flatten)]
        scope: SecretScopeArgs,
        #[arg(long, value_name = "PATH", required = true)]
        env_file: std::path::PathBuf,
        /// Show names, observed versions and the --if-versions pin only; make no changes
        #[arg(long, conflicts_with = "if_versions")]
        preview: bool,
        /// Expected versions as printed by --preview (NAME=V,...); refuses if any changed
        #[arg(long, value_name = "NAME=V,...")]
        if_versions: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Bring a repository's secrets over from GitHub Actions, through a workflow run that gh starts and removes again
    ImportActions(ActionsImportArgs),
    /// Bind a secret to a repository, optionally to one job or one job step
    Bind {
        name: String,
        #[command(flatten)]
        target: SecretRepoArgs,
        /// Job ID; omit for every job that declares the name
        #[arg(long)]
        job: Option<String>,
        /// Step ID within --job; omit for every step of the job
        #[arg(long, requires = "job")]
        step: Option<String>,
        /// Bind the tenant secret of this name (it must be allowed in the repository)
        #[arg(long, conflicts_with = "override_tenant")]
        from_tenant: bool,
        /// Let the repository secret win over an allowed tenant secret of the same name
        #[arg(long)]
        override_tenant: bool,
    },
    /// Remove one binding; removing an absent binding succeeds
    Unbind {
        name: String,
        #[command(flatten)]
        target: SecretRepoArgs,
        #[arg(long)]
        job: Option<String>,
        #[arg(long, requires = "job")]
        step: Option<String>,
    },
    /// List a repository's bindings (metadata only)
    Bindings {
        #[command(flatten)]
        target: SecretRepoArgs,
    },
    /// Allow a tenant secret in one repository
    Allow {
        name: String,
        #[command(flatten)]
        target: SecretRepoArgs,
    },
    /// Stop allowing a tenant secret in a repository; removes its bindings there
    Deny {
        name: String,
        #[command(flatten)]
        target: SecretRepoArgs,
    },
    /// List the repositories a tenant secret is allowed in
    Allowed {
        name: String,
        /// Tenant slug (default: profile context)
        #[arg(long, value_name = "SLUG")]
        tenant: Option<String>,
    },
    /// Give a secret only to jobs that somebody approved, whatever their pipeline says
    Approval {
        name: String,
        /// Whose approval a job needs; not-author is an administrator who did not cause the run
        #[arg(value_enum)]
        by: SecretApproval,
        #[command(flatten)]
        scope: SecretScopeArgs,
    },
    /// Permanently revoke one version; the current version number is unchanged
    RevokeVersion {
        name: String,
        /// The version to revoke
        #[arg(value_name = "VERSION")]
        revoke: u64,
        #[command(flatten)]
        scope: SecretScopeArgs,
    },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum SecretApproval {
    None,
    Admins,
    NotAuthor,
}

#[derive(Args, Clone, Debug, Default)]
pub struct SecretScopeArgs {
    /// Tenant slug (default: profile context)
    #[arg(long, value_name = "SLUG")]
    pub tenant: Option<String>,
    /// Repository name; omit for tenant-wide secrets
    #[arg(long)]
    pub repo: Option<String>,
}

#[derive(Args, Debug)]
pub struct ActionsImportArgs {
    #[command(flatten)]
    pub target: SecretRepoArgs,
    /// Also the secrets of this environment of the repository on GitHub; can be given more than once
    #[arg(long, value_name = "NAME")]
    pub environment: Vec<String>,
    /// The runs-on label of a runner of your own, where GitHub's do not start or do not reach Sentinel
    #[arg(long, value_name = "LABEL")]
    pub runner: Option<String>,
    /// Only these names
    #[arg(long, value_name = "A,B,...", value_delimiter = ',')]
    pub only: Vec<String>,
    /// Replace secrets that Sentinel already has; without it they stay
    #[arg(long)]
    pub replace: bool,
    /// Store them without giving them to the repository's jobs
    #[arg(long)]
    pub no_bind: bool,
    /// Go on although workflows of the repository start when the import removes its branch
    #[arg(long)]
    pub allow_delete_workflows: bool,
}

#[derive(Args, Clone, Debug, Default)]
pub struct SecretRepoArgs {
    /// Tenant slug (default: profile context)
    #[arg(long, value_name = "SLUG")]
    pub tenant: Option<String>,
    /// Repository name
    #[arg(long, required = true)]
    pub repo: String,
}

pub fn run(invocation: Invocation) -> Result<(), client::Error> {
    match invocation {
        Invocation::Run(args) => {
            let (client, output) = connect(&args.client)?;
            match args.command {
                RunCommand::Dispatch {
                    tenant,
                    repo,
                    pipeline,
                    source,
                    sha,
                    r#ref,
                    name,
                    inputs,
                    idempotency_key,
                } => runs::dispatch(
                    &client,
                    output,
                    &runs::Dispatch {
                        tenant,
                        repo,
                        pipeline,
                        source,
                        sha,
                        ref_name: r#ref,
                        name,
                        inputs,
                        idempotency_key,
                    },
                ),
                RunCommand::Status { run } => runs::status(&client, output, &run),
                RunCommand::List {
                    tenant,
                    repo,
                    paging,
                } => runs::list(&client, output, tenant, &repo, &paging),
                RunCommand::Summary { run, job } => {
                    runs::summary(&client, output, &run, job.as_deref())
                }
                RunCommand::Cancel { run } => runs::cancel(&client, output, &run),
                RunCommand::Approve { run, job, asked } => {
                    runs::answer(&client, output, &run, job.as_deref(), asked, None)
                }
                RunCommand::Refuse {
                    run,
                    job,
                    asked,
                    reason,
                } => runs::answer(&client, output, &run, job.as_deref(), asked, Some(&reason)),
                RunCommand::Wait { run, timeout } => {
                    runs::wait(&client, output, &run, timeout.as_deref())
                }
            }
        }
        Invocation::Status(args) => {
            let (client, output) = connect(&args.client)?;
            runs::status(&client, output, &args.run)
        }
        Invocation::Wait(args) => {
            let (client, output) = connect(&args.client)?;
            runs::wait(&client, output, &args.run, args.timeout.as_deref())
        }
        Invocation::Job(args) => {
            let (client, output) = connect(&args.client)?;
            match args.command {
                JobCommand::Cancel { job } => fleet::job(&client, output, &job, false),
                JobCommand::Rerun { job } => fleet::job(&client, output, &job, true),
            }
        }
        Invocation::Log(args) => {
            let (client, output) = connect(&args.client)?;
            match args.command {
                LogCommand::Show {
                    target,
                    job,
                    all,
                    follow,
                    step,
                    failed,
                    times,
                } => logs::show(
                    &client,
                    output,
                    &logs::Show {
                        target: &target,
                        job: job.as_deref(),
                        all,
                        follow,
                        step: step.as_deref(),
                        failed,
                        times,
                    },
                ),
                LogCommand::Search {
                    attempt,
                    text,
                    limit,
                } => logs::search(&client, output, &attempt, &text, limit),
            }
        }
        Invocation::Workers(args) => {
            let (client, output) = connect(&args.client)?;
            match args.command {
                WorkersCommand::List { tenant } => fleet::workers(&client, output, tenant),
                WorkersCommand::Drain { worker } => fleet::drain(&client, output, &worker, true),
                WorkersCommand::Undrain { worker } => fleet::drain(&client, output, &worker, false),
            }
        }
        Invocation::Queue(args) => {
            let (client, output) = connect(&args.client)?;
            fleet::queue(&client, output, args.tenant, args.limit)
        }
        Invocation::Artifact(args) => {
            let (client, output) = connect(&args.client)?;
            match args.command {
                ArtifactCommand::List { run } => artifacts::list(&client, output, &run),
                ArtifactCommand::Show { run, artifact } => {
                    artifacts::show(&client, output, &run, &artifact)
                }
                ArtifactCommand::Download {
                    run,
                    artifact,
                    path,
                    all,
                    out,
                    tenant,
                } => match (path, all) {
                    (Some(path), _) => {
                        artifacts::download(&client, output, &run, &artifact, &path, &out, tenant)
                    }
                    (None, true) => {
                        artifacts::download_all(&client, output, &run, &artifact, &out, tenant)
                    }
                    (None, false) => Err(Error::usage(
                        "give --path ENTRY to download one entry, or --all with --out DIR for every entry",
                    )),
                },
                ArtifactCommand::Link {
                    run,
                    artifact,
                    entry,
                    format,
                    expires,
                } => artifacts::link(
                    &client,
                    output,
                    &run,
                    &artifact,
                    entry.as_deref(),
                    format.as_deref(),
                    expires,
                ),
                ArtifactCommand::Upload {
                    run,
                    name,
                    path,
                    tenant,
                    class,
                    retain,
                    mode,
                } => artifacts::upload(
                    &client,
                    output,
                    &run,
                    &name,
                    &path,
                    artifacts::UploadOptions {
                        tenant,
                        class,
                        retain,
                        mode,
                    },
                ),
            }
        }
        Invocation::Cache(args) => {
            let (client, output) = connect(&args.client)?;
            match args.command {
                CacheCommand::Show { attempt } => artifacts::cache(&client, output, &attempt),
            }
        }
        Invocation::Secret(args) => {
            let (client, output) = connect(&args.client)?;
            secrets::run(&client, output, args.command)
        }
    }
}

/// Resolve the output mode first so a connection failure is still reported the way the user asked.
fn connect(args: &ClientArgs) -> Result<(Client, Output), Error> {
    let output = args.output();
    Ok((Client::connect(args)?, output))
}

fn tenant(client: &Client, flag: Option<String>) -> Result<String, Error> {
    let slug = flag
        .or_else(|| client.default_tenant().map(str::to_owned))
        .ok_or_else(|| {
            Error::usage("give --tenant SLUG, or choose one with: sentinel context use SLUG")
        })?;
    segment("tenant", &slug)?;
    Ok(slug)
}

/// Identifiers are refused locally unless they match `[A-Za-z0-9._-]`; escaping would reach a different request.
fn segment<'a>(what: &str, value: &'a str) -> Result<&'a str, Error> {
    if value.is_empty()
        || value.len() > 256
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(Error::usage(format!("malformed {what}: {value:?}")));
    }
    Ok(value)
}

fn parse_duration(text: &str) -> Result<Duration, Error> {
    let invalid = || Error::usage(format!("malformed duration {text:?}; use 90s, 10m or 1h"));
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let n: u64 = number.parse().map_err(|_| invalid())?;
    let duration = match unit {
        "ms" => Duration::from_millis(n),
        "" | "s" => Duration::from_secs(n),
        "m" => Duration::from_secs(n.checked_mul(60).ok_or_else(invalid)?),
        "h" => Duration::from_secs(n.checked_mul(3600).ok_or_else(invalid)?),
        _ => return Err(invalid()),
    };
    if duration.is_zero() {
        return Err(invalid());
    }
    Ok(duration)
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or("")
}

fn busy_backoff(error: &Error) -> Option<Duration> {
    let api = error.api.as_ref()?;
    if api["code"] != "rate_limited" {
        return None;
    }
    Some(client::named_backoff(
        client::server_backoff(error).unwrap_or(1_000),
    ))
}

struct List {
    output: Output,
    items: Vec<Value>,
}

impl List {
    fn new(output: Output) -> List {
        List {
            output,
            items: Vec::new(),
        }
    }

    fn item(&mut self, value: Value, text: impl FnOnce() -> String) {
        match self.output {
            Output::Json => self.items.push(value),
            output => client::emit_item(output, &value, text),
        }
    }

    fn finish(self, key: &str, extra: serde_json::Map<String, Value>) {
        if self.output == Output::Json {
            let mut doc = serde_json::Map::with_capacity(extra.len() + 1);
            doc.insert(key.to_owned(), Value::Array(self.items));
            doc.extend(extra);
            client::emit(Output::Json, &Value::Object(doc), String::new);
        }
    }
}

/// The jobs of a run, one a line, and below a job what would have kept it from failing.
pub fn jobs_text(run: &Value) -> String {
    jobs_and_stakes_text(run, None)
}

/// The same, and below a question what an approval lets go, from what `GET /approvals` lists for the run.
fn jobs_and_stakes_text(run: &Value, open: Option<&Value>) -> String {
    let mut out = String::new();
    for job in run["jobs"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "  {:<24} {:<12} {}{}\n",
            text(job, "name"),
            text(job, "state"),
            text(job, "failure_class"),
            job["attempt"]
                .as_str()
                .map(|a| format!(" {a}"))
                .unwrap_or_default()
        ));
        for before in job["earlier"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "    attempt {} {} {} {}\n",
                before["number"],
                text(before, "state"),
                text(before, "failure_class"),
                text(before, "attempt")
            ));
        }
        let approval = &job["approval"];
        let by = match approval["answered_by"]["display_name"].as_str() {
            Some(name) => format!(" by {name}"),
            None => String::new(),
        };
        match text(approval, "state") {
            "waiting" => {
                out.push_str(&format!(
                    "    waits for an approval: {}\n",
                    text(approval, "ask")
                ));
                let one = open
                    .and_then(|open| open["approvals"].as_array())
                    .into_iter()
                    .flatten()
                    .find(|one| one["job"]["id"] == job["id"]);
                for secret in one
                    .iter()
                    .flat_map(|one| one["secrets"].as_array())
                    .flatten()
                {
                    out.push_str(&format!(
                        "    approved, it gets the secret {}, which other jobs do not get\n",
                        text(secret, "name")
                    ));
                }
                for input in one
                    .iter()
                    .flat_map(|one| one["inputs"].as_array())
                    .flatten()
                {
                    out.push_str(&format!(
                        "    input {} = {}\n",
                        text(input, "name"),
                        text(input, "value")
                    ));
                }
                out.push_str(&format!(
                    "    to answer: --job {} --asked {}\n",
                    text(job, "name"),
                    approval["asked_ms"]
                ));
            }
            "approved" => out.push_str(&format!("    approved{by}\n")),
            "refused" => {
                out.push_str(&format!("    refused{by}: {}\n", text(approval, "reason")));
            }
            "expired" => out.push_str("    nobody approved it in time\n"),
            _ => {}
        }
        if let Some(hint) = job["failure"]["hint"].as_str() {
            out.push_str(&format!("    {hint}\n"));
        }
    }
    out
}

fn passed(run: &Value) -> bool {
    matches!(text(run, "state"), "passed" | "skipped" | "allowed_failure")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Exit;

    #[test]
    fn a_job_that_lacked_the_network_is_followed_by_the_server_s_words() {
        let run = serde_json::json!({ "jobs": [
            { "name": "deps", "state": "failed", "failure_class": "command_failed",
              "failure": { "hint": "This job had no network." } },
            { "name": "lint", "state": "failed", "failure_class": "command_failed",
              "failure": { "hint": null } },
        ] });
        let text = jobs_text(&run);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert_eq!(lines[1], "    This job had no network.");
    }

    #[test]
    fn beside_a_question_stands_what_an_approval_lets_go() {
        let approval = serde_json::json!({ "state": "waiting", "ask": "Deploy?", "asked_ms": 7 });
        let run = serde_json::json!({ "jobs": [
            { "id": "job_1", "name": "eu", "state": "blocked", "approval": approval },
            { "id": "job_2", "name": "us", "state": "blocked", "approval": approval },
        ] });
        let open = serde_json::json!({ "approvals": [{
            "job": { "id": "job_2", "name": "us" },
            "secrets": [{ "name": "DEPLOY_KEY", "approval": "admins" }],
            "inputs": [{ "name": "target", "value": "x" }],
        }] });
        let text = jobs_and_stakes_text(&run, Some(&open));
        let (eu, us) = text.split_once("--job eu --asked 7\n").unwrap();
        assert!(
            !eu.contains("DEPLOY_KEY") && !eu.contains("target"),
            "{text}"
        );
        assert!(us.contains("the secret DEPLOY_KEY") && us.contains("input target = x"));
    }

    #[test]
    fn a_job_that_ran_again_names_the_attempts_before() {
        let run = serde_json::json!({ "jobs": [
            { "name": "test", "state": "passed", "failure_class": null, "attempt": "att_2",
              "earlier": [{ "attempt": "att_1", "number": 1, "state": "infra_failed", "failure_class": "lease_expired" }] },
        ] });
        let text = jobs_text(&run);
        assert!(
            text.ends_with("    attempt 1 infra_failed lease_expired att_1\n"),
            "{text}"
        );
    }

    #[test]
    fn durations_parse_with_units_and_refuse_nonsense() {
        assert_eq!(parse_duration("90").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
        assert_eq!(parse_duration("10m").unwrap(), Duration::from_secs(600));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
        for bad in ["", "0s", "s", "1d", "-5s", "1.5m", "99999999999999999999h"] {
            assert_eq!(parse_duration(bad).unwrap_err().exit, Exit::Usage, "{bad}");
        }
    }

    #[test]
    fn path_values_are_refused_rather_than_escaped() {
        assert!(segment("run", "run_0123").is_ok());
        assert!(segment("repo", "my.repo-name_2").is_ok());
        for bad in ["", "a/b", "a?b", "a#b", "a%2F", "a b", "..\u{e9}"] {
            assert_eq!(segment("x", bad).unwrap_err().exit, Exit::Usage, "{bad:?}");
        }
    }

    #[test]
    fn only_rate_limited_answers_back_off_with_jitter() {
        let limited = Error {
            message: String::new(),
            exit: Exit::Busy,
            api: Some(serde_json::json!({
                "code": "rate_limited", "details": { "retry_after_ms": 1000 }
            })),
        };
        let wait = busy_backoff(&limited).unwrap();
        assert!(wait >= Duration::from_millis(1000) && wait <= Duration::from_millis(1501));
        let huge = Error {
            api: Some(serde_json::json!({
                "code": "rate_limited", "details": { "retry_after_ms": u64::MAX }
            })),
            ..Error::remote("x")
        };
        let cap = client::MAX_SERVER_BACKOFF;
        let wait = busy_backoff(&huge).unwrap();
        assert!(wait >= cap && wait <= cap + cap / 2, "{wait:?}");
        let other = Error {
            api: Some(serde_json::json!({ "code": "internal" })),
            ..Error::remote("x")
        };
        assert!(busy_backoff(&other).is_none());
        assert!(busy_backoff(&Error::remote("x")).is_none());
    }

    #[test]
    fn listing_caps_are_bounded() {
        let paging = |limit, all| Paging {
            limit,
            after: None,
            all,
        };
        assert_eq!(paging(None, false).cap().unwrap(), DEFAULT_ITEMS);
        assert_eq!(paging(None, true).cap().unwrap(), MAX_ITEMS);
        assert_eq!(paging(Some(7), false).cap().unwrap(), 7);
        assert!(paging(Some(0), false).cap().is_err());
        assert!(paging(Some(MAX_ITEMS + 1), false).cap().is_err());
    }
}
