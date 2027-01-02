use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use sentinel::{LogFormat, LogLevel};

#[derive(Parser)]
#[command(version, about, propagate_version = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Run the Linux controller, or install, upgrade, roll back or remove it on this machine
    Server(ServerRoleArgs),
    /// Start the separate Linux worker (connects to its controller and executes assigned jobs), or enroll,
    /// uninstall or roll back the worker this host runs
    Worker(WorkerRoleArgs),
    /// Validate or explain a `.sentinel.yml` offline, on any platform
    Pipeline(PipelineArgs),
    /// Host-local administration of local login, on the controller's own host
    Admin(AdminArgs),
    /// Talk to a controller's API with a credential: dispatch, status, logs, cancel, rerun, workers, queue, drain
    Api(ApiArgs),
    /// Run the local stdio MCP server using a signed-in profile or static credential
    Mcp(sentinel::mcp::McpArgs),
    /// Sign in to a controller (browser or device), show the session, sign out
    Auth(sentinel::auth_cmd::AuthArgs),
    /// Choose or show the profile's default tenant
    Context(sentinel::auth_cmd::ContextArgs),
    /// Check configuration, credentials and connectivity, with a fix for each failure
    Doctor(sentinel::doctor::DoctorArgs),
    /// List and revoke the grants of a service account
    ServiceAccount(sentinel::service_accounts::ServiceAccountArgs),
    /// Dispatch, list, inspect, cancel and wait for runs
    Run(sentinel::commands::RunArgs),
    /// A run and its jobs
    Status(sentinel::commands::StatusArgs),
    /// Wait for a run to finish: exit 0 passed, 8 not passed, 7 deadline reached
    Wait(sentinel::commands::WaitArgs),
    /// Cancel or rerun one job
    Job(sentinel::commands::JobArgs),
    /// Show, follow or search an attempt's log
    Log(sentinel::commands::LogArgs),
    /// Pools and workers a tenant may use; drain and undrain
    Workers(sentinel::commands::WorkersArgs),
    /// Waiting jobs of a tenant and why each is waiting
    Queue(sentinel::commands::QueueArgs),
    /// List, show and download a run's artifacts
    Artifact(sentinel::commands::ArtifactArgs),
    /// Cache records of an attempt
    Cache(sentinel::commands::CacheArgs),
    /// Manage tenant and repository secrets using protected input
    Secret(sentinel::commands::SecretArgs),
}

/// Client options: the controller and the credential come from flags or
/// `SENTINEL_SERVER`/`SENTINEL_TOKEN`; a token file keeps the secret out of
/// the process list.
#[derive(Args)]
pub struct ApiArgs {
    /// Controller URL, such as http://127.0.0.1:7080
    #[arg(long, env = "SENTINEL_SERVER")]
    pub server: Option<String>,
    /// A `sntl_` credential (prefer --token-file)
    #[arg(long, env = "SENTINEL_TOKEN", hide_env_values = true)]
    pub token: Option<String>,
    /// File holding the credential
    #[arg(long, value_name = "PATH")]
    pub token_file: Option<PathBuf>,
    /// Print the server's JSON instead of text
    #[arg(long)]
    pub json: bool,
    #[command(subcommand)]
    pub command: ApiCommand,
}

#[derive(Subcommand)]
pub enum ApiCommand {
    /// Who the credential is
    Me,
    /// Dispatch a run of a pipeline file against a pinned source revision
    Run {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        repo: String,
        /// The `.sentinel.yml` to run; every image must be pinned by digest
        #[arg(long, value_name = "FILE")]
        pipeline: PathBuf,
        /// Clone URL or path the workers fetch from
        #[arg(long)]
        source: String,
        /// Full commit SHA to check out
        #[arg(long)]
        sha: String,
        /// Ref name kept as provenance
        #[arg(long)]
        r#ref: Option<String>,
        /// Idempotency key so a retried dispatch creates one run
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// A run and its jobs
    Status {
        #[arg(value_name = "RUN")]
        run: String,
    },
    /// Recent runs of a repository
    Runs {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        repo: String,
        #[arg(long, default_value_t = 20)]
        limit: u16,
    },
    /// Record cancellation for a run or a job
    Cancel {
        #[arg(long, conflicts_with = "job")]
        run: Option<String>,
        #[arg(long)]
        job: Option<String>,
    },
    /// A new attempt of a finished job
    Rerun {
        #[arg(value_name = "JOB")]
        job: String,
    },
    /// An attempt's log; --follow waits until it is complete
    Logs {
        #[arg(value_name = "ATTEMPT")]
        attempt: String,
        #[arg(long)]
        follow: bool,
    },
    /// Pools and workers a tenant may use, with connection state
    Workers {
        #[arg(long)]
        tenant: String,
    },
    /// Queued and blocked jobs of a tenant, oldest first, each with its age and why it is waiting
    Queue {
        #[arg(long)]
        tenant: String,
        /// How many waiting jobs to show; the response still reports the total
        #[arg(long, default_value_t = 100)]
        limit: u16,
    },
    /// Stop one worker taking new attempts; it finishes the attempts it already holds
    Drain {
        #[arg(value_name = "WORKER")]
        worker: String,
    },
    /// Offer a drained worker work again
    Undrain {
        #[arg(value_name = "WORKER")]
        worker: String,
    },
}

/// Authorized by the account that runs it: root or the service account. A running controller carries the command out;
/// without one the command opens the data directory itself. Passwords are read from standard input, never from an argument.
#[derive(Args)]
pub struct AdminArgs {
    /// The controller's data directory
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        default_value = "/var/lib/sentinel"
    )]
    pub data_dir: PathBuf,

    #[command(subcommand)]
    pub command: AdminCommand,
}

#[derive(Subcommand)]
pub enum AdminCommand {
    /// Bind source repositories, rotate deploy credentials and manage App installations
    Source(SourceArgs),
    /// Add, list and remove the GitHub Apps
    Github(GithubArgs),
    /// Show the events that arrived for a repository and what became of them
    Intake(IntakeArgs),
    /// Configure, list and stop a repository's durable UTC schedule
    Schedule(ScheduleArgs),
    /// Check the stored objects against their digests
    Objects(ObjectsArgs),
    /// Take, list and verify backups
    Backup(BackupArgs),
    /// Check the data directory against this build before an upgrade: schema,
    /// pending migrations, integrity, room, key and worker protocol skew;
    /// nothing is changed, exit 2 when something blocks
    Upgrade {
        #[command(subcommand)]
        command: UpgradeCommand,
    },
    /// Print the sanitized diagnostic bundle of the data directory: counts,
    /// workers, schema, disk; no names, addresses, credentials or log text
    Diagnostics {
        /// Also run SQLite's quick check (reads the whole database)
        #[arg(long)]
        integrity: bool,
    },
    /// Rebuild the empty data directory from a backup (the controller must not run)
    Restore {
        /// Directory holding the backups
        #[arg(long, value_name = "DIR")]
        from: PathBuf,
        /// Which backup; the newest when omitted
        #[arg(long, value_name = "ID")]
        id: Option<String>,
        /// The master key file whose key ids the backup's sealed values need
        #[arg(long, value_name = "FILE")]
        key: Option<PathBuf>,
    },
    /// Admit the first super admin; refused once any active super admin exists
    Bootstrap {
        /// Canonical login name: lower-case letters, digits, '.', '-' or '_'
        #[arg(long)]
        username: String,
        /// Bounded display metadata, not a login identity
        #[arg(long, default_value = "Administrator")]
        display_name: String,
    },
    /// Reset a local password, clear its lockout and revoke its sessions
    Recover {
        #[arg(long)]
        username: String,
    },
    /// Report bootstrap availability, super admins, live sessions and audit
    Status,
    /// Provision, list and revoke scoped, expiring API credentials
    Token(TokenArgs),
    /// Inspect and remove linked external sign-in identities
    Identity(IdentityArgs),
    /// Show or change the deployment admission policy
    Policy(PolicyArgs),
    /// Show or change what an administrator decides about the deployment
    Settings(SettingsArgs),
    /// List, disable and re-enable registered (DCR/CIMD) OAuth clients
    OauthClient(OauthClientArgs),
    /// Create, list and revoke one-time invitations
    Invite(InviteArgs),
    /// Suspend, promote and verify accounts
    Account(AccountArgs),
    /// Rotate the key that seals secrets and source credentials (the controller must not run)
    Key(KeyArgs),
    /// Remove an account's second factor
    Mfa(MfaArgs),
    /// List and revoke an account's sessions
    Session(SessionArgs),
    /// Create an organization
    Tenant(TenantArgs),
    /// Create a worker pool
    Pool(PoolArgs),
    /// Enroll a machine, or cut one off at once
    Worker(WorkerArgs),
    /// Show what takes the space, and delete logs or artifacts before their time
    Storage(StorageArgs),
    /// The product key for the Windows images of this deployment
    Windows(WindowsArgs),
    /// New releases of Sentinel: which one there is, when it is installed, and installing it now
    Updates(UpdatesArgs),
}

#[derive(Args)]
pub struct UpdatesArgs {
    #[command(subcommand)]
    pub command: UpdatesCommand,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum UpdatesMode {
    /// Ask nobody and install nothing
    Off,
    /// Look for a release and say so
    Tell,
    /// Install a release that is a day old, in the hours of the window
    Auto,
}

#[derive(Subcommand)]
pub enum UpdatesCommand {
    /// What is installed, the newest release, how the last update went, and how far the workers are
    Show,
    /// When a release is installed
    Mode {
        mode: UpdatesMode,
        /// The hours of `auto` in the time of the controller's machine, for example 2-5; the same hour twice is the whole day
        #[arg(long, value_name = "FROM-TO")]
        hours: Option<String>,
    },
    /// Install the newest release now. Jobs go on
    Now,
    /// Look for a release now
    Check,
    /// Update the workers now, one after another, also one that failed before
    Workers,
}

#[derive(Args)]
pub struct WindowsArgs {
    #[command(subcommand)]
    pub command: WindowsCommand,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum WindowsEdition {
    #[value(name = "ServerStandard")]
    Standard,
    #[value(name = "ServerDatacenter")]
    Datacenter,
}

#[derive(Subcommand)]
pub enum WindowsCommand {
    /// Whether there is a key, for which edition, its last group, and the images of the workers
    Show,
    /// Have the image of a worker activated with the key: once, and it may use up one of the key's activations. An image
    /// built later needs another
    Activate {
        #[arg(long)]
        worker: sentinel_core::WorkerId,
        /// Microsoft was asked for this image before: this may use another activation of your key
        #[arg(long)]
        another_activation: bool,
    },
    /// Read the key from standard input and keep it sealed, in the place of the one before
    SetKey {
        #[arg(long)]
        edition: WindowsEdition,
    },
    /// Forget the key
    RemoveKey,
}

#[derive(Args)]
pub struct StorageArgs {
    #[command(subcommand)]
    pub command: StorageCommand,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum CleanKind {
    Logs,
    Artifacts,
}

#[derive(Subcommand)]
pub enum StorageCommand {
    /// Organizations by the space they take, or the repositories of one
    Usage {
        #[arg(long, value_name = "SLUG")]
        tenant: Option<String>,
    },
    /// Delete logs or artifacts of runs that have ended; without --confirm it only says what would go
    Clean {
        #[arg(long, value_name = "SLUG")]
        tenant: String,
        /// Only of this repository
        #[arg(long, value_name = "NAME")]
        repo: Option<String>,
        #[arg(long)]
        kind: CleanKind,
        /// Such as 30d, at least 1d
        #[arg(long, value_name = "DURATION")]
        older_than: String,
        /// The name of the repository, or of the organization without --repo
        #[arg(long, value_name = "NAME")]
        confirm: Option<String>,
    },
    /// Stop a clean-up that waits or runs
    CallOff {
        #[arg(long, value_name = "SLUG")]
        tenant: String,
        #[arg(value_name = "ID")]
        id: String,
    },
}

#[derive(Args)]
pub struct SourceArgs {
    /// The administrator to record as the actor, by `usr_` identifier
    #[arg(long)]
    pub actor: Option<String>,
    #[command(subcommand)]
    pub command: SourceCommand,
}

#[derive(Args)]
pub struct GithubArgs {
    #[command(subcommand)]
    pub command: GithubCommand,
}

#[derive(Subcommand)]
pub enum GithubCommand {
    /// Put an App registered by hand in force, or give one new credentials; reads JSON from standard input
    Add {
        /// The organization that has the App for itself; without it, every organization that has none shares it and
        /// sees its name and owner
        #[arg(long, value_name = "SLUG")]
        tenant: Option<String>,
    },
    List,
    /// Forget an App, its credentials and its installations
    Remove {
        #[arg(long)]
        app: String,
    },
}

#[derive(Subcommand)]
pub enum SourceCommand {
    Create {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
    },
    /// Read binding and credential JSON from bounded stdin; expected=0 creates
    Bind {
        #[arg(long)]
        repo: String,
        #[arg(long)]
        expected: u64,
    },
    Show {
        #[arg(long)]
        repo: String,
    },
    Revoke {
        #[arg(long)]
        repo: String,
        #[arg(long)]
        expected: u64,
    },
    /// How much of each worker the repository's jobs may hold together, instead of what the pool says
    Bound {
        #[arg(long)]
        repo: String,
        /// Of a worker's cores and memory; 100 is no bound. Without it, what the pool says
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..=100))]
        percent: Option<i64>,
    },
    /// Issue (or rotate) the repository's intake hook secret; only the secret goes to stdout
    HookToken {
        #[arg(long)]
        repo: String,
        /// Remove the secret instead of issuing one
        #[arg(long)]
        revoke: bool,
    },
    /// Opt this repository into bounded `git ls-remote` ref polling; the
    /// first poll only records the baseline
    Poll {
        #[arg(long)]
        repo: String,
        /// Poll interval such as 60s, 5m or 1h (10s–24h)
        #[arg(long, value_name = "DURATION")]
        interval: Option<String>,
        /// Ref selectors, comma-separated: exact refs or a trailing wildcard (refs/heads/*)
        #[arg(long, value_name = "PATTERNS")]
        refs: Option<String>,
        /// Stop polling this repository
        #[arg(long)]
        disable: bool,
    },
    /// Fetch a fresh authenticated snapshot of an installation of one GitHub App
    RefreshInstallation {
        /// The App, by the `gha_` identifier that `admin github list` shows
        #[arg(long)]
        app: String,
        #[arg(long)]
        external_id: u64,
        #[arg(long)]
        expected: u64,
    },
    BindInstallation {
        #[arg(long)]
        installation: String,
        #[arg(long)]
        tenant: String,
    },
    /// Release an installation from its tenant so another one can bind it; a
    /// GitHub-backed tenant without another installation becomes app-managed
    UnbindInstallation {
        #[arg(long)]
        installation: String,
    },
    RemoveInstallation {
        #[arg(long)]
        installation: String,
    },
    /// Make an organization tenant GitHub-backed (its members are whoever GitHub
    /// confirms for their linked GitHub account), or app-managed again with --off
    GithubBacking {
        #[arg(long)]
        tenant: String,
        /// Return the tenant to invitation/administrator membership
        #[arg(long)]
        off: bool,
    },
}

#[derive(Args)]
pub struct ScheduleArgs {
    /// The administrator to record as the actor, by `usr_` identifier
    #[arg(long)]
    pub actor: Option<String>,
    #[command(subcommand)]
    pub command: ScheduleCommand,
}

#[derive(Subcommand)]
pub enum ScheduleCommand {
    /// Store (or replace) the repository's schedule: five-field UTC cron
    Set {
        #[arg(long)]
        repo: String,
        /// Five-field UTC cron: minute hour day-of-month month day-of-week
        #[arg(long, value_name = "CRON")]
        cron: String,
        /// Ref to read at each occurrence (default refs/heads/main)
        #[arg(long = "ref", value_name = "REF", default_value = "refs/heads/main")]
        ref_name: String,
        /// What to do when the previous run is still going: skip (default) or cancel
        #[arg(long, value_name = "POLICY", default_value = "skip")]
        overlap: String,
    },
    /// Stop firing this repository's schedule; its rows stay readable
    Disable {
        #[arg(long)]
        repo: String,
    },
    /// The repository's schedule, or every schedule with --all
    Show {
        #[arg(long)]
        repo: Option<String>,
        #[arg(long)]
        all: bool,
    },
}

#[derive(Args)]
pub struct IntakeArgs {
    #[command(subcommand)]
    pub command: IntakeCommand,
}

#[derive(Subcommand)]
pub enum IntakeCommand {
    /// Newest event deliveries of one repository, optionally one state
    List {
        /// The `rep_` identifier
        #[arg(long)]
        repo: String,
        /// pending | ready | ignored | failed
        #[arg(long)]
        state: Option<String>,
        #[arg(long, default_value = "50", value_parser = clap::value_parser!(u16).range(1..=100))]
        limit: u16,
    },
}

#[derive(Args)]
pub struct ObjectsArgs {
    #[command(subcommand)]
    pub command: ObjectsCommand,
}

#[derive(Subcommand)]
pub enum UpgradeCommand {
    /// Report what starting this build on the data directory would do
    Check,
}

#[derive(Args)]
pub struct BackupArgs {
    #[command(subcommand)]
    pub command: BackupCommand,
}

#[derive(Subcommand)]
pub enum BackupCommand {
    /// Back up now; a running controller also does it on its own schedule
    ///
    /// In the directory of a running controller the newest 3 made by hand stay, beside those of the schedule. In any other
    /// nothing is deleted.
    Create {
        /// Directory to hold the backups (outside the data directory)
        #[arg(long, value_name = "DIR")]
        to: PathBuf,
    },
    /// List the backups in a directory, oldest first
    List {
        #[arg(long, value_name = "DIR")]
        dir: PathBuf,
    },
    /// Rehash a backup end to end: the snapshot's checksum and integrity,
    /// and every object and manifest it names; exit 2 when anything is wrong
    Verify {
        #[arg(long, value_name = "DIR")]
        dir: PathBuf,
        /// Which backup; the newest when omitted
        #[arg(long, value_name = "ID")]
        id: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum ObjectsCommand {
    /// Rehash every committed object and report content that no longer matches
    Verify,
}

#[derive(Args)]
pub struct WorkerArgs {
    #[command(subcommand)]
    pub command: WorkerCommand,
}

#[derive(Subcommand)]
pub enum WorkerCommand {
    /// Issue a one-time enrollment for a pool; the secret alone goes to stdout
    Enroll {
        #[arg(long)]
        pool: String,
        /// Lifetime such as 1h or 30m; bounded by one day
        #[arg(long, value_name = "DURATION", default_value = "1h")]
        expires_in: String,
        /// CPU ceiling approved for the machine, in milli-cores
        #[arg(long, value_name = "MILLIS")]
        cpu_millis: Option<i64>,
        /// Memory ceiling approved for the machine, in bytes
        #[arg(long, value_name = "BYTES")]
        memory_bytes: Option<i64>,
        /// Storage ceiling approved for the machine, in bytes
        #[arg(long, value_name = "BYTES")]
        disk_bytes: Option<i64>,
        /// Operator priority, -100 to 100; higher is preferred, 0 is neutral
        #[arg(
            long,
            value_name = "N",
            default_value_t = 0,
            allow_hyphen_values = true
        )]
        priority: i32,
        /// Other people can get root on this machine: it keeps nothing readable between jobs
        #[arg(long)]
        others_have_root: bool,
    },
    /// Say whether other people can get root on a worker's machine; with yes it keeps nothing readable between jobs
    OthersHaveRoot {
        /// The `wrk_` identifier the worker generated
        #[arg(long)]
        id: String,
        answer: Answer,
    },
    /// Revoke a worker; its session is refused at its next authentication
    Revoke {
        /// The `wrk_` identifier the worker generated
        #[arg(long)]
        id: String,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Answer {
    Yes,
    No,
}

#[derive(Args)]
pub struct TenantArgs {
    #[command(subcommand)]
    pub command: TenantCommand,
}

#[derive(Subcommand)]
pub enum TenantCommand {
    /// Create an organization namespace and print its identifier
    Create {
        /// 2-63 lower-case letters, digits and hyphens, alphanumeric at both ends
        #[arg(long)]
        slug: String,
    },
}

#[derive(Args)]
pub struct PoolArgs {
    #[command(subcommand)]
    pub command: PoolCommand,
}

#[derive(Subcommand)]
pub enum PoolCommand {
    /// Register a pool; dedicated to --tenant, or shared when omitted
    Create {
        /// Lower-case letters, digits and hyphens
        #[arg(long)]
        name: String,
        #[arg(long, value_name = "SLUG")]
        tenant: Option<String>,
    },
    /// How much of each worker the jobs of one repository may hold together. In a pool that organizations share without
    /// shares it bounds each organization too
    Bound {
        #[arg(long)]
        name: String,
        /// Of a worker's cores and memory; 100 is no bound
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..=100))]
        percent: i64,
    },
}

#[derive(Args)]
pub struct KeyArgs {
    #[command(subcommand)]
    pub command: KeyCommand,
}

#[derive(Subcommand)]
pub enum KeyCommand {
    /// Rotate <data-dir>/master.key offline, retaining old keys and writing an exclusive backup
    Rotate {
        /// New owner-only backup file for the pre-rotation key
        #[arg(long, value_name = "FILE")]
        backup: PathBuf,
    },
    /// Re-encrypt every sealed value under the active key, offline and resumable;
    /// --retire then drops every other key
    Reseal {
        /// After resealing, remove every retired key from master.key
        #[arg(long, requires = "backup")]
        retire: bool,
        /// New owner-only backup file for the key file before retiring
        #[arg(long, value_name = "FILE")]
        backup: Option<PathBuf>,
    },
}

#[derive(Args)]
pub struct MfaArgs {
    #[command(subcommand)]
    pub command: MfaCommand,
}

#[derive(Subcommand)]
pub enum MfaCommand {
    /// Remove the second factor of an account whose device or codes are lost
    Disable {
        #[arg(long)]
        user: String,
    },
}

#[derive(Args)]
pub struct SessionArgs {
    #[command(subcommand)]
    pub command: SessionCommand,
}

#[derive(Subcommand)]
pub enum SessionCommand {
    /// List an account's sessions as metadata; no cookie value is ever shown
    List {
        #[arg(long)]
        user: String,
    },
    /// Revoke one session by its `ses_` identifier
    Revoke {
        #[arg(long)]
        user: String,
        #[arg(long)]
        id: String,
    },
    /// Revoke every session of an account
    LogoutAll {
        #[arg(long)]
        user: String,
    },
}

#[derive(Args)]
pub struct PolicyArgs {
    #[command(subcommand)]
    pub command: PolicyCommand,
}

#[derive(Subcommand)]
pub enum PolicyCommand {
    /// Print the current admission policy
    Show,
    /// Change one or more settings; unspecified settings keep their value
    Set {
        /// closed, invite-only or approval-required
        #[arg(long)]
        registration: Option<String>,
        /// super-admin-only or tenant-admins
        #[arg(long)]
        installation_binding: Option<String>,
        /// Which OAuth client registrations to accept: off, metadata
        /// (Client ID Metadata Documents only; the default) or open (also
        /// anonymous RFC 7591 dynamic registration)
        #[arg(long)]
        oauth_client_registration: Option<String>,
    },
}

#[derive(Args)]
pub struct SettingsArgs {
    #[command(subcommand)]
    pub command: SettingsCommand,
}

#[derive(Subcommand)]
pub enum SettingsCommand {
    /// Print the settings in force
    Show,
    /// Change one setting, at once and for good
    Set {
        /// Such as placement_order or storage.log_retention_secs
        name: String,
        /// A word, a number or JSON, as in '["https://git.example.com"]'
        value: String,
    },
    /// Return one setting to its default
    Reset { name: String },
}

#[derive(Args)]
pub struct OauthClientArgs {
    #[command(subcommand)]
    pub command: OauthClientCommand,
}

#[derive(Subcommand)]
pub enum OauthClientCommand {
    /// List every DCR/CIMD client with its state and live grants
    List,
    /// Disable a client and revoke every grant it holds
    Disable {
        /// The client identifier, or a CIMD client's metadata URL
        #[arg(long)]
        client: String,
    },
    /// Re-enable a disabled client; its revoked grants stay revoked
    Enable {
        /// The client identifier, or a CIMD client's metadata URL
        #[arg(long)]
        client: String,
    },
}

#[derive(Args)]
pub struct InviteArgs {
    #[command(subcommand)]
    pub command: InviteCommand,
}

#[derive(Subcommand)]
pub enum InviteCommand {
    /// Issue an invitation and print its secret to stdout, once
    Create {
        /// Join this tenant namespace on acceptance; requires --role
        #[arg(long, value_name = "SLUG")]
        tenant: Option<String>,
        /// reader, operator or admin
        #[arg(long)]
        role: Option<String>,
        /// Bind to one verified identity, as `<provider>:<subject>`
        #[arg(long, value_name = "PROVIDER:SUBJECT")]
        identity: Option<String>,
        /// Lifetime such as 7d or 12h; bounded by the deployment maximum
        #[arg(long, value_name = "DURATION", default_value = "7d")]
        expires_in: String,
        /// Address the invitation to this mailbox (needs --tenant and --role;
        /// refused for a GitHub-backed organization). With mail delivery
        /// configured the message is queued and no secret is printed;
        /// otherwise the secret is printed to stdout as for any invitation
        #[arg(long, value_name = "ADDRESS", conflicts_with = "identity")]
        email: Option<String>,
        /// Print the secret even when mail delivery is configured
        #[arg(long, requires = "email")]
        print_link: bool,
    },
    /// List invitations as metadata; secrets are never shown
    List {
        #[arg(long, value_name = "SLUG")]
        tenant: Option<String>,
    },
    /// Revoke an unspent invitation
    Revoke {
        /// The `inv_` identifier printed at creation or by `invite list`
        #[arg(long)]
        id: String,
    },
}

#[derive(Args)]
pub struct AccountArgs {
    #[command(subcommand)]
    pub command: AccountCommand,
}

#[derive(Subcommand)]
pub enum AccountCommand {
    /// Suspend an approved account: it cannot sign in, and its sessions, API
    /// credentials and OAuth grants end now
    Suspend {
        /// A local username, a `usr_` identifier or the address it claims
        #[arg(long)]
        user: String,
    },
    /// Let a suspended account sign in again; what was revoked stays revoked
    Reactivate {
        /// A local username, a `usr_` identifier or the address it claims
        #[arg(long)]
        user: String,
    },
    /// Make an active account a platform administrator, signing it out
    Promote {
        /// A local username, a `usr_` identifier or the address it claims
        #[arg(long)]
        user: String,
    },
    /// Withdraw platform administration from an account, signing it out; the
    /// last active platform administrator keeps it
    Demote {
        /// A local username, a `usr_` identifier or the address it claims
        #[arg(long)]
        user: String,
    },
    /// Mint an email verification link for an account and print it to stdout,
    /// once: for a deployment without email delivery, so nobody is locked out. Earlier
    /// links of the account stop working
    EmailLink {
        /// A local username, a `usr_` identifier or the address it claims
        #[arg(long)]
        user: String,
        /// Prove this address instead of the one the account is proving
        #[arg(long, value_name = "ADDRESS")]
        email: Option<String>,
        /// The deployment's public base URL; defaults to the one the
        /// controller last started with. Without either only the secret is
        /// printed
        #[arg(long, value_name = "URL")]
        public_url: Option<String>,
    },
    /// Mark an account's claimed email verified without a link: the operator
    /// vouches for the address
    EmailVerify {
        /// A local username, a `usr_` identifier or the address it claims
        #[arg(long)]
        user: String,
    },
}

#[derive(Args)]
pub struct IdentityArgs {
    #[command(subcommand)]
    pub command: IdentityCommand,
}

#[derive(Subcommand)]
pub enum IdentityCommand {
    /// Show which external accounts can sign in as this account
    List {
        /// A local username or a `usr_` identifier
        #[arg(long)]
        user: String,
    },
    /// Remove a link, so that external account can no longer sign in as this one
    Unlink {
        #[arg(long)]
        user: String,
        /// Configured provider key, such as `github`
        #[arg(long, default_value = "github")]
        provider: String,
    },
}

#[derive(Args)]
pub struct TokenArgs {
    #[command(subcommand)]
    pub command: TokenCommand,
}

#[derive(Subcommand)]
pub enum TokenCommand {
    /// Issue one credential and print its secret to stdout, once
    Issue {
        /// Account that will act: a local username or a `usr_` identifier
        #[arg(long)]
        user: String,
        /// Operator-facing label, so the credential can be recognized later
        #[arg(long)]
        name: String,
        /// Comma-separated scope: read, run, publish, secrets, tenant-admin, platform-admin
        #[arg(long, default_value = "read")]
        scope: String,
        /// Narrow to one tenant namespace, by slug
        #[arg(long, value_name = "SLUG")]
        tenant: Option<String>,
        /// Narrow to one repository of that tenant, by name; requires --tenant
        #[arg(long, value_name = "NAME")]
        repo: Option<String>,
        /// Lifetime such as 30d, 12h or 90m; bounded by the deployment maximum
        #[arg(long, value_name = "DURATION", default_value = "30d")]
        expires_in: String,
    },
    /// List an account's credentials as metadata; secrets are never shown
    List {
        #[arg(long)]
        user: String,
    },
    /// Revoke one credential immediately and permanently
    Revoke {
        /// The `tok_` identifier printed at issuance or by `token list`
        #[arg(long)]
        id: String,
    },
}

#[derive(Args)]
pub struct PipelineArgs {
    #[command(subcommand)]
    pub command: PipelineCommand,
}

#[derive(Subcommand)]
pub enum PipelineCommand {
    /// Load, decode and compile the file; print nothing on success (text)
    Validate {
        /// Path to the pipeline file
        file: PathBuf,
        #[command(flatten)]
        output: PipelineOutputArgs,
    },
    /// Show jobs, order, budgets, required grants and unresolved runtime inputs
    Explain {
        file: PathBuf,
        #[command(flatten)]
        output: PipelineOutputArgs,
    },
}

/// The offline commands' output: text, or one JSON document (there is no
/// list to stream, so `ndjson` is not offered).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum PipelineOutput {
    #[default]
    Text,
    Json,
}

#[derive(Args)]
pub struct PipelineOutputArgs {
    /// text or json (`explain` json is `sentinel.explain/1`)
    #[arg(long, value_enum, default_value = "text")]
    pub output: PipelineOutput,
    /// Same as --output json
    #[arg(long)]
    pub json: bool,
}

impl PipelineOutputArgs {
    /// The effective mode (`--json` wins).
    pub fn mode(&self) -> sentinel::client::Output {
        if self.json || self.output == PipelineOutput::Json {
            sentinel::client::Output::Json
        } else {
            sentinel::client::Output::Text
        }
    }
}

#[derive(Args)]
pub struct ServiceArgs {
    /// Read a strict TOML configuration file; no implicit discovery
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Absolute role data directory; overrides the configuration file
    #[arg(long, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,

    /// Validate configuration and print the resolved data path without starting
    #[arg(long)]
    pub check: bool,

    /// Internal diagnostic format (text or JSON lines); overrides the config file
    #[arg(long, value_enum)]
    pub log_format: Option<LogFormat>,

    /// Internal diagnostic verbosity; defaults to info
    #[arg(long, value_enum)]
    pub log_level: Option<LogLevel>,
}

/// `sentinel server`: the service itself, or one of the commands that manage it on this machine.
#[derive(Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct ServerRoleArgs {
    #[command(flatten)]
    pub service: ServiceArgs,

    #[command(subcommand)]
    pub command: Option<ServerHostCommand>,
}

#[derive(Subcommand)]
pub enum ServerHostCommand {
    /// Make this machine a controller: accounts, key, configuration, and the services of the controller and the web
    /// interface. Run it from the unpacked server package
    Install(ServerInstallArgs),
    /// Switch to the release this program came with. Run it from the unpacked new package
    Upgrade,
    /// Download the newest release, check its signature, and upgrade to it
    Update(UpdateArgs),
    /// Switch back to the release before the last upgrade
    Rollback(RollbackArgs),
    /// Remove the services, files and accounts from this machine
    Uninstall(ServerUninstallArgs),
}

#[derive(Args)]
pub struct ServerInstallArgs {
    /// The address people and machines will use, such as https://ci.example.com
    #[arg(long, value_name = "URL")]
    pub public_url: String,

    /// Where workers connect: an IP address and port. One address of a private network keeps the port off the internet
    #[arg(long, value_name = "ADDRESS", default_value = "0.0.0.0:7443")]
    pub listen: std::net::SocketAddr,

    /// Set Caddy up in front, with a certificate it obtains by itself
    #[arg(long)]
    pub caddy: bool,

    /// Install what is missing with the distribution's package manager
    #[arg(long)]
    pub with_packages: bool,
}

#[derive(Args)]
#[command(disable_version_flag = true)]
pub struct UpdateArgs {
    /// This release instead of the newest, for example 1.2.3. It has to be newer than what is installed
    #[arg(long, value_name = "VERSION", value_parser = version)]
    pub version: Option<sentinel_protocol::update::Version>,

    /// Say what would be installed, and change nothing
    #[arg(long)]
    pub check: bool,

    /// Do what the controller asked for; its systemd unit runs this
    #[arg(long, hide = true, conflicts_with_all = ["version", "check"])]
    pub asked: bool,
}

fn version(text: &str) -> Result<sentinel_protocol::update::Version, &'static str> {
    text.parse()
}

#[derive(Args)]
pub struct RollbackArgs {
    /// When the release before cannot read the database any more: put back the copy from before the upgrade, and lose
    /// everything that happened since
    #[arg(long)]
    pub discard_changes: bool,
}

#[derive(Args)]
#[group(required = true)]
pub struct ServerUninstallArgs {
    /// Keep the data directory: database, key, logs and artifacts. A later installation takes it over
    #[arg(long, conflicts_with = "delete_data")]
    pub keep_data: bool,

    /// Delete the data directory too, for good
    #[arg(long)]
    pub delete_data: bool,
}

/// `sentinel worker`: the service itself, or one of the commands that manage it on this machine.
#[derive(Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct WorkerRoleArgs {
    #[command(flatten)]
    pub service: ServiceArgs,

    #[command(subcommand)]
    pub command: Option<WorkerHostCommand>,
}

#[derive(Subcommand)]
pub enum WorkerHostCommand {
    /// Make this machine a worker and start its service; the controller's install script runs this
    Install(InstallArgs),
    /// Allow or take away the network of this worker's jobs, and restart it
    JobNetwork(JobNetworkArgs),
    /// Switch to the controller's current worker release
    Upgrade(UpgradeArgs),
    /// Switch back to the release before the last upgrade
    Rollback,
    /// Remove the worker's service, files and account from this machine
    Uninstall(UninstallArgs),
    /// Bound what may wait in memory for the worker's disk where its writes are limited; each start of the service does this
    BoundWrites,
    /// Lift the limit on writes while a process waits behind it for too long; `bound-writes` starts this where it is needed
    #[command(hide = true)]
    GuardWrites,
    /// Enroll without installing a service, for a worker that runs in a container
    Enroll(EnrollArgs),
    /// Run Podman as the worker does, to look at the containers and images of its jobs
    Podman(PodmanArgs),
    /// Build the image this worker's Windows jobs start from
    WindowsImage(WindowsImageArgs),
}

/// Takes half an hour or more and 70 GiB of the worker's disk. What was fetched is kept for the next build. With `--change`
/// the image that is there is changed instead, and keeps its activation.
#[derive(Args)]
pub struct WindowsImageArgs {
    /// Change the image that is there, in a copy that takes its place when everything is done. Needs at least one of
    /// --windows-updates, --build-tools, --rust and --script
    #[arg(long, conflicts_with = "medium")]
    pub change: bool,

    /// The image, as `[microvm.windows]` names it; one of that name is replaced [default: the one named there]
    #[arg(long)]
    pub name: Option<String>,

    /// An installation medium of Windows Server 2025 to use instead of Microsoft's evaluation
    #[arg(long, value_name = "ISO")]
    pub medium: Option<PathBuf>,

    /// Install the updates Microsoft offers for Windows, without drivers, previews and optional ones
    #[arg(long)]
    pub windows_updates: bool,

    /// Add Microsoft's Build Tools with the C++ workload, or update them with `--change`
    #[arg(long)]
    pub build_tools: bool,

    /// Add this version of Rust, for example 1.101.0
    #[arg(long, value_name = "VERSION")]
    pub rust: Option<String>,

    /// Run this PowerShell script when everything else is in the image, as administrator, or as SYSTEM with `--change`
    #[arg(long, value_name = "FILE")]
    pub script: Option<PathBuf>,

    /// Build nothing: give up the copy of an image that Microsoft may have activated, and with it that activation
    #[arg(long, conflicts_with_all = ["change", "medium", "windows_updates", "build_tools", "rust", "script", "name"])]
    pub discard_activation: bool,

    /// You have read and accept Microsoft's terms for Windows Server, and for the Build Tools if you add them. A change
    /// needs this only with --windows-updates and --build-tools
    #[arg(long)]
    pub accept_microsoft_terms: bool,

    /// The worker's configuration file
    #[arg(
        long,
        value_name = "FILE",
        default_value = "/etc/sentinel-worker/worker.toml"
    )]
    pub config: PathBuf,
}

#[derive(Args)]
pub struct PodmanArgs {
    /// What to ask Podman, for example `ps` or `logs NAME`
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<std::ffi::OsString>,
}

/// The enrollment secret is read from standard input.
#[derive(Args)]
pub struct InstallArgs {
    /// The controller's web address
    #[arg(long, value_name = "URL")]
    pub controller_url: String,

    /// The unpacked worker archive this program came in
    #[arg(long, value_name = "DIR")]
    pub source: PathBuf,

    /// Name the controller lists this worker under; defaults to the host name
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,

    /// Whether jobs may use the network [default: none]. On a machine that is a worker already, another value changes it
    #[arg(long, value_name = "NETWORK")]
    pub job_network: Option<JobNetwork>,

    /// Size of the worker's own file system, which holds its jobs, images and caches; 0 for none [default: half of what is
    /// free, at most 200]
    #[arg(long, value_name = "GIB")]
    pub disk: Option<u64>,

    /// Install Podman and what it needs with the distribution's package manager if they are missing
    #[arg(long)]
    pub with_packages: bool,
}

/// What the jobs of a worker can reach.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum JobNetwork {
    /// Nothing
    #[default]
    None,
    /// The internet, and the private networks that the worker's configuration names, for code you trust
    Egress,
}

#[cfg(feature = "worker")]
impl JobNetwork {
    pub fn as_str(self) -> &'static str {
        match self {
            JobNetwork::None => "none",
            JobNetwork::Egress => "egress",
        }
    }
}

#[derive(Args)]
pub struct JobNetworkArgs {
    pub network: JobNetwork,

    /// Install what the network needs with the distribution's package manager if it is missing
    #[arg(long)]
    pub with_packages: bool,
}

#[derive(Args)]
pub struct UpgradeArgs {
    /// An unpacked worker archive to use instead of downloading the controller's
    #[arg(long, value_name = "DIR")]
    pub source: Option<PathBuf>,

    /// Do what the controller asked for; the worker's systemd unit runs this
    #[arg(long, hide = true, conflicts_with = "source")]
    pub asked: bool,
}

#[derive(Args)]
pub struct UninstallArgs {
    /// Keep the data directory with the worker's identity and caches
    #[arg(long)]
    pub keep_data: bool,
}

/// The enrollment secret is read from standard input.
#[derive(Args)]
pub struct EnrollArgs {
    /// The controller's web address
    #[arg(long, value_name = "URL")]
    pub controller_url: String,

    /// Where to write the worker configuration
    #[arg(long, value_name = "FILE")]
    pub config: PathBuf,

    /// The worker's data directory, which will hold its identity
    #[arg(long, value_name = "PATH")]
    pub data_dir: PathBuf,

    /// Name the controller lists this worker under; defaults to the host name
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
}
