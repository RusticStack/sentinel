//! Runner mode's sandbox on a worker: one ephemeral GitHub Actions runner, in one container or guest,
//! with the just-in-time configuration GitHub issued for it.
//!
//! The configuration is a credential and this module is where it is spent. It reaches the runner on
//! its standard input and nowhere else on the host's side: the image's entry point ([`START`]) reads
//! one line of it and execs the runner with `--jitconfig`, which is the one place the runner accepts
//! it. The runner then writes its own settings (`.runner`, `.credentials`) into its installation
//! directory **inside the container** — that is the runner's own design, and it is why the sandbox
//! cannot have a read-only root — so the credential lives in the container's ephemeral layer, which
//! is removed with the container and is never a path this worker manages, a log, a record or the
//! job's workspace.
//!
//! What the sandbox guarantees:
//!
//! - **One runner per job.** A just-in-time runner takes exactly one job and de-registers itself, so
//!   the runner exits by itself and no later job reaches a sandbox another job wrote in.
//! - **Nothing writable survives.** Everything a job can write is the container's own layer (gone
//!   with the container, which is created `--rm`), a tmpfs, or the scratch directory this module
//!   makes under the worker's data root; [`Plan::destroy`] removes the container and that
//!   directory. A worker that died leaves a named container and one directory under the worker's
//!   data root: the next start removes both before it takes work, and a teardown that failed is
//!   retried, with the lease still held, until it succeeds.
//! - **No route to the host.** A granted egress is the operator's (`job_network = "egress"`), and
//!   even then the container's namespace gets nftables refusals installed before the runner starts
//!   (`rules_for`): the host's own addresses, loopback off `lo`, link-local and cloud metadata
//!   addresses, and the controller's link endpoint by address and port. Failing to install them
//!   fails the start rather than running without them. The namespace has no IPv6 address or route,
//!   and its IPv6 output is dropped.
//! - **Bounded disk.** The job's work directory and the container's writable layer are measured
//!   together while the runner runs; past the lease's limit the sandbox is stopped.
//! - **No Actions secrets.** Sentinel asks GitHub for the runner's configuration and nothing else;
//!   the image's environment and this sandbox carry no secret, so a job's secrets exist only inside
//!   the runner process for the job's life.

pub mod guest;

use std::{
    fmt::Write as _,
    fs,
    net::Ipv4Addr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use sentinel_core::{RunnerLeaseId, WorkerId};
use sentinel_protocol::agent::{HOST_NAME, HOSTS, container_args};

use crate::{
    Error, Result,
    microvm::net,
    podman::{self, LABEL_WORKER, Limits, Network},
    process,
    step_agent::{self, End, Step},
    workspace,
};

const NAME_PREFIX: &str = "sentinel-runner-";

/// Every lease's directory on this host, by the lease's hex.
const RUNNERS_DIR: &str = "runners";

/// The label every runner container carries, beside [`LABEL_WORKER`].
pub const LABEL_RUNNER: &str = "io.sentinel.runner";

/// Where the runner works inside its container. A job's checkout, its caches and its build output
/// are this container's own: mounted from a directory of this lease that [`Plan::destroy`] removes.
pub const WORK_MOUNT: &str = "/home/runner/_work";

/// Where the runner writes its diagnostics. A tmpfs, sized to hold a day of the runner's own logs
/// without becoming a host file: Sentinel captures no job output, so nothing here should survive.
pub const DIAG_MOUNT: &str = "/home/runner/_diag";
pub const DIAG_BYTES: u64 = 64 << 20;

/// Where a job's own temporary files go: a tmpfs, because the container's layer is the only other
/// writable place and a job that fills its memory budget should not fill the worker's disk.
pub const TMP_MOUNT: &str = "/tmp";

/// The uid and gid the runner image's user has, and the contract the image keeps (`USER runner`).
/// The sandbox maps that user onto the worker's own account (`--userns keep-id`), so the host path
/// this module mounts for the job's work is owned by exactly the identity the runner writes as,
/// and nothing of the host is reachable under another one.
pub const RUNNER_UID: u32 = 1001;
pub const RUNNER_GID: u32 = 1001;

/// The image's entry point: read one line of the encoded configuration from standard input and exec
/// the runner with it. It is the image's contract.
pub const START: &str = "/usr/local/bin/sentinel-runner";

/// The pids one runner container may have: the runner, a step's shell and what a step forks.
pub const PIDS: u32 = 4096;

/// The least memory a runner lease may reserve: below this the runner itself, let alone a job, does
/// not fit, so the offer is declined rather than accepted and then failed.
pub const MIN_MEMORY_BYTES: u64 = 1 << 30;

/// What one runner may keep on the worker's disk: its work directory and its writable layer, or a guest's disk.
pub const DISK_BYTES: u64 = 16 << 30;

/// How long the container has to be created and started.
pub const CREATE_TIMEOUT: Duration = Duration::from_secs(60);

/// How long [`Policy::prepare`] may take.
const PREPARE_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// The largest configuration a runner is started with, the same bound the link's frame carries.
pub const MAX_CONFIG_BYTES: usize = sentinel_link::session::MAX_RUNNER_CONFIG_BYTES;

/// The runner image, pinned by digest: what a worker states it starts runners from, and nothing a
/// repository can influence. A tag alone is refused, because the same tag is a different image
/// tomorrow and a runner image is the code the job's steps run under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image(String);

impl Image {
    /// A `registry/repository@sha256:<64 hex>` reference, or `None`. The digest is what is checked:
    /// a reference without one names whatever the registry serves today.
    pub fn parse(reference: &str) -> Option<Image> {
        let (name, digest) = reference.split_once('@')?;
        let hex = digest.strip_prefix("sha256:")?;
        let named = !name.is_empty()
            && name.len() <= 255
            && !name.bytes().any(|b| b < 33 || b == 127)
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._/:@-+".contains(&b));
        (named && hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| Image(reference.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What a worker states about the runners it starts: the image, and the endpoints its own sandboxes
/// must never reach. An absent image is a worker that serves no runner at all, which is the default.
#[derive(Clone, Debug, Default)]
pub struct Policy {
    pub image: Option<Image>,
    pub guard: net::Guard,
    /// What a runner runs in: a rootless container by default, or a Firecracker guest.
    pub sandbox: Sandbox,
}

/// The sandbox a worker's runners run in, as `[runner] sandbox` states it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sandbox {
    /// A rootless Podman container: the job's own containers need a runtime of their own.
    #[default]
    Container,
    /// A Firecracker guest with its own kernel and Docker daemon, so `container:` jobs and service
    /// containers run inside it. Needs the worker's `[microvm]` setup on a KVM host.
    Microvm,
}

impl Sandbox {
    pub fn parse(text: &str) -> Option<Sandbox> {
        match text {
            "container" => Some(Sandbox::Container),
            "microvm" => Some(Sandbox::Microvm),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Sandbox::Container => "container",
            Sandbox::Microvm => "microvm",
        }
    }
}

/// One runner's sandbox as the policy chose it, so the executor drives both the same way.
#[derive(Debug)]
pub enum Sandboxed {
    Container(Plan),
    Microvm(guest::Plan),
}

impl Sandboxed {
    pub fn name(&self) -> &str {
        match self {
            Sandboxed::Container(plan) => plan.name(),
            Sandboxed::Microvm(plan) => plan.name(),
        }
    }

    /// Starts the runner with its configuration and waits for it to end. `started` hears how a guest
    /// came up; a container has no start mode to report and never calls it.
    pub fn start(
        &self,
        config: &[u8],
        cancel: &AtomicBool,
        started: &dyn Fn(&crate::microvm::StartReport),
    ) -> Result<Exit> {
        match self {
            Sandboxed::Container(plan) => plan.start(config, cancel),
            Sandboxed::Microvm(plan) => plan.start(config, cancel, started),
        }
    }

    pub fn destroy(&self) -> Result<()> {
        match self {
            Sandboxed::Container(plan) => plan.destroy(),
            Sandboxed::Microvm(plan) => plan.destroy(),
        }
    }
}

impl Policy {
    /// Does once what the first sandbox of the image would otherwise wait for: a container of a new user mapping gets
    /// a copy of the whole image, and a guest boots from a disk built from it, minutes either way for an image with
    /// toolchains. Fails when the worker does not hold the image.
    pub fn prepare(&self, root: &Path, worker: WorkerId) -> Result<()> {
        let Some(image) = &self.image else {
            return Ok(());
        };
        let store = podman::Store::Shared;
        if self.sandbox == Sandbox::Microvm {
            for image in [image.as_str(), crate::microvm::ENGINE_IMAGE] {
                crate::microvm::guest_image(root, image, &store)?;
            }
            return Ok(());
        }
        // Named and labeled like a lease's container, so the next start removes one a crash left.
        let lease = RunnerLeaseId::new();
        let name = container_name(lease);
        let mut create = podman::podman_in(&store);
        create.args(["create", "--name", &name]);
        create.args(["--label", &format!("{LABEL_WORKER}={worker}")]);
        create.args(["--label", &format!("{LABEL_RUNNER}={}", hex16(lease))]);
        create.args(["--userns", &user_mapping(), "--network", "none"]);
        create.args(["--pull", "never", "--entrypoint", "/bin/sh"]);
        create.args(["--", image.as_str()]);
        let alone = podman::copying();
        let created = process::run(create, deadline(PREPARE_TIMEOUT), "runner image");
        drop(alone);
        let removed = podman::remove_named(&name, &store);
        let out = created?;
        if !out.success() {
            return Err(Error::Preparation(format!(
                "runner image: {}",
                out.stderr_excerpt()
            )));
        }
        removed
    }

    /// Whether this worker may take an offer of that reservation. A worker that states no image
    /// starts no runner, and one whose lease reserves less memory than a runner itself needs would
    /// only fail after GitHub had registered it, so both are declined before anything is asked for.
    pub fn admits(&self, cpu_millis: u64, memory_bytes: u64) -> bool {
        self.image.is_some()
            && cpu_millis > 0
            && u32::try_from(cpu_millis).is_ok()
            && memory_bytes >= MIN_MEMORY_BYTES
    }
}

/// One runner sandbox as it is built and then torn down. The plan is data: it touches no filesystem
/// until it is staged, so a configuration that cannot be used costs nothing.
#[derive(Debug)]
pub struct Plan {
    name: String,
    dir: PathBuf,
    args: Vec<String>,
    rules: Option<String>,
    lifetime_secs: u64,
    disk_bytes: u64,
}

impl Plan {
    /// The sandbox one lease gets, for at most `limits.lifetime_secs` and `limits.disk_bytes`. `network` is the worker's operator
    /// decision; `guard` is what its own endpoints are.
    pub fn new(
        root: &Path,
        worker: WorkerId,
        lease: RunnerLeaseId,
        image: &Image,
        limits: Limits,
        network: Network,
        guard: &net::Guard,
    ) -> Result<Plan> {
        let name = container_name(lease);
        let dir = dir_of(root, lease);
        let mut args = Vec::with_capacity(32);
        let text = |args: &mut Vec<String>, value: String| args.push(value);
        text(&mut args, "run".to_owned());
        text(&mut args, "--detach".to_owned());
        // What the first process prints is for nobody, and the default driver keeps it in the host's journal.
        text(&mut args, "--log-driver=none".to_owned());
        args.extend(step_agent::arguments());
        text(&mut args, "--name".to_owned());
        text(&mut args, name.clone());
        for label in [
            format!("{LABEL_WORKER}={worker}"),
            format!("{LABEL_RUNNER}={}", hex16(lease)),
        ] {
            text(&mut args, "--label".to_owned());
            text(&mut args, label);
        }
        for (flag, value) in [
            (
                "--cpus",
                format!(
                    "{}.{:03}",
                    limits.cpu_millis / 1000,
                    limits.cpu_millis % 1000
                ),
            ),
            ("--memory", format!("{}b", limits.memory_bytes)),
            ("--memory-swap", format!("{}b", limits.memory_bytes)),
            ("--pids-limit", limits.pids.to_string()),
            ("--network", network_argument(network)),
        ] {
            text(&mut args, flag.to_owned());
            text(&mut args, value);
        }
        if network == Network::Egress {
            text(&mut args, "--dns".to_owned());
            text(&mut args, net::DNS.to_string());
        }
        for pair in [
            "--hostname",
            HOST_NAME,
            "--no-hosts",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--ulimit",
            "core=0:0",
            "--rm",
            "--pull",
            "never",
            "--workdir",
            WORK_MOUNT,
        ] {
            text(&mut args, pair.to_owned());
        }
        text(&mut args, "--userns".to_owned());
        text(&mut args, user_mapping());
        // No host path backs either tmpfs, so neither a job's output nor the runner's settings
        // reach the worker's disk. They keep the runtime's default mode (1777 inside a container
        // whose only user is the runner): `--tmpfs` refuses `uid=` and `gid=`, which is why the
        // runner's own directory is the image's and the mounts are not owned by it explicitly.
        for tmpfs in [
            format!("{DIAG_MOUNT}:rw,nosuid,nodev,size={DIAG_BYTES}"),
            format!("{TMP_MOUNT}:rw,nosuid,nodev,size={}", limits.memory_bytes),
            podman::SECRETS_TMPFS.to_owned(),
        ] {
            text(&mut args, "--tmpfs".to_owned());
            text(&mut args, tmpfs);
        }
        text(&mut args, "--volume".to_owned());
        text(
            &mut args,
            format!("{}:{WORK_MOUNT}:rw", work_dir(&dir).display()),
        );
        for (name, container, _) in own_files(network) {
            text(&mut args, "--volume".to_owned());
            text(
                &mut args,
                format!("{}:{container}:ro", dir.join(name).display()),
            );
        }
        text(&mut args, "--".to_owned());
        text(&mut args, image.as_str().to_owned());
        args.extend(container_args());
        let rules = match network {
            Network::Egress => {
                let host = net::host_addresses()
                    .map_err(|e| Error::Preparation(format!("the host's addresses: {e}")))?;
                Some(rules_for(&host, guard))
            }
            Network::None => None,
        };
        Ok(Plan {
            name,
            dir,
            args,
            rules,
            lifetime_secs: limits.lifetime_secs,
            disk_bytes: limits.disk_bytes,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// Whether this sandbox installs refusals before its runner starts, which is the same question
    /// as whether the worker granted it egress.
    pub fn guarded(&self) -> bool {
        self.rules.is_some()
    }

    /// Makes the scratch directory and, for a sandbox with egress, its rules. Idempotent: a stage
    /// interrupted by a worker crash is finished by the next one.
    pub fn stage(&self) -> Result<()> {
        let work = work_dir(&self.dir);
        for dir in [&self.dir, &work] {
            fs::create_dir_all(dir).map_err(|e| Error::Preparation(format!("runner dir: {e}")))?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| Error::Preparation(format!("runner dir: {e}")))?;
        }
        let network = if self.guarded() {
            Network::Egress
        } else {
            Network::None
        };
        for (name, _, text) in own_files(network) {
            let path = self.dir.join(name);
            fs::write(&path, text)
                .and_then(|()| fs::set_permissions(&path, fs::Permissions::from_mode(0o644)))
                .map_err(|e| Error::Preparation(format!("runner {name}: {e}")))?;
        }
        if let Some(rules) = &self.rules {
            let path = self.dir.join("egress.nft");
            fs::write(&path, rules)
                .map_err(|e| Error::Preparation(format!("runner rules: {e}")))?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .map_err(|e| Error::Preparation(format!("runner rules: {e}")))?;
        }
        Ok(())
    }

    /// Creates the sandbox, installs what confines it and starts the runner with `config` on its
    /// standard input. Returns when the runner exits, which for an ephemeral runner is its one job.
    ///
    /// The container's first process is the agent: the runner is started through it, so the refusals
    /// can be installed between the two, and a cancel removes the container.
    pub fn start(&self, config: &[u8], cancel: &AtomicBool) -> Result<Exit> {
        if config.is_empty() || config.len() > MAX_CONFIG_BYTES {
            return Err(Error::Preparation("runner configuration".into()));
        }
        self.stage()?;
        let store = podman::Store::Shared;
        let mut create = podman::podman_in(&store);
        create.args(&self.args);
        // The agent does nothing before it is asked to, so the refusals are installed into its namespace
        // between the start of the container and the runner's: a job never runs with egress whose policy
        // is not in place, and a policy that cannot be installed fails the start rather than being skipped.
        let mut agent = step_agent::attach(&mut create)?;
        let started = process::run_canceled(
            create,
            deadline(CREATE_TIMEOUT),
            "runner start",
            Some(cancel),
        )
        .and_then(|out| {
            if !out.success() {
                return Err(Error::Preparation(format!(
                    "runner start: {}",
                    out.stderr_excerpt()
                )));
            }
            let (pid, layer) = self.inspect(&store)?;
            self.confine(pid, cancel)?;
            Ok((pid, layer))
        });
        let (pid, layer) = match started {
            Ok(started) => started,
            // The runtime may have made the container before a timed-out or canceled client left.
            Err(e) => {
                let _ = self.remove();
                return Err(e);
            }
        };
        let mut writable = vec![work_dir(&self.dir)];
        writable.extend(layer);
        let name = self.name.clone();
        let disk = crate::quota::Guard::start(writable, self.disk_bytes, move || {
            podman::remove_named(&name, &podman::Store::Shared).is_ok()
        });
        agent.watch(pid, None);
        let mut input = Vec::with_capacity(config.len() + 1);
        input.extend_from_slice(config);
        input.push(b'\n');
        let outcome = agent.run(
            Step {
                argv: vec![START.to_owned()],
                env: Vec::new(),
                workdir: WORK_MOUNT.to_owned(),
                input: Some(&input),
                deadline: deadline(Duration::from_secs(self.lifetime_secs)),
                cancel: Some(cancel),
            },
            None,
            // Whatever is left goes with the container.
            &|| {},
        );
        input.fill(0);
        core::hint::black_box(&mut input);
        let removed = self.remove();
        if let Some(used) = disk.exceeded() {
            return Err(Error::Preparation(format!(
                "the runner used {used} bytes of disk, over its {}",
                self.disk_bytes
            )));
        }
        let code = match outcome?.end {
            End::Exited { code, signal } => code.or(signal.map(|signal| 128 + signal)),
            End::TimedOut => return Err(Error::Timeout("runner")),
            End::Canceled => return Err(Error::Preparation("runner canceled".into())),
            End::Lost => {
                return Err(Error::Runtime(
                    "the container ended under the runner".into(),
                ));
            }
        };
        removed?;
        Ok(Exit {
            code,
            canceled: cancel.load(Ordering::Acquire),
        })
    }

    /// Removes the container and everything the sandbox made writable. A container the runtime no
    /// longer knows is the outcome `--rm` already produced, not a leak.
    pub fn destroy(&self) -> Result<()> {
        self.remove()?;
        workspace::remove_tree(&self.dir)
    }

    /// The capacity stays held until this succeeds, so it may take its time: cut off early each time, it never would.
    fn remove(&self) -> Result<()> {
        podman::remove_named_within(
            &self.name,
            &podman::Store::Shared,
            podman::PATIENT_REMOVE_TIMEOUT,
        )
    }

    /// Puts the refusals into the container's namespace before anything in it can reach out.
    fn confine(&self, pid: i32, cancel: &AtomicBool) -> Result<()> {
        if self.rules.is_none() {
            return Ok(());
        }
        let mut cmd = podman::unshare_command();
        cmd.arg("nsenter")
            .arg(format!("--net=/proc/{pid}/ns/net"))
            .args(["nft", "-f"])
            .arg(self.dir.join("egress.nft"));
        let out =
            process::run_canceled(cmd, deadline(CREATE_TIMEOUT), "runner rules", Some(cancel))?;
        if out.success() {
            Ok(())
        } else {
            Err(Error::Preparation(format!(
                "runner rules were not installed: {}",
                out.stderr_excerpt()
            )))
        }
    }

    /// The container's first process and, where the storage driver has one, the directory its writable
    /// layer is.
    fn inspect(&self, store: &podman::Store) -> Result<(i32, Option<PathBuf>)> {
        let mut cmd = podman::podman_in(store);
        cmd.args([
            "inspect",
            "--format",
            "{{.State.Pid}} {{.GraphDriver.Data.UpperDir}}",
            "--",
            &self.name,
        ]);
        let out = process::run(cmd, deadline(CREATE_TIMEOUT), "runner inspect")?;
        let text = String::from_utf8_lossy(&out.stdout);
        let (pid, layer) = text.trim().split_once(' ').unwrap_or((text.trim(), ""));
        let pid = pid
            .parse::<i32>()
            .ok()
            .filter(|pid| *pid > 0)
            .ok_or_else(|| Error::Runtime(format!("runner inspect: {}", out.stderr_excerpt())))?;
        Ok((pid, layer.starts_with('/').then(|| PathBuf::from(layer))))
    }
}

/// What one runner's process ended with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exit {
    pub code: Option<i32>,
    pub canceled: bool,
}

impl Exit {
    /// Whether the runner took its one job and ended by itself.
    pub fn completed(self) -> bool {
        !self.canceled && self.code.is_some()
    }
}

fn deadline(after: Duration) -> Instant {
    Instant::now() + after
}

/// The container a lease's runner runs in: named for the lease, so a worker that died leaves
/// something a sweep can find and a second start cannot quietly take the same name.
fn container_name(lease: RunnerLeaseId) -> String {
    format!("{NAME_PREFIX}{}", hex16(lease))
}

/// The runner's user inside is the worker's own account outside.
fn user_mapping() -> String {
    format!("keep-id:uid={RUNNER_UID},gid={RUNNER_GID}")
}

pub(crate) fn dir_of(root: &Path, lease: RunnerLeaseId) -> PathBuf {
    root.join(RUNNERS_DIR).join(hex16(lease))
}

/// Removes the directories under `root` of leases `active` does not name (by the lease's hex): what a worker
/// that died or a teardown that failed left. Best effort: what stays is found again by the next pass.
pub(crate) fn reap_dirs(root: &Path, active: impl Fn(&str) -> bool) {
    let Ok(entries) = fs::read_dir(root.join(RUNNERS_DIR)) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry.file_name().to_str().is_some_and(&active) {
            let _ = workspace::remove_tree(&entry.path());
        }
    }
}

/// The lease, in hex, of a container [`container_name`] named.
pub(crate) fn lease_of(container: &str) -> Option<&str> {
    container.strip_prefix(NAME_PREFIX)
}

fn work_dir(dir: &Path) -> PathBuf {
    dir.join("work")
}

pub(crate) fn hex16(lease: RunnerLeaseId) -> String {
    let mut text = String::with_capacity(32);
    for byte in lease.as_bytes() {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The files mounted into a runner container instead of those that Podman makes. Its `/etc/hosts` would be a copy of the
/// machine's, with every name in it.
fn own_files(network: Network) -> Vec<(&'static str, &'static str, String)> {
    let mut files = podman::system_files(network);
    files.push(("hosts", "/etc/hosts", HOSTS.to_owned()));
    files
}

/// `--network` for a runner container. Egress is a pipeline job's, with two additions the refusals make
/// necessary: a DNS forwarder at an address of its own, because the host's resolver is usually one of the
/// refused addresses, and no IPv6 at all, so a client falls back to IPv4 at once instead of waiting on a drop.
fn network_argument(network: Network) -> String {
    match network {
        Network::None => "none".to_owned(),
        Network::Egress => format!("pasta:--no-map-gw,--ipv4-only,--dns-forward,{}", net::DNS),
    }
}

/// The refusals of a container granted egress, as the nftables script its namespace loads.
fn rules_for(host: &[Ipv4Addr], guard: &net::Guard) -> String {
    let nets = net::denied_nets(host, []);
    let endpoints = net::denied_endpoints(guard);
    let mut list = String::new();
    for (addr, prefix) in &nets {
        if !list.is_empty() {
            list.push_str(", ");
        }
        let _ = write!(list, "{}/{}", Ipv4Addr::from(*addr), prefix);
    }
    let mut ports = String::new();
    for (addr, port) in &endpoints {
        if !ports.is_empty() {
            ports.push_str(", ");
        }
        let _ = write!(ports, "{} . {}", Ipv4Addr::from(*addr), port);
    }
    let mut out = String::with_capacity(960);
    let _ = writeln!(out, "table ip sentinel_runner {{");
    let _ = writeln!(out, "\tset denied_nets {{");
    let _ = writeln!(out, "\t\ttype ipv4_addr");
    let _ = writeln!(out, "\t\tflags interval");
    let _ = writeln!(out, "\t\telements = {{ {list} }}");
    let _ = writeln!(out, "\t}}");
    let _ = writeln!(out, "\tset denied_endpoints {{");
    let _ = writeln!(out, "\t\ttype ipv4_addr . inet_service");
    if !ports.is_empty() {
        let _ = writeln!(out, "\t\telements = {{ {ports} }}");
    }
    let _ = writeln!(out, "\t}}");
    // The container's own sockets are where its traffic is made, so the refusals are on output.
    // Loopback inside the namespace stays usable: a job's tools talk to their own local sockets.
    let _ = writeln!(out, "\tchain output {{");
    let _ = writeln!(
        out,
        "\t\ttype filter hook output priority filter; policy accept;"
    );
    let _ = writeln!(out, "\t\toifname != \"lo\" ip daddr @denied_nets drop");
    let _ = writeln!(
        out,
        "\t\toifname != \"lo\" ip daddr . th dport @denied_endpoints drop"
    );
    let _ = writeln!(out, "\t}}");
    let _ = writeln!(out, "}}");
    // A runner has no IPv6 route of its own: nothing leaves except through loopback.
    let _ = writeln!(out, "table ip6 sentinel_runner6 {{");
    let _ = writeln!(out, "\tchain output {{");
    let _ = writeln!(
        out,
        "\t\ttype filter hook output priority filter; policy accept;"
    );
    let _ = writeln!(out, "\t\toifname != \"lo\" drop");
    let _ = writeln!(out, "\t}}");
    let _ = writeln!(out, "}}");
    out
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;

    fn guard() -> net::Guard {
        net::Guard {
            link: vec![
                "198.51.100.9:7443".parse::<SocketAddr>().unwrap(),
                "[2001:db8::1]:7443".parse().unwrap(),
            ]
            .into(),
        }
    }

    fn image() -> Image {
        Image::parse("ghcr.io/rusticstack/sentinel-runner@sha256:0000000000000000000000000000000000000000000000000000000000000000").unwrap()
    }

    fn limits() -> Limits {
        Limits {
            cpu_millis: 4_000,
            memory_bytes: 8 << 30,
            pids: PIDS,
            disk_bytes: 0,
            lifetime_secs: 60,
        }
    }

    fn plan(network: Network, guard: &net::Guard) -> Plan {
        Plan::new(
            Path::new("/var/lib/sentinel-worker"),
            WorkerId::new(),
            RunnerLeaseId::new(),
            &image(),
            limits(),
            network,
            guard,
        )
        .unwrap()
    }

    fn joined(args: &[String]) -> String {
        args.join(" ")
    }

    #[test]
    fn a_lease_names_one_container_and_one_directory() {
        let lease = RunnerLeaseId::new();
        let planned = || {
            Plan::new(
                Path::new("/root"),
                WorkerId::new(),
                lease,
                &image(),
                limits(),
                Network::None,
                &net::Guard::default(),
            )
            .unwrap()
        };
        let (a, b) = (planned(), planned());
        // Two plans for one lease are the same sandbox: the lease decides the name and the path, so a
        // second start cannot register a second runner under a new name.
        assert_eq!((a.name(), a.dir()), (b.name(), b.dir()));
        assert!(a.name().starts_with("sentinel-runner-"));
        assert!(a.dir().ends_with(hex16(lease)));
    }

    #[test]
    fn a_worker_without_an_image_or_for_a_reservation_too_small_takes_no_runner() {
        assert!(!Policy::default().admits(4_000, 8 << 30));
        let named = Policy {
            image: Some(image()),
            guard: net::Guard::default(),
            sandbox: Sandbox::Container,
        };
        assert!(named.admits(4_000, 8 << 30));
        assert!(!named.admits(0, 8 << 30));
        assert!(!named.admits(4_000, MIN_MEMORY_BYTES - 1));
        assert!(!named.admits(u64::from(u32::MAX) + 1, 8 << 30));
    }

    #[test]
    fn the_runner_sandbox_is_a_container_unless_a_microvm_is_named() {
        assert_eq!(Policy::default().sandbox, Sandbox::Container);
        for sandbox in [Sandbox::Container, Sandbox::Microvm] {
            assert_eq!(Sandbox::parse(sandbox.as_str()), Some(sandbox));
        }
        for other in ["", "Microvm", "vm", "firecracker", "native"] {
            assert_eq!(Sandbox::parse(other), None, "{other}");
        }
    }

    #[test]
    fn a_runner_image_must_be_pinned_by_digest() {
        assert!(Image::parse("ghcr.io/x/runner@sha256:0000000000000000000000000000000000000000000000000000000000000000").is_some());
        for unpinned in [
            "ghcr.io/x/runner:latest",
            "ghcr.io/x/runner",
            "ghcr.io/x/runner@sha256:00",
            "ghcr.io/x/runner@md5:0000000000000000000000000000000000000000000000000000000000000000",
            "@sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ] {
            assert!(Image::parse(unpinned).is_none(), "{unpinned}");
        }
    }

    #[test]
    fn the_runner_takes_one_job_and_its_configuration_is_not_on_the_command_line() {
        let plan = plan(Network::None, &guard());
        let args = joined(plan.args());
        // The container is removed with the runner, and every writable path a job gets is a tmpfs or
        // this lease's own scratch directory.
        assert!(args.contains("--rm"), "{args}");
        assert!(args.contains(&format!("{WORK_MOUNT}:rw")), "{args}");
        assert!(args.contains(&format!("{DIAG_MOUNT}:rw")), "{args}");
        assert!(args.contains(&format!("{TMP_MOUNT}:rw")), "{args}");
        assert!(args.contains("--network none"), "{args}");
        assert!(args.contains("--entrypoint /run/sentinel-agent"), "{args}");
        assert!(!args.contains("--env-file"), "{args}");
        assert!(!args.contains("--jitconfig"), "{args}");
    }

    /// The runner's user is the worker's own account inside the sandbox — so the host directory this
    /// lease gets is writable by the runner and its files belong to the worker that removes them —
    /// and every tmpfs mount is bounded, with no ownership options the runtime refuses.
    #[test]
    fn the_sandbox_maps_the_runner_user_onto_the_worker_and_bounds_its_tmpfs() {
        let plan = plan(Network::None, &guard());
        let args = plan.args();
        assert!(
            args.windows(2).any(|pair| pair
                == [
                    "--userns",
                    &format!("keep-id:uid={RUNNER_UID},gid={RUNNER_GID}")
                ]),
            "{args:?}"
        );
        let mut tmpfs: Vec<&str> = Vec::new();
        for (i, value) in args.iter().enumerate() {
            if value == "--tmpfs" {
                tmpfs.push(&args[i + 1]);
            }
        }
        assert_eq!(tmpfs.len(), 3, "{tmpfs:?}");
        for spec in tmpfs {
            // Podman answers `unknown mount option "uid=…"` for `--tmpfs`, so ownership inside the
            // container is the image's business and the mounts are only bounded.
            assert!(spec.contains("size="), "{spec}");
            assert!(!spec.contains("uid=") && !spec.contains("gid="), "{spec}");
        }
        // The configuration is not staged on a mount of its own: the runner's directory inside the
        // container is where it writes the settings it derives from it.
        assert!(
            !args.iter().any(|arg| arg.starts_with("/runner:")),
            "{args:?}"
        );
    }

    #[test]
    fn nothing_of_the_host_is_mounted_but_the_leases_own_directory() {
        let plan = plan(Network::None, &guard());
        let volumes: Vec<&String> = plan
            .args()
            .iter()
            .enumerate()
            .filter(|(i, _)| plan.args()[i.saturating_sub(1)] == "--volume")
            .map(|(_, v)| v)
            .collect();
        assert_eq!(volumes.len(), 5, "{volumes:?}");
        assert!(
            volumes[0].ends_with(":/run/sentinel-agent:ro"),
            "{volumes:?}"
        );
        assert!(
            volumes[1].ends_with(&format!(":{WORK_MOUNT}:rw")),
            "{volumes:?}"
        );
        assert!(volumes[1].starts_with(plan.dir().join("work").to_str().unwrap()));
        let own = [
            ("hostname", "/etc/hostname"),
            ("containerenv", "/run/.containerenv"),
            ("hosts", "/etc/hosts"),
        ];
        for (volume, (name, container)) in volumes[2..].iter().zip(own) {
            let file = plan.dir().join(name);
            assert_eq!(**volume, format!("{}:{container}:ro", file.display()));
        }
    }

    #[test]
    fn a_granted_sandbox_has_rules_a_resolver_of_its_own_and_no_ipv6() {
        assert!(!plan(Network::None, &guard()).guarded());
        let plan = plan(Network::Egress, &guard());
        assert!(plan.guarded());
        let args = joined(plan.args());
        assert!(
            args.contains(
                "--network pasta:--no-map-gw,--ipv4-only,--dns-forward,192.0.2.53 --dns 192.0.2.53"
            ),
            "{args}"
        );
        assert!(args.contains("resolv.conf:/etc/resolv.conf:ro"), "{args}");
    }

    #[test]
    fn the_refusals_cover_the_host_loopback_off_lo_and_the_metadata_addresses() {
        let rules = rules_for(
            &[Ipv4Addr::new(192, 168, 7, 20), Ipv4Addr::new(127, 0, 0, 1)],
            &guard(),
        );
        for net in [
            "0.0.0.0/8",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "100.100.100.200/32",
            "192.0.0.0/24",
            "224.0.0.0/4",
            "240.0.0.0/4",
            "192.168.7.20/32",
        ] {
            assert!(rules.contains(net), "{net} is not refused:\n{rules}");
        }
        // The VM's own tap network is not a container's business: a job may legitimately use it.
        assert!(!rules.contains("10.211.0.0/30"), "{rules}");
        // Loopback is refused off `lo` only, so a job's own local sockets still work.
        assert!(
            rules.contains("oifname != \"lo\" ip daddr @denied_nets drop"),
            "{rules}"
        );
        assert!(rules.contains("198.51.100.9 . 7443"), "{rules}");
        assert!(
            rules.contains("oifname != \"lo\" ip daddr . th dport @denied_endpoints drop"),
            "{rules}"
        );
        assert!(!rules.contains("2001:db8"), "{rules}");
        assert!(
            !rules.contains(" accept\n"),
            "a refusal is overridden:\n{rules}"
        );
        assert!(rules.contains("table ip6 sentinel_runner6"), "{rules}");
        assert!(rules.contains("oifname != \"lo\" drop"), "{rules}");
    }

    #[test]
    fn staging_makes_only_the_leases_scratch_its_hosts_and_the_rules_it_will_load() {
        let dir = tempfile::tempdir().unwrap();
        let lease = RunnerLeaseId::new();
        let created = Plan::new(
            dir.path(),
            WorkerId::new(),
            lease,
            &image(),
            limits(),
            Network::Egress,
            &guard(),
        )
        .unwrap();
        created.stage().unwrap();
        created.stage().unwrap();
        let work = created.dir().join("work");
        assert!(work.is_dir());
        assert_eq!(
            fs::metadata(work).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(created.dir().join("egress.nft").is_file());
        assert_eq!(
            fs::read_to_string(created.dir().join("hosts")).unwrap(),
            HOSTS
        );
        // Nothing else: no configuration, no environment file, no host directory.
        let entries: Vec<String> = fs::read_dir(created.dir())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries.len(), 6, "{entries:?}");
        assert!(created.name().starts_with("sentinel-runner-"));
        assert!(created.name().ends_with(&hex16(lease)));
    }

    #[test]
    fn nothing_writable_survives_the_teardown() {
        let dir = tempfile::tempdir().unwrap();
        let plan_dir = dir.path().join("runners").join("x");
        fs::create_dir_all(plan_dir.join("work")).unwrap();
        fs::write(plan_dir.join("egress.nft"), b"table ip x {}\n").unwrap();
        fs::write(plan_dir.join("work").join("checkout"), b"job output").unwrap();
        workspace::remove_tree(&plan_dir).unwrap();
        assert!(!plan_dir.exists());
    }
}
