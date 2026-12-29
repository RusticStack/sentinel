//! Rootless Podman, the container side of [`crate::sandbox`]. No pipeline key loosens the baseline every container gets.
//! The main process is a keepalive and steps are `podman exec`s beside it, so an image has to provide `/bin/sh`.

use std::{
    borrow::Cow,
    os::unix::process::CommandExt,
    path::Path,
    process::Command,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use sentinel_auth::storage::StorageKey;
use sentinel_core::{AttemptId, WorkerId};
use sentinel_pipeline::run::StepCommand;
use sentinel_protocol::agent::{HOST_NAME, HOSTS};

use crate::{Error, Result, process, step_files::StepFiles};

pub const IMAGE_PULL_TIMEOUT: Duration = Duration::from_secs(15 * 60);
pub const CONTAINER_START_TIMEOUT: Duration = Duration::from_secs(60);
pub const STOP_TIMEOUT: Duration = Duration::from_secs(10);
/// Podman ends the containers of a pod one after the other.
const POD_REMOVE_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_PIDS_LIMIT: u32 = 4096;
pub const KEEPALIVE_SLACK_SECS: u64 = 5 * 60;
pub const KEEPALIVE_MAX_SECS: u64 = 24 * 60 * 60 + KEEPALIVE_SLACK_SECS;
pub const WORKSPACE_MOUNT: &str = "/workspace";
pub const LABEL_WORKER: &str = "io.sentinel.worker";
pub const LABEL_ATTEMPT: &str = "io.sentinel.attempt";
const NAME_PREFIX: &str = "sentinel-";

/// The pod of an attempt with services ([`crate::services`]), and the containers in it beside the job's.
pub(crate) fn pod_name(attempt: AttemptId) -> String {
    format!("{NAME_PREFIX}{attempt}{POD_SUFFIX}")
}
const POD_SUFFIX: &str = "-pod";

pub(crate) fn infra_name(attempt: AttemptId) -> String {
    format!("{NAME_PREFIX}{attempt}-net")
}

pub(crate) fn service_name(attempt: AttemptId, index: usize) -> String {
    format!("{NAME_PREFIX}{attempt}-service{index}")
}

/// The attempt whose pod the container or pod of this name belongs to.
fn pod_attempt(name: &str) -> Option<AttemptId> {
    let (attempt, part) = name.strip_prefix(NAME_PREFIX)?.rsplit_once('-')?;
    (matches!(part, "pod" | "net") || part.starts_with("service"))
        .then(|| attempt.parse().ok())
        .flatten()
}

/// What recovery finds the containers of a worker by.
pub(crate) fn labels(worker: WorkerId, attempt: AttemptId) -> [String; 4] {
    [
        "--label".to_owned(),
        format!("{LABEL_WORKER}={worker}"),
        "--label".to_owned(),
        format!("{LABEL_ATTEMPT}={attempt}"),
    ]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Runtime {
    pub version: String,
    pub oci_runtime: String,
    pub cgroup_version: String,
    pub cgroup_manager: String,
}

// Credentialed pulls go to the tenant's own store: containers/image reuses resident layers without asking the registry, so a shared store would leak one tenant's private layers to another.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Store {
    Shared,
    Private {
        graph: std::path::PathBuf,
        run: std::path::PathBuf,
        /// Absent where the store was found on the disk, for listing and removing.
        names: Option<Arc<StorageKey>>,
    },
}

pub const STORES_DIR: &str = "image-stores";

/// Stands for every registry in a private store's image names. It resolves nowhere, so only the configuration that
/// [`registries`] writes for one pull leads to the real one.
const IMAGE_HOST: &str = "image.invalid";

impl Store {
    pub fn private(root: &Path, names: &StorageKey) -> Result<Store> {
        let graph = root
            .join(STORES_DIR)
            .join(names.name(&[b"image store"]))
            .join("graph");
        let store = Store::Private {
            run: run_root(&graph),
            graph,
            names: Some(Arc::new(names.clone())),
        };
        if let Store::Private { graph, run, .. } = &store {
            for dir in [graph, run] {
                private_dirs(dir)?;
            }
        }
        Ok(store)
    }

    pub fn all(root: &Path) -> Vec<Store> {
        let mut stores = vec![Store::Shared];
        if let Ok(entries) = std::fs::read_dir(root.join(STORES_DIR)) {
            for entry in entries
                .flatten()
                .take(sentinel_protocol::limits::MAX_LIST_ITEMS)
            {
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                if name.len() != 32 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
                    continue;
                }
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    let graph = entry.path().join("graph");
                    stores.push(Store::Private {
                        run: run_root(&graph),
                        graph,
                        names: None,
                    });
                }
            }
        }
        stores
    }

    /// The name `image` has in this store. A private image's address names whose it is, and Podman keeps the name it
    /// pulled in its lists, its database and its arguments; the digest behind it is what decides the content.
    pub fn image<'a>(&self, image: &'a str) -> Cow<'a, str> {
        match self {
            Store::Private {
                names: Some(names), ..
            } => {
                let (repository, digest) = image.split_once('@').unwrap_or((image, ""));
                let name = names.name(&[b"image", repository.as_bytes()]);
                Cow::Owned(format!("{IMAGE_HOST}/{name}@{digest}"))
            }
            _ => Cow::Borrowed(image),
        }
    }

    fn apply(&self, cmd: &mut Command) {
        if let Store::Private { graph, run, .. } = self {
            cmd.arg("--root").arg(graph).arg("--runroot").arg(run);
        }
    }
}

fn run_root(graph: &Path) -> std::path::PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let key = blake3::hash(graph.as_os_str().as_bytes()).to_hex();
    crate::xdg_runtime_dir()
        .unwrap_or_else(|| std::path::PathBuf::from("/tmp"))
        .join(format!("sentinel-sr-{}", &key[..12]))
}

fn private_dirs(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.is_dir()
        || meta.file_type().is_symlink()
        || meta.uid() != crate::euid()
        || meta.mode() & 0o077 != 0
    {
        return Err(Error::Preparation("image store directory".into()));
    }
    Ok(())
}

/// What Podman finds its programs, storage and service manager by. It gets nothing else of the worker's environment:
/// Podman hands proxy settings, a service's notify socket and, before 5.8.4, any variable an image names to the
/// container.
const PODMAN_ENV: [&str; 12] = [
    "PATH",
    "HOME",
    "USER",
    "TMPDIR",
    "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "DBUS_SESSION_BUS_ADDRESS",
    "CONTAINERS_CONF",
    "CONTAINERS_CONF_OVERRIDE",
    "CONTAINERS_STORAGE_CONF",
    "CONTAINERS_REGISTRIES_CONF",
];

/// Before every subcommand. Podman would write each pull and start, with the image's address, to the journal or a file
/// of its own, where it outlives the job; nothing here reads those events.
pub(crate) const GLOBAL: [&str; 2] = ["--log-level=error", "--events-backend=none"];

/// The runtime's own warnings would otherwise land in the job's stderr frames, where they read as the job's output
/// (a host without a systemd user session makes podman warn about its cgroup manager on every invocation). Errors
/// still print, and the worker's own diagnostics are read from the command it ran, never from the job's stream.
fn podman() -> Command {
    let mut cmd = Command::new("podman");
    cmd.args(GLOBAL);
    cmd.env_clear();
    cmd.envs(
        PODMAN_ENV
            .iter()
            .filter_map(|name| Some((name, std::env::var_os(name)?))),
    );
    cmd
}

pub(crate) fn podman_in(store: &Store) -> Command {
    let mut cmd = podman();
    store.apply(&mut cmd);
    cmd
}

/// The longest one removal in the user namespace may run. A tree of millions of files takes well under this; a
/// removal that does not finish is reported as timed out and left to the next reap pass, never retried here.
pub(crate) const NAMESPACE_REMOVE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// `podman unshare`: the command runs as the root of the account's rootless user namespace, where the files that
/// other in-namespace users of a job created (owned by subordinate ids on the host) belong to an id the worker
/// controls. It gains nothing over those files and the worker's own; no ownership is changed.
pub(crate) fn unshare_command() -> Command {
    let mut cmd = podman();
    cmd.arg("unshare");
    cmd
}

/// Removes the tree at `path` from inside the user namespace, for the files the worker account itself cannot
/// delete. One attempt under [`NAMESPACE_REMOVE_TIMEOUT`]; `rm` does not follow symbolic links.
pub(crate) fn remove_in_namespace(path: &Path) -> Result<()> {
    let mut cmd = unshare_command();
    cmd.args(["rm", "-rf", "--"]).arg(path);
    let removed = process::run(
        cmd,
        deadline(NAMESPACE_REMOVE_TIMEOUT),
        "workspace removal in the user namespace",
    )?;
    if removed.success() {
        return Ok(());
    }
    Err(Error::Runtime(format!(
        "podman unshare rm: {}",
        removed.stderr_excerpt()
    )))
}

fn podman_executable() -> Result<std::path::PathBuf> {
    let Some(path) = std::env::var_os("PATH") else {
        return Err(Error::Preparation(
            "podman executable is unavailable".into(),
        ));
    };
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join("podman");
        let Ok(metadata) = std::fs::metadata(&candidate) else {
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o111 == 0 {
                continue;
            }
        }
        return Ok(candidate);
    }
    Err(Error::Preparation(
        "podman executable is unavailable".into(),
    ))
}

fn podman_for_pull() -> Result<Command> {
    // Resolved before PATH is cleared: the credential-helper lookup uses PATH, so a host-wide helper could authorize a tenant's pull.
    let mut cmd = Command::new(podman_executable()?);
    cmd.args(GLOBAL);
    cmd.env_remove("DOCKER_HOST");
    cmd.env_remove("REGISTRY_AUTH_FILE");
    cmd.env_remove("DOCKER_CONFIG");
    // An ambient registries.conf in the worker process's environment could send a pull to a registry
    // the operator never configured: the host's own configuration is the only one.
    cmd.env_remove("CONTAINERS_REGISTRIES_CONF");
    cmd.env_remove("CONTAINERS_REGISTRIES_CONF_DIR");
    cmd.env("PATH", "");
    Ok(cmd)
}

fn podman_pull_command(image: &str, authfile: &Path, store: &Store) -> Result<Command> {
    let mut cmd = podman_for_pull()?;
    store.apply(&mut cmd);
    cmd.args(["pull", "--authfile"])
        .arg(authfile)
        .args(["-q", "--", &store.image(image)]);
    Ok(cmd)
}

fn deadline(timeout: Duration) -> Instant {
    Instant::now() + timeout
}

pub fn probe() -> Result<Runtime> {
    let mut cmd = podman();
    cmd.args([
        "info",
        "--format",
        "{{.Host.Security.Rootless}} {{.Host.CgroupsVersion}} {{.Host.OCIRuntime.Name}} {{.Host.CgroupManager}} {{.Version.Version}}",
    ]);
    let output = process::run(cmd, deadline(Duration::from_secs(30)), "podman info")?;
    if !output.success() {
        return Err(Error::Runtime(format!(
            "podman info: {}",
            output.stderr_excerpt()
        )));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut fields = text.split_whitespace();
    let (rootless, cgroups, oci, manager, version) = (
        fields.next().unwrap_or(""),
        fields.next().unwrap_or(""),
        fields.next().unwrap_or(""),
        fields.next().unwrap_or(""),
        fields.next().unwrap_or(""),
    );
    if rootless != "true" {
        return Err(Error::Runtime(
            "podman is not rootless for this user; run the worker as an unprivileged account with subordinate ids".into(),
        ));
    }
    if cgroups != "v2" {
        return Err(Error::Runtime(format!(
            "cgroup {cgroups} is not supported; cgroup v2 is required for enforced limits"
        )));
    }
    Ok(Runtime {
        version: version.to_owned(),
        oci_runtime: oci.to_owned(),
        cgroup_version: cgroups.to_owned(),
        cgroup_manager: manager.to_owned(),
    })
}

/// Whether a container here can be shown a directory below `dir` through an overlay that the kernel mounts and whose
/// upper layer this account can read: tried once in the user namespace Podman gives containers. A store that mounts
/// with a program of its own would do the same for these mounts, and such a program may mark removals its own way.
pub fn mounts_overlays(dir: &Path) -> bool {
    // These separate the options of a mount, and the layers of one.
    if dir
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .any(|b| b",:\\".contains(b))
    {
        return false;
    }
    let mut info = podman();
    info.args(["info", "--format", "{{json .Store.GraphOptions}}"]);
    let native =
        process::run(info, deadline(Duration::from_secs(30)), "podman info").is_ok_and(|out| {
            out.success() && !String::from_utf8_lossy(&out.stdout).contains("mount_program")
        });
    native && try_overlay(&dir.join(".overlay-probe")).unwrap_or(false)
}

fn try_overlay(probe: &Path) -> Result<bool> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    crate::workspace::remove_tree(probe)?;
    for layer in ["lower", "upper", "work", "shown"] {
        std::fs::create_dir_all(probe.join(layer))?;
    }
    std::fs::write(probe.join("lower/removed"), "")?;
    let mut cmd = unshare_command();
    cmd.args([
        "sh",
        "-c",
        "cd \"$1\" && mount -t overlay overlay -o userxattr,volatile,lowerdir=lower,upperdir=upper,workdir=work shown && rm shown/removed && : > shown/made",
        "overlay-probe",
    ])
    .arg(probe);
    let ran = process::run(cmd, deadline(Duration::from_secs(30)), "overlay probe")?;
    let whiteout = std::fs::symlink_metadata(probe.join("upper/removed"))
        .is_ok_and(|meta| meta.file_type().is_char_device() && meta.rdev() == 0);
    let works = ran.success() && whiteout && probe.join("upper/made").is_file();
    crate::workspace::remove_tree(probe)?;
    Ok(works)
}

pub fn graph_root() -> Result<std::path::PathBuf> {
    let mut cmd = podman();
    cmd.args(["info", "--format", "{{.Store.GraphRoot}}"]);
    let output = process::run(cmd, deadline(Duration::from_secs(30)), "podman info")?;
    let text = String::from_utf8_lossy(&output.stdout);
    let root = text.trim();
    if !output.success() || root.is_empty() {
        return Err(Error::Runtime(format!(
            "podman info: {}",
            output.stderr_excerpt()
        )));
    }
    Ok(std::path::PathBuf::from(root))
}

pub fn image_bytes(image: &str) -> Option<u64> {
    let mut cmd = podman();
    cmd.args(["image", "inspect", "--format", "{{.Size}}", "--", image]);
    let output = process::run(
        cmd,
        deadline(Duration::from_secs(30)),
        "podman image inspect",
    )
    .ok()?;
    if !output.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout).trim().parse().ok()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredImage {
    pub id: String,
    pub bytes: u64,
    pub containers: u32,
    pub digest: String,
}

pub fn list_images(store: &Store) -> Result<Vec<StoredImage>> {
    let mut cmd = podman_in(store);
    cmd.args([
        "images",
        "--noheading",
        "--no-trunc",
        "--format",
        "{{.Id}} {{.VirtualSize}} {{.Containers}} {{.Digest}}",
    ]);
    let output = process::run(cmd, deadline(Duration::from_secs(30)), "podman images")?;
    if !output.success() {
        return Err(Error::Preparation(format!(
            "image list: {}",
            output.stderr_excerpt()
        )));
    }
    Ok(parse_images(&output.stdout))
}

/// The id of the image `reference` names in `store`, as [`list_images`] lists it.
pub fn image_id(store: &Store, reference: &str) -> Option<String> {
    let mut cmd = podman_in(store);
    cmd.args(["image", "inspect", "--format", "{{.Id}}", "--", reference]);
    let output = process::run(
        cmd,
        deadline(Duration::from_secs(30)),
        "podman image inspect",
    )
    .ok()
    .filter(process::Output::success)?;
    Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn parse_images(stdout: &[u8]) -> Vec<StoredImage> {
    String::from_utf8_lossy(stdout)
        .lines()
        .take(sentinel_protocol::limits::MAX_LIST_ITEMS)
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let id = fields.next()?;
            let bytes = fields.next()?.parse().ok()?;
            let containers = fields.next()?.parse().ok()?;
            let digest = fields.next()?;
            (id.bytes().all(|b| b.is_ascii_hexdigit()) && digest.starts_with("sha256:")).then(
                || StoredImage {
                    id: id.to_owned(),
                    bytes,
                    containers,
                    digest: digest.to_owned(),
                },
            )
        })
        .collect()
}

pub fn remove_image(store: &Store, id: &str) -> bool {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let mut cmd = podman_in(store);
    cmd.args(["rmi", "--", id]);
    process::run(cmd, deadline(Duration::from_secs(60)), "podman rmi").is_ok_and(|o| o.success())
}

pub fn pull(
    image: &str,
    authfile: &Path,
    store: &Store,
    timeout: Duration,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<bool> {
    pull_checked(image, authfile, store, timeout, cancel, true)
}

/// A credentialed pull, and any into a private store, asks the registry even for an image it holds: a warm digest must
/// not skip the tenant's authorization. For an anonymous one that would only spend a round trip and the rate limit.
pub fn registry_check_needed(anonymous: bool, store: &Store) -> bool {
    !(anonymous && *store == Store::Shared)
}

pub fn pull_checked(
    image: &str,
    authfile: &Path,
    store: &Store,
    timeout: Duration,
    cancel: &std::sync::atomic::AtomicBool,
    recheck: bool,
) -> Result<bool> {
    if !image.contains("@sha256:") {
        return Err(Error::Preparation("image is not pinned by digest".into()));
    }
    let mut exists = podman_in(store);
    exists.args(["image", "exists", "--", &store.image(image)]);
    let present = process::run(
        exists,
        deadline(Duration::from_secs(30)),
        "podman image exists",
    )?
    .success();
    if present && !recheck {
        return Ok(true);
    }
    let mut cmd = podman_pull_command(image, authfile, store)?;
    let opaque = store.image(image);
    let _address = match opaque.split_once('@') {
        Some((opaque, _)) if opaque.starts_with(IMAGE_HOST) => {
            // By image: those of a job and its services are pulled at the same time with one `authfile`.
            let name = opaque.rsplit('/').next().unwrap_or_default();
            let registries = authfile.with_extension(format!("{name}.registries"));
            // Podman also notes in its data directory which registry and repository each layer came from.
            let data = authfile.with_extension(format!("{name}.data"));
            let repository = image.split_once('@').map_or(image, |(name, _)| name);
            crate::registries::write(&registries, opaque, repository)?;
            cmd.env("CONTAINERS_REGISTRIES_CONF", &registries);
            cmd.env("XDG_DATA_HOME", &data);
            Some(std::mem::DropGuard::new((), move |()| {
                let _ = std::fs::remove_file(registries);
                let _ = std::fs::remove_dir_all(data);
            }))
        }
        _ => None,
    };
    let output = process::run_canceled(cmd, deadline(timeout), "podman pull", None, Some(cancel))?;
    if output.success() {
        Ok(present)
    } else {
        Err(Error::Preparation(format!(
            "image pull: {}",
            output.stderr_excerpt()
        )))
    }
}

/// A job container's network. `None` is loopback only. `Egress` is outbound through rootless pasta with the
/// gateway-to-host mapping off, so the container cannot reach the worker host's loopback services; an
/// operator grants it per worker (`job_network = "egress"`) for trusted code that fetches dependencies.
/// Every other address the worker account can reach stays reachable, other hosts on its networks included. A microVM
/// also refuses the host's own addresses and the controller's link ([`crate::microvm::net`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Network {
    #[default]
    None,
    Egress,
}

impl Network {
    pub(crate) fn argument(self) -> &'static str {
        match self {
            Network::None => "none",
            Network::Egress => "pasta:--no-map-gw",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub cpu_millis: u32,
    pub memory_bytes: u64,
    pub pids: u32,
    pub disk_bytes: u64,
    pub lifetime_secs: u64,
}

impl Limits {
    pub(crate) fn keepalive_secs(&self) -> u64 {
        match self.lifetime_secs {
            0 => KEEPALIVE_MAX_SECS,
            secs => secs,
        }
    }

    /// CPU and memory, as `podman create` and `podman pod create` take them. There is no swap.
    pub(crate) fn cgroup_arguments(&self) -> [String; 6] {
        [
            "--cpus".to_owned(),
            format!("{}.{:03}", self.cpu_millis / 1000, self.cpu_millis % 1000),
            "--memory".to_owned(),
            format!("{}b", self.memory_bytes),
            "--memory-swap".to_owned(),
            format!("{}b", self.memory_bytes),
        ]
    }
}

/// A container's main process: ends on `TERM`, or `$1` seconds after it started. It waits in one `sleep` for all of
/// that time, because a shell that has to fork while the job holds every process slot exits, and takes the container
/// with it. `Container::clear_strays` kills that `sleep` with the rest, so it is started again for what is left.
/// The time bound ends a container whose worker died and did not come back to remove it.
pub(crate) const KEEPALIVE: &str = "trap 'exit 0' TERM INT; \
    read -r now _ </proc/uptime; end=$((${now%%.*}+$1)); \
    while read -r now _ </proc/uptime; left=$((end-${now%%.*})); [ \"$left\" -gt 0 ]; do \
    sleep \"$left\" & wait; done";

/// How much of the memory limit, in thousandths, counts against a step beside what it uses when the kernel picks a
/// process to kill (`oom_score_adj`). One kill does not always free enough for the kernel, and the keepalive is as
/// small as a step's shell: the next one could be the container.
const STEP_OOM_SCORE: i32 = 200;

/// Makes what `exec` starts in a container go before the keepalive when memory runs out. The runtime hands the
/// score of the `podman exec` process down. Best effort: without it a step still runs.
pub(crate) fn kill_before_keepalive(exec: &mut Command) {
    static SCORE: OnceLock<String> = OnceLock::new();
    // On top of the worker's own, which its service manager may have set and the keepalive has inherited.
    let score = SCORE
        .get_or_init(|| {
            let own = std::fs::read_to_string("/proc/self/oom_score_adj")
                .ok()
                .and_then(|text| text.trim().parse::<i32>().ok())
                .unwrap_or(0);
            (own + STEP_OOM_SCORE).min(1000).to_string()
        })
        .as_bytes();
    // SAFETY: only async-signal-safe calls between fork and exec, on a static path and a static buffer.
    unsafe {
        exec.pre_exec(move || {
            let fd = libc::open(
                c"/proc/self/oom_score_adj".as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC,
            );
            if fd >= 0 {
                libc::write(fd, score.as_ptr().cast(), score.len());
                libc::close(fd);
            }
            Ok(())
        });
    }
}

/// Where a job sees its scratch directory; a [`Mount`] at this path replaces the default tmpfs.
pub const TMP_MOUNT: &str = "/tmp";

/// The `/etc/hosts` of every container of the worker at `root`, instead of the copy of the machine's that Podman makes.
pub(crate) fn hosts_mount(root: &Path) -> Result<Mount> {
    static WRITING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let path = root.join("hosts");
    let _writing = WRITING.lock().unwrap_or_else(|p| p.into_inner());
    if !std::fs::read(&path).is_ok_and(|held| held == HOSTS.as_bytes()) {
        // Renamed into place: a running container may have the old file mounted.
        let new = root.join("hosts.new");
        std::fs::write(&new, HOSTS)?;
        // Whatever user an image has must read it.
        std::fs::set_permissions(&new, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
        std::fs::rename(&new, &path)?;
    }
    Ok(Mount {
        host: path,
        container: "/etc/hosts".into(),
        read_only: true,
        overlay: None,
    })
}

#[derive(Clone, Debug)]
pub struct Mount {
    pub host: std::path::PathBuf,
    pub container: String,
    pub read_only: bool,
    /// Shows a sealed tree with `host` as the layer that takes the job's changes.
    pub overlay: Option<sentinel_cache::attach::Overlay>,
}

impl Mount {
    pub(crate) fn volume(&self) -> String {
        let (host, container) = (self.host.display(), &self.container);
        if let Some(overlay) = &self.overlay {
            return format!("{}:{container}:rw", shown(overlay).display());
        }
        let options = match (self.read_only, self.container == TMP_MOUNT) {
            (true, _) => "ro",
            (false, true) => "rw,nosuid,nodev",
            (false, false) => "rw",
        };
        format!("{host}:{container}:{options}")
    }
}

/// Where an overlay is mounted while its container starts.
fn shown(overlay: &sentinel_cache::attach::Overlay) -> std::path::PathBuf {
    overlay.work.with_extension("shown")
}

/// Takes pairs of mount options and a directory up to a `--`, and runs the command after it with those overlays
/// mounted. It calls itself for the rest after each mount, so every one that was made is taken away again.
const WITH_OVERLAYS: &str = r#"if [ "$1" = -- ]; then shift; exec "$@"; fi
mount -t overlay -o "$1" overlay "$2" || exit
shown=$2; shift 2
sh -c "$0" "$0" "$@"; code=$?
umount -l "$shown"; exit $code"#;

/// `podman start`, with the overlays among `mounts` in place. The worker mounts them itself because Podman has no way
/// to ask for `volatile`, without which the kernel syncs every file to the disk before the job's first change to it.
/// Nothing here needs that: after a power loss the attempt is over, and a sealed generation is read again before use.
/// The container keeps its own reference, so the mounts need not outlast the start. One that a killed worker leaves
/// goes with its directory, which can be removed from outside the namespace the mount is in.
fn start_command(name: &str, mounts: &[Mount], store: &Store) -> Command {
    let mut start = podman_in(store);
    start.args(["start", "--", name]);
    let mut overlays = mounts
        .iter()
        .filter_map(|mount| Some((&mount.host, mount.overlay.as_ref()?)))
        .peekable();
    if overlays.peek().is_none() {
        return start;
    }
    let mut cmd = unshare_command();
    cmd.args(["sh", "-c", WITH_OVERLAYS, WITH_OVERLAYS]);
    for (upper, overlay) in overlays {
        cmd.arg(format!(
            "userxattr,volatile,lowerdir={},upperdir={},workdir={}",
            overlay.lower.display(),
            upper.display(),
            overlay.work.display()
        ))
        .arg(shown(overlay));
    }
    cmd.arg("--")
        .arg(start.get_program())
        .args(start.get_args());
    cmd
}

#[derive(Debug)]
pub struct Container {
    name: String,
    attempt: AttemptId,
    cgroup: Option<std::path::PathBuf>,
    init_pid: Option<i32>,
    store: Store,
    /// The OOM kills counted when a timeout stopped the container, whose cgroup goes with it.
    oom_at_stop: OnceLock<u64>,
    /// Where its steps' files are put. Absent in a handle that only removes.
    steps: Option<StepFiles>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Terminated {
    Graceful,
    Forced,
    Gone,
}

pub(crate) fn inspect_named(
    name: &str,
    store: &Store,
) -> Result<(Option<i32>, Option<std::path::PathBuf>)> {
    let mut inspect = podman_in(store);
    inspect.args([
        "inspect",
        "--format",
        "{{.State.Pid}} {{.State.CgroupPath}}",
        "--",
        name,
    ]);
    let output = process::run(inspect, deadline(Duration::from_secs(30)), "podman inspect")?;
    if !output.success() {
        return Err(Error::Runtime(format!(
            "podman inspect: {}",
            output.stderr_excerpt()
        )));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut fields = text.split_whitespace();
    let pid = fields
        .next()
        .and_then(|p| p.parse::<i32>().ok())
        .filter(|p| *p > 0);
    let cgroup = fields
        .next()
        .and_then(|path| path.strip_prefix('/').map(str::to_owned))
        .map(|rel| std::path::Path::new("/sys/fs/cgroup").join(rel))
        .filter(|full| full.join("cgroup.procs").exists());
    Ok((pid, cgroup))
}

/// The container's processes without the keepalive and the `sleep` it waits in. A step cannot pass for that: the
/// runtime starts it in a session of its own, and a process cannot join another's.
fn step_pids(cgroup: &std::path::Path, init: Option<i32>) -> Vec<i32> {
    let mut pids = cgroup_pids(cgroup, init).0;
    if !pids.is_empty()
        && let Some(own) = init.and_then(session)
    {
        pids.retain(|pid| session(*pid) != Some(own));
    }
    pids
}

fn session(pid: i32) -> Option<i32> {
    // SAFETY: `getsid` takes a plain pid and has no memory effects.
    let sid = unsafe { libc::getsid(pid) };
    (sid > 0).then_some(sid)
}

fn cgroup_pids(cgroup: &std::path::Path, init: Option<i32>) -> (Vec<i32>, bool) {
    const MAX_DEPTH: usize = 8;
    const MAX_CGROUPS: usize = 256;
    let mut pids = Vec::new();
    let mut complete = true;
    let mut pending = vec![(cgroup.to_path_buf(), 0usize)];
    let mut seen = 0;
    while let Some((dir, depth)) = pending.pop() {
        seen += 1;
        match std::fs::read_to_string(dir.join("cgroup.procs")) {
            Ok(text) => pids.extend(
                text.lines()
                    .filter_map(|l| l.trim().parse::<i32>().ok())
                    .filter(|pid| Some(*pid) != init),
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => complete = false,
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                complete = false;
                continue;
            }
        };
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            if depth >= MAX_DEPTH || seen + pending.len() >= MAX_CGROUPS {
                complete = false;
                break;
            }
            pending.push((entry.path(), depth + 1));
        }
    }
    (pids, complete)
}

fn exited(pid: i32) -> bool {
    let Ok(stat) = std::fs::read(format!("/proc/{pid}/stat")) else {
        return true;
    };
    // The state follows the last ')', as comm may contain one.
    let Some(close) = stat.iter().rposition(|b| *b == b')') else {
        return false;
    };
    matches!(stat.get(close + 2), Some(b'Z' | b'X'))
}

pub const CLEAR_TIMEOUT: Duration = Duration::from_secs(5);
/// How long killed processes may take to be gone. A machine short of CPU needs many seconds for it, and giving up fails a
/// job that passed.
const HALT_TIMEOUT: Duration = Duration::from_secs(60);

impl Container {
    /// A handle that force-removes this container from another thread, and says whether it is gone: the storage
    /// guard's stop.
    pub fn stopper(&self) -> impl FnMut() -> bool + Send + 'static {
        let (name, store) = (self.name.clone(), self.store.clone());
        move || remove_named(&name, &store).is_ok()
    }
}

/// `TERM` to the steps, then the whole container after `grace`. The keepalive is spared: when it ends the runtime kills
/// everything at once, and no step would have its grace period.
pub fn terminate_named(name: &str, store: &Store, grace: Duration) -> Result<Terminated> {
    let (init, cgroup) = match inspect_named(name, store) {
        Ok(found) => found,
        Err(_) => return Ok(Terminated::Gone),
    };
    let Some(cgroup) = cgroup else {
        remove_named(name, store)?;
        return Ok(Terminated::Forced);
    };
    let frozen = freeze(&cgroup, true, Instant::now() + CLEAR_TIMEOUT);
    let pids = step_pids(&cgroup, init);
    for pid in &pids {
        // SAFETY: a plain signal to a pid read from the container's own
        // cgroup while it is frozen, so it cannot have exited and been
        // reused; unfrozen, a pid that exited meanwhile makes kill fail.
        unsafe {
            libc::kill(*pid, libc::SIGTERM);
        }
    }
    if frozen {
        freeze(&cgroup, false, Instant::now() + CLEAR_TIMEOUT);
    }
    if pids.is_empty() {
        return Ok(Terminated::Gone);
    }
    let deadline_at = Instant::now() + grace;
    while Instant::now() < deadline_at {
        if step_pids(&cgroup, init).is_empty() {
            return Ok(Terminated::Graceful);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    remove_named(name, store)?;
    Ok(Terminated::Forced)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exit {
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Drop for Exit {
    fn drop(&mut self) {
        self.stdout.fill(0);
        self.stderr.fill(0);
        core::hint::black_box((&mut self.stdout, &mut self.stderr));
    }
}

impl Exit {
    pub fn stderr_excerpt(&self) -> String {
        crate::redact::excerpt(&self.stderr)
    }
}

impl Container {
    pub fn name(&self) -> &str {
        &self.name
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start(
        root: &Path,
        worker: WorkerId,
        attempt: AttemptId,
        image: &str,
        limits: Limits,
        workspace: &Path,
        mounts: &[Mount],
        store: &Store,
        network: Network,
    ) -> Result<Container> {
        Self::start_canceled(
            root,
            worker,
            attempt,
            image,
            limits,
            workspace,
            mounts,
            store,
            network,
            None,
            &std::sync::atomic::AtomicBool::new(false),
        )
    }

    /// `root` is the worker's data directory, whose private runtime holds the steps' files.
    /// In `pod`, the container has that pod's network instead of one of its own.
    #[allow(clippy::too_many_arguments)]
    pub fn start_canceled(
        root: &Path,
        worker: WorkerId,
        attempt: AttemptId,
        image: &str,
        limits: Limits,
        workspace: &Path,
        mounts: &[Mount],
        store: &Store,
        network: Network,
        pod: Option<&str>,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Container> {
        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            return Err(Error::Preparation("container create canceled".into()));
        }
        let steps = StepFiles::create(root, attempt)?;
        let name = format!("{NAME_PREFIX}{attempt}");
        let mut cmd = podman_in(store);
        cmd.args(["create", "--name", &name])
            .args(labels(worker, attempt))
            .args(limits.cgroup_arguments())
            .arg("--pids-limit")
            .arg(limits.pids.to_string())
            .args(match pod {
                Some(pod) => ["--pod", pod],
                None => ["--network", network.argument()],
            })
            .args(["--hostname", HOST_NAME, "--no-hosts"])
            .args([
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--ulimit",
                "core=0:0",
                // An image's own entry point would take the keepalive for its arguments.
                "--entrypoint",
                "/bin/sh",
                "--workdir",
                WORKSPACE_MOUNT,
                "--pull",
                "never",
            ])
            .arg("--volume")
            .arg(format!("{}:{WORKSPACE_MOUNT}", workspace.display()));
        // A job's `/tmp` is a directory on the workspace disk when the caller supplies one (the executor always
        // does), so it draws on the job's disk budget like the workspace. Without one it is a tmpfs, which the
        // container's memory limit already bounds, so it is sized to that limit and no smaller.
        if !mounts.iter().any(|mount| mount.container == TMP_MOUNT) {
            cmd.arg("--tmpfs").arg(format!(
                "{TMP_MOUNT}:rw,nosuid,nodev,size={}",
                limits.memory_bytes
            ));
        }
        // Caches declared at absolute paths keep their bytes in the workspace's private directory; an empty
        // read-only tmpfs over it keeps tools that walk the tree (gofmt, linters, globs) from finding them twice.
        // `notmpcopyup`: Podman otherwise copies the directory's contents into a new tmpfs.
        let private = sentinel_cache::attach::PRIVATE_DIR;
        if workspace.join(private).exists() {
            cmd.arg("--tmpfs").arg(format!(
                "{WORKSPACE_MOUNT}/{private}:ro,size=4k,mode=0555,notmpcopyup"
            ));
        }
        if limits.disk_bytes > 0 {
            cmd.arg("--ulimit")
                .arg(format!("fsize={0}:{0}", limits.disk_bytes));
        }
        for mount in mounts.iter().chain([&steps.mount()]) {
            if let Some(overlay) = &mount.overlay {
                std::fs::create_dir_all(shown(overlay))?;
            }
            cmd.arg("--volume").arg(mount.volume());
        }
        cmd.arg("--")
            .arg(&*store.image(image))
            .args(["-c", KEEPALIVE, "sentinel-keepalive"])
            .arg(limits.keepalive_secs().to_string());
        let created = match process::run_canceled(
            cmd,
            deadline(CONTAINER_START_TIMEOUT),
            "podman create",
            None,
            Some(cancel),
        ) {
            Ok(created) => created,
            Err(error) => {
                // The service may have created the container before a canceled or timed-out client exited.
                let _ = remove_named(&name, store);
                return Err(error);
            }
        };
        if !created.success() {
            return Err(Error::Preparation(format!(
                "container create: {}",
                created.stderr_excerpt()
            )));
        }
        let mut container = Container {
            name,
            attempt,
            cgroup: None,
            init_pid: None,
            store: store.clone(),
            oom_at_stop: OnceLock::new(),
            steps: Some(steps),
        };
        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            let _ = container.remove();
            return Err(Error::Preparation("container create canceled".into()));
        }
        let started = match process::run_canceled(
            start_command(&container.name, mounts, store),
            deadline(CONTAINER_START_TIMEOUT),
            "podman start",
            None,
            Some(cancel),
        ) {
            Ok(started) => started,
            Err(error) => {
                let _ = container.remove();
                return Err(error);
            }
        };
        if !started.success() {
            let why = started.stderr_excerpt();
            let _ = container.remove();
            return Err(Error::Preparation(format!("container start: {why}")));
        }
        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            let _ = container.remove();
            return Err(Error::Preparation("container start canceled".into()));
        }
        if let Ok((init, cgroup)) = inspect_named(&container.name, store) {
            container.init_pid = init;
            container.cgroup = cgroup.filter(|c| c.join("memory.events").exists());
        }
        Ok(container)
    }

    pub fn exec(&self, step: &StepCommand, extra: &[(String, String)]) -> Result<Exit> {
        self.exec_streaming(step, extra, None)
    }

    pub fn exec_streaming(
        &self,
        step: &StepCommand,
        extra: &[(String, String)],
        sink: Option<process::Sink>,
    ) -> Result<Exit> {
        let mut cmd = podman_in(&self.store);
        let steps = self
            .steps
            .as_ref()
            .ok_or_else(|| Error::Runtime("no place for the step's files".into()))?;
        let (launcher, _staged) = steps.stage(step, extra)?;
        // Constants only: Podman writes what an exec is given to disk, and the host's process list shows it.
        cmd.args(["exec", "--workdir", WORKSPACE_MOUNT, "--"])
            .arg(&self.name)
            .args(["/bin/sh", &launcher]);
        kill_before_keepalive(&mut cmd);
        let timeout = Duration::from_secs(step.timeout_secs.max(1));
        match process::run_with(cmd, deadline(timeout), "step", sink) {
            Ok(mut output) => Ok(Exit {
                // Podman reports a signal as 128 + n, so a step that exits with such a code itself reads as signaled.
                signal: output.code.filter(|c| *c > 128).map(|c| c - 128),
                code: output.code.filter(|c| *c <= 128),
                timed_out: false,
                stdout: std::mem::take(&mut output.stdout),
                stderr: std::mem::take(&mut output.stderr),
            }),
            Err(Error::Timeout(_)) => {
                // Ending the `podman exec` client does not end the step, so the container is stopped. Nothing runs in
                // it after that, a finalizer included.
                if let Ok(kills) = self.oom_kills() {
                    let _ = self.oom_at_stop.set(kills);
                }
                let _ = self.stop(Duration::ZERO);
                Ok(Exit {
                    code: None,
                    signal: None,
                    timed_out: true,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                })
            }
            Err(e) => Err(e),
        }
    }

    /// How many processes the kernel killed for memory so far. A container that ended with one of them has no count
    /// left: it answers more than any earlier count.
    /// Read on the host where its cgroup is visible: the memory that caused a kill can still be charged, and a process
    /// started inside to read the count could be the next victim.
    pub fn oom_kills(&self) -> Result<u64> {
        if let Some(kills) = self.oom_at_stop.get() {
            return Ok(*kills);
        }
        let text = match &self.cgroup {
            Some(dir) => match std::fs::read_to_string(dir.join("memory.events")) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && self.ended_by_oom() => {
                    return Ok(u64::MAX);
                }
                read => read?,
            },
            None => {
                let mut cmd = podman_in(&self.store);
                cmd.args([
                    "exec",
                    "--",
                    &self.name,
                    "cat",
                    "/sys/fs/cgroup/memory.events",
                ]);
                let output = process::run(cmd, deadline(Duration::from_secs(30)), "memory.events")?;
                if !output.success() {
                    return Err(Error::Runtime(format!(
                        "memory.events: {}",
                        output.stderr_excerpt()
                    )));
                }
                String::from_utf8_lossy(&output.stdout).into_owned()
            }
        };
        Ok(text
            .lines()
            .find_map(|line| line.strip_prefix("oom_kill "))
            .and_then(|n| n.trim().parse().ok())
            .unwrap_or(0))
    }

    fn ended_by_oom(&self) -> bool {
        let mut inspect = podman_in(&self.store);
        inspect.args([
            "inspect",
            "--format",
            "{{.State.OOMKilled}}",
            "--",
            &self.name,
        ]);
        process::run(inspect, deadline(Duration::from_secs(30)), "podman inspect")
            .is_ok_and(|output| output.success() && output.stdout.trim_ascii() == b"true")
    }

    pub fn stop(&self, grace: Duration) -> Result<()> {
        let mut cmd = podman_in(&self.store);
        cmd.args(["stop", "-t"])
            .arg(grace.as_secs().to_string())
            .args(["--", &self.name]);
        let output = process::run(cmd, deadline(grace + STOP_TIMEOUT), "podman stop")?;
        if output.success() {
            Ok(())
        } else {
            Err(Error::Runtime(format!(
                "container stop: {}",
                output.stderr_excerpt()
            )))
        }
    }

    fn remove(&self) -> Result<()> {
        let mut cmd = podman_in(&self.store);
        // Killed at once: Podman's own wait for a process that does not end on `TERM` is as long as this call's
        // deadline, and one that has only just started has no handler for it yet. Who wants grace stops it first.
        cmd.args(["rm", "-f", "--time=0", "--", &self.name]);
        let output = process::run(cmd, deadline(STOP_TIMEOUT), "podman rm")?;
        if output.success() {
            Ok(())
        } else {
            Err(Error::Runtime(format!(
                "container remove: {}",
                output.stderr_excerpt()
            )))
        }
    }

    /// Stops and removes the container. A container someone else already removed (a cancel, a lease loss or the
    /// storage guard's stop removes it by name before the attempt's own teardown) is a clean outcome, not a leak:
    /// a failure is reported only while the runtime still knows the container.
    pub fn destroy(self) -> Result<()> {
        self.remove_known()
    }

    fn remove_known(&self) -> Result<()> {
        let removed = self.remove();
        if removed.is_err() && self.is_gone() {
            return Ok(());
        }
        removed
    }

    /// Kills every process of the container and returns once none is left. The kernel does it for the whole cgroup
    /// at once; without a cgroup to write to, removing the container is what ends them.
    pub fn halt(&self) -> Result<()> {
        if let Some(cgroup) = &self.cgroup
            && end_all(cgroup, HALT_TIMEOUT)
        {
            return Ok(());
        }
        self.remove_known()
    }

    /// Whether the runtime reports that no such container exists (`podman container exists` exits 1). Any other
    /// answer, including an error asking, counts as not gone, so a real failure is never hidden.
    fn is_gone(&self) -> bool {
        let mut cmd = podman_in(&self.store);
        cmd.args(["container", "exists", "--", &self.name]);
        process::run(cmd, deadline(STOP_TIMEOUT), "podman container exists")
            .is_ok_and(|output| output.code == Some(1))
    }

    pub fn attempt(&self) -> AttemptId {
        self.attempt
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    // All steps share one PID namespace, so a leftover process could read a later step's secrets through /proc.
    pub fn clear_strays(&self) -> Result<usize> {
        let cgroup = self.cgroup.as_ref().ok_or_else(|| {
            Error::Runtime("the container's cgroup is not visible; secrets are refused".into())
        })?;
        let deadline_at = Instant::now() + CLEAR_TIMEOUT;
        let frozen = freeze(cgroup, true, deadline_at);
        let mut killed = 0usize;
        let outcome = loop {
            let (pids, complete) = cgroup_pids(cgroup, self.init_pid);
            if !complete {
                break Err(Error::Runtime(
                    "the container's process tree could not be listed whole".into(),
                ));
            }
            let live: Vec<i32> = pids.into_iter().filter(|pid| !exited(*pid)).collect();
            if live.is_empty() {
                break Ok(killed);
            }
            for pid in &live {
                // SAFETY: a plain signal to a pid read from the container's
                // own cgroup while it is frozen, so the process cannot have
                // exited and its pid been reused; unfrozen (the freeze could
                // not be used) a pid that exited meanwhile makes kill fail.
                if unsafe { libc::kill(*pid, libc::SIGKILL) } == 0 {
                    killed += 1;
                }
            }
            if Instant::now() >= deadline_at {
                break Err(Error::Runtime(
                    "processes left by earlier steps would not end".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(2));
        };
        if frozen {
            freeze(cgroup, false, Instant::now() + CLEAR_TIMEOUT);
        }
        outcome
    }
}

fn freeze(cgroup: &Path, on: bool, until: Instant) -> bool {
    if std::fs::write(cgroup.join("cgroup.freeze"), if on { "1" } else { "0" }).is_err() {
        return false;
    }
    settled(cgroup, if on { "frozen 1" } else { "frozen 0" }, until)
}

/// Kills everything in a container's cgroup and answers whether nothing is left within `limit`.
fn end_all(cgroup: &Path, limit: Duration) -> bool {
    let killed = std::fs::write(cgroup.join("cgroup.kill"), "1").is_ok();
    // Podman removes the cgroup of a container that ended, and the kernel lets it only once no process is in it.
    (killed && settled(cgroup, "populated 0", Instant::now() + limit))
        || matches!(cgroup.try_exists(), Ok(false))
}

/// Waits until the cgroup's events hold the line `want`.
fn settled(cgroup: &Path, want: &str, until: Instant) -> bool {
    let mut pause = Duration::from_micros(200);
    loop {
        match std::fs::read_to_string(cgroup.join("cgroup.events")) {
            Ok(events) if events.lines().any(|l| l.trim() == want) => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(10));
    }
}

/// The attempts whose containers this worker has in the shared store.
pub fn owned(worker: WorkerId) -> Result<Vec<(AttemptId, String)>> {
    Ok(names_in(worker, &Store::Shared)?
        .into_iter()
        .filter_map(|name| Some((attempt_of(&name)?, name)))
        .collect())
}

/// The attempt a container of a job is named for, a service's too; a runner's container is named for its lease and has
/// none.
pub fn attempt_of(name: &str) -> Option<AttemptId> {
    match name.strip_prefix(NAME_PREFIX)?.parse() {
        Ok(attempt) => Some(attempt),
        Err(_) => pod_attempt(name),
    }
}

/// Every container this worker created in `store`, running or not, by name. The name says whose it is, and
/// `{{.Names}}` is the one field of a `ps` template every supported Podman accepts: the label accessor is
/// missing in 4.9 and `.Labels` stopped being a map in 6.
pub fn names_in(worker: WorkerId, store: &Store) -> Result<Vec<String>> {
    let mut cmd = podman_in(store);
    cmd.args(["ps", "-a", "--filter"])
        .arg(format!("label={LABEL_WORKER}={worker}"))
        .args(["--format", "{{.Names}}"]);
    let output = process::run(cmd, deadline(Duration::from_secs(30)), "podman ps")?;
    if !output.success() {
        return Err(Error::Runtime(format!(
            "podman ps: {}",
            output.stderr_excerpt()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect())
}

/// The pods this worker created in `store`, by name: one that was cut off while it was made may hold no container that
/// [`names_in`] knows.
pub fn pods_in(worker: WorkerId, store: &Store) -> Result<Vec<String>> {
    let mut cmd = podman_in(store);
    cmd.args(["pod", "ps", "--filter"])
        .arg(format!("label={LABEL_WORKER}={worker}"))
        .args(["--format", "{{.Name}}"]);
    let output = process::run(cmd, deadline(Duration::from_secs(30)), "podman pod ps")?;
    if !output.success() {
        return Err(Error::Runtime(format!(
            "podman pod ps: {}",
            output.stderr_excerpt()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .map(str::to_owned)
        .collect())
}

/// Removes a pod with every container in it. One that is gone when asked is the outcome wanted.
pub fn remove_pod(name: &str, store: &Store) -> Result<()> {
    let mut cmd = podman_in(store);
    cmd.args(["pod", "rm", "-f", "--time=0", "--ignore", "--", name]);
    let output = process::run(cmd, deadline(POD_REMOVE_TIMEOUT), "podman pod rm")?;
    if output.success() {
        Ok(())
    } else {
        Err(Error::Runtime(format!(
            "pod remove: {}",
            output.stderr_excerpt()
        )))
    }
}

/// Removes a container by name. One that is gone when asked is the outcome wanted, whoever removed it. A service's goes
/// with its whole pod: Podman does not let the one that holds the network go before the others.
pub fn remove_named(name: &str, store: &Store) -> Result<()> {
    if let Some(attempt) = pod_attempt(name) {
        return remove_pod(&pod_name(attempt), store);
    }
    let container = Container {
        name: name.to_owned(),
        attempt: AttemptId::new(),
        cgroup: None,
        init_pid: None,
        store: store.clone(),
        oom_at_stop: OnceLock::new(),
        steps: None,
    };
    match container.remove() {
        Err(_) if container.is_gone() => Ok(()),
        removed => removed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn killed_processes_get_time_to_end_and_a_cgroup_that_is_gone_holds_none() {
        let dir = tempfile::tempdir().unwrap();
        let cgroup = dir.path().join("container");
        std::fs::create_dir(&cgroup).unwrap();
        let events = cgroup.join("cgroup.events");
        std::fs::write(&events, "populated 1\nfrozen 0\n").unwrap();
        assert!(!end_all(&cgroup, Duration::from_millis(50)));
        assert_eq!(std::fs::read(cgroup.join("cgroup.kill")).unwrap(), b"1");

        std::thread::scope(|threads| {
            threads.spawn(|| {
                std::thread::sleep(Duration::from_millis(100));
                std::fs::remove_dir_all(&cgroup).unwrap();
            });
            assert!(end_all(&cgroup, Duration::from_secs(30)));
        });
        assert!(end_all(&cgroup, Duration::ZERO));
    }

    #[test]
    fn only_an_anonymous_shared_pull_skips_the_registry_for_a_resident_image() {
        let private = Store::Private {
            graph: std::path::PathBuf::from("/g"),
            run: std::path::PathBuf::from("/r"),
            names: None,
        };
        assert!(!registry_check_needed(true, &Store::Shared));
        assert!(registry_check_needed(false, &Store::Shared));
        assert!(registry_check_needed(true, &private));
        assert!(registry_check_needed(false, &private));
    }

    #[test]
    fn every_container_of_a_pod_names_its_attempt() {
        let attempt = AttemptId::new();
        for name in [
            format!("sentinel-{attempt}"),
            pod_name(attempt),
            infra_name(attempt),
            service_name(attempt, 0),
            service_name(attempt, 12),
        ] {
            assert_eq!(attempt_of(&name), Some(attempt), "{name}");
        }
        assert_eq!(pod_attempt(&format!("sentinel-{attempt}")), None);
        assert_eq!(attempt_of("sentinel-runner-0011"), None);
    }

    #[test]
    fn the_image_listing_parses_and_skips_what_it_cannot_trust() {
        let out = b"b116e155 4660174 0 sha256:73aa\n\
            ffff 10 2 sha256:beef\n\
            not-hex 5 0 sha256:dead\n\
            abcd twelve 0 sha256:dead\n\
            abcd 7 0 md5:dead\n\
            \n";
        let images = parse_images(out);
        assert_eq!(
            images,
            vec![
                StoredImage {
                    id: "b116e155".into(),
                    bytes: 4_660_174,
                    containers: 0,
                    digest: "sha256:73aa".into(),
                },
                StoredImage {
                    id: "ffff".into(),
                    bytes: 10,
                    containers: 2,
                    digest: "sha256:beef".into(),
                },
            ]
        );
        assert!(!remove_image(&Store::Shared, "not-hex; rm -rf /"));
        assert!(!remove_image(&Store::Shared, ""));
    }

    #[test]
    fn a_runtime_warning_cannot_reach_the_jobs_log() {
        let cmd = podman();
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args, GLOBAL,
            "they precede every subcommand, so none warns into the step's stream or leaves events"
        );
    }

    #[test]
    fn registry_pull_uses_only_the_explicit_authfile_and_disables_helpers() {
        let Ok(cmd) = podman_pull_command(
            "ghcr.io/example/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            Path::new("/worker/tenant/auth.json"),
            &Store::Shared,
        ) else {
            return;
        };
        let env: std::collections::HashMap<_, _> = cmd
            .get_envs()
            .map(|(name, value)| (name.to_string_lossy().into_owned(), value))
            .collect();
        assert_eq!(
            env.get("PATH").copied().flatten(),
            Some(std::ffi::OsStr::new(""))
        );
        assert_eq!(env.get("REGISTRY_AUTH_FILE"), Some(&None));
        assert_eq!(env.get("DOCKER_CONFIG"), Some(&None));
        assert_eq!(env.get("CONTAINERS_REGISTRIES_CONF"), Some(&None));
        assert_eq!(env.get("DOCKER_HOST"), Some(&None));
        let args: Vec<_> = cmd.get_args().map(|arg| arg.to_string_lossy()).collect();
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--authfile", "/worker/tenant/auth.json"])
        );
        assert!(args.iter().any(|arg| arg == "pull"));
        assert!(!args.iter().any(|arg| arg.starts_with("--policy")));
        assert!(!args.iter().any(|arg| arg == "--root" || arg == "--runroot"));
    }

    #[test]
    fn a_private_store_is_per_tenant_and_named_on_every_command() {
        let temp = tempfile::tempdir().unwrap();
        let a = Store::private(temp.path(), &StorageKey::from_bytes([0xaa; 32])).unwrap();
        let b = Store::private(temp.path(), &StorageKey::from_bytes([0xbb; 32])).unwrap();
        assert_ne!(a, b);
        let Store::Private { graph, run, .. } = &a else {
            panic!("private");
        };
        assert!(graph.starts_with(temp.path().join(STORES_DIR)));
        assert!(graph.is_dir() && run.is_dir());
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(graph).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        let args = |cmd: &Command| -> Vec<String> {
            cmd.get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect()
        };
        let exec = args(&podman_in(&a));
        assert_eq!(
            exec,
            vec![
                GLOBAL[0].to_owned(),
                GLOBAL[1].to_owned(),
                "--root".to_owned(),
                graph.display().to_string(),
                "--runroot".to_owned(),
                run.display().to_string()
            ]
        );
        if let Ok(pull) = podman_pull_command("x@sha256:abc", Path::new("a.json"), &a) {
            let pull = args(&pull);
            assert_eq!(
                &pull[..exec.len()],
                exec.as_slice(),
                "global flags precede `pull`"
            );
            assert!(
                pull.last().unwrap().starts_with(IMAGE_HOST),
                "the address of a private image is in no argument: {pull:?}"
            );
        }
        let all = Store::all(temp.path());
        assert_eq!(all.len(), 3);
        let found = |store: &Store| {
            all.iter().any(|one| {
                matches!((one, store), (Store::Private { graph: one, .. }, Store::Private { graph, .. })
                    if one == graph)
            })
        };
        assert!(all.contains(&Store::Shared) && found(&a) && found(&b));
    }

    #[test]
    fn pull_command_resolves_podman_before_clearing_path() {
        if let Ok(cmd) =
            podman_pull_command("example@sha256:abc", Path::new("auth.json"), &Store::Shared)
        {
            assert!(std::path::Path::new(cmd.get_program()).is_absolute());
        }
    }
}
