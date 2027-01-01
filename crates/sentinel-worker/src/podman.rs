//! Rootless Podman, the container side of [`crate::sandbox`]. No pipeline key loosens the baseline every container gets.
//! Its first process is the agent, which starts the steps ([`crate::step_agent`]).

use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap, HashSet},
    fs::File,
    io::{self, Read as _, Write as _},
    mem::DropGuard,
    os::{
        fd::{AsRawFd as _, FromRawFd as _, OwnedFd},
        unix::process::CommandExt as _,
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use sentinel_auth::storage::StorageKey;
use sentinel_core::{AttemptId, WorkerId};
use sentinel_pipeline::run::StepCommand;
use sentinel_protocol::agent::{HOST_NAME, HOSTS, Tools, container_args};

use crate::{
    Error, Result,
    memory::{self, Relief},
    microvm::net,
    process, pull_error,
    silence::Silence,
    step_agent::{self, End, Step, StepAgent},
    step_files::StepFiles,
    unwritten::{self, Writing},
};

pub const IMAGE_PULL_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// A pull ends when its registry has sent nothing for this long.
pub const PULL_SILENCE: Duration = Duration::from_secs(60);
pub const CONTAINER_START_TIMEOUT: Duration = Duration::from_secs(60);
pub const STOP_TIMEOUT: Duration = Duration::from_secs(10);
/// For a removal nobody waits for, and for one that decides whether the job's processes are gone: on a busy machine Podman
/// can queue behind its own lock for longer than [`STOP_TIMEOUT`], and one cut off each time would never finish.
pub const PATIENT_REMOVE_TIMEOUT: Duration = Duration::from_secs(60);
/// For a question a job or a recovery depends on. Podman answers behind the lock of its store, which a pull or a copy for
/// another job can hold for more than a minute.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_PIDS_LIMIT: u32 = 4096;
pub const WORKSPACE_MOUNT: &str = "/workspace";
pub const LABEL_WORKER: &str = "io.sentinel.worker";
pub const LABEL_ATTEMPT: &str = "io.sentinel.attempt";
const NAME_PREFIX: &str = "sentinel-";

/// Who may keep the lock of a store. The first container of a user mapping gets a copy of its image, and while Podman makes
/// it, minutes for a large image, no other Podman gets anywhere; nor does one while an image is deleted.
struct Turns {
    /// Jobs that are being prepared.
    preparing: usize,
    copying: bool,
    /// The store an image is being removed from.
    clearing: Option<PathBuf>,
    /// The store of every container that is being started.
    starting: Vec<PathBuf>,
}
static TURNS: Mutex<Turns> = Mutex::new(Turns {
    preparing: 0,
    copying: false,
    clearing: None,
    starting: Vec::new(),
});
static TURN_ENDED: Condvar = Condvar::new();

fn turns() -> MutexGuard<'static, Turns> {
    TURNS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A guard that changes the turns when it is dropped.
fn until_dropped(end: impl FnOnce(&mut Turns)) -> impl Drop {
    DropGuard::new((), move |()| {
        end(&mut turns());
        TURN_ENDED.notify_all();
    })
}

/// Keeps new containers waiting until the guard is dropped, and first lets the starts under way end.
pub(crate) fn copying() -> impl Drop {
    let mut turns = turns();
    turns.copying = true;
    let shared = Store::Shared.place();
    drop(
        TURN_ENDED
            .wait_while(turns, |turns| turns.holds(shared))
            .unwrap_or_else(PoisonError::into_inner),
    );
    until_dropped(|turns| turns.copying = false)
}

/// Says that a job is being prepared, until the guard is dropped.
pub(crate) fn preparing() -> impl Drop {
    turns().preparing += 1;
    until_dropped(|turns| turns.preparing -= 1)
}

/// The turn to remove one image, for which new containers of the store wait. It is the last to get one: it waits up to
/// `patience` for a moment in which no job is being prepared, and then as long for one in which no container of the store
/// starts. `None` when there was none.
pub(crate) fn clearing(store: &Store, patience: Duration) -> Option<impl Drop + use<>> {
    let (turns, _) = TURN_ENDED
        .wait_timeout_while(turns(), patience, |turns| turns.preparing > 0)
        .unwrap_or_else(PoisonError::into_inner);
    let place = store.place();
    let (mut turns, late) = TURN_ENDED
        .wait_timeout_while(turns, patience, |turns| {
            turns.clearing.is_some() || turns.holds(place) || turns.copies(place)
        })
        .unwrap_or_else(PoisonError::into_inner);
    if late.timed_out() {
        return None;
    }
    turns.clearing = Some(place.to_owned());
    Some(until_dropped(|turns| turns.clearing = None))
}

impl Turns {
    /// Whether a container is being started there or an image removed.
    fn holds(&self, place: &Path) -> bool {
        self.starting.iter().any(|at| at == place) || self.clears(place)
    }

    fn clears(&self, place: &Path) -> bool {
        self.clearing.as_deref() == Some(place)
    }

    /// Only the shared store has images copied.
    fn copies(&self, place: &Path) -> bool {
        self.copying && place == Store::Shared.place()
    }
}

/// Waits, on no limit of the caller's, while an image is copied or removed, and says so once with `waits` if it is
/// copied. Both have limits of their own. They wait for the guard to be dropped, so it is held for one start and nothing
/// longer.
pub(crate) fn turn(
    store: &Store,
    cancel: &AtomicBool,
    waits: &dyn Fn(),
) -> Result<impl Drop + use<>> {
    let place = store.place().to_owned();
    let mut turns = turns();
    if turns.copies(&place) {
        waits();
    }
    while turns.copies(&place) || turns.clears(&place) {
        if cancel.load(Ordering::Acquire) {
            return Err(Error::Preparation("canceled".into()));
        }
        turns = TURN_ENDED
            .wait_timeout(turns, Duration::from_millis(200))
            .unwrap_or_else(PoisonError::into_inner)
            .0;
    }
    turns.starting.push(place.clone());
    drop(turns);
    Ok(until_dropped(move |turns| {
        if let Some(at) = turns.starting.iter().position(|at| *at == place) {
            turns.starting.swap_remove(at);
        }
    }))
}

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

/// GNU tar, run as root, gives every file the owner the archive names. Without the capability for that it unpacks
/// everything and then fails, which most archives of other people's releases bring about. BusyBox does not read this.
fn tar_options() -> (String, String) {
    ("TAR_OPTIONS".into(), "--no-same-owner".into())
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
    pub(crate) fn private_path(root: &Path, names: &StorageKey) -> std::path::PathBuf {
        root.join(STORES_DIR).join(names.name(&[b"image store"]))
    }

    pub fn private(root: &Path, names: &StorageKey) -> Result<Store> {
        let graph = Store::private_path(root, names).join("graph");
        let store = Store::Private {
            run: private_run_root(&graph),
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
                    stores.push(Store::found(&entry.path()));
                }
            }
        }
        stores
    }

    /// The store in this directory, for listing and removing.
    pub(crate) fn found(dir: &Path) -> Store {
        let graph = dir.join("graph");
        Store::Private {
            run: private_run_root(&graph),
            graph,
            names: None,
        }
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

    /// The same for every value that names the store, with its image names or without.
    fn place(&self) -> &Path {
        match self {
            Store::Shared => Path::new(""),
            Store::Private { graph, .. } => graph,
        }
    }

    fn apply(&self, cmd: &mut Command) {
        if let Store::Private { graph, run, .. } = self {
            cmd.arg("--root").arg(graph).arg("--runroot").arg(run);
        }
    }
}

/// Removes a tenant's store with everything in it. Nothing may run from it.
pub(crate) fn remove_store(store: &Store) -> Result<()> {
    let Store::Private { graph, run, .. } = store else {
        return Err(Error::Preparation("the shared image store stays".into()));
    };
    let dir = graph.parent().unwrap_or(graph);
    // First, because nothing leads to it once the store is gone. Both belong to the ids of the user namespace.
    let removed = remove_in_namespace(run);
    remove_in_namespace(dir).and(removed)
}

/// Moves a tenant's store to a directory that does not exist yet, from which it is only removed. Whoever pulls into its
/// old place begins with an empty store, also when the removal takes long or has to be tried again.
pub(crate) fn move_store(store: &Store, to: &Path) -> std::io::Result<Store> {
    let moved = Store::found(to);
    if let (Store::Private { graph, run, .. }, Store::Private { run: new_run, .. }) =
        (store, &moved)
    {
        // First, because a new store must not find what this one had mounted.
        let had_run = match std::fs::rename(run, new_run) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        std::fs::rename(graph.parent().unwrap_or(graph), to).inspect_err(|_| {
            if had_run {
                let _ = std::fs::rename(new_run, run);
            }
        })?;
    }
    Ok(moved)
}

/// Removes what [`move_store`] moved to this directory, or any other tree.
pub(crate) fn remove_moved(dir: &Path) -> Result<()> {
    if let Store::Private { run, .. } = Store::found(dir) {
        crate::workspace::remove_tree(&run)?;
    }
    crate::workspace::remove_tree(dir)
}

fn private_run_root(graph: &Path) -> std::path::PathBuf {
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

/// The unit tests get `false`, a runtime that holds nothing and starts nothing: they sweep and remove, and would do it to
/// the images and containers of whoever runs them. Those that ask for Podman by `SENTINEL_PODMAN_TESTS` get it.
fn program() -> &'static str {
    if cfg!(test) && std::env::var_os("SENTINEL_PODMAN_TESTS").is_none() {
        "false"
    } else {
        "podman"
    }
}

/// Before every subcommand. Podman would write each pull and start, with the image's address, to the journal or a file
/// of its own, where it outlives the job; nothing here reads those events.
///
/// What it knows of containers it keeps in the runtime directory, in memory, and images on the disk as ever. On the disk
/// every change would wait for a sync, some 80 for a plain job, and behind whatever else writes there.
///
/// Every call beside jobs needs the option, `unshare` too: a Podman that knows of no mounted container takes the mount
/// below the store away when it ends, and with it the files of a container that is just starting.
pub(crate) const GLOBAL: [&str; 3] = [
    "--log-level=error",
    "--events-backend=none",
    "--transient-store",
];
/// After [`GLOBAL`]: Podman as the account's owner calls it. Only while no job runs.
const PERSISTENT: &str = "--transient-store=false";

/// The runtime's own warnings would otherwise land in the job's stderr frames, where they read as the job's output
/// (a host without a systemd user session makes podman warn about its cgroup manager on every invocation). Errors
/// still print, and the worker's own diagnostics are read from the command it ran, never from the job's stream.
pub fn command() -> Command {
    let mut cmd = Command::new(program());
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
    let mut cmd = command();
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
    let mut cmd = command();
    cmd.arg("unshare");
    cmd
}

/// Removes the tree at `path` from inside the user namespace, for the files the worker account itself cannot
/// delete. One attempt under [`NAMESPACE_REMOVE_TIMEOUT`]; `rm` does not follow symbolic links.
pub(crate) fn remove_in_namespace(path: &Path) -> Result<()> {
    remove_all_in_namespace(&[path])
}

fn remove_all_in_namespace(paths: &[impl AsRef<std::ffi::OsStr>]) -> Result<()> {
    let mut cmd = unshare_command();
    cmd.args(["rm", "-rf", "--"]).args(paths);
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
        let candidate = dir.join(program());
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

/// How a pull reaches a registry through a proxy or an authority of the owner's. Together with [`PODMAN_ENV`] this is all
/// it gets: Podman 4.9 crashes in a quiet pull when it is given a service's notify socket.
const PULL_ENV: [&str; 8] = [
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

fn podman_for_pull() -> Result<Command> {
    // Resolved before PATH is cleared: the credential-helper lookup uses PATH, so a host-wide helper could authorize a tenant's pull.
    let mut cmd = Command::new(podman_executable()?);
    cmd.args(GLOBAL);
    cmd.env_clear();
    cmd.envs(
        PODMAN_ENV
            .iter()
            // An ambient registries.conf in the worker process's environment could send a pull to a registry
            // the operator never configured: the host's own configuration is the only one.
            .filter(|name| **name != "CONTAINERS_REGISTRIES_CONF")
            .chain(&PULL_ENV)
            .filter_map(|name| Some((name, std::env::var_os(name)?))),
    );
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
    let agent = step_agent::program();
    if !std::fs::metadata(agent).is_ok_and(|m| {
        m.is_file() && std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o111 != 0
    }) {
        return Err(Error::Runtime(format!(
            "{} is not an executable file; it belongs beside the worker's own",
            agent.display()
        )));
    }
    // The first call after a boot brings the containers in its database up to date, and no later one does so in another
    // database: the account's own, if it has any, come first.
    if crate::xdg_runtime_dir().is_some_and(|dir| !dir.join("libpod/tmp/alive").exists()) {
        let mut first = command();
        first.args([PERSISTENT, "ps", "-q"]);
        let _ = process::run(first, deadline(ANSWER_TIMEOUT), "podman ps");
    }
    let mut cmd = command();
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
    // Every container is then beside the worker's own processes and those of other jobs, one of a pod too: nothing holds a
    // job to its limits with its services, and nothing ends it when Podman does not.
    if manager != "systemd" {
        return Err(Error::Runtime(
            "this account has no systemd user session, which Podman needs to hold jobs to their limits; let it have one with \
             `loginctl enable-linger` and a D-Bus user session. The worker tries again by itself"
                .into(),
        ));
    }
    Ok(Runtime {
        version: version.to_owned(),
        oci_runtime: oci.to_owned(),
        cgroup_version: cgroups.to_owned(),
        cgroup_manager: manager.to_owned(),
    })
}

/// Whether a container here can be shown a directory below `dir` through an overlay that the kernel mounts and whose
/// upper layer this account can read, or why not: tried in the user namespace Podman gives containers. A store that mounts
/// with a program of its own would do the same for these mounts, and such a program may mark removals its own way.
pub fn mounts_overlays(dir: &Path) -> std::result::Result<(), String> {
    // These separate the options of a mount, and the layers of one.
    if dir
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .any(|b| b",:\\".contains(b))
    {
        return Err("its path has a comma, a colon or a backslash".into());
    }
    let mut info = command();
    info.args(["info", "--format", "{{json .Store.GraphOptions}}"]);
    let native =
        process::run(info, deadline(Duration::from_secs(30)), "podman info").is_ok_and(|out| {
            out.success() && !String::from_utf8_lossy(&out.stdout).contains("mount_program")
        });
    if !native {
        return Err("Podman mounts its own with a program, not with the kernel".into());
    }
    let probe = dir.join(".overlay-probe");
    let tried = try_overlay(&probe);
    let _ = crate::workspace::remove_tree(&probe);
    tried.map_err(|error| error.to_string())?
}

fn try_overlay(probe: &Path) -> Result<std::result::Result<(), String>> {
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
    Ok(if !ran.success() {
        Err(ran.stderr_excerpt())
    } else if whiteout && probe.join("upper/made").is_file() {
        Ok(())
    } else {
        Err("what a container removes there is not marked as the kernel marks it".into())
    })
}

pub fn graph_root() -> Result<std::path::PathBuf> {
    static ROOT: OnceLock<std::path::PathBuf> = OnceLock::new();
    if let Some(root) = ROOT.get() {
        return Ok(root.clone());
    }
    let root = shared_dir("{{.Store.GraphRoot}}")?;
    Ok(ROOT.get_or_init(|| root).clone())
}

/// Where Podman keeps what it knows of the containers of the shared store.
pub fn run_root() -> Result<std::path::PathBuf> {
    shared_dir("{{.Store.RunRoot}}")
}

fn shared_dir(which: &str) -> Result<std::path::PathBuf> {
    let mut cmd = command();
    cmd.args(["info", "--format", which]);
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

/// Makes the shared store's database forget the containers it removed. Podman deletes their rows, and pieces of them, with
/// names, mounted paths and images, stay in the file until something else needs the room.
pub(crate) fn forget_removed() -> Result<()> {
    static DATABASE: OnceLock<std::path::PathBuf> = OnceLock::new();
    let path = match DATABASE.get() {
        Some(path) => path,
        None => {
            let path = run_root()?.join(DATABASE_FILE);
            DATABASE.get_or_init(|| path)
        }
    };
    rebuild(path)
}

const DATABASE_FILE: &str = "db.sql";

/// SQLite's own lock keeps this and Podman's commands apart, so jobs may run meanwhile.
fn rebuild(database: &Path) -> Result<()> {
    if !database.exists() {
        return Ok(());
    }
    let failed = |e: rusqlite::Error| Error::Runtime(format!("podman's database: {e}"));
    let database = rusqlite::Connection::open_with_flags(
        database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
    )
    .map_err(failed)?;
    database
        .busy_timeout(Duration::from_secs(30))
        .map_err(failed)?;
    database.execute_batch("VACUUM").map_err(failed)
}

/// Removes this worker's containers from a store's database on the disk, where a worker from before kept them, and the
/// database with the last thing in it. Returns how many there were.
pub(crate) fn retire_database(worker: WorkerId, store: &Store) -> Result<usize> {
    let graph = graph_of(store)?;
    // The second one is what installations that began before Podman 4.8 have.
    let databases = [DATABASE_FILE, "libpod/bolt_state.db"].map(|name| graph.join(name));
    if !databases.iter().any(|path| path.exists()) {
        return Ok(0);
    }
    let ask = |args: &[&str]| -> Result<Vec<String>> {
        let mut cmd = podman_in(store);
        cmd.arg(PERSISTENT).args(args);
        let output = process::run(cmd, deadline(PATIENT_REMOVE_TIMEOUT), "podman")?;
        if !output.success() {
            return Err(Error::Runtime(format!(
                "podman {}: {}",
                args[0],
                output.stderr_excerpt()
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .map(str::to_owned)
            .collect())
    };
    let ours = format!("label={LABEL_WORKER}={worker}");
    let mut removed = 0;
    for (list, remove) in [
        (&["pod", "ps", "-q"][..], &["pod", "rm"][..]),
        (&["ps", "-aq"], &["rm"]),
    ] {
        let found = ask(&[list, &["--filter", &ours]].concat())?;
        if !found.is_empty() {
            let found: Vec<&str> = found.iter().map(String::as_str).collect();
            ask(&[remove, &["-f", "--time=0", "--"], &found].concat())?;
            removed += found.len();
        }
    }
    let mut empty = true;
    for list in [
        &["ps", "-aq"][..],
        &["pod", "ps", "-q"],
        &["volume", "ls", "-q"],
    ] {
        empty = empty && ask(list)?.is_empty();
    }
    if empty {
        for path in databases.iter().filter(|path| path.exists()) {
            std::fs::remove_file(path)?;
        }
    } else if removed > 0 {
        rebuild(&databases[0])?;
    }
    Ok(removed)
}

/// Notes in `store` which layers it has, to be held while Podman may add some.
pub(crate) fn note_new_layers(store: &Store) -> Result<Writing> {
    let graph = graph_of(store)?;
    Ok(unwritten::note(&graph, &layers_in(&graph))?)
}

fn layers_in(graph: &Path) -> String {
    // No job waits for a list that cannot be read: then every layer counts as new.
    let layers = listed(graph, LAYERS).unwrap_or_default();
    Vec::from_iter(layers.iter().filter_map(|l| text(l, "id"))).join(" ")
}

/// Runs a call of the operator that may bring an image, on the terminal it was given. Perhaps no registry has that
/// image, so it is on the disk when this returns, although the disk then writes everybody's data first.
pub fn run_by_hand(store: &Store, args: &[std::ffi::OsString]) -> Result<std::process::ExitStatus> {
    let graph = graph_of(store)?;
    let lists = || [LAYERS, IMAGES].map(|list| read_list(&graph.join(list)).ok());
    let before = lists();
    let note = unwritten::note(&graph, &layers_in(&graph))?;
    let status = podman_in(store).args(args).status()?;
    // What a job pulled just now is not on the disk either, and then these two change nothing.
    let brings = args.iter().any(|arg| arg == "load" || arg == "pull");
    if brings || lists() != before {
        // Read before the sync: a layer that is listed later may have files that are not written.
        let layers = whole_layers_in(&graph);
        rustix::fs::syncfs(std::fs::File::open(&graph)?).map_err(std::io::Error::from)?;
        unwritten::now_written(&graph, &layers)?;
    }
    note.written()?;
    Ok(status)
}

/// The layers in `graph` that no pull still unpacks: Podman lists one before its files, and marks it until they are there.
fn whole_layers_in(graph: &Path) -> String {
    let layers = listed(graph, LAYERS).unwrap_or_default();
    Vec::from_iter(
        layers
            .iter()
            .filter(|layer| layer.pointer("/flags/incomplete").is_none())
            .filter_map(|layer| text(layer, "id")),
    )
    .join(" ")
}

/// The stores in which a pod was made. Podman 4 builds an image of its own for the first one.
static PODS_IN: Mutex<Vec<Store>> = Mutex::new(Vec::new());

/// To be held while a pod is made.
pub(crate) fn note_first_pod(store: &Store) -> Result<Option<Writing>> {
    {
        let mut known = PODS_IN.lock().unwrap_or_else(PoisonError::into_inner);
        if known.contains(store) {
            return Ok(None);
        }
        known.push(store.clone());
    }
    note_new_layers(store)
        .inspect_err(|_| next_pod_is_first(store))
        .map(Some)
}

/// The image of the pods may be missing: none was made, or an image was removed.
pub(crate) fn next_pod_is_first(store: &Store) {
    PODS_IN
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .retain(|known| known != store);
}

const LAYERS: &str = "overlay-layers/layers.json";
const IMAGES: &str = "overlay-images/images.json";

/// One of the lists containers/storage keeps in a graph root.
fn listed(graph: &Path, list: &str) -> Result<Vec<serde_json::Value>> {
    entries(&read_list(&graph.join(list))?)
}

fn text<'a>(entry: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    entry.get(key)?.as_str()
}

/// Removes the layers that were new when the machine crashed, and every image that has one: Podman lists them, and some
/// of their files are empty. A pull would take them for good ones. Returns what the images were called.
pub(crate) fn remove_damaged_images(store: &Store) -> Result<Vec<String>> {
    let graph = graph_of(store)?;
    let notes = unwritten::damaged(&graph)?;
    if notes.is_empty() {
        return Ok(Vec::new());
    }
    let layers = listed(&graph, LAYERS)?;
    let mut new = HashSet::new();
    for (_, known) in &notes {
        let known: HashSet<&str> = known.split(' ').collect();
        new.extend(
            layers
                .iter()
                .filter_map(|l| text(l, "id"))
                .filter(|id| !known.contains(id)),
        );
    }
    let parents: HashMap<&str, &str> = layers
        .iter()
        .filter_map(|layer| Some((text(layer, "id")?, text(layer, "parent")?)))
        .collect();
    let is_damaged = |image: &serde_json::Value| {
        let mapped = image.get("mapped-layers").and_then(|tops| tops.as_array());
        mapped
            .into_iter()
            .flatten()
            .filter_map(|top| top.as_str())
            .chain(text(image, "layer"))
            .any(|top| {
                std::iter::successors(Some(top), |id| parents.get(id).copied())
                    .take(layers.len())
                    .any(|id| new.contains(id))
            })
    };
    let images = listed(&graph, IMAGES)?;
    let mut called = Vec::new();
    let mut damaged = Vec::new();
    for image in images.iter().filter(|image| is_damaged(image)) {
        let Some(id) = text(image, "id") else {
            continue;
        };
        damaged.push(id);
        let names = image.get("names").and_then(|names| names.as_array());
        let names = Vec::from_iter(names.into_iter().flatten().filter_map(|name| name.as_str()));
        if names.is_empty() {
            called.push(id.to_owned());
        }
        called.extend(names.into_iter().map(str::to_owned));
    }
    if !damaged.is_empty() {
        // The worker's own containers are gone by now, and `--force` would remove those of others.
        let containers = listed(&graph, "overlay-containers/containers.json")?;
        if let Some(image) = containers
            .iter()
            .filter_map(|c| text(c, "image"))
            .find(|image| damaged.contains(image))
        {
            return Err(Error::Runtime(format!(
                "a crash of the machine damaged the image {image}, and a container that is not Sentinel's uses it: \
                 remove that container"
            )));
        }
        let mut remove = podman_in(store);
        // An image with several names is only removed with it.
        remove.args(["rmi", "--force", "--"]).args(&damaged);
        let removed = process::run(remove, deadline(PATIENT_REMOVE_TIMEOUT), "podman rmi")?;
        if !removed.success() {
            return Err(Error::Runtime(format!(
                "podman rmi: {}",
                removed.stderr_excerpt()
            )));
        }
    }
    forget_layers(&graph, &new)?;
    for (note, _) in notes {
        std::fs::remove_file(note)?;
    }
    Ok(called)
}

/// Takes layers without an image off Podman's list, for [`remove_lost_layers`]: what a pull that never ended left. No
/// command of Podman does that.
fn forget_layers(graph: &Path, forget: &HashSet<&str>) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut layers = listed(graph, LAYERS)?;
    let before = layers.len();
    layers.retain(|layer| !text(layer, "id").is_some_and(|id| forget.contains(id)));
    if layers.len() == before {
        return Ok(());
    }
    let list = graph.join(LAYERS);
    let dir = list.with_file_name("");
    let new = dir.join(".layers.json.sentinel");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&new)?;
    serde_json::to_writer(&mut file, &layers).map_err(std::io::Error::from)?;
    file.sync_data()?;
    std::fs::rename(new, list)?;
    crate::sync_dir(&dir)?;
    for id in forget {
        let _ = std::fs::remove_file(dir.join(format!("{id}.tar-split.gz")));
    }
    Ok(())
}

/// Removes what containers that a boot ended left on the disk: it empties the runtime directory, and with it goes all that
/// Podman knew of them. `podman system prune --external` would do it, but takes what Podman without the option made
/// meanwhile for the same, as a build does.
pub(crate) fn remove_lost_layers(store: &Store) -> Result<()> {
    let (graph, run) = match store {
        Store::Shared => (graph_root()?, run_root()?),
        Store::Private { graph, run, .. } => (graph.clone(), run.clone()),
    };
    // Podman makes it with its first call after a boot, beside the run root of the shared store.
    let booted = run_root()?
        .with_file_name("libpod/tmp/alive")
        .metadata()?
        .modified()?;
    let mut lost = Vec::new();
    for (dir, lists) in [("overlay", "layers"), ("overlay-containers", "containers")] {
        let old: Vec<String> = std::fs::read_dir(graph.join(dir))
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| {
                entry
                    .metadata()
                    .is_ok_and(|m| m.is_dir() && m.modified().is_ok_and(|at| at < booted))
            })
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()))
            .collect();
        if old.is_empty() {
            continue;
        }
        let mut known = String::new();
        for list in [
            graph.join(format!("overlay-{lists}/{lists}.json")),
            graph.join(format!("overlay-{lists}/volatile-{lists}.json")),
            run.join(format!("overlay-{lists}/volatile-{lists}.json")),
        ] {
            match std::fs::read_to_string(list) {
                Ok(list) => known += &list,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        let known: HashSet<&str> = known.split('"').collect();
        for id in old.iter().filter(|id| !known.contains(id.as_str())) {
            lost.push(graph.join(dir).join(id));
        }
    }
    // As many as fit into the arguments of one call with ease.
    for lost in lost.chunks(500) {
        remove_all_in_namespace(lost)?;
    }
    // A layer's short name is a link to it. The file that says which is empty after a power cut.
    for link in std::fs::read_dir(graph.join("overlay/l"))
        .into_iter()
        .flatten()
        .flatten()
    {
        if link
            .metadata()
            .is_ok_and(|m| m.is_symlink() && m.modified().is_ok_and(|at| at < booted))
            && matches!(link.path().try_exists(), Ok(false))
        {
            std::fs::remove_file(link.path())?;
        }
    }
    Ok(())
}

pub fn image_bytes(image: &str) -> Option<u64> {
    let mut cmd = command();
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

/// An image of a store that Podman may be asked to remove.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredImage {
    pub id: String,
    pub containers: u32,
    /// All it is known by: a job may name the index or the manifest of its architecture, and Podman lists one of them.
    pub digests: Vec<String>,
    /// When it came into the store.
    pub arrived: SystemTime,
    /// Its layers in [`Stored::layers`].
    pub layers: Vec<usize>,
}

/// The images of a store. Many share layers, so an image's own size says neither what the store holds nor what its removal
/// gives back.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stored {
    pub images: Vec<StoredImage>,
    /// The bytes of every layer that an image has, each once.
    pub layers: Vec<u64>,
}

impl Stored {
    pub fn bytes(&self) -> u64 {
        self.layers
            .iter()
            .fold(0, |all, layer| all.saturating_add(*layer))
    }
}

/// The lists of a store with a thousand images take a few MiB.
const MAX_LIST: u64 = 16 << 20;
/// Podman's storage stacks at most 500.
const MAX_LAYERS: usize = 512;

/// One of the lists of a store. Jobs start only after it was read, so nothing in its place may hold that up.
fn read_list(path: &Path) -> Result<Vec<u8>> {
    use std::{io::Read, os::unix::fs::OpenOptionsExt};
    let file = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    let file = match file {
        // An empty store has neither list.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(b"[]".to_vec()),
        file => file?,
    };
    let mut list = Vec::new();
    if file.metadata()?.is_file() {
        file.take(MAX_LIST + 1).read_to_end(&mut list)?;
        if list.len() as u64 <= MAX_LIST {
            return Ok(list);
        }
    }
    Err(Error::Runtime(
        "podman's lists of images are too large or no files".into(),
    ))
}

fn entries(list: &[u8]) -> Result<Vec<serde_json::Value>> {
    // Go writes an empty list as `null` too.
    serde_json::from_slice::<Option<_>>(list)
        .map(Option::unwrap_or_default)
        .map_err(|e| Error::Runtime(format!("podman's lists of images: {e}")))
}

/// What a store holds, by the lists Podman's storage keeps beside the layers. Podman itself tells the size of a layer only by
/// walking through the files of all.
pub fn stored(store: &Store, graph: &Path) -> Result<Stored> {
    let mut cmd = podman_in(store);
    cmd.args([
        "images",
        "--noheading",
        "--no-trunc",
        "--format",
        "{{.Id}} {{.Containers}} {{.Digest}}",
    ]);
    let output = process::run(cmd, deadline(Duration::from_secs(30)), "podman images")?;
    if !output.success() {
        return Err(Error::Preparation(format!(
            "image list: {}",
            output.stderr_excerpt()
        )));
    }
    let kept = graph.join("overlay-images");
    parse_stored(
        &output.stdout,
        &read_list(&kept.join("images.json"))?,
        &read_list(&graph.join(LAYERS))?,
        |id| kept.join(id).metadata()?.modified(),
    )
}

/// Where the images of a store are.
pub fn graph_of(store: &Store) -> Result<PathBuf> {
    match store {
        Store::Shared => graph_root(),
        Store::Private { graph, .. } => Ok(graph.clone()),
    }
}

/// The id of the image `reference` names in `store`, as [`stored`] lists it.
pub fn image_id(store: &Store, reference: &str) -> Option<String> {
    let mut cmd = podman_in(store);
    cmd.args(["image", "inspect", "--format", "{{.Id}}", "--", reference]);
    let output = process::run(cmd, deadline(ANSWER_TIMEOUT), "podman image inspect")
        .ok()
        .filter(process::Output::success)?;
    Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn parse_stored(
    listed: &[u8],
    images: &[u8],
    layers: &[u8],
    arrived: impl Fn(&str) -> std::io::Result<SystemTime>,
) -> Result<Stored> {
    let (images, layers) = (entries(images)?, entries(layers)?);
    let by_id = |list| -> HashMap<&str, &serde_json::Value> {
        let list: &[serde_json::Value] = list;
        let ids = list
            .iter()
            .filter_map(|each| Some((each["id"].as_str()?, each)));
        ids.collect()
    };
    let (tops, all) = (by_id(&images), by_id(&layers));

    let mut stored = Stored::default();
    let mut places: HashMap<&str, usize> = HashMap::new();
    for line in String::from_utf8_lossy(listed)
        .lines()
        .take(sentinel_protocol::limits::MAX_LIST_ITEMS)
    {
        let mut fields = line.split_ascii_whitespace();
        let (Some(id), Some(Ok(containers)), Some(digest)) =
            (fields.next(), fields.next().map(str::parse), fields.next())
        else {
            continue;
        };
        if !id.bytes().all(|b| b.is_ascii_hexdigit()) || !digest.starts_with("sha256:") {
            continue;
        }
        // One of several names of an image, or an image that went since it was listed.
        let (false, Some(top), Ok(arrived)) = (
            stored.images.iter().any(|image| image.id == id),
            tops.get(id),
            arrived(id),
        ) else {
            continue;
        };
        let mut own = Vec::new();
        // The others are copies of the uppermost one for user mappings.
        let copies = top["mapped-layers"].as_array().into_iter().flatten();
        for mut layer in std::iter::once(&top["layer"]).chain(copies.take(MAX_LAYERS)) {
            while own.len() < MAX_LAYERS
                && let Some((id, found)) = layer.as_str().and_then(|id| all.get_key_value(id))
            {
                let place = *places.entry(id).or_insert_with(|| {
                    stored.layers.push(found["diff-size"].as_u64().unwrap_or(0));
                    stored.layers.len() - 1
                });
                // From here on down it is what the uppermost layer has as well.
                if own.contains(&place) {
                    break;
                }
                own.push(place);
                layer = &found["parent"];
            }
        }
        let names = top["names"].as_array().into_iter().flatten();
        let named = names.filter_map(|name| Some(name.as_str()?.split_once('@')?.1));
        let digests = std::iter::once(digest)
            .chain(named.take(MAX_LAYERS))
            .map(str::to_owned)
            .collect();
        stored.images.push(StoredImage {
            id: id.to_owned(),
            containers,
            digests,
            arrived,
            layers: own,
        });
    }
    Ok(stored)
}

pub fn remove_image(store: &Store, id: &str) -> bool {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    next_pod_is_first(store);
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
    pull_checked(image, authfile, store, timeout, cancel, true, &|_| {})
}

/// A credentialed pull, and any into a private store, asks the registry even for an image it holds: a warm digest must
/// not skip the tenant's authorization. For an anonymous one that would only spend a round trip and the rate limit.
pub fn registry_check_needed(anonymous: bool, store: &Store) -> bool {
    !(anonymous && *store == Store::Shared)
}

/// The error is for whoever may read the job's run. `tell` gets Podman's whole error, for the worker's journal.
pub fn pull_checked(
    image: &str,
    authfile: &Path,
    store: &Store,
    timeout: Duration,
    cancel: &std::sync::atomic::AtomicBool,
    recheck: bool,
    tell: &dyn Fn(String),
) -> Result<bool> {
    if !image.contains("@sha256:") {
        return Err(Error::Preparation("image is not pinned by digest".into()));
    }
    let mut exists = podman_in(store);
    exists.args(["image", "exists", "--", &store.image(image)]);
    let present = process::run(exists, deadline(ANSWER_TIMEOUT), "podman image exists")?.success();
    if present && !recheck {
        return Ok(true);
    }
    let mut cmd = podman_pull_command(image, authfile, store)?;
    let opaque = store.image(image);
    let _new = (!present).then(|| note_new_layers(store)).transpose()?;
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
    let mut silence = Silence::new(PULL_SILENCE);
    let mut silent = false;
    let ran = process::run_while(cmd, deadline(timeout), "podman pull", Some(cancel), |pid| {
        silent = silence.lasted(pid);
        !silent
    });
    let output = match ran {
        Err(Error::Timeout(_)) => {
            let registry = image
                .split_once('/')
                .map_or(image, |(registry, _)| registry);
            return Err(Error::Preparation(if silent {
                format!(
                    "image pull: {registry} sent nothing for {} seconds",
                    PULL_SILENCE.as_secs()
                )
            } else {
                format!(
                    "image pull: not complete after {} seconds from {registry}",
                    timeout.as_secs()
                )
            }));
        }
        ran => ran?,
    };
    if output.success() {
        Ok(present)
    } else {
        tell(pull_error::for_the_operator(&output.stderr, image, &opaque));
        Err(Error::Preparation(format!(
            "image pull: {}",
            pull_error::for_the_job(&output.stderr, image, &opaque)
        )))
    }
}

/// A sandbox's network. `None` is loopback only. `Egress` is outbound, granted by the operator per worker
/// (`job_network = "egress"`): the internet, and of private networks only those the guard names. The same refusals
/// ([`net::Policy`]) hold in a container and in a microVM.
#[derive(Clone, Debug, Default)]
pub enum Network {
    #[default]
    None,
    Egress(net::Guard),
}

impl Network {
    pub fn is_egress(&self) -> bool {
        matches!(self, Network::Egress(_))
    }

    /// What gives a container or a pod this network. With egress its resolver is a forwarder at an address of its own,
    /// because the host's is usually one of the refused addresses, and it has no IPv6 at all, so a client falls back to
    /// IPv4 at once instead of waiting on a drop. The refusals come from [`Network::confine`].
    pub(crate) fn arguments(&self) -> Vec<String> {
        match self {
            Network::None => vec!["--network".to_owned(), "none".to_owned()],
            Network::Egress(_) => vec![
                "--network".to_owned(),
                format!("pasta:--no-map-gw,--ipv4-only,--dns-forward,{}", net::DNS),
                "--dns".to_owned(),
                net::DNS.to_string(),
            ],
        }
    }

    /// Loads the refusals of a container granted egress into the network namespace of `pid`, its first process. Whoever
    /// starts one calls this before anything of the job runs in it, and gives the container up if it fails.
    pub(crate) fn confine(&self, pid: Option<i32>, cancel: Option<&AtomicBool>) -> Result<()> {
        let Network::Egress(guard) = self else {
            return Ok(());
        };
        let failed = |why: &dyn std::fmt::Display| {
            Error::Preparation(format!("the rules of the job's network: {why}"))
        };
        let pid = pid.ok_or_else(|| failed(&"the container's first process is not known"))?;
        let host = net::host_addresses().map_err(|e| failed(&e))?;
        let rules = net::Policy::new(&host, guard).container_rules();
        let nft = nft_in(pid).map_err(|e| failed(&e))?;
        let (loaded, whole) =
            run_with_input(nft, rules.as_bytes(), cancel).map_err(|e| match e {
                Error::Io(ref e) if e.kind() == io::ErrorKind::NotFound => {
                    failed(&"nft is not installed on the worker")
                }
                Error::Io(ref e) => failed(e),
                e => e,
            })?;
        if !loaded.success() {
            return Err(failed(&net::complaint(&loaded.stderr)));
        }
        if !whole {
            return Err(failed(&"nft did not read them"));
        }
        Ok(())
    }
}

/// Runs a short command with `input` as its standard input, and says whether that was read to its end. SELinux starts a
/// program with `/dev/null` in place of a descriptor that its domain may not read, and nft succeeds with no rules. Its domain
/// may read a pipe of whoever started it, but no file in memory.
fn run_with_input(
    mut command: Command,
    input: &[u8],
    cancel: Option<&AtomicBool>,
) -> Result<(process::Output, bool)> {
    const STDIN: libc::c_int = 0;
    let (reader, mut writer) = io::pipe()?;
    // All of it has to fit, because nobody reads yet. The kernel gives an account up to 1 MiB, many thousands of addresses.
    let size = libc::c_int::try_from(input.len()).map_err(io::Error::other)?;
    // SAFETY: a plain call on a descriptor that is open here; the result is checked.
    if unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETPIPE_SZ, size) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    writer.write_all(input)?;
    drop(writer);
    let rest = reader.try_clone()?;
    // SAFETY: only an async-signal-safe call between fork and exec. The closure owns the descriptor.
    unsafe {
        command.pre_exec(move || match libc::dup2(reader.as_raw_fd(), STDIN) {
            0.. => Ok(()),
            _ => Err(io::Error::last_os_error()),
        });
    }
    let output = process::run_canceled(command, deadline(CONTAINER_START_TIMEOUT), "nft", cancel)?;
    let whole = rustix::io::ioctl_fionread(&rest).map_err(io::Error::from)? == 0;
    Ok((output, whole))
}

/// `nft`, for rules on its standard input, in the network namespace of `pid`. It joins the user namespace that owns the
/// network by itself: `podman unshare` would do, and takes several times as long as nft.
fn nft_in(pid: i32) -> io::Result<Command> {
    /// From linux/nsfs.h: the user namespace that owns a namespace.
    const NS_GET_USERNS: libc::Ioctl = 0xb701;

    let network = File::open(format!("/proc/{pid}/ns/net"))?;
    let mut path = std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into());
    // Where distributions keep it, and an account's PATH often does not lead.
    path.push(":/usr/sbin:/sbin");
    let mut nft = Command::new("nft");
    nft.args(["-f", "-"]).env_clear().env("PATH", path);
    // SAFETY: only async-signal-safe calls between fork and exec, in a child that has one thread, as joining a user
    // namespace demands. The file lives in the closure, so it is open until the command is dropped.
    unsafe {
        nft.pre_exec(move || {
            let check = |rc: libc::c_int| match rc {
                0.. => Ok(rc),
                _ => Err(io::Error::last_os_error()),
            };
            let owner = check(libc::ioctl(network.as_raw_fd(), NS_GET_USERNS))?;
            check(libc::setns(owner, libc::CLONE_NEWUSER))?;
            check(libc::setns(network.as_raw_fd(), libc::CLONE_NEWNET))?;
            check(libc::close(owner))?;
            // The rights over the namespace survive the exec for its root only, and in a runner's this account is not
            // root. Past libc, whose own call would look for the threads the parent has.
            if libc::syscall(libc::SYS_setresuid, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(nft)
}

/// What a container finds at paths where Podman would otherwise mount files of its own, by the name each has on the worker.
/// Podman's can be written to without a bound, and they lie in the runtime directory: in memory that all jobs and the worker
/// share.
pub(crate) fn system_files(network: &Network) -> Vec<(&'static str, &'static str, String)> {
    let mut files = vec![
        ("hostname", "/etc/hostname", format!("{HOST_NAME}\n")),
        ("containerenv", "/run/.containerenv", String::new()),
    ];
    if network.is_egress() {
        let resolver = format!("nameserver {}\n", net::DNS);
        files.push(("resolv.conf", "/etc/resolv.conf", resolver));
    }
    files
}

/// On distributions that give containers the machine's subscription, Podman mounts a directory of the same kind here.
pub(crate) const SECRETS_TMPFS: &str = "/run/secrets:rw,nosuid,nodev,size=1m";

/// [`system_files`] for the containers of the worker at `root`.
pub fn system_mounts(root: &Path, network: &Network) -> Result<Vec<Mount>> {
    system_files(network)
        .into_iter()
        .map(|(name, container, text)| fixed_file(root, name, container, &text))
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub cpu_millis: u32,
    pub memory_bytes: u64,
    pub pids: u32,
    pub disk_bytes: u64,
    /// How long a runner may take. A job's steps have deadlines of their own.
    pub lifetime_secs: u64,
}

impl Limits {
    /// CPU and memory, as `podman create` and `podman pod create` take them. There is no swap.
    pub(crate) fn cgroup_arguments(&self) -> [String; 6] {
        let memory = memory::most(self.memory_bytes);
        [
            "--cpus".to_owned(),
            format!("{}.{:03}", self.cpu_millis / 1000, self.cpu_millis % 1000),
            "--memory".to_owned(),
            format!("{memory}b"),
            "--memory-swap".to_owned(),
            format!("{memory}b"),
        ]
    }

    /// No single file can be larger than the whole declared disk.
    pub(crate) fn file_size_argument(&self) -> Option<String> {
        (self.disk_bytes > 0).then(|| format!("--ulimit=fsize={0}:{0}", self.disk_bytes))
    }
}

/// Where a job sees its scratch directory; a [`Mount`] at this path replaces the default tmpfs.
pub const TMP_MOUNT: &str = "/tmp";

/// The `/etc/hosts` of every container of the worker at `root`, instead of the copy of the machine's that Podman makes.
pub(crate) fn hosts_mount(root: &Path) -> Result<Mount> {
    fixed_file(root, "hosts", "/etc/hosts", HOSTS)
}

/// A file of the worker at `root` that every container sees at `container`, with `text` in it.
fn fixed_file(root: &Path, name: &str, container: &str, text: &str) -> Result<Mount> {
    static WRITING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let path = root.join(name);
    let _writing = WRITING.lock().unwrap_or_else(|p| p.into_inner());
    if !std::fs::read(&path).is_ok_and(|held| held == text.as_bytes()) {
        // Renamed into place: a running container may have the old file mounted.
        let new = root.join(format!("{name}.new"));
        std::fs::write(&new, text)?;
        // Whatever user an image has must read it.
        std::fs::set_permissions(&new, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
        std::fs::rename(&new, &path)?;
    }
    crate::selinux::open_to_containers([path.as_path()])?;
    Ok(Mount {
        host: path,
        container: container.to_owned(),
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

/// `run`, a `podman run`, with the overlays among `mounts` in place. The worker mounts them itself because Podman has no way
/// to ask for `volatile`, without which the kernel syncs every file to the disk before the job's first change to it.
/// Nothing here needs that: after a power loss the attempt is over, and a sealed generation is read again before use.
/// The container keeps its own reference, so the mounts need not outlast the start. One that a killed worker leaves
/// goes with its directory, which can be removed from outside the namespace the mount is in.
fn with_overlays(run: Command, mounts: &[Mount]) -> Command {
    let mut overlays = mounts
        .iter()
        .filter_map(|mount| Some((&mount.host, mount.overlay.as_ref()?)))
        .peekable();
    if overlays.peek().is_none() {
        return run;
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
    cmd.arg("--").arg(run.get_program()).args(run.get_args());
    cmd
}

#[derive(Debug)]
pub struct Container {
    name: String,
    attempt: AttemptId,
    cgroup: Option<std::path::PathBuf>,
    /// Memory ended the container, as was seen from its cgroup before that was gone.
    ended_by_oom: AtomicBool,
    init_pid: Option<i32>,
    /// The directory on the worker's disk that takes what the job writes beside its mounts. All in it is the job's word.
    /// Absent in a handle that only removes.
    layer: Option<std::path::PathBuf>,
    store: Store,
    /// Who starts its steps, where their files are put, and what takes memory. Absent in a handle that only removes.
    steps: Option<Box<(StepAgent, StepFiles, Option<Footprint>)>>,
    _relief: Option<Relief>,
    /// What this machine gave it instead of the memory bounds it was to have.
    pub other_bounds: Option<String>,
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
    let output = process::run(inspect, deadline(ANSWER_TIMEOUT), "podman inspect")?;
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

/// The first process and the cgroup of a container that has just been started, without asking Podman again. The cgroup
/// has to name the container: its first process may have ended already, and the pid be another's.
fn started(pid_file: &Path, id: &[u8]) -> Option<(i32, std::path::PathBuf)> {
    let pid: i32 = std::fs::read_to_string(pid_file)
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let id = str::from_utf8(id.trim_ascii()).ok()?;
    let cgroup = cgroup_of(pid)?;
    (!id.is_empty() && cgroup.to_str()?.contains(id)).then_some((pid, cgroup))
}

/// The cgroup with the limits of the container whose first process is `pid`.
pub(crate) fn cgroup_of(pid: i32) -> Option<std::path::PathBuf> {
    let groups = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let path = groups.lines().find_map(|line| line.strip_prefix("0::/"))?;
    // crun puts the processes one level below the cgroup that has the limits.
    let path = path.strip_suffix("/container").unwrap_or(path);
    let cgroup = Path::new("/sys/fs/cgroup").join(path);
    cgroup.join("memory.events").exists().then_some(cgroup)
}

/// Fails when the first process of a container has an empty root. Podman without `--transient-store` takes the image away
/// from a container it does not know while that starts, and the runtime then uses the directory below. The agent
/// comes from a mount of its own and starts all the same, so every step would fail as if its command were missing.
pub(crate) fn has_its_image(pid: i32) -> Result<()> {
    match std::fs::read_to_string(format!("/proc/{pid}/mountinfo")) {
        Ok(mounts) if lost_its_image(&mounts) => Err(Error::Preparation(
            "the container started without its image: something calls Podman as the worker's account and not through \
             `sentinel-worker podman`"
                .into(),
        )),
        _ => Ok(()),
    }
}

/// The root of an overlay is `/`. That of a directory below one is its path.
fn lost_its_image(mounts: &str) -> bool {
    root_of(mounts)
        .and_then(|root| root.split(' ').nth(3))
        .is_some_and(|dir| dir.ends_with("/merged"))
}

fn root_of(mounts: &str) -> Option<&str> {
    mounts
        .lines()
        .find(|line| line.split(' ').nth(4) == Some("/"))
}

/// Where the root of the process `pid` takes changes, as the kernel tells it: Podman takes 50 ms to answer that.
fn layer_of(pid: i32) -> Option<std::path::PathBuf> {
    upper_dir(&std::fs::read_to_string(format!("/proc/{pid}/mountinfo")).ok()?)
}

/// `None` too for a path that is escaped, or relative, as Podman gives it when an image has very many layers.
fn upper_dir(mounts: &str) -> Option<std::path::PathBuf> {
    let (_, source) = root_of(mounts)?.split_once(" - overlay ")?;
    let dir = source
        .rsplit(' ')
        .next()?
        .split(',')
        .find_map(|option| option.strip_prefix("upperdir="))?;
    (dir.starts_with('/') && !dir.contains('\\')).then(|| dir.into())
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

/// `TERM` to the steps, then the whole container after `grace`. The agent is spared: when it ends the kernel kills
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
    let pids = cgroup_pids(&cgroup, init).0;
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
        if cgroup_pids(&cgroup, init).0.is_empty() {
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

    /// Where on the worker's disk the job's changes to its system are. Only for measuring them.
    pub fn layer(&self) -> Option<&Path> {
        self.layer.as_deref()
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
            &[0; 16],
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
        tenant: &[u8; 16],
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Container> {
        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            return Err(Error::Preparation("container create canceled".into()));
        }
        let steps = StepFiles::create(root, attempt, tenant)?;
        let name = format!("{NAME_PREFIX}{attempt}");
        let system = system_mounts(root, &network)?;
        let mut cmd = podman_in(store);
        // What the first process prints is for nobody, and the default driver keeps it in the host's journal.
        cmd.args(["run", "--detach", "--name", &name])
            .args(["--log-driver", "none"])
            .arg("--pidfile")
            .arg(steps.pid_file())
            .args(step_agent::arguments())
            .args(labels(worker, attempt))
            .args(limits.cgroup_arguments())
            .arg("--pids-limit")
            .arg(limits.pids.to_string())
            .args(match pod {
                Some(pod) => vec!["--pod".to_owned(), pod.to_owned()],
                None => network.arguments(),
            })
            .args(["--hostname", HOST_NAME, "--no-hosts"])
            .args(["--tmpfs", SECRETS_TMPFS])
            .args([
                // The container's own layer takes all that the job writes to its system, and is measured. In a volume, which
                // Podman makes for each that an image declares, it would not be.
                "--image-volume",
                "ignore",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--ulimit",
                "core=0:0",
                // An image's own check would run outside the job's limits, as often as the image says.
                "--no-healthcheck",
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
        cmd.args(crate::selinux::container_arguments(tenant));
        cmd.args(limits.file_size_argument());
        for mount in mounts.iter().chain(&system).chain([&steps.mount()]) {
            if let Some(overlay) = &mount.overlay {
                std::fs::create_dir_all(shown(overlay))?;
            }
            cmd.arg("--volume").arg(mount.volume());
        }
        cmd.arg("--")
            .arg(&*store.image(image))
            .args(container_args());
        let mut cmd = with_overlays(cmd, mounts);
        let mut agent = step_agent::attach(&mut cmd)?;
        // In a canceled or timed-out call, and in one that failed, Podman may have come as far as making the container.
        let undone = |error: Error| match remove_named_within(&name, store, PATIENT_REMOVE_TIMEOUT)
        {
            Ok(()) => error,
            Err(left) => Error::Unremoved(format!("{error}; its container is left: {left}")),
        };
        let run = process::run_canceled(
            cmd,
            deadline(CONTAINER_START_TIMEOUT),
            "podman run",
            Some(cancel),
        )
        .map_err(undone)?;
        if !run.success() {
            return Err(undone(Error::Preparation(format!(
                "container start: {}",
                run.stderr_excerpt()
            ))));
        }
        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            return Err(undone(Error::Preparation(
                "container start canceled".into(),
            )));
        }
        let (init_pid, cgroup) = started(&steps.pid_file(), &run.stdout).unzip();
        // The agent does nothing before it is asked to, so no step runs without them. A pod's are there already.
        if pod.is_none() {
            network.confine(init_pid, Some(cancel)).map_err(undone)?;
        }
        if let Some(pid) = init_pid
            && let Err(error) = has_its_image(pid)
        {
            // Podman would say that it removed the container and leave its layer on the disk for ever.
            if let Ok(layer) = writable_layer(&name, store) {
                if let Some(cgroup) = &cgroup {
                    end_all(cgroup, STOP_TIMEOUT);
                }
                ran_without_image(&layer);
            }
            return Err(undone(error));
        }
        let layer = match init_pid.and_then(layer_of) {
            Some(layer) => layer,
            None => writable_layer(&name, store).map_err(undone)?,
        };
        if let Some(pid) = init_pid {
            agent.watch(pid, cgroup.as_deref());
        }
        let mut other_bounds = None;
        let relief = match &cgroup {
            // A pod has both for all of its containers.
            Some(cgroup) if pod.is_none() => {
                other_bounds = memory::bound(cgroup, limits.memory_bytes);
                Some(Relief::start(cgroup, limits.memory_bytes).map_err(|e| undone(e.into()))?)
            }
            _ => None,
        };
        let footprint = cgroup
            .as_deref()
            .and_then(|cgroup| Footprint::of(cgroup, pod.is_some()));
        Ok(Container {
            name,
            attempt,
            cgroup,
            ended_by_oom: AtomicBool::new(false),
            init_pid,
            layer: Some(layer),
            store: store.clone(),
            steps: Some(Box::new((agent, steps, footprint))),
            _relief: relief,
            other_bounds,
        })
    }

    pub fn exec(&self, step: &StepCommand, extra: &[(String, String)]) -> Result<Exit> {
        self.exec_streaming(step, extra, &Tools::default(), None)
    }

    pub fn exec_streaming(
        &self,
        step: &StepCommand,
        extra: &[(String, String)],
        tools: &Tools,
        sink: Option<process::Sink>,
    ) -> Result<Exit> {
        let (agent, files, _) = self
            .steps
            .as_deref()
            .ok_or_else(|| Error::Runtime("the container has no agent".into()))?;
        let (argv, _staged) = files.stage(&step.argv)?;
        let workdir = match &step.workdir {
            Some(dir) => format!("{WORKSPACE_MOUNT}/{dir}"),
            None => WORKSPACE_MOUNT.to_owned(),
        };
        let kill = || {
            if self.clear_strays().is_err() {
                let _ = self.stop(Duration::ZERO);
            }
        };
        let mut ended = agent.run(
            Step {
                argv,
                // The worker's variables come last and win, so a pipeline cannot spoof them.
                env: std::iter::once(&tar_options())
                    .chain(&step.env)
                    .chain(extra)
                    .cloned()
                    .collect(),
                workdir,
                tools: tools.clone(),
                input: None,
                deadline: deadline(Duration::from_secs(step.timeout_secs.max(1))),
                cancel: None,
            },
            sink.as_ref(),
            &kill,
        )?;
        if ended.end == End::Lost && ended.oom {
            self.ended_by_oom.store(true, Ordering::Relaxed);
        }
        let (code, signal) = match ended.end {
            End::Exited { code, signal } => (code, signal),
            End::TimedOut => (None, None),
            End::Lost if self.ended_by_oom() => (None, Some(libc::SIGKILL)),
            End::Lost | End::Canceled => {
                return Err(Error::Runtime("the container ended under the step".into()));
            }
        };
        Ok(Exit {
            code,
            signal,
            timed_out: ended.end == End::TimedOut,
            stdout: std::mem::take(&mut ended.stdout),
            stderr: std::mem::take(&mut ended.stderr),
        })
    }

    /// How many processes the kernel killed for memory so far. A container that ended with one of them has no count
    /// left: it answers more than any earlier count.
    pub fn oom_kills(&self) -> Result<u64> {
        // First: the files of a cgroup that is about to go fail in more than one way.
        if self.ended_by_oom.load(Ordering::Relaxed) {
            return Ok(u64::MAX);
        }
        match self.count_kills() {
            Err(Error::Io(ref e))
                if e.kind() == std::io::ErrorKind::NotFound && self.ended_by_oom() =>
            {
                Ok(u64::MAX)
            }
            counted => counted,
        }
    }

    /// Read on the host: a process started inside to read it could be the next victim.
    fn count_kills(&self) -> Result<u64> {
        let cgroup = self
            .cgroup
            .as_ref()
            .ok_or_else(|| Error::Runtime("the container's cgroup is not visible".into()))?;
        Ok(step_agent::oom_kills(&std::fs::File::open(
            cgroup.join("memory.events"),
        )?)?)
    }

    /// Whether memory ended the container. Podman knows it once its monitor has seen the end.
    fn ended_by_oom(&self) -> bool {
        if self.ended_by_oom.load(Ordering::Relaxed) {
            return true;
        }
        let until = deadline(STOP_TIMEOUT);
        loop {
            let mut inspect = podman_in(&self.store);
            inspect.args([
                "inspect",
                "--format",
                "{{.State.Running}} {{.State.OOMKilled}}",
                "--",
                &self.name,
            ]);
            match process::run(inspect, deadline(ANSWER_TIMEOUT), "podman inspect") {
                Ok(output) if output.success() => match output.stdout.trim_ascii() {
                    b"true false" if Instant::now() < until => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    state => return state.ends_with(b" true"),
                },
                _ => return false,
            }
        }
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

    fn remove(&self, limit: Duration) -> Result<()> {
        let mut cmd = podman_in(&self.store);
        // Killed at once: Podman's own wait for a process that does not end on `TERM` is as long as this call's
        // deadline, and one that has only just started has no handler for it yet. Who wants grace stops it first.
        cmd.args(["rm", "-f", "--time=0", "--", &self.name]);
        let output = process::run(cmd, deadline(limit), "podman rm")?;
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
        self.destroy_within(STOP_TIMEOUT)
    }

    pub fn destroy_within(self, limit: Duration) -> Result<()> {
        self.remove_known(limit)
    }

    pub(crate) fn remove_known(&self, limit: Duration) -> Result<()> {
        let removed = self.remove(limit);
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
        self.remove_known(PATIENT_REMOVE_TIMEOUT)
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

    pub(crate) fn footprint(&self) -> Option<&Footprint> {
        self.steps.as_ref()?.2.as_ref()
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

fn kill_all(cgroup: &Path) -> bool {
    std::fs::write(cgroup.join("cgroup.kill"), "1").is_ok()
}

/// What takes memory for a job, its services included: their processes with all that is mounted for them alone, and the
/// `/dev/shm` of each, which Podman mounts beside them.
#[derive(Clone, Debug)]
pub struct Footprint {
    /// Of the pod when the job has one.
    cgroup: std::path::PathBuf,
    /// The containers seen in it. Podman mounts a file system in the directory of each.
    ids: Arc<Mutex<BTreeSet<String>>>,
}

impl Footprint {
    /// Of a container that runs in this cgroup.
    fn of(cgroup: &Path, pod: bool) -> Option<Footprint> {
        let own = container_id(cgroup.file_name()?)?;
        let cgroup = match pod {
            // Both of Podman's cgroup managers put the containers of a pod right below it.
            true => cgroup
                .parent()
                .filter(|pod| pod.to_str().is_some_and(|path| path.contains("pod_")))?,
            false => cgroup,
        };
        let footprint = Footprint {
            cgroup: cgroup.to_owned(),
            ids: Arc::new(Mutex::new(BTreeSet::from([own]))),
        };
        footprint.ids();
        Some(footprint)
    }

    /// The containers known so far. A service can start after the job's container, and its cgroup goes with it.
    pub(crate) fn ids(&self) -> BTreeSet<String> {
        let mut ids = self.ids.lock().unwrap_or_else(|p| p.into_inner());
        if let Ok(entries) = std::fs::read_dir(&self.cgroup) {
            ids.extend(
                entries
                    .flatten()
                    .filter_map(|entry| container_id(&entry.file_name())),
            );
        }
        ids.clone()
    }

    /// Ends every process at once, without Podman and without waiting for the end.
    pub(crate) fn kill(&self) {
        self.ids();
        kill_all(&self.cgroup);
    }

    /// Ends what still runs and answers whether nothing takes memory any more.
    pub(crate) fn spent(&self) -> bool {
        let ids = self.ids();
        if !end_all(&self.cgroup, STOP_TIMEOUT) {
            return false;
        }
        // Only the namespace of Podman has the mount.
        let run = |args: &[&str]| {
            let mut cmd = unshare_command();
            cmd.args(args);
            process::run(cmd, deadline(STOP_TIMEOUT), "podman unshare")
                .ok()
                .filter(|run| run.code == Some(0))
        };
        let Some(mounts) = run(&["cat", "/proc/self/mountinfo"]) else {
            return false;
        };
        let mounts = String::from_utf8_lossy(&mounts.stdout);
        let left = shared_memory(&mounts, &ids);
        // The monitor of a container in a pod is in the pod's cgroup and ended with it, so nobody else unmounts it. A
        // later removal by Podman does not mind.
        left.is_empty() || run(&[&["umount", "--"], left.as_slice()].concat()).is_some()
    }
}

/// Where the `/dev/shm` of these containers is mounted, by the lines of a `mountinfo`.
fn shared_memory<'a>(mounts: &'a str, ids: &BTreeSet<String>) -> Vec<&'a str> {
    mounts
        .lines()
        .filter_map(|line| line.split(' ').nth(4))
        .filter(|path| {
            path.strip_suffix("/userdata/shm")
                .and_then(|path| path.rsplit_once('/'))
                .is_some_and(|(_, id)| ids.contains(id))
        })
        .collect()
}

/// The id of the container that a cgroup is named for.
fn container_id(cgroup: &std::ffi::OsStr) -> Option<String> {
    let id = cgroup.to_str()?.strip_prefix("libpod-")?;
    let id = id.trim_suffix(".scope");
    (id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())).then(|| id.to_owned())
}

/// Kills everything in a container's cgroup and answers whether nothing is left within `limit`.
fn end_all(cgroup: &Path, limit: Duration) -> bool {
    let until = Instant::now() + limit;
    (kill_all(cgroup) && settled(cgroup, "populated 0", until)) || removed(cgroup, until)
}

/// Whether the cgroup is gone. Podman removes that of a container that ended, and the kernel lets it only once no process
/// is in it. The files go a moment before the directory, so one without its events is waited for.
fn removed(cgroup: &Path, until: Instant) -> bool {
    loop {
        match cgroup.try_exists() {
            Ok(false) => return true,
            Ok(true) => {}
            Err(_) => return false,
        }
        if Instant::now() >= until
            || !matches!(cgroup.join("cgroup.events").try_exists(), Ok(false))
        {
            return false;
        }
        std::thread::sleep(Duration::from_micros(200));
    }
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
    let output = process::run(cmd, deadline(ANSWER_TIMEOUT), "podman ps")?;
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
    let output = process::run(cmd, deadline(ANSWER_TIMEOUT), "podman pod ps")?;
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

/// Ends these containers at once and keeps them. One that does not exist or has ended is as good.
pub(crate) fn stop_named(names: &[String], store: &Store) -> Result<()> {
    let mut cmd = podman_in(store);
    cmd.args(["stop", "--time=0", "--ignore", "--"]).args(names);
    let output = process::run(cmd, deadline(PATIENT_REMOVE_TIMEOUT), "podman stop")?;
    if output.success() {
        Ok(())
    } else {
        Err(Error::Runtime(format!(
            "podman stop: {}",
            output.stderr_excerpt()
        )))
    }
}

/// The directory a container's own files are written to on the worker's disk.
pub(crate) fn writable_layer(name: &str, store: &Store) -> Result<std::path::PathBuf> {
    let mut cmd = podman_in(store);
    cmd.args([
        "inspect",
        "--format",
        "{{.GraphDriver.Data.UpperDir}}",
        "--",
        name,
    ]);
    let output = process::run(cmd, deadline(CONTAINER_START_TIMEOUT), "podman inspect")?;
    let layer = std::path::PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
    if layer.is_absolute() {
        return Ok(layer);
    }
    Err(Error::Runtime(format!(
        "what it writes cannot be held to the job's disk limit: Podman does not use the overlay storage driver {}",
        output.stderr_excerpt()
    )))
}

/// Whether the container with this layer, which does not run, was started while its image was not mounted. Podman without
/// `--transient-store` takes the image away from a container it does not know while that starts; the runtime then uses the
/// directory below, and leaves there what it needs for its own mounts. Mounts of Podman are not seen from here, so otherwise
/// it is empty. It is emptied, because Podman never removes such a container ("replacing mount point: directory not empty").
pub(crate) fn ran_without_image(layer: &Path) -> bool {
    let Ok(left) = std::fs::read_dir(layer.with_file_name("merged")) else {
        return false;
    };
    let mut without = false;
    for entry in left.flatten() {
        without = true;
        let path = entry.path();
        let _ = std::fs::remove_dir_all(&path).or_else(|_| std::fs::remove_file(&path));
    }
    without
}

/// Removes a pod with every container in it. One that is gone when asked is the outcome wanted.
pub fn remove_pod(name: &str, store: &Store) -> Result<()> {
    let mut cmd = podman_in(store);
    cmd.args(["pod", "rm", "-f", "--time=0", "--ignore", "--", name]);
    let output = process::run(cmd, deadline(PATIENT_REMOVE_TIMEOUT), "podman pod rm")?;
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
    remove_named_within(name, store, STOP_TIMEOUT)
}

pub fn remove_named_within(name: &str, store: &Store, limit: Duration) -> Result<()> {
    if let Some(attempt) = pod_attempt(name) {
        return remove_pod(&pod_name(attempt), store);
    }
    let container = Container {
        name: name.to_owned(),
        attempt: AttemptId::new(),
        cgroup: None,
        ended_by_oom: AtomicBool::new(false),
        init_pid: None,
        layer: None,
        store: store.clone(),
        steps: None,
        _relief: None,
        other_bounds: None,
    };
    end_unfinished(name, store)?;
    container.remove_known(limit)
}

/// Ends what there may be of a container that Podman takes for one never started. It notes that a container exists once the
/// runtime made it. Podman that was ended before that would remove the container and say nothing of the process that waits
/// there to be started, with the job's mounts. To be called before the removal: whoever comes after a failure here, or after
/// the end of this worker, needs the id, which goes with the container.
pub(crate) fn end_unfinished(name: &str, store: &Store) -> Result<()> {
    let mut cmd = podman_in(store);
    cmd.args(["container", "inspect", "--format"]);
    cmd.args(["{{.Id}} {{.State.Status}}", "--", name]);
    // It fails for one that is gone.
    let known = process::run(cmd, deadline(ANSWER_TIMEOUT), "podman container inspect")?;
    let known = String::from_utf8_lossy(&known.stdout);
    let Some(id) = known.trim().strip_suffix(" created") else {
        return Ok(());
    };
    let until = deadline(HALT_TIMEOUT);
    // Again until there is nothing: the runtime may just have made the container.
    while end_all_of(id, until)? {
        if Instant::now() >= until {
            return Err(Error::Runtime(
                "a process of the unfinished container would not end".into(),
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

/// [`end_unfinished`] for the containers of pods, among them the one that holds each pod's network, which has no label.
pub(crate) fn end_unfinished_in(
    pods: &[String],
    containers: &[String],
    store: &Store,
) -> Result<()> {
    for attempt in pods.iter().filter_map(|pod| pod_attempt(pod)) {
        end_unfinished(&infra_name(attempt), store)?;
        let job = format!("{NAME_PREFIX}{attempt}");
        for name in containers {
            if *name == job || pod_attempt(name) == Some(attempt) {
                end_unfinished(name, store)?;
            }
        }
    }
    Ok(())
}

/// Kills whatever has the id of a container among its arguments, which are its monitor and the runtime that makes it, or is
/// in a cgroup named for it. Where that is depends on the runtime, on who manages the cgroups and on the pod. Answers whether
/// there was anything. An id is random, and a job cannot name a cgroup, so this finds nothing of another container.
fn end_all_of(id: &str, until: Instant) -> Result<bool> {
    let mut found = false;
    for entry in std::fs::read_dir("/proc")?.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|pid| pid.parse::<libc::pid_t>().ok())
        else {
            continue;
        };
        // SAFETY: a plain call; the result is checked.
        let handle = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if handle < 0 {
            continue;
        }
        // SAFETY: the descriptor was just made and nothing else owns it.
        let handle = unsafe { OwnedFd::from_raw_fd(handle as libc::c_int) };
        // Read after the handle was made, so it is of that process. A job's can be long, those looked for have it early.
        let mut arguments = Vec::new();
        let read = File::open(entry.path().join("cmdline"))
            .and_then(|file| file.take(64 << 10).read_to_end(&mut arguments));
        if read.is_ok() && arguments.split(|b| *b == 0).any(|arg| arg == id.as_bytes()) {
            // SAFETY: a plain signal to the process of an open handle, without further information.
            let sent = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    handle.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            found |= sent == 0;
        }
        let Some(cgroup) = std::fs::read_to_string(entry.path().join("cgroup"))
            .ok()
            .and_then(|text| cgroup_named_for(id, &text))
        else {
            continue;
        };
        let populated = std::fs::read_to_string(cgroup.join("cgroup.events"))
            .is_ok_and(|events| events.lines().any(|line| line == "populated 1"));
        if populated {
            found = true;
            if !end_all(&cgroup, until.saturating_duration_since(Instant::now())) {
                return Err(Error::Runtime(
                    "a process of the unfinished container would not end".into(),
                ));
            }
        }
    }
    Ok(found)
}

/// From `/proc/PID/cgroup`, the cgroup of the container with this id, whether the process is in it or below it.
fn cgroup_named_for(id: &str, text: &str) -> Option<std::path::PathBuf> {
    let path = text.lines().find_map(|line| line.strip_prefix("0::/"))?;
    let mut cgroup = std::path::PathBuf::from("/sys/fs/cgroup");
    for part in path.split('/') {
        cgroup.push(part);
        let rest = part.trim_suffix(".scope").strip_suffix(id);
        if rest.is_some_and(|rest| rest.is_empty() || rest.ends_with('-')) {
            return Some(cgroup);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_that_was_kept_from_its_input_is_noticed() {
        let run = |program: &str, input: &[u8]| {
            let (output, whole) = run_with_input(Command::new(program), input, None).unwrap();
            assert!(output.success());
            (output.stdout.clone(), whole)
        };
        // More than a pipe holds unasked, and less than a page.
        let long = b"x".repeat(300_000);
        assert!(run("cat", &long).1);
        assert_eq!(run("cat", b"rules\n"), (b"rules\n".to_vec(), true));
        assert!(!run("true", b"rules\n").1);
    }

    /// As Podman 5.7 has them with runc: under systemd alone and in a pod, and where it manages the cgroups itself.
    #[test]
    fn the_cgroup_of_a_container_is_found_by_its_id_alone() {
        let id = "a".repeat(64);
        let found = |path: &str| cgroup_named_for(&id, &format!("0::{path}\n"));
        for (cgroup, below) in [
            (format!("/user.slice/libpod-{id}.scope"), ""),
            (format!("/user.slice/libpod-{id}.scope"), "/container"),
            (
                format!(
                    "/user.slice/user-libpod_pod_{}.slice/libpod-{id}.scope",
                    "b".repeat(64)
                ),
                "",
            ),
            (format!("/system.slice/w.service/{id}"), ""),
        ] {
            assert_eq!(
                found(&format!("{cgroup}{below}")),
                Some(format!("/sys/fs/cgroup{cgroup}").into())
            );
        }
        assert_eq!(
            found(&format!("/user.slice/libpod-{}.scope", "b".repeat(64))),
            None
        );
        assert_eq!(found(&format!("/user.slice/libpod-{id}b.scope")), None);
        assert_eq!(found("/"), None);
    }

    /// Lines of Podman 5.7 on Linux 6.17, shortened.
    #[test]
    fn the_layer_of_a_container_is_read_from_its_mounts() {
        let root = |upper: &str| {
            format!(
                "9487 9486 0:23 / /proc rw,nosuid - proc proc rw\n\
                 9486 7859 0:812 / / rw,relatime - overlay overlay rw,lowerdir=/s/overlay/l/A:/s/overlay/l/B,upperdir={upper},workdir=/s/overlay/c1/work,uuid=on,userxattr\n"
            )
        };
        assert_eq!(
            upper_dir(&root("/s/overlay/c1/diff")).as_deref(),
            Some(Path::new("/s/overlay/c1/diff"))
        );
        assert_eq!(upper_dir(&root("c1/diff")), None, "not from here");
        assert_eq!(upper_dir(&root("/a\\040b/diff")), None, "escaped");
        assert_eq!(upper_dir("1 0 8:1 / / rw - ext4 /dev/sda1 rw\n"), None);
        assert!(!lost_its_image(&root("/s/overlay/c1/diff")));
        assert!(!lost_its_image(
            "1 0 8:1 /s/vfs/dir/c1 / rw - ext4 /dev/sda1 rw\n"
        ));
        assert!(lost_its_image(
            "1 0 8:1 /s/overlay/c1/merged / rw - ext4 /dev/sda1 rw\n"
        ));
    }

    /// Lines of Podman 5.7, with shorter names.
    #[test]
    fn only_the_shared_memory_of_a_jobs_own_containers_is_unmounted() {
        let mounts = "\
3899 3709 0:98 / /run/overlay-containers/e50e/userdata/shm rw,nosuid - tmpfs shm rw,size=64000k
3900 3709 0:99 / /run/overlay-containers/f148/userdata/shm rw,nosuid - tmpfs shm rw,size=64000k
3901 3709 0:97 / /run/overlay/e50e/merged rw - overlay overlay rw
";
        let found = shared_memory(mounts, &BTreeSet::from(["e50e".to_owned()]));
        assert_eq!(found, ["/run/overlay-containers/e50e/userdata/shm"]);
    }

    /// The names are those of Podman 5.7 with systemd.
    #[test]
    fn what_takes_memory_for_a_job_is_its_container_or_the_whole_pod() {
        let dir = tempfile::tempdir().unwrap();
        let (own, net) = ("a".repeat(64), "b".repeat(64));
        let pod = dir
            .path()
            .join(format!("user-libpod_pod_{}.slice", "c".repeat(64)));
        let container = pod.join(format!("libpod-{own}.scope"));
        std::fs::create_dir_all(&container).unwrap();
        std::fs::create_dir(pod.join(format!("libpod-{net}.scope"))).unwrap();
        std::fs::create_dir(pod.join(format!("libpod-conmon-{net}.scope"))).unwrap();

        let alone = Footprint::of(&container, false).unwrap();
        assert_eq!(alone.cgroup, container);
        assert_eq!(alone.ids(), BTreeSet::from([own.clone()]));
        let whole = Footprint::of(&container, true).unwrap();
        assert_eq!(whole.cgroup, pod);
        // Podman may remove the cgroup and fail with the rest.
        std::fs::remove_dir_all(&pod).unwrap();
        assert_eq!(whole.ids(), BTreeSet::from([own, net]));
        assert!(Footprint::of(dir.path(), true).is_none());
    }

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
                // As the kernel does it: first the files, then the directory.
                std::fs::remove_file(&events).unwrap();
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

    /// The lists have the form Podman 5.7 writes, less the fields that are not read.
    #[test]
    fn an_images_layers_are_counted_once_and_what_cannot_be_trusted_is_skipped() {
        let listed = b"a1 0 sha256:73aa\n\
            a1 0 sha256:73aa\n\
            b2 2 sha256:beef\n\
            c3 0 sha256:gone\n\
            not-hex 0 sha256:dead\n\
            abcd twelve sha256:dead\n\
            abcd 0 md5:dead\n\
            \n";
        let images = br#"[
            {"id":"a1","digest":"sha256:73aa","names":["x@sha256:73aa","x@sha256:1dex","localhost/x:1"],"layer":"a-top","mapped-layers":["a-mapped"],"created":"2023-05-18T22:34:17Z"},
            {"id":"b2","digest":"sha256:beef","layer":"b-top","metadata":"{}"}]"#;
        let layers = br#"[
            {"id":"base","diff-digest":"sha256:0","diff-size":1000,"compression":2},
            {"id":"a-top","parent":"base","diff-size":10},
            {"id":"a-mapped","parent":"base","diff-size":11},
            {"id":"b-top","parent":"base","diff-size":20},
            {"id":"of-a-pull-that-broke-off","diff-size":5000}]"#;
        let came = |id: &str| match id {
            "a1" => Ok(SystemTime::UNIX_EPOCH),
            _ => Ok(SystemTime::UNIX_EPOCH + Duration::from_secs(9)),
        };
        let stored = parse_stored(listed, images, layers, came).unwrap();
        assert_eq!(stored.bytes(), 1041);
        let told: Vec<(&str, u32, u64)> = stored
            .images
            .iter()
            .map(|image| {
                let own = image.layers.iter().map(|at| stored.layers[*at]).sum();
                (&*image.id, image.containers, own)
            })
            .collect();
        assert_eq!(told, [("a1", 0, 1021), ("b2", 2, 1020)]);
        assert_eq!(
            stored.images[0].digests,
            ["sha256:73aa", "sha256:73aa", "sha256:1dex"]
        );
        assert_eq!(stored.images[0].arrived, SystemTime::UNIX_EPOCH);
        assert_eq!(
            parse_stored(b"", b"[]", b"[]", came).unwrap(),
            Stored::default()
        );
        assert!(!remove_image(&Store::Shared, "not-hex; rm -rf /"));
        assert!(!remove_image(&Store::Shared, ""));
    }

    #[test]
    fn a_list_of_images_that_is_no_file_or_too_large_or_goes_on_for_ever_holds_nothing_up() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("images.json");
        assert_eq!(read_list(&list).unwrap(), b"[]");
        assert!(entries(b"null").unwrap().is_empty());
        std::fs::File::create(&list)
            .unwrap()
            .set_len(MAX_LIST + 1)
            .unwrap();
        assert!(read_list(&list).is_err());
        let other = dir.path().join("other");
        std::fs::rename(&list, &other).unwrap();
        std::fs::write(&other, "[]").unwrap();
        std::os::unix::fs::symlink(&other, &list).unwrap();
        assert!(read_list(&list).is_err());
        std::fs::remove_file(&list).unwrap();
        let made = Command::new("mkfifo").arg(&list).status().unwrap();
        assert!(made.success());
        assert!(read_list(&list).is_err());

        let layers: Vec<_> = (0..5000)
            .map(|n| serde_json::json!({"id": n.to_string(), "parent": (n + 1).to_string(), "diff-size": u64::MAX}))
            .collect();
        let stored = parse_stored(
            b"a1 0 sha256:73aa",
            br#"[{"id":"a1","layer":"0"}]"#,
            &serde_json::to_vec(&layers).unwrap(),
            |_| Ok(SystemTime::UNIX_EPOCH),
        )
        .unwrap();
        assert_eq!(stored.images[0].layers.len(), MAX_LAYERS);
        assert_eq!(stored.bytes(), u64::MAX);
    }

    #[test]
    fn an_image_is_removed_after_the_starts_and_a_start_waits_for_it_without_a_limit() {
        let store = |graph: &str, names| Store::Private {
            graph: graph.into(),
            run: "/r".into(),
            names,
        };
        // As a job knows it and as the sweep finds it.
        let of_job = store("/turns/g", Some(Arc::new(StorageKey::from_bytes([1; 32]))));
        let found = store("/turns/g", None);
        let (never, short) = (AtomicBool::new(false), Duration::from_millis(50));
        let start = turn(&of_job, &never, &|| {}).unwrap();
        assert!(clearing(&found, short).is_none(), "a container starts");
        assert!(clearing(&store("/turns/other", None), short).is_some());
        drop(start);

        let job = preparing();
        let began = Instant::now();
        let removal = clearing(&found, short).expect("jobs without end do not keep every image");
        assert!(
            began.elapsed() >= short,
            "it gives way to a job for a while"
        );
        drop(job);
        let canceled = AtomicBool::new(true);
        assert!(turn(&of_job, &canceled, &|| {}).is_err());
        std::thread::scope(|scope| {
            let start = scope.spawn(|| turn(&of_job, &never, &|| {}).map(drop));
            std::thread::sleep(short);
            assert!(!start.is_finished(), "it waits for the removal");
            drop(removal);
            start.join().unwrap().unwrap();
        });
    }

    #[test]
    fn a_runtime_warning_cannot_reach_the_jobs_log() {
        let cmd = command();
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
        let env: HashMap<_, _> = cmd
            .get_envs()
            .map(|(name, value)| (name.to_string_lossy().into_owned(), value))
            .collect();
        assert_eq!(
            env.get("PATH").copied().flatten(),
            Some(std::ffi::OsStr::new(""))
        );
        for name in env.keys() {
            assert!(
                *name != "CONTAINERS_REGISTRIES_CONF"
                    && (PODMAN_ENV.contains(&&**name) || PULL_ENV.contains(&&**name)),
                "{name}"
            );
        }
        assert!(!PODMAN_ENV.contains(&"NOTIFY_SOCKET") && !PULL_ENV.contains(&"NOTIFY_SOCKET"));
        // Cleared: nothing is taken over that is not named.
        assert!(format!("{cmd:?}").contains("env -i"));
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
                GLOBAL[2].to_owned(),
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
