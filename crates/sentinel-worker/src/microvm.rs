//! MicroVM jobs: one Firecracker VM per attempt, steps run by the guest agent.
//!
//! Rootless, like the container executor. Firecracker's jailer needs root, so its sandbox is built from
//! what the worker account has: a user namespace from `podman unshare` (Podman's setuid id-map helpers),
//! fresh mount and network namespaces (the network empty unless the worker grants egress, see [`net`]), a user systemd scope that
//! caps CPU and memory and names the VM for cleanup, and Firecracker's own seccomp filters. The guest boots the
//! pinned kernel with an initramfs whose `/init` is the agent; `/dev/vda` is the job image as a read-only
//! ext4 file built once per image (cached under `microvm/images`) and `/dev/vdb` the attempt's scratch
//! disk, sized to the job's disk reservation. Firecracker has no shared file system, so the workspace goes in
//! as a tar stream over vsock and the paths the host reads afterwards (artifacts, writable caches) come back
//! the same way. Sealed caches are on a read-only drive ([`drive`]), each under an overlay of the guest's own.
//!
//! A VM starts warm when it can: the first VM of a shape (image, vCPUs, memory, scratch size, network) boots cold and has
//! a snapshot of a booted, idle guest made beside it ([`snapshot`], [`templates`]). The next ones of that shape are
//! restored from it with a copy-on-write memory mapping and a clone of the snapshot's scratch disk. Anything
//! that goes wrong with a warm start falls back to a cold boot of the same attempt.

mod door;
mod drive;
mod fcapi;
mod monitor;
pub mod net;
mod paced;
mod qcow2;
mod saved;
mod snapshot;
mod templates;
pub mod windows;

use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        net::UnixStream,
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{
        Arc, Mutex, MutexGuard, TryLockError,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

use sentinel_core::{AttemptId, WorkerId};
use sentinel_pipeline::run::{SCRIPT_DIR, StepCommand};
use sentinel_protocol::{
    agent::{self, Reply, Request},
    archive, microvm as memory,
    summary::GuestImageRecord,
};

pub use monitor::Monitor;

use crate::{
    Error, Result,
    memory::Relief,
    outputs::{Contents, Unread, Violation},
    podman::{Exit, Limits, Mount, Network, Store, Terminated, WORKSPACE_MOUNT},
    process,
    sandbox::{Brought, Caches, NotCopied},
    unwritten,
};

/// Under the worker's data root.
pub const DIR: &str = "microvm";
/// Guest path of the job image's root (the overlay the agent builds).
const JOB_ROOT: &str = "/job";
/// The guest CID Firecracker gives the VM; the host side is the vsock socket file.
const GUEST_CID: u32 = 3;
/// The paths the VMM sees: it runs in a chroot that is the VM's directory (see `net::NETNS_SCRIPT`), so these are
/// the same in every VM, a snapshot saves them as they are, and it restores wherever the worker's data
/// directory has been moved to.
const JAIL_KERNEL: &str = "/kernel";
const JAIL_INITRD: &str = "/initrd";
const JAIL_IMAGE: &str = "/image.ext4";
/// The Docker engine of the jobs that ask for one, with the client, Buildx and Compose: the official `docker:29.10.2-dind`,
/// from the mirror that does not limit anonymous pulls by address as Docker Hub does. The digest decides what it is.
pub const ENGINE_IMAGE: &str = "public.ecr.aws/docker/library/docker@sha256:2e5afaf0dca61bfd7da2939d4d446772b9fdcd2f9da0d18a4613d4a454dfb30c";
const JAIL_ENGINE: &str = "/engine.ext4";
const JAIL_SCRATCH: &str = "/scratch.ext4";
/// In the directory of a VM whose disk is overwritten before it is deleted, by whoever deletes it.
const SCRUB: &str = "scrub";
/// The drive a guest starts with in the place of the one with its caches, and that one.
const JAIL_EMPTY: &str = "/empty.vmdk";
const JAIL_CACHES: &str = "/caches";
const JAIL_VSOCK: &str = "/vsock.sock";
const JAIL_CPU_CONFIG: &str = "/cpu.json";
const JAIL_API: &str = "/api.sock";
/// Where a restoring VMM sees the snapshot's directory.
const JAIL_SNAPSHOT: &str = "/snap";
const BOOT_TIMEOUT: Duration = Duration::from_secs(60);
/// Until somebody is signed in, which a machine whose files are read for the first time takes long for.
const WINDOWS_BOOT_TIMEOUT: Duration = Duration::from_secs(180);
/// The same after something was installed in it: Windows first finishes that.
const WINDOWS_FINISH_TIMEOUT: Duration = Duration::from_secs(2400);
/// How often Windows may start again by itself before it is done with that.
const WINDOWS_RESTARTS: u32 = 3;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);
/// Longer than the agent waits for the engine, so that its own answer says what went wrong.
const ENGINE_TIMEOUT: Duration = Duration::from_secs(70);
/// Bytes a guest has to stream for a second more of the worker's patience. A disk it can use streams many times that.
const LEAST_STREAM_RATE: u64 = 256 << 10;
const IMAGE_BUILD_TIMEOUT: Duration = Duration::from_secs(900);
/// How long a cancel waits for the guest agent to confirm a signal before it kills the VM instead. A healthy
/// agent answers in milliseconds; the bound keeps cancel to VM gone under 2 s when it cannot.
const CANCEL_REPLY_TIMEOUT: Duration = Duration::from_secs(1);
/// How long a cancel waits to reach the agent at all.
const CANCEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// A cached guest image is stamped on use only when its stamp is older than this, so the stamp stays within
/// it of the last use while a hit costs no write; image GC keeps everything used within `images::IMAGE_KEEP`.
const STAMP_AFTER: Duration = Duration::from_secs(60);
/// Files in the image directory that no complete image owns are removed once this old: a build in progress
/// writes at least every few minutes and ends within `IMAGE_BUILD_TIMEOUT`.
const ORPHAN_AGE: Duration = Duration::from_secs(3600);
const SYSTEMCTL: &str = "systemctl";
/// How long a launcher has to get its VM into the scope, once somebody waits for it to remove the VM.
const LAUNCH_TIMEOUT: Duration = Duration::from_secs(5);
/// Saving a guest writes all memory it has written to, no faster than about half of what the disk takes
/// ([`crate::memory::write_in_pieces`]): 16 GiB at 30 MB/s. One that takes longer, or stands still, is ended and its shape
/// boots cold. The jobs beside it do not wait for it.
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(600);
/// Until PowerShell has run once in a Windows that was just started.
const WARM_UP_TIMEOUT: Duration = Duration::from_secs(120);
/// How long the restored VMM has to bring up its API socket and load a snapshot.
const RESTORE_TIMEOUT: Duration = Duration::from_secs(30);

/// What becomes of what a guest writes, and whether it waits until its disk has it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Disk {
    /// As its system does by itself.
    AsItIs,
    /// The same, and the guest writes into the file of its image, which nobody else uses. For Windows only.
    Image,
    /// It does not: nobody wants the disk once the VM has ended. For Windows only; Firecracker keeps from the host what a
    /// Linux guest asks of its disk.
    Disposable,
}

/// How long a guest may take until its agent answers.
fn boot_limit(system: System, disk: Disk) -> Duration {
    match (system, disk) {
        (System::Linux, _) => BOOT_TIMEOUT,
        (System::Windows, Disk::Disposable) => WINDOWS_BOOT_TIMEOUT,
        (System::Windows, Disk::AsItIs | Disk::Image) => WINDOWS_FINISH_TIMEOUT,
    }
}

/// The operator's `[microvm]` setup: the program that runs the guests, the pinned guest kernel and the static agent binary.
#[derive(Clone, Debug)]
pub struct Setup {
    pub monitor: Monitor,
    pub kernel: PathBuf,
    pub agent: PathBuf,
    /// The agent of the guest where that is not `agent`: a Windows image has one of its own, which is exchanged for this one.
    pub guest_agent: Option<PathBuf>,
    /// Whether VMs start from snapshots of a booted guest. Off, every VM boots cold.
    pub snapshots: bool,
    /// What runs once in the guest before its snapshot is saved, so that what it leaves in memory is there in every job.
    pub warm_up: Option<Vec<String>>,
}

impl Setup {
    /// Whether this setup can run a VM, as text for `runtime_selected` and `worker --check`.
    /// Names every missing piece at once, so one look at the message finishes the install.
    pub fn check(&self) -> std::result::Result<(), String> {
        let executable = |p: &Path| {
            fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        };
        let mut missing = Vec::new();
        if !executable(self.monitor.program()) {
            missing.push(format!(
                "{} {}: not an executable file",
                self.monitor.name(),
                self.monitor.program().display()
            ));
        }
        if !fs::metadata(&self.kernel).is_ok_and(|m| m.is_file()) {
            missing.push(format!("{}: no guest kernel", self.kernel.display()));
        }
        if !executable(&self.agent) {
            missing.push(format!(
                "agent {}: not an executable file",
                self.agent.display()
            ));
        }
        if let Some(agent) = &self.guest_agent
            && !fs::metadata(agent).is_ok_and(|m| m.is_file())
        {
            missing.push(format!(
                "{}: no agent for the guest (docs/releasing.md#the-agent-for-windows-jobs)",
                agent.display()
            ));
        }
        if missing.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "{} (the x86_64 worker package installs them: docs/releasing.md#microvm-assets)",
                missing.join("; ")
            ))
        }
    }

    /// What the snapshots of this setup depend on.
    fn basis(&self, initrd: Option<&Path>) -> io::Result<String> {
        snapshot::basis(
            initrd,
            &self.kernel,
            self.monitor.program(),
            self.guest_agent.as_deref(),
        )
    }

    /// Removes the snapshots that its monitor made with something else.
    fn remove_former_snapshots(&self, root: &Path, initrd: Option<&Path>) -> io::Result<usize> {
        let basis = self.basis(initrd)?;
        Ok(snapshot::keep_only(root, self.monitor.name(), &basis))
    }
}

fn vm_dir(root: &Path, attempt: AttemptId) -> PathBuf {
    root.join(DIR).join("vms").join(attempt.to_string())
}

/// Every VM scope of one worker data root shares this prefix, so reconciliation finds its own scopes and
/// never another worker's on the same account.
fn unit_prefix(root: &Path) -> String {
    let tag = blake3::hash(root.as_os_str().as_encoded_bytes()).to_hex();
    format!("sentinel-vm-{}-", &tag[..8])
}

fn unit_name(root: &Path, attempt: AttemptId) -> String {
    format!("{}{attempt}", unit_prefix(root))
}

pub fn scope_name(root: &Path, attempt: AttemptId) -> String {
    format!("{}.scope", unit_name(root, attempt))
}

fn systemctl_user(program: &OsStr, args: &[&str]) -> io::Result<std::process::Output> {
    systemd_user(program).args(args).output()
}

/// A tool of systemd's, for the account's own manager. Each of them reports its exit to a notify socket it finds, and
/// systemd complains in the worker's journal about every message that is not the worker's.
fn systemd_user(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    command.env_remove("NOTIFY_SOCKET").arg("--user");
    command
}

/// The initramfs with the agent as `/init`, written once per agent binary (named by its digest).
pub fn initramfs(root: &Path, setup: &Setup) -> Result<PathBuf> {
    let agent = fs::read(&setup.agent)?;
    let digest = blake3::hash(&agent).to_hex();
    let dir = root.join(DIR);
    fs::create_dir_all(&dir)?;
    let path = dir.join(format!("initramfs-{}.cpio", &digest[..16]));
    if path.exists() {
        return Ok(path);
    }
    let mut out = Vec::with_capacity(agent.len() + 4096);
    let mut ino = 1;
    for dir in ["dev", "proc", "sys", "lower", "scratch", "job"] {
        cpio_entry(&mut out, &mut ino, dir, 0o040755, &[]);
    }
    cpio_entry(&mut out, &mut ino, "init", 0o100755, &agent);
    cpio_entry(&mut out, &mut ino, "TRAILER!!!", 0, &[]);
    // A name of its own per call: attempts of one worker start together, and two writers sharing a temporary
    // would have the second rename find the file the first already moved.
    static WRITES: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".initramfs-{}.{}.{}",
        &digest[..16],
        std::process::id(),
        WRITES.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&tmp, &out)?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(path)
}

/// One `newc` cpio record (the format the kernel unpacks into the initial root).
fn cpio_entry(out: &mut Vec<u8>, ino: &mut u32, name: &str, mode: u32, data: &[u8]) {
    let fields = [
        *ino,
        mode,
        0,
        0,
        1,
        0,
        data.len() as u32,
        0,
        0,
        0,
        0,
        name.len() as u32 + 1,
        0,
    ];
    *ino += 1;
    out.extend_from_slice(b"070701");
    for f in fields {
        out.extend_from_slice(format!("{f:08x}").as_bytes());
    }
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out.extend_from_slice(data);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

/// A job image as the guest sees it: its root file system and the environment a container of it would start with.
#[derive(Clone, Debug)]
pub struct GuestImage {
    pub rootfs: PathBuf,
    pub env: Vec<(String, String)>,
    /// The image's configured user (`USER`): empty for root.
    pub user: String,
    /// What the attempt's summary records: the pinned digest this root file system carries.
    pub record: GuestImageRecord,
    /// Keeps GC off the image for as long as a VM boots from it (see [`ImageLease`]).
    lease: Arc<ImageLease>,
}

/// A live attempt's claim on a cached image. GC ([`remove_guest_image`]) never removes a leased image, so
/// an attempt's root file system cannot go while the attempt is booting from it or running on it, however
/// old its last-use stamp is. A lease is taken before the cache is consulted and held by the VM until it
/// is destroyed, so a removal either completes first (the next lookup misses and rebuilds) or sees the lease.
#[derive(Debug)]
pub struct ImageLease {
    rootfs: PathBuf,
}

type Leases = Mutex<Vec<(PathBuf, usize)>>;

fn leases() -> MutexGuard<'static, Vec<(PathBuf, usize)>> {
    static LEASES: Leases = Mutex::new(Vec::new());
    LEASES.lock().unwrap_or_else(|p| p.into_inner())
}

impl ImageLease {
    fn take(rootfs: &Path) -> Arc<ImageLease> {
        let mut held = leases();
        match held.iter_mut().find(|(path, _)| path == rootfs) {
            Some((_, count)) => *count += 1,
            None => held.push((rootfs.to_path_buf(), 1)),
        }
        Arc::new(ImageLease {
            rootfs: rootfs.to_path_buf(),
        })
    }
}

impl Drop for ImageLease {
    fn drop(&mut self) {
        let mut held = leases();
        if let Some(at) = held.iter().position(|(path, _)| *path == self.rootfs) {
            held[at].1 -= 1;
            if held[at].1 == 0 {
                held.swap_remove(at);
            }
        }
    }
}

/// What `<key>.json` holds. It is written after the root file system is in place, so its presence marks a
/// complete image, and its modification time is the image's last use for GC.
#[derive(Debug, PartialEq, Eq)]
struct ImageMeta {
    digest: String,
    image_id: String,
    rootfs_bytes: u64,
    env: Vec<(String, String)>,
    user: String,
}

const META_FORMAT: u64 = 1;

impl ImageMeta {
    fn to_json(&self) -> Vec<u8> {
        let env: Vec<String> = self.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        serde_json::to_vec(&serde_json::json!({
            "format": META_FORMAT,
            "digest": self.digest,
            "image_id": self.image_id,
            "rootfs_bytes": self.rootfs_bytes,
            "env": env,
            "user": self.user,
        }))
        .expect("a JSON value serializes")
    }

    fn from_json(bytes: &[u8]) -> Option<ImageMeta> {
        let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        if value.get("format")?.as_u64()? != META_FORMAT {
            return None;
        }
        Some(ImageMeta {
            digest: value.get("digest")?.as_str()?.to_owned(),
            image_id: value.get("image_id")?.as_str()?.to_owned(),
            rootfs_bytes: value.get("rootfs_bytes")?.as_u64()?,
            env: value
                .get("env")?
                .as_array()?
                .iter()
                .filter_map(|line| {
                    let (k, v) = line.as_str()?.split_once('=')?;
                    Some((k.to_owned(), v.to_owned()))
                })
                .collect(),
            user: value.get("user")?.as_str()?.to_owned(),
        })
    }
}

fn images_dir(root: &Path) -> PathBuf {
    root.join(DIR).join("images")
}

/// The name both of an image's files share, one per (store, image): a tenant's private store never shares a
/// root file system with the shared one.
fn image_key(store: &Store, image: &str) -> String {
    let image = blake3::hash(store.image(image).as_bytes()).to_hex();
    format!("{}{}", store_key(store), &image[..16])
}

/// What the keys of a store's images begin with.
fn store_key(store: &Store) -> String {
    let place = match store {
        Store::Shared => &b"shared"[..],
        Store::Private { graph, .. } => graph.as_os_str().as_encoded_bytes(),
    };
    blake3::hash(place).to_hex()[..16].to_owned()
}

/// Removes every root file system and snapshot that was made from images of this store. False when one is still there.
pub(crate) fn remove_images_of(root: &Path, store: &Store) -> bool {
    let of = store_key(store);
    // A build holds its image, which would stay.
    templates::stop(root, |name| name.starts_with(&of));
    // Not only whole images: the file of one can stay behind when its marker is gone.
    let left = || -> std::io::Result<Vec<String>> {
        let mut names = Vec::new();
        for dir in [images_dir(root), snapshot::dir(root)] {
            let entries = match fs::read_dir(dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for entry in entries {
                names.extend(entry?.file_name().into_string().ok());
            }
        }
        names.retain(|name| name.starts_with(&of));
        Ok(names)
    };
    let keys: HashSet<String> = left()
        .unwrap_or_default()
        .iter()
        .filter_map(|name| name.get(..32).map(str::to_owned))
        .collect();
    for key in keys {
        remove_guest_image(root, &key);
    }
    // A build that was killed leaves its file under a name of its own, which no job is given.
    for name in left().unwrap_or_default() {
        if !name.ends_with(".ext4") {
            let _ = fs::remove_file(images_dir(root).join(name));
        }
    }
    left().is_ok_and(|names| names.is_empty())
}

fn is_image_key(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The `sha256:` digest of a reference that is pinned by one.
fn pinned_digest(image: &str) -> Result<&str> {
    let digest = image.rsplit_once('@').map(|(_, digest)| digest);
    match digest.and_then(|d| Some((d, d.strip_prefix("sha256:")?))) {
        Some((digest, hex))
            if hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            Ok(digest)
        }
        _ => Err(Error::Preparation("image is not pinned by digest".into())),
    }
}

/// The image's root file system as a read-only ext4 file, built once per (store, pinned digest) and reused.
pub fn guest_image(root: &Path, image: &str, store: &Store) -> Result<GuestImage> {
    guest_image_canceled(root, image, store, &AtomicBool::new(false))
}

/// Ends what is being made for later VMs of this worker, before the worker does.
pub(crate) fn stop_templates(root: &Path) {
    templates::stop(root, |_| true);
}

/// Waits until the snapshots that VMs of this worker have asked for are made.
#[doc(hidden)]
pub fn settle_templates(root: &Path) {
    templates::settle(root);
}

/// Removes what a former agent, kernel or VMM left: its snapshots, which nothing will restore, and its
/// initramfs. The count removed.
pub fn remove_former(root: &Path, setup: &Setup) -> Result<usize> {
    let own = initramfs(root, setup)?;
    let mut removed = setup.remove_former_snapshots(root, Some(&own))?;
    let writing = format!(".{}.", std::process::id());
    for entry in fs::read_dir(root.join(DIR))?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let former = name.starts_with("initramfs-") && entry.path() != own
            || name.starts_with(".initramfs-") && !name.contains(&writing);
        removed += usize::from(former && fs::remove_file(entry.path()).is_ok());
    }
    Ok(removed)
}

/// The guest image of `image` if it is there, with a claim on it: as long as that is held, nobody needs the image itself.
pub(crate) fn held_guest_image(root: &Path, image: &str, store: &Store) -> Option<GuestImage> {
    let digest = pinned_digest(image).ok()?;
    let rootfs = images_dir(root).join(format!("{}.ext4", image_key(store, image)));
    // The claim comes first, as in [`ensure_image`].
    let lease = ImageLease::take(&rootfs);
    cached_image(&rootfs, &rootfs.with_extension("json"), digest, &lease)
}

/// Whether a cached guest image was made from the store that all tenants share.
pub(crate) fn is_shared(image: &GuestEntry) -> bool {
    image.key.starts_with(&store_key(&Store::Shared))
}

/// Whether the guest image of `image` is there, so that nobody needs the image itself.
pub fn has_guest_image(root: &Path, image: &str, store: &Store) -> bool {
    let key = image_key(store, image);
    images_dir(root).join(format!("{key}.json")).is_file()
}

/// As [`guest_image`]; a build under way ends when `cancel` is set.
pub fn guest_image_canceled(
    root: &Path,
    image: &str,
    store: &Store,
    cancel: &AtomicBool,
) -> Result<GuestImage> {
    ensure_image(root, image, store, cancel, &build_image)
}

/// Builds the image's files: the temporary names it may use are derived from the final ones.
type Builder<'a> = &'a dyn Fn(&str, &str, &Store, &Path, &Path, &AtomicBool) -> Result<ImageMeta>;

fn ensure_image(
    root: &Path,
    image: &str,
    store: &Store,
    cancel: &AtomicBool,
    build: Builder,
) -> Result<GuestImage> {
    let digest = pinned_digest(image)?;
    let dir = images_dir(root);
    fs::create_dir_all(&dir)?;
    let key = image_key(store, image);
    let rootfs = dir.join(format!("{key}.ext4"));
    let meta_path = dir.join(format!("{key}.json"));
    // Taken before the cache is consulted: GC either removed the image already (a miss, so a rebuild) or
    // finds the lease and leaves it.
    let lease = ImageLease::take(&rootfs);
    if let Some(hit) = cached_image(&rootfs, &meta_path, digest, &lease) {
        return Ok(hit);
    }
    // One build per image at a time: a burst of attempts on a new image waits for the first one's result.
    let lock = build_lock(&key);
    let built = (|| -> Result<GuestImage> {
        let _held = acquire_build(&lock, cancel)?;
        if let Some(hit) = cached_image(&rootfs, &meta_path, digest, &lease) {
            return Ok(hit);
        }
        // What is here is not a usable image (a marker that does not parse or names another digest, a root
        // file system of another size): drop the marker so nothing counts or serves it while it is rebuilt.
        let _ = fs::remove_file(&meta_path);
        let started = Instant::now();
        let _new = unwritten::note(&dir, &key)?;
        let meta = build(image, digest, store, &rootfs, &meta_path, cancel)?;
        // A rebuilt root file system is a new file: snapshots taken from the old one no longer describe its disk.
        snapshot::remove_for_image(root, &key);
        Ok(GuestImage {
            rootfs: rootfs.clone(),
            record: GuestImageRecord {
                digest: meta.digest,
                rootfs_bytes: meta.rootfs_bytes,
                built: true,
                build_ns: Some(started.elapsed().as_nanos().try_into().unwrap_or(u64::MAX)),
            },
            env: meta.env,
            user: meta.user,
            lease: Arc::clone(&lease),
        })
    })();
    drop(lock);
    release_build_lock(&key);
    built
}

/// Waits for the key's build lock, until `cancel` is set or a build's time is up.
fn acquire_build<'a>(lock: &'a Mutex<()>, cancel: &AtomicBool) -> Result<MutexGuard<'a, ()>> {
    let deadline = Instant::now() + IMAGE_BUILD_TIMEOUT;
    loop {
        match lock.try_lock() {
            Ok(held) => return Ok(held),
            Err(TryLockError::Poisoned(poisoned)) => return Ok(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => {
                if cancel.load(Ordering::Acquire) {
                    return Err(Error::Preparation("guest image build canceled".into()));
                }
                if Instant::now() >= deadline {
                    return Err(Error::Timeout("guest image build"));
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// A complete cached image for `digest`: its marker parses, names that digest and the root file system has
/// the recorded size. A hit stamps the marker when its stamp is old, which is what keeps GC off it.
/// Changed content of the same size is not noticed: the file is written by one build and never opened for writing
/// again.
fn cached_image(
    rootfs: &Path,
    meta_path: &Path,
    digest: &str,
    lease: &Arc<ImageLease>,
) -> Option<GuestImage> {
    let mut marker = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(meta_path)
        .ok()?;
    let mut text = Vec::new();
    marker.read_to_end(&mut text).ok()?;
    let meta = ImageMeta::from_json(&text)?;
    if meta.digest != digest || fs::metadata(rootfs).ok()?.len() != meta.rootfs_bytes {
        return None;
    }
    let stamp = marker.metadata().ok()?.modified().ok()?;
    let now = SystemTime::now();
    if now.duration_since(stamp).is_ok_and(|age| age > STAMP_AFTER) {
        let _ = marker.set_modified(now);
    }
    Some(GuestImage {
        rootfs: rootfs.to_path_buf(),
        record: GuestImageRecord {
            digest: meta.digest,
            rootfs_bytes: meta.rootfs_bytes,
            built: false,
            build_ns: None,
        },
        env: meta.env,
        user: meta.user,
        lease: Arc::clone(lease),
    })
}

type BuildLocks = Mutex<Vec<(String, Arc<Mutex<()>>)>>;

fn build_locks() -> &'static BuildLocks {
    static LOCKS: BuildLocks = Mutex::new(Vec::new());
    &LOCKS
}

fn build_lock(key: &str) -> Arc<Mutex<()>> {
    let mut locks = build_locks().lock().unwrap_or_else(|p| p.into_inner());
    if let Some((_, lock)) = locks.iter().find(|(k, _)| k == key) {
        return Arc::clone(lock);
    }
    let lock = Arc::new(Mutex::new(()));
    locks.push((key.to_owned(), Arc::clone(&lock)));
    lock
}

/// Forgets a key's lock once nobody holds or waits on it, so the list stays as long as the builds in flight.
fn release_build_lock(key: &str) {
    let mut locks = build_locks().lock().unwrap_or_else(|p| p.into_inner());
    locks.retain(|(k, lock)| k != key || Arc::strong_count(lock) > 1);
}

/// What `podman image inspect` reports for a guest image (see [`INSPECT_FORMAT`]).
#[derive(Debug, PartialEq, Eq)]
struct Inspected {
    id: String,
    digest: String,
    repo_digests: Vec<String>,
    user: String,
    env: Vec<(String, String)>,
}

const ENV_SEPARATOR: &str = "--env--";
const USER_SEPARATOR: &str = "--user--";
/// One value per line: the image ID, its manifest digest, each repo digest, the configured user after a separator, then the environment after another.
/// Plain actions with newlines in the template: Podman 4.9 refuses a field passed to `println`.
const INSPECT_FORMAT: &str = "{{.Id}}\n{{.Digest}}\n{{range .RepoDigests}}{{.}}\n{{end}}--user--\n{{.Config.User}}\n--env--\n{{range .Config.Env}}{{.}}\n{{end}}";

fn parse_inspect(text: &str) -> Option<Inspected> {
    let mut lines = text.lines();
    let id = lines.next()?.trim().to_owned();
    let digest = lines.next()?.trim().to_owned();
    let mut repo_digests = Vec::new();
    let mut user = String::new();
    loop {
        let line = lines.next()?.trim();
        if line == ENV_SEPARATOR {
            break;
        }
        if line == USER_SEPARATOR {
            user = lines.next()?.trim().to_owned();
            if lines.next()?.trim() != ENV_SEPARATOR {
                return None;
            }
            break;
        }
        if !line.is_empty() {
            repo_digests.push(line.to_owned());
        }
    }
    let env = lines
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    (!id.is_empty()).then_some(Inspected {
        id,
        digest,
        repo_digests,
        user,
        env,
    })
}

impl Inspected {
    /// Whether the stored image is the one `pinned` names: its manifest digest, or a repo digest it was
    /// pulled under.
    fn carries(&self, pinned: &str) -> bool {
        self.digest == pinned
            || self
                .repo_digests
                .iter()
                .any(|r| r.rsplit_once('@').is_some_and(|(_, d)| d == pinned))
    }
}

fn build_image(
    image: &str,
    digest: &str,
    store: &Store,
    rootfs: &Path,
    meta_path: &Path,
    cancel: &AtomicBool,
) -> Result<ImageMeta> {
    let deadline = Instant::now() + IMAGE_BUILD_TIMEOUT;
    let tag = format!("{}.{}", std::process::id(), thread_tag());
    let tmp = rootfs.with_extension(format!("ext4.{tag}"));
    let mut inspect = crate::podman::podman_in(store);
    let image = store.image(image);
    inspect.args(["image", "inspect", "--format", INSPECT_FORMAT, "--", &image]);
    let inspected = process::run_canceled(inspect, deadline, "podman image inspect", Some(cancel))?;
    if !inspected.success() {
        return Err(Error::Preparation(format!(
            "image inspect: {}",
            inspected.stderr_excerpt()
        )));
    }
    let inspected = parse_inspect(&String::from_utf8_lossy(&inspected.stdout))
        .ok_or_else(|| Error::Preparation("image inspect: unreadable answer".into()))?;
    // The digest a job ran is the one the controller pinned: never a root file system from another image.
    if !inspected.carries(digest) {
        return Err(Error::Preparation(
            "the stored image does not carry the pinned digest".into(),
        ));
    }
    // Inside the user namespace the image's files keep their owners, so the ext4 file records them.
    let store_args = store_args(store);
    let script = format!(
        "set -e; m=$(podman {s} image mount -- \"$1\"); trap 'podman {s} image unmount -- \"$1\" >/dev/null' EXIT; \
         size=$(du -sm --apparent-size \"$m\" | cut -f1); \
         truncate -s $(( size * 5 / 4 + 256 ))M \"$2\"; \
         mkfs.ext4 -q -F -m 0 -L sentinel-image -E root_owner=0:0 -d \"$m\" \"$2\"",
        s = store_args
    );
    let mut build = crate::podman::podman_in(store);
    build
        .args(["unshare", "sh", "-c", &script, "sh", &inspected.id])
        .arg(&tmp);
    let built = process::run_canceled(build, deadline, "guest image build", Some(cancel));
    match built {
        Ok(built) if built.success() => {}
        Ok(built) => {
            let _ = fs::remove_file(&tmp);
            return Err(Error::Preparation(format!(
                "guest image build: {}",
                built.stderr_excerpt()
            )));
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    }
    publish_image(
        &tmp,
        rootfs,
        meta_path,
        digest,
        &inspected.id,
        &inspected.env,
        &inspected.user,
    )
}

/// Puts a built root file system (`tmp`) in place and writes its marker. The marker goes last: an image
/// counts only once both files are in place, and a failure leaves neither behind.
fn publish_image(
    tmp: &Path,
    rootfs: &Path,
    meta_path: &Path,
    digest: &str,
    image_id: &str,
    env: &[(String, String)],
    user: &str,
) -> Result<ImageMeta> {
    let mut tmp_meta = tmp.as_os_str().to_owned();
    tmp_meta.push(".json");
    let tmp_meta = PathBuf::from(tmp_meta);
    let finish = || -> Result<ImageMeta> {
        let meta = ImageMeta {
            digest: digest.to_owned(),
            image_id: image_id.to_owned(),
            rootfs_bytes: fs::metadata(tmp)?.len(),
            env: env.to_vec(),
            user: user.to_owned(),
        };
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_meta)?
            .write_all(&meta.to_json())?;
        fs::rename(tmp, rootfs)?;
        fs::rename(&tmp_meta, meta_path)?;
        Ok(meta)
    };
    finish().inspect_err(|_| {
        let _ = fs::remove_file(tmp);
        let _ = fs::remove_file(&tmp_meta);
    })
}

fn store_args(store: &Store) -> String {
    let global = crate::podman::GLOBAL.join(" ");
    match store {
        Store::Shared => global,
        Store::Private { graph, run, .. } => format!(
            "{global} --root '{}' --runroot '{}'",
            graph.display(),
            run.display()
        ),
    }
}

fn thread_tag() -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    thread::current().id().hash(&mut h);
    h.finish()
}

/// A cached guest image, for the image budget (see [`crate::images`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestEntry {
    pub key: String,
    pub digest: String,
    /// The figure the image budget counts: the apparent size of the root file system plus the bytes held by
    /// the image's snapshots (they are reclaimed with it).
    pub bytes: u64,
    /// The last use: the marker's modification time.
    pub used: SystemTime,
    /// A live attempt is booting from or running on this image: GC must leave it, whatever its stamp says.
    pub in_use: bool,
}

/// The complete cached images under `root`.
pub fn guest_images(root: &Path) -> Vec<GuestEntry> {
    let Ok(entries) = fs::read_dir(images_dir(root)) else {
        return Vec::new();
    };
    let snapshots = snapshot::bytes_by_image(root);
    let dir = images_dir(root);
    let leased: Vec<PathBuf> = leases().iter().map(|(path, _)| path.clone()).collect();
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let key = name.to_str()?.strip_suffix(".json")?;
            if !is_image_key(key) {
                return None;
            }
            let used = entry.metadata().ok()?.modified().ok()?;
            let meta = ImageMeta::from_json(&fs::read(entry.path()).ok()?)?;
            Some(GuestEntry {
                key: key.to_owned(),
                digest: meta.digest,
                bytes: meta
                    .rootfs_bytes
                    .saturating_add(snapshots.get(key).copied().unwrap_or(0)),
                used,
                in_use: leased.contains(&dir.join(format!("{key}.ext4"))),
            })
        })
        .collect()
}

/// Removes one cached image, marker first so no attempt can pick it up half gone; false when there is no
/// such image and when a live attempt holds it (an [`ImageLease`]: GC never takes an image out from under a
/// VM, and a lease taken after the check waits on the lease registry this function holds while it removes).
pub fn remove_guest_image(root: &Path, key: &str) -> bool {
    if !is_image_key(key) {
        return false;
    }
    let dir = images_dir(root);
    let held = leases();
    if held
        .iter()
        .any(|(path, _)| *path == dir.join(format!("{key}.ext4")))
    {
        return false;
    }
    let removed = fs::remove_file(dir.join(format!("{key}.json"))).is_ok();
    let _ = fs::remove_file(dir.join(format!("{key}.ext4")));
    // The snapshots were taken from this root file system and are useless without it.
    snapshot::remove_for_image(root, key);
    drop(held);
    removed
}

/// Files in the image directory that no complete image owns and that are old enough not to be a build in
/// progress: temporary files of failed builds, a root file system whose marker never landed, leftovers of
/// an earlier layout.
fn orphans(files: &[(String, Duration)]) -> Vec<&str> {
    let names: HashSet<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
    files
        .iter()
        .filter(|(name, age)| {
            if *age < ORPHAN_AGE {
                return false;
            }
            let Some((key, ext)) = name.split_once('.') else {
                return true;
            };
            let complete = is_image_key(key)
                && names.contains(format!("{key}.json").as_str())
                && names.contains(format!("{key}.ext4").as_str());
            !(complete && (ext == "json" || ext == "ext4"))
        })
        .map(|(name, _)| name.as_str())
        .collect()
}

/// Removes the image directory's orphans; the count removed.
pub fn sweep_guest_orphans(root: &Path) -> usize {
    let dir = images_dir(root);
    let windows = windows::keys(root);
    let snapshots = snapshot::sweep(
        root,
        |key| {
            is_image_key(key) && dir.join(format!("{key}.json")).is_file()
                || windows.iter().any(|image| image == key)
        },
        ORPHAN_AGE,
    );
    let Ok(entries) = fs::read_dir(&dir) else {
        return snapshots;
    };
    let now = SystemTime::now();
    let files: Vec<(String, Duration)> = entries
        .flatten()
        .filter_map(|entry| {
            let metadata = entry.metadata().ok()?;
            if !metadata.is_file() {
                return None;
            }
            let age = now
                .duration_since(metadata.modified().ok()?)
                .unwrap_or(Duration::ZERO);
            Some((entry.file_name().into_string().ok()?, age))
        })
        .collect();
    snapshots
        + orphans(&files)
            .into_iter()
            .filter(|name| fs::remove_file(dir.join(name)).is_ok())
            .count()
}

/// Replies the reader holds for whoever asked, each at most [`agent::MAX_FRAME`]. Past them it stops reading, so
/// a guest that prints faster than the worker keeps up waits, as a container does behind its pipe.
const REPLY_FRAMES: usize = 8;

/// One agent connection: requests go out under a lock, replies come back on a channel fed by a reader.
///
/// Replies carry no name of the request they answer, so an exchange either reads its whole answer or ends the
/// connection: the next one would otherwise take the rest of it for its own.
struct Client {
    writer: Mutex<UnixStream>,
    replies: Mutex<mpsc::Receiver<Reply>>,
}

/// The host's side of a guest's vsock is a Unix socket: `CONNECT <port>` opens a stream to the guest port. The way to a
/// guest without vsock is the same socket, and there both ends prove who they are ([`door`]).
fn connect(socket: &Path, deadline: Instant, alive: &mut dyn FnMut() -> bool) -> Result<Client> {
    let door = socket.parent().and_then(door::of);
    loop {
        let attempt = (|| -> io::Result<Client> {
            let mut stream = fcapi::dial(socket)?;
            // The handshake never outlives the caller's deadline: a cancel to a frozen VMM must not wait out 5 s.
            let left = deadline.saturating_duration_since(Instant::now());
            stream.set_read_timeout(Some(
                left.clamp(Duration::from_millis(50), Duration::from_secs(5)),
            ))?;
            // A guest that reads nothing more would otherwise hold a request, and the job's place, for good.
            stream.set_write_timeout(Some(CONTROL_TIMEOUT))?;
            stream.write_all(format!("CONNECT {}\n", agent::PORT).as_bytes())?;
            let mut line = String::new();
            BufReader::new(stream.try_clone()?).read_line(&mut line)?;
            if !line.starts_with("OK ") {
                return Err(io::Error::other(format!("vsock: {}", line.trim())));
            }
            if let Some(door) = &door {
                door.enter(&mut stream)?;
            }
            agent::write(
                &mut stream,
                &Request::Hello {
                    version: agent::VERSION,
                },
            )?;
            match agent::read::<Reply>(&mut stream)? {
                Some(Reply::Ready { version, .. }) if version == agent::VERSION => {}
                Some(Reply::Ready { version, .. }) => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!(
                            "it speaks version {version} and this worker {}",
                            agent::VERSION
                        ),
                    ));
                }
                other => return Err(io::Error::other(format!("agent answered {other:?}"))),
            }
            stream.set_read_timeout(None)?;
            let (tx, rx) = mpsc::sync_channel(REPLY_FRAMES);
            let mut reader = BufReader::with_capacity(agent::CHUNK, stream.try_clone()?);
            thread::Builder::new()
                .name("sentinel-vm-agent".into())
                .spawn(move || {
                    while let Ok(Some(reply)) = agent::read::<Reply>(&mut reader) {
                        if tx.send(reply).is_err() {
                            break;
                        }
                    }
                })?;
            Ok(Client {
                writer: Mutex::new(stream),
                replies: Mutex::new(rx),
            })
        })();
        match attempt {
            Ok(client) => return Ok(client),
            Err(e) => {
                if !alive() {
                    return Err(Error::Preparation(format!("the VM ended during boot: {e}")));
                }
                if Instant::now() >= deadline {
                    return Err(Error::Preparation(format!(
                        "the guest agent did not answer: {e}"
                    )));
                }
                // It answered, and will say the same again.
                if e.kind() == io::ErrorKind::Unsupported {
                    return Err(Error::Preparation(format!(
                        "the guest agent does not fit: {e}"
                    )));
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

impl Drop for Client {
    /// A connection the worker is done with ends for the guest agent too, whoever else holds the socket.
    fn drop(&mut self) {
        self.close();
    }
}

impl Client {
    fn send(&self, request: &Request) -> Result<()> {
        let mut w = self
            .writer
            .lock()
            .map_err(|_| Error::Runtime("agent writer".into()))?;
        agent::write(&mut *w, request).map_err(|error| {
            // Part of a frame may be out, and nothing can follow it.
            let _ = w.shutdown(std::net::Shutdown::Both);
            Error::Io(error)
        })
    }

    /// The next reply that is not output of an earlier command (late output after its `Exited` is dropped).
    fn control(&self, timeout: Duration) -> Result<Reply> {
        let replies = self
            .replies
            .lock()
            .map_err(|_| Error::Runtime("agent reader".into()))?;
        let deadline = Instant::now() + timeout;
        loop {
            match recv_before(&replies, deadline) {
                Ok(Reply::Output { .. } | Reply::Exited { .. }) => continue,
                Ok(reply) => return Ok(reply),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    self.close();
                    return Err(Error::Timeout("guest agent"));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(Error::Runtime(
                        "the guest agent closed the connection".into(),
                    ));
                }
            }
        }
    }

    /// Ends the connection over a reply that answers something else than what was asked.
    fn unexpected(&self, what: &str, reply: &Reply) -> Error {
        self.close();
        Error::Runtime(format!("{what}: unexpected {}", reply_kind(reply)))
    }

    /// Ends the connection from the host side, so the guest agent's end of it ends too.
    fn close(&self) {
        if let Ok(writer) = self.writer.lock() {
            let _ = writer.shutdown(std::net::Shutdown::Both);
        }
    }

    fn expect_done(&self, what: &str) -> Result<()> {
        self.expect_done_within(what, CONTROL_TIMEOUT)
    }

    fn expect_done_within(&self, what: &str, timeout: Duration) -> Result<()> {
        match self.control(timeout)? {
            Reply::Done => Ok(()),
            Reply::Failed { message } => Err(Error::Runtime(format!("{what}: {message}"))),
            other => Err(self.unexpected(what, &other)),
        }
    }

    /// Has the guest note how `guest_root` looks now.
    fn note(&self, guest_root: &str) -> Result<()> {
        self.send(&Request::Note {
            root: guest_root.to_owned(),
        })?;
        self.expect_done("note")
    }

    /// Hands `each` the paths below `guest_root` that were written since [`Request::Note`], as they come. An error leaves
    /// it with a part of them. The connection stays usable until the list is longer than `budget`.
    fn touched(&self, guest_root: &str, budget: u64, each: &mut dyn FnMut(&[u8])) -> Result<()> {
        let request = Request::Touched {
            root: guest_root.to_owned(),
        };
        self.receive(guest_root, &request, |stream| {
            let mut names = BufReader::new(Capped::new(stream, budget));
            let told = names_of(&mut names, MAX_TOUCHED_BYTES, each);
            io::copy(&mut names, &mut io::sink())?;
            told
        })
    }

    /// Streams a host directory into the guest as a tar archive under `guest_root`.
    fn put_dir(&self, host: &Path, guest_root: &str, skip: &[&str]) -> Result<()> {
        self.put(guest_root, |packer| {
            packer.append(Path::new("."), host)?;
            for entry in fs::read_dir(host)? {
                let entry = entry?;
                let name = entry.file_name();
                let Some(text) = name.to_str() else { continue };
                if skip.contains(&text) {
                    continue;
                }
                packer.append_all(Path::new(text), &entry.path())?;
            }
            Ok(())
        })
    }

    /// Streams the archive `pack` builds into the guest, to be unpacked under `guest_root`.
    fn put(
        &self,
        guest_root: &str,
        pack: impl FnOnce(&mut archive::Packer<&mut DataOut<'_>>) -> io::Result<()>,
    ) -> Result<()> {
        self.send(&Request::Put {
            root: guest_root.to_owned(),
        })?;
        let packed = (|| -> io::Result<()> {
            let mut out = DataOut {
                client: self,
                buf: Vec::with_capacity(agent::CHUNK),
            };
            let mut packer = archive::Packer::new(&mut out).keep_links();
            pack(&mut packer)?;
            packer.finish()?;
            out.flush()
        })();
        // End the stream even after a packing error, so the agent's next frame is a request.
        self.send(&Request::End)?;
        packed.map_err(Error::Io)?;
        self.expect_done("put")
    }

    /// Unpacks `paths` (relative to `guest_root`) from the guest into `host`. The guest is hostile, so the stream
    /// is bounded: it may carry at most `*budget` bytes, which is what it has left of its declared disk. The bytes
    /// it did carry are taken off the budget. A stream past the budget ends the connection (the guest is no longer
    /// trusted to keep the protocol) and fails the call.
    fn get_into(
        &self,
        guest_root: &str,
        paths: Vec<String>,
        host: &Path,
        budget: &mut u64,
    ) -> Result<()> {
        self.get(guest_root, paths, |stream| {
            unpack_bounded(stream, host, budget, false)
        })
    }

    /// The bytes of the file `name` in the guest's `guest_root`, at most `max` of them, without a file of the host
    /// in between; empty when the guest has no such file. The stream may be as long as `budget`, so that a file far
    /// past `max` is read off and the connection stays usable.
    fn get_file(&self, guest_root: &str, name: &str, max: usize, budget: u64) -> Result<Contents> {
        self.get(guest_root, vec![name.to_owned()], |stream| {
            let mut capped = Capped::new(stream, budget);
            let file = archive::read_file(&mut capped, max);
            io::copy(&mut capped, &mut io::sink())?;
            Ok(contents(file?))
        })
    }

    /// Asks for `paths` under `guest_root` and hands their archive to `read`.
    fn get<T>(
        &self,
        guest_root: &str,
        paths: Vec<String>,
        read: impl FnOnce(&mut DataIn<'_>) -> io::Result<T>,
    ) -> Result<T> {
        let request = Request::Get {
            root: guest_root.to_owned(),
            paths,
            links: false,
        };
        self.receive(guest_root, &request, read)
    }

    /// Sends a request that a stream answers and hands that to `read`.
    fn receive<T>(
        &self,
        guest_root: &str,
        request: &Request,
        read: impl FnOnce(&mut DataIn<'_>) -> io::Result<T>,
    ) -> Result<T> {
        self.send(request)?;
        let replies = self
            .replies
            .lock()
            .map_err(|_| Error::Runtime("agent reader".into()))?;
        let mut input = DataIn {
            replies: &replies,
            buf: Vec::new(),
            pos: 0,
            patience: CONTROL_TIMEOUT,
            ended: false,
            failed: None,
        };
        let outcome = read(&mut input);
        if !input.ended {
            self.close();
        }
        if let Some(message) = input.failed {
            return Err(Error::Runtime(format!("{guest_root}: {message}")));
        }
        outcome.map_err(Error::Io)
    }
}

fn contents(file: archive::Single) -> Contents {
    match file {
        archive::Single::Missing => Ok(Vec::new()),
        archive::Single::File(bytes) => Ok(bytes),
        archive::Single::NotAFile => Err(Violation::NotAFile),
        archive::Single::TooLarge => Err(Violation::FileTooLarge),
    }
}

/// The next reply, or `Timeout` once `deadline` has passed even if more are waiting: a guest that never stops
/// printing must not carry a wait past its end.
fn recv_before(
    replies: &mpsc::Receiver<Reply>,
    deadline: Instant,
) -> std::result::Result<Reply, mpsc::RecvTimeoutError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(mpsc::RecvTimeoutError::Timeout);
    }
    replies.recv_timeout(left)
}

/// A reply's name for a diagnostic: its bytes are the job's.
fn reply_kind(reply: &Reply) -> &'static str {
    match reply {
        Reply::Ready { .. } => "Ready",
        Reply::Done => "Done",
        Reply::Failed { .. } => "Failed",
        Reply::Data(_) => "Data",
        Reply::End => "End",
        Reply::Output { .. } => "Output",
        Reply::Exited { .. } => "Exited",
        Reply::OomKills(_) => "OomKills",
        Reply::Idle(_) => "Idle",
    }
}

struct DataOut<'a> {
    client: &'a Client,
    buf: Vec<u8>,
}

impl Write for DataOut<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = bytes.len().min(agent::CHUNK - self.buf.len());
        self.buf.extend_from_slice(&bytes[..n]);
        if self.buf.len() == agent::CHUNK {
            self.flush()?;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let data = Request::Data(std::mem::take(&mut self.buf));
            self.client
                .send(&data)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        Ok(())
    }
}

struct DataIn<'a> {
    replies: &'a mpsc::Receiver<Reply>,
    buf: Vec<u8>,
    pos: usize,
    /// How long the guest may still keep the worker waiting. Only bytes earn more of it: one that sends a little now
    /// and then would hold the job's place for days.
    patience: Duration,
    ended: bool,
    failed: Option<String>,
}

impl Read for DataIn<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.buf.len() {
            return Ok(self.copy(out));
        }
        while self.pos == self.buf.len() {
            if self.ended {
                return Ok(0);
            }
            let asked = Instant::now();
            let reply = recv_before(self.replies, asked + self.patience);
            self.patience = self.patience.saturating_sub(asked.elapsed());
            match reply {
                Ok(Reply::Data(bytes)) => {
                    let earned = bytes.len() as u64 * 1000 / LEAST_STREAM_RATE;
                    self.patience =
                        (self.patience + Duration::from_millis(earned)).min(CONTROL_TIMEOUT);
                    self.buf = bytes;
                    self.pos = 0;
                }
                Ok(Reply::End) => self.ended = true,
                Ok(Reply::Failed { message }) => {
                    self.failed = Some(message);
                    self.ended = true;
                }
                Ok(Reply::Output { .. } | Reply::Exited { .. }) => continue,
                Ok(other) => {
                    return Err(io::Error::other(format!(
                        "expected Data, got {}",
                        reply_kind(&other)
                    )));
                }
                Err(_) => return Err(io::Error::other(STOPPED_SENDING)),
            }
        }
        Ok(self.copy(out))
    }
}

impl DataIn<'_> {
    fn copy(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        n
    }
}

/// The most one [`Vm::deliver_secret_file`] carries: with its archive framing it stays inside one data chunk.
const MAX_SECRET_FILE_BYTES: usize = agent::CHUNK - 4096;
/// Bytes the guest may stream beyond its declared disk: tar headers and padding, and the end of the archive.
const STREAM_SLACK: u64 = 64 << 20;

/// What a guest may stream in one sync: what fits on its scratch disk, the headers of the smallest files that can
/// fill it (512 bytes, and [`archive::TIME_RECORD_BYTES`] for the time, per 4 KiB block) and the slack. A sparse
/// file, a hard-linked file archived once per link, or a stream that never ends all pass the disk but not this.
fn stream_budget(scratch_bytes: u64) -> u64 {
    scratch_bytes
        .saturating_add(scratch_bytes / 8 * 3)
        .saturating_add(STREAM_SLACK)
}

/// The names a guest may list as touched; past it every source counts as new. Each one is looked up.
const MAX_TOUCHED_BYTES: u64 = 64 << 20;

/// Hands `each` the names in a list where a NUL byte ends every one, and fails after `max` bytes of them.
fn names_of(list: &mut impl BufRead, max: u64, each: &mut dyn FnMut(&[u8])) -> io::Result<()> {
    let mut list = list.take(max);
    let mut name = Vec::new();
    loop {
        name.clear();
        let longest = libc::PATH_MAX as u64;
        if (&mut list).take(longest).read_until(0, &mut name)? == 0 {
            break;
        }
        match name.split_last() {
            Some((0, name)) => each(name),
            _ => return Err(io::Error::other("not a list of names")),
        }
    }
    if list.limit() == 0 && !list.into_inner().fill_buf()?.is_empty() {
        return Err(io::Error::other("a list of too many names"));
    }
    Ok(())
}

/// Hands `each` everything below `root`, a directory before what it holds, with its name from there and whether it is a
/// directory.
fn walk(
    root: &Path,
    mut each: impl FnMut(PathBuf, bool, &fs::DirEntry) -> io::Result<()>,
) -> io::Result<()> {
    let mut unread = vec![PathBuf::from(".")];
    while let Some(dir) = unread.pop() {
        for entry in fs::read_dir(root.join(&dir))? {
            let entry = entry?;
            let name = dir.join(entry.file_name());
            let is_dir = entry.file_type()?.is_dir();
            if is_dir {
                unread.push(name.clone());
            }
            each(name, is_dir, &entry)?;
        }
    }
    Ok(())
}

const STREAM_EXCEEDED: &str = "the guest streamed more than its declared disk";
const STOPPED_SENDING: &str = "the guest agent stopped sending";

/// A stream that ends with an error once `cancel` is set.
struct Cancelable<'a, R> {
    stream: R,
    cancel: &'a AtomicBool,
    until: Instant,
}

impl<R: Read> Read for Cancelable<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(io::Error::other("canceled"));
        }
        if Instant::now() >= self.until {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.read(out)
    }
}

/// A reader that fails once more than `left` bytes have come through it.
struct Capped<R> {
    inner: R,
    left: u64,
    exceeded: bool,
}

impl<R> Capped<R> {
    fn new(inner: R, left: u64) -> Self {
        Capped {
            inner,
            left,
            exceeded: false,
        }
    }
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            // The budget is spent: only the end of the stream is acceptable now.
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => {
                    self.exceeded = true;
                    Err(io::Error::new(io::ErrorKind::FileTooLarge, STREAM_EXCEEDED))
                }
            };
        }
        let room = usize::try_from(self.left).unwrap_or(usize::MAX);
        let want = out.len().min(room);
        let n = self.inner.read(&mut out[..want])?;
        self.left -= n as u64;
        Ok(n)
    }
}

/// Why a cache did not come. Only words and the system's error number are taken from `error`: it can quote the guest.
fn not_copied(error: &Error, late: bool) -> NotCopied {
    if late {
        return NotCopied::Late;
    }
    let error = match error {
        // The guest agent says what its system told it at the end of its message.
        Error::Runtime(message) => {
            let number = message.rsplit_once("(os error ").and_then(|(_, rest)| {
                let digits = rest.trim_end().strip_suffix(')')?;
                digits.parse().ok()
            });
            return match message.starts_with(JOB_ROOT) {
                true => NotCopied::Unread(number),
                false => NotCopied::Lost,
            };
        }
        Error::Io(error) => error,
        _ => return NotCopied::Lost,
    };
    match error.kind() {
        io::ErrorKind::FileTooLarge if error.to_string() == STREAM_EXCEEDED => {
            return NotCopied::TooLarge;
        }
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => return NotCopied::NoSpace,
        _ => {}
    }
    let refused = error.get_ref().and_then(|e| e.downcast_ref());
    match refused {
        Some(archive::Refused { entry, .. }) => NotCopied::Refused(entry, error.kind()),
        None if error.to_string() == STOPPED_SENDING => NotCopied::Lost,
        None => NotCopied::Garbled,
    }
}

/// Unpacks a tar stream into `host` and reads the stream to its end so the next request starts on a frame
/// boundary, taking at most `*budget` bytes from it; the bytes taken are subtracted. Every entry costs at least
/// its 512-byte header, so the budget bounds the entry count and the length of the names as well as the data
/// written. Past the budget the result is `ErrorKind::FileTooLarge` whatever the unpacker made of the cut stream.
fn unpack_bounded(source: impl Read, host: &Path, budget: &mut u64, layer: bool) -> io::Result<()> {
    let mut capped = Capped::new(source, *budget);
    let unpacked = if layer {
        archive::unpack_layer(&mut capped, host)
    } else {
        archive::unpack(&mut capped, host)
    };
    let drained = io::copy(&mut capped, &mut io::sink());
    *budget = capped.left;
    if capped.exceeded {
        return Err(io::Error::new(io::ErrorKind::FileTooLarge, STREAM_EXCEEDED));
    }
    drained?;
    unpacked
}

/// How a VM's guest came up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// Booted from the kernel.
    Cold,
    /// Restored from a snapshot of a booted guest of the same shape.
    Restored,
}

impl Start {
    /// The mode as logs and records spell it.
    pub fn as_str(self) -> &'static str {
        match self {
            Start::Cold => "cold",
            Start::Restored => "restored",
        }
    }
}

/// What a guest runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum System {
    Linux,
    Windows,
}

impl System {
    /// What a job that asked for `memory` bytes is counted as when its VM is sized.
    pub(crate) fn counted(self, memory: u64) -> u64 {
        match self {
            System::Linux => memory,
            System::Windows => memory.saturating_add(memory::WINDOWS),
        }
    }
}

/// What the start of a VM decided and measured, for diagnostics and for the warm-start measurements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartReport {
    pub mode: Start,
    /// Monotonic time from the start of the VMM until the guest agent was ready for the workspace (for a restore:
    /// clone, load, connect and resume).
    pub ready_ns: u64,
    /// Why a warm start was not used and the next one may not be either, or why it failed. Absent when the snapshot
    /// just was not there yet.
    pub fallback: Option<String>,
    /// The memory bounds the VM's scope really has, when they are not the worker's.
    pub other_bounds: Option<String>,
    /// Why the caches were copied into the guest instead of shown to it on a drive.
    pub caches_copied: Option<String>,
}

/// Connections that a copy into a guest may use. More than this were no faster.
const MAX_PUT_STREAMS: u32 = 4;
/// What one connection carries before another one is worth opening.
const STREAM_WEIGHT: u64 = 32 << 20;
/// The bytes that take as long as making one file.
const FILE_WEIGHT: u64 = 64 << 10;
/// Files that wait for one connection.
const PUT_QUEUE: usize = 256;

/// A directory of the host that the guest got a copy of and may change.
struct Writable {
    /// Where the copy is.
    root: String,
    host: PathBuf,
    /// The sealed tree the guest has it from, when `host` takes only what the job changes.
    lower: Option<PathBuf>,
}

/// Where a directory of the job lies in its workspace.
fn in_workspace(container: &str) -> Option<&str> {
    container.strip_prefix(WORKSPACE_MOUNT)?.strip_prefix('/')
}

/// A running job VM; the counterpart of [`crate::podman::Container`].
pub struct Vm {
    attempt: AttemptId,
    system: System,
    dir: PathBuf,
    /// The systemd scope the VM runs in (`unit_name`), stopped on destroy.
    unit: String,
    /// The guest image this VM booted, for the attempt's summary.
    guest: GuestImageRecord,
    start: StartReport,
    child: Mutex<Child>,
    _relief: Option<Relief>,
    console: Console,
    client: Client,
    env: Vec<(String, String)>,
    user: String,
    next_id: AtomicU32,
    /// Writable mounts: their guest path and the host directory they come back to.
    writable: Vec<Writable>,
    /// What one sync may take from the guest's stream ([`stream_budget`]).
    stream_budget: u64,
    /// The drive with the caches the guest is shown.
    drive: Option<drive::Drive>,
    /// Keeps image GC off this VM's root file system until the VM is gone.
    _images: [Option<Arc<ImageLease>>; 2],
    /// Set once the scope is confirmed stopped.
    stopped: AtomicBool,
    /// Set once the directory is removed too, so dropping the handle is then a no-op.
    gone: AtomicBool,
}

impl std::fmt::Debug for Vm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vm")
            .field("attempt", &self.attempt)
            .finish_non_exhaustive()
    }
}

/// A VM start in progress: everything the cold boot, the snapshot build and the restore share.
struct Plan<'a> {
    root: &'a Path,
    setup: &'a Setup,
    guest: &'a GuestImage,
    /// Whose the snapshots are.
    image_key: &'a str,
    /// The Docker engine's image, for a job that asks for one.
    engine: Option<&'a GuestImage>,
    /// A Linux guest's.
    initrd: Option<&'a Path>,
    limits: Limits,
    /// What the job may reach. A Windows guest has a network without egress too, for its agent.
    network: Network,
    shape: snapshot::Shape,
    /// Where the drive with the caches is made, when there is to be one.
    caches: Option<&'a Path>,
    /// The attempt's VM directory and the scope its VMM runs in.
    dir: &'a Path,
    unit: &'a str,
    disk: Disk,
    cancel: &'a AtomicBool,
}

impl Plan<'_> {
    /// The nftables rules of a VM with a network.
    fn rules(&self) -> Result<Option<String>> {
        if !self.shape.net {
            return Ok(None);
        }
        let mut policy = match &self.network {
            Network::Egress(guard) => {
                let host = net::host_addresses()
                    .map_err(|e| Error::Preparation(format!("the host's addresses: {e}")))?;
                net::Policy::new(&host, guard)
            }
            // A template never runs a job either.
            _ => net::Policy::new(&[], &net::Guard::default()),
        };
        if self.shape.system == System::Windows {
            policy = policy.with_agent();
        }
        if !self.network.is_egress() {
            policy = policy.without_egress();
        }
        Ok(Some(policy.guest_rules()))
    }

    /// Prepares the way to the agent of a guest without vsock. One that is `booted` has the agent of its image, while a
    /// snapshot was made with this worker's.
    fn open_door(&self, dir: &Path, keyed: bool, booted: bool) -> Result<()> {
        if self.shape.system == System::Windows {
            let agent = self.setup.guest_agent.as_deref().filter(|_| booted);
            let agent = agent.map(fs::read).transpose()?;
            door::open(dir, keyed, agent.map(Into::into))?;
        }
        Ok(())
    }

    /// A disk for a guest that nobody used before.
    fn new_scratch(&self, dir: &Path) -> Result<()> {
        let path = dir.join(snapshot::SCRATCH);
        match self.shape.system {
            System::Linux => scratch_disk(&path, self.shape.scratch_bytes),
            System::Windows if self.disk == Disk::Image => {
                Ok(fs::hard_link(&self.guest.rootfs, &path)?)
            }
            System::Windows => {
                let bytes = self.shape.scratch_bytes;
                Ok(qcow2::create(&path, bytes, JAIL_IMAGE, qcow2::Below::Raw)?)
            }
        }
    }

    /// The disk of the snapshot for this attempt alone.
    fn copy_scratch(&self, snap: &snapshot::Snapshot) -> Result<()> {
        let path = self.dir.join(snapshot::SCRATCH);
        match self.shape.system {
            System::Linux => Ok(snapshot::clone_file(&snap.scratch, &path)?),
            System::Windows => {
                let below = format!("{JAIL_SNAPSHOT}/{}", snapshot::SCRATCH);
                let bytes = self.shape.scratch_bytes;
                Ok(qcow2::create(&path, bytes, &below, qcow2::Below::Overlay)?)
            }
        }
    }

    /// Starts the VMM in its scope, in a chroot that is `dir` with the kernel, the initramfs, the guest image and
    /// (for a restore) the directory `snapshot` bound in, and that of the drive with its `caches`; `tap` is the rules of
    /// a VM with a tap and whether it also gets an uplink.
    #[allow(clippy::too_many_arguments)]
    fn spawn(
        &self,
        dir: &Path,
        unit: &str,
        limits: Limits,
        snapshot: Option<&Path>,
        caches: Option<&Path>,
        tap: Option<(&str, bool)>,
        args: &[OsString],
    ) -> Result<Vmm> {
        if self.setup.monitor.shares_caches() {
            fs::write(dir.join("empty.vmdk"), drive::empty())?;
        }
        net::install(
            dir,
            tap.map(|(rules, _)| rules),
            tap.is_some_and(|(_, uplink)| uplink),
        )?;
        let mut binds = vec![
            net::Bind::file(self.setup.monitor.program(), net::VMM),
            net::Bind::file(&self.setup.kernel, "kernel"),
            net::Bind::read_only(&self.guest.rootfs, "image.ext4"),
            net::Bind::device("/dev/kvm"),
        ];
        if let Some(initrd) = self.initrd {
            binds.push(net::Bind::file(initrd, "initrd"));
        }
        if let Some(engine) = self.engine {
            binds.push(net::Bind::read_only(&engine.rootfs, "engine.ext4"));
        }
        if tap.is_some() {
            binds.push(net::Bind::device("/dev/net/tun"));
        }
        for device in self.setup.monitor.devices() {
            binds.push(net::Bind::device(device));
        }
        if let Some(snapshot) = snapshot {
            binds.push(net::Bind::directory(snapshot, "snap"));
        }
        if let Some(caches) = caches {
            binds.push(net::Bind::sealed(caches, "caches"));
        }
        if self.shape.system == System::Windows {
            binds.push(net::Bind::file(&self.setup.agent, net::RELAY));
        }
        let (console, output) = Console::open()?;
        // Held by `systemd-run` until the launch script runs in the scope and lets go of its input. Killed before
        // that, this worker leaves a process no scope names yet ([`stop_vm`]).
        let launching = fs::File::open(net::launch_script(dir))?;
        launching.lock_shared()?;
        // The steps share a cgroup in the guest that is capped at what the job asked for ([`Request::MemoryLimit`]), so a
        // job that outgrows it is OOM-killed there and the agent stays able to say so. Out here only the files the
        // guest's disk is written to can fill the scope: Firecracker writes them through the page cache, which counts
        // to it. `MemoryHigh` makes the VMM wait for the disk instead of the kernel ending it.
        let job = self.shape.system.counted(self.limits.memory_bytes);
        let (high, max) = (memory::high_bytes(job), memory::reserved_bytes(job));
        let mut command = systemd_user("systemd-run");
        command
            .args(["--scope", "--quiet", "--collect", "--unit"])
            .arg(unit)
            .arg(format!("-pCPUQuota={}%", (limits.cpu_millis / 10).max(1)))
            .arg(format!("-pMemoryMax={max}"))
            .arg(format!("-pMemoryHigh={high}"))
            .args(["--", "/bin/sh"])
            .arg(net::launch_script(dir))
            .arg(dir)
            .args(binds.iter().flat_map(net::Bind::words))
            .arg("--")
            .args(args)
            .stdin(launching)
            .stdout(output.try_clone()?)
            .stderr(output);
        let child = command
            .spawn()
            .map_err(|e| Error::Preparation(format!("{}: {e}", self.setup.monitor.name())))?;
        Ok(Vmm {
            child,
            console,
            ended_well: false,
        })
    }

    /// Connects to the guest agent of a VMM just started in `dir`; a VMM that ends or a cancel stops the wait
    /// and the VM with it.
    fn await_agent(&self, vmm: &mut Vmm, dir: &Path, unit: &str) -> Result<Client> {
        let deadline = Instant::now() + boot_limit(self.shape.system, self.disk);
        let client = connect(&dir.join("vsock.sock"), deadline, &mut || {
            matches!(vmm.child.try_wait(), Ok(None)) && !self.cancel.load(Ordering::Acquire)
        });
        client.map_err(|e| {
            vmm.ended_well = matches!(vmm.child.try_wait(), Ok(Some(ended)) if ended.success());
            kill_vmm(&mut vmm.child, unit);
            if self.cancel.load(Ordering::Acquire) {
                return canceled_start();
            }
            Error::Preparation(format!("{e}; console: {}", vmm.console.tail()))
        })
    }

    /// Waits until the guest's Docker engine answers, when it has one.
    fn await_engine(&self, client: &Client) -> Result<()> {
        if self.engine.is_none() {
            return Ok(());
        }
        client.send(&Request::Engine)?;
        client.expect_done_within("Docker engine", ENGINE_TIMEOUT)
    }

    /// The cold boot: the pinned kernel, the initramfs, the image and a fresh scratch disk.
    fn cold(&self) -> Result<(Vmm, Client)> {
        self.new_scratch(self.dir)?;
        let rules = self.rules()?;
        let mut restarts = 0;
        let (mut vmm, client) = loop {
            self.open_door(self.dir, true, true)?;
            let args = self
                .setup
                .monitor
                .boot(self.dir, &self.shape, self.disk, false)?;
            let mut vmm = self.spawn(
                self.dir,
                self.unit,
                self.limits,
                None,
                self.caches,
                rules.as_deref().map(|r| (r, self.network.is_egress())),
                &args,
            )?;
            match self.await_agent(&mut vmm, self.dir, self.unit) {
                Ok(client) => break (vmm, client),
                // After some updates Windows starts once more before anybody can sign in, and the monitor ends with every
                // restart. What the machine wrote is on its disk, and the next one goes on from there.
                Err(_)
                    if self.shape.system == System::Windows
                        && self.disk != Disk::Disposable
                        && restarts < WINDOWS_RESTARTS
                        && !self.cancel.load(Ordering::Acquire)
                        && vmm.ended_well =>
                {
                    restarts += 1;
                    stop_unit(OsStr::new(SYSTEMCTL), self.unit)?;
                    clear_but_disk(self.dir)?;
                }
                Err(error) => return Err(error),
            }
        };
        if let Err(e) = self.await_engine(&client) {
            kill_vmm(&mut vmm.child, self.unit);
            return Err(e);
        }
        Ok((vmm, client))
    }

    /// The warm start. `Ok(None)` when there is no snapshot and the VM should boot cold; `wanted` is then the snapshot to
    /// make for the next one, unless a build of it failed lately or the disk has no room.
    fn warm(
        &self,
        report: &mut StartReport,
        wanted: &mut Option<templates::Template>,
    ) -> Result<Option<(Vmm, Client)>> {
        let mut rootfs_id = snapshot::file_identity(&self.guest.rootfs)?;
        if let Some(engine) = self.engine {
            rootfs_id = format!("{rootfs_id}+{}", snapshot::file_identity(&engine.rootfs)?);
        }
        let basis = self.setup.basis(self.initrd)?;
        let name = snapshot::name(
            self.image_key,
            &rootfs_id,
            &basis,
            &self.shape,
            &self.setup.monitor.boot_args(&self.shape),
        );
        let Some(snap) = snapshot::open(self.root, &name) else {
            if let Some(why) = snapshot::recently_failed(&name) {
                report.fallback = Some(format!("building the snapshot failed lately: {why}"));
            } else if !snapshot::leaves_room(
                crate::spool::free_bytes(self.root),
                self.setup.monitor.expected_bytes(self.shape.mib),
            ) {
                report.fallback = Some("a snapshot would take the disk space jobs need".into());
            } else {
                // Asked for all the same: by the time it is made, another job may have ended.
                report.fallback = templates::short_of_memory(
                    self.root,
                    templates::taken(&self.shape, &self.limits),
                );
                *wanted = Some(templates::Template {
                    root: self.root.to_owned(),
                    setup: self.setup.clone(),
                    guest: self.guest.clone(),
                    image_key: self.image_key.to_owned(),
                    engine: self.engine.cloned(),
                    initrd: self.initrd.map(Path::to_owned),
                    limits: self.limits,
                    shape: self.shape,
                    name,
                    basis,
                });
            }
            return Ok(None);
        };
        match self.restore(&snap) {
            Ok((mut vmm, _))
                if self.shape.system == System::Windows
                    && snapshot::file_identity(&self.guest.rootfs)? != rootfs_id =>
            {
                // A new image may have taken the place of the old one before the VMM opened it, and the memory of the one
                // over the disk of the other is a broken Windows.
                kill_vmm(&mut vmm.child, self.unit);
                Err(Error::Preparation(
                    "the image was replaced while the machine started".into(),
                ))
            }
            Ok(started) => Ok(Some(started)),
            Err(e) => {
                // A snapshot that cannot be restored is not tried again: the next attempt builds a new one.
                if !self.cancel.load(Ordering::Acquire) {
                    snapshot::remove(self.root, &name);
                }
                Err(e)
            }
        }
    }

    /// Boots a template VM of the shape in a VM directory of its own (so a crash leaves it to startup
    /// reconciliation like any VM), waits for its agent, pauses it and saves its state, memory and scratch disk.
    fn build_snapshot(&self, name: &str, basis: &str, builder: AttemptId) -> Result<()> {
        fs::create_dir_all(self.dir)?;
        let built = self.build_in(name, basis, builder);
        door::close(self.dir);
        // The template VM never outlives the build; its directory stays while its scope could still be running.
        if stop_unit(OsStr::new(SYSTEMCTL), self.unit).is_ok() {
            let _ = fs::remove_dir_all(self.dir);
        }
        built
    }

    fn build_in(&self, name: &str, basis: &str, builder: AttemptId) -> Result<()> {
        let (dir, unit) = (self.dir, self.unit);
        self.new_scratch(dir)?;
        // Each machine of the snapshot is claimed by its own attempt.
        self.open_door(dir, false, true)?;
        let args = self.setup.monitor.boot(dir, &self.shape, self.disk, true)?;
        // The template has the tap and the rules a VM of its shape has, but no uplink: it never runs a job.
        let rules = self.rules()?;
        let limits = Limits {
            cpu_millis: u32::try_from(self.shape.vcpus * 1000).unwrap_or(u32::MAX),
            ..self.limits
        };
        let mut vmm = self.spawn(
            dir,
            unit,
            limits,
            None,
            None,
            rules.as_deref().map(|r| (r, false)),
            &args,
        )?;
        let saved = (|| -> Result<()> {
            let client = self.await_agent(&mut vmm, dir, unit)?;
            // A restored guest then has an engine that runs already.
            self.await_engine(&client)?;
            if let Some(argv) = &self.setup.warm_up {
                self.warm_up(&client, argv)?;
            }
            // The snapshot holds no connection: the host side closes its own and the guest sees the end.
            client.close();
            thread::sleep(Duration::from_millis(20));
            // Before its first byte. Whoever cannot be held back does not write beside a job.
            crate::memory::write_in_pieces(vmm.child.id())?;
            self.setup.monitor.save(&vmm.child, dir)
        })();
        kill_vmm(&mut vmm.child, unit);
        saved?;
        stop_unit(OsStr::new(SYSTEMCTL), unit)?;
        if self.cancel.load(Ordering::Acquire) {
            return Err(canceled_start());
        }
        let staged = snapshot::staging(self.root, name, &builder.to_string())?;
        let _new = unwritten::note(&images_dir(self.root), name)?;
        let moved = (|| -> Result<()> {
            monitor::stage(&self.setup.monitor, dir, &staged)?;
            let vmm = self.setup.monitor.name();
            snapshot::publish(self.root, name, vmm, basis, &staged)?;
            Ok(())
        })();
        if moved.is_err() {
            let _ = fs::remove_dir_all(&staged);
        }
        moved
    }

    fn warm_up(&self, client: &Client, argv: &[String]) -> Result<()> {
        client.send(&Request::Exec(agent::Exec {
            id: 0,
            argv: argv.to_vec(),
            env: Vec::new(),
            workdir: "/".into(),
            root: JOB_ROOT.to_owned(),
            user: String::new(),
            tools: agent::Tools::default(),
        }))?;
        let deadline = Instant::now() + WARM_UP_TIMEOUT;
        let replies = client
            .replies
            .lock()
            .map_err(|_| Error::Runtime("agent reader".into()))?;
        loop {
            if self.cancel.load(Ordering::Acquire) {
                return Err(canceled_start());
            }
            let look_up = Instant::now() + Duration::from_millis(100);
            match recv_before(&replies, look_up.min(deadline)) {
                Ok(Reply::Exited { code: Some(0), .. }) => return Ok(()),
                Ok(Reply::Exited { code, .. }) => {
                    return Err(Error::Runtime(format!("the warm-up ended with {code:?}")));
                }
                Ok(_) => {}
                Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() < deadline => {}
                Err(_) => return Err(Error::Timeout("the warm-up of a machine")),
            }
        }
    }

    /// Restores a VM from `snap`: the snapshot's scratch disk cloned for this attempt, the image bound into its chroot, a VMM
    /// with no configuration that loads the snapshot, then the agent told the time and given fresh entropy.
    fn restore(&self, snap: &snapshot::Snapshot) -> Result<(Vmm, Client)> {
        self.copy_scratch(snap)?;
        self.open_door(self.dir, true, false)?;
        let args = self.setup.monitor.wait();
        let rules = self.rules()?;
        let mut vmm = self.spawn(
            self.dir,
            self.unit,
            self.limits,
            Some(&snap.dir),
            self.caches,
            rules.as_deref().map(|r| (r, self.network.is_egress())),
            &args,
        )?;
        let resumed = (|| -> Result<Client> {
            self.await_api(&mut vmm)?;
            self.setup.monitor.load(self.dir)?;
            let client = self.await_agent(&mut vmm, self.dir, self.unit)?;
            let mut entropy = vec![0u8; 64];
            fs::File::open("/dev/urandom")?.read_exact(&mut entropy)?;
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_err(|_| Error::Runtime("the clock is before the epoch".into()))?;
            client.send(&Request::Resume {
                entropy,
                realtime_ns: u64::try_from(now.as_nanos()).unwrap_or(u64::MAX),
            })?;
            client.expect_done("resume")?;
            // From here on, an engine that does not answer is the job's doing.
            self.await_engine(&client)?;
            Ok(client)
        })();
        match resumed {
            Ok(client) => Ok((vmm, client)),
            Err(e) => {
                kill_vmm(&mut vmm.child, self.unit);
                Err(e)
            }
        }
    }

    /// Starts the VM from a snapshot where there is one, else cold, and `wanted` is then the snapshot to make.
    fn launch(
        &self,
        report: &mut StartReport,
        wanted: &mut Option<templates::Template>,
    ) -> Result<(Vmm, Client)> {
        if self.setup.snapshots {
            match self.warm(report, wanted) {
                Ok(Some(started)) => {
                    report.mode = Start::Restored;
                    return Ok(started);
                }
                Ok(None) => {}
                Err(e) => {
                    if self.cancel.load(Ordering::Acquire) {
                        return Err(canceled_start());
                    }
                    // The same attempt boots cold in the same directory.
                    report.fallback = Some(format!("restoring the snapshot failed: {e}"));
                    stop_unit(OsStr::new(SYSTEMCTL), self.unit)?;
                    clear_dir(self.dir)?;
                }
            }
        }
        self.cold()
    }

    /// Waits for the restored VMM's API socket to accept a connection.
    fn await_api(&self, vmm: &mut Vmm) -> Result<()> {
        let api = self.dir.join("api.sock");
        let deadline = Instant::now() + RESTORE_TIMEOUT;
        loop {
            if fcapi::dial(&api).is_ok() {
                return Ok(());
            }
            if self.cancel.load(Ordering::Acquire) {
                return Err(canceled_start());
            }
            if !matches!(vmm.child.try_wait(), Ok(None)) {
                return Err(Error::Preparation(format!(
                    "the VMM ended before its API was up; console: {}",
                    vmm.console.tail()
                )));
            }
            if Instant::now() >= deadline {
                return Err(Error::Timeout("the API of the VMM"));
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
}

/// A drop-in for the scopes of the account goes before what `systemd-run` was told, and nothing else says so.
fn other_bounds(job: u64, high: &str, max: &str) -> Option<String> {
    // The kernel keeps whole pages.
    let same = |bound: u64, found: &str| {
        found
            .parse::<u64>()
            .is_ok_and(|found| found.abs_diff(bound) <= 64 << 10)
    };
    let (own_high, own_max) = (memory::high_bytes(job), memory::reserved_bytes(job));
    (!same(own_high, high) || !same(own_max, max)).then(|| {
        format!("memory.high {high} instead of {own_high}, memory.max {max} instead of {own_max}")
    })
}

/// What the launch script says of a VMM that ended: its exit code and how many processes of its scope the kernel killed
/// for memory.
fn lost_by(ended: &str) -> Option<&'static str> {
    let (code, killed) = ended.trim().split_once(' ')?;
    match (code, killed) {
        ("137", "0") => Some(
            "the virtual machine around the job was killed from outside. This is not the job's fault: run it again if it may run twice",
        ),
        // Of 143 it was something beside the VMM that the kernel killed, and systemd then ended the scope.
        ("137" | "143", _) if killed != "0" => Some(
            "Linux ended the virtual machine around the job because memory ran out on the worker. This is Sentinel's fault and not the job's, which can only fill the memory inside: run it again if it may run twice",
        ),
        _ => None,
    }
}

/// How long the launch script may take to say how the VMM ended, after the connection to the guest or the process that the
/// worker started is gone.
const END_PATIENCE: Duration = Duration::from_secs(10);

/// What the launch script in `dir` says of the end of its VMM.
fn ended(dir: &Path, patience: Duration) -> Option<String> {
    let deadline = Instant::now() + patience;
    loop {
        match fs::read_to_string(dir.join("ended")) {
            Ok(ended) => return Some(ended),
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Err(_) => return None,
        }
    }
}

/// How the end of a VMM is told: from outside, or with the last it said.
fn end_of(dir: &Path, console: &Console, status: std::process::ExitStatus) -> String {
    // The scope was ended, and what waits for the VMM in it may still be at its end.
    let terminated = status.signal() == Some(libc::SIGTERM) || status.code() == Some(143);
    let patience = if terminated {
        END_PATIENCE
    } else {
        Duration::ZERO
    };
    let lost = ended(dir, patience).and_then(|ended| lost_by(&ended));
    lost.map_or_else(
        || {
            format!(
                "the virtual machine around the job ended by itself; console: {}",
                console.tail()
            )
        },
        str::to_owned,
    )
}

/// What went wrong over a connection to the guest. One that broke because the VMM ended says nothing of that, so its end
/// is told instead.
fn blamed(error: Error, vmm: &Mutex<Child>, dir: &Path, console: &Console) -> Error {
    if !matches!(error, Error::Io(_) | Error::Runtime(_)) {
        return error;
    }
    // The connection ends before the process does.
    let until = Instant::now() + Duration::from_secs(1);
    loop {
        match vmm.lock().map(|mut vmm| vmm.try_wait()) {
            Ok(Ok(Some(status))) => return Error::Runtime(end_of(dir, console, status)),
            Ok(Ok(None)) if Instant::now() < until => thread::sleep(Duration::from_millis(20)),
            _ => return error,
        }
    }
}

/// Ends a VMM that failed or finished its work: the process, then its scope.
fn kill_vmm(child: &mut Child, unit: &str) {
    let _ = child.kill();
    let _ = child.wait();
    let _ = stop_unit(OsStr::new(SYSTEMCTL), unit);
}

impl Vm {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        root: &Path,
        setup: &Setup,
        worker: WorkerId,
        attempt: AttemptId,
        image: &str,
        limits: Limits,
        workspace: &Path,
        mounts: &[Mount],
        store: &Store,
        network: Network,
    ) -> Result<Vm> {
        Vm::start_canceled(
            root,
            setup,
            worker,
            attempt,
            image,
            None,
            limits,
            workspace,
            mounts,
            store,
            network,
            &AtomicBool::new(false),
        )
    }

    /// Starts the VM; `cancel` (set by a cancel, a lease loss or a shutdown) ends an image build or a boot in
    /// progress and removes what the start made, so no VM outlives the attempt that asked for it.
    #[allow(clippy::too_many_arguments)]
    pub fn start_canceled(
        root: &Path,
        setup: &Setup,
        _worker: WorkerId,
        attempt: AttemptId,
        image: &str,
        engine: Option<&str>,
        limits: Limits,
        workspace: &Path,
        mounts: &[Mount],
        store: &Store,
        network: Network,
        cancel: &AtomicBool,
    ) -> Result<Vm> {
        if cancel.load(Ordering::Acquire) {
            return Err(canceled_start());
        }
        // The directory exists from here to destroy, so a cancel or lease loss that arrives during the image
        // build or the boot finds this VM by name and stops it.
        let dir = vm_dir(root, attempt);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let started = (|| {
            let guest = guest_image_canceled(root, image, store, cancel)?;
            // Public, so it is in the store every tenant shares, wherever the job's own image is.
            let engine = engine
                .map(|engine| guest_image_canceled(root, engine, &Store::Shared, cancel))
                .transpose()?;
            let initrd = initramfs(root, setup)?;
            let shape = snapshot::Shape {
                system: System::Linux,
                vcpus: u64::from(limits.cpu_millis.div_ceil(1000).max(1)),
                mib: (memory::guest_bytes(limits.memory_bytes) >> 20).max(128),
                scratch_bytes: limits.disk_bytes.max(1 << 30),
                net: network.is_egress(),
                engine: engine.is_some(),
            };
            Vm::boot(
                root,
                setup,
                attempt,
                &image_key(store, image),
                guest,
                engine,
                Some(&initrd),
                shape,
                limits,
                workspace,
                mounts,
                network,
                Disk::AsItIs,
                cancel,
                &dir,
            )
        })();
        started.map_err(|error| undo_start(OsStr::new(SYSTEMCTL), root, attempt, error))
    }

    #[allow(clippy::too_many_arguments)]
    fn boot(
        root: &Path,
        setup: &Setup,
        attempt: AttemptId,
        image_key: &str,
        guest: GuestImage,
        engine: Option<GuestImage>,
        initrd: Option<&Path>,
        shape: snapshot::Shape,
        limits: Limits,
        workspace: &Path,
        mounts: &[Mount],
        network: Network,
        disk: Disk,
        cancel: &AtomicBool,
        dir: &Path,
    ) -> Result<Vm> {
        if cancel.load(Ordering::Acquire) {
            return Err(canceled_start());
        }
        let unit = unit_name(root, attempt);
        let (shown, copied): (Vec<&Mount>, Vec<&Mount>) = mounts
            .iter()
            .partition(|mount| mount.overlay.is_some() && setup.monitor.shares_caches());
        // Beside the workspace, because it links to the cached files, and gone with it.
        let links =
            (!shown.is_empty()).then(|| crate::workspace::overlays_beside(workspace).join("drive"));
        if let Some(links) = &links {
            crate::workspace::remove_tree(links)?;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(links)?;
        }
        let plan = Plan {
            root,
            setup,
            guest: &guest,
            image_key,
            engine: engine.as_ref(),
            initrd,
            limits,
            shape,
            network,
            caches: links.as_deref(),
            dir,
            unit: &unit,
            disk,
            cancel,
        };
        let began = Instant::now();
        let mut report = StartReport {
            mode: Start::Cold,
            ready_ns: 0,
            fallback: None,
            other_bounds: None,
            caches_copied: None,
        };
        let (views, own): (Vec<&Mount>, Vec<&Mount>) = shown
            .iter()
            .partition(|mount| in_workspace(&mount.container).is_some());
        let lay = || {
            let mut places: Vec<drive::Place<'_>> = Vec::with_capacity(shown.len());
            for (index, mount) in own.iter().enumerate() {
                places.push((index.to_string(), &mount.overlay.as_ref()?.lower));
            }
            for mount in &views {
                let name = format!("workspace/{}", in_workspace(&mount.container)?);
                places.push((name, &mount.overlay.as_ref()?.lower));
            }
            let room = plan.limits.disk_bytes;
            Some(drive::lay(links.as_deref()?, &places, room, cancel))
        };
        let mut wanted = None;
        // Beside the boot, which does not need it yet.
        let (started, laid) = thread::scope(|scope| {
            let laid = scope.spawn(lay);
            let started = plan.launch(&mut report, &mut wanted);
            let failed = |_| Some(Err(io::Error::other("the drive could not be made")));
            (started, laid.join().unwrap_or_else(failed))
        });
        let (vmm, client) = started?;
        let (drive, copied) = match laid {
            Some(Err(e)) => {
                report.caches_copied = Some(e.to_string());
                (None, mounts.iter().collect())
            }
            Some(Ok(drive)) => (Some(drive), copied),
            None => (None, copied),
        };
        report.ready_ns = u64::try_from(began.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let mut relief = None;
        if let Some(scope) = crate::podman::cgroup_of(vmm.child.id() as i32) {
            let bound = |name| fs::read_to_string(scope.join(name)).unwrap_or_default();
            let job = shape.system.counted(limits.memory_bytes);
            report.other_bounds =
                other_bounds(job, bound("memory.high").trim(), bound("memory.max").trim());
            // Best effort: only a VMM that holds more than it ever should has any use for it.
            relief = Relief::start(&scope, memory::high_bytes(job)).ok();
        }
        let mut vm = Vm {
            attempt,
            system: shape.system,
            dir: dir.to_path_buf(),
            unit,
            guest: guest.record,
            start: report,
            child: Mutex::new(vmm.child),
            _relief: relief,
            console: vmm.console,
            client,
            env: guest.env,
            user: guest.user,
            next_id: AtomicU32::new(1),
            writable: Vec::new(),
            stream_budget: stream_budget(limits.disk_bytes.max(1 << 30)),
            drive,
            _images: [Some(guest.lease), engine.map(|engine| engine.lease)],
            stopped: AtomicBool::new(false),
            gone: AtomicBool::new(false),
        };
        let prepared = (|| -> Result<()> {
            vm.client.send(&Request::MemoryLimit {
                bytes: limits.memory_bytes,
            })?;
            vm.client.expect_done("memory limit")?;
            if disk == Disk::Disposable {
                vm.client.send(&Request::Disposable)?;
                vm.client.expect_done("disk")?;
            }
            if let Some(drive) = &vm.drive {
                vm.put_drive(drive, &own, !views.is_empty())?;
            }
            vm.client.put_dir(
                workspace,
                &guest_path(WORKSPACE_MOUNT),
                &[sentinel_cache::attach::PRIVATE_DIR],
            )?;
            let trees = copied.iter().map(|mount| {
                let host = mount.overlay.as_ref().map_or(&mount.host, |o| &o.lower);
                (guest_path(&mount.container), host.as_path())
            });
            vm.put_trees(&trees.collect::<Vec<_>>(), limits.cpu_millis.div_ceil(1000))?;
            for mount in mounts {
                let root = guest_path(&mount.container);
                if mount.overlay.is_some() {
                    vm.client.note(&root)?;
                }
                if !mount.read_only {
                    vm.writable.push(Writable {
                        root,
                        host: mount.host.clone(),
                        lower: mount.overlay.as_ref().map(|overlay| overlay.lower.clone()),
                    });
                }
            }
            if cancel.load(Ordering::Acquire) {
                return Err(canceled_start());
            }
            Ok(())
        })();
        if let Err(e) = prepared {
            let e = match cancel.load(Ordering::Acquire) {
                true => e,
                false => vm.blamed(e),
            };
            return Err(e);
        }
        // Only now, so that this VM's own start does not share the disk and the processors with it.
        if let Some(template) = wanted {
            templates::order(template);
        }
        Ok(vm)
    }

    /// Has the guest find `drive` where the empty one was and show the caches `shown` from it, and with `workspace` those that
    /// lie there.
    fn put_drive(&self, drive: &drive::Drive, shown: &[&Mount], workspace: bool) -> Result<()> {
        fcapi::call(
            &self.dir.join("api.sock"),
            "PATCH",
            "/drives/caches",
            Some(&serde_json::json!({
                "drive_id": "caches",
                "path_on_host": format!("{JAIL_CACHES}/{}", drive::DESCRIPTOR),
            })),
            CONTROL_TIMEOUT,
        )?;
        self.client.send(&Request::Caches {
            sectors: drive.sectors,
            paths: shown
                .iter()
                .map(|mount| guest_path(&mount.container))
                .collect(),
            workspace,
        })?;
        self.client.expect_done("caches")
    }

    /// Whether what the guest was shown of its caches is still what was sealed.
    pub fn caches_are_sound(&self) -> bool {
        self.drive.as_ref().is_none_or(drive::Drive::is_sound)
    }

    /// Copies each directory of the host below its guest path. One connection keeps one processor busy at each end, so
    /// what is large goes over several, at most `cpus`. The files are handed out while they are found: a cache can have
    /// a million of them.
    fn put_trees(&self, trees: &[(String, &Path)], cpus: u32) -> Result<()> {
        let most = cpus.clamp(1, MAX_PUT_STREAMS) as usize;
        let carry = |client: &Client, queue: mpsc::Receiver<(usize, PathBuf)>| -> Result<()> {
            let mut next = queue.recv().ok();
            while let Some((tree, name)) = next.take() {
                let (root, host) = &trees[tree];
                client.put(root, |packer| {
                    packer.append(&name, &host.join(&name))?;
                    for (at, name) in &queue {
                        if at != tree {
                            next = Some((at, name));
                            break;
                        }
                        packer.append(&name, &host.join(&name))?;
                    }
                    Ok(())
                })?;
            }
            Ok(())
        };
        thread::scope(|scope| {
            let mut streams: Vec<(u64, mpsc::SyncSender<_>)> = Vec::with_capacity(most);
            let mut ends = Vec::with_capacity(most);
            let mut total = 0;
            let mut hand_out = |tree: usize, name: PathBuf, meta: &fs::Metadata| {
                let weight = meta.len() + FILE_WEIGHT;
                total += weight;
                // All names of one file take the same way, so that it stays one.
                let linked = (meta.nlink() > 1).then(|| meta.ino() as usize % most);
                let wanted = linked.map_or(total / STREAM_WEIGHT, |at| at as u64);
                while streams.len() < most && streams.len() as u64 <= wanted {
                    let (to, queue) = mpsc::sync_channel(PUT_QUEUE);
                    let own = streams.is_empty();
                    streams.push((0, to));
                    let carry = &carry;
                    ends.push(scope.spawn(move || {
                        if own {
                            return carry(&self.client, queue);
                        }
                        let deadline = Instant::now() + CONTROL_TIMEOUT;
                        let client = connect(&self.dir.join("vsock.sock"), deadline, &mut || {
                            let child = self.child.lock();
                            child.is_ok_and(|mut child| matches!(child.try_wait(), Ok(None)))
                        })?;
                        carry(&client, queue)
                    }));
                }
                let least = || (0..streams.len()).min_by_key(|at| streams[*at].0);
                let at = linked.or_else(least).unwrap_or(0);
                streams[at].0 += weight;
                let sent = streams[at].1.send((tree, name));
                // Its own error says more, and comes first below.
                sent.map_err(|_| io::Error::other("a copy into the guest ended early"))
            };
            let walked = trees.iter().enumerate().try_for_each(|(tree, (_, host))| {
                walk(host, |name, is_dir, entry| match is_dir {
                    true => Ok(()),
                    false => hand_out(tree, name, &entry.metadata()?),
                })
            });
            drop(streams);
            for end in ends {
                end.join()
                    .unwrap_or_else(|_| Err(Error::Runtime("a copy into the guest".into())))?;
            }
            walked.map_err(Error::Io)
        })?;
        // Last, because every file put into a directory renews its time. The files have made those they are in.
        trees.iter().try_for_each(|(root, host)| {
            self.client.put(root, |packer| {
                packer.append(Path::new("."), host)?;
                walk(host, |name, is_dir, entry| match is_dir {
                    true => packer.append(&name, &entry.path()).map(drop),
                    false => Ok(()),
                })
            })
        })
    }

    pub fn start_report(&self) -> &StartReport {
        &self.start
    }

    /// The guest image this VM booted: the pinned digest, for the attempt's provenance.
    pub fn guest_image(&self) -> &GuestImageRecord {
        &self.guest
    }

    pub fn attempt(&self) -> AttemptId {
        self.attempt
    }

    pub fn exec(&self, step: &StepCommand, extra: &[(String, String)]) -> Result<Exit> {
        self.exec_streaming(step, extra, &agent::Tools::default(), None)
    }

    pub fn exec_streaming(
        &self,
        step: &StepCommand,
        extra: &[(String, String)],
        tools: &agent::Tools,
        sink: Option<process::Sink>,
    ) -> Result<Exit> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        // The image's environment, then the step's, then the worker's, each overriding the one before.
        let mut env: Vec<(String, String)> = Vec::new();
        for (k, v) in self.env.iter().chain(&step.env).chain(extra) {
            match env.iter_mut().find(|(name, _)| name == k) {
                Some(slot) => slot.1 = v.clone(),
                None => env.push((k.clone(), v.clone())),
            }
        }
        if let Some((name, script)) = &step.script {
            self.client.put(&guest_path(SCRIPT_DIR), |packer| {
                packer.append_bytes(Path::new(name), script.as_bytes(), 0o644)
            })?;
        }
        let workdir = match &step.workdir {
            Some(dir) => format!("{WORKSPACE_MOUNT}/{dir}"),
            None => WORKSPACE_MOUNT.to_owned(),
        };
        self.client.send(&Request::Exec(agent::Exec {
            id,
            argv: step.argv.clone(),
            env,
            workdir,
            root: JOB_ROOT.to_owned(),
            user: self.user.clone(),
            tools: tools.clone(),
        }))?;
        let deadline = Instant::now() + Duration::from_secs(step.timeout_secs.max(1));
        let (mut stdout, mut stderr) = (process::Tail::new(), process::Tail::new());
        let replies = self
            .client
            .replies
            .lock()
            .map_err(|_| Error::Runtime("agent reader".into()))?;
        loop {
            match recv_before(&replies, deadline) {
                Ok(Reply::Output {
                    id: of,
                    stream,
                    bytes,
                }) if of == id => {
                    let which = match stream {
                        agent::Stream::Stdout => sentinel_protocol::logs::Stream::Stdout,
                        agent::Stream::Stderr => sentinel_protocol::logs::Stream::Stderr,
                    };
                    if let Some(sink) = &sink {
                        sink(which, &bytes);
                    }
                    match stream {
                        agent::Stream::Stdout => stdout.push(&bytes),
                        agent::Stream::Stderr => stderr.push(&bytes),
                    }
                }
                Ok(Reply::Exited {
                    id: of,
                    code,
                    signal,
                }) if of == id => {
                    return Ok(Exit {
                        code,
                        signal,
                        timed_out: false,
                        stdout: stdout.into_bytes(),
                        stderr: stderr.into_bytes(),
                    });
                }
                Ok(_) => continue,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    drop(replies);
                    // The answer is read here, where it belongs. Without one the connection is over, and what
                    // comes next says so.
                    let _ = self
                        .client
                        .send(&Request::SignalAll {
                            signal: libc::SIGKILL,
                        })
                        .and_then(|()| self.client.expect_done("stop the step"));
                    return Ok(Exit {
                        code: None,
                        signal: None,
                        timed_out: true,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    });
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(Error::Runtime(format!(
                        "the guest agent closed the connection; console: {}",
                        self.console.tail()
                    )));
                }
            }
        }
    }

    /// See the function of this name. A VM that this worker stopped is not to blame for anything.
    fn blamed(&self, error: Error) -> Error {
        if self.stopped.load(Ordering::Acquire) {
            return error;
        }
        blamed(error, &self.child, &self.dir, &self.console)
    }

    /// Why the VM is gone when nobody here ended it: somebody or the kernel killed the VMM, which nothing inside the
    /// guest can do. `None` for a VM that runs or that ended by itself. For a step that could not be run.
    pub fn lost(&self) -> Option<&'static str> {
        ended(&self.dir, END_PATIENCE).and_then(|ended| lost_by(&ended))
    }

    pub fn oom_kills(&self) -> Result<u64> {
        self.client.send(&Request::OomKills)?;
        match self.client.control(CONTROL_TIMEOUT)? {
            Reply::OomKills(n) => Ok(n),
            other => Err(self.client.unexpected("oom count", &other)),
        }
    }

    /// Every process an earlier step left: the guest has one PID namespace, as a container does. The agent
    /// does not count what it killed, so the number is always 0 here.
    pub fn clear_strays(&self) -> Result<usize> {
        self.client.send(&Request::KillStrays)?;
        self.client.expect_done("clear strays")?;
        Ok(0)
    }

    /// Puts a step's secret directories into the guest, each under its container path (the guest keeps them
    /// in memory: the agent mounts a tmpfs at each [`agent::SECRET_MOUNTS`] path).
    pub fn deliver_secrets(&self, dirs: &[(&Path, &str)]) -> Result<()> {
        for (host, container) in dirs {
            self.client.put_dir(host, &guest_path(container), &[])?;
        }
        Ok(())
    }

    /// Puts one secret into the guest's first secret directory as `name`, readable by root only, straight from
    /// memory: the bytes never touch a host file, and the guest keeps them on a tmpfs. The archive this builds
    /// around them is zeroed before it is freed (the encoded frame is freed as every frame is). [`Vm::retract_secrets`] removes the file.
    pub fn deliver_secret_file(&self, name: &str, bytes: &[u8]) -> Result<()> {
        // One frame carries the whole archive: the entry, its padding and the two closing blocks.
        if bytes.len() > MAX_SECRET_FILE_BYTES {
            return Err(Error::Preparation(
                "a secret file too large to deliver".into(),
            ));
        }
        let mut packer = archive::Packer::new(Vec::with_capacity(bytes.len() + 2048));
        let archive = packer
            .append_bytes(Path::new(name), bytes, 0o400)
            .and_then(|()| packer.finish());
        let mut frame = match archive {
            Ok(archive) => Request::Data(archive),
            Err(e) => return Err(Error::Io(e)),
        };
        self.client.send(&Request::Put {
            root: guest_path(agent::SECRET_MOUNTS[0]),
        })?;
        let sent = self.client.send(&frame);
        if let Request::Data(archive) = &mut frame {
            archive.fill(0);
        }
        // End the stream even after a failed frame, so the agent's next frame is a request.
        self.client.send(&Request::End)?;
        sent?;
        self.client.expect_done("put secret")
    }

    /// Puts an empty output file and, when there are any, the script of earlier values where the next step finds
    /// them.
    pub fn put_outputs(&self, values: &[u8]) -> Result<()> {
        use crate::outputs::{FILE, MOUNT, VALUES, VALUES_MOUNT};
        let mut files = vec![(MOUNT, FILE, 0o666, &[][..])];
        if !values.is_empty() {
            files.push((VALUES_MOUNT, VALUES, 0o644, values));
        }
        // Under the root both share, so that one exchange carries both.
        self.client.put(JOB_ROOT, |packer| {
            for (dir, name, mode, bytes) in files {
                let path = Path::new(dir.trim_start_matches('/')).join(name);
                packer.append_bytes(&path, bytes, mode)?;
            }
            Ok(())
        })
    }

    /// What the step wrote into its output file, read into memory; empty when it removed the file.
    pub fn take_output(&self) -> std::result::Result<Vec<u8>, Unread> {
        let file = self.client.get_file(
            &guest_path(crate::outputs::MOUNT),
            crate::outputs::FILE,
            crate::outputs::MAX_FILE_BYTES,
            self.stream_budget,
        )?;
        Ok(file?)
    }

    /// The files `names` the job left in the guest directory `mount`, read into memory, at most `max` bytes of each.
    /// One that is not there is left out.
    pub fn take_files(
        &self,
        mount: &str,
        names: Vec<String>,
        max: usize,
    ) -> Result<Vec<(String, Contents)>> {
        let count = names.len();
        self.client.get(&guest_path(mount), names, |stream| {
            let mut capped = Capped::new(stream, self.stream_budget);
            let files = archive::read_files(&mut capped, max, count);
            io::copy(&mut capped, &mut io::sink())?;
            Ok(files?
                .into_iter()
                .map(|(name, file)| (name, contents(file)))
                .collect())
        })
    }

    /// Empties the guest's secret directories: nothing a step was given stays for the next one to read.
    pub fn retract_secrets(&self) -> Result<()> {
        self.client.send(&Request::Wipe {
            dirs: agent::SECRET_MOUNTS.iter().map(|d| guest_path(d)).collect(),
        })?;
        self.client.expect_done("retract secrets")
    }

    /// Ends what the steps left running and brings back `workspace_paths` (relative to the workspace, the artifacts).
    /// Answers whether nothing of the job runs any more: nothing in the guest starts a process after this, but one that
    /// does not end would change the files under a later copy. Such a guest still answers.
    pub fn sync_out(&self, workspace: &Path, workspace_paths: &[String]) -> Result<bool> {
        let ended = self.clear_strays().is_ok();
        let patterns: Vec<&str> = workspace_paths.iter().map(String::as_str).collect();
        self.pull_workspace(workspace, &patterns)?;
        Ok(ended)
    }

    /// Has the guest note how its workspace looks, for [`Vm::touched_sources`]. Before the first step.
    pub fn note_sources(&self) -> Result<()> {
        self.client.note(&guest_path(WORKSPACE_MOUNT))
    }

    /// Hands `each` the paths in the workspace that the job has written since. The word of a guest: a false one can only
    /// spoil what its own tenant's next build is given. After an error not all of them were told, and the caches can
    /// still be brought.
    pub fn touched_sources(&self, each: &mut dyn FnMut(&[u8])) -> Result<()> {
        self.client
            .touched(&guest_path(WORKSPACE_MOUNT), 4 * MAX_TOUCHED_BYTES, each)
    }

    /// Has the machine take only the processor time that running jobs leave.
    pub fn yield_cpu(&self) {
        let scope = format!("{}.scope", self.unit);
        let _ = systemctl_user(
            OsStr::new(SYSTEMCTL),
            &["set-property", "--runtime", &scope, "CPUWeight=1"],
        );
    }

    /// Replaces the host's copy of each of `caches` by the guest's, so that a file the job deleted is gone. Stops at the
    /// first that does not come whole before `until`.
    pub fn bring_caches(
        &self,
        workspace: &Path,
        caches: &[Caches],
        cancel: &AtomicBool,
        until: Instant,
    ) -> Brought {
        let brought = self.bring_each(workspace, caches, cancel, until);
        // A file that only got another name or owner is still read from the drive now, after the job was judged.
        match self.caches_are_sound() {
            true => brought,
            false => Brought {
                whole: 0,
                stopped: Some(NotCopied::Changed),
            },
        }
    }

    fn bring_each(
        &self,
        workspace: &Path,
        caches: &[Caches],
        cancel: &AtomicBool,
        until: Instant,
    ) -> Brought {
        // One budget for all: they come off the guest's one disk.
        let mut left = self.stream_budget;
        for (whole, one) in caches.iter().enumerate() {
            let why = if Instant::now() >= until {
                NotCopied::Late
            } else if let Err(error) = self.bring(workspace, one, &mut left, cancel, until) {
                match cancel.load(Ordering::Acquire) {
                    true => NotCopied::Canceled,
                    false => not_copied(&error, Instant::now() >= until),
                }
            } else {
                continue;
            };
            return Brought {
                whole,
                stopped: Some(why),
            };
        }
        Brought {
            whole: caches.len(),
            stopped: None,
        }
    }

    fn bring(
        &self,
        workspace: &Path,
        caches: &Caches,
        left: &mut u64,
        cancel: &AtomicBool,
        until: Instant,
    ) -> Result<()> {
        let mut bring = |root: &str, path: &str, host: &Path, layer: bool| {
            let root = root.to_owned();
            let request = if layer {
                Request::Changes { root: root.clone() }
            } else {
                Request::Get {
                    root: root.clone(),
                    paths: vec![path.to_owned()],
                    links: true,
                }
            };
            self.client
                .receive(&root, &request, |stream| {
                    let stream = Cancelable {
                        stream,
                        cancel,
                        until,
                    };
                    unpack_bounded(stream, host, &mut *left, layer)
                })
                .map_err(|error| match cancel.load(Ordering::Acquire) {
                    true => error,
                    false => self.blamed(error),
                })
        };
        for rel in &caches.views {
            // Only a real directory is replaced: a path the job's checkout made a link or a file, or one that
            // lies behind such a link, is left to publication, which resolves it without following links.
            if !clear_view(workspace, rel)? {
                continue;
            }
            let host = workspace.join(rel);
            let shown = self.writable.iter().find(|one| one.host == host);
            match shown.and_then(|one| Some((one, one.lower.as_ref()?))) {
                Some((one, lower)) => {
                    // As for a mount below, but an artifact may have come here, and gone again.
                    let time = fs::metadata(lower)?.modified()?;
                    fs::File::open(&host)?.set_modified(time)?;
                    bring(&one.root, ".", &host, true)?;
                }
                None => bring(&guest_path(WORKSPACE_MOUNT), rel, workspace, false)?,
            }
        }
        for Writable { root, host, lower } in &self.writable {
            if caches.mounts.contains(host) {
                // The layer's own time stands for the tree below it, until the guest says that the job changed it.
                if lower.is_none() {
                    clear_dir(host)?;
                }
                bring(root, ".", host, lower.is_some())?;
            }
        }
        Ok(())
    }

    /// Makes the host copy of the files matching `patterns` (globs, as artifacts and `hash_files` state them) what
    /// the guest has: a file of the checkout that a step removed goes here too. The agent returns literal paths, so each
    /// pattern is fetched as the directory it starts from and the host applies the glob to what arrived.
    pub fn pull_workspace(&self, workspace: &Path, patterns: &[&str]) -> Result<()> {
        let mut left = self.stream_budget;
        let roots = fetch_roots(patterns);
        if roots.is_empty() {
            return Ok(());
        }
        for root in &roots {
            clear_path(workspace, root)?;
        }
        self.client
            .get_into(&guest_path(WORKSPACE_MOUNT), roots, workspace, &mut left)
            .map_err(|error| self.blamed(error))
    }

    pub fn destroy(self) -> Result<()> {
        self.remove()
    }

    pub fn is_windows(&self) -> bool {
        self.system == System::Windows
    }

    /// Ends the machine once its disk holds more than `limit` bytes of its own. A Linux guest's has that size; a Windows
    /// guest's is as large as the image's, whose free space is no promise of the host's.
    pub fn guard_storage(&self, limit: u64) -> Option<crate::quota::Guard> {
        if !self.is_windows() {
            return None;
        }
        let unit = self.unit.clone();
        Some(crate::quota::Guard::start(
            vec![self.dir.clone()],
            limit,
            move || stop_unit(OsStr::new(SYSTEMCTL), &unit).is_ok(),
        ))
    }

    /// Stops the machine; once is enough. What it ran from stays, so that files which cannot be removed are never
    /// mistaken for a machine that still runs.
    pub fn halt(&self) -> Result<()> {
        if self.stopped.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut child = self
            .child
            .lock()
            .map_err(|_| Error::Runtime("vm child".into()))?;
        // Not asked to stop by itself: it would first write to its disk what nobody will read again.
        let _ = child.kill();
        let _ = child.wait();
        // A scope that is still running keeps its directory: startup reconciliation finds the VM by it.
        stop_unit(OsStr::new(SYSTEMCTL), &self.unit)?;
        self.stopped.store(true, Ordering::Release);
        Ok(())
    }

    pub(crate) fn remove(&self) -> Result<()> {
        if self.gone.load(Ordering::Acquire) {
            return Ok(());
        }
        self.halt()?;
        remove_dir(&self.dir)?;
        self.gone.store(true, Ordering::Release);
        Ok(())
    }
}

/// A handle that goes away without `destroy` (an attempt thread that panics, an early return) must not leave
/// its VM running: the scope is killed and the directory removed, as `destroy` does. A worker that dies
/// without running destructors (`kill -9`, power loss) leaves the VM to startup reconciliation instead. After a
/// failure here the directory is still there, and whoever holds the attempt removes the VM by it.
impl Drop for Vm {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

/// Removes what a failed start left. A machine that does not stop keeps its directory, by which it is found.
fn undo_start(systemctl: &OsStr, root: &Path, attempt: AttemptId, error: Error) -> Error {
    let dir = vm_dir(root, attempt);
    // Nothing asks for the scope before the script is there, so without it systemd is not needed to say so.
    let removed = match net::launch_script(&dir).try_exists() {
        Ok(false) => remove_dir(&dir),
        _ => remove_named_with(systemctl, root, attempt),
    };
    match removed {
        Ok(()) => error,
        Err(left) => Error::Unremoved(format!("{error}; its microVM is left: {left}")),
    }
}

fn canceled_start() -> Error {
    Error::Preparation("microVM start canceled".into())
}

/// The CPU configuration of every guest (Firecracker's custom CPU template, a file in the VM's directory):
/// the CPUID bits that advertise hardware virtualization, VMX (leaf 1, ECX bit 5) and SVM (leaf 0x8000_0001,
/// ECX bit 2), are cleared, so a guest on a host with nested virtualization enabled sees neither. A bit the
/// host's vendor does not define is reserved and already zero. It is part of a snapshot's name, because the
/// saved vCPU state carries the CPUID the guest booted with.
pub(crate) const CPU_CONFIG: &str = r#"{
  "cpuid_modifiers": [
    {
      "leaf": "0x1",
      "subleaf": "0x0",
      "flags": 0,
      "modifiers": [
        { "register": "ecx", "bitmap": "0bxxxxxxxxxxxxxxxxxxxxxxxxxx0xxxxx" }
      ]
    },
    {
      "leaf": "0x80000001",
      "subleaf": "0x0",
      "flags": 0,
      "modifiers": [
        { "register": "ecx", "bitmap": "0bxxxxxxxxxxxxxxxxxxxxxxxxxxxxx0xx" }
      ]
    }
  ]
}
"#;

/// The literal paths to fetch for glob `patterns`: each pattern's leading components that hold no glob
/// character (the whole pattern when it has none), `.` when it starts with a glob. Paths under another
/// fetched path are dropped, so nothing travels twice.
fn fetch_roots(patterns: &[&str]) -> Vec<String> {
    let mut roots: Vec<String> = Vec::new();
    for pattern in patterns {
        let literal: Vec<&str> = pattern
            .trim_start_matches('/')
            .split('/')
            .take_while(|part| !part.contains(['*', '?', '[', '{']))
            .filter(|part| !part.is_empty() && *part != ".")
            .collect();
        let root = if literal.is_empty() {
            ".".to_owned()
        } else {
            literal.join("/")
        };
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    if roots.iter().any(|r| r == ".") {
        return vec![".".to_owned()];
    }
    let all = roots.clone();
    roots.retain(|r| {
        !all.iter()
            .any(|other| other != r && r.starts_with(&format!("{other}/")))
    });
    roots
}

fn guest_path(container: &str) -> String {
    format!("{JOB_ROOT}{container}")
}

/// Opens `path` as a directory, refusing a link at its last component.
fn open_dir(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

/// Where the directory held by `held` can be named for as long as it is held, whatever happens to its path.
fn through(held: &fs::File) -> PathBuf {
    use std::os::fd::AsRawFd;
    PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()))
}

/// Empties `dir`, which must be a directory and not a link to one.
fn clear_dir(dir: &Path) -> Result<()> {
    clear_held(&open_dir(dir)?)
}

/// Takes away what one machine left in its directory `dir` for the next one with the same disk.
fn clear_but_disk(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if [snapshot::SCRATCH, SCRUB].contains(&&*entry.file_name().to_string_lossy()) {
            continue;
        }
        if entry.file_type()?.is_dir() {
            fs::remove_dir_all(entry.path())?;
        } else {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Empties the directory held by `held`: every name is taken relative to the held descriptor, so nothing the
/// path leading to it may become matters.
fn clear_held(held: &fs::File) -> Result<()> {
    let held = through(held);
    for entry in fs::read_dir(&held)? {
        let entry = entry?;
        let path = held.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            crate::workspace::remove_tree(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

/// Opens the directory `rel` names beneath `base`, one component at a time and without following a link at any
/// of them, so a link the job's checkout planted can neither stand for a component nor for the last one. `None`
/// when some component is missing, is a link or is not a directory, or when `rel` leaves `base` or names it.
fn open_view(base: &Path, rel: &str) -> io::Result<Option<fs::File>> {
    use std::path::Component;
    let mut held = open_dir(base)?;
    let mut named = false;
    for part in Path::new(rel).components() {
        match part {
            Component::Normal(name) => {
                named = true;
                let next = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(through(&held).join(name));
                held = match next {
                    Ok(next) => next,
                    Err(e)
                        if e.kind() == io::ErrorKind::NotFound
                            || matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) =>
                    {
                        return Ok(None);
                    }
                    Err(e) => return Err(e),
                };
            }
            Component::CurDir => {}
            _ => return Ok(None),
        }
    }
    Ok(named.then_some(held))
}

/// Empties the cache view `rel` of `workspace` before the guest's copy replaces it. False, with nothing
/// touched, when `rel` is not a real directory reached through real directories only: the checkout is the job's
/// and may hold a link at any level (`link -> /`), and clearing through it would empty a directory of the host.
fn clear_view(workspace: &Path, rel: &str) -> Result<bool> {
    match open_view(workspace, rel)? {
        Some(held) => {
            clear_held(&held)?;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// Removes what stands at `rel` in `workspace`, whatever it is, or the first link or file on the way to it.
fn clear_path(workspace: &Path, rel: &str) -> Result<()> {
    let mut held = open_dir(workspace)?;
    let mut parts = rel.split('/').filter(|part| *part != ".").peekable();
    if parts.peek().is_none() {
        return clear_held(&held);
    }
    while let Some(name) = parts.next() {
        let path = through(&held).join(name);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        if !meta.is_dir() {
            return Ok(fs::remove_file(&path)?);
        }
        if parts.peek().is_none() {
            return crate::workspace::remove_tree(&path);
        }
        held = open_dir(&path)?;
    }
    Ok(())
}

/// The seed decides the order in which a directory is read. Cargo takes the first of the newest files for the one to
/// remember, so with a seed of its own in every guest it builds again what nobody changed.
const SCRATCH_OPTIONS: &str = "root_owner=0:0,hash_seed=5ca1ab1e-0000-4000-8000-000000000001";

fn scratch_disk(path: &Path, bytes: u64) -> Result<()> {
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?
        .set_len(bytes)?;
    let mut mkfs = Command::new("mkfs.ext4");
    mkfs.args([
        "-q",
        "-F",
        "-m",
        "0",
        "-L",
        "sentinel-scratch",
        "-E",
        SCRATCH_OPTIONS,
    ])
    .arg(path);
    let out = process::run(mkfs, Instant::now() + Duration::from_secs(60), "mkfs.ext4")?;
    if !out.success() {
        return Err(Error::Preparation(format!(
            "scratch disk: {}",
            out.stderr_excerpt()
        )));
    }
    Ok(())
}

struct Vmm {
    child: Child,
    console: Console,
    /// It was gone before anybody ended it, and not for an error of its own.
    ended_well: bool,
}

const CONSOLE_BYTES: usize = 2 << 10;
/// Between two reads, so that a guest that writes to its console without end waits for the worker and not the other way
/// round.
const CONSOLE_PACE: Duration = Duration::from_millis(5);

/// The end of what the VMM and the launch scripts print and the guest writes to its serial port. It stays in memory: the
/// job can open that port, and a file would grow for as long as it writes.
struct Console {
    text: Arc<Mutex<Vec<u8>>>,
    reader: thread::JoinHandle<()>,
}

impl Console {
    fn open() -> io::Result<(Console, io::PipeWriter)> {
        let (mut from, to) = io::pipe()?;
        let text = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&text);
        let reader = thread::Builder::new()
            .name("sentinel-vm-console".into())
            .spawn(move || {
                let mut bytes = [0; 16 << 10];
                loop {
                    let read = match from.read(&mut bytes) {
                        Ok(0) => return,
                        Ok(read) => read,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => return,
                    };
                    {
                        let mut kept = kept.lock().unwrap_or_else(|p| p.into_inner());
                        kept.extend_from_slice(&bytes[..read]);
                        let over = kept.len().saturating_sub(CONSOLE_BYTES);
                        kept.drain(..over);
                    }
                    thread::sleep(CONSOLE_PACE);
                }
            })?;
        Ok((Console { text, reader }, to))
    }

    /// The last lines: one is rarely enough to say why a VM did not come up (`mount` and `nft` print their reason
    /// before their last line). Asked when the VM has ended or is about to, so its last words are waited for.
    fn tail(&self) -> String {
        let until = Instant::now() + Duration::from_millis(200);
        while !self.reader.is_finished() && Instant::now() < until {
            thread::sleep(CONSOLE_PACE);
        }
        last_lines(&self.text.lock().unwrap_or_else(|p| p.into_inner()))
    }
}

fn last_lines(text: &[u8]) -> String {
    let text = String::from_utf8_lossy(text);
    let mut lines: Vec<String> = text
        .lines()
        .rev()
        .filter(|l| !l.trim().is_empty())
        .take(4)
        .map(|l| l.chars().filter(|c| !c.is_control()).take(200).collect())
        .collect();
    lines.reverse();
    if lines.is_empty() {
        "no diagnostic output".to_owned()
    } else {
        lines.join(" | ")
    }
}

/// Kills and stops the VM's scope, then checks it is gone: a VM that may still be running must not have its
/// files removed or its attempt abandoned. A machine without `systemctl` has no scopes; one whose `systemctl` cannot
/// say how the scope is may still run it.
fn stop_unit(systemctl: &OsStr, unit: &str) -> Result<()> {
    let scope = format!("{unit}.scope");
    let _ = systemctl_user(systemctl, &["kill", "--signal=SIGKILL", &scope]);
    let _ = systemctl_user(systemctl, &["stop", &scope]);
    let answer = match systemctl_user(systemctl, &["is-active", &scope]) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        answer => answer?,
    };
    match answer.stdout.trim_ascii() {
        b"inactive" | b"failed" | b"unknown" => Ok(()),
        b"" => Err(Error::Runtime(format!(
            "whether the VM's scope still runs is not known: {}",
            String::from_utf8_lossy(&answer.stderr).trim()
        ))),
        _ => Err(Error::Runtime("the VM's scope is still running".into())),
    }
}

/// Whether a VM of `dir` is still on its way into its scope: its launcher holds the launch script's lock.
fn launching(dir: &Path) -> Result<bool> {
    let script = match fs::File::open(net::launch_script(dir)) {
        Ok(script) => script,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(Error::Io(e)),
    };
    match script.try_lock() {
        Ok(()) => Ok(false),
        Err(fs::TryLockError::WouldBlock) => Ok(true),
        Err(fs::TryLockError::Error(e)) => Err(Error::Io(e)),
    }
}

/// [`stop_unit`] for a VM whose start may have been cut off: `systemd-run` outlives the worker that ran it, and the
/// scope it is still asking for would start the VM after everything here was found gone. The scope is therefore
/// stopped until nothing is on its way into it, and then once more for what arrived last.
fn stop_vm(systemctl: &OsStr, dir: &Path, unit: &str) -> Result<()> {
    let deadline = Instant::now() + LAUNCH_TIMEOUT;
    loop {
        let on_its_way = launching(dir)?;
        stop_unit(systemctl, unit)?;
        if !on_its_way {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout("the start of a VM that is being removed"));
        }
        thread::sleep(Duration::from_millis(2));
    }
}

/// A cancel: SIGTERM to every guest process, SIGKILL after `grace`, through a connection of its own. A guest
/// that does not confirm in time loses its VM instead.
pub fn terminate_named(root: &Path, attempt: AttemptId, grace: Duration) -> Result<Terminated> {
    terminate_named_with(
        OsStr::new(SYSTEMCTL),
        root,
        attempt,
        grace,
        CANCEL_CONNECT_TIMEOUT,
        CANCEL_REPLY_TIMEOUT,
    )
}

fn terminate_named_with(
    systemctl: &OsStr,
    root: &Path,
    attempt: AttemptId,
    grace: Duration,
    connect_wait: Duration,
    reply_wait: Duration,
) -> Result<Terminated> {
    let dir = vm_dir(root, attempt);
    let socket = dir.join("vsock.sock");
    if !socket.exists() {
        return Ok(Terminated::Gone);
    }
    let client = match connect(&socket, Instant::now() + connect_wait, &mut || true) {
        Ok(client) => client,
        Err(_) => {
            remove_named_with(systemctl, root, attempt)?;
            return Ok(Terminated::Forced);
        }
    };
    let signaled = (|| -> Result<Terminated> {
        client.send(&Request::SignalAll {
            signal: libc::SIGTERM,
        })?;
        client.expect_done_within("terminate", reply_wait)?;
        // The grace period ends as soon as the steps have: a step that stops on SIGTERM is a graceful stop.
        let waited = client
            .send(&Request::WaitIdle {
                timeout_ms: u32::try_from(grace.as_millis()).unwrap_or(u32::MAX),
            })
            .and_then(|()| client.control(grace + reply_wait));
        match waited {
            Ok(Reply::Idle(true)) => return Ok(Terminated::Graceful),
            Ok(Reply::Idle(false)) => {}
            Ok(Reply::Failed { message }) => {
                return Err(Error::Runtime(format!("terminate: {message}")));
            }
            Ok(other) => return Err(client.unexpected("terminate", &other)),
            Err(e @ Error::Timeout(_)) => return Err(e),
            // The attempt destroys the VM as soon as its step has ended, which can be before the guest is asked or
            // answers here. The connection ended within the grace period, so nothing was forced.
            Err(_) => {
                remove_named_with(systemctl, root, attempt)?;
                return Ok(Terminated::Graceful);
            }
        }
        client.send(&Request::SignalAll {
            signal: libc::SIGKILL,
        })?;
        client.expect_done_within("terminate", reply_wait)?;
        Ok(Terminated::Forced)
    })();
    match signaled {
        Ok(how) => Ok(how),
        Err(_) => {
            // The guest could not be told: the VM is all that is left to stop, and the step waiting on it ends
            // when its connection closes.
            remove_named_with(systemctl, root, attempt)?;
            Ok(Terminated::Forced)
        }
    }
}

/// Stops the VM's scope and removes its directory: shutdown, lease loss and startup recovery. A scope that
/// does not stop is an error and leaves the directory, so the VM is still found by name.
pub fn remove_named(root: &Path, attempt: AttemptId) -> Result<()> {
    remove_named_with(OsStr::new(SYSTEMCTL), root, attempt)
}

/// Stops the VM's scope and keeps its directory.
pub(crate) fn stop_named(root: &Path, attempt: AttemptId) -> Result<()> {
    let dir = vm_dir(root, attempt);
    stop_vm(OsStr::new(SYSTEMCTL), &dir, &unit_name(root, attempt))
}

fn remove_named_with(systemctl: &OsStr, root: &Path, attempt: AttemptId) -> Result<()> {
    let dir = vm_dir(root, attempt);
    stop_vm(systemctl, &dir, &unit_name(root, attempt))?;
    remove_dir(&dir)
}

fn remove_dir(dir: &Path) -> Result<()> {
    door::close(dir);
    if dir.join(SCRUB).exists() {
        scrub(&dir.join(snapshot::SCRATCH))?;
    }
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(Error::Io(e)),
        _ => Ok(()),
    }
}

/// Overwrites a file that is about to be deleted, so that its blocks do not keep what was in it.
fn scrub(path: &Path) -> io::Result<()> {
    let file = match fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        file => file?,
    };
    let length = file.metadata()?.len();
    let mut paced = paced::Paced::new(&file);
    let zeros = vec![0; 1 << 20];
    let mut at = 0;
    while at < length {
        let piece = &zeros[..(length - at).min(1 << 20) as usize];
        paced.write_all_at(piece, at)?;
        at += piece.len() as u64;
    }
    paced.finish()
}

/// Whether the attempt runs in a VM here (its directory exists from the start of its start to destroy).
pub fn exists(root: &Path, attempt: AttemptId) -> bool {
    vm_dir(root, attempt).is_dir()
}

/// Ends what is no job where the jobs may need the memory it takes. Called before the sandbox of a job starts.
pub(crate) fn make_room(root: &Path) {
    use crate::room::{Bound, ROOM};
    let bound = Bound::beside(root);
    if ROOM.is_overdrawn(&bound) {
        templates::give_way();
        if ROOM.is_overdrawn(&bound) {
            windows::end_for_jobs(root);
        }
    }
}

/// What the VM of a job that asked for `memory` bytes may take.
pub(crate) fn most(memory: u64, windows: bool) -> u64 {
    let system = if windows {
        System::Windows
    } else {
        System::Linux
    };
    memory::reserved_bytes(system.counted(memory))
}

/// What the VM of an attempt that asked for `memory` bytes takes of this machine, if it is there.
pub(crate) fn reserved(root: &Path, attempt: AttemptId, memory: u64) -> Option<u64> {
    let dir = vm_dir(root, attempt);
    let system = match door::of(&dir) {
        Some(_) => System::Windows,
        None => System::Linux,
    };
    dir.is_dir()
        .then(|| memory::reserved_bytes(system.counted(memory)))
}

/// The attempts whose VM directories remain, for startup reconciliation.
pub fn owned(root: &Path) -> Vec<AttemptId> {
    let Ok(entries) = fs::read_dir(root.join(DIR).join("vms")) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<AttemptId>().ok())
        .collect()
}

/// The attempts named by the VM scopes in a `systemctl list-units` listing, for scopes with `prefix`. An inactive one
/// has ended and has no process; systemd still lists it for a moment, until it collects it.
fn parse_units(listing: &str, prefix: &str) -> Vec<AttemptId> {
    listing
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let name = fields.next()?;
            if fields.nth(1) == Some("inactive") {
                return None;
            }
            name.strip_prefix(prefix)?
                .strip_suffix(".scope")?
                .parse::<AttemptId>()
                .ok()
        })
        .collect()
}

/// The attempts whose VM scopes this data root left running or failed, whether or not their directories
/// remain. A `systemctl` that fails is an error, not an empty listing: a scope would go unstopped.
fn listed_units(systemctl: &OsStr, root: &Path) -> Result<Vec<AttemptId>> {
    let prefix = unit_prefix(root);
    let pattern = format!("{prefix}*.scope");
    let listing = systemctl_user(
        systemctl,
        &[
            "list-units",
            "--all",
            "--no-legend",
            "--plain",
            "--no-pager",
            &pattern,
        ],
    )
    .map_err(|e| Error::Runtime(format!("listing microVM scopes: {e}")))?;
    if !listing.status.success() {
        return Err(Error::Runtime(format!(
            "listing microVM scopes: {}",
            crate::redact::excerpt(&listing.stderr)
        )));
    }
    Ok(parse_units(
        &String::from_utf8_lossy(&listing.stdout),
        &prefix,
    ))
}

/// Startup reconciliation: every VM this data root left behind, whether it has a directory, a scope or both,
/// is stopped and its files (scratch disk, sockets) removed. The count of VMs removed. A host that
/// never ran a microVM (no `microvm` directory) is not asked about scopes at all.
pub fn reconcile(root: &Path) -> Result<usize> {
    reconcile_with(OsStr::new(SYSTEMCTL), root)
}

fn reconcile_with(systemctl: &OsStr, root: &Path) -> Result<usize> {
    for (note, new) in unwritten::damaged(&images_dir(root))? {
        // An image takes its snapshots with it.
        remove_guest_image(root, &new);
        snapshot::remove(root, &new);
        fs::remove_file(note)?;
    }
    snapshot::remove_unfinished(root);
    let mut leftover = owned(root);
    if root.join(DIR).is_dir() {
        for attempt in listed_units(systemctl, root)? {
            if !leftover.contains(&attempt) {
                leftover.push(attempt);
            }
        }
    }
    for attempt in &leftover {
        remove_named_with(systemctl, root, *attempt)?;
    }
    Ok(leftover.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tool_of_systemd_s_does_not_speak_for_the_worker() {
        let command = systemd_user("systemctl");
        let removed = command
            .get_envs()
            .any(|(name, value)| name == "NOTIFY_SOCKET" && value.is_none());
        assert!(removed, "{command:?}");
    }

    #[test]
    fn a_root_file_system_without_its_marker_goes_with_the_store_it_was_made_from() {
        let root = tempfile::tempdir().unwrap();
        let [one, other] = ["one", "other"].map(|name| Store::found(&root.path().join(name)));
        let file = |store: &Store| {
            let key = format!("{}{}", store_key(store), "0".repeat(16));
            images_dir(root.path()).join(format!("{key}.ext4"))
        };
        fs::create_dir_all(images_dir(root.path())).unwrap();
        fs::write(file(&one), "").unwrap();
        fs::write(file(&other), "").unwrap();
        let half = file(&one).with_extension("ext4.7.1");
        fs::write(&half, "").unwrap();
        assert!(remove_images_of(root.path(), &one));
        assert!(!file(&one).exists() && !half.exists() && file(&other).exists());
        // What cannot be removed is not said to be gone.
        fs::create_dir(file(&one)).unwrap();
        assert!(!remove_images_of(root.path(), &one));
    }

    #[test]
    fn a_start_mode_is_spelled_one_way_in_logs() {
        assert_eq!(Start::Cold.as_str(), "cold");
        assert_eq!(Start::Restored.as_str(), "restored");
    }

    #[test]
    fn check_names_every_missing_piece_and_passes_when_complete() {
        let dir = tempfile::tempdir().unwrap();
        let put = |name: &str, mode: u32| {
            let path = dir.path().join(name);
            fs::write(&path, b"x").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        };
        let setup = Setup {
            monitor: Monitor::Firecracker(dir.path().join("firecracker")),
            kernel: dir.path().join("vmlinux"),
            agent: dir.path().join("sentinel-agent"),
            guest_agent: None,
            snapshots: true,
            warm_up: None,
        };
        let error = setup.check().unwrap_err();
        assert!(error.contains("firecracker "), "{error}");
        assert!(error.contains("no guest kernel"), "{error}");
        assert!(error.contains("agent "), "{error}");
        put("firecracker", 0o755);
        put("vmlinux", 0o644);
        put("sentinel-agent", 0o644);
        let error = setup.check().unwrap_err();
        assert!(!error.contains("firecracker "), "{error}");
        assert!(!error.contains("no guest kernel"), "{error}");
        assert!(error.contains("agent "), "{error}");
        put("sentinel-agent", 0o755);
        assert_eq!(setup.check(), Ok(()));
        // Of Windows jobs, whose worker package can lack it.
        let windows = Setup {
            guest_agent: Some(dir.path().join("sentinel-agent.exe")),
            ..setup
        };
        let error = windows.check().unwrap_err();
        assert!(error.contains("sentinel-agent.exe: no agent"), "{error}");
        put("sentinel-agent.exe", 0o644);
        assert_eq!(windows.check(), Ok(()));
    }

    #[test]
    fn cpio_records_are_newc_and_four_byte_aligned() {
        let mut out = Vec::new();
        let mut ino = 1;
        cpio_entry(&mut out, &mut ino, "init", 0o100755, b"abc");
        assert!(out.starts_with(b"070701"));
        assert_eq!(out.len() % 4, 0);
        // header 110 bytes, name "init\0" padded to 116, data 3 padded to 4.
        assert_eq!(out.len(), 116 + 4);
        assert_eq!(&out[110..114], b"init");
        assert_eq!(&out[116..119], b"abc");
        assert_eq!(ino, 2);
    }

    #[test]
    fn mounts_land_under_the_job_root() {
        assert_eq!(guest_path("/workspace"), "/job/workspace");
        assert_eq!(guest_path("/cache/gomod"), "/job/cache/gomod");
    }

    #[test]
    fn attempts_starting_together_share_one_initramfs() {
        let root = tempfile::tempdir().unwrap();
        let agent = root.path().join("agent");
        fs::write(&agent, vec![7u8; 256 << 10]).unwrap();
        let setup = Setup {
            monitor: Monitor::Firecracker("/nonexistent/firecracker".into()),
            kernel: "/nonexistent/vmlinux".into(),
            agent,
            guest_agent: None,
            snapshots: true,
            warm_up: None,
        };
        for _ in 0..20 {
            let data = tempfile::tempdir().unwrap();
            let paths: Vec<PathBuf> = thread::scope(|scope| {
                let writers: Vec<_> = (0..8)
                    .map(|_| scope.spawn(|| initramfs(data.path(), &setup).unwrap()))
                    .collect();
                writers.into_iter().map(|w| w.join().unwrap()).collect()
            });
            assert!(paths.iter().all(|p| p == &paths[0] && p.is_file()));
            let leftovers: Vec<_> = fs::read_dir(data.path().join(DIR))
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with(".initramfs-"))
                .collect();
            assert!(leftovers.is_empty(), "{leftovers:?}");
        }
    }

    #[test]
    fn a_setup_with_missing_files_says_which() {
        let setup = Setup {
            monitor: Monitor::Firecracker("/nonexistent/firecracker".into()),
            kernel: "/nonexistent/vmlinux".into(),
            agent: "/nonexistent/agent".into(),
            guest_agent: None,
            snapshots: true,
            warm_up: None,
        };
        assert!(setup.check().unwrap_err().contains("firecracker"));
    }

    #[test]
    fn owned_lists_only_attempt_directories() {
        let dir = std::env::temp_dir().join(format!("sentinel-vm-owned-{}", std::process::id()));
        let vms = dir.join(DIR).join("vms");
        let attempt = AttemptId::new();
        fs::create_dir_all(vms.join(attempt.to_string())).unwrap();
        fs::create_dir_all(vms.join("not-an-attempt")).unwrap();
        assert_eq!(owned(&dir), vec![attempt]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_disk_that_held_a_key_is_overwritten_by_whoever_removes_it() {
        let root = tempfile::tempdir().unwrap();
        let systemctl = FakeSystemctl::new(root.path(), "inactive", "", 0);
        for held in [true, false] {
            let attempt = AttemptId::new();
            let dir = vm_dir(root.path(), attempt);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(snapshot::SCRATCH), [7; 100_000]).unwrap();
            if held {
                fs::write(dir.join(SCRUB), "").unwrap();
            }
            // Another name for the same blocks.
            let blocks = root.path().join("blocks");
            let _ = fs::remove_file(&blocks);
            fs::hard_link(dir.join(snapshot::SCRATCH), &blocks).unwrap();
            // As the start of a worker removes what a killed one left.
            remove_named_with(systemctl.program.as_os_str(), root.path(), attempt).unwrap();
            assert!(!dir.exists());
            let left = if held { 0 } else { 7 };
            assert_eq!(fs::read(&blocks).unwrap(), [left; 100_000]);
        }
        // Killed before it had a disk.
        let dir = root.path().join("early");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join(SCRUB), "").unwrap();
        remove_dir(&dir).unwrap();
        assert!(!dir.exists());
    }

    const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";
    const OTHER: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000002";

    fn image_ref(digest: &str) -> String {
        format!("example.test/i@{digest}")
    }

    /// A complete cached image, as a finished build leaves it.
    fn plant_image(root: &Path, image: &str, digest: &str, bytes: u64) -> (PathBuf, PathBuf) {
        let dir = images_dir(root);
        fs::create_dir_all(&dir).unwrap();
        let key = image_key(&Store::Shared, image);
        let rootfs = dir.join(format!("{key}.ext4"));
        let marker = dir.join(format!("{key}.json"));
        fs::File::create(&rootfs).unwrap().set_len(bytes).unwrap();
        let meta = ImageMeta {
            digest: digest.into(),
            image_id: "ab".repeat(32),
            rootfs_bytes: bytes,
            env: vec![("PATH".into(), "/usr/bin:/bin".into())],
            user: String::new(),
        };
        fs::write(&marker, meta.to_json()).unwrap();
        (rootfs, marker)
    }

    fn lease(rootfs: &Path) -> Arc<ImageLease> {
        ImageLease::take(rootfs)
    }

    fn age(path: &Path, by: Duration) {
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(SystemTime::now() - by)
            .unwrap();
    }

    #[test]
    fn only_a_digest_pinned_reference_names_a_guest_image() {
        assert_eq!(pinned_digest(&image_ref(DIGEST)).unwrap(), DIGEST);
        for bad in [
            "example.test/i:latest",
            "example.test/i@sha256:abc",
            "example.test/i@sha512:00",
            &format!("example.test/i@sha256:{}", "G".repeat(64)),
            &format!("example.test/i@sha256:{}", "A".repeat(64)),
        ] {
            assert!(
                matches!(pinned_digest(bad), Err(Error::Preparation(ref why)) if why == "image is not pinned by digest"),
                "{bad}"
            );
        }
    }

    #[test]
    fn an_inspect_answer_is_checked_against_the_pinned_digest() {
        let answer = format!(
            "{id}\n{DIGEST}\nexample.test/i@{DIGEST}\nexample.test/i@{OTHER}\n--env--\nPATH=/bin\nA=b=c\nnoequals\n",
            id = "ab".repeat(32)
        );
        let inspected = parse_inspect(&answer).unwrap();
        assert_eq!(inspected.id, "ab".repeat(32));
        assert_eq!(inspected.repo_digests.len(), 2);
        assert_eq!(
            inspected.env,
            vec![
                ("PATH".to_owned(), "/bin".to_owned()),
                ("A".to_owned(), "b=c".to_owned())
            ]
        );
        assert!(inspected.carries(DIGEST));
        assert!(
            inspected.carries(OTHER),
            "a repo digest it was pulled under"
        );
        assert!(!inspected.carries(&format!("sha256:{}", "f".repeat(64))));
        // An image with no repo digests still carries its own manifest digest.
        let local = parse_inspect(&format!("id\n{DIGEST}\n--env--\n")).unwrap();
        assert!(local.carries(DIGEST) && !local.carries(OTHER));
        assert!(parse_inspect("id\n").is_none());
        assert!(parse_inspect(&format!("\n{DIGEST}\n--env--\n")).is_none());
        assert!(parse_inspect("id\ndigest\nno separator\n").is_none());
    }

    #[test]
    fn a_cached_image_is_reused_and_reports_the_digest_it_carries() {
        let root = tempfile::tempdir().unwrap();
        let image = image_ref(DIGEST);
        let (rootfs, marker) = plant_image(root.path(), &image, DIGEST, 4096);
        let hit = guest_image(root.path(), &image, &Store::Shared).unwrap();
        assert_eq!(hit.rootfs, rootfs);
        assert_eq!(hit.env, vec![("PATH".into(), "/usr/bin:/bin".into())]);
        assert_eq!(
            hit.record,
            GuestImageRecord {
                digest: DIGEST.into(),
                rootfs_bytes: 4096,
                built: false,
                build_ns: None,
            }
        );
        // A stale stamp is refreshed by the use, which is what keeps GC off a busy image.
        age(&marker, Duration::from_secs(3600));
        guest_image(root.path(), &image, &Store::Shared).unwrap();
        let stamp = fs::metadata(&marker).unwrap().modified().unwrap();
        assert!(stamp.elapsed().unwrap() < Duration::from_secs(60));
        // A recent stamp is left alone.
        let recent = SystemTime::now() - Duration::from_secs(10);
        fs::OpenOptions::new()
            .write(true)
            .open(&marker)
            .unwrap()
            .set_modified(recent)
            .unwrap();
        guest_image(root.path(), &image, &Store::Shared).unwrap();
        assert_eq!(fs::metadata(&marker).unwrap().modified().unwrap(), recent);
    }

    #[test]
    fn a_cache_entry_that_is_not_the_pinned_image_is_not_used() {
        let root = tempfile::tempdir().unwrap();
        let image = image_ref(DIGEST);
        // The marker names another digest than the reference: never served.
        let (_, marker) = plant_image(root.path(), &image, OTHER, 4096);
        let dir = images_dir(root.path());
        assert!(
            cached_image(
                &dir.join("x.ext4"),
                &marker,
                DIGEST,
                &lease(&dir.join("x.ext4"))
            )
            .is_none()
        );
        let key = image_key(&Store::Shared, &image);
        let rootfs = dir.join(format!("{key}.ext4"));
        assert!(cached_image(&rootfs, &marker, DIGEST, &lease(&rootfs)).is_none());
        // A root file system of another size than the marker records (truncated or replaced).
        let (rootfs, marker) = plant_image(root.path(), &image, DIGEST, 4096);
        assert!(cached_image(&rootfs, &marker, DIGEST, &lease(&rootfs)).is_some());
        fs::OpenOptions::new()
            .write(true)
            .open(&rootfs)
            .unwrap()
            .set_len(100)
            .unwrap();
        assert!(cached_image(&rootfs, &marker, DIGEST, &lease(&rootfs)).is_none());
        // A marker that does not parse, or of another format.
        fs::write(&marker, b"{").unwrap();
        assert!(cached_image(&rootfs, &marker, DIGEST, &lease(&rootfs)).is_none());
        fs::write(&marker, br#"{"format":9}"#).unwrap();
        assert!(cached_image(&rootfs, &marker, DIGEST, &lease(&rootfs)).is_none());
        // And a tag is refused before anything runs.
        let tagged = guest_image(root.path(), "example.test/i:latest", &Store::Shared);
        assert!(matches!(tagged, Err(Error::Preparation(_))));
    }

    #[test]
    fn a_canceled_image_build_waits_for_nothing() {
        let root = tempfile::tempdir().unwrap();
        let image = image_ref(OTHER);
        let canceled = AtomicBool::new(true);
        // Another attempt holds the image's build lock; this one gives up when its cancel is set.
        let key = image_key(&Store::Shared, &image);
        let lock = build_lock(&key);
        let held = lock.lock().unwrap();
        let started = Instant::now();
        let result = guest_image_canceled(root.path(), &image, &Store::Shared, &canceled);
        assert!(matches!(result, Err(Error::Preparation(ref why)) if why.contains("canceled")));
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(held);
        drop(lock);
        release_build_lock(&key);
        assert!(
            build_locks().lock().unwrap().iter().all(|(k, _)| *k != key),
            "an unused lock is forgotten"
        );
    }

    #[test]
    fn cached_images_are_listed_and_removed_by_key() {
        let root = tempfile::tempdir().unwrap();
        assert!(guest_images(root.path()).is_empty());
        let (a, b) = (image_ref(DIGEST), image_ref(OTHER));
        plant_image(root.path(), &a, DIGEST, 1000);
        let (rootfs_b, marker_b) = plant_image(root.path(), &b, OTHER, 3000);
        age(&marker_b, Duration::from_secs(7200));
        // Half an image (no marker) is not listed.
        fs::write(
            images_dir(root.path()).join(format!("{}.ext4", "c".repeat(32))),
            b"x",
        )
        .unwrap();
        let mut listed = guest_images(root.path());
        listed.sort_by_key(|g| g.bytes);
        assert_eq!(listed.len(), 2);
        assert_eq!((listed[0].digest.as_str(), listed[0].bytes), (DIGEST, 1000));
        assert_eq!((listed[1].digest.as_str(), listed[1].bytes), (OTHER, 3000));
        assert!(listed[1].used.elapsed().unwrap() >= Duration::from_secs(7000));
        assert!(!remove_guest_image(root.path(), "../escape"));
        assert!(!remove_guest_image(root.path(), "short"));
        assert!(remove_guest_image(root.path(), &listed[1].key));
        assert!(!rootfs_b.exists() && !marker_b.exists());
        assert_eq!(guest_images(root.path()).len(), 1);
        assert!(
            !remove_guest_image(root.path(), &listed[1].key),
            "already gone"
        );
    }

    /// A builder that makes a root file system of `bytes` without Podman and counts its calls.
    fn fake_build(
        calls: &std::sync::atomic::AtomicUsize,
        bytes: u64,
        delay: Duration,
        image: &str,
        digest: &str,
        rootfs: &Path,
        meta_path: &Path,
    ) -> Result<ImageMeta> {
        let n = calls.fetch_add(1, Ordering::SeqCst);
        thread::sleep(delay);
        let tmp = rootfs.with_extension(format!("ext4.test.{n}"));
        fs::File::create(&tmp)?.set_len(bytes)?;
        let _ = image;
        publish_image(
            &tmp,
            rootfs,
            meta_path,
            digest,
            &"cd".repeat(32),
            &[("PATH".into(), "/bin".into())],
            "",
        )
    }

    fn ensure(root: &Path, image: &str, build: Builder) -> Result<GuestImage> {
        ensure_image(root, image, &Store::Shared, &AtomicBool::new(false), build)
    }

    #[test]
    fn a_damaged_or_partial_image_is_rebuilt_and_never_served() {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let build =
            |image: &str, digest: &str, _: &Store, rootfs: &Path, meta: &Path, _: &AtomicBool| {
                fake_build(&calls, 8192, Duration::ZERO, image, digest, rootfs, meta)
            };
        type Damage = fn(&Path, &Path);
        let damages: [(&str, Damage); 4] = [
            ("truncated root file system", |rootfs, _| {
                fs::OpenOptions::new()
                    .write(true)
                    .open(rootfs)
                    .unwrap()
                    .set_len(100)
                    .unwrap();
            }),
            ("marker that does not parse", |_, marker| {
                fs::write(marker, b"{\"format\":1,").unwrap();
            }),
            ("marker without a root file system", |rootfs, _| {
                fs::remove_file(rootfs).unwrap();
            }),
            ("root file system without a marker", |_, marker| {
                fs::remove_file(marker).unwrap();
            }),
        ];
        for (what, damage) in damages {
            let root = tempfile::tempdir().unwrap();
            let image = image_ref(DIGEST);
            let (rootfs, marker) = plant_image(root.path(), &image, DIGEST, 4096);
            damage(&rootfs, &marker);
            let before = calls.load(Ordering::SeqCst);
            let rebuilt = ensure(root.path(), &image, &build).unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), before + 1, "{what}");
            assert!(rebuilt.record.built, "{what}");
            assert_eq!(rebuilt.record.rootfs_bytes, 8192, "{what}");
            assert_eq!(fs::metadata(&rootfs).unwrap().len(), 8192, "{what}");
            drop(rebuilt);
            // The rebuilt image is a complete one: the next attempt is served from the cache.
            let again = ensure(root.path(), &image, &build).unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), before + 1, "{what}");
            assert!(!again.record.built, "{what}");
        }
    }

    #[test]
    fn a_failed_rebuild_leaves_no_marker_to_count() {
        let root = tempfile::tempdir().unwrap();
        let image = image_ref(DIGEST);
        let (rootfs, marker) = plant_image(root.path(), &image, DIGEST, 4096);
        fs::write(&marker, b"garbage").unwrap();
        let refused = ensure(
            root.path(),
            &image,
            &|_: &str, _: &str, _: &Store, _: &Path, _: &Path, _: &AtomicBool| {
                Err(Error::Preparation("guest image build: no space".into()))
            },
        );
        assert!(matches!(refused, Err(Error::Preparation(_))));
        assert!(!marker.exists(), "a damaged marker is not left to count");
        assert!(guest_images(root.path()).is_empty());
        // The root file system without a marker is not an image; the orphan sweep takes it once it is old.
        assert!(rootfs.exists());
    }

    #[test]
    fn concurrent_attempts_on_a_new_image_build_it_once() {
        let root = tempfile::tempdir().unwrap();
        let image = image_ref(OTHER);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let build =
            |image: &str, digest: &str, _: &Store, rootfs: &Path, meta: &Path, _: &AtomicBool| {
                fake_build(
                    &calls,
                    4096,
                    Duration::from_millis(150),
                    image,
                    digest,
                    rootfs,
                    meta,
                )
            };
        let waiting = std::sync::Barrier::new(8);
        let results: Vec<GuestImage> = thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        waiting.wait();
                        ensure(root.path(), &image, &build).unwrap()
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1, "a stampede builds once");
        assert_eq!(results.iter().filter(|r| r.record.built).count(), 1);
        assert!(results.iter().all(|r| r.rootfs == results[0].rootfs));
        assert!(
            results
                .iter()
                .all(|r| r.record.digest == OTHER && r.record.rootfs_bytes == 4096)
        );
        let key = image_key(&Store::Shared, &image);
        assert!(
            build_locks().lock().unwrap().iter().all(|(k, _)| *k != key),
            "the build lock is forgotten once nobody waits"
        );
        // Every attempt holds the image, so GC leaves it.
        assert!(guest_images(root.path())[0].in_use);
        assert!(!remove_guest_image(root.path(), &key));
        drop(results);
        assert!(!guest_images(root.path())[0].in_use);
    }

    #[test]
    fn an_image_a_live_attempt_holds_is_never_removed() {
        let root = tempfile::tempdir().unwrap();
        let image = image_ref(DIGEST);
        let (rootfs, marker) = plant_image(root.path(), &image, DIGEST, 4096);
        let key = image_key(&Store::Shared, &image);
        let held = guest_image(root.path(), &image, &Store::Shared).unwrap();
        // The attempt has been running for a day: the stamp is far past any keep window.
        age(&marker, Duration::from_secs(86_400));
        assert!(guest_images(root.path())[0].in_use);
        assert!(!remove_guest_image(root.path(), &key));
        assert!(rootfs.exists() && marker.exists());
        // A second attempt on the same image shares the claim: one releasing leaves it held.
        let second = guest_image(root.path(), &image, &Store::Shared).unwrap();
        drop(held);
        assert!(!remove_guest_image(root.path(), &key));
        drop(second);
        assert!(!guest_images(root.path())[0].in_use);
        assert!(remove_guest_image(root.path(), &key));
        assert!(!rootfs.exists() && !marker.exists());
        // After a removal the next attempt rebuilds, and GC cannot take the image while it is built.
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let root_path = root.path().to_path_buf();
        let rebuilt = ensure(
            root.path(),
            &image,
            &|image: &str, digest: &str, _: &Store, rootfs: &Path, meta: &Path, _: &AtomicBool| {
                assert!(
                    !remove_guest_image(&root_path, &key),
                    "GC cannot take an image out from under the attempt that builds it"
                );
                fake_build(&calls, 2048, Duration::ZERO, image, digest, rootfs, meta)
            },
        )
        .unwrap();
        assert!(rebuilt.record.built);
    }

    #[test]
    fn budget_eviction_takes_the_least_recently_used_and_spares_held_images() {
        let root = tempfile::tempdir().unwrap();
        let hour = Duration::from_secs(3_600);
        let digests: Vec<String> = (1..=4).map(|n| format!("sha256:{n:064x}")).collect();
        let shapes = [
            (1000u64, hour * 3),
            (2000, hour * 9),
            (4000, hour * 30),
            (8000, hour),
        ];
        let mut keys = Vec::new();
        for (digest, (bytes, idle)) in digests.iter().zip(shapes) {
            let image = image_ref(digest);
            let (_, marker) = plant_image(root.path(), &image, digest, bytes);
            age(&marker, idle);
            keys.push(image_key(&Store::Shared, &image));
        }
        // The least recently used image (idle 30 h) belongs to a running attempt.
        let held = guest_image(root.path(), &image_ref(&digests[2]), &Store::Shared).unwrap();
        age(
            &images_dir(root.path()).join(format!("{}.json", keys[2])),
            hour * 30,
        );
        let images = crate::images::Images::new(PathBuf::new());
        let guests = guest_images(root.path());
        let total: u64 = guests.iter().map(|g| g.bytes).sum();
        assert_eq!(total, 15_000);
        // A 12 000 byte budget with nothing else in the store: 3 000 bytes must go.
        let over = crate::images::guest_overage(total, 0, 12_000);
        assert_eq!(over, 3_000);
        let victims = images.reclaimable_guests(&guests, over, None);
        // The held image is skipped; of the rest the 9 h one (2 000 bytes) goes first, then the 3 h one
        // (1 000 bytes), which is enough. The 1 h image is untouched.
        assert_eq!(victims, [keys[1].clone(), keys[0].clone()]);
        for key in &victims {
            assert!(remove_guest_image(root.path(), key));
        }
        let left = guest_images(root.path());
        assert_eq!(left.iter().map(|g| g.bytes).sum::<u64>(), 12_000);
        assert!(left.iter().any(|g| g.key == keys[2] && g.in_use));
        drop(held);
    }

    #[test]
    fn a_glob_is_fetched_as_the_directory_it_starts_from() {
        // The agent returns literal paths: a pattern must name where to look, the host applies the glob.
        assert_eq!(fetch_roots(&["out/**"]), ["out"]);
        assert_eq!(fetch_roots(&["target/release/*.so"]), ["target/release"]);
        assert_eq!(fetch_roots(&["out/app", "missing"]), ["out/app", "missing"]);
        assert_eq!(fetch_roots(&["./reports/{a,b}.xml"]), ["reports"]);
        // A leading glob needs the whole workspace, which swallows the other roots.
        assert_eq!(fetch_roots(&["out/**", "**/*.xml", "x"]), ["."]);
        assert_eq!(fetch_roots(&["*"]), ["."]);
        // A path under another fetched path travels once; a longer name that merely shares a prefix stays.
        assert_eq!(
            fetch_roots(&["out/**", "out/deep/*.txt", "output/**"]),
            ["out", "output"]
        );
        assert!(fetch_roots(&[]).is_empty());
    }

    #[test]
    fn only_old_files_no_complete_image_owns_are_orphans() {
        let key = "a".repeat(32);
        let other = "b".repeat(32);
        let old = ORPHAN_AGE + Duration::from_secs(1);
        let young = Duration::from_secs(5);
        let files = vec![
            (format!("{key}.ext4"), old),
            (format!("{key}.json"), old),
            (format!("{key}.ext4.99.7"), old),
            (format!("{key}.json.99.7"), old),
            (format!("{key}.env"), old),
            (format!("{other}.ext4"), old),
            (format!("{other}.ext4.99.7"), young),
            ("notes".to_owned(), old),
        ];
        let mut found = orphans(&files);
        found.sort_unstable();
        let mut want = [
            format!("{key}.ext4.99.7"),
            format!("{key}.json.99.7"),
            format!("{key}.env"),
            format!("{other}.ext4"),
            "notes".to_owned(),
        ];
        want.sort_unstable();
        assert_eq!(found, want.iter().map(String::as_str).collect::<Vec<_>>());
        // A pair that is still young is kept whole, and so is a half that a build is finishing.
        assert!(orphans(&[(format!("{key}.ext4"), young)]).is_empty());
    }

    #[test]
    fn sweeping_removes_the_orphans_and_keeps_complete_images() {
        let root = tempfile::tempdir().unwrap();
        let image = image_ref(DIGEST);
        let (rootfs, marker) = plant_image(root.path(), &image, DIGEST, 2048);
        age(&rootfs, ORPHAN_AGE * 2);
        age(&marker, ORPHAN_AGE * 2);
        let dir = images_dir(root.path());
        let key = image_key(&Store::Shared, &image);
        let failed = dir.join(format!("{key}.ext4.1.2"));
        let leftover = dir.join(format!("{key}.env"));
        let building = dir.join(format!("{}.ext4.3.4", "d".repeat(32)));
        for file in [&failed, &leftover, &building] {
            fs::write(file, b"x").unwrap();
        }
        age(&failed, ORPHAN_AGE * 2);
        age(&leftover, ORPHAN_AGE * 2);
        assert_eq!(sweep_guest_orphans(root.path()), 2);
        assert!(rootfs.exists() && marker.exists() && building.exists());
        assert!(!failed.exists() && !leftover.exists());
        assert_eq!(sweep_guest_orphans(root.path()), 0);
        assert_eq!(sweep_guest_orphans(&root.path().join("nowhere")), 0);
    }

    /// A complete snapshot of the image `key`, as a finished build publishes it.
    fn plant_snapshot(root: &Path, key: &str, suffix: &str, bytes: usize) -> String {
        let name = format!("{key}-{suffix}");
        let staged = snapshot::staging(root, &name, "t").unwrap();
        for file in ["state", "mem", "scratch.ext4"] {
            fs::write(staged.join(file), vec![9u8; bytes]).unwrap();
        }
        snapshot::publish(root, &name, saved::VMM, "0123456789abcdef", &staged).unwrap();
        name
    }

    #[test]
    fn an_images_snapshots_count_against_its_budget_and_go_with_it() {
        let root = tempfile::tempdir().unwrap();
        let image = image_ref(DIGEST);
        plant_image(root.path(), &image, DIGEST, 1000);
        let key = image_key(&Store::Shared, &image);
        assert_eq!(guest_images(root.path())[0].bytes, 1000);
        let a = plant_snapshot(root.path(), &key, "aaaaaaaaaaaaaaaa", 8192);
        plant_snapshot(root.path(), &key, "bbbbbbbbbbbbbbbb", 8192);
        // Another image's snapshot is neither counted nor removed.
        let other_key = "f".repeat(32);
        let other = plant_snapshot(root.path(), &other_key, "cccccccccccccccc", 8192);
        let counted = guest_images(root.path())[0].bytes;
        assert!(counted >= 1000 + 2 * 3 * 8192, "{counted}");
        assert!(snapshot::open(root.path(), &a).is_some());
        assert!(remove_guest_image(root.path(), &key));
        assert!(
            snapshot::open(root.path(), &a).is_none(),
            "a snapshot is useless without its root file system"
        );
        assert!(snapshot::open(root.path(), &other).is_some());
    }

    #[test]
    fn a_start_after_a_power_cut_removes_the_guest_images_and_snapshots_that_were_new() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("data");
        let systemctl = FakeSystemctl::new(temp.path(), "inactive", "", 0);
        let (new, old) = (image_ref(DIGEST), image_ref(OTHER));
        plant_image(&root, &new, DIGEST, 1000);
        plant_image(&root, &old, OTHER, 1000);
        let new = image_key(&Store::Shared, &new);
        let old = image_key(&Store::Shared, &old);
        let of_new = plant_snapshot(&root, &new, "aaaaaaaaaaaaaaaa", 16);
        let new_of_old = plant_snapshot(&root, &old, "bbbbbbbbbbbbbbbb", 16);
        let old_of_old = plant_snapshot(&root, &old, "cccccccccccccccc", 16);
        let dir = images_dir(&root);
        for name in [&new, &new_of_old] {
            drop(unwritten::note(&dir, name).unwrap());
        }
        let start = || {
            reconcile_with(systemctl.program.as_os_str(), &root).unwrap();
            let there = [&of_new, &new_of_old, &old_of_old]
                .map(|name| snapshot::open(&root, name).is_some());
            (guest_images(&root).len(), there)
        };
        assert_eq!(start(), (2, [true; 3]), "the same boot");

        for note in fs::read_dir(dir.join("sentinel-unwritten")).unwrap() {
            let note = note.unwrap().path();
            let text = fs::read_to_string(&note).unwrap();
            let (_, name) = text.split_once('\n').unwrap();
            fs::write(&note, format!("the-boot-before\n{name}")).unwrap();
        }
        assert_eq!(start(), (1, [false, false, true]));
        assert!(unwritten::damaged(&dir).unwrap().is_empty());
    }

    #[test]
    fn a_start_removes_the_snapshot_a_killed_worker_was_about_to_publish() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("data");
        let systemctl = FakeSystemctl::new(temp.path(), "inactive", "", 0);
        let name = plant_snapshot(&root, &"f".repeat(32), "aaaaaaaaaaaaaaaa", 16);
        let staged = snapshot::staging(&root, &name, "dead").unwrap();
        fs::write(staged.join("mem"), b"of a private image").unwrap();
        reconcile_with(systemctl.program.as_os_str(), &root).unwrap();
        assert!(!staged.exists());
        assert!(snapshot::open(&root, &name).is_some());
    }

    #[test]
    fn the_orphan_sweep_takes_old_snapshots_of_missing_images_and_abandoned_builds() {
        let root = tempfile::tempdir().unwrap();
        let image = image_ref(DIGEST);
        plant_image(root.path(), &image, DIGEST, 1000);
        let key = image_key(&Store::Shared, &image);
        let kept = plant_snapshot(root.path(), &key, "aaaaaaaaaaaaaaaa", 16);
        let lost_key = "e".repeat(32);
        let lost = plant_snapshot(root.path(), &lost_key, "bbbbbbbbbbbbbbbb", 16);
        let abandoned = snapshot::staging(root.path(), &kept, "dead").unwrap();
        for path in [
            snapshot::dir(root.path()).join(&lost),
            snapshot::dir(root.path()).join(&kept),
            abandoned.clone(),
        ] {
            fs::File::open(&path)
                .unwrap()
                .set_modified(SystemTime::now() - ORPHAN_AGE - Duration::from_secs(60))
                .unwrap();
        }
        assert_eq!(sweep_guest_orphans(root.path()), 2);
        assert!(snapshot::open(root.path(), &kept).is_some());
        assert!(snapshot::open(root.path(), &lost).is_none());
        assert!(!abandoned.exists());
        // A young orphan is a build that may still be running.
        let young = plant_snapshot(root.path(), &lost_key, "dddddddddddddddd", 16);
        assert_eq!(sweep_guest_orphans(root.path()), 0);
        assert!(snapshot::open(root.path(), &young).is_some());
    }

    #[test]
    fn a_start_removes_what_former_agents_left_and_nothing_of_its_own() {
        let root = tempfile::tempdir().unwrap();
        let file = |name: &str| {
            let path = root.path().join(name);
            fs::write(&path, name).unwrap();
            path
        };
        let setup = Setup {
            monitor: Monitor::Firecracker(file("firecracker")),
            kernel: file("vmlinux"),
            agent: file("agent"),
            guest_agent: None,
            snapshots: true,
            warm_up: None,
        };
        let own = initramfs(root.path(), &setup).unwrap();
        let dir = own.parent().unwrap();
        for name in [
            "initramfs-0000000000000000.cpio",
            ".initramfs-0000000000000000.0.1",
        ] {
            fs::write(dir.join(name), b"x").unwrap();
        }
        let key = "f".repeat(32);
        let former = plant_snapshot(root.path(), &key, "aaaaaaaaaaaaaaaa", 16);
        assert_eq!(remove_former(root.path(), &setup).unwrap(), 3);
        assert!(own.exists());
        assert!(snapshot::open(root.path(), &former).is_none());
        assert_eq!(remove_former(root.path(), &setup).unwrap(), 0);
    }

    #[test]
    fn a_job_whose_guest_image_is_there_needs_no_image_unless_the_registry_has_to_be_asked() {
        let root = tempfile::tempdir().unwrap();
        let image = image_ref(DIGEST);
        let images = crate::images::Images::with_download(|_, _, _, _, _| panic!("not needed"));
        let ready =
            |credential| images.ready_guest(root.path(), &image, credential, &Store::Shared);
        assert!(ready([0; 32]).is_none());
        let (rootfs, _) = plant_image(root.path(), &image, DIGEST, 1000);
        assert!(ready([1; 32]).is_none(), "a tenant's own access is checked");
        assert!(!images.holds(DIGEST));
        let held = ready([0; 32]).unwrap();
        assert_eq!(held.rootfs, rootfs);
        assert!(images.holds(DIGEST), "it counts as used");
        let key = image_key(&Store::Shared, &image);
        assert!(
            !remove_guest_image(root.path(), &key),
            "until the VM has it"
        );
        drop(held);
        assert!(remove_guest_image(root.path(), &key));
    }

    #[test]
    fn removing_a_vm_never_follows_its_image_link_into_the_cache() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("data");
        let image = image_ref(DIGEST);
        let (rootfs, _) = {
            fs::create_dir_all(&root).unwrap();
            plant_image(&root, &image, DIGEST, 1000)
        };
        let attempt = AttemptId::new();
        let dir = vm_files(&root, attempt);
        // The files a start leaves: the image, sockets, the saved state.
        std::os::unix::fs::symlink(&rootfs, dir.join("image.ext4")).unwrap();
        for file in ["state", "mem", "netns.pid", "uplink"] {
            fs::write(dir.join(file), b"x").unwrap();
        }
        let systemctl = FakeSystemctl::new(temp.path(), "inactive", "", 0);
        remove_named_with(systemctl.program.as_os_str(), &root, attempt).unwrap();
        assert!(!dir.exists());
        assert!(rootfs.is_file(), "the cached root file system survives");
        // A failed warm start empties the directory the same way, keeping the directory itself.
        let again = vm_files(&root, attempt);
        std::os::unix::fs::symlink(&rootfs, again.join("image.ext4")).unwrap();
        clear_dir(&again).unwrap();
        assert!(again.is_dir() && fs::read_dir(&again).unwrap().next().is_none());
        assert!(rootfs.is_file());
    }

    #[test]
    fn a_template_vm_a_crashed_worker_left_is_reconciled_like_any_vm() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("data");
        let builder = AttemptId::new();
        let dir = vm_files(&root, builder);
        for file in ["state", "mem", "api.sock"] {
            fs::write(dir.join(file), b"x").unwrap();
        }
        let systemctl = FakeSystemctl::new(
            temp.path(),
            "inactive",
            &format!(
                "{}.scope loaded active running x\n",
                unit_name(&root, builder)
            ),
            0,
        );
        assert_eq!(
            reconcile_with(systemctl.program.as_os_str(), &root).unwrap(),
            1
        );
        assert!(!dir.exists() && owned(&root).is_empty());
    }

    #[test]
    fn the_guest_keeps_exactly_the_paths_the_worker_delivers_secrets_to_in_memory() {
        assert_eq!(
            agent::SECRET_MOUNTS,
            [
                crate::attempt::SECRET_FILES_MOUNT,
                crate::attempt::SECRET_ENV_MOUNT
            ]
        );
    }

    #[test]
    fn the_cpu_configuration_clears_the_bits_that_advertise_virtualization() {
        let config: serde_json::Value = serde_json::from_str(CPU_CONFIG).unwrap();
        let cleared = |leaf: &str, register: &str| -> u32 {
            let modifiers = config["cpuid_modifiers"].as_array().unwrap();
            let entry = modifiers.iter().find(|m| m["leaf"] == leaf).unwrap();
            assert_eq!(entry["subleaf"], "0x0");
            let modifier = entry["modifiers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["register"] == register)
                .unwrap();
            let bitmap = modifier["bitmap"]
                .as_str()
                .unwrap()
                .strip_prefix("0b")
                .unwrap();
            assert_eq!(bitmap.len(), 32);
            bitmap
                .chars()
                .rev()
                .enumerate()
                .fold(0, |acc, (bit, c)| match c {
                    '0' => acc | 1 << bit,
                    'x' => acc,
                    other => panic!("bit {bit} is {other}, not a 0 or an x"),
                })
        };
        assert_eq!(cleared("0x1", "ecx"), 1 << 5, "VMX");
        assert_eq!(cleared("0x80000001", "ecx"), 1 << 2, "SVM");
        assert_eq!(config["cpuid_modifiers"].as_array().unwrap().len(), 2);
    }

    /// A stand-in for `systemctl`: logs every call and answers `is-active` and `list-units` as told.
    struct FakeSystemctl {
        program: PathBuf,
        log: PathBuf,
    }

    impl FakeSystemctl {
        fn new(dir: &Path, is_active: &str, listing: &str, list_exit: i32) -> Self {
            let log = dir.join("systemctl.log");
            let program = dir.join("systemctl");
            let script = format!(
                "#!/bin/sh\necho \"$*\" >> '{log}'\ncase \"$2\" in\n  is-active) echo '{is_active}';;\n  list-units) cat '{list}'; test {list_exit} -eq 0 || {{ echo 'bus unreachable' >&2; exit {list_exit}; }};;\nesac\nexit 0\n",
                log = log.display(),
                list = dir.join("listing.txt").display(),
            );
            fs::write(dir.join("listing.txt"), listing).unwrap();
            fs::write(&program, script).unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
            FakeSystemctl { program, log }
        }

        fn calls(&self) -> String {
            fs::read_to_string(&self.log).unwrap_or_default()
        }
    }

    #[test]
    fn a_console_keeps_the_last_lines_of_a_flood() {
        let (console, mut output) = Console::open().unwrap();
        for _ in 0..64 {
            output.write_all(&[b'x'; 4096]).unwrap();
        }
        output
            .write_all(b"\nmount: no such device\nboot failed\n")
            .unwrap();
        drop(output);
        while !console.reader.is_finished() {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(console.text.lock().unwrap().len() <= CONSOLE_BYTES);
        let tail = console.tail();
        assert!(tail.contains("mount: no such device"), "{tail}");
        assert!(tail.contains("boot failed"), "{tail}");
    }

    fn vm_files(root: &Path, attempt: AttemptId) -> PathBuf {
        let dir = vm_dir(root, attempt);
        fs::create_dir_all(&dir).unwrap();
        for file in ["scratch.ext4", "vm.json"] {
            fs::write(dir.join(file), b"x").unwrap();
        }
        dir
    }

    #[test]
    fn a_stream_that_broke_with_its_vm_is_told_as_the_end_of_the_vm() {
        let broken = || Error::Io(io::ErrorKind::BrokenPipe.into());
        let told = |script: &str, error: Error| {
            let dir = tempfile::tempdir().unwrap();
            let (console, output) = Console::open().unwrap();
            let vmm = Command::new("sh")
                .args(["-c", script])
                .current_dir(dir.path())
                .stdin(std::process::Stdio::piped())
                .stdout(output)
                .spawn()
                .unwrap();
            let vmm = Mutex::new(vmm);
            let told = blamed(error, &vmm, dir.path(), &console).to_string();
            let mut vmm = vmm.into_inner().unwrap();
            let _ = vmm.kill();
            vmm.wait().unwrap();
            told
        };
        let killed = told("sleep 0.1; echo 137 1 >ended", broken());
        assert!(killed.contains("memory ran out"), "{killed}");
        let crashed = told("echo 'Kernel panic - not syncing'", broken());
        assert!(crashed.contains("Kernel panic"), "{crashed}");
        let closed = || Error::Runtime("the guest agent closed the connection".into());
        assert!(told("echo 137 1 >ended", closed()).contains("memory ran out"));
        // One that still runs, and an error that no end of it can make.
        assert_eq!(told("read -r _", broken()), broken().to_string());
        let canceled = canceled_start().to_string();
        assert_eq!(told("echo 137 1 >ended", canceled_start()), canceled);
    }

    #[test]
    fn bounds_that_a_drop_in_changed_are_noticed() {
        let job = (1 << 30) + 1_000;
        let page = |bytes: u64| (bytes / 4096 * 4096).to_string();
        let high = page(memory::high_bytes(job));
        let max = page(memory::reserved_bytes(job));
        assert_eq!(other_bounds(job, &high, &max), None);
        let told = other_bounds(job, &high, "max").unwrap();
        assert!(told.contains("memory.max max instead of"), "{told}");
        assert!(other_bounds(job, "max", &max).is_some());
    }

    #[test]
    fn only_a_vmm_that_was_killed_is_one_that_was_lost() {
        assert!(lost_by("137 1\n").unwrap().contains("memory ran out"));
        assert!(lost_by("143 1\n").unwrap().contains("memory ran out"));
        assert!(lost_by("137 0\n").unwrap().contains("from outside"));
        // Shut down by the guest, ended by an error of its own, and stopped.
        for own in ["0 0", "1 0", "148 0", "143 0", "0 2", ""] {
            assert_eq!(lost_by(own), None, "{own}");
        }
    }

    #[test]
    fn scopes_are_named_per_data_root() {
        let attempt = AttemptId::new();
        let (a, b) = (Path::new("/data/worker-a"), Path::new("/data/worker-b"));
        assert_ne!(unit_prefix(a), unit_prefix(b));
        assert!(unit_name(a, attempt).starts_with(&unit_prefix(a)));
        assert_eq!(
            scope_name(a, attempt),
            format!("{}.scope", unit_name(a, attempt))
        );
        let listing = format!(
            "{mine}.scope loaded active running Sentinel VM\n{theirs}.scope loaded active running Sentinel VM\nunrelated.service loaded active running x\n{prefix}not-an-attempt.scope loaded failed failed x\n\n",
            mine = unit_name(a, attempt),
            theirs = unit_name(b, AttemptId::new()),
            prefix = unit_prefix(a),
        );
        assert_eq!(parse_units(&listing, &unit_prefix(a)), vec![attempt]);
    }

    #[test]
    fn startup_reconciliation_removes_every_leftover_vm_and_its_files() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("data");
        let (with_dir, scope_only) = (AttemptId::new(), AttemptId::new());
        let dir = vm_files(&root, with_dir);
        let stranger = AttemptId::new();
        let ended = AttemptId::new();
        let listing = format!(
            "{}.scope loaded active running x\n{}.scope loaded inactive dead x\n{}.scope loaded failed failed x\n{}.scope loaded active running x\n",
            unit_name(&root, scope_only),
            unit_name(&root, ended),
            unit_name(&root, with_dir),
            unit_name(Path::new("/another/worker"), stranger),
        );
        let systemctl = FakeSystemctl::new(temp.path(), "inactive", &listing, 0);
        assert_eq!(
            reconcile_with(systemctl.program.as_os_str(), &root).unwrap(),
            2
        );
        assert!(
            !dir.exists(),
            "the scratch disk goes with the VM's directory"
        );
        assert!(owned(&root).is_empty());
        let calls = systemctl.calls();
        for attempt in [with_dir, scope_only] {
            let scope = scope_name(&root, attempt);
            assert!(
                calls.contains(&format!("kill --signal=SIGKILL {scope}")),
                "{calls}"
            );
            assert!(calls.contains(&format!("stop {scope}")), "{calls}");
        }
        assert!(
            !calls.contains(&stranger.to_string()),
            "another worker's VM is not ours"
        );
        // Nothing left: the second pass finds nothing and removes nothing.
        let later = temp.path().join("later");
        fs::create_dir_all(&later).unwrap();
        let systemctl = FakeSystemctl::new(&later, "inactive", "", 0);
        assert_eq!(
            reconcile_with(systemctl.program.as_os_str(), &root).unwrap(),
            0
        );
    }

    #[test]
    fn a_host_that_never_ran_a_microvm_is_not_asked_about_scopes() {
        let temp = tempfile::tempdir().unwrap();
        let systemctl = FakeSystemctl::new(temp.path(), "inactive", "", 1);
        let root = temp.path().join("data");
        fs::create_dir_all(&root).unwrap();
        assert_eq!(
            reconcile_with(systemctl.program.as_os_str(), &root).unwrap(),
            0
        );
        assert_eq!(systemctl.calls(), "");
    }

    #[test]
    fn a_scope_listing_that_fails_is_reported_not_taken_for_none() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("data");
        fs::create_dir_all(root.join(DIR)).unwrap();
        let systemctl = FakeSystemctl::new(temp.path(), "inactive", "", 1);
        let error = reconcile_with(systemctl.program.as_os_str(), &root).unwrap_err();
        assert!(
            error.to_string().contains("listing microVM scopes")
                && error.to_string().contains("bus unreachable"),
            "{error}"
        );
    }

    #[test]
    fn a_scope_that_will_not_stop_keeps_its_directory_and_fails_the_removal() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("data");
        let attempt = AttemptId::new();
        let dir = vm_files(&root, attempt);
        let running = FakeSystemctl::new(temp.path(), "active", "", 0);
        assert!(remove_named_with(running.program.as_os_str(), &root, attempt).is_err());
        assert!(dir.exists(), "the VM is still found by name");
        net::install(&dir, None, false).unwrap();
        let failed = undo_start(
            running.program.as_os_str(),
            &root,
            attempt,
            canceled_start(),
        );
        std::assert_matches!(failed, Error::Unremoved(_));
        assert!(dir.exists(), "and after a failed start too");
        assert!(reconcile_with(running.program.as_os_str(), &root).is_err());
        // Without the user's bus it answers nothing on its output.
        let silent = FakeSystemctl::new(temp.path(), "", "", 0);
        assert!(remove_named_with(silent.program.as_os_str(), &root, attempt).is_err());
        assert!(dir.exists(), "nobody knows whether it still runs");
        let stopped = FakeSystemctl::new(temp.path(), "inactive", "", 0);
        remove_named_with(stopped.program.as_os_str(), &root, attempt).unwrap();
        assert!(!dir.exists());
        // Removing what is not there is not an error.
        remove_named_with(stopped.program.as_os_str(), &root, attempt).unwrap();
        // And a host with no systemctl at all has no scopes to be running.
        let dir = vm_files(&root, attempt);
        remove_named_with(OsStr::new("/nonexistent/systemctl"), &root, attempt).unwrap();
        assert!(!dir.exists());
    }

    /// The worker was killed between `systemd-run` and the scope: the scope comes up only after the first look at it,
    /// and must not find a directory to start its VM from.
    #[test]
    fn a_vm_still_on_its_way_into_its_scope_is_waited_for_and_stopped() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("data");
        let attempt = AttemptId::new();
        let dir = vm_files(&root, attempt);
        net::install(&dir, None, false).unwrap();
        let systemctl = FakeSystemctl::new(temp.path(), "inactive", "", 0);
        let held = fs::File::open(net::launch_script(&dir)).unwrap();
        held.lock_shared().unwrap();
        let mut launcher = Command::new("/bin/sh")
            .arg("-c")
            .arg("sleep 0.3; test -d \"$1\" && echo 'the scope starts' >> \"$2\"")
            .arg("sh")
            .arg(&dir)
            .arg(&systemctl.log)
            .stdin(held)
            .spawn()
            .unwrap();
        assert_eq!(
            reconcile_with(systemctl.program.as_os_str(), &root).unwrap(),
            1
        );
        assert!(launcher.wait().unwrap().success(), "{}", systemctl.calls());
        assert!(!dir.exists());
        let calls = systemctl.calls();
        let (_, after) = calls.split_once("the scope starts").unwrap();
        assert!(after.contains("stop "), "{calls}");
    }

    /// Accepts one connection, answers the greeting of both sides and hands the stream to `serve`.
    fn serve_agent<T: Send + 'static>(
        socket: &Path,
        serve: impl FnOnce(UnixStream) -> T + Send + 'static,
    ) -> thread::JoinHandle<T> {
        let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = Vec::new();
            let mut byte = [0u8; 1];
            while stream.read_exact(&mut byte).is_ok() {
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            assert!(line.starts_with(b"CONNECT "));
            stream.write_all(b"OK 1\n").unwrap();
            let hello: Request = agent::read(&mut stream).unwrap().unwrap();
            assert!(matches!(hello, Request::Hello { .. }));
            agent::write(
                &mut stream,
                &Reply::Ready {
                    version: agent::VERSION,
                    kernel: "test".into(),
                },
            )
            .unwrap();
            serve(stream)
        })
    }

    #[test]
    fn an_agent_of_another_version_ends_the_wait_at_once() {
        let temp = tempfile::tempdir().unwrap();
        let socket = temp.path().join("a.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let agent = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = [0; 64];
            assert!(stream.read(&mut line).unwrap() > 0);
            stream.write_all(b"OK 1\n").unwrap();
            let _: Request = agent::read(&mut stream).unwrap().unwrap();
            let ready = Reply::Ready {
                version: agent::VERSION - 1,
                kernel: "test".into(),
            };
            agent::write(&mut stream, &ready).unwrap();
        });
        let far = Instant::now() + Duration::from_secs(3600);
        let error = connect(&socket, far, &mut || true).err().unwrap();
        assert!(error.to_string().contains("does not fit"), "{error}");
        agent.join().unwrap();
    }

    fn client_of(socket: &Path) -> Client {
        connect(socket, Instant::now() + Duration::from_secs(5), &mut || {
            true
        })
        .unwrap()
    }

    #[test]
    fn a_guest_that_floods_output_is_held_back_and_cannot_stretch_a_wait() {
        const FRAME: usize = 64 << 10;
        const FLOOD: usize = 8 << 30;
        let temp = tempfile::tempdir().unwrap();
        let socket = temp.path().join("a.sock");
        let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let agent = serve_agent(&socket, {
            let sent = Arc::clone(&sent);
            move |mut stream| {
                let frame = agent::encode(&Reply::Output {
                    id: 1,
                    stream: agent::Stream::Stdout,
                    bytes: vec![b'x'; FRAME],
                })
                .unwrap();
                while sent.load(Ordering::Relaxed) < FLOOD && stream.write_all(&frame).is_ok() {
                    sent.fetch_add(FRAME, Ordering::Relaxed);
                }
            }
        });
        let client = client_of(&socket);
        // Nobody asks for a reply: the guest gets as far as the frames in hand and the socket's own buffer.
        let mut before = usize::MAX;
        while before != sent.load(Ordering::Relaxed) {
            before = sent.load(Ordering::Relaxed);
            thread::sleep(Duration::from_millis(300));
        }
        assert!(
            before < 8 << 20,
            "the worker took {before} bytes nobody read"
        );

        let started = Instant::now();
        assert!(matches!(
            client.control(Duration::from_millis(50)),
            Err(Error::Timeout(_))
        ));
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(client);
        agent.join().unwrap();
        assert!(sent.load(Ordering::Relaxed) < FLOOD);
    }

    #[test]
    fn a_guest_that_streams_a_little_now_and_then_uses_the_patience_up() {
        const PATIENCE: Duration = Duration::from_millis(400);
        const FRAMES: usize = 100;
        let read = |frame: usize| {
            let (tx, replies) = mpsc::sync_channel(REPLY_FRAMES);
            let guest = thread::spawn(move || {
                for _ in 0..FRAMES {
                    if tx.send(Reply::Data(vec![0; frame])).is_err() {
                        return;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                let _ = tx.send(Reply::End);
            });
            let mut stream = DataIn {
                replies: &replies,
                buf: Vec::new(),
                pos: 0,
                patience: PATIENCE,
                ended: false,
                failed: None,
            };
            let read = io::copy(&mut stream, &mut io::sink());
            drop(replies);
            guest.join().unwrap();
            read
        };
        assert!(read(1).is_err());
        assert_eq!(read(64 << 10).unwrap(), (FRAMES * (64 << 10)) as u64);
    }

    #[test]
    fn a_guest_that_stops_reading_holds_no_request_for_good() {
        let temp = tempfile::tempdir().unwrap();
        let socket = temp.path().join("a.sock");
        let (done, wait) = mpsc::channel::<()>();
        let agent = serve_agent(&socket, move |_stream| {
            let _ = wait.recv();
        });
        let client = client_of(&socket);
        {
            let writer = client.writer.lock().unwrap();
            assert_eq!(writer.write_timeout().unwrap(), Some(CONTROL_TIMEOUT));
            writer
                .set_write_timeout(Some(Duration::from_millis(100)))
                .unwrap();
        }
        let chunk = Request::Data(vec![0; agent::CHUNK]);
        let refused = (0..64).find(|_| client.send(&chunk).is_err());
        assert!(refused.is_some());
        // Not even once there is room again: the last frame is incomplete.
        assert!(client.send(&Request::End).is_err());
        drop(done);
        agent.join().unwrap();
    }

    #[test]
    fn a_list_of_too_many_names_ends_as_an_error_and_not_with_the_connection() {
        const NAME: &[u8] = b"a/name/of/a/source\0";
        let temp = tempfile::tempdir().unwrap();
        let socket = temp.path().join("a.sock");
        let agent = serve_agent(&socket, |mut stream| {
            // More than are looked up, then two that are fine, then one without its end.
            let many = NAME.repeat(agent::CHUNK / NAME.len());
            let frames = MAX_TOUCHED_BYTES as usize / many.len() + 1;
            for (count, bytes) in [(frames, &many[..]), (1, b"one\0\0".as_slice()), (1, b"one")] {
                let _: Option<Request> = agent::read(&mut stream).unwrap();
                for _ in 0..count {
                    agent::write(&mut stream, &Reply::Data(bytes.to_vec())).unwrap();
                }
                agent::write(&mut stream, &Reply::End).unwrap();
            }
        });
        let client = client_of(&socket);
        let told = || {
            let (mut count, mut last) = (0, Vec::new());
            let end = client.touched("/job/workspace", 1 << 30, &mut |name| {
                count += 1;
                last = name.to_vec();
            });
            (end.map_err(|e| e.to_string()), count, last)
        };
        let (end, count, _) = told();
        assert!(end.unwrap_err().contains("not a list of names"));
        assert_eq!(count, MAX_TOUCHED_BYTES as usize / NAME.len());
        assert_eq!(told(), (Ok(()), 2, Vec::new()));
        assert!(told().0.is_err());
        agent.join().unwrap();
    }

    #[test]
    fn a_reply_that_is_waiting_does_not_carry_a_wait_past_its_deadline() {
        let (tx, rx) = mpsc::sync_channel(1);
        tx.send(Reply::Done).unwrap();
        assert!(matches!(
            recv_before(&rx, Instant::now()),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
    }

    #[test]
    fn an_answer_that_comes_too_late_is_not_taken_for_the_next_one() {
        let temp = tempfile::tempdir().unwrap();
        let socket = temp.path().join("a.sock");
        let (go, late) = mpsc::channel::<()>();
        let agent = serve_agent(&socket, move |mut stream| {
            let _ = agent::read::<Request>(&mut stream);
            late.recv().unwrap();
            let _ = agent::write(&mut stream, &Reply::Done);
            // Stays connected, and never answers the second request.
            let _ = late.recv();
        });
        let client = client_of(&socket);
        client.send(&Request::KillStrays).unwrap();
        assert!(
            client
                .expect_done_within("kill", Duration::from_millis(50))
                .is_err()
        );
        go.send(()).unwrap();
        // The late `Done` answers the first request, and must not pass for the second one's.
        let next = client
            .send(&Request::KillStrays)
            .and_then(|()| client.expect_done_within("kill", Duration::from_secs(5)));
        assert!(next.is_err(), "the connection answers one request behind");
        drop(go);
        agent.join().unwrap();
    }

    fn archive(kind: tar::EntryType, size: u64, content: impl Read) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_path("step.out").unwrap();
        if kind == tar::EntryType::Symlink {
            header.set_link_name("/etc/passwd").unwrap();
        }
        header.set_size(size);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, content).unwrap();
        builder.into_inner().unwrap()
    }

    #[test]
    fn a_fifo_of_the_guest_is_no_file_on_the_host_either() {
        use std::os::unix::fs::FileTypeExt;
        let host = tempfile::tempdir().unwrap();
        let fifo = archive(tar::EntryType::Fifo, 0, io::empty());
        unpack_bounded(io::Cursor::new(fifo), host.path(), &mut (1 << 20), false).unwrap();
        let left = fs::symlink_metadata(host.path().join("step.out")).unwrap();
        assert!(left.file_type().is_fifo());
    }

    #[test]
    fn what_a_step_removed_or_replaced_does_not_stay_on_the_host() {
        let (_temp, workspace, outside) = planted();
        for dir in ["out/deep", "kept"] {
            fs::create_dir_all(workspace.join(dir)).unwrap();
            fs::write(workspace.join(dir).join("old"), "checkout").unwrap();
        }
        clear_path(&workspace, "out/deep/old").unwrap();
        assert!(!workspace.join("out/deep/old").exists());
        clear_path(&workspace, "out").unwrap();
        assert!(!workspace.join("out").exists());
        clear_path(&workspace, "none/at/all").unwrap();
        // The link goes, and nothing behind it.
        clear_path(&workspace, "link/sub/keep").unwrap();
        assert!(fs::symlink_metadata(workspace.join("link")).is_err());
        assert!(outside.join("sub/keep").exists());
        assert!(workspace.join("kept/old").exists());
        clear_path(&workspace, ".").unwrap();
        assert_eq!(fs::read_dir(&workspace).unwrap().count(), 0);
    }

    #[test]
    fn what_kept_a_cache_from_coming_is_said_without_the_guests_words() {
        let host = tempfile::tempdir().unwrap();
        let unpacked = |kind, name: &str, target: &str| {
            let mut builder = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_size(0);
            header.set_mode(0o644);
            builder.append_link(&mut header, name, target).unwrap();
            let archive = builder.into_inner().unwrap();
            let mut left = 1 << 20;
            unpack_bounded(archive.as_slice(), host.path(), &mut left, false)
        };
        let missing = unpacked(tar::EntryType::Link, "s3cret", "nowhere").unwrap_err();
        let missing = not_copied(&Error::Io(missing), false);
        assert_eq!(
            missing.to_string(),
            "not copied out of the microVM: the worker could not make a hard link (entity not found)"
        );
        let guest = |message: &str| not_copied(&Error::Runtime(message.into()), false);
        let unread = guest("/job/cache/c: get /job/cache/c: s3cret: no (os error 5)");
        assert_eq!(unread, NotCopied::Unread(Some(5)));
        assert!(!unread.to_string().contains("s3cret"));
        assert_eq!(guest("firecracker exited: s3cret"), NotCopied::Lost);
        let io = |error| not_copied(&Error::Io(error), false);
        assert_eq!(io(io::ErrorKind::StorageFull.into()), NotCopied::NoSpace);
        let exceeded = io::Error::new(io::ErrorKind::FileTooLarge, STREAM_EXCEEDED);
        assert_eq!(io(exceeded), NotCopied::TooLarge);
        assert_eq!(io(io::Error::other(STOPPED_SENDING)), NotCopied::Lost);
        assert_eq!(io(io::Error::other("s3cret")), NotCopied::Garbled);
        assert_eq!(not_copied(&Error::Timeout("copy"), true), NotCopied::Late);
    }

    #[test]
    fn an_archive_cannot_make_the_worker_hold_an_endless_name() {
        let host = tempfile::tempdir().unwrap();
        let size = archive::MAX_ENTRY_METADATA + 1;
        let name = archive(
            tar::EntryType::GNULongName,
            size,
            io::repeat(b'n').take(size),
        );
        let mut budget = 1 << 30;
        let error =
            unpack_bounded(io::Cursor::new(name), host.path(), &mut budget, false).unwrap_err();
        assert!(error.to_string().contains("without end"), "{error}");
        assert_eq!(fs::read_dir(host.path()).unwrap().count(), 0);
    }

    /// A guest agent that records the signals sent to it. `answer` is whether it confirms them; `idle` whether
    /// the steps have ended by the time it is asked to wait for them.
    fn fake_agent(
        socket: &Path,
        answer: bool,
        idle: bool,
    ) -> thread::JoinHandle<Vec<(i32, Instant)>> {
        serve_agent(socket, move |mut stream| {
            let mut seen = Vec::new();
            // Until the host hangs up.
            while let Ok(Some(request)) = agent::read::<Request>(&mut stream) {
                match request {
                    Request::SignalAll { signal } => {
                        seen.push((signal, Instant::now()));
                        if answer {
                            agent::write(&mut stream, &Reply::Done).unwrap();
                        }
                    }
                    Request::WaitIdle { timeout_ms } => {
                        if !idle {
                            thread::sleep(Duration::from_millis(u64::from(timeout_ms)));
                        }
                        agent::write(&mut stream, &Reply::Idle(idle)).unwrap();
                    }
                    other => panic!("unexpected {other:?}"),
                }
            }
            seen
        })
    }

    fn terminate(
        systemctl: &FakeSystemctl,
        root: &Path,
        attempt: AttemptId,
        grace: Duration,
    ) -> Result<Terminated> {
        terminate_named_with(
            systemctl.program.as_os_str(),
            root,
            attempt,
            grace,
            Duration::from_millis(200),
            Duration::from_millis(300),
        )
    }

    #[test]
    fn a_cancel_asks_politely_then_forces_through_the_agent() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("d");
        let attempt = AttemptId::new();
        let dir = vm_files(&root, attempt);
        let agent = fake_agent(&dir.join("vsock.sock"), true, false);
        let systemctl = FakeSystemctl::new(temp.path(), "inactive", "", 0);
        let grace = Duration::from_millis(150);
        let outcome = terminate(&systemctl, &root, attempt, grace).unwrap();
        assert_eq!(outcome, Terminated::Forced);
        let seen = agent.join().unwrap();
        assert_eq!(
            seen.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
            [libc::SIGTERM, libc::SIGKILL]
        );
        assert!(
            seen[1].1.duration_since(seen[0].1) >= grace,
            "the step gets its grace"
        );
        assert_eq!(
            systemctl.calls(),
            "",
            "a guest that answers is not killed from outside"
        );
        assert!(
            exists(&root, attempt),
            "the attempt's own teardown removes the VM"
        );
    }

    #[test]
    fn a_step_that_stops_on_the_polite_signal_is_a_graceful_cancel() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("d");
        let attempt = AttemptId::new();
        let dir = vm_files(&root, attempt);
        let agent = fake_agent(&dir.join("vsock.sock"), true, true);
        let systemctl = FakeSystemctl::new(temp.path(), "inactive", "", 0);
        let started = Instant::now();
        let outcome = terminate(&systemctl, &root, attempt, Duration::from_secs(30)).unwrap();
        assert_eq!(outcome, Terminated::Graceful);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the grace period ends with the steps"
        );
        let seen = agent.join().unwrap();
        assert_eq!(
            seen.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
            [libc::SIGTERM],
            "nothing is killed that stopped by itself"
        );
        assert_eq!(systemctl.calls(), "");
    }

    #[test]
    fn a_vm_its_attempt_destroys_within_the_grace_period_is_a_graceful_cancel() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("d");
        let systemctl = FakeSystemctl::new(temp.path(), "inactive", "", 0);
        for asked in [false, true] {
            let attempt = AttemptId::new();
            let dir = vm_files(&root, attempt);
            let agent = serve_agent(&dir.join("vsock.sock"), move |mut stream| {
                let request = agent::read::<Request>(&mut stream).unwrap();
                assert!(matches!(request, Some(Request::SignalAll { .. })));
                if !asked {
                    // Nothing more can be sent once the signal is confirmed.
                    stream.shutdown(std::net::Shutdown::Read).unwrap();
                }
                agent::write(&mut stream, &Reply::Done).unwrap();
                if asked {
                    let request = agent::read::<Request>(&mut stream).unwrap();
                    assert!(matches!(request, Some(Request::WaitIdle { .. })));
                }
            });
            let outcome = terminate(&systemctl, &root, attempt, Duration::from_secs(30)).unwrap();
            assert_eq!(outcome, Terminated::Graceful, "asked: {asked}");
            agent.join().unwrap();
        }
    }

    #[test]
    fn a_guest_that_does_not_answer_a_cancel_loses_its_vm() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("d");
        let attempt = AttemptId::new();
        let dir = vm_files(&root, attempt);
        let agent = fake_agent(&dir.join("vsock.sock"), false, false);
        let systemctl = FakeSystemctl::new(temp.path(), "inactive", "", 0);
        let started = Instant::now();
        let outcome = terminate(&systemctl, &root, attempt, Duration::ZERO).unwrap();
        assert_eq!(outcome, Terminated::Forced);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(agent.join().unwrap().len(), 1);
        assert!(!exists(&root, attempt), "the VM and its files are gone");
        assert!(
            systemctl.calls().contains(&format!(
                "kill --signal=SIGKILL {}",
                scope_name(&root, attempt)
            )),
            "{}",
            systemctl.calls()
        );
    }

    #[test]
    fn a_cancel_that_cannot_reach_the_agent_kills_the_vm() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("d");
        let attempt = AttemptId::new();
        let systemctl = FakeSystemctl::new(temp.path(), "inactive", "", 0);
        assert_eq!(
            terminate(&systemctl, &root, attempt, Duration::ZERO).unwrap(),
            Terminated::Gone,
            "no VM by that name"
        );
        // A socket file nothing listens on: the guest is gone or never came up.
        let dir = vm_files(&root, attempt);
        drop(std::os::unix::net::UnixListener::bind(dir.join("vsock.sock")).unwrap());
        assert_eq!(
            terminate(&systemctl, &root, attempt, Duration::ZERO).unwrap(),
            Terminated::Forced
        );
        assert!(!exists(&root, attempt));
    }

    #[test]
    fn a_cancel_to_a_frozen_vmm_waits_no_longer_than_its_connect_deadline() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("d");
        let attempt = AttemptId::new();
        let dir = vm_files(&root, attempt);
        // A VMM that is stopped still has its socket accepted by the kernel; it never answers the handshake.
        let listener = std::os::unix::net::UnixListener::bind(dir.join("vsock.sock")).unwrap();
        let systemctl = FakeSystemctl::new(temp.path(), "inactive", "", 0);
        let started = Instant::now();
        assert_eq!(
            terminate(&systemctl, &root, attempt, Duration::ZERO).unwrap(),
            Terminated::Forced
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the handshake read ignored the deadline: {:?}",
            started.elapsed()
        );
        assert!(!exists(&root, attempt));
        drop(listener);
    }

    #[test]
    fn a_start_that_was_canceled_makes_no_vm() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("d");
        let setup = Setup {
            monitor: Monitor::Firecracker("/nonexistent/firecracker".into()),
            kernel: "/nonexistent/vmlinux".into(),
            agent: "/nonexistent/agent".into(),
            guest_agent: None,
            snapshots: true,
            warm_up: None,
        };
        let limits = Limits {
            cpu_millis: 1000,
            memory_bytes: 256 << 20,
            pids: 100,
            disk_bytes: 1 << 30,
            lifetime_secs: 60,
        };
        let start = |image: &str, cancel: &AtomicBool| {
            let attempt = AttemptId::new();
            let result = Vm::start_canceled(
                &root,
                &setup,
                WorkerId::new(),
                attempt,
                image,
                None,
                limits,
                temp.path(),
                &[],
                &Store::Shared,
                Network::None,
                cancel,
            );
            (attempt, result)
        };
        let (attempt, result) = start(&image_ref(DIGEST), &AtomicBool::new(true));
        assert!(
            matches!(result, Err(Error::Preparation(ref why)) if why == "microVM start canceled")
        );
        assert!(!exists(&root, attempt));
        // A start that fails before the VM boots leaves no directory behind either.
        let (attempt, result) = start("example.test/i:latest", &AtomicBool::new(false));
        assert!(
            matches!(result, Err(Error::Preparation(ref why)) if why == "image is not pinned by digest")
        );
        assert!(!exists(&root, attempt));
        assert!(owned(&root).is_empty());
    }

    /// A workspace whose checkout planted `link -> outside`, with `outside/sub/keep` standing for a host
    /// directory the worker owns (another tenant's cache, say).
    fn planted() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let outside = temp.path().join("outside");
        fs::create_dir_all(outside.join("sub")).unwrap();
        fs::write(outside.join("sub/keep"), b"precious").unwrap();
        fs::write(outside.join("also"), b"precious").unwrap();
        let workspace = temp.path().join("ws");
        fs::create_dir(&workspace).unwrap();
        std::os::unix::fs::symlink(&outside, workspace.join("link")).unwrap();
        (temp, workspace, outside)
    }

    #[test]
    fn a_cache_view_behind_a_checkout_symlink_is_never_cleared() {
        let (_temp, workspace, outside) = planted();
        // The link as an intermediate component, as the last one, and a link below a real directory.
        fs::create_dir(workspace.join("real")).unwrap();
        std::os::unix::fs::symlink(&outside, workspace.join("real/hop")).unwrap();
        for rel in ["link/sub", "link", "real/hop/sub", "real/hop", "link/./sub"] {
            assert!(
                !clear_view(&workspace, rel).unwrap(),
                "{rel} was treated as a view"
            );
        }
        assert_eq!(fs::read(outside.join("sub/keep")).unwrap(), b"precious");
        assert_eq!(fs::read(outside.join("also")).unwrap(), b"precious");
        assert!(fs::symlink_metadata(workspace.join("link")).is_ok());
    }

    #[test]
    fn a_view_that_leaves_the_workspace_or_names_nothing_is_not_cleared() {
        let (temp, workspace, outside) = planted();
        for rel in ["", ".", "..", "../outside", "/", "/etc", "a/../../outside"] {
            assert!(
                !clear_view(&workspace, rel).unwrap(),
                "{rel:?} was treated as a view"
            );
        }
        assert!(
            !clear_view(&workspace, "absent/dir").unwrap(),
            "a missing view is skipped"
        );
        fs::write(workspace.join("file"), b"x").unwrap();
        assert!(
            !clear_view(&workspace, "file").unwrap(),
            "a file is not a view"
        );
        assert!(outside.join("sub/keep").exists() && temp.path().join("outside/also").exists());
        assert!(workspace.join("file").exists());
    }

    #[test]
    fn a_real_view_is_emptied_in_place_and_its_links_are_removed_not_followed() {
        let (_temp, workspace, outside) = planted();
        let view = workspace.join("vendor/deps");
        fs::create_dir_all(view.join("nested/deeper")).unwrap();
        fs::write(view.join("nested/deeper/old"), b"x").unwrap();
        fs::write(view.join("top"), b"x").unwrap();
        // A link inside the view is removed as a link; what it points at is not touched.
        std::os::unix::fs::symlink(&outside, view.join("escape")).unwrap();
        fs::write(workspace.join("vendor/sibling"), b"stay").unwrap();
        assert!(clear_view(&workspace, "vendor/deps").unwrap());
        assert!(view.is_dir(), "the view itself stays");
        assert_eq!(fs::read_dir(&view).unwrap().count(), 0);
        assert_eq!(fs::read(workspace.join("vendor/sibling")).unwrap(), b"stay");
        assert_eq!(fs::read(outside.join("sub/keep")).unwrap(), b"precious");
    }

    #[test]
    fn a_mount_directory_that_became_a_link_is_refused_not_emptied() {
        let (_temp, workspace, outside) = planted();
        assert!(clear_dir(&workspace.join("link")).is_err());
        assert_eq!(fs::read(outside.join("sub/keep")).unwrap(), b"precious");
        fs::create_dir(workspace.join("mount")).unwrap();
        fs::write(workspace.join("mount/x"), b"x").unwrap();
        clear_dir(&workspace.join("mount")).unwrap();
        assert_eq!(fs::read_dir(workspace.join("mount")).unwrap().count(), 0);
    }

    fn small_tar() -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, body) in [("one.txt", &b"first"[..]), ("dir/two.txt", &b"second"[..])] {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, body).unwrap();
        }
        builder.into_inner().unwrap()
    }

    /// The header of a regular file that claims `size` bytes, as the agent's `append_dir_all` writes for a sparse
    /// file: the apparent length, not what is allocated.
    fn claiming(name: &str, size: u64) -> Vec<u8> {
        let mut header = tar::Header::new_gnu();
        header.set_path(name).unwrap();
        header.set_size(size);
        header.set_mode(0o644);
        header.set_cksum();
        header.as_bytes().to_vec()
    }

    #[test]
    fn a_stream_within_its_budget_unpacks_and_is_charged_by_what_it_carried() {
        let host = tempfile::tempdir().unwrap();
        let tar = small_tar();
        let mut budget = tar.len() as u64 + 4096;
        unpack_bounded(
            io::Cursor::new(tar.clone()),
            host.path(),
            &mut budget,
            false,
        )
        .unwrap();
        assert_eq!(fs::read(host.path().join("one.txt")).unwrap(), b"first");
        assert_eq!(
            fs::read(host.path().join("dir/two.txt")).unwrap(),
            b"second"
        );
        assert_eq!(budget, 4096, "the whole archive was charged");
        // Exactly the budget is allowed; one byte less is not.
        let mut exact = tar.len() as u64;
        unpack_bounded(io::Cursor::new(tar.clone()), host.path(), &mut exact, false).unwrap();
        assert_eq!(exact, 0);
        let mut short = tar.len() as u64 - 1;
        let error =
            unpack_bounded(io::Cursor::new(tar), host.path(), &mut short, false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);
    }

    #[test]
    fn a_guest_cannot_stream_a_sparse_file_past_its_declared_disk() {
        use std::os::unix::fs::MetadataExt;
        let host = tempfile::tempdir().unwrap();
        // `truncate -s 1T` in the guest: a header that claims a terabyte, then zeros for as long as it is read.
        let stream = io::Cursor::new(claiming("big", 1 << 40)).chain(io::repeat(0));
        let mut budget = 1 << 20;
        let error = unpack_bounded(stream, host.path(), &mut budget, false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);
        assert_eq!(error.to_string(), STREAM_EXCEEDED);
        let written = fs::metadata(host.path().join("big"))
            .map(|m| m.blocks() * 512)
            .unwrap_or(0);
        assert!(
            written <= 1 << 20,
            "{written} bytes reached the host disk past a 1 MiB budget"
        );
    }

    #[test]
    fn a_guest_cannot_keep_streaming_after_the_archive_ends() {
        let host = tempfile::tempdir().unwrap();
        // A well-formed archive followed by a stream that never stops, which a drain-to-the-end would follow forever.
        let stream = io::Cursor::new(small_tar()).chain(io::repeat(0));
        let mut budget = 1 << 20;
        let error = unpack_bounded(stream, host.path(), &mut budget, false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);
        assert_eq!(budget, 0);
    }

    #[test]
    fn a_flood_of_entries_is_bounded_by_the_header_each_one_costs() {
        let host = tempfile::tempdir().unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        for i in 0..2000 {
            let mut header = tar::Header::new_gnu();
            header.set_size(0);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, format!("f{i}"), io::empty())
                .unwrap();
        }
        let tar = builder.into_inner().unwrap();
        // 2000 headers of 512 bytes are a megabyte: a budget of 100 KiB admits about 200 of them, no more.
        let mut budget = 100 << 10;
        let error =
            unpack_bounded(io::Cursor::new(tar), host.path(), &mut budget, false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);
        assert!(fs::read_dir(host.path()).unwrap().count() <= 200);
    }

    #[test]
    fn the_stream_budget_is_the_declared_disk_plus_slack() {
        assert_eq!(stream_budget(0), STREAM_SLACK);
        assert_eq!(stream_budget(8 << 30), (8 << 30) + (3 << 30) + STREAM_SLACK);
        assert_eq!(stream_budget(u64::MAX), u64::MAX);
    }
}
