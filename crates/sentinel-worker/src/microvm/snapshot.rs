//! Snapshots of booted guests: what is stored, when it may be used and how it is
//! reclaimed. The VM-driving flows (building a snapshot, restoring one) are in the parent module.
//!
//! A snapshot is a booted, idle guest of one *shape* (image, vCPUs, memory, scratch size, network or not)
//! that has not seen any job data: the VMM's files of its state and of its memory (sparse where the VMM can tell which
//! pages the guest wrote; mapped copy-on-write by every restore, so the page cache backs all of them and each VM pays only
//! for the pages it touches) and the scratch disk as it was at that moment, which every attempt clones before its restore
//! or puts a layer on. `meta.json` is
//! written last and is the marker that the snapshot is complete; its modification time is the last use.
//!
//! A snapshot is only ever valid against the exact bytes it was taken from: the root file system file
//! (rebuilt images are new files with new identities), the guest kernel, the agent (its initramfs name carries
//! the agent's digest), the VMM and the host CPU and kernel that saved the device and CPU state. All of
//! them are in the snapshot's name, so a changed input is a miss. The marker tells the inputs all images share, so
//! that the snapshots of another agent, kernel or VMM are removed at the start of the worker.

use std::{
    collections::HashMap,
    fs,
    io::{self, Read},
    ops::Range,
    os::fd::AsRawFd,
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use super::{DIR, STAMP_AFTER, paced::Paced};

/// Changes with what a snapshot saves or where it expects to find it. A snapshot is a cache: another format is swept.
const FORMAT: u64 = 4;
/// The scratch disk as it was when the state was saved.
pub(super) const SCRATCH: &str = "scratch.ext4";

/// Whether a snapshot that takes `bytes` leaves the disk with room for a job that asks for no size, and half
/// of that again for the images and caches jobs leave behind. A worker without the room for a job is offered none.
pub(super) fn leaves_room(free: Option<u64>, bytes: u64) -> bool {
    free.is_none_or(|free| {
        crate::executor::job_disk_room(free.saturating_sub(bytes))
            >= sentinel_pipeline::schema::ResourcePolicy::DEFAULT
                .default
                .disk_bytes
                / 2
                * 3
    })
}

/// After a snapshot of a shape failed to build, the shape boots cold for this long before another try.
const RETRY_AFTER: Duration = Duration::from_secs(600);

pub(super) fn dir(root: &Path) -> PathBuf {
    root.join(DIR).join("snapshots")
}

/// What a snapshot's guest is configured with; all of it is baked into the saved state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Shape {
    pub system: super::System,
    pub vcpus: u64,
    pub mib: u64,
    pub scratch_bytes: u64,
    pub net: bool,
    /// Whether a Docker engine runs in it.
    pub engine: bool,
}

/// A usable snapshot's files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Snapshot {
    /// Holds what the monitor saved, under the names it knows.
    pub dir: PathBuf,
    pub scratch: PathBuf,
}

/// The identity of a file's bytes as far as a cache needs it: replaced files differ in inode or time.
pub(super) fn file_identity(path: &Path) -> io::Result<String> {
    let meta = fs::metadata(path)?;
    Ok(format!(
        "{}:{}:{}.{:09}",
        meta.len(),
        meta.ino(),
        meta.mtime(),
        meta.mtime_nsec()
    ))
}

/// The host CPU and kernel a snapshot's device and CPU state were saved on, once per process.
fn host_identity() -> &'static str {
    static HOST: OnceLock<String> = OnceLock::new();
    HOST.get_or_init(|| {
        let cpu = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        let first: Vec<&str> = cpu
            .lines()
            .take_while(|line| !line.trim().is_empty())
            .filter(|line| {
                [
                    "vendor_id",
                    "cpu family",
                    "model",
                    "stepping",
                    "microcode",
                    "flags",
                ]
                .iter()
                .any(|key| line.starts_with(key))
            })
            .collect();
        let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        blake3::hash(format!("{}\n{}", first.join("\n"), kernel.trim()).as_bytes()).to_hex()[..16]
            .to_owned()
    })
}

/// What every snapshot of a VMM depends on, whatever its image and shape. A Windows guest has no `initrd`.
pub(super) fn basis(
    initrd: Option<&Path>,
    kernel: &Path,
    vmm: &Path,
    guest_agent: Option<&Path>,
) -> io::Result<String> {
    let mut text = format!(
        "{FORMAT}\0{}\0{}\0{}\0{}\0{}",
        super::CPU_CONFIG,
        initrd
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .unwrap_or(""),
        file_identity(kernel)?,
        file_identity(vmm)?,
        host_identity(),
    );
    if let Some(agent) = guest_agent {
        text = format!("{text}\0{}", file_identity(agent)?);
    }
    Ok(blake3::hash(text.as_bytes()).to_hex()[..16].to_owned())
}

/// The snapshot's name: the image's key (so the image's snapshots are found by prefix) and a digest of
/// everything else the saved state depends on.
pub(super) fn name(
    image_key: &str,
    rootfs: &str,
    basis: &str,
    shape: &Shape,
    boot_args: &str,
) -> String {
    let text = format!(
        "{rootfs}\0{boot_args}\0{basis}\0{}\0{}\0{}\0{}",
        shape.vcpus, shape.mib, shape.scratch_bytes, shape.net,
    );
    format!(
        "{image_key}-{}",
        &blake3::hash(text.as_bytes()).to_hex()[..16]
    )
}

fn is_name(text: &str) -> bool {
    let Some((key, hash)) = text.split_once('-') else {
        return false;
    };
    let hex = |s: &str| s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    key.len() == 32 && hash.len() == 16 && hex(key) && hex(hash)
}

/// Allocated bytes of a file, never more than its apparent size.
fn allocated(path: &Path) -> u64 {
    fs::metadata(path)
        .map(|m| (m.blocks() * 512).min(m.len()))
        .unwrap_or(0)
}

/// What the marker says of a complete snapshot.
struct Meta {
    bytes: u64,
    /// Every file it consists of.
    files: Vec<String>,
    /// Which VMM made it, and the [`basis`] it was made on.
    vmm: String,
    basis: String,
}

impl Meta {
    fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "format": FORMAT,
            "bytes": self.bytes,
            "files": self.files,
            "vmm": self.vmm,
            "basis": self.basis,
        }))
        .expect("a JSON value serializes")
    }

    fn read(snapshot: &Path) -> Option<Meta> {
        Meta::parse(&fs::read(snapshot.join("meta.json")).ok()?)
    }

    fn parse(bytes: &[u8]) -> Option<Meta> {
        let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        if value.get("format")?.as_u64()? != FORMAT {
            return None;
        }
        let files = value.get("files")?.as_array()?.iter();
        Some(Meta {
            bytes: value.get("bytes")?.as_u64()?,
            files: files
                .map(|name| name.as_str().map(str::to_owned))
                .collect::<Option<_>>()?,
            vmm: value.get("vmm")?.as_str()?.to_owned(),
            basis: value.get("basis")?.as_str()?.to_owned(),
        })
    }
}

/// The complete snapshot `name`, stamping its last use when the stamp is old. A directory that is not complete
/// (no marker, a missing or empty file) is not a snapshot.
pub(super) fn open(root: &Path, name: &str) -> Option<Snapshot> {
    if !is_name(name) {
        return None;
    }
    let base = dir(root).join(name);
    let mut marker = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(base.join("meta.json"))
        .ok()?;
    let mut text = Vec::new();
    marker.read_to_end(&mut text).ok()?;
    let meta = Meta::parse(&text)?;
    let snapshot = Snapshot {
        scratch: base.join(SCRATCH),
        dir: base,
    };
    for file in &meta.files {
        if fs::metadata(snapshot.dir.join(file)).ok()?.len() == 0 {
            return None;
        }
    }
    let stamp = marker.metadata().ok()?.modified().ok()?;
    let now = SystemTime::now();
    if now.duration_since(stamp).is_ok_and(|age| age > STAMP_AFTER) {
        let _ = marker.set_modified(now);
    }
    Some(snapshot)
}

/// A directory for a snapshot under construction; [`publish`] makes it the snapshot.
pub(super) fn staging(root: &Path, name: &str, nonce: &str) -> io::Result<PathBuf> {
    let path = dir(root).join(format!(".{name}.{nonce}.building"));
    fs::create_dir_all(&path)?;
    Ok(path)
}

/// Removes every snapshot under construction, whatever its age: nothing builds one while the worker starts.
pub(super) fn remove_unfinished(root: &Path) {
    for entry in fs::read_dir(dir(root)).into_iter().flatten().flatten() {
        if entry.file_name().as_encoded_bytes().starts_with(b".") {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// Completes a staged snapshot: the marker is written after the files are in place, then the directory takes
/// the snapshot's name. Another build of the same name that finished first wins and this one is removed.
pub(super) fn publish(
    root: &Path,
    name: &str,
    vmm: &str,
    basis: &str,
    staged: &Path,
) -> io::Result<()> {
    let mut meta = Meta {
        bytes: 0,
        files: Vec::new(),
        vmm: vmm.to_owned(),
        basis: basis.to_owned(),
    };
    for entry in fs::read_dir(staged)? {
        let entry = entry?;
        meta.bytes += allocated(&entry.path());
        meta.files
            .push(entry.file_name().to_string_lossy().into_owned());
    }
    let marker = staged.join("meta.json");
    let tmp = staged.join("meta.json.tmp");
    fs::write(&tmp, meta.to_json())?;
    fs::rename(&tmp, &marker)?;
    let target = dir(root).join(name);
    match fs::rename(staged, &target) {
        Ok(()) => Ok(()),
        Err(_) if open(root, name).is_some() => {
            let _ = fs::remove_dir_all(staged);
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Removes one snapshot, marker first so no attempt picks up a half-removed one.
pub(super) fn remove(root: &Path, name: &str) -> bool {
    if !is_name(name) {
        return false;
    }
    let base = dir(root).join(name);
    let removed = fs::remove_file(base.join("meta.json")).is_ok();
    let _ = fs::remove_dir_all(&base);
    removed
}

/// Removes every snapshot of one image (its root file system is gone or rebuilt).
pub(super) fn remove_for_image(root: &Path, image_key: &str) -> usize {
    let Ok(entries) = fs::read_dir(dir(root)) else {
        return 0;
    };
    let prefix = format!("{image_key}-");
    entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| name.starts_with(&prefix) && remove(root, name))
        .count()
}

/// The bytes the complete snapshots of each image hold, for the image budget.
pub(super) fn bytes_by_image(root: &Path) -> HashMap<String, u64> {
    let mut out: HashMap<String, u64> = HashMap::new();
    let Ok(entries) = fs::read_dir(dir(root)) else {
        return out;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().into_string().ok() else {
            continue;
        };
        if !is_name(&name) {
            continue;
        }
        let Some(Meta { bytes, .. }) = Meta::read(&entry.path()) else {
            continue;
        };
        if let Some((key, _)) = name.split_once('-') {
            *out.entry(key.to_owned()).or_default() += bytes;
        }
    }
    out
}

/// Removes the snapshots that this VMM made on another basis than this one: no VM will ask for them again. Those of
/// another VMM stay, as does one whose marker this worker cannot read, for [`sweep`]. The count removed.
pub(super) fn keep_only(root: &Path, vmm: &str, basis: &str) -> usize {
    let entries = fs::read_dir(dir(root)).into_iter().flatten().flatten();
    entries
        .filter(|entry| entry.file_name().to_str().is_some_and(is_name))
        .filter(|entry| is_former(&entry.path(), vmm, basis).unwrap_or(false))
        .filter(|entry| fs::remove_dir_all(entry.path()).is_ok())
        .count()
}

/// Whether this VMM made the snapshot on another basis, of which the format is a part. The first two formats did not say
/// who made one: only Firecracker did.
fn is_former(snapshot: &Path, vmm: &str, basis: &str) -> Option<bool> {
    let text = fs::read(snapshot.join("meta.json")).ok()?;
    let meta: serde_json::Value = serde_json::from_slice(&text).ok()?;
    Some(match meta["format"].as_u64()? {
        1 | 2 => vmm == super::saved::VMM,
        3..=FORMAT => meta["vmm"].as_str()? == vmm && meta["basis"].as_str()? != basis,
        _ => false,
    })
}

/// Removes what no complete image owns and what is an old, abandoned build: snapshots of images that are gone,
/// and staging directories (`.…building`) older than `max_age`. The count removed.
pub(super) fn sweep(root: &Path, has_image: impl Fn(&str) -> bool, max_age: Duration) -> usize {
    let Ok(entries) = fs::read_dir(dir(root)) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0;
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let age = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .unwrap_or(Duration::ZERO);
        let orphan = if name.starts_with('.') {
            age >= max_age
        } else if is_name(&name) {
            // No complete image owns it, or it is of a format this worker does not restore (never counted in
            // the budget, so nothing else would remove it).
            let stale = Meta::read(&entry.path()).is_none();
            (stale || !name.split_once('-').is_some_and(|(key, _)| has_image(key)))
                && age >= max_age
        } else {
            age >= max_age
        };
        if orphan && fs::remove_dir_all(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// A copy of `from` for one attempt: a reflink where the file system has them (the copy is copy-on-write on
/// disk, as the memory mapping is in memory), else a copy of only the data extents, so a mostly empty scratch
/// disk costs what it holds and not what it spans.
pub(super) fn clone_file(from: &Path, to: &Path) -> io::Result<()> {
    clone_file_unless(from, to, &AtomicBool::new(false))
}

/// The same for a file whose copy takes so long that nobody who gave it up should wait for the end.
pub(super) fn clone_file_unless(from: &Path, to: &Path, canceled: &AtomicBool) -> io::Result<()> {
    let going = || match canceled.load(Ordering::Acquire) {
        true => Err(io::ErrorKind::Interrupted.into()),
        false => Ok(()),
    };
    going()?;
    let src = fs::File::open(from)?;
    let dst = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(to)?;
    // SAFETY: both descriptors are open files owned here; FICLONE takes the source descriptor as its argument.
    if unsafe { libc::ioctl(dst.as_raw_fd(), libc::FICLONE, src.as_raw_fd()) } == 0 {
        return Ok(());
    }
    let len = src.metadata()?.len();
    dst.set_len(len)?;
    let mut dst = Paced::new(&dst);
    let mut buf = vec![0u8; 1 << 20];
    for data in data_ranges(&src)? {
        copy_extent(&src, &mut dst, data.start, data.end, &mut buf, &going)?;
    }
    Ok(())
}

/// Where a file has data; all else in it is holes. What a file system cannot tell apart counts as data.
pub(super) fn data_ranges(file: &fs::File) -> io::Result<Vec<Range<u64>>> {
    let len = file.metadata()?.len();
    let mut ranges = Vec::new();
    let mut at: u64 = 0;
    while at < len {
        // SAFETY: lseek on an open descriptor.
        let data = unsafe { libc::lseek(file.as_raw_fd(), at as i64, libc::SEEK_DATA) };
        if data < 0 {
            if io::Error::last_os_error().raw_os_error() != Some(libc::ENXIO) {
                ranges.push(at..len);
            }
            break;
        }
        // SAFETY: as above.
        let hole = unsafe { libc::lseek(file.as_raw_fd(), data, libc::SEEK_HOLE) };
        let end = if hole > data { hole as u64 } else { len };
        ranges.push(data as u64..end);
        at = end;
    }
    Ok(ranges)
}

/// Writes `src[from..to]` into `dst` at the same offsets, in bounded reads, as long as `going` says nothing against it.
fn copy_extent(
    src: &fs::File,
    dst: &mut Paced,
    from: u64,
    to: u64,
    buf: &mut [u8],
    going: &dyn Fn() -> io::Result<()>,
) -> io::Result<()> {
    let mut pos = from;
    while pos < to {
        going()?;
        let want = buf.len().min((to - pos) as usize);
        let n = src.read_at(&mut buf[..want], pos)?;
        if n == 0 {
            break;
        }
        dst.write_all_at(&buf[..n], pos)?;
        pos += n as u64;
    }
    Ok(())
}

type Failures = Mutex<HashMap<String, (Instant, String)>>;

fn failures() -> &'static Failures {
    static FAILURES: OnceLock<Failures> = OnceLock::new();
    FAILURES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Why a build of this snapshot failed, recently enough that the shape boots cold without trying again.
pub(super) fn recently_failed(name: &str) -> Option<String> {
    let map = failures().lock().unwrap_or_else(|p| p.into_inner());
    let (at, why) = map.get(name)?;
    (at.elapsed() < RETRY_AFTER).then(|| why.clone())
}

pub(super) fn note_failure(name: &str, why: String) {
    let mut map = failures().lock().unwrap_or_else(|p| p.into_inner());
    map.retain(|_, (at, _)| at.elapsed() < RETRY_AFTER);
    map.insert(name.to_owned(), (Instant::now(), why));
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef";
    const BASIS: &str = "0123456789abcdef";
    const VMM: &str = super::super::saved::VMM;

    fn shape() -> Shape {
        Shape {
            system: crate::microvm::System::Linux,
            vcpus: 2,
            mib: 512,
            scratch_bytes: 1 << 30,
            net: false,
            engine: false,
        }
    }

    fn files(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let kernel = dir.join("vmlinux");
        let firecracker = dir.join("firecracker");
        let initrd = dir.join("initramfs-aaaa.cpio");
        for f in [&kernel, &firecracker, &initrd] {
            fs::write(f, b"x").unwrap();
        }
        (kernel, firecracker, initrd)
    }

    fn named(
        files: &(PathBuf, PathBuf, PathBuf),
        shape: &Shape,
        rootfs: &str,
        args: &str,
    ) -> String {
        let (kernel, firecracker, initrd) = files;
        let basis = basis(Some(initrd), kernel, firecracker, None).unwrap();
        name(KEY, rootfs, &basis, shape, args)
    }

    fn plant(root: &Path, name: &str, bytes: usize) {
        let staged = staging(root, name, "t").unwrap();
        for f in ["state", "mem", "scratch.ext4"] {
            fs::write(staged.join(f), vec![7u8; bytes]).unwrap();
        }
        publish(root, name, VMM, BASIS, &staged).unwrap();
    }

    #[test]
    fn a_snapshot_is_named_by_everything_its_saved_state_depends_on() {
        let dir = tempfile::tempdir().unwrap();
        let files = files(dir.path());
        let base = named(&files, &shape(), "1:2:3.0", "console=ttyS0");
        assert!(is_name(&base) && base.starts_with(KEY), "{base}");
        assert_eq!(base, named(&files, &shape(), "1:2:3.0", "console=ttyS0"));
        let other = |s: Shape| named(&files, &s, "1:2:3.0", "console=ttyS0");
        assert_ne!(
            base,
            other(Shape {
                vcpus: 4,
                ..shape()
            })
        );
        assert_ne!(
            base,
            other(Shape {
                mib: 1024,
                ..shape()
            })
        );
        assert_ne!(
            base,
            other(Shape {
                scratch_bytes: 2 << 30,
                ..shape()
            })
        );
        assert_ne!(
            base,
            other(Shape {
                net: true,
                engine: false,
                ..shape()
            })
        );
        // A rebuilt root file system (a new file) and a changed boot line are new snapshots.
        assert_ne!(base, named(&files, &shape(), "1:9:3.0", "console=ttyS0"));
        assert_ne!(base, named(&files, &shape(), "1:2:3.0", "console=ttyS0 x"));
    }

    #[test]
    fn a_replaced_kernel_agent_or_firecracker_is_a_different_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let (kernel, firecracker, initrd) = files(dir.path());
        let of = |initrd: &Path| basis(Some(initrd), &kernel, &firecracker, None).unwrap();
        let named = |basis: &str| name(KEY, "r", basis, &shape(), "a");
        let own = of(&initrd);
        assert_eq!(own, of(&initrd));
        assert_ne!(own, of(&dir.path().join("initramfs-bbbb.cpio")));
        for file in [&kernel, &firecracker] {
            let before = of(&initrd);
            fs::write(file, b"a longer one").unwrap();
            assert_ne!(before, of(&initrd));
            assert_ne!(named(&before), named(&of(&initrd)));
        }
        assert!(basis(Some(&initrd), &dir.path().join("none"), &firecracker, None).is_err());
        // An exchanged agent is in the memory that is saved.
        let with = |agent: &Path| basis(None, &kernel, &firecracker, Some(agent)).unwrap();
        assert_ne!(with(&initrd), with(&kernel));
    }

    #[test]
    fn only_a_complete_snapshot_opens() {
        let root = tempfile::tempdir().unwrap();
        let n = format!("{KEY}-0123456789abcdef");
        assert!(open(root.path(), &n).is_none());
        // Files without a marker are a build that did not finish.
        let base = dir(root.path()).join(&n);
        fs::create_dir_all(&base).unwrap();
        for f in ["state", "mem", "scratch.ext4"] {
            fs::write(base.join(f), b"x").unwrap();
        }
        assert!(open(root.path(), &n).is_none());
        fs::remove_dir_all(&base).unwrap();
        plant(root.path(), &n, 8);
        let snapshot = open(root.path(), &n).unwrap();
        assert!(snapshot.scratch.is_file());
        // A truncated memory file (a crash after the marker, a full disk) is not used.
        fs::write(snapshot.dir.join("mem"), b"").unwrap();
        assert!(open(root.path(), &n).is_none());
        // A name that is not a snapshot's never reaches the file system.
        assert!(open(root.path(), "../../etc").is_none());
    }

    #[test]
    fn publishing_keeps_the_first_of_two_builds_and_leaves_no_staging_directory() {
        let root = tempfile::tempdir().unwrap();
        let n = format!("{KEY}-0123456789abcdef");
        plant(root.path(), &n, 8);
        let second = staging(root.path(), &n, "second").unwrap();
        for f in ["state", "mem", "scratch.ext4"] {
            fs::write(second.join(f), b"2").unwrap();
        }
        publish(root.path(), &n, VMM, BASIS, &second).unwrap();
        assert!(!second.exists());
        let kept = open(root.path(), &n).unwrap();
        assert_eq!(fs::read(kept.dir.join("mem")).unwrap(), vec![7u8; 8]);
        let leftovers: Vec<_> = fs::read_dir(dir(root.path()))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn an_images_snapshots_are_counted_and_removed_with_it() {
        let root = tempfile::tempdir().unwrap();
        let a = format!("{KEY}-aaaaaaaaaaaaaaaa");
        let b = format!("{KEY}-bbbbbbbbbbbbbbbb");
        let other_key = "fedcba9876543210fedcba9876543210";
        let c = format!("{other_key}-cccccccccccccccc");
        for n in [&a, &b, &c] {
            plant(root.path(), n, 4096);
        }
        let by_image = bytes_by_image(root.path());
        assert!(by_image[KEY] >= by_image[other_key] * 2 - 1);
        assert!(by_image[other_key] > 0);
        assert_eq!(remove_for_image(root.path(), KEY), 2);
        assert!(open(root.path(), &a).is_none() && open(root.path(), &b).is_none());
        assert!(open(root.path(), &c).is_some());
        assert!(!bytes_by_image(root.path()).contains_key(KEY));
    }

    #[test]
    fn sweeping_takes_snapshots_of_missing_images_and_old_staging_only() {
        let root = tempfile::tempdir().unwrap();
        let kept = format!("{KEY}-aaaaaaaaaaaaaaaa");
        let gone = format!("{}-bbbbbbbbbbbbbbbb", "f".repeat(32));
        plant(root.path(), &kept, 4);
        plant(root.path(), &gone, 4);
        let staging_dir = staging(root.path(), &kept, "x").unwrap();
        // Nothing is old enough yet: a build in progress and a fresh snapshot are left alone.
        assert_eq!(
            sweep(root.path(), |k| k == KEY, Duration::from_secs(3600)),
            0
        );
        assert!(staging_dir.exists());
        // With a zero age the staging directory and the snapshot of the missing image go.
        assert_eq!(sweep(root.path(), |k| k == KEY, Duration::ZERO), 2);
        assert!(open(root.path(), &kept).is_some());
        assert!(open(root.path(), &gone).is_none());
        assert!(!staging_dir.exists());
    }

    #[test]
    fn a_snapshot_of_another_format_is_not_opened_and_is_swept_with_its_image_present() {
        let root = tempfile::tempdir().unwrap();
        let old = format!("{KEY}-aaaaaaaaaaaaaaaa");
        let current = format!("{KEY}-bbbbbbbbbbbbbbbb");
        plant(root.path(), &old, 4);
        plant(root.path(), &current, 4);
        fs::write(
            dir(root.path()).join(&old).join("meta.json"),
            br#"{"format":0,"bytes":4}"#,
        )
        .unwrap();
        assert!(open(root.path(), &old).is_none());
        assert!(open(root.path(), &current).is_some());
        // Its image is still there, so only its format marks it for the sweep (and a fresh one is left alone).
        assert_eq!(
            sweep(root.path(), |k| k == KEY, Duration::from_secs(3600)),
            0
        );
        assert_eq!(sweep(root.path(), |k| k == KEY, Duration::ZERO), 1);
        assert!(!dir(root.path()).join(&old).exists());
        assert!(open(root.path(), &current).is_some());
    }

    /// Whether this file system can say where a sparse file's holes are. Without `SEEK_HOLE` a copy cannot skip
    /// them, so the sparse assertion below only holds where the report exists.
    fn holes_are_reported(path: &Path) -> bool {
        let file = fs::File::open(path).unwrap();
        // SAFETY: `file` is an open descriptor.
        unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_HOLE) >= 0 }
    }

    #[test]
    fn a_clone_has_the_bytes_and_only_the_data_extents() {
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("from");
        let file = fs::File::create(&from).unwrap();
        file.set_len(64 << 20).unwrap();
        file.write_all_at(b"head", 0).unwrap();
        file.write_all_at(b"middle", 30 << 20).unwrap();
        file.write_all_at(b"tail", (64 << 20) - 4).unwrap();
        drop(file);
        let to = dir.path().join("to");
        clone_file(&from, &to).unwrap();
        assert_eq!(fs::read(&from).unwrap(), fs::read(&to).unwrap());
        let meta = fs::metadata(&to).unwrap();
        assert_eq!(meta.len(), 64 << 20);
        // A reflink shares the extents and a hole-reporting file system is copied extent by extent, so either way
        // the clone stays sparse. A file system that answers neither (`FICLONE` unsupported and no `SEEK_HOLE`,
        // as ext4 without reflinks does) is copied whole, and holds the same bytes at the same offsets.
        if holes_are_reported(&from) {
            assert!(
                meta.blocks() * 512 < 8 << 20,
                "{} bytes allocated",
                meta.blocks() * 512
            );
        }
        let given_up = clone_file_unless(&from, &dir.path().join("other"), &true.into());
        assert_eq!(given_up.unwrap_err().kind(), io::ErrorKind::Interrupted);
        // The clone is a new file: it refuses to overwrite one.
        assert!(clone_file(&from, &to).is_err());
        fs::write(&to, b"changed").unwrap();
        assert_eq!(&fs::read(&from).unwrap()[..4], b"head");
    }

    #[test]
    fn a_snapshot_is_not_built_where_it_would_leave_no_room_for_a_job() {
        const GIB: u64 = 1 << 30;
        assert!(leaves_room(Some(22 * GIB), 4 * GIB));
        assert!(!leaves_room(Some(20 * GIB), 4 * GIB));
        assert!(leaves_room(Some(20 * GIB), GIB));
        assert!(!leaves_room(Some(2 * GIB), 4 * GIB));
        assert!(leaves_room(None, 4 * GIB));
    }

    #[test]
    fn a_failed_build_is_not_retried_at_once_and_says_why() {
        let n = format!("{KEY}-failedfailedfail");
        assert_eq!(recently_failed(&n), None);
        note_failure(&n, "no guest".into());
        assert_eq!(recently_failed(&n).as_deref(), Some("no guest"));
    }

    #[test]
    fn a_start_keeps_only_the_snapshots_of_its_own_agent_kernel_and_firecracker() {
        let root = tempfile::tempdir().unwrap();
        let (own, other, old, before, windows) = (
            format!("{KEY}-aaaaaaaaaaaaaaaa"),
            format!("{KEY}-bbbbbbbbbbbbbbbb"),
            format!("{KEY}-cccccccccccccccc"),
            format!("{KEY}-dddddddddddddddd"),
            format!("{KEY}-eeeeeeeeeeeeeeee"),
        );
        for name in [&own, &old, &before] {
            plant(root.path(), name, 4);
        }
        for (name, vmm) in [(&other, VMM), (&windows, "another VMM")] {
            let staged = staging(root.path(), name, "t").unwrap();
            for f in ["state", "mem", "scratch.ext4"] {
                fs::write(staged.join(f), b"x").unwrap();
            }
            publish(root.path(), name, vmm, "another agent", &staged).unwrap();
        }
        // As former formats wrote it, the first of which did not say what it was made on.
        for (name, marker) in [
            (&old, r#"{"format":1,"bytes":4}"#),
            (
                &before,
                r#"{"format":3,"bytes":4,"vmm":"firecracker","basis":"fedcba9876543210"}"#,
            ),
        ] {
            fs::write(dir(root.path()).join(name).join("meta.json"), marker).unwrap();
        }
        let building = staging(root.path(), &own, "x").unwrap();
        assert_eq!(keep_only(root.path(), VMM, BASIS), 3);
        assert!(open(root.path(), &own).is_some());
        assert!(!dir(root.path()).join(&other).exists());
        assert!(!dir(root.path()).join(&old).exists());
        assert!(!dir(root.path()).join(&before).exists());
        assert!(building.exists(), "a build may be running");
        assert!(open(root.path(), &windows).is_some(), "not Firecracker's");
        assert_eq!(keep_only(root.path(), "another VMM", BASIS), 1);
        assert!(open(root.path(), &own).is_some(), "Firecracker's");
    }
}
