//! Never hardlink: a shared inode would let one job's write corrupt the generation for every other.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::SystemTime,
};

#[cfg(unix)]
use crate::publish::file_mode;
use crate::{
    manifest::{FileEntry, LinkEntry},
    publish::stamp_file_mode,
    times,
};

const COPY_BUFFER: usize = 256 << 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Reflink,
    Copy,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub files: u64,
    pub bytes: u64,
    pub copied_bytes: u64,
    pub reflinks: u64,
}

/// What one target holds, by path below it; parents before their children.
#[derive(Default)]
pub(crate) struct Tree<'a> {
    pub dirs: Vec<(&'a str, i64)>,
    pub files: Vec<(&'a str, &'a FileEntry)>,
    pub links: Vec<(&'a str, &'a LinkEntry)>,
}

/// Which modification times a restored tree gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Times {
    /// What the listing records.
    Listed,
    /// One time for everything.
    At(i64),
}

impl Times {
    fn of(self, listed: i64) -> SystemTime {
        match self {
            Self::Listed => times::from_ns(listed),
            Self::At(at) => times::from_ns(at),
        }
    }
}

static PROBES: OnceLock<Mutex<BTreeMap<PathBuf, Backend>>> = OnceLock::new();

pub fn detect(cache_root: &Path) -> Backend {
    let key = fs::canonicalize(cache_root).unwrap_or_else(|_| cache_root.to_path_buf());
    let probes = PROBES.get_or_init(|| Mutex::new(BTreeMap::new()));
    if let Some(backend) = probes.lock().unwrap_or_else(|p| p.into_inner()).get(&key) {
        return *backend;
    }
    match probe(cache_root) {
        Some(backend) => {
            probes
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(key, backend);
            backend
        }
        None => Backend::Copy,
    }
}

fn probe(cache_root: &Path) -> Option<Backend> {
    if fs::create_dir_all(cache_root).is_err() {
        return None;
    }
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let tag = format!(
        ".probe-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let (src, dst) = (cache_root.join(&tag), cache_root.join(format!("{tag}-b")));
    let backend = fs::write(&src, b"p")
        .ok()
        .and_then(|()| {
            let (input, output) = (fs::File::open(&src).ok()?, fs::File::create(&dst).ok()?);
            reflink(&input, &output).ok()
        })
        .map(|()| Backend::Reflink);
    let _ = fs::remove_file(&src);
    let _ = fs::remove_file(&dst);
    Some(backend.unwrap_or(Backend::Copy))
}

/// Payload digests are not re-verified: reading every byte would defeat the reflink path. The caller has checked that
/// `src` holds exactly what `tree` lists.
pub(crate) fn tree(
    tree: &Tree<'_>,
    src: &Path,
    dst: &Path,
    times: Times,
    backend: Backend,
) -> io::Result<Stats> {
    let mut stats = Stats::default();
    let mut buf = Vec::new();
    let mut dated = Vec::with_capacity(tree.dirs.len());
    for (rel, mtime) in &tree.dirs {
        let dir = if rel.is_empty() {
            dst.to_path_buf()
        } else {
            dst.join(rel)
        };
        // A directory the checkout already put files in is as new as they are.
        if ensure_dir(&dir)? {
            dated.push((dir, times.of(*mtime)));
        }
    }
    for (rel, entry) in &tree.files {
        file(
            &src.join(rel),
            &dst.join(rel),
            entry,
            times,
            backend,
            &mut stats,
            &mut buf,
        )?;
    }
    for (rel, entry) in &tree.links {
        let at = dst.join(rel);
        clear(&at)?;
        link(&at, &entry.target, times.of(entry.mtime))?;
    }
    // Creating an entry renews its directory, so these come last.
    for (dir, time) in dated {
        date(&dir, time)?;
    }
    Ok(stats)
}

/// `FICLONE` shares extents, neither mode bits nor times, so both are set on the open file.
fn file(
    from: &Path,
    to: &Path,
    entry: &FileEntry,
    times: Times,
    backend: Backend,
    stats: &mut Stats,
    buf: &mut Vec<u8>,
) -> io::Result<()> {
    let mut input = fs::File::open(from)?;
    let mut output = create(to)?;
    if backend == Backend::Reflink && reflink(&input, &output).is_ok() {
        stats.reflinks += 1;
    } else {
        stats.copied_bytes += copy(&mut input, &mut output, buf)?;
    }
    stamp_file_mode(&output, entry.mode)?;
    output.set_modified(times.of(entry.mtime))?;
    stats.files += 1;
    stats.bytes += entry.size;
    Ok(())
}

/// Never opens what is already there: a link in its place would lead the write elsewhere.
fn create(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    match options.open(path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            clear(path)?;
            options.open(path)
        }
        opened => opened,
    }
}

fn copy(input: &mut fs::File, output: &mut fs::File, buf: &mut Vec<u8>) -> io::Result<u64> {
    if buf.len() < COPY_BUFFER {
        buf.resize(COPY_BUFFER, 0);
    }
    let mut total = 0u64;
    loop {
        let n = input.read(buf)?;
        if n == 0 {
            break;
        }
        output.write_all(&buf[..n])?;
        total += n as u64;
    }
    Ok(total)
}

/// Makes a link at `path`, where nothing may be.
#[cfg(unix)]
pub(crate) fn link(path: &Path, target: &str, time: SystemTime) -> io::Result<()> {
    std::os::unix::fs::symlink(target, path)?;
    date_link(path, time)
}

#[cfg(not(unix))]
pub(crate) fn link(_path: &Path, _target: &str, _time: SystemTime) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

pub(crate) fn date_link(path: &Path, time: SystemTime) -> io::Result<()> {
    fs::set_times_nofollow(path, fs::FileTimes::new().set_modified(time))
}

/// Whether the directory is new or was empty, so that it holds nothing but what is restored into it.
fn ensure_dir(dst: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(dst) {
        Ok(meta) if meta.is_dir() => return Ok(fs::read_dir(dst)?.next().is_none()),
        Ok(_) => clear(dst)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    fs::create_dir(dst)?;
    set_mode(dst, 0o755)?;
    Ok(true)
}

#[cfg(unix)]
pub(crate) fn date(path: &Path, time: SystemTime) -> io::Result<()> {
    fs::File::open(path)?.set_modified(time)
}

#[cfg(not(unix))]
pub(crate) fn date(_path: &Path, _time: SystemTime) -> io::Result<()> {
    Ok(())
}

/// Makes `dir` the empty upper layer over a sealed tree whose root has this time.
pub(crate) fn upper(dir: &Path, mtime: i64) -> io::Result<()> {
    empty(dir)?;
    date(dir, times::from_ns(mtime))
}

/// Gives the directories of a sealed tree at `src` the mode they have in a copy of it. An overlay shows a job the tree
/// itself, and one that was sealed under a closed umask would keep out every user but the first. The root comes last, so
/// that its mode says whether the others have theirs.
#[cfg(unix)]
pub(crate) fn open_dirs(src: &Path, tree: &Tree<'_>) -> io::Result<()> {
    if file_mode(&fs::symlink_metadata(src)?) & 0o755 == 0o755 {
        return Ok(());
    }
    for (rel, _) in tree.dirs.iter().filter(|(rel, _)| !rel.is_empty()) {
        set_mode(&src.join(rel), 0o755)?;
    }
    set_mode(src, 0o755)
}

#[cfg(not(unix))]
pub(crate) fn open_dirs(_src: &Path, _tree: &Tree<'_>) -> io::Result<()> {
    Ok(())
}

pub(crate) fn empty(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        clear(&entry?.path())?;
    }
    Ok(())
}

pub(crate) fn clear(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(target_os = "linux")]
fn reflink(input: &fs::File, output: &fs::File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: `input` and `output` are open file descriptors that
    // outlive the call, and `FICLONE`'s third argument is the source
    // descriptor passed as an integer.
    if unsafe { libc::ioctl(output.as_raw_fd(), libc::FICLONE, input.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn reflink(_input: &fs::File, _output: &fs::File) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "reflink is Linux-only",
    ))
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: i64 = 3_600_000_000_000;

    struct Sealed {
        _temp: tempfile::TempDir,
        src: PathBuf,
        dst: PathBuf,
        dirs: Vec<(&'static str, i64)>,
        files: Vec<(&'static str, FileEntry)>,
    }

    fn sealed() -> Sealed {
        let temp = tempfile::tempdir().unwrap();
        let src = temp.path().join("gen");
        fs::create_dir_all(src.join("a/b")).unwrap();
        let mut files = Vec::new();
        for (index, (rel, body, mode)) in [
            ("a/b/one", b"one".to_vec(), 0o644),
            ("tool", b"#!/bin/sh\n".to_vec(), 0o750),
            ("two", vec![7u8; 300_000], 0o644),
        ]
        .into_iter()
        .enumerate()
        {
            fs::write(src.join(rel), &body).unwrap();
            let entry = FileEntry {
                path: format!("payload/0/{rel}"),
                size: body.len() as u64,
                digest: *blake3::hash(&body).as_bytes(),
                mode,
                mtime: 400_000 * HOUR + index as i64 + 1,
            };
            files.push((rel, entry));
        }
        Sealed {
            dst: temp.path().join("dst"),
            _temp: temp,
            src,
            dirs: vec![
                ("", 400_001 * HOUR + 7),
                ("a", 400_002 * HOUR + 8),
                ("a/b", 400_003 * HOUR + 9),
                ("empty", 400_004 * HOUR),
            ],
            files,
        }
    }

    impl Sealed {
        fn restore(&self, times: Times, backend: Backend) -> Stats {
            let listed = Tree {
                dirs: self.dirs.clone(),
                files: self.files.iter().map(|(rel, e)| (*rel, e)).collect(),
                links: Vec::new(),
            };
            tree(&listed, &self.src, &self.dst, times, backend).unwrap()
        }

        fn same_contents(&self) {
            for (rel, _) in &self.files {
                let (a, b) = (fs::read(self.src.join(rel)), fs::read(self.dst.join(rel)));
                assert_eq!(a.unwrap(), b.unwrap(), "{rel}");
            }
        }

        fn time(&self, rel: &str) -> i64 {
            let meta = fs::symlink_metadata(self.dst.join(rel)).unwrap();
            times::to_ns(meta.modified().unwrap())
        }
    }

    #[test]
    fn a_copy_clone_round_trips_contents_modes_and_empty_directories() {
        let s = sealed();
        let stats = s.restore(Times::Listed, Backend::Copy);
        s.same_contents();
        assert_eq!((stats.files, stats.reflinks), (3, 0));
        assert_eq!(stats.copied_bytes, stats.bytes);
        assert!(s.dst.join("empty").is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(s.dst.join("tool")).unwrap().permissions();
            assert_eq!(mode.mode() & 0o777, 0o750);
        }
    }

    #[cfg(unix)]
    #[test]
    fn files_and_directories_get_their_listed_times_to_the_nanosecond() {
        for backend in [Backend::Copy, Backend::Reflink] {
            let s = sealed();
            s.restore(Times::Listed, backend);
            for (rel, entry) in &s.files {
                assert_eq!(s.time(rel), entry.mtime, "{rel}");
            }
            for (rel, mtime) in &s.dirs {
                assert_eq!(s.time(rel), *mtime, "{rel:?}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_tree_can_get_one_time() {
        let s = sealed();
        s.restore(Times::At(400_009 * HOUR), Backend::Copy);
        assert_eq!(s.time("a/b/one"), 400_009 * HOUR);
        assert_eq!(s.time("a/b"), 400_009 * HOUR);
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_that_held_files_keeps_being_as_new_as_they_are() {
        let s = sealed();
        fs::create_dir_all(s.dst.join("a")).unwrap();
        fs::write(s.dst.join("a/tracked"), b"from the checkout").unwrap();
        s.restore(Times::Listed, Backend::Copy);
        assert!(s.time("a") > 400_002 * HOUR + 8);
        assert_eq!(s.time("a/b"), 400_003 * HOUR + 9);
        assert!(s.dst.join("a/tracked").is_file());
    }

    #[test]
    fn a_reflink_clone_is_identical_and_writes_never_reach_the_source() {
        let s = sealed();
        s.restore(Times::Listed, Backend::Reflink);
        s.same_contents();
        fs::write(s.dst.join("two"), b"job wrote here").unwrap();
        assert_eq!(fs::read(s.src.join("two")).unwrap(), vec![7u8; 300_000]);
        fs::write(s.src.join("two"), b"new seal").unwrap();
        assert_eq!(fs::read(s.dst.join("two")).unwrap(), b"job wrote here");
    }

    #[test]
    fn detect_caches_per_root_and_only_reports_real_backends() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("cache");
        let a = detect(&root);
        let b = detect(&root);
        assert_eq!(a, b);
        assert_eq!(detect(Path::new("/proc/definitely-not")), Backend::Copy);
    }

    #[cfg(unix)]
    #[test]
    fn occupied_slots_are_cleared_never_followed() {
        use std::os::unix::fs::symlink;
        let s = sealed();
        let elsewhere = s.dst.with_file_name("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join("kept"), b"kept").unwrap();
        fs::create_dir(&s.dst).unwrap();
        symlink(&elsewhere, s.dst.join("a")).unwrap();
        symlink(elsewhere.join("kept"), s.dst.join("two")).unwrap();
        s.restore(Times::Listed, Backend::Copy);
        s.same_contents();
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 1);
        assert_eq!(fs::read(elsewhere.join("kept")).unwrap(), b"kept");
        for rel in ["a", "two"] {
            let meta = fs::symlink_metadata(s.dst.join(rel)).unwrap();
            assert!(!meta.file_type().is_symlink(), "{rel}");
        }
    }
}
