//! Nothing of a generation is synced, not its listing either: a cache that a power loss damages only has to be noticed, and
//! a sync, however small the file, waits for the data of everybody on the file system. Every generation names the boot its
//! payload was written or last verified in. Within that boot the page cache is what was written; after it, the payload is
//! read against its digests once before it is served. The manifest holds the digest of the listing that has them, and one
//! that is not whole does not decode.
//!
//! The payload carries the times its listing records, on files, links and directories, so that a job can be shown the sealed
//! tree itself. Generations share a payload file by hard link only while its time is the same in both.

use std::{
    fs, io,
    num::NonZero,
    path::{Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    thread,
};

use crate::{
    clone,
    manifest::{DirEntry, FileEntry, FilesBlob},
    outcome::Miss,
    publish::{COPY_BYTES, hash_reader},
    times,
};

pub(crate) const BOOT_NAME: &str = "boot";
/// In a generation: copies of its payload in which everything has one other time, each under that time. They are only
/// as good as the mark beside them, and go when it is renewed.
const DATED_NAME: &str = "at";
/// More than one disk and one job's share of a machine can use.
const READERS: usize = 8;

fn boot() -> Option<&'static [u8]> {
    static BOOT: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    BOOT.get_or_init(|| {
        fs::read("/proc/sys/kernel/random/boot_id")
            .ok()
            .filter(|id| !id.is_empty())
    })
    .as_deref()
}

/// Unsynced on purpose: a marker that is lost or torn means the payload is verified again.
pub fn mark(generation: &Path) {
    if let Some(boot) = boot() {
        let _ = fs::write(generation.join(BOOT_NAME), boot);
    }
}

pub(crate) fn dated(generation: &Path, at: i64) -> PathBuf {
    generation.join(DATED_NAME).join(at.to_string())
}

pub(crate) fn count_dated(generation: &Path) -> usize {
    fs::read_dir(generation.join(DATED_NAME)).map_or(0, Iterator::count)
}

/// Notes that a job was given the copy, which is what [`oldest_dated`] goes by.
pub(crate) fn use_dated(copy: &Path) {
    let _ = clone::date(copy, std::time::SystemTime::now());
}

pub(crate) fn oldest_dated(generation: &Path) -> Option<PathBuf> {
    let copies = fs::read_dir(generation.join(DATED_NAME)).ok()?.flatten();
    copies
        .filter_map(|copy| Some((copy.metadata().ok()?.modified().ok()?, copy.path())))
        .min()
        .map(|(_, path)| path)
}

fn drop_dated(generation: &Path) -> io::Result<()> {
    match fs::remove_dir_all(generation.join(DATED_NAME)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

pub(crate) fn ensure(generation: &Path, blob: &FilesBlob) -> Result<(), Miss> {
    let written = fs::read(generation.join(BOOT_NAME)).ok();
    if written.is_some() && written.as_deref() == boot() {
        return Ok(());
    }
    drop_dated(generation).map_err(|_| Miss::Unavailable)?;
    if !intact(generation, &blob.entries) {
        return Err(Miss::Corrupt);
    }
    date(generation, blob).map_err(|_| Miss::Unavailable)?;
    mark(generation);
    Ok(())
}

fn intact(generation: &Path, entries: &[FileEntry]) -> bool {
    let threads = thread::available_parallelism().map_or(1, NonZero::get);
    let (next, sound) = (AtomicUsize::new(0), AtomicBool::new(true));
    let read = || {
        let mut buf = vec![0u8; COPY_BYTES];
        while sound.load(Relaxed)
            && let Some(entry) = entries.get(next.fetch_add(1, Relaxed))
        {
            let digest = fs::File::open(generation.join(&entry.path))
                .and_then(|mut file| hash_reader(&mut file, entry.size, &mut buf));
            if !digest.is_ok_and(|digest| digest == entry.digest) {
                sound.store(false, Relaxed);
            }
        }
    };
    thread::scope(|scope| {
        for _ in 1..threads.min(READERS).min(entries.len()) {
            scope.spawn(read);
        }
        read();
    });
    sound.into_inner()
}

/// Has every generation under `cache_root` read against its digests before it is served again.
pub fn distrust(cache_root: &Path) -> io::Result<()> {
    let mut dirs = vec![cache_root.to_owned()];
    // Scope, entry, generation.
    for _ in 0..3 {
        let mut below = Vec::new();
        for dir in dirs {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    below.push(entry.path());
                }
            }
        }
        dirs = below;
    }
    for generation in dirs {
        drop_dated(&generation)?;
        match fs::remove_file(generation.join(BOOT_NAME)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

/// Gives the payload the times `blob` records, and the directories in it that hold nothing.
pub(crate) fn date(generation: &Path, blob: &FilesBlob) -> io::Result<()> {
    for entry in &blob.entries {
        clone::date(&generation.join(&entry.path), times::from_ns(entry.mtime))?;
    }
    for link in &blob.links {
        clone::date_link(&generation.join(&link.path), times::from_ns(link.mtime))?;
    }
    date_dirs(generation, &blob.dirs)
}

/// The directories' part of [`date`]. A new entry renews its directory, so this comes after all of them.
pub(crate) fn date_dirs(generation: &Path, dirs: &[DirEntry]) -> io::Result<()> {
    for dir in dirs {
        fs::create_dir_all(generation.join(&dir.path))?;
    }
    for dir in dirs {
        clone::date(&generation.join(&dir.path), times::from_ns(dir.mtime))?;
    }
    Ok(())
}
