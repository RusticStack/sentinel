//! A disk that fails one sync, for the process that has this module. The functions here take the place of those of the C
//! library, so the code under test needs no seam. After a failed sync Linux takes the pages for clean: the file still
//! reads as written and the next sync of it succeeds, although the disk never got them (fsync(2), "ERRORS").

use std::{
    collections::HashMap,
    ffi::c_int,
    fs, io,
    os::{fd::BorrowedFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex, MutexGuard},
};

#[derive(Default)]
struct Disk {
    fails_next: Option<PathBuf>,
    /// By inode: how much a sync has proven, and whether what is beyond it was lost.
    files: HashMap<u64, (u64, bool)>,
    synced: Vec<PathBuf>,
}

static DISK: LazyLock<Mutex<Disk>> = LazyLock::new(Mutex::default);

fn disk() -> MutexGuard<'static, Disk> {
    DISK.lock().unwrap_or_else(|p| p.into_inner())
}

/// The next sync of this file or directory, which may not exist yet, fails.
pub fn fail_next_sync(path: &Path) {
    let parent = path.parent().unwrap().canonicalize().unwrap();
    disk().fails_next = Some(parent.join(path.file_name().unwrap()));
}

/// How often the file or directory was synced with success.
pub fn syncs(path: &Path) -> usize {
    let path = path.canonicalize().unwrap();
    disk().synced.iter().filter(|p| **p == path).count()
}

/// Takes from every file below `dir` what the disk never got.
pub fn power_cut(dir: &Path) {
    for entry in fs::read_dir(dir).unwrap().flatten() {
        let meta = entry.metadata().unwrap();
        if meta.is_dir() {
            power_cut(&entry.path());
            continue;
        }
        let lost = disk().files.remove(&meta.ino());
        if let Some((proven, true)) = lost {
            let file = fs::File::options().write(true).open(entry.path()).unwrap();
            file.set_len(proven).unwrap();
        }
    }
}

fn sync(fd: c_int) -> c_int {
    let path = fs::read_link(format!("/proc/self/fd/{fd}")).unwrap_or_default();
    // SAFETY: the caller of the C function holds the descriptor open during the call.
    let fd = unsafe { BorrowedFd::borrow_raw(fd) };
    let Ok(stat) = rustix::fs::fstat(fd) else {
        return -1;
    };
    let mut disk = disk();
    if disk.fails_next.take_if(|p| *p == path).is_some() {
        disk.files.entry(stat.st_ino).or_default().1 = true;
        rustix::io::Errno::IO.set();
        return -1;
    }
    let (proven, lost) = disk.files.entry(stat.st_ino).or_default();
    if !*lost {
        *proven = stat.st_size as u64;
    }
    disk.synced.push(path);
    0
}

trait Set {
    fn set(self);
}

impl Set for rustix::io::Errno {
    fn set(self) {
        // SAFETY: the C library gives every thread its own errno, valid for as long as the thread runs.
        unsafe { *__errno_location() = self.raw_os_error() };
    }
}

unsafe extern "C" {
    fn __errno_location() -> *mut c_int;
}

/// # Safety
/// As fdatasync(2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fdatasync(fd: c_int) -> c_int {
    sync(fd)
}

/// # Safety
/// As fsync(2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fsync(fd: c_int) -> c_int {
    sync(fd)
}

/// What is written after a file was cut back to its proven part is new to the disk.
///
/// # Safety
/// As ftruncate(2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftruncate64(fd: c_int, len: i64) -> c_int {
    // SAFETY: the caller of the C function holds the descriptor open during the call.
    let fd = unsafe { BorrowedFd::borrow_raw(fd) };
    match rustix::fs::ftruncate(fd, len as u64) {
        Ok(()) => {
            if let Ok(stat) = rustix::fs::fstat(fd)
                && let Some((proven, lost)) = disk().files.get_mut(&stat.st_ino)
                && len as u64 <= *proven
            {
                (*proven, *lost) = (len as u64, false);
            }
            0
        }
        Err(e) => {
            e.set();
            -1
        }
    }
}

/// A sync that failed in another process.
pub fn lose(path: &Path) {
    fail_next_sync(path);
    let failed: io::Result<()> = fs::File::open(path).unwrap().sync_data();
    assert!(failed.is_err());
}
