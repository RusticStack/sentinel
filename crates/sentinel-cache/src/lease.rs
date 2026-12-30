use std::{
    collections::{HashMap, HashSet},
    fs::{self, TryLockError},
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock, RwLock},
    time::Duration,
};

use crate::scope::{LEASE_NAME, WRITING_NAME};

pub const MAX_TTL: Duration = Duration::from_secs(30 * 60);
pub const DEFAULT_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_BODY: usize = 256;
const MAX_OWNER: usize = 64;

#[derive(Debug)]
pub enum LeaseError {
    BadOwner,
    Io(std::io::Error),
}

impl std::fmt::Display for LeaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadOwner => write!(f, "lease owner is not [a-zA-Z0-9_-]{{1,64}}"),
            Self::Io(e) => write!(f, "io: {e}"),
        }
    }
}
impl std::error::Error for LeaseError {}
impl From<std::io::Error> for LeaseError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

fn valid_owner(owner: &str) -> bool {
    !owner.is_empty()
        && owner.len() <= MAX_OWNER
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub const RENEW_EVERY: Duration = Duration::from_secs(DEFAULT_TTL.as_secs() / 4);

struct Held {
    owner: String,
    ttl: Duration,
    /// The one generation of the entry that the holder reads. All of them while it is not known.
    generation: Option<String>,
}

fn held() -> &'static Mutex<HashMap<PathBuf, Held>> {
    static HELD: OnceLock<Mutex<HashMap<PathBuf, Held>>> = OnceLock::new();
    HELD.get_or_init(|| {
        let _ = std::thread::Builder::new()
            .name("sentinel-cache-leases".into())
            .spawn(|| {
                loop {
                    std::thread::sleep(RENEW_EVERY);
                    renew_held();
                }
            });
        Mutex::new(HashMap::new())
    })
}

#[doc(hidden)]
pub fn renew_held() -> usize {
    let held = held().lock().unwrap_or_else(|p| p.into_inner());
    held.iter()
        .filter(|(file, held)| rewrite(file, &held.owner, held.ttl).is_ok())
        .count()
}

/// Renewal never resurrects a removed lease: the marker is opened without create.
fn rewrite(file: &Path, owner: &str, ttl: Duration) -> std::io::Result<()> {
    use std::io::Write;
    let expires = unix_ms() + ttl.min(MAX_TTL).as_millis() as i64;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(file)?;
    f.write_all(format!("{expires} {owner}").as_bytes())
}

const DIR_RACE_TURNS: u32 = 4;

fn make_dir(dir: &Path) -> std::io::Result<()> {
    let mut turns = DIR_RACE_TURNS;
    loop {
        match fs::create_dir_all(dir) {
            Err(e)
                if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::AlreadyExists)
                    && turns > 1 =>
            {
                turns -= 1
            }
            done => return done,
        }
    }
}

/// Shared while a lease appears, alone from the look at the leases to the move in [`set_aside`]. One worker process has a
/// cache directory to itself, so a lock within it is enough.
static APPEARING: RwLock<()> = RwLock::new(());

/// Moves `from`, which lies in the entry or is the entry, to `to` unless somebody besides the `own` leases holds the
/// entry. A job chooses what it is shown after it has its lease, and is shown it by its path: it either holds this off or
/// finds the directory gone when it chooses.
pub(crate) fn set_aside(entry: &Path, own: usize, from: &Path, to: &Path) -> std::io::Result<bool> {
    let _none_appears = APPEARING.write().unwrap_or_else(|p| p.into_inner());
    if !sweep(entry).is_ok_and(|found| found.active <= own) {
        return Ok(false);
    }
    fs::rename(from, to).map(|()| true)
}

/// As [`set_aside`] for a generation of the entry, which only those who read it, or may yet choose it, hold.
pub(crate) fn set_generation_aside(entry: &Path, name: &str, to: &Path) -> std::io::Result<bool> {
    let _none_appears = APPEARING.write().unwrap_or_else(|p| p.into_inner());
    if !pins(entry).is_ok_and(|pins| !pins.hold(name)) {
        return Ok(false);
    }
    fs::rename(entry.join(name), to).map(|()| true)
}

/// Which generations of an entry somebody holds.
#[derive(Debug, Default)]
pub(crate) struct Pins {
    pub(crate) leases: Leases,
    pub(crate) all: bool,
    pub(crate) generations: HashSet<String>,
}

impl Pins {
    pub(crate) fn hold(&self, generation: &str) -> bool {
        self.all || self.generations.contains(generation)
    }
}

pub struct Lease {
    file: PathBuf,
    owner: String,
}

impl Lease {
    pub fn acquire(entry: &Path, owner: &str, ttl: Duration) -> Result<Lease, LeaseError> {
        if !valid_owner(owner) {
            return Err(LeaseError::BadOwner);
        }
        let dir = entry.join(LEASE_NAME);
        make_dir(&dir)?;
        let expires = unix_ms() + ttl.min(MAX_TTL).as_millis() as i64;
        for attempt in 0..DIR_RACE_TURNS {
            let id = format!("l{}-{:08x}", unix_ms(), rand_u32().wrapping_add(attempt));
            let file = dir.join(id);
            let created = {
                let _appears = APPEARING.read().unwrap_or_else(|p| p.into_inner());
                fs::File::create_new(&file)
            };
            match created {
                Ok(mut f) => {
                    use std::io::Write;
                    // Not synced: no reader outlives the machine's crash, and the job would wait for the disk.
                    f.write_all(format!("{expires} {owner}").as_bytes())?;
                    held().lock().unwrap_or_else(|p| p.into_inner()).insert(
                        file.clone(),
                        Held {
                            owner: owner.to_owned(),
                            ttl,
                            generation: None,
                        },
                    );
                    return Ok(Lease {
                        file,
                        owner: owner.to_owned(),
                    });
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) if e.kind() == ErrorKind::NotFound => make_dir(&dir)?,
                Err(e) => return Err(e.into()),
            }
        }
        Err(LeaseError::Io(std::io::Error::new(
            ErrorKind::AlreadyExists,
            "lease did not settle",
        )))
    }

    pub fn renew(&self, ttl: Duration) -> Result<(), LeaseError> {
        rewrite(&self.file, &self.owner, ttl)?;
        if let Some(slot) = held()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(&self.file)
        {
            slot.ttl = ttl;
        }
        Ok(())
    }

    /// From now on the lease holds this generation and no other, or again all of them.
    pub(crate) fn hold_only(&self, generation: Option<&str>) {
        let mut held = held().lock().unwrap_or_else(|p| p.into_inner());
        if let Some(held) = held.get_mut(&self.file) {
            held.generation = generation.map(str::to_owned);
        }
    }

    pub fn path(&self) -> &Path {
        &self.file
    }

    pub fn release(self) -> Result<(), LeaseError> {
        forget(&self.file);
        fs::remove_file(&self.file)?;
        Ok(())
    }
}

/// Deregistered before the file is removed, so the keeper never rewrites a released lease.
fn forget(file: &Path) {
    held()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(file);
}

impl Drop for Lease {
    fn drop(&mut self) {
        forget(&self.file);
        let _ = fs::remove_file(&self.file);
    }
}

pub const WRITE_LOCK_NAME: &str = ".lock";
const LOCK_WAITS: u32 = 3;
const LOCK_TURNS: u32 = 100;

/// The one writer of an entry. The kernel holds the lock for the open file, so it ends with the process that took it: a
/// killed writer keeps nobody out, however recently it wrote.
pub struct WriteLock {
    file: PathBuf,
    _held: fs::File,
}

impl WriteLock {
    /// `None` while another writer has it, also when that is another one each time.
    pub fn acquire(entry: &Path) -> Result<Option<WriteLock>, LeaseError> {
        let dir = entry.join(WRITING_NAME);
        let file = dir.join(WRITE_LOCK_NAME);
        let mut waits = 0;
        // Writers that come and go take the file away between any two steps here, which says nothing about the next try.
        for _ in 0..LOCK_TURNS {
            let mut open = fs::OpenOptions::new();
            let held = match open.write(true).create(true).truncate(false).open(&file) {
                Ok(held) => held,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    make_dir(&dir)?;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            match held.try_lock() {
                Ok(()) => {}
                // It may be only somebody who looks (`writing_lock_live`).
                Err(TryLockError::WouldBlock) if waits < LOCK_WAITS => {
                    waits += 1;
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
                Err(TryLockError::WouldBlock) => return Ok(None),
                Err(TryLockError::Error(e)) => return Err(e.into()),
            }
            // The writer before this one removes the file it locked, and may have done so after it was opened here.
            if !is_at(&held, &file) {
                continue;
            }
            return Ok(Some(WriteLock { file, _held: held }));
        }
        Ok(None)
    }

    pub fn path(&self) -> &Path {
        &self.file
    }
}

/// Whether `path` still names the open `file`.
fn is_at(file: &fs::File, path: &Path) -> bool {
    cfg_select! {
        unix => {
            use std::os::unix::fs::MetadataExt;
            let id = |m: fs::Metadata| (m.dev(), m.ino());
            let there = fs::symlink_metadata(path).map(id).ok();
            there.is_some() && there == file.metadata().map(id).ok()
        }
        _ => {
            let _ = file;
            path.exists()
        }
    }
}

impl Drop for WriteLock {
    fn drop(&mut self) {
        // Before the lock goes with the open file: whoever locks this file after that sees that it is not the one there.
        let _ = fs::remove_file(&self.file);
        if let Some(dir) = self.file.parent() {
            let _ = fs::remove_dir(dir);
        }
    }
}

/// Whether somebody writes to the entry. What cannot be told counts as a writer.
pub fn writing_lock_live(entry: &Path) -> bool {
    match fs::File::open(entry.join(WRITING_NAME).join(WRITE_LOCK_NAME)) {
        Ok(file) => file.try_lock_shared().is_err(),
        Err(e) => !matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory),
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Leases {
    pub active: usize,
    pub expired: usize,
}

pub fn sweep(entry: &Path) -> Result<Leases, LeaseError> {
    pins(entry).map(|pins| pins.leases)
}

pub(crate) fn pins(entry: &Path) -> Result<Pins, LeaseError> {
    let dir = entry.join(LEASE_NAME);
    let mut pins = Pins::default();
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(pins),
        Err(e) => return Err(e.into()),
    };
    let now = unix_ms();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        // A lease this process holds pins whatever the clock says: a job may be reading the generation through a
        // mount, and a machine that slept wakes up past every expiry.
        let generation = {
            let held = held().lock().unwrap_or_else(|p| p.into_inner());
            held.get(&path).map(|held| held.generation.clone())
        };
        if generation.is_some() || live(&path, now) {
            pins.leases.active += 1;
            match generation.flatten() {
                Some(name) => _ = pins.generations.insert(name),
                None => pins.all = true,
            }
        } else {
            match fs::remove_file(&path) {
                Ok(()) => pins.leases.expired += 1,
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(pins)
}

/// Liveness is min(declared expiry, mtime + MAX_TTL): a torn or corrupt marker pins until provably stale.
fn live(path: &Path, now_ms: i64) -> bool {
    let declared = fs::read(path)
        .ok()
        .filter(|b| b.len() <= MAX_BODY)
        .and_then(|body| {
            body.split(|b| *b == b' ')
                .next()
                .and_then(|t| std::str::from_utf8(t).ok())
                .and_then(|t| t.parse::<i64>().ok())
        });
    let mtime_bound = fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64 + MAX_TTL.as_millis() as i64);
    let expiry = match (declared, mtime_bound) {
        (Some(d), Some(m)) => d.min(m),
        (Some(d), None) => d,
        (None, Some(m)) => m,
        (None, None) => return false,
    };
    expiry > now_ms
}

fn unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub(crate) fn rand_u32() -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0x9e3779b9);
    NEXT.fetch_add(0x9e3779b9, Ordering::Relaxed) ^ (std::process::id()).rotate_left(13)
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicUsize, Ordering::Relaxed},
        time::Instant,
    };

    use super::*;

    #[test]
    fn a_lease_pins_until_released_then_expired_ones_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let entry = dir.path();
        let lease = Lease::acquire(entry, "attempt-1", DEFAULT_TTL).unwrap();
        assert_eq!(
            sweep(entry).unwrap(),
            Leases {
                active: 1,
                expired: 0
            }
        );
        let file = lease.path().to_path_buf();
        lease.release().unwrap();
        assert!(!file.exists());
        assert_eq!(sweep(entry).unwrap(), Leases::default());
    }

    #[test]
    fn what_a_job_found_under_its_lease_is_not_moved_while_it_holds_it() {
        let dir = tempfile::tempdir().unwrap();
        let (entry, shown, aside) = (dir.path(), dir.path().join("shown"), dir.path().join("old"));
        fs::create_dir(&shown).unwrap();
        let (found, moved) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let end = Instant::now() + Duration::from_secs(20);
        let going = || {
            let seen = found.load(Relaxed) > 300 && moved.load(Relaxed) > 300;
            !seen && Instant::now() < end
        };
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| {
                    while going() {
                        let lease = Lease::acquire(entry, "attempt-1", DEFAULT_TTL).unwrap();
                        if shown.exists() {
                            found.fetch_add(1, Relaxed);
                            for _ in 0..200 {
                                assert!(shown.exists());
                            }
                        }
                        drop(lease);
                        std::thread::sleep(Duration::from_micros(300));
                    }
                });
            }
            scope.spawn(|| {
                while going() {
                    if set_aside(entry, 0, &shown, &aside).unwrap() {
                        moved.fetch_add(1, Relaxed);
                        fs::rename(&aside, &shown).unwrap();
                    }
                }
            });
        });
        assert!(found.into_inner() > 0 && moved.into_inner() > 0);
    }

    #[test]
    fn an_expired_marker_sweeps_and_a_fresh_one_stays() {
        let dir = tempfile::tempdir().unwrap();
        let entry = dir.path();
        fs::create_dir_all(entry.join(LEASE_NAME)).unwrap();
        // Another process's, long gone.
        fs::write(entry.join(LEASE_NAME).join("l1"), "1 attempt-1").unwrap();
        assert_eq!(
            sweep(entry).unwrap(),
            Leases {
                active: 0,
                expired: 1
            }
        );
    }

    #[test]
    fn a_held_lease_pins_past_its_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let lease = Lease::acquire(dir.path(), "attempt-1", Duration::ZERO).unwrap();
        std::thread::sleep(Duration::from_millis(2));
        assert!(!live(lease.path(), unix_ms()));
        assert_eq!(sweep(dir.path()).unwrap().active, 1);
        assert!(lease.path().exists());
    }

    #[test]
    fn a_corrupt_marker_still_pins_until_it_ages() {
        let dir = tempfile::tempdir().unwrap();
        let entry = dir.path();
        let lease_dir = entry.join(LEASE_NAME);
        fs::create_dir_all(&lease_dir).unwrap();
        fs::write(lease_dir.join("torn"), b"\xff\xfe").unwrap();
        assert_eq!(sweep(entry).unwrap().active, 1);
    }

    #[test]
    fn a_held_lease_is_renewed_and_a_released_one_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let entry = dir.path();
        let lease = Lease::acquire(entry, "attempt-1", Duration::from_millis(50)).unwrap();
        std::thread::sleep(Duration::from_millis(80));
        assert!(!live(lease.path(), unix_ms()));
        assert!(renew_held() >= 1);
        lease.renew(DEFAULT_TTL).unwrap();
        assert_eq!(sweep(entry).unwrap().active, 1, "renewed, still pinning");
        let file = lease.path().to_path_buf();
        drop(lease);
        renew_held();
        assert!(
            !file.exists(),
            "the keeper never recreates a released lease"
        );
    }

    #[test]
    fn one_writer_at_a_time_holds_an_entry() {
        let dir = tempfile::tempdir().unwrap();
        let entry = dir.path();
        assert!(!writing_lock_live(entry));
        let held = WriteLock::acquire(entry).unwrap().unwrap();
        assert!(WriteLock::acquire(entry).unwrap().is_none());
        assert!(held.path().is_file() && writing_lock_live(entry));
        drop(held);
        assert!(!writing_lock_live(entry));
        assert!(!entry.join(WRITING_NAME).exists());

        let writers = std::sync::atomic::AtomicU32::new(0);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..200 {
                        // Writers in each other's way are no error: the job of one would not learn what it left unchanged.
                        if let Some(_held) = WriteLock::acquire(entry).unwrap() {
                            use std::sync::atomic::Ordering::SeqCst;
                            assert_eq!(writers.fetch_add(1, SeqCst), 0);
                            std::thread::yield_now();
                            writers.fetch_sub(1, SeqCst);
                        }
                    }
                });
            }
        });
    }

    #[test]
    fn owner_names_are_bounded() {
        let dir = tempfile::tempdir().unwrap();
        for bad in ["", "has space", "has/slash", &"a".repeat(65)] {
            assert!(matches!(
                Lease::acquire(dir.path(), bad, DEFAULT_TTL),
                Err(LeaseError::BadOwner)
            ));
        }
    }
}
