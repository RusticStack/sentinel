//! What a worker keeps between jobs on a machine where other people can get root.
//!
//! Every tenant has a directory of its own with its caches, its Git mirrors and the workspaces of its jobs. The file system
//! encrypts it under a key made from the tenant's storage key, which comes with each job and is held in memory only. The
//! kernel gets the key with the tenant's first job and loses it at the end of the last. Meanwhile the directory works as
//! any other, so links, renames and overlays between caches and workspaces cost what they cost elsewhere. Without the
//! key no name can be read and no file opens; sizes, times and the shape of the tree stay visible.
//!
//! Where the file system cannot encrypt, the directory goes with the tenant's last job.
//!
//! Encryption does not tell a changed byte. What the directory holds therefore counts as unverified each time it is
//! opened, and a cache is read against its digests before it is served.

use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    fs::{self, File},
    io,
    mem::DropGuard,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

use sentinel_auth::storage::StorageKey;

use crate::{
    checkout::{MIRRORS_DIR, Mirrors},
    fscrypt::{self, KeyId},
    microvm, podman, workspace,
};

pub const TENANTS_DIR: &str = "tenants";
/// Where releases before this one kept the same things.
const FORMER: [&str; 2] = ["open", "sealed"];
const GONE: &str = "gone-";
const IDLE: Duration = Duration::from_secs(14 * 24 * 60 * 60);
/// Between tries to lock a directory in which a file is still open. The tenant's next job waits for the first ones only.
const SOON: [Duration; 3] = [
    Duration::ZERO,
    Duration::from_millis(20),
    Duration::from_millis(100),
];
const LATER: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(3),
    Duration::from_secs(10),
];

const IN_USE: &str = "a root file system or snapshot made from a private image is still there";
/// How long what could not be removed is tried again before anybody is told: Podman refuses now and then under load.
const PATIENCE: Duration = Duration::from_secs(30);

/// Why something could not be removed. The rest of the message can name files of a tenant's image, and the journal keeps
/// what it is told.
fn cause(error: &crate::Error) -> String {
    const KNOWN: [&str; 8] = [
        "Directory not empty",
        "Device or resource busy",
        "Permission denied",
        "Operation not permitted",
        "Read-only file system",
        "No space left on device",
        "Input/output error",
        "timed out",
    ];
    let text = error.to_string();
    let known = KNOWN.into_iter().find(|cause| text.contains(cause));
    known.unwrap_or("the removal failed").into()
}

fn held<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|p| p.into_inner())
}

/// One job's share in its tenant's directory. The last one to go locks it.
pub struct Place {
    tenants: Arc<Tenants>,
    name: String,
    dir: PathBuf,
}

impl Place {
    /// Holds for this tenant what the worker's own directory holds elsewhere.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// What [`podman::mounts_overlays`] says of this directory: an encrypted one can differ from the worker's own. None where
    /// it is not encrypted.
    pub fn overlays(&self) -> Option<&Result<(), String>> {
        let bound = File::open(&self.dir).and_then(|dir| fscrypt::policy(&dir));
        bound.ok().flatten()?;
        let tried = &self.tenants.overlays;
        Some(tried.get_or_init(|| podman::mounts_overlays(&self.dir)))
    }

    pub fn mirrors(&self) -> sentinel_git::Result<Mirrors> {
        Mirrors::open(&self.dir.join(MIRRORS_DIR))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.tenants.leave(&self.name, &self.dir);
    }
}

struct Open {
    jobs: usize,
    keys: StorageKey,
    /// Absent where the file system cannot encrypt.
    key: Option<KeyId>,
    /// Being unlocked or locked: whoever wants it waits.
    moving: bool,
}

/// What a tenant without a job must not leave readable and left. It is tried again until it is done.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Left {
    /// A tenant's directory whose key the kernel still has.
    Key(String),
    /// A tenant's directory that is not encrypted and still in its place.
    Plain(String),
    /// Something that was put aside, by its name.
    Gone(String),
    /// A tenant's private images that are still in their place, or root file systems made from them.
    Images(String, podman::Store),
    /// What Podman's database keeps of containers that are gone.
    Database,
}

struct Late {
    tell: Instant,
    told: bool,
}

#[derive(Default)]
struct State {
    open: HashMap<String, Open>,
    /// Without a job, and their keys are being taken back: whoever wants one waits.
    locking: HashSet<String>,
    closing: usize,
    /// Bytes of the directories that are locked, counted when they were.
    bytes: HashMap<String, u64>,
    /// Tried again before anybody is told.
    late: HashMap<Left, Late>,
    /// A directory could not be locked then either, which nobody was told yet.
    stuck: bool,
    /// Something could not be removed then either, which nobody was told yet, and why.
    unremoved: Option<String>,
    /// A directory could not be encrypted although the file system can, which nobody was told yet.
    plain: bool,
}

impl State {
    fn is_empty(&self) -> bool {
        self.open.is_empty() && self.locking.is_empty() && self.closing == 0
    }

    fn late(&mut self, left: Left) {
        let patience = match left {
            // Its last job tried for long already.
            Left::Key(_) => Duration::ZERO,
            _ => PATIENCE,
        };
        self.late.entry(left).or_insert_with(|| Late {
            tell: Instant::now() + patience,
            told: false,
        });
    }

    fn tried(&mut self, left: Left, done: Result<(), String>) {
        let Err(why) = done else {
            self.late.remove(&left);
            return;
        };
        let key = matches!(left, Left::Key(_));
        match self.late.entry(left) {
            Entry::Vacant(new) => {
                let left = new.into_key();
                self.late(left);
            }
            Entry::Occupied(mut late) => {
                let late = late.get_mut();
                if late.told || Instant::now() < late.tell {
                    return;
                }
                late.told = true;
                if key {
                    self.stuck = true;
                } else {
                    self.unremoved = Some(why);
                }
            }
        }
    }
}

pub struct Tenants {
    root: PathBuf,
    state: Mutex<State>,
    /// Told whenever a directory was unlocked or locked.
    moved: Condvar,
    /// Of caches and of mirrors, for each tenant that is open and for all together that are not.
    budgets: Mutex<(u64, u64)>,
    count: AtomicU64,
    /// Whether containers can be shown an overlay on what is encrypted, tried with the first job.
    overlays: OnceLock<Result<(), String>>,
}

impl Tenants {
    pub fn new(root: PathBuf) -> Arc<Tenants> {
        Arc::new(Tenants {
            root,
            state: Mutex::default(),
            moved: Condvar::new(),
            budgets: Mutex::new((u64::MAX, u64::MAX)),
            count: AtomicU64::new(0),
            overlays: OnceLock::new(),
        })
    }

    fn home(&self) -> PathBuf {
        self.root.join(TENANTS_DIR)
    }

    /// Whether the machine can keep anything for the next job.
    pub fn encrypts(&self) -> bool {
        File::open(&self.root).is_ok_and(|dir| fscrypt::supported(&dir))
    }

    /// Takes a tenant's directory for one job.
    pub fn enter(self: &Arc<Tenants>, keys: &StorageKey) -> io::Result<Arc<Place>> {
        let name = keys.name(&[b"tenant"]);
        let place = |name| Place {
            tenants: Arc::clone(self),
            dir: self.home().join(&name),
            name,
        };
        let mut state = held(&self.state);
        loop {
            if let Some(open) = state.open.get_mut(&name)
                && !open.moving
            {
                open.jobs += 1;
                drop(state);
                return Ok(Arc::new(place(name)));
            }
            if !state.open.contains_key(&name) && !state.locking.contains(&name) {
                break;
            }
            state = self.moved.wait(state).unwrap_or_else(|p| p.into_inner());
        }
        state.bytes.remove(&name);
        state.open.insert(
            name.clone(),
            Open {
                jobs: 1,
                keys: keys.clone(),
                key: None,
                moving: true,
            },
        );
        drop(state);
        let failed = DropGuard::new((), |()| {
            held(&self.state).open.remove(&name);
            self.moved.notify_all();
        });
        let key = self.unlock(&self.home().join(&name), keys)?;
        DropGuard::dismiss(failed);
        if let Some(open) = held(&self.state).open.get_mut(&name) {
            open.key = key;
            open.moving = false;
        }
        self.moved.notify_all();
        Ok(Arc::new(place(name)))
    }

    /// The tenants that have jobs now, each kept open until its place is dropped.
    pub fn open(self: &Arc<Tenants>) -> Vec<Place> {
        held(&self.state)
            .open
            .iter_mut()
            .filter(|(_, open)| !open.moving)
            .map(|(name, open)| {
                open.jobs += 1;
                Place {
                    tenants: Arc::clone(self),
                    dir: self.home().join(name),
                    name: name.clone(),
                }
            })
            .collect()
    }

    fn unlock(&self, dir: &Path, keys: &StorageKey) -> io::Result<Option<KeyId>> {
        crate::private_dir_all(&self.home())?;
        let home = File::open(self.home())?;
        let encrypts = fscrypt::supported(&home);
        // A job's processes can be the worker's account to the kernel and use up the keys it may have. No other tenant's
        // job may fail for that: its directory then goes with its last job.
        let key = encrypts
            .then(|| fscrypt::add_key(&home, &keys.directory()).ok())
            .flatten();
        // What is damaged is a cache, and gives way to a new one.
        let made = self.fill(dir, key).or_else(|_| self.renew(dir, key));
        let key = match (made, key) {
            (Err(_), Some(added)) => {
                let _ = fscrypt::remove_key(&home, added);
                self.renew(dir, None)?;
                None
            }
            (made, key) => made.map(|()| key)?,
        };
        if encrypts && key.is_none() {
            held(&self.state).plain = true;
        }
        Ok(key)
    }

    fn renew(&self, dir: &Path, key: Option<KeyId>) -> io::Result<()> {
        if dir.symlink_metadata().is_ok() {
            self.put_aside(dir)?;
        }
        self.fill(dir, key)
    }

    /// Makes a tenant's directory ready for its jobs, under a key that was added.
    fn fill(&self, dir: &Path, key: Option<KeyId>) -> io::Result<()> {
        // Another key's is from before the controller got a new one, one without a key from before the file system could encrypt.
        if let Ok(found) = File::open(dir)
            && (key.is_none() || fscrypt::policy(&found)? != key)
        {
            self.put_aside(dir)?;
        }
        if !dir.exists() {
            crate::private_dir_all(dir)?;
            if let Some(key) = key {
                fscrypt::set_policy(&File::open(dir)?, key)?;
            }
        }
        crate::selinux::open_to_containers([dir]).map_err(|e| io::Error::other(e.to_string()))?;
        for part in [
            sentinel_cache::CACHE_DIR,
            MIRRORS_DIR,
            workspace::WORKSPACES_DIR,
        ] {
            crate::private_dir_all(&dir.join(part))?;
        }
        // Of a worker that was killed, or what could not be removed then.
        let _ = workspace::reap_leftovers(dir, |_| false);
        sentinel_cache::distrust(&dir.join(sentinel_cache::CACHE_DIR))
    }

    /// Takes a directory out of its place at once and removes it then. It needs no key.
    fn put_aside(&self, dir: &Path) -> io::Result<()> {
        let gone = self.rename(dir)?;
        self.remove_gone(&gone);
        Ok(())
    }

    fn rename(&self, dir: &Path) -> io::Result<PathBuf> {
        let gone = self.spare();
        fs::rename(dir, &gone)?;
        Ok(gone)
    }

    /// A name for something that is put aside.
    fn spare(&self) -> PathBuf {
        // A worker before this one may have left some.
        loop {
            let number = self.count.fetch_add(1, Ordering::Relaxed);
            let gone = self.home().join(format!("{GONE}{number}"));
            if !gone.exists() {
                return gone;
            }
        }
    }

    fn remove_gone(&self, gone: &Path) {
        let removed = podman::remove_moved(gone).map_err(|e| cause(&e));
        held(&self.state).tried(Left::Gone(name_of(gone)), removed);
    }

    /// Puts a tenant's private images aside and removes what microVMs were given of them. No job of the tenant may run.
    /// What was put aside is still to be removed, for which its next job need not wait.
    fn put_images_aside(&self, store: &podman::Store) -> (Option<PathBuf>, Result<(), String>) {
        let mut done = if microvm::remove_images_of(&self.root, store) {
            Ok(())
        } else {
            Err(IN_USE.into())
        };
        let podman::Store::Private { graph, .. } = store else {
            return (None, done);
        };
        if !graph.parent().is_some_and(Path::exists) {
            return (None, done);
        }
        let gone = self.spare();
        if podman::move_store(store, &gone).is_ok() {
            return (Some(gone), done);
        }
        if let Err(e) = podman::remove_store(store) {
            done = Err(cause(&e));
        }
        (None, done)
    }

    fn remove_images(&self, gone: &Path) {
        if podman::remove_store(&podman::Store::found(gone)).is_err() {
            held(&self.state).late(Left::Gone(name_of(gone)));
        }
    }

    /// Tries again what was left readable. It costs nothing while nothing was.
    pub fn again(&self) {
        let late: Vec<Left> = held(&self.state).late.keys().cloned().collect();
        for left in late {
            let done = match &left {
                Left::Key(name) => {
                    let Some(done) = self.lock_closed(name, &self.home().join(name)) else {
                        continue;
                    };
                    if done { Ok(()) } else { Err(String::new()) }
                }
                Left::Plain(name) => {
                    let Some(_claimed) = self.claim(name, |_| false) else {
                        continue;
                    };
                    match self.put_aside(&self.home().join(name)) {
                        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.to_string()),
                        _ => Ok(()),
                    }
                }
                Left::Gone(name) => {
                    self.remove_gone(&self.home().join(name));
                    continue;
                }
                Left::Images(name, store) => {
                    let Some(claimed) = self.claim(name, |_| false) else {
                        continue;
                    };
                    let (gone, done) = self.put_images_aside(store);
                    drop(claimed);
                    if let Some(gone) = gone {
                        self.remove_images(&gone);
                    }
                    done
                }
                Left::Database => podman::forget_removed().map_err(|e| e.to_string()),
            };
            held(&self.state).tried(left, done);
        }
    }

    fn leave(&self, name: &str, dir: &Path) {
        let last = held(&self.state)
            .open
            .get(name)
            .is_some_and(|open| open.jobs == 1 && open.key.is_some());
        if last {
            // While the tenant's next job can still come in.
            sync(dir);
        }
        let (keys, key) = {
            let mut state = held(&self.state);
            let Some(open) = state.open.get_mut(name) else {
                return;
            };
            open.jobs -= 1;
            if open.jobs > 0 {
                return;
            }
            open.moving = true;
            let last = (open.keys.clone(), open.key);
            state.closing += 1;
            last
        };
        let _closed = DropGuard::new((), |()| {
            held(&self.state).closing -= 1;
            self.moved.notify_all();
        });
        let store = podman::Store::found(&podman::Store::private_path(&self.root, &keys));
        let (images, locked) = {
            let _locked = DropGuard::new((), |()| {
                held(&self.state).open.remove(name);
                self.moved.notify_all();
            });
            let (images, done) = self.put_images_aside(&store);
            if done.is_err() {
                held(&self.state).late(Left::Images(name.to_owned(), store));
            }
            let locked = match key {
                Some(key) => {
                    let bytes = self.trim(dir);
                    held(&self.state).bytes.insert(name.to_owned(), bytes);
                    if let Ok(dir) = File::open(dir) {
                        let _ = dir.set_modified(SystemTime::now());
                    }
                    SOON.into_iter().any(|wait| {
                        thread::sleep(wait);
                        lock(dir, key)
                    })
                }
                None => {
                    if self.put_aside(dir).is_err() {
                        held(&self.state).late(Left::Plain(name.to_owned()));
                    }
                    true
                }
            };
            (images, locked)
        };
        if let Some(images) = images {
            self.remove_images(&images);
        }
        if !locked
            && !LATER
                .into_iter()
                .any(|wait| self.lock_later(name, dir, wait))
        {
            held(&self.state).late(Left::Key(name.to_owned()));
        }
        self.forget_removed();
    }

    fn forget_removed(&self) {
        if podman::forget_removed().is_err() {
            held(&self.state).late(Left::Database);
        }
    }

    /// Keeps the next job of a tenant waiting until the claim is dropped. None while the tenant has a job, or where
    /// another tenant's stands against it.
    fn claim(&self, name: &str, against: impl Fn(&Open) -> bool) -> Option<impl Sized> {
        let mut state = held(&self.state);
        if state.open.contains_key(name)
            || state.open.values().any(against)
            || !state.locking.insert(name.to_owned())
        {
            return None;
        }
        Some(DropGuard::new((), move |()| {
            held(&self.state).locking.remove(name);
            self.moved.notify_all();
        }))
    }

    fn lock_later(&self, name: &str, dir: &Path, wait: Duration) -> bool {
        thread::sleep(wait);
        held(&self.state).open.contains_key(name) || self.lock_closed(name, dir) == Some(true)
    }

    /// Takes the key of a directory without a job back, unless a job has it or may be about to use the key. The disk can keep
    /// this waiting for long, so only this tenant's next job waits with it.
    fn lock_closed(&self, name: &str, dir: &Path) -> Option<bool> {
        let bound = match File::open(dir) {
            Ok(dir) => {
                // A file system that cannot encrypt refuses the question.
                let key = fscrypt::policy(&dir).ok().flatten();
                key.filter(|key| fscrypt::holds_key(&dir, *key).unwrap_or(true))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return Some(false),
        };
        let Some(key) = bound else {
            return Some(true);
        };
        sync(dir);
        // One that is being unlocked may have any key.
        let _claimed = self.claim(name, |open| open.moving || open.key == Some(key))?;
        Some(lock(dir, key))
    }

    /// Whether a directory stayed readable because a file in it is still open, once for each.
    pub fn stuck(&self) -> bool {
        std::mem::take(&mut held(&self.state).stuck)
    }

    /// Why something of a tenant without a job could still not be removed, once for each.
    pub fn unremoved(&self) -> Option<String> {
        held(&self.state).unremoved.take()
    }

    /// Whether a directory was not encrypted because the kernel refused, once for each time.
    pub fn plain(&self) -> bool {
        std::mem::take(&mut held(&self.state).plain)
    }

    /// Keeps an open directory within its budgets and returns its bytes.
    fn trim(&self, dir: &Path) -> u64 {
        let (caches, mirrors) = *held(&self.budgets);
        let kept = sentinel_cache::gc::sweep(
            &dir.join(sentinel_cache::CACHE_DIR),
            caches,
            sentinel_cache::gc::DEFAULT_PASS_WORK,
        )
        .estimated_bytes;
        kept + Mirrors::open(&dir.join(MIRRORS_DIR)).map_or(0, |m| m.sweep(mirrors).bytes)
    }

    /// Whether nothing is open and nothing is being closed.
    pub fn is_empty(&self) -> bool {
        let state = held(&self.state);
        state.is_empty()
    }

    /// Waits until nothing is open, at most `patience`.
    pub fn settle(&self, patience: Duration) -> bool {
        let state = held(&self.state);
        let (state, _) = self
            .moved
            .wait_timeout_while(state, patience, |s| !s.is_empty())
            .unwrap_or_else(|p| p.into_inner());
        state.is_empty()
    }

    /// Whether the disk holds what a machine in this state must not keep, or has no use for.
    pub fn unclean(&self, exposed: bool) -> bool {
        self.foreign(exposed)
            .iter()
            .any(|dir| fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_some()))
    }

    fn foreign(&self, exposed: bool) -> Vec<PathBuf> {
        let names: &[&str] = if exposed {
            &[sentinel_cache::CACHE_DIR, MIRRORS_DIR, podman::STORES_DIR]
        } else {
            &[TENANTS_DIR]
        };
        names.iter().map(|name| self.root.join(name)).collect()
    }

    /// Removes it. No job may run and none may be taken meanwhile.
    pub fn wipe(&self, exposed: bool) -> crate::Result<()> {
        if exposed {
            // One that stays does not keep the others.
            let mut wiped = Ok(());
            for store in podman::Store::all(&self.root) {
                if matches!(store, podman::Store::Private { .. }) {
                    if !microvm::remove_images_of(&self.root, &store) {
                        wiped = Err(crate::Error::Runtime(IN_USE.into()));
                    }
                    wiped = podman::remove_store(&store).and(wiped);
                }
            }
            self.forget_removed();
            wiped?;
        }
        for dir in self.foreign(exposed) {
            let entries = match fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            for entry in entries {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    workspace::remove_tree(&entry.path())?;
                } else {
                    fs::remove_file(entry.path())?;
                }
            }
        }
        held(&self.state).bytes.clear();
        Ok(())
    }

    /// Bounds what is kept, takes back every key that a file still open or a killed worker left with the kernel, and
    /// returns the bytes that stay. A directory that is open is bounded by what is in it. Of the others, whose names say
    /// nothing now, whole ones go: those that had no job for `IDLE` and, over the budget, those that had none for
    /// longest.
    pub fn sweep(self: &Arc<Tenants>, caches: u64, mirrors: u64) -> u64 {
        *held(&self.budgets) = (caches, mirrors);
        let mut total: u64 = self.open().iter().map(|place| self.trim(&place.dir)).sum();
        let now = SystemTime::now();
        let mut locked = Vec::new();
        for dir in dirs_in(&self.home()) {
            let Some(name) = dir.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if name.starts_with(GONE) {
                self.remove_gone(&dir);
                continue;
            }
            let known = {
                let state = held(&self.state);
                if state.open.contains_key(name) {
                    continue;
                }
                state.bytes.get(name).copied()
            };
            let bytes = known.unwrap_or_else(|| bytes_in(&dir));
            let used = fs::metadata(&dir).and_then(|m| m.modified()).ok();
            locked.push((used, bytes, dir));
        }
        locked.sort_by_key(|(used, ..)| *used);
        let mut kept: u64 = locked.iter().map(|(_, bytes, _)| bytes).sum();
        for (used, bytes, dir) in locked {
            let idle = used.is_some_and(|at| now.duration_since(at).is_ok_and(|age| age > IDLE));
            let goes = idle || kept > caches.saturating_add(mirrors);
            let name = dir.file_name().unwrap_or_default().to_string_lossy();
            let Some(done) = self.lock_closed(&name, &dir) else {
                continue;
            };
            let mut state = held(&self.state);
            state.tried(
                Left::Key(name.clone().into_owned()),
                if done { Ok(()) } else { Err(String::new()) },
            );
            // A job may have come for it.
            if state.open.contains_key(&*name) || state.locking.contains(&*name) {
                continue;
            }
            if goes && let Ok(gone) = self.rename(&dir) {
                state.bytes.remove(&*name);
                drop(state);
                kept -= bytes;
                self.remove_gone(&gone);
            } else {
                state.bytes.insert(name.into_owned(), bytes);
            }
        }
        total += kept;
        total
    }
}

/// Locks what a worker that was killed left open, and removes what it may not leave.
pub fn recover(root: &Path) -> crate::Result<()> {
    let home = root.join(TENANTS_DIR);
    for dir in dirs_in(&home) {
        let bound = File::open(&dir).and_then(|dir| fscrypt::policy(&dir));
        if let Ok(Some(key)) = bound {
            let _ = workspace::reap_leftovers(&dir, |_| false);
            // What is still open is tried again by every sweep.
            lock(&dir, key);
        } else {
            podman::remove_moved(&dir)?;
        }
    }
    let mut marked = home.exists();
    for former in FORMER {
        let former = root.join(former);
        marked |= former.exists();
        workspace::remove_tree(&former)?;
    }
    if marked {
        let _ = podman::forget_removed();
    }
    Ok(())
}

/// Writes out what the file system of `dir` holds back. Whether it could is for others to notice.
fn sync(dir: &Path) {
    let _ = File::open(dir).map(rustix::fs::syncfs);
}

/// False while a file is open in it.
fn lock(dir: &Path, key: KeyId) -> bool {
    // Through the directory above: this one would count as a file that is open.
    dir.parent().is_some_and(|home| {
        File::open(home).is_ok_and(|home| fscrypt::remove_key(&home, key).unwrap_or(false))
    })
}

fn name_of(dir: &Path) -> String {
    let name = dir.file_name().unwrap_or_default();
    name.to_string_lossy().into_owned()
}

fn dirs_in(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|t| t.is_dir()))
        .map(|entry| entry.path())
        .collect()
}

/// What a tree takes on the disk, a file with several names once if all are in it.
fn bytes_in(dir: &Path) -> u64 {
    let mut bytes = 0;
    let mut rest = vec![dir.to_owned()];
    while let Some(dir) = rest.pop() {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                rest.push(entry.path());
            } else {
                bytes += meta.blocks() * 512 / meta.nlink().max(1);
            }
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use std::fs::FileTimes;

    use super::*;

    const ENTRY: &str = "cache/scope/entry";
    const BODY: &[u8] = b"whose secret source";

    fn keys(tenant: u8) -> StorageKey {
        StorageKey::from_bytes([tenant; 32])
    }

    fn publish(place: &Place, body: &[u8]) {
        let entry = place.dir().join(ENTRY);
        fs::create_dir_all(entry.join("gen-1/payload/0")).unwrap();
        fs::write(entry.join("gen-1/payload/0/file"), body).unwrap();
        fs::write(entry.join("gen-1/boot"), "verified").unwrap();
        fs::write(entry.join("current"), "gen-1\n").unwrap();
    }

    fn body(place: &Place) -> Option<Vec<u8>> {
        fs::read(place.dir().join(ENTRY).join("gen-1/payload/0/file")).ok()
    }

    fn holds(dir: &Path, needle: &str) -> bool {
        fs::read_dir(dir).into_iter().flatten().flatten().any(|e| {
            e.file_name().to_string_lossy().contains(needle)
                || fs::read(e.path())
                    .is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle.as_bytes()))
                || e.file_type().unwrap().is_dir() && holds(&e.path(), needle)
        })
    }

    #[test]
    fn a_tenants_directory_is_readable_while_it_has_a_job_and_comes_back_only_encrypted() {
        let temp = tempfile::tempdir().unwrap();
        let tenants = Tenants::new(temp.path().to_owned());
        let first = tenants.enter(&keys(1)).unwrap();
        let second = tenants.enter(&keys(1)).unwrap();
        assert_eq!(first.dir(), second.dir());
        publish(&first, BODY);
        let leftover = first.dir().join("workspaces/abandoned");
        fs::create_dir(&leftover).unwrap();
        drop(first);
        assert!(!tenants.is_empty(), "a job of the tenant still runs");
        assert!(holds(temp.path(), "whose") && holds(temp.path(), "gen-1"));
        drop(second);
        assert!(tenants.is_empty());
        for needle in ["whose", "gen-1", "scope", "workspaces"] {
            assert!(!holds(temp.path(), needle), "{needle}");
        }

        assert_eq!(body(&tenants.enter(&keys(2)).unwrap()), None);
        let again = tenants.enter(&keys(1)).unwrap();
        if tenants.encrypts() {
            assert_eq!(body(&again).as_deref(), Some(BODY));
            assert!(
                !again.dir().join(ENTRY).join("gen-1/boot").exists(),
                "nobody watched it, so it has to be verified"
            );
        } else {
            assert_eq!(body(&again), None);
            drop(again);
            assert_eq!(dirs_in(&tenants.home()), Vec::<PathBuf>::new());
        }
    }

    #[test]
    fn a_damaged_directory_costs_its_caches_and_no_job() {
        let temp = tempfile::tempdir().unwrap();
        let tenants = Tenants::new(temp.path().to_owned());
        let place = tenants.enter(&keys(1)).unwrap();
        fs::remove_dir_all(place.dir().join("cache")).unwrap();
        fs::write(place.dir().join("cache"), "").unwrap();
        drop(place);
        let again = tenants.enter(&keys(1)).unwrap();
        assert!(again.dir().join("cache").is_dir());
        assert!(!tenants.plain());
    }

    /// Says something only where the file system encrypts and the account may have few keys.
    #[test]
    fn keys_that_a_job_used_up_fail_no_other_tenants_job() {
        let temp = tempfile::tempdir().unwrap();
        let tenants = Tenants::new(temp.path().to_owned());
        if !tenants.encrypts() {
            return;
        }
        let root = File::open(temp.path()).unwrap();
        let taken: Vec<KeyId> = (0u32..2000)
            .map_while(|n| {
                let mut raw = [7; 64];
                raw[..4].copy_from_slice(&n.to_le_bytes());
                fscrypt::add_key(&root, &raw).ok()
            })
            .collect();
        let refused = taken.len() < 2000;
        let place = tenants.enter(&keys(1));
        for key in taken {
            fscrypt::remove_key(&root, key).unwrap();
        }
        let place = place.unwrap();
        assert_eq!(tenants.plain(), refused);
        publish(&place, BODY);
        drop(place);
        assert!(!holds(temp.path(), "whose"));
    }

    /// Says something only where the file system encrypts.
    #[test]
    fn a_file_that_stays_open_is_told_once_and_one_that_was_closed_in_time_never() {
        let temp = tempfile::tempdir().unwrap();
        let tenants = Tenants::new(temp.path().to_owned());
        if !tenants.encrypts() {
            return;
        }
        for closed in [true, false] {
            let place = tenants.enter(&keys(1)).unwrap();
            let open = File::create(place.dir().join("cache/open")).unwrap();
            drop(place);
            assert!(!tenants.stuck(), "nobody looked again");
            let open = (!closed).then_some(open);
            tenants.sweep(u64::MAX, 0);
            assert_eq!(tenants.stuck(), !closed);
            tenants.sweep(u64::MAX, 0);
            assert!(!tenants.stuck());
            assert_eq!(holds(temp.path(), "workspaces"), !closed);
            drop(open);
        }
    }

    /// Podman refuses all it is asked in the unit tests.
    #[test]
    fn private_images_that_podman_did_not_remove_go_with_the_next_try_and_a_new_job_keeps_its_own()
    {
        let temp = tempfile::tempdir().unwrap();
        let tenants = Tenants::new(temp.path().to_owned());
        let place = tenants.enter(&keys(1)).unwrap();
        let podman::Store::Private { graph, run, .. } =
            podman::Store::private(temp.path(), &keys(1)).unwrap()
        else {
            panic!("a private store");
        };
        fs::write(graph.join("layer"), "private layer").unwrap();
        fs::write(run.join("mounts"), "").unwrap();
        drop(place);
        assert!(!graph.exists() && !run.exists());
        assert!(holds(temp.path(), "private layer"), "Podman refused");

        // The tenant is back before the next try.
        let place = tenants.enter(&keys(1)).unwrap();
        podman::Store::private(temp.path(), &keys(1)).unwrap();
        fs::write(graph.join("layer"), "layer of the next job").unwrap();
        tenants.again();
        assert!(!holds(temp.path(), "private layer"));
        assert!(graph.join("layer").exists() && run.exists());
        assert_eq!(tenants.unremoved(), None, "it was in time");
        drop(place);
        tenants.again();
        assert!(!holds(temp.path(), "layer of the next job") && !run.exists());
    }

    #[test]
    fn why_images_stay_names_none_of_their_files() {
        let error = crate::Error::Runtime(
            "podman unshare rm: rm: cannot remove '/w/tenants/gone-0/graph/overlay/a/diff/app/plan-b': Directory not empty".into(),
        );
        assert_eq!(cause(&error), "Directory not empty");
        assert_eq!(
            cause(&crate::Error::Runtime("/w/tenants/gone-0/plan-b".into())),
            "the removal failed"
        );
    }

    #[test]
    fn a_start_removes_images_that_were_put_aside_with_what_was_mounted_of_them() {
        let temp = tempfile::tempdir().unwrap();
        let gone = temp.path().join(TENANTS_DIR).join("gone-0");
        let podman::Store::Private { graph, run, .. } = podman::Store::found(&gone) else {
            panic!("a private store");
        };
        fs::create_dir_all(&graph).unwrap();
        fs::create_dir_all(run.join("overlay-layers")).unwrap();
        recover(temp.path()).unwrap();
        assert!(!gone.exists() && !run.exists());
    }

    #[test]
    fn what_cannot_be_removed_is_told_once_after_a_while_and_tried_on() {
        let temp = tempfile::tempdir().unwrap();
        let tenants = Tenants::new(temp.path().to_owned());
        fs::create_dir_all(tenants.home()).unwrap();
        // Not a directory, which no removal of a tree takes.
        let gone = tenants.home().join("gone-7");
        fs::write(&gone, "").unwrap();
        let left = Left::Gone("gone-7".into());
        tenants.remove_gone(&gone);
        tenants.again();
        assert_eq!(tenants.unremoved(), None, "too early");
        held(&tenants.state).late.get_mut(&left).unwrap().tell = Instant::now();
        tenants.again();
        assert!(tenants.unremoved().is_some());
        tenants.again();
        assert_eq!(tenants.unremoved(), None, "it was told");
        fs::remove_file(&gone).unwrap();
        tenants.again();
        assert!(!held(&tenants.state).late.contains_key(&left));
    }

    #[test]
    fn jobs_that_come_while_the_directory_is_locked_wait_and_find_it_whole() {
        let temp = tempfile::tempdir().unwrap();
        let tenants = Tenants::new(temp.path().to_owned());
        thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..25 {
                        let place = tenants.enter(&keys(1)).unwrap();
                        let file = tempfile::NamedTempFile::new_in(place.dir().join("cache"));
                        fs::write(file.unwrap().path(), BODY).unwrap();
                    }
                });
            }
        });
        assert!(tenants.is_empty());
    }

    #[test]
    fn a_killed_worker_leaves_nothing_readable_once_the_next_one_starts() {
        let temp = tempfile::tempdir().unwrap();
        for former in FORMER {
            fs::create_dir_all(temp.path().join(former).join("one")).unwrap();
        }
        let tenants = Tenants::new(temp.path().to_owned());
        let place = tenants.enter(&keys(1)).unwrap();
        publish(&place, BODY);
        std::mem::forget(place);
        recover(temp.path()).unwrap();
        assert!(!holds(temp.path(), "whose") && !holds(temp.path(), "gen-1"));
        assert!(FORMER.iter().all(|dir| !temp.path().join(dir).exists()));
        let next = Tenants::new(temp.path().to_owned());
        let found = body(&next.enter(&keys(1)).unwrap());
        assert_eq!(found.is_some(), next.encrypts());
    }

    #[test]
    fn a_sweep_keeps_what_is_used_and_a_wipe_removes_what_the_other_state_kept() {
        let temp = tempfile::tempdir().unwrap();
        let tenants = Tenants::new(temp.path().to_owned());
        assert!(!tenants.unclean(true) && !tenants.unclean(false));
        for dir in ["cache/scope/entry", "mirrors/one"] {
            fs::create_dir_all(temp.path().join(dir)).unwrap();
        }
        assert!(tenants.unclean(true));
        tenants.wipe(true).unwrap();
        assert!(!tenants.unclean(true) && temp.path().join("cache").is_dir());

        // Directories as they lie there while nobody has a job, plain ones where nothing else is to be had.
        let lay = |tenant: u8, age: Duration| {
            let dir = tenants.home().join(keys(tenant).name(&[b"tenant"]));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("file"), vec![1; 1 << 20]).unwrap();
            let used = FileTimes::new().set_modified(SystemTime::now() - age);
            File::open(&dir).unwrap().set_times(used).unwrap();
            dir
        };
        let idle = lay(1, IDLE + Duration::from_secs(60));
        let older = lay(2, Duration::from_secs(60));
        let newer = lay(3, Duration::from_secs(1));
        assert!(tenants.sweep(4 << 20, 0) >= 2 << 20);
        assert!(!idle.exists() && older.exists() && newer.exists());
        assert!(tenants.sweep(3 << 19, 0) >= 1 << 20);
        assert!(!older.exists() && newer.exists());
        let running = tenants.enter(&keys(4)).unwrap();
        tenants.sweep(0, 0);
        assert!(!newer.exists() && running.dir().join("cache").is_dir());
        drop(running);
        lay(5, Duration::ZERO);
        assert!(!tenants.unclean(true) && tenants.unclean(false));
        tenants.wipe(false).unwrap();
        assert!(!tenants.unclean(false));
    }
}
