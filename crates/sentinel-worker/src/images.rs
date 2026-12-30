//! Every pull runs `podman pull` even for a resident digest, to recheck the attempt's registry authority.
//! An anonymous pull into the shared store is the exception ([`podman::registry_check_needed`]).

use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    mem::DropGuard,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use crate::{
    Error, Result,
    attempt::Cancel,
    microvm::{self, GuestEntry},
    podman,
};

/// Digests remembered from pulls. A reclaimed image stays in the list: it ranks this worker for placement and never
/// proves that an image is there.
pub const MAX_HELD: usize = 1024;

/// Images used or pulled this recently are never reclaimed: the next job is likely to want them.
pub const IMAGE_KEEP: Duration = Duration::from_secs(600);
pub const MAX_IMAGE_REMOVALS: usize = 16;

/// Below the worker's data directory: an empty file per image, whose time is the last use. Without it a restart makes every
/// image as old as its arrival, and the one that all jobs use could be the first to go.
const USED_DIR: &str = "images-used";

const FOLLOW_POLL: Duration = Duration::from_millis(50);

type Download =
    Arc<dyn Fn(&str, &Path, &podman::Store, Duration, &AtomicBool) -> Result<bool> + Send + Sync>;

#[derive(Clone, Hash, PartialEq, Eq)]
struct PullKey {
    image: Box<str>,
    tenant: Option<[u8; 16]>,
    credential: [u8; 32],
    store: podman::Store,
}

impl PullKey {
    fn anonymous(image: &str) -> Self {
        Self {
            image: image.into(),
            tenant: None,
            credential: [0; 32],
            store: podman::Store::Shared,
        }
    }
}

pub fn prepare_anonymous_authfile(root: &Path) -> Result<PathBuf> {
    use std::io::Write;
    let root_metadata = std::fs::symlink_metadata(root)?;
    if !root_metadata.is_dir() || root_metadata.file_type().is_symlink() {
        return Err(Error::Preparation("worker data directory".into()));
    }
    let dir = root.join("registry-auth");
    match std::fs::create_dir(&dir) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = std::fs::symlink_metadata(&dir)?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(Error::Preparation("registry auth directory".into()));
            }
        }
        Err(error) => return Err(error.into()),
    }
    restrict_dir(&dir)?;
    let path = dir.join("anonymous.json");
    const EMPTY: &[u8] = b"{\"auths\":{}}\n";
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(&path) {
        Ok(mut file) => {
            restrict_file(&path)?;
            // Left behind after a failure, the file would be taken for good from memory by the next start.
            file.write_all(EMPTY)
                .and_then(|()| file.sync_data())
                .inspect_err(|_| {
                    let _ = std::fs::remove_file(&path);
                })?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = std::fs::symlink_metadata(&path)?;
            if !metadata.is_file()
                || metadata.file_type().is_symlink()
                || std::fs::read(&path)? != EMPTY
            {
                return Err(Error::Preparation("anonymous registry auth file".into()));
            }
            restrict_file(&path)?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(path)
}

fn restrict_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn restrict_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// A leader's hold on its slot. Dropping it releases the slot and then answers it, in that order: a follower told that the
/// download was abandoned looks for the next leader at once, and must not find this one again. Until the download has said
/// otherwise the answer is that it was abandoned, so a panic does not leave followers waiting out their timeout.
struct Leading<'a> {
    images: &'a Images,
    key: &'a PullKey,
    slot: &'a Arc<Pull>,
    answer: std::result::Result<bool, Shared>,
}

impl Drop for Leading<'_> {
    fn drop(&mut self) {
        let mut state = self.images.state();
        match state.pulling.get(self.key) {
            Some(current) if Arc::ptr_eq(current, self.slot) => {
                state.pulling.remove(self.key);
                state.prefetching.remove(self.key);
            }
            // Nobody holds the key: only this leader's prefetch marker can be left.
            None => {
                state.prefetching.remove(self.key);
            }
            // A follower whose deadline passed dropped this slot, and a newer leader owns the key and its marker.
            Some(_) => {}
        }
        drop(state);
        let answer = std::mem::replace(&mut self.answer, Err(Shared::Abandoned));
        *self.slot.result.lock().unwrap_or_else(|p| p.into_inner()) = Some(answer);
        self.slot.done.notify_all();
    }
}

#[derive(Default)]
struct Pull {
    result: Mutex<Option<std::result::Result<bool, Shared>>>,
    done: Condvar,
    waiters: AtomicUsize,
}

#[derive(Clone, Debug)]
enum Shared {
    Preparation(String),
    Runtime(String),
    Timeout(&'static str),
    Workspace(String),
    Io(std::io::ErrorKind, String),
    Abandoned,
}

impl Shared {
    fn of(error: &Error) -> Shared {
        match error {
            Error::Repository(what) | Error::Preparation(what) => Shared::Preparation(what.clone()),
            // A pull starts nothing that could be left.
            Error::Runtime(what) | Error::Unremoved(what) => Shared::Runtime(what.clone()),
            Error::Timeout(what) => Shared::Timeout(what),
            Error::Workspace(what) => Shared::Workspace(what.clone()),
            Error::Io(e) => Shared::Io(e.kind(), e.to_string()),
        }
    }

    fn into_error(self) -> Error {
        match self {
            Shared::Preparation(what) => Error::Preparation(what),
            Shared::Runtime(what) => Error::Runtime(what),
            Shared::Timeout(what) => Error::Timeout(what),
            Shared::Workspace(what) => Error::Workspace(what),
            Shared::Io(kind, what) => Error::Io(std::io::Error::new(kind, what)),
            Shared::Abandoned => Error::Preparation("image pull abandoned".into()),
        }
    }
}

struct State {
    pulling: HashMap<PullKey, Arc<Pull>>,
    held: HashSet<Box<str>>,
    order: VecDeque<Box<str>>,
    version: u64,
    prefetching: HashSet<PullKey>,
    used: HashMap<Box<str>, Instant>,
    /// The digests that attempts being prepared name, with how many do.
    named: HashMap<Box<str>, usize>,
    /// Images this worker needs beside those that jobs name, and could not fetch or prepare at its last try.
    missing: BTreeSet<Box<str>>,
}

impl State {
    fn hold(&mut self, digest: &str) {
        if self.held.contains(digest) {
            return;
        }
        if self.held.len() >= MAX_HELD
            && let Some(oldest) = self.order.pop_front()
        {
            self.held.remove(&oldest);
        }
        let digest: Box<str> = digest.into();
        self.order.push_back(digest.clone());
        self.held.insert(digest);
        self.version += 1;
    }
}

struct Inner {
    state: Mutex<State>,
    download: Download,
    anonymous_authfile: PathBuf,
    /// Set once what was there before the start is known ([`Images::know`]).
    used_dir: OnceLock<PathBuf>,
}

#[derive(Clone)]
pub struct Images {
    inner: Arc<Inner>,
}

impl Images {
    pub fn new(anonymous_authfile: PathBuf) -> Self {
        Self::telling(anonymous_authfile, |_| {})
    }

    /// `tell` gets what Podman says of every pull that fails, in words that are not for the job.
    pub fn telling(
        anonymous_authfile: PathBuf,
        tell: impl Fn(String) + Send + Sync + 'static,
    ) -> Self {
        let anonymous = anonymous_authfile.clone();
        Self::with_authfile_and_download(
            anonymous_authfile,
            move |image, authfile, store, timeout, cancel| {
                let recheck = podman::registry_check_needed(authfile == anonymous, store);
                podman::pull_checked(image, authfile, store, timeout, cancel, recheck, &tell)
            },
        )
    }

    pub fn for_worker_data_dir(root: &Path) -> Result<Self> {
        Ok(Self::new(prepare_anonymous_authfile(root)?))
    }

    pub fn anonymous_authfile(&self) -> &Path {
        &self.inner.anonymous_authfile
    }

    #[doc(hidden)]
    pub fn with_download(
        download: impl Fn(&str, &Path, &podman::Store, Duration, &AtomicBool) -> Result<bool>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self::with_authfile_and_download(PathBuf::from("unused-anonymous-auth.json"), download)
    }

    fn with_authfile_and_download(
        anonymous_authfile: PathBuf,
        download: impl Fn(&str, &Path, &podman::Store, Duration, &AtomicBool) -> Result<bool>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Images {
            inner: Arc::new(Inner {
                state: Mutex::new(State {
                    pulling: HashMap::new(),
                    held: HashSet::new(),
                    order: VecDeque::new(),
                    version: 0,
                    prefetching: HashSet::new(),
                    used: HashMap::new(),
                    named: HashMap::new(),
                    missing: BTreeSet::new(),
                }),
                download: Arc::new(download),
                anonymous_authfile,
                used_dir: OnceLock::new(),
            }),
        }
    }

    pub fn pull(&self, image: &str, timeout: Duration, cancel: &Cancel) -> Result<bool> {
        validate_pinned_reference(image)?;
        let key = PullKey::anonymous(image);
        self.pull_keyed(key, image, &self.inner.anonymous_authfile, timeout, cancel)
    }

    /// The key includes tenant, credential and store, so no tenant or rotated credential inherits another's auth check.
    /// An anonymous pull into the shared store is the exception: it carries no authority to check (the shared store
    /// holds only what is anonymously pullable and a digest names immutable content), so it shares one download with
    /// every tenant and with the prefetch of the same digest.
    #[allow(clippy::too_many_arguments)]
    pub fn pull_for_tenant(
        &self,
        image: &str,
        tenant: [u8; 16],
        credential: [u8; 32],
        authfile: &Path,
        store: &podman::Store,
        timeout: Duration,
        cancel: &Cancel,
    ) -> Result<bool> {
        validate_pinned_reference(image)?;
        let anonymous = credential == [0; 32]
            && *store == podman::Store::Shared
            && authfile == self.inner.anonymous_authfile;
        let key = if anonymous {
            PullKey::anonymous(image)
        } else {
            PullKey {
                image: image.into(),
                tenant: Some(tenant),
                credential,
                store: store.clone(),
            }
        };
        self.pull_keyed(key, image, authfile, timeout, cancel)
    }

    fn pull_keyed(
        &self,
        key: PullKey,
        image: &str,
        authfile: &Path,
        timeout: Duration,
        cancel: &Cancel,
    ) -> Result<bool> {
        if cancel.load(Ordering::Acquire) {
            return Err(Error::Preparation("canceled".into()));
        }
        let (slot, leader) = {
            let mut state = self.state();
            match state.pulling.get(&key) {
                Some(slot) => (Arc::clone(slot), false),
                None => {
                    let slot = Arc::new(Pull::default());
                    state.pulling.insert(key.clone(), Arc::clone(&slot));
                    (slot, true)
                }
            }
        };
        if leader {
            return self.lead(&key, image, authfile, &slot, timeout, cancel);
        }
        slot.waiters.fetch_add(1, Ordering::Relaxed);
        let deadline = Instant::now() + timeout;
        let mut result = slot.result.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if let Some(outcome) = result.clone() {
                drop(result);
                if matches!(outcome, Err(Shared::Abandoned)) {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    return self.pull_keyed(key.clone(), image, authfile, remaining, cancel);
                }
                if outcome.is_ok() {
                    self.record(image, &key.store);
                }
                return outcome.map_err(Shared::into_error);
            }
            if cancel.load(Ordering::Acquire) {
                return Err(Error::Preparation("canceled".into()));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let mut state = self.state();
                if state
                    .pulling
                    .get(&key)
                    .is_some_and(|s| Arc::ptr_eq(s, &slot))
                {
                    state.pulling.remove(&key);
                }
                return Err(Error::Timeout("image pull"));
            }
            let (guard, _) = slot
                .done
                .wait_timeout(result, remaining.min(FOLLOW_POLL))
                .unwrap_or_else(|p| p.into_inner());
            result = guard;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn lead(
        &self,
        key: &PullKey,
        image: &str,
        authfile: &Path,
        slot: &Arc<Pull>,
        timeout: Duration,
        cancel: &Cancel,
    ) -> Result<bool> {
        // However the download ends, even by a panic, the slot is answered and released (see [`Leading`]).
        let mut leading = Leading {
            images: self,
            key,
            slot,
            answer: Err(Shared::Abandoned),
        };
        let outcome = (self.inner.download)(image, authfile, &key.store, timeout, cancel);
        if outcome.is_ok() {
            self.record(image, &key.store);
        }
        // A pull killed by its leader's cancel says nothing about the image: followers pull for themselves.
        leading.answer = match &outcome {
            Err(_) if cancel.load(Ordering::Acquire) => Err(Shared::Abandoned),
            other => other.as_ref().copied().map_err(Shared::of),
        };
        outcome
    }

    pub fn prefetch(
        &self,
        image: &str,
        timeout: Duration,
        cancel: &Cancel,
    ) -> Option<Result<bool>> {
        let slot = {
            let mut state = self.state();
            let digest = image.split_once('@')?.1;
            let key = PullKey::anonymous(image);
            if state.held.contains(digest) || state.pulling.contains_key(&key) {
                return None;
            }
            let slot = Arc::new(Pull::default());
            state.pulling.insert(key.clone(), Arc::clone(&slot));
            state.prefetching.insert(key);
            slot
        };
        let key = PullKey::anonymous(image);
        Some(self.lead(
            &key,
            image,
            &self.inner.anonymous_authfile,
            &slot,
            timeout,
            cancel,
        ))
    }

    pub fn attempt_pulls(&self) -> usize {
        let state = self.state();
        state
            .pulling
            .keys()
            .filter(|key| !state.prefetching.contains(*key))
            .count()
    }

    pub fn followers(&self, image: &str) -> usize {
        self.state()
            .pulling
            .iter()
            .filter(|(key, _)| key.image.as_ref() == image)
            .map(|(_, slot)| slot.waiters.load(Ordering::Relaxed))
            .sum()
    }

    pub fn holds(&self, digest: &str) -> bool {
        self.state().held.contains(digest)
    }

    pub fn held(&self) -> Vec<String> {
        let mut held: Vec<String> = self
            .state()
            .held
            .iter()
            .map(|digest| digest.to_string())
            .collect();
        held.sort_unstable();
        held
    }

    /// Learns after a start what the shared store and the disks of guests hold already: `stored` and `guests`. Otherwise
    /// the images of before would be fetched ahead of jobs once more, and this worker would rank last for the jobs
    /// that use them. When jobs last used an image is read from below `root`, and from now on noted there.
    pub fn know(&self, root: &Path, stored: &podman::Stored, guests: &[GuestEntry]) {
        let now = SystemTime::now();
        let age = |at: SystemTime| now.duration_since(at).unwrap_or_default();
        let dir = root.join(USED_DIR);
        let noted: HashMap<String, Duration> = noted_uses(&dir)
            .into_iter()
            .map(|(digest, at)| (digest, age(at)))
            .collect();
        if std::fs::create_dir_all(&dir).is_ok() {
            let _ = self.inner.used_dir.set(dir);
        }
        let stored = (stored.images.iter()).flat_map(|image| {
            let here = age(image.arrived);
            (image.digests.iter())
                .map(|d| (noted.get(d).map_or(here, |used| here.min(*used)), d, false))
                .collect::<Vec<_>>()
        });
        let guests = guests.iter().map(|g| (age(g.used), &g.digest, true));
        let mut known: Vec<(Duration, &String, bool)> = stored.chain(guests).collect();
        known.sort_unstable_by_key(|(age, ..)| std::cmp::Reverse(*age));
        let mut state = self.state();
        for (digest, age) in &noted {
            if let Some(at) = Instant::now().checked_sub(*age) {
                state.used.insert(digest.as_str().into(), at);
            }
        }
        for (age, digest, used) in known {
            if used && let Some(at) = Instant::now().checked_sub(age) {
                let last = state.used.entry(digest.as_str().into()).or_insert(at);
                *last = (*last).max(at);
            }
            state.hold(digest);
        }
    }

    /// The guest image of a job's image, when it is there and the job may have it without asking the registry again: then
    /// the image itself is not needed. It counts as used.
    pub fn ready_guest(
        &self,
        root: &Path,
        image: &str,
        credential: [u8; 32],
        store: &podman::Store,
    ) -> Option<microvm::GuestImage> {
        if podman::registry_check_needed(credential == [0; 32], store) {
            return None;
        }
        let guest = microvm::held_guest_image(root, image, store)?;
        self.record(image, store);
        Some(guest)
    }

    /// Gets the image of the Docker engine into the shared store, unless a guest can already boot with it.
    pub fn pull_engine(&self, root: &Path, cancel: &Cancel) -> Result<()> {
        let image = microvm::ENGINE_IMAGE;
        if !microvm::has_guest_image(root, image, &podman::Store::Shared)
            && let Err(e) = self.pull(image, podman::IMAGE_PULL_TIMEOUT, cancel)
        {
            if !cancel.load(Ordering::Acquire) {
                self.note_missing(image, true);
            }
            return Err(Error::Preparation(format!(
                "this worker could not pull the image of the Docker engine, {image}: {e}"
            )));
        }
        self.note_missing(image, false);
        Ok(())
    }

    /// Whether an image that no job names could not be fetched or prepared. The controller is told with the next heartbeat.
    pub fn note_missing(&self, image: &str, missing: bool) {
        let mut state = self.state();
        let changed = if missing {
            state.missing.insert(image.into())
        } else {
            state.missing.remove(image)
        };
        state.version += u64::from(changed);
    }

    pub fn missing(&self) -> Vec<String> {
        self.state().missing.iter().map(|i| i.to_string()).collect()
    }

    pub fn version(&self) -> u64 {
        self.state().version
    }

    pub fn held_keys(&self, max: usize) -> Vec<[u8; 8]> {
        let state = self.state();
        state
            .order
            .iter()
            .rev()
            .filter_map(|digest| {
                let hex = digest.strip_prefix("sha256:")?.as_bytes();
                let mut key = [0u8; 8];
                for (i, slot) in key.iter_mut().enumerate() {
                    let pair = std::str::from_utf8(hex.get(i * 2..i * 2 + 2)?).ok()?;
                    *slot = u8::from_str_radix(pair, 16).ok()?;
                }
                Some(key)
            })
            .take(max)
            .collect()
    }

    pub fn in_flight(&self) -> usize {
        self.state().pulling.len()
    }

    /// Keeps these images from being reclaimed until the guard is dropped. An attempt holds what it names from before it looks
    /// for it until its container or its guest exists: what comes between, a slow checkout or a large cache, can take longer
    /// than `IMAGE_KEEP`.
    #[must_use]
    pub fn name(&self, images: &[&str]) -> impl Sized + use<> {
        let digests: Vec<Box<str>> = images
            .iter()
            .filter_map(|image| Some(image.split_once('@')?.1.into()))
            .collect();
        let mut state = self.state();
        for digest in &digests {
            *state.named.entry(digest.clone()).or_default() += 1;
        }
        drop(state);
        let images = self.clone();
        DropGuard::new(digests, move |digests| {
            let mut state = images.state();
            for digest in &digests {
                if let Some(count) = state.named.get_mut(digest) {
                    *count -= 1;
                    if *count == 0 {
                        state.named.remove(digest);
                    }
                }
            }
        })
    }

    /// That a job is about to use the image. Only what the shared store has is told to the controller.
    fn record(&self, image: &str, store: &podman::Store) {
        let Some((_, digest)) = image.split_once('@') else {
            return;
        };
        let mut forgotten = None;
        let mut state = self.state();
        let now = Instant::now();
        if let Some(used) = state.used.get_mut(digest) {
            *used = now;
        } else {
            if state.used.len() >= MAX_HELD
                && let Some(oldest) = state.used.iter().min_by_key(|(_, at)| **at)
            {
                let oldest = oldest.0.clone();
                state.used.remove(&oldest);
                forgotten = Some(oldest);
            }
            state.used.insert(digest.into(), now);
        }
        if *store == podman::Store::Shared {
            state.hold(digest);
        }
        drop(state);
        // Only the order of removal hangs on it, so nothing waits for the disk and a failure is no job's.
        if let Some(dir) = self.inner.used_dir.get() {
            if let Some(file) = forgotten.as_deref().and_then(|d| used_file(dir, d)) {
                let _ = std::fs::remove_file(file);
            }
            if let Some(file) = used_file(dir, digest) {
                let _ = std::fs::File::create(file).and_then(|f| f.set_modified(SystemTime::now()));
            }
        }
    }

    /// The next image to remove from a Podman store to bring it back under `budget`: the least recently used, where one
    /// that no job used counts from when it came. Never one a container uses, one used or come within `IMAGE_KEEP`, one
    /// an attempt names or that is being pulled, one in `tried`, one whose removal would free nothing because the images
    /// that stay have all its layers, or `pinned`, the id of the image this worker is configured to run (asked for only
    /// when something has to go: no job names it, so its last use is not known here, and pulling it again costs the next
    /// runner a minute).
    pub fn reclaimable(
        &self,
        stored: &podman::Stored,
        budget: u64,
        tried: &HashSet<String>,
        pinned: impl FnOnce() -> Option<String>,
    ) -> Option<String> {
        if stored.bytes() <= budget {
            return None;
        }
        let pinned = pinned();
        let state = self.state();
        let pulling: HashSet<&str> = state
            .pulling
            .keys()
            .filter_map(|k| k.image.split_once('@').map(|(_, d)| d))
            .collect();
        let idle = |image: &podman::StoredImage| {
            let here = image.arrived.elapsed().unwrap_or_default();
            let used = image.digests.iter().filter_map(|d| state.used.get(&**d));
            used.max().map_or(here, |at| at.elapsed().min(here))
        };
        let (candidates, kept): (Vec<_>, Vec<_>) = stored
            .images
            .iter()
            .map(|image| (image, idle(image)))
            .partition(|(image, idle)| {
                image.containers == 0
                    && *idle >= IMAGE_KEEP
                    && !image
                        .digests
                        .iter()
                        .any(|d| pulling.contains(&**d) || state.named.contains_key(&**d))
                    && !tried.contains(&image.id)
                    && pinned.as_ref() != Some(&image.id)
            });
        let stays: HashSet<usize> = kept
            .iter()
            .flat_map(|(image, _)| image.layers.iter().copied())
            .collect();
        candidates
            .into_iter()
            .filter(|(image, _)| {
                let mut frees = image.layers.iter().filter(|at| !stays.contains(at));
                frees.any(|at| stored.layers[*at] > 0)
            })
            .max_by_key(|(_, idle)| *idle)
            .map(|(image, _)| image.id.clone())
    }

    /// Cached microVM root file systems to remove to bring the guest images back under their share of the
    /// image budget (`over` bytes, see [`guest_overage`]): least recently used first, never one a live attempt
    /// holds (`in_use`), one used within `IMAGE_KEEP`, one whose digest an attempt names or that is being
    /// pulled or the `pinned` digest, the image this worker's runners boot from.
    pub fn reclaimable_guests(
        &self,
        guests: &[GuestEntry],
        over: u64,
        pinned: Option<&str>,
    ) -> Vec<String> {
        let state = self.state();
        let kept: HashSet<&str> = state
            .pulling
            .keys()
            .filter_map(|k| k.image.split_once('@').map(|(_, d)| d))
            .chain(state.named.keys().map(|digest| &**digest))
            .chain(pinned)
            .collect();
        plan_guest_reclaim(guests, &kept, over, SystemTime::now())
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.inner.state.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// The file that notes the last use of an image. The digest is a job's text until it was looked at.
fn used_file(dir: &Path, digest: &str) -> Option<PathBuf> {
    let hex = digest.strip_prefix("sha256:")?;
    (hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| dir.join(hex))
}

/// The digests that were noted, with their last use. The oldest beyond `MAX_HELD` are removed.
fn noted_uses(dir: &Path) -> Vec<(String, SystemTime)> {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let mut noted: Vec<(String, SystemTime)> = entries
        .filter_map(|entry| {
            let digest = format!("sha256:{}", entry.file_name().to_str()?);
            used_file(dir, &digest)?;
            Some((digest, entry.metadata().ok()?.modified().ok()?))
        })
        .collect();
    noted.sort_unstable_by_key(|(_, at)| std::cmp::Reverse(*at));
    for (digest, _) in noted.drain(noted.len().min(MAX_HELD)..) {
        if let Some(file) = used_file(dir, &digest) {
            let _ = std::fs::remove_file(file);
        }
    }
    noted
}

/// How many bytes of cached guest images must go so that they and the Podman store together fit `budget`:
/// guest images that still fit alongside what Podman holds are left alone, and never more than all of them.
pub fn guest_overage(guest_total: u64, podman_total: u64, budget: u64) -> u64 {
    guest_total
        .saturating_add(podman_total)
        .saturating_sub(budget)
        .min(guest_total)
}

fn plan_guest_reclaim(
    guests: &[GuestEntry],
    kept: &HashSet<&str>,
    over: u64,
    now: SystemTime,
) -> Vec<String> {
    if over == 0 {
        return Vec::new();
    }
    let mut candidates: Vec<&GuestEntry> = guests
        .iter()
        .filter(|g| !g.in_use && !kept.contains(g.digest.as_str()))
        .filter(|g| {
            now.duration_since(g.used)
                .is_ok_and(|age| age >= IMAGE_KEEP)
        })
        .collect();
    candidates.sort_by_key(|g| g.used);
    let mut over = over;
    let mut out = Vec::new();
    for guest in candidates {
        if over == 0 || out.len() >= MAX_IMAGE_REMOVALS {
            break;
        }
        over = over.saturating_sub(guest.bytes);
        out.push(guest.key.clone());
    }
    out
}

fn validate_pinned_reference(image: &str) -> Result<()> {
    if image.contains("@sha256:") {
        Ok(())
    } else {
        Err(Error::Preparation("image is not pinned by digest".into()))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        assert_matches,
        sync::{
            Barrier,
            atomic::{AtomicBool, AtomicUsize},
            mpsc,
        },
        thread,
    };

    use super::*;

    const IMAGE: &str = "example.test/image@sha256:0000000000000000000000000000000000000000000000000000000000000001";
    const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";

    #[test]
    fn anonymous_auth_file_is_private_and_refuses_a_symlink_directory() {
        let root = tempfile::tempdir().unwrap();
        let authfile = prepare_anonymous_authfile(root.path()).unwrap();
        assert_eq!(std::fs::read(&authfile).unwrap(), b"{\"auths\":{}}\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(authfile.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::metadata(&authfile).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        #[cfg(unix)]
        {
            let other = tempfile::tempdir().unwrap();
            let linked = other.path().join("worker");
            std::os::unix::fs::symlink(root.path(), &linked).unwrap();
            assert!(prepare_anonymous_authfile(&linked).is_err());
        }
    }

    fn cancel() -> Cancel {
        Arc::new(AtomicBool::new(false))
    }

    const HOUR: Duration = Duration::from_secs(3_600);

    /// An image by its id, how long ago it came and its layers.
    fn stored(id: &str, came: Duration, layers: &[usize]) -> podman::StoredImage {
        podman::StoredImage {
            id: id.into(),
            containers: 0,
            digests: vec![format!("sha256:{id}")],
            arrived: SystemTime::now() - came,
            layers: layers.into(),
        }
    }

    /// Everything that goes, one after the other as the worker removes it.
    fn reclaimed(images: &Images, store: &podman::Stored, budget: u64) -> Vec<String> {
        let mut left = store.clone();
        let mut gone = Vec::new();
        while let Some(id) = images.reclaimable(&left, budget, &HashSet::new(), || None) {
            left.images.retain(|image| image.id != id);
            for (at, bytes) in left.layers.iter_mut().enumerate() {
                if !left.images.iter().any(|image| image.layers.contains(&at)) {
                    *bytes = 0;
                }
            }
            gone.push(id);
        }
        gone
    }

    fn last_used(images: &Images, id: &str, before: Duration) {
        images.record(&format!("r@sha256:{id}"), &podman::Store::Shared);
        let at = Instant::now().checked_sub(before).unwrap();
        images
            .state()
            .used
            .insert(format!("sha256:{id}").into(), at);
    }

    #[test]
    fn reclamation_takes_the_least_recently_used_and_spares_what_is_in_use() {
        let images = Images::new(PathBuf::new());
        last_used(&images, "recent", Duration::ZERO);
        last_used(&images, "old", HOUR);
        let store = podman::Stored {
            images: vec![
                stored("old", HOUR * 9, &[0]),
                podman::StoredImage {
                    containers: 1,
                    ..stored("in-use", HOUR * 9, &[1])
                },
                stored("recent", HOUR * 9, &[2]),
                stored("never-used", HOUR * 2, &[3]),
                stored("just-came", Duration::ZERO, &[4]),
            ],
            layers: vec![100, 200, 300, 400, 50],
        };
        assert!(reclaimed(&images, &store, 1_050).is_empty());
        assert_eq!(reclaimed(&images, &store, 1_000), ["never-used"]);
        assert_eq!(reclaimed(&images, &store, 300), ["never-used", "old"]);
        let tried = HashSet::from(["never-used".to_owned()]);
        let next = images.reclaimable(&store, 300, &tried, || None);
        assert_eq!(next.as_deref(), Some("old"));
        last_used(&images, "old", Duration::ZERO);
        assert_eq!(reclaimed(&images, &store, 300), ["never-used"]);
    }

    #[test]
    fn an_image_that_an_attempt_names_stays_however_long_ago_it_was_used() {
        let images = Images::new(PathBuf::new());
        let store = podman::Stored {
            images: vec![stored("a", HOUR * 9, &[0]), stored("b", HOUR, &[1])],
            layers: vec![100, 100],
        };
        let guests = [guest("a", "sha256:a", 100, HOUR * 9)];
        let first = images.name(&["r@sha256:a", "r@sha256:b"]);
        let second = images.name(&["other@sha256:a"]);
        assert!(reclaimed(&images, &store, 0).is_empty());
        drop(first);
        assert_eq!(reclaimed(&images, &store, 0), ["b"]);
        assert!(images.reclaimable_guests(&guests, 100, None).is_empty());
        drop(second);
        assert_eq!(reclaimed(&images, &store, 0), ["a", "b"]);
        assert_eq!(images.reclaimable_guests(&guests, 100, None), ["a"]);
        assert!(images.state().named.is_empty());
    }

    #[test]
    fn an_image_somebody_pulled_for_later_goes_after_one_that_no_job_used_for_longer() {
        let images = Images::new(PathBuf::new());
        last_used(&images, "by-a-job", HOUR * 5);
        let store = podman::Stored {
            images: vec![
                stored("by-hand", HOUR, &[0]),
                stored("by-a-job", HOUR * 9, &[1]),
            ],
            layers: vec![100, 100],
        };
        assert_eq!(reclaimed(&images, &store, 100), ["by-a-job"]);
    }

    #[test]
    fn a_shared_layer_counts_once_and_goes_with_the_last_image_that_has_it() {
        let images = Images::new(PathBuf::new());
        // Six tags of a toolchain on one base.
        let tags = (1..=6).map(|n| stored(&n.to_string(), HOUR * n, &[0, n as usize]));
        let mut store = podman::Stored {
            images: tags.collect(),
            layers: vec![1_000, 10, 10, 10, 10, 10, 10],
        };
        assert_eq!(store.bytes(), 1_060);
        assert!(reclaimed(&images, &store, 1_060).is_empty());
        assert_eq!(reclaimed(&images, &store, 1_045), ["6", "5"]);
        assert_eq!(reclaimed(&images, &store, 1_000).len(), 6);
        // One that a container uses has everything of an older one: removing that would free nothing.
        store.images[0].containers = 1;
        store.images[5].layers = vec![0, 1];
        assert_eq!(reclaimed(&images, &store, 0), ["5", "4", "3", "2"]);
    }

    /// The store lists an image by its manifest's digest, which is not always the digest the configuration names, so
    /// the configured image is recognized by its id.
    #[test]
    fn the_image_the_worker_is_configured_to_run_is_never_reclaimed() {
        let images = Images::new(PathBuf::new());
        let store = podman::Stored {
            images: vec![stored("runner", HOUR * 9, &[0]), stored("job", HOUR, &[1])],
            layers: vec![400, 100],
        };
        let next = images.reclaimable(&store, 50, &HashSet::new(), || Some("runner".into()));
        assert_eq!(next.as_deref(), Some("job"));
        let hours = Duration::from_secs(24 * 3_600);
        let guests = [
            guest("runner", "sha256:runner", 400, hours),
            guest("job", "sha256:job", 100, hours / 2),
        ];
        assert_eq!(
            images.reclaimable_guests(&guests, u64::MAX, Some("sha256:runner")),
            ["job"]
        );
    }

    fn waiters(images: &Images, image: &str) -> usize {
        images
            .state()
            .pulling
            .get(&PullKey::anonymous(image))
            .map(|slot| slot.waiters.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    fn parked(images: &Images, image: &str, n: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while waiters(images, image) < n {
            assert!(Instant::now() < deadline, "followers never parked");
            thread::sleep(Duration::from_millis(5));
        }
    }

    struct Stub {
        calls: Arc<AtomicUsize>,
        entered: mpsc::Sender<()>,
        release: Arc<Barrier>,
        outcome: std::result::Result<bool, &'static str>,
    }

    impl Stub {
        fn new(outcome: std::result::Result<bool, &'static str>) -> (Stub, mpsc::Receiver<()>) {
            let (entered, rx) = mpsc::channel();
            (
                Stub {
                    calls: Arc::new(AtomicUsize::new(0)),
                    entered,
                    release: Arc::new(Barrier::new(2)),
                    outcome,
                },
                rx,
            )
        }

        fn images(&self) -> Images {
            let (calls, entered, release, outcome) = (
                Arc::clone(&self.calls),
                self.entered.clone(),
                Arc::clone(&self.release),
                self.outcome,
            );
            Images::with_download(move |_, _, _, _, _| {
                calls.fetch_add(1, Ordering::SeqCst);
                let _ = entered.send(());
                release.wait();
                outcome.map_err(Error::Timeout)
            })
        }
    }

    #[test]
    fn concurrent_pulls_share_one_download() {
        let (stub, entered) = Stub::new(Ok(false));
        let images = stub.images();
        let callers: Vec<_> = (0..5)
            .map(|_| {
                let (images, cancel) = (images.clone(), cancel());
                thread::spawn(move || images.pull(IMAGE, Duration::from_secs(30), &cancel))
            })
            .collect();
        entered.recv_timeout(Duration::from_secs(10)).unwrap();
        parked(&images, IMAGE, 4);
        stub.release.wait();
        for caller in callers {
            assert!(!caller.join().unwrap().unwrap());
        }
        assert_eq!(
            stub.calls.load(Ordering::SeqCst),
            1,
            "one download for five"
        );
        assert_eq!(images.in_flight(), 0, "no slot left behind");
        assert!(images.holds(DIGEST));
        assert_eq!(images.held(), vec![DIGEST.to_string()]);
    }

    fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready() {
            assert!(Instant::now() < deadline, "{what}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn a_panicking_download_does_not_strand_followers() {
        let calls = Arc::new(AtomicUsize::new(0));
        let go = Arc::new(AtomicBool::new(false));
        let images = Images::with_download({
            let (calls, go) = (Arc::clone(&calls), Arc::clone(&go));
            move |_, _, _, _, _| {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    while !go.load(Ordering::Acquire) {
                        thread::yield_now();
                    }
                    panic!("injected download panic");
                }
                Ok(true)
            }
        });
        let leader = {
            let (images, cancel) = (images.clone(), cancel());
            thread::spawn(move || {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    images.pull(IMAGE, Duration::from_secs(30), &cancel)
                }))
            })
        };
        wait_for("the leader never registered", || {
            images.attempt_pulls() == 1
        });
        let follower = {
            let (images, cancel) = (images.clone(), cancel());
            // Short enough to fail the test quickly if the follower is left waiting on a result that never comes.
            thread::spawn(move || images.pull(IMAGE, Duration::from_secs(5), &cancel))
        };
        wait_for("the follower never parked", || images.followers(IMAGE) == 1);
        let started = Instant::now();
        go.store(true, Ordering::Release);
        assert!(leader.join().unwrap().is_err(), "the download panicked");
        assert!(
            follower.join().unwrap().unwrap(),
            "the follower pulled for itself"
        );
        assert!(started.elapsed() < Duration::from_secs(4));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(images.in_flight(), 0, "no slot left behind");
    }

    #[test]
    fn an_abandoned_slot_is_released_before_its_followers_hear_of_it() {
        let images = Images::with_download(|_, _, _, _, _| Ok(true));
        let key = PullKey::anonymous(IMAGE);
        let slot = Arc::new(Pull::default());
        let mut state = images.state();
        state.pulling.insert(key.clone(), Arc::clone(&slot));
        thread::scope(|scope| {
            let leader = scope.spawn(|| {
                drop(Leading {
                    images: &images,
                    key: &key,
                    slot: &slot,
                    answer: Err(Shared::Abandoned),
                });
            });
            // The slot cannot be released while the state is held, so it must not be answered either.
            thread::sleep(Duration::from_millis(50));
            assert!(slot.result.lock().unwrap().is_none());
            drop(state);
            leader.join().unwrap();
        });
        assert!(slot.result.lock().unwrap().is_some());
        assert_eq!(images.in_flight(), 0);
    }

    #[test]
    fn a_late_leader_does_not_remove_a_newer_slot() {
        let calls = Arc::new(AtomicUsize::new(0));
        let (tx_a, rx_a) = mpsc::channel::<()>();
        let (tx_b, rx_b) = mpsc::channel::<()>();
        let gates = Arc::new(Mutex::new(vec![rx_b, rx_a]));
        let images = Images::with_download({
            let (calls, gates) = (Arc::clone(&calls), Arc::clone(&gates));
            move |_, _, _, _, _| {
                calls.fetch_add(1, Ordering::SeqCst);
                let gate = gates.lock().unwrap().pop();
                if let Some(gate) = gate {
                    let _ = gate.recv();
                }
                Ok(false)
            }
        });
        let first = {
            let (images, cancel) = (images.clone(), cancel());
            thread::spawn(move || images.pull(IMAGE, Duration::from_secs(30), &cancel))
        };
        wait_for("the first leader never registered", || {
            images.attempt_pulls() == 1
        });
        // A follower whose own deadline passes drops the leader's slot, as it must.
        assert_matches!(
            images.pull(IMAGE, Duration::from_millis(100), &cancel()),
            Err(Error::Timeout("image pull"))
        );
        assert_eq!(images.attempt_pulls(), 0);
        let second = {
            let (images, cancel) = (images.clone(), cancel());
            thread::spawn(move || images.pull(IMAGE, Duration::from_secs(30), &cancel))
        };
        wait_for("the second leader never registered", || {
            images.attempt_pulls() == 1
        });
        // The first leader finishes late. The slot under the key is the second leader's, and stays.
        tx_a.send(()).unwrap();
        first.join().unwrap().unwrap();
        assert_eq!(
            images.attempt_pulls(),
            1,
            "a late leader removed the newer leader's slot"
        );
        let third = {
            let (images, cancel) = (images.clone(), cancel());
            thread::spawn(move || images.pull(IMAGE, Duration::from_secs(30), &cancel))
        };
        wait_for("the third caller never parked", || {
            images.followers(IMAGE) == 1
        });
        tx_b.send(()).unwrap();
        second.join().unwrap().unwrap();
        third.join().unwrap().unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the third caller started a duplicate pull"
        );
        assert_eq!(images.in_flight(), 0);
    }

    #[test]
    fn anonymous_tenants_share_one_download_and_join_a_prefetch() {
        let calls = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(AtomicBool::new(false));
        let images = Images::with_download({
            let (calls, release) = (Arc::clone(&calls), Arc::clone(&release));
            move |_, _, _, _, _| {
                calls.fetch_add(1, Ordering::SeqCst);
                while !release.load(Ordering::Acquire) {
                    thread::yield_now();
                }
                Ok(false)
            }
        });
        let anonymous = images.anonymous_authfile().to_path_buf();
        let prefetch = {
            let images = images.clone();
            thread::spawn(move || images.prefetch(IMAGE, Duration::from_secs(30), &cancel()))
        };
        wait_for("the prefetch never registered", || images.in_flight() == 1);
        let tenants: Vec<_> = [[1; 16], [2; 16], [3; 16]]
            .into_iter()
            .map(|tenant| {
                let (images, anonymous) = (images.clone(), anonymous.clone());
                thread::spawn(move || {
                    images.pull_for_tenant(
                        IMAGE,
                        tenant,
                        [0; 32],
                        &anonymous,
                        &podman::Store::Shared,
                        Duration::from_secs(30),
                        &cancel(),
                    )
                })
            })
            .collect();
        wait_for("the tenants never joined the prefetch", || {
            images.followers(IMAGE) == 3
        });
        release.store(true, Ordering::Release);
        for tenant in tenants {
            tenant.join().unwrap().unwrap();
        }
        prefetch.join().unwrap().unwrap().unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "three tenants and a prefetch made one download"
        );
        assert_eq!(images.in_flight(), 0);
    }

    #[test]
    fn a_zero_credential_with_a_real_authfile_or_a_private_store_is_never_shared() {
        let calls = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(AtomicBool::new(false));
        let images = Images::with_download({
            let (calls, release) = (Arc::clone(&calls), Arc::clone(&release));
            move |_, _, _, _, _| {
                calls.fetch_add(1, Ordering::SeqCst);
                while !release.load(Ordering::Acquire) {
                    thread::yield_now();
                }
                Ok(false)
            }
        });
        let private = podman::Store::Private {
            names: None,
            graph: PathBuf::from("/g"),
            run: PathBuf::from("/r"),
        };
        let anonymous = images.anonymous_authfile().to_path_buf();
        let pull = |tenant: u8, authfile: PathBuf, store: podman::Store| {
            let images = images.clone();
            thread::spawn(move || {
                images.pull_for_tenant(
                    IMAGE,
                    [tenant; 16],
                    [0; 32],
                    &authfile,
                    &store,
                    Duration::from_secs(30),
                    &cancel(),
                )
            })
        };
        let callers = [
            pull(1, anonymous.clone(), podman::Store::Shared),
            pull(2, PathBuf::from("real-auth.json"), podman::Store::Shared),
            pull(3, anonymous, private),
        ];
        wait_for("three separate downloads", || {
            calls.load(Ordering::SeqCst) == 3
        });
        release.store(true, Ordering::Release);
        for caller in callers {
            caller.join().unwrap().unwrap();
        }
    }

    #[test]
    fn tenant_and_credential_changes_never_share_an_authorized_pull() {
        fn calls_for(tenants: [[u8; 16]; 2], credentials: [[u8; 32]; 2]) -> usize {
            let calls = Arc::new(AtomicUsize::new(0));
            let release = Arc::new(AtomicBool::new(false));
            let (entered_tx, entered_rx) = mpsc::channel();
            let images = Images::with_download({
                let (calls, release, entered_tx) =
                    (Arc::clone(&calls), Arc::clone(&release), entered_tx);
                move |_, authfile, _, _, _| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    entered_tx.send(authfile.to_path_buf()).unwrap();
                    while !release.load(Ordering::Acquire) {
                        thread::yield_now();
                    }
                    Ok(false)
                }
            });
            let first = {
                let images = images.clone();
                thread::spawn(move || {
                    images.pull_for_tenant(
                        IMAGE,
                        tenants[0],
                        credentials[0],
                        Path::new("auth-first.json"),
                        &podman::Store::Shared,
                        Duration::from_secs(5),
                        &cancel(),
                    )
                })
            };
            assert_eq!(
                entered_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
                PathBuf::from("auth-first.json")
            );
            let second = {
                let images = images.clone();
                thread::spawn(move || {
                    images.pull_for_tenant(
                        IMAGE,
                        tenants[1],
                        credentials[1],
                        Path::new("auth-second.json"),
                        &podman::Store::Shared,
                        Duration::from_secs(5),
                        &cancel(),
                    )
                })
            };
            let second_entered = entered_rx.recv_timeout(Duration::from_secs(2)).ok();
            release.store(true, Ordering::Release);
            assert!(first.join().unwrap().is_ok());
            assert!(second.join().unwrap().is_ok());
            assert_eq!(second_entered, Some(PathBuf::from("auth-second.json")));
            calls.load(Ordering::SeqCst)
        }

        assert_eq!(calls_for([[1; 16], [2; 16]], [[7; 32], [7; 32]]), 2);
        assert_eq!(calls_for([[1; 16], [1; 16]], [[7; 32], [8; 32]]), 2);
    }

    #[test]
    fn followers_get_the_leaders_error_and_the_next_attempt_retries() {
        let (stub, entered) = Stub::new(Err("podman pull"));
        let images = stub.images();
        let callers: Vec<_> = (0..3)
            .map(|_| {
                let (images, cancel) = (images.clone(), cancel());
                thread::spawn(move || images.pull(IMAGE, Duration::from_secs(30), &cancel))
            })
            .collect();
        entered.recv_timeout(Duration::from_secs(10)).unwrap();
        parked(&images, IMAGE, 2);
        stub.release.wait();
        for caller in callers {
            match caller.join().unwrap() {
                Err(Error::Timeout("podman pull")) => {}
                other => panic!("follower got {other:?}"),
            }
        }
        assert_eq!(images.in_flight(), 0);
        assert!(!images.holds(DIGEST), "a failed pull records nothing");
        let retry = {
            let (images, cancel) = (images.clone(), cancel());
            thread::spawn(move || images.pull(IMAGE, Duration::from_secs(30), &cancel))
        };
        entered
            .recv_timeout(Duration::from_secs(10))
            .expect("a fresh download ran");
        stub.release.wait();
        match retry.join().unwrap() {
            Err(Error::Timeout("podman pull")) => {}
            other => panic!("retry got {other:?}"),
        }
        assert_eq!(stub.calls.load(Ordering::SeqCst), 2, "a fresh download ran");
    }

    #[test]
    fn a_canceled_follower_stops_waiting_without_ending_the_pull() {
        let (stub, entered) = Stub::new(Ok(true));
        let images = stub.images();
        let leader = {
            let (images, cancel) = (images.clone(), cancel());
            thread::spawn(move || images.pull(IMAGE, Duration::from_secs(30), &cancel))
        };
        entered.recv_timeout(Duration::from_secs(10)).unwrap();
        let flag = cancel();
        let follower = {
            let (images, flag) = (images.clone(), Arc::clone(&flag));
            thread::spawn(move || images.pull(IMAGE, Duration::from_secs(30), &flag))
        };
        parked(&images, IMAGE, 1);
        flag.store(true, Ordering::Release);
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || tx.send(follower.join().unwrap()).unwrap());
        match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
            Err(Error::Preparation(ref what)) => assert_eq!(what, "canceled"),
            other => panic!("canceled follower got {other:?}"),
        }
        assert_eq!(images.in_flight(), 1, "the leader's pull goes on");
        stub.release.wait();
        assert!(leader.join().unwrap().unwrap());
        assert_eq!(images.in_flight(), 0);
        assert!(images.holds(DIGEST), "the completed pull still records");
    }

    #[test]
    fn a_pull_after_the_leader_finishes_pulls_again() {
        let calls = Arc::new(AtomicUsize::new(0));
        let images = Images::with_download({
            let calls = Arc::clone(&calls);
            move |_, _, _, _, _| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(true)
            }
        });
        images
            .pull(IMAGE, Duration::from_secs(30), &cancel())
            .unwrap();
        images
            .pull(IMAGE, Duration::from_secs(30), &cancel())
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(images.in_flight(), 0);
        assert_eq!(images.held(), vec![DIGEST.to_string()]);
        assert!(!images.holds("sha256:never-pulled"));
    }

    #[test]
    fn after_a_start_the_images_of_before_are_known_and_not_fetched_ahead_again() {
        let images = Images::with_download(|_, _, _, _, _| panic!("it is there"));
        let digest = |c: char| format!("sha256:{}", String::from(c).repeat(64));
        let mut python = stored("python", HOUR, &[0]);
        python.digests = vec![digest('a'), digest('b')];
        let store = podman::Stored {
            images: vec![python],
            layers: vec![10],
        };
        let guest = |digest: String, age: Duration| GuestEntry {
            key: "0".repeat(32),
            digest,
            bytes: 1,
            used: SystemTime::now() - age,
            in_use: false,
        };
        let guests = [guest(DIGEST.into(), Duration::from_secs(60))];
        let before = images.version();
        let root = tempfile::tempdir().unwrap();
        images.know(root.path(), &store, &guests);
        assert!(images.version() > before, "the controller is told");
        for digest in [&digest('a'), &digest('b'), &DIGEST.to_owned()] {
            assert!(images.holds(digest), "{digest}");
        }
        let told = images.held_keys(8);
        assert_eq!(told.len(), 3);
        assert_eq!(told[0], [0; 8], "the last used first");
        let ahead = images.prefetch(IMAGE, Duration::from_secs(1), &cancel());
        assert!(ahead.is_none(), "{ahead:?}");
        // The image of a guest that ran a minute ago is not removed either.
        let mut same = stored("same", HOUR, &[0]);
        same.digests = vec![DIGEST.into()];
        let full = podman::Stored {
            images: vec![same],
            layers: vec![10],
        };
        assert_eq!(images.reclaimable(&full, 0, &HashSet::new(), || None), None);
    }

    #[test]
    fn what_a_job_used_before_a_restart_is_not_the_first_to_go() {
        let root = tempfile::tempdir().unwrap();
        let start = || {
            let images = Images::with_download(|_, _, _, _, _| Ok(false));
            images.know(root.path(), &podman::Stored::default(), &[]);
            images
        };
        let images = start();
        images.pull(IMAGE, HOUR, &cancel()).unwrap();
        // A name that is no digest makes no file.
        images.record("example.test/i@sha256:../../x", &podman::Store::Shared);
        let dir = root.path().join(USED_DIR);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let ago = |hours: u32| SystemTime::now() - HOUR * hours;
        let file = std::fs::File::open(used_file(&dir, DIGEST).unwrap()).unwrap();
        file.set_modified(ago(1)).unwrap();

        let mut used = stored("used", HOUR * 9, &[0]);
        used.digests = vec![DIGEST.into()];
        let store = podman::Stored {
            images: vec![used, stored("unused", HOUR * 5, &[1])],
            layers: vec![10, 10],
        };
        assert_eq!(reclaimed(&start(), &store, 10), ["unused"]);
        // By its arrival alone it would have been the other one.
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(reclaimed(&start(), &store, 10), ["used"]);
    }

    #[test]
    fn an_image_a_job_is_about_to_use_stays_in_a_private_store_too_and_by_every_digest_it_has() {
        let images = Images::with_download(|_, _, _, _, _| Ok(false));
        let private = podman::Store::Private {
            graph: "/graph".into(),
            run: "/run".into(),
            names: None,
        };
        let auth = Path::new("auth.json");
        images
            .pull_for_tenant(IMAGE, [1; 16], [2; 32], auth, &private, HOUR, &cancel())
            .unwrap();
        assert!(images.held().is_empty(), "nobody is told of a private one");
        let mut image = stored("listed", HOUR, &[0]);
        let left = |image: &podman::StoredImage| podman::Stored {
            images: vec![image.clone()],
            layers: vec![10],
        };
        assert_eq!(reclaimed(&images, &left(&image), 0), ["listed"]);
        image.digests.push(DIGEST.into());
        assert!(reclaimed(&images, &left(&image), 0).is_empty());
    }

    #[test]
    fn the_held_record_is_bounded_and_evicts_the_oldest() {
        let images = Images::with_download(|_, _, _, _, _| Ok(false));
        let flag = cancel();
        for i in 0..MAX_HELD + 1 {
            let image = format!("example.test/i@sha256:{i:064}");
            images.pull(&image, Duration::from_secs(30), &flag).unwrap();
        }
        let held = images.held();
        assert_eq!(held.len(), MAX_HELD);
        assert!(!images.holds(&format!("sha256:{:064}", 0)));
        assert!(images.holds(&format!("sha256:{:064}", MAX_HELD)));
    }

    #[test]
    fn an_engine_that_cannot_be_pulled_is_named_until_it_can() {
        let reachable = Arc::new(AtomicBool::new(false));
        let images = Images::with_download({
            let reachable = Arc::clone(&reachable);
            move |_, _, _, _, _| {
                if reachable.load(Ordering::SeqCst) {
                    Ok(false)
                } else {
                    Err(Error::Preparation("the registry is out of reach".into()))
                }
            }
        });
        let root = tempfile::tempdir().unwrap();
        let before = images.version();
        for _ in 0..2 {
            let why = images.pull_engine(root.path(), &cancel()).unwrap_err();
            let why = why.to_string();
            assert!(why.contains(microvm::ENGINE_IMAGE), "{why}");
            assert!(why.contains("the registry is out of reach"), "{why}");
        }
        assert_eq!(images.missing(), [microvm::ENGINE_IMAGE]);
        assert_eq!(images.version(), before + 1, "said once");
        // A job that was canceled says nothing about the registry.
        images.note_missing(microvm::ENGINE_IMAGE, false);
        let canceled = Arc::new(AtomicBool::new(true));
        assert!(images.pull_engine(root.path(), &canceled).is_err());
        assert!(images.missing().is_empty());
        images.note_missing(microvm::ENGINE_IMAGE, true);
        reachable.store(true, Ordering::SeqCst);
        images.pull_engine(root.path(), &cancel()).unwrap();
        assert!(images.missing().is_empty());
    }

    #[test]
    fn the_wrapped_pull_still_refuses_an_unpinned_reference() {
        let images = Images::new(PathBuf::new());
        match images.pull(
            "example.test/image:latest",
            Duration::from_secs(1),
            &cancel(),
        ) {
            Err(Error::Preparation(ref what)) => {
                assert_eq!(what, "image is not pinned by digest")
            }
            other => panic!("unpinned reference got {other:?}"),
        }
        assert_eq!(images.in_flight(), 0);
        assert!(images.held().is_empty());
    }

    #[test]
    fn anonymous_and_tenant_pulls_refuse_unpinned_images_before_download() {
        let calls = Arc::new(AtomicUsize::new(0));
        let images = Images::with_download({
            let calls = Arc::clone(&calls);
            move |_, _, _, _, _| {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(false)
            }
        });
        let authfile = tempfile::tempdir().unwrap();
        let image = "example.test/image:latest";
        let cancel = cancel();

        for result in [
            images.pull(image, Duration::from_secs(1), &cancel),
            images.pull_for_tenant(
                image,
                [0; 16],
                [0; 32],
                authfile.path(),
                &podman::Store::Shared,
                Duration::from_secs(1),
                &cancel,
            ),
        ] {
            assert_matches!(result, Err(Error::Preparation(ref why)) if why == "image is not pinned by digest");
        }
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert_eq!(images.in_flight(), 0);
        assert!(images.held().is_empty());
    }

    fn guest(key: &str, digest: &str, bytes: u64, idle: Duration) -> GuestEntry {
        GuestEntry {
            key: key.into(),
            digest: digest.into(),
            bytes,
            used: SystemTime::now() - idle,
            in_use: false,
        }
    }

    #[test]
    fn guest_images_give_back_only_what_does_not_fit_beside_the_podman_store() {
        // Both together within the budget: nothing to give back.
        assert_eq!(guest_overage(300, 500, 1_000), 0);
        assert_eq!(guest_overage(300, 700, 1_000), 0);
        // 100 over: that much of the guest images goes.
        assert_eq!(guest_overage(300, 800, 1_000), 100);
        // Never more than all the guest images, however far over Podman is.
        assert_eq!(guest_overage(300, 5_000, 1_000), 300);
        assert_eq!(guest_overage(0, 5_000, 1_000), 0);
        assert_eq!(guest_overage(u64::MAX, u64::MAX, 1), u64::MAX - 1);
    }

    #[test]
    fn guest_reclamation_takes_the_least_recently_used_and_spares_the_recent_and_the_pulled() {
        let images = Images::new(PathBuf::new());
        let hour = Duration::from_secs(3_600);
        let guests = [
            guest("old", "sha256:old", 100, hour * 5),
            guest("older", "sha256:older", 200, hour * 9),
            guest("recent", "sha256:recent", 400, Duration::from_secs(5)),
            guest("middle", "sha256:middle", 300, hour * 2),
        ];
        assert!(images.reclaimable_guests(&guests, 0, None).is_empty());
        // Least recently used first, stopping once enough is freed.
        assert_eq!(
            images.reclaimable_guests(&guests, 250, None),
            ["older", "old"]
        );
        assert_eq!(images.reclaimable_guests(&guests, 200, None), ["older"]);
        // Asking for more than there is takes every idle one and still spares the recent one.
        assert_eq!(
            images.reclaimable_guests(&guests, u64::MAX, None),
            ["older", "old", "middle"]
        );
        // An image whose digest is being pulled right now may be about to boot.
        images.state().pulling.insert(
            PullKey::anonymous("example.test/i@sha256:older"),
            Arc::new(Pull::default()),
        );
        assert_eq!(
            images.reclaimable_guests(&guests, 200, None),
            ["old", "middle"]
        );
    }

    #[test]
    fn guest_reclamation_never_takes_an_image_a_live_attempt_holds() {
        let images = Images::new(PathBuf::new());
        let hour = Duration::from_secs(3_600);
        let busy = GuestEntry {
            in_use: true,
            ..guest("busy", "sha256:busy", 500, hour * 48)
        };
        let guests = [busy, guest("idle", "sha256:idle", 100, hour * 2)];
        // The busy image is the least recently used by far, and still not offered.
        assert_eq!(images.reclaimable_guests(&guests, u64::MAX, None), ["idle"]);
        assert!(
            images
                .reclaimable_guests(&guests[..1], u64::MAX, None)
                .is_empty()
        );
    }

    #[test]
    fn guest_reclamation_is_bounded_per_pass() {
        let hour = Duration::from_secs(3_600);
        let guests: Vec<GuestEntry> = (0..MAX_IMAGE_REMOVALS + 5)
            .map(|i| guest(&format!("k{i}"), &format!("sha256:{i}"), 1, hour * 2))
            .collect();
        let none = HashSet::new();
        let planned = plan_guest_reclaim(&guests, &none, u64::MAX, SystemTime::now());
        assert_eq!(planned.len(), MAX_IMAGE_REMOVALS);
        // A stamp from the future (a clock step) is never old enough.
        let future = GuestEntry {
            used: SystemTime::now() + hour,
            ..guest("future", "sha256:f", 9, hour)
        };
        assert!(plan_guest_reclaim(&[future], &none, u64::MAX, SystemTime::now()).is_empty());
    }
}
