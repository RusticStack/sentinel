//! What a worker keeps between jobs on a machine where other people can get root.
//!
//! Caches and Git mirrors lie sealed under the tenant's storage key, which comes with each job and is held in memory
//! only. While a tenant has a job here, what the job asks for is opened once into a directory of the tenant, where the
//! caches and mirrors work as on any other machine. When its last job ends, what changed is sealed and the directory
//! goes, with the tenant's own image store and what Podman's database still told of its containers. A sealed file that is damaged, moved or another tenant's does not open: it
//! is removed and counts as a miss.
//!
//! A worker that is killed leaves the open directory; [`recover`] removes it before any job is taken.

use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, BufReader, Read, Write},
    mem::DropGuard,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, SystemTime},
};

use sentinel_auth::storage::StorageKey;
use sentinel_core::RepoId;

use crate::{checkout::Mirrors, microvm, podman};

pub const OPEN_DIR: &str = "open";
pub const SEALED_DIR: &str = "sealed";
const INDEX: &str = "index";
const MIRRORS: &str = crate::checkout::MIRRORS_DIR;
/// A pack from this size on is sealed as a file of its own. Git never changes a pack, so it is sealed once, however
/// often the mirror around it changes.
const ASIDE: u64 = 1 << 20;
const WRITERS: usize = 4;
/// Files read and not yet written, each at most [`ASIDE`].
const QUEUED: usize = 16;
const MAX_DEPTH: usize = 64;
const MAX_PATH: usize = 4096;
const IDLE: Duration = Duration::from_secs(14 * 24 * 60 * 60);
const STALE_TMP: Duration = Duration::from_secs(60 * 60);

fn held<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|p| p.into_inner())
}

/// One job's share in its tenant's open directory. The last one to go closes it.
pub struct Place {
    vault: Arc<Vault>,
    tenant: Arc<Tenant>,
}

impl Place {
    pub fn cache_root(&self) -> PathBuf {
        self.tenant.dir.join(sentinel_cache::CACHE_DIR)
    }

    pub fn mirrors(&self) -> sentinel_git::Result<Mirrors> {
        Mirrors::open(&self.tenant.dir.join(MIRRORS))
    }

    /// Opens the entry's sealed copy, if there is one, before anybody looks for it. Returns how long that took.
    pub fn open_cache(&self, entry: &Path) -> Option<Duration> {
        self.tenant.open(entry)
    }

    pub fn open_mirror(&self, mirrors: &Mirrors, repo: &RepoId) {
        self.tenant.open(&mirrors.path(repo));
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.vault.leave(&self.tenant);
    }
}

struct Tenant {
    name: String,
    dir: PathBuf,
    sealed: PathBuf,
    keys: StorageKey,
    /// Held while one cache or mirror is sealed, so a job that comes meanwhile waits for that one and no longer.
    gate: Mutex<()>,
    units: Mutex<HashMap<PathBuf, Arc<Mutex<Unit>>>>,
}

/// One cache entry or mirror.
#[derive(Default)]
struct Unit {
    looked: bool,
    /// What the sealed copy was made from or opened to.
    sealed: Option<[u8; 32]>,
}

#[derive(Default)]
struct Tenants {
    open: HashMap<String, (Arc<Tenant>, usize)>,
    closing: usize,
}

pub struct Vault {
    root: PathBuf,
    tenants: Mutex<Tenants>,
    /// Told when the last tenant's directory is gone.
    quiet: Condvar,
    count: AtomicU64,
}

impl Vault {
    pub fn new(root: PathBuf) -> Arc<Vault> {
        Arc::new(Vault {
            root,
            tenants: Mutex::default(),
            quiet: Condvar::new(),
            count: AtomicU64::new(0),
        })
    }

    /// Takes a tenant's directory for one job.
    pub fn enter(self: &Arc<Vault>, keys: &StorageKey) -> io::Result<Arc<Place>> {
        let name = keys.name(&[b"tenant"]);
        let tenant = {
            let mut tenants = held(&self.tenants);
            if let Some((tenant, jobs)) = tenants.open.get_mut(&name) {
                *jobs += 1;
                Arc::clone(tenant)
            } else {
                let tenant = Arc::new(Tenant {
                    dir: self.root.join(OPEN_DIR).join(&name),
                    sealed: self.root.join(SEALED_DIR).join(&name),
                    keys: keys.clone(),
                    name: name.clone(),
                    gate: Mutex::default(),
                    units: Mutex::default(),
                });
                let other = |e: crate::Error| io::Error::other(e.to_string());
                crate::private_dir_all(&tenant.dir)?;
                crate::selinux::open_to_containers([tenant.dir.as_path()]).map_err(other)?;
                for dir in [sentinel_cache::CACHE_DIR, MIRRORS] {
                    crate::private_dir_all(&tenant.dir.join(dir))?;
                }
                tenants.open.insert(name, (Arc::clone(&tenant), 1));
                tenant
            }
        };
        drop(held(&tenant.gate));
        Ok(Arc::new(Place {
            vault: Arc::clone(self),
            tenant,
        }))
    }

    fn leave(&self, tenant: &Arc<Tenant>) {
        let last = |tenants: &mut Tenants| {
            tenants
                .open
                .get(&tenant.name)
                .is_none_or(|(_, jobs)| *jobs == 0)
        };
        {
            let mut tenants = held(&self.tenants);
            if let Some((_, jobs)) = tenants.open.get_mut(&tenant.name) {
                *jobs -= 1;
            }
            if !last(&mut tenants) {
                return;
            }
            tenants.closing += 1;
        }
        let _closed = DropGuard::new((), |()| {
            held(&self.tenants).closing -= 1;
            self.quiet.notify_all();
        });
        for unit in tenant.units_on_disk() {
            let _gate = held(&tenant.gate);
            if !last(&mut held(&self.tenants)) {
                return;
            }
            // What cannot be sealed is a miss for the next job.
            let _ = tenant.seal(&unit);
        }
        let gone = {
            let _gate = held(&tenant.gate);
            if !last(&mut held(&self.tenants)) {
                return;
            }
            // The next job of this tenant waits at the gate until its private images are gone, too.
            let _ = remove_private_images(&self.root, &tenant.keys);
            let mut tenants = held(&self.tenants);
            if !last(&mut tenants) {
                return;
            }
            tenants.open.remove(&tenant.name);
            let gone = self.root.join(OPEN_DIR).join(format!(
                "gone-{}",
                self.count.fetch_add(1, Ordering::Relaxed)
            ));
            // In one step with the entry above, so the next job of this tenant starts in a directory of its own.
            fs::rename(&tenant.dir, &gone).map(|()| gone)
        };
        if let Ok(gone) = gone {
            let _ = fs::remove_dir_all(gone);
        }
        // Where that fails, the end of the next job does it.
        let _ = podman::forget_removed();
    }

    /// Whether nothing is open and nothing is being closed.
    pub fn is_empty(&self) -> bool {
        let tenants = held(&self.tenants);
        tenants.open.is_empty() && tenants.closing == 0
    }

    /// Waits until nothing is open, at most `patience`.
    pub fn settle(&self, patience: Duration) -> bool {
        let tenants = held(&self.tenants);
        let (tenants, _) = self
            .quiet
            .wait_timeout_while(tenants, patience, |t| !t.open.is_empty() || t.closing > 0)
            .unwrap_or_else(|p| p.into_inner());
        tenants.open.is_empty() && tenants.closing == 0
    }

    /// Whether the disk holds what a machine in this state must not keep, or has no use for.
    pub fn unclean(&self, exposed: bool) -> bool {
        self.foreign(exposed)
            .iter()
            .any(|dir| fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_some()))
    }

    fn foreign(&self, exposed: bool) -> Vec<PathBuf> {
        let names: &[&str] = if exposed {
            &[sentinel_cache::CACHE_DIR, MIRRORS, podman::STORES_DIR]
        } else {
            &[SEALED_DIR]
        };
        names.iter().map(|name| self.root.join(name)).collect()
    }

    /// Removes it. No job may run and none may be taken meanwhile.
    pub fn wipe(&self, exposed: bool) -> crate::Result<()> {
        if exposed {
            for store in podman::Store::all(&self.root) {
                if matches!(store, podman::Store::Private { .. }) {
                    microvm::remove_images_of(&self.root, &store);
                    podman::remove_store(&store)?;
                }
            }
            let _ = podman::forget_removed();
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
                    fs::remove_dir_all(entry.path())?;
                } else {
                    fs::remove_file(entry.path())?;
                }
            }
        }
        Ok(())
    }

    /// The bytes of the sealed copies after removing those that nobody opened for two weeks and, over `budget`, those
    /// that were opened longest ago.
    pub fn sweep(&self, budget: u64) -> u64 {
        for dir in dirs_in(&self.root.join(OPEN_DIR)) {
            if dir
                .file_name()
                .is_some_and(|name| name.as_encoded_bytes().starts_with(b"gone-"))
            {
                let _ = fs::remove_dir_all(dir);
            }
        }
        let mut units = Vec::new();
        let now = SystemTime::now();
        for tenant in dirs_in(&self.root.join(SEALED_DIR)) {
            for unit in dirs_in(&tenant) {
                let mut bytes = 0;
                for file in fs::read_dir(&unit).into_iter().flatten().flatten() {
                    let Ok(meta) = file.metadata() else { continue };
                    let stale = file.path().extension().is_some_and(|e| e == "tmp")
                        && age(now, &meta) > STALE_TMP;
                    if stale {
                        let _ = fs::remove_file(file.path());
                    } else {
                        bytes += meta.len();
                    }
                }
                let used = fs::metadata(unit.join(INDEX))
                    .and_then(|m| m.modified())
                    .ok();
                units.push((used, bytes, unit));
            }
        }
        units.sort_by_key(|(used, ..)| *used);
        let mut total: u64 = units.iter().map(|(_, bytes, _)| bytes).sum();
        for (used, bytes, unit) in units {
            let idle = used.is_some_and(|at| now.duration_since(at).is_ok_and(|age| age > IDLE));
            if (idle || total > budget) && fs::remove_dir_all(&unit).is_ok() {
                total -= bytes;
            }
        }
        for tenant in dirs_in(&self.root.join(SEALED_DIR)) {
            // Only an empty one goes.
            let _ = fs::remove_dir(tenant);
        }
        total
    }

    /// Bounds what is open while its tenants keep having jobs.
    pub fn sweep_open(&self, cache_budget: u64, mirror_budget: u64) {
        let open: Vec<Arc<Tenant>> = held(&self.tenants)
            .open
            .values()
            .map(|(tenant, _)| Arc::clone(tenant))
            .collect();
        for tenant in open {
            let _ = sentinel_cache::gc::sweep(
                &tenant.dir.join(sentinel_cache::CACHE_DIR),
                cache_budget,
                sentinel_cache::gc::DEFAULT_PASS_WORK,
            );
            if let Ok(mirrors) = Mirrors::open(&tenant.dir.join(MIRRORS)) {
                let _ = mirrors.sweep(mirror_budget);
            }
        }
    }
}

fn age(now: SystemTime, meta: &fs::Metadata) -> Duration {
    meta.modified()
        .ok()
        .and_then(|at| now.duration_since(at).ok())
        .unwrap_or_default()
}

/// What a worker that was killed left open.
pub fn recover(root: &Path) -> io::Result<()> {
    match fs::remove_dir_all(root.join(OPEN_DIR)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        // Only a marked machine has one.
        Ok(()) => {
            let _ = podman::forget_removed();
            Ok(())
        }
    }
}

fn remove_private_images(root: &Path, keys: &StorageKey) -> crate::Result<()> {
    let store = podman::Store::private_path(root, keys);
    if !store.exists() {
        return Ok(());
    }
    let store = podman::Store::private(root, keys)?;
    microvm::remove_images_of(root, &store);
    podman::remove_store(&store)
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

impl Tenant {
    fn unit(&self, dir: &Path) -> Arc<Mutex<Unit>> {
        Arc::clone(held(&self.units).entry(dir.to_owned()).or_default())
    }

    /// The name of the unit's sealed directory, and its part in the names that its files are sealed under.
    fn sealed_name(&self, dir: &Path) -> String {
        let rel = dir.strip_prefix(&self.dir).unwrap_or(dir);
        self.keys
            .name(&[b"sealed", rel.as_os_str().as_encoded_bytes()])
    }

    fn open(&self, dir: &Path) -> Option<Duration> {
        let unit = self.unit(dir);
        let mut unit = held(&unit);
        if std::mem::replace(&mut unit.looked, true) {
            return None;
        }
        let name = self.sealed_name(dir);
        let sealed = self.sealed.join(&name);
        let index = File::open(sealed.join(INDEX)).ok()?;
        let started = std::time::Instant::now();
        let _ = index.set_modified(SystemTime::now());
        let staged = self.dir.join(format!("{name}.tmp"));
        let _ = fs::remove_dir_all(&staged);
        let opened = unpack(&self.keys, &name, &sealed, index, &staged).and_then(|()| {
            // Every byte was checked as it was opened.
            if let Ok(current) = current_of(&staged) {
                sentinel_cache::mark_verified(&current);
            }
            install(&staged, dir)?;
            stamp(dir)
        });
        let _ = fs::remove_dir_all(&staged);
        match opened {
            Ok(stamp) => unit.sealed = Some(stamp),
            // Out of space or descriptors says nothing about the copy.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::InvalidData
                        | io::ErrorKind::NotFound
                        | io::ErrorKind::UnexpectedEof
                ) =>
            {
                let _ = fs::remove_dir_all(&sealed);
            }
            Err(_) => {}
        }
        Some(started.elapsed())
    }

    fn units_on_disk(&self) -> Vec<PathBuf> {
        let caches = dirs_in(&self.dir.join(sentinel_cache::CACHE_DIR));
        let entries = caches.iter().flat_map(|scope| dirs_in(scope));
        let mirrors = dirs_in(&self.dir.join(MIRRORS));
        entries
            .chain(mirrors.into_iter().filter(|dir| dir.extension().is_none()))
            .collect()
    }

    fn seal(&self, dir: &Path) -> io::Result<()> {
        let unit = self.unit(dir);
        let mut unit = held(&unit);
        let now = stamp(dir)?;
        if unit.sealed == Some(now) {
            return Ok(());
        }
        let name = self.sealed_name(dir);
        let sealed = self.sealed.join(&name);
        crate::private_dir_all(&sealed).map_err(|e| io::Error::other(e.to_string()))?;
        pack(&self.keys, &name, dir, &sealed)?;
        unit.sealed = Some(now);
        Ok(())
    }
}

/// The generation a cache entry serves.
fn current_of(entry: &Path) -> io::Result<PathBuf> {
    let name = fs::read_to_string(entry.join(sentinel_cache::scope::CURRENT_NAME))?;
    let name = name.trim_end();
    if name.is_empty() || name.contains('/') || name.starts_with('.') {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(entry.join(name))
}

/// What of a unit is sealed: of a cache entry the generation it serves and the file that names it, of a mirror all.
fn parts(dir: &Path) -> io::Result<Vec<String>> {
    if let Ok(current) = current_of(dir) {
        let name = current.file_name().unwrap_or_default().to_string_lossy();
        // The file that names the generation comes last here and in [`install`].
        return Ok(vec![
            name.into_owned(),
            sentinel_cache::scope::CURRENT_NAME.to_owned(),
        ]);
    }
    if !dir.join("HEAD").is_file() {
        return Err(io::ErrorKind::NotFound.into());
    }
    let mut parts = Vec::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        parts.push(name.into_string().map_err(|_| io::ErrorKind::InvalidData)?);
    }
    Ok(parts)
}

/// Says whether a unit changed: a cache entry when it serves another generation, a mirror when any file did.
fn stamp(dir: &Path) -> io::Result<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    if let Ok(current) = current_of(dir) {
        hasher.update(current.as_os_str().as_encoded_bytes());
        return Ok(*hasher.finalize().as_bytes());
    }
    let mut lines = Vec::new();
    for part in parts(dir)? {
        walk(dir, &part, 0, &mut |rel, meta| {
            if meta.is_file() {
                lines.push(format!(
                    "{rel}\0{}\0{}\0{}",
                    meta.len(),
                    meta.mtime(),
                    meta.mtime_nsec()
                ));
            }
            Ok(())
        })?;
    }
    lines.sort_unstable();
    for line in lines {
        hasher.update(line.as_bytes()).update(b"\n");
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Every directory before what is in it.
fn walk(
    base: &Path,
    rel: &str,
    depth: usize,
    each: &mut dyn FnMut(&str, &fs::Metadata) -> io::Result<()>,
) -> io::Result<()> {
    let path = base.join(rel);
    let meta = fs::symlink_metadata(&path)?;
    if depth > MAX_DEPTH || rel.len() > MAX_PATH || !(meta.is_dir() || meta.is_file()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    each(rel, &meta)?;
    if meta.is_dir() {
        for entry in fs::read_dir(&path)? {
            let name = entry?.file_name();
            let name = name.to_str().ok_or(io::ErrorKind::InvalidData)?;
            walk(base, &format!("{rel}/{name}"), depth + 1, each)?;
        }
    }
    Ok(())
}

const END: u8 = 0;
const DIR: u8 = 1;
const FILE: u8 = 2;
const PACK: u8 = 3;

/// Before every file and directory: kind, length of the path, mode, time, size; the path follows.
const HEAD: usize = 1 + 2 + 4 + 8 + 4 + 8;

struct Entry {
    kind: u8,
    path: String,
    mode: u32,
    at: SystemTime,
    size: u64,
}

impl Entry {
    fn write(&self, meta: &fs::Metadata, out: &mut impl Write) -> io::Result<()> {
        let mut head = [0; HEAD];
        head[0] = self.kind;
        head[1..3].copy_from_slice(&(self.path.len() as u16).to_le_bytes());
        head[3..7].copy_from_slice(&self.mode.to_le_bytes());
        head[7..15].copy_from_slice(&meta.mtime().to_le_bytes());
        head[15..19].copy_from_slice(&(meta.mtime_nsec() as u32).to_le_bytes());
        head[19..27].copy_from_slice(&self.size.to_le_bytes());
        out.write_all(&head)?;
        out.write_all(self.path.as_bytes())
    }

    fn read(from: &mut impl Read) -> io::Result<Option<Entry>> {
        let mut head = [0; HEAD];
        from.read_exact(&mut head[..1])?;
        if head[0] == END {
            return Ok(None);
        }
        from.read_exact(&mut head[1..])?;
        let (_, rest) = head.split_first_chunk::<1>().expect("longer");
        let (len, rest) = rest.split_first_chunk::<2>().expect("longer");
        let (mode, rest) = rest.split_first_chunk::<4>().expect("longer");
        let (secs, rest) = rest.split_first_chunk::<8>().expect("longer");
        let (nanos, rest) = rest.split_first_chunk::<4>().expect("longer");
        let size = rest.first_chunk::<8>().expect("the last field");
        let mut path = vec![0; usize::from(u16::from_le_bytes(*len))];
        from.read_exact(&mut path)?;
        let path = String::from_utf8(path).map_err(|_| io::ErrorKind::InvalidData)?;
        if !Path::new(&path)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let secs = i64::from_le_bytes(*secs);
        let nanos = Duration::from_nanos(u64::from(u32::from_le_bytes(*nanos)));
        let whole = Duration::from_secs(secs.unsigned_abs());
        let at = if secs < 0 {
            SystemTime::UNIX_EPOCH - whole + nanos
        } else {
            SystemTime::UNIX_EPOCH + whole + nanos
        };
        Ok(Some(Entry {
            kind: head[0],
            path,
            mode: u32::from_le_bytes(*mode),
            at,
            size: u64::from_le_bytes(*size),
        }))
    }
}

/// Seals into `<name>.tmp` and moves it into place. Never synced: what a power loss damages does not open.
fn seal_file(
    keys: &StorageKey,
    unit: &str,
    dir: &Path,
    name: &str,
    fill: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> io::Result<()> {
    let staged = dir.join(format!("{name}.tmp"));
    let staged = DropGuard::new(staged, |path| {
        let _ = fs::remove_file(path);
    });
    let file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&*staged)?;
    let mut sealer = keys.seal(&format!("{unit}/{name}"), file)?;
    fill(&mut sealer)?;
    sealer.finish()?;
    fs::rename(&*staged, dir.join(name))?;
    DropGuard::dismiss(staged);
    Ok(())
}

fn copy_exactly(from: &Path, size: u64, out: &mut (impl Write + ?Sized)) -> io::Result<()> {
    let mut file = File::open(from)?.take(size);
    if io::copy(&mut file, out)? != size {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

fn pack(keys: &StorageKey, unit: &str, dir: &Path, sealed: &Path) -> io::Result<()> {
    let mut kept = vec![INDEX.to_owned()];
    seal_file(keys, unit, sealed, INDEX, |out| {
        for part in parts(dir)? {
            walk(dir, &part, 0, &mut |rel, meta| {
                let mut entry = Entry {
                    kind: if meta.is_dir() { DIR } else { FILE },
                    path: rel.to_owned(),
                    mode: meta.permissions().mode() & 0o777,
                    at: SystemTime::UNIX_EPOCH,
                    size: if meta.is_dir() { 0 } else { meta.len() },
                };
                if meta.is_file()
                    && meta.len() >= ASIDE
                    && rel.starts_with("objects/pack/pack-")
                    && rel.ends_with(".pack")
                {
                    entry.kind = PACK;
                    let name = pack_name(keys, &entry);
                    if !sealed.join(&name).exists() {
                        seal_file(keys, unit, sealed, &name, |out| {
                            copy_exactly(&dir.join(rel), entry.size, out)
                        })?;
                    }
                    kept.push(name);
                    return entry.write(meta, &mut &mut *out);
                }
                entry.write(meta, &mut &mut *out)?;
                if meta.is_file() {
                    copy_exactly(&dir.join(rel), entry.size, &mut *out)?;
                }
                Ok(())
            })?;
        }
        out.write_all(&[END])
    })?;
    for file in fs::read_dir(sealed)?.flatten() {
        if !kept.iter().any(|name| file.file_name() == name.as_str()) {
            let _ = fs::remove_file(file.path());
        }
    }
    Ok(())
}

/// Git names a pack by its content.
fn pack_name(keys: &StorageKey, entry: &Entry) -> String {
    keys.name(&[b"pack", entry.path.as_bytes(), &entry.size.to_le_bytes()])
}

fn write_file(path: &Path, entry: &Entry, from: &mut dyn Read) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    if io::copy(&mut from.take(entry.size), &mut file)? != entry.size {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    file.set_permissions(fs::Permissions::from_mode(entry.mode & 0o777))?;
    file.set_modified(entry.at)
}

fn open_pack(
    keys: &StorageKey,
    unit: &str,
    sealed: &Path,
    entry: &Entry,
    into: &Path,
) -> io::Result<()> {
    let name = pack_name(keys, entry);
    let mut pack = keys.open(&format!("{unit}/{name}"), File::open(sealed.join(&name))?)?;
    write_file(&into.join(&entry.path), entry, &mut pack)?;
    // The end of the sealed file is part of what was sealed.
    if pack.read(&mut [0])? != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn unpack(
    keys: &StorageKey,
    unit: &str,
    sealed: &Path,
    index: File,
    into: &Path,
) -> io::Result<()> {
    crate::private_dir_all(into).map_err(|e| io::Error::other(e.to_string()))?;
    let mut from =
        BufReader::with_capacity(64 << 10, keys.open(&format!("{unit}/{INDEX}"), index)?);
    let mut dirs = Vec::new();
    let (send, work) = mpsc::sync_channel::<(Entry, Vec<u8>)>(QUEUED);
    let work = Mutex::new(work);
    thread::scope(|scope| {
        let mut writers = Vec::new();
        for _ in 0..WRITERS {
            writers.push(
                thread::Builder::new()
                    .name("sentinel-unseal".into())
                    .spawn_scoped(scope, || {
                        let mut done = Ok(());
                        loop {
                            // Its own statement: the lock goes before the file is written.
                            let next = held(&work).recv();
                            let Ok((entry, bytes)) = next else {
                                return done;
                            };
                            // After a failure it goes on taking: the reader would wait for room otherwise.
                            if done.is_ok() {
                                done = if entry.kind == PACK {
                                    open_pack(keys, unit, sealed, &entry, into)
                                } else {
                                    write_file(
                                        &into.join(&entry.path),
                                        &entry,
                                        &mut bytes.as_slice(),
                                    )
                                };
                            }
                        }
                    })?,
            );
        }
        let read = (|| -> io::Result<()> {
            while let Some(entry) = Entry::read(&mut from)? {
                match entry.kind {
                    DIR => {
                        fs::create_dir(into.join(&entry.path))?;
                        dirs.push(entry);
                    }
                    FILE if entry.size > ASIDE => {
                        write_file(&into.join(&entry.path), &entry, &mut from)?;
                    }
                    FILE => {
                        let mut bytes = vec![0; entry.size as usize];
                        from.read_exact(&mut bytes)?;
                        send.send((entry, bytes)).map_err(io::Error::other)?;
                    }
                    PACK => {
                        send.send((entry, Vec::new())).map_err(io::Error::other)?;
                    }
                    _ => return Err(io::ErrorKind::InvalidData.into()),
                }
            }
            Ok(())
        })();
        drop(send);
        for writer in writers {
            writer
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("a writer panicked")))?;
        }
        read
    })?;
    // A new entry renews its directory, so the times come last, the innermost first.
    for dir in dirs.iter().rev() {
        let path = into.join(&dir.path);
        fs::set_permissions(&path, fs::Permissions::from_mode(dir.mode & 0o777))?;
        File::open(&path)?.set_modified(dir.at)?;
    }
    Ok(())
}

/// Moves what was opened to where jobs look for it, the file that makes it count last.
fn install(staged: &Path, dir: &Path) -> io::Result<()> {
    crate::private_dir_all(dir).map_err(|e| io::Error::other(e.to_string()))?;
    for part in parts(staged)? {
        fs::rename(staged.join(&part), dir.join(&part))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(tenant: u8) -> StorageKey {
        StorageKey::from_bytes([tenant; 32])
    }

    const ENTRY: &str = "scope/entry";

    fn publish(place: &Place, entry: &str, generation: &str, body: &[u8]) -> PathBuf {
        let entry = place.cache_root().join(entry);
        let payload = entry.join(generation).join("payload/0/deep");
        fs::create_dir_all(&payload).unwrap();
        fs::write(payload.join("small"), body).unwrap();
        fs::write(payload.join("large"), body.repeat(3 << 20)).unwrap();
        fs::write(payload.join("empty"), b"").unwrap();
        for (path, secs) in [("small", 5), ("", 7)] {
            let at = SystemTime::UNIX_EPOCH + Duration::new(secs, 123_456_789);
            File::open(payload.join(path))
                .unwrap()
                .set_modified(at)
                .unwrap();
        }
        fs::write(entry.join("current"), format!("{generation}\n")).unwrap();
        entry
    }

    fn body(place: &Place, entry: &str, generation: &str) -> Option<Vec<u8>> {
        let entry = place.cache_root().join(entry);
        place.open_cache(&entry);
        fs::read(entry.join(generation).join("payload/0/deep/small")).ok()
    }

    fn sealed_units(root: &Path) -> Vec<PathBuf> {
        let mut units: Vec<PathBuf> = dirs_in(&root.join(SEALED_DIR))
            .iter()
            .flat_map(|tenant| dirs_in(tenant))
            .collect();
        units.sort();
        units
    }

    fn holds(root: &Path, needle: &[u8]) -> bool {
        let mut found = false;
        walk(root, ".", 0, &mut |rel, meta| {
            found |= rel.as_bytes().windows(needle.len()).any(|w| w == needle);
            if meta.is_file() {
                let bytes = fs::read(root.join(rel))?;
                found |= bytes.windows(needle.len()).any(|w| w == needle);
            }
            Ok(())
        })
        .unwrap();
        found
    }

    #[test]
    fn nothing_readable_stays_after_the_last_job_and_the_next_one_finds_all_of_it() {
        let temp = tempfile::tempdir().unwrap();
        let vault = Vault::new(temp.path().to_owned());
        let first = vault.enter(&keys(1)).unwrap();
        let second = vault.enter(&keys(1)).unwrap();
        publish(&first, ENTRY, "gen-1-0000000a", b"whose secret source");
        drop(first);
        assert!(!vault.is_empty(), "a job of the tenant still runs");
        assert!(holds(temp.path(), b"whose secret source"));
        drop(second);
        assert!(vault.is_empty());
        assert!(!holds(temp.path(), b"whose"));
        assert!(!holds(temp.path(), b"gen-1"), "not even its layout");
        assert_eq!(dirs_in(&temp.path().join(OPEN_DIR)), Vec::<PathBuf>::new());

        let next = vault.enter(&keys(1)).unwrap();
        let entry = next.cache_root().join(ENTRY);
        assert!(!entry.exists(), "opened only when a job asks for it");
        assert_eq!(
            body(&next, ENTRY, "gen-1-0000000a").unwrap(),
            b"whose secret source"
        );
        let deep = entry.join("gen-1-0000000a/payload/0/deep");
        assert_eq!(
            fs::read(deep.join("large")).unwrap(),
            b"whose secret source".repeat(3 << 20)
        );
        assert_eq!(fs::read(deep.join("empty")).unwrap(), b"");
        let at = |path: &Path| fs::metadata(path).unwrap().modified().unwrap();
        let expected = |secs| SystemTime::UNIX_EPOCH + Duration::new(secs, 123_456_789);
        assert_eq!(at(&deep.join("small")), expected(5));
        assert_eq!(
            at(&deep),
            expected(7),
            "what a job is shown keeps its times"
        );

        // Unchanged, so it is not sealed again; another generation is.
        let index = sealed_units(temp.path())[0].join(INDEX);
        let inode = fs::metadata(&index).unwrap().ino();
        drop(next);
        assert_eq!(fs::metadata(&index).unwrap().ino(), inode);
        let next = vault.enter(&keys(1)).unwrap();
        body(&next, ENTRY, "gen-1-0000000a");
        publish(&next, ENTRY, "gen-2-0000000b", b"newer");
        drop(next);
        let next = vault.enter(&keys(1)).unwrap();
        assert_eq!(body(&next, ENTRY, "gen-2-0000000b").unwrap(), b"newer");
    }

    #[test]
    fn a_copy_that_was_moved_swapped_cut_or_changed_is_a_miss_and_goes() {
        let temp = tempfile::tempdir().unwrap();
        let vault = Vault::new(temp.path().to_owned());
        const OTHER: &str = "scope/other";
        let fill = || {
            let _ = fs::remove_dir_all(temp.path().join(SEALED_DIR));
            for tenant in [1, 2] {
                let place = vault.enter(&keys(tenant)).unwrap();
                publish(&place, ENTRY, "gen-1-0000000a", &[tenant; 9]);
                publish(&place, OTHER, "gen-1-0000000a", &[tenant + 10; 9]);
            }
            sealed_units(temp.path())
        };
        let read = |tenant, entry: &str| {
            let place = vault.enter(&keys(tenant)).unwrap();
            body(&place, entry, "gen-1-0000000a")
        };
        let answers = || {
            [(1, ENTRY, 1), (1, OTHER, 11), (2, ENTRY, 2), (2, OTHER, 12)]
                .map(|(tenant, entry, right)| {
                    let read = read(tenant, entry);
                    // Whatever was done to the disk, the answer is right or there is none.
                    assert!(read.as_ref().is_none_or(|r| *r == [right; 9]), "{read:?}");
                    read.is_some()
                })
                .into_iter()
                .filter(|hit| *hit)
                .count()
        };
        assert_eq!(fill().len(), 4);
        assert_eq!(answers(), 4);
        // Every pair of copies, within one tenant and between two.
        for a in 0..4 {
            for b in a + 1..4 {
                let units = fill();
                let (a, b) = (units[a].join(INDEX), units[b].join(INDEX));
                let aside = temp.path().join("aside");
                fs::rename(&a, &aside).unwrap();
                fs::rename(&b, &a).unwrap();
                fs::rename(&aside, &b).unwrap();
                assert_eq!(answers(), 2);
                assert_eq!(sealed_units(temp.path()).len(), 2, "the refused ones go");
            }
        }
        let units = fill();
        for (unit, len) in units.iter().zip([0, 40, 1 << 20, u64::MAX]) {
            let file = File::options().write(true).open(unit.join(INDEX)).unwrap();
            let whole = file.metadata().unwrap().len();
            file.set_len(len.min(whole - 1)).unwrap();
        }
        assert_eq!(answers(), 0);
        let units = fill();
        for (unit, at) in units.iter().zip([3usize, 45, 300_000, 2_000_000]) {
            let mut bytes = fs::read(unit.join(INDEX)).unwrap();
            bytes[at] ^= 0x20;
            fs::write(unit.join(INDEX), bytes).unwrap();
        }
        assert_eq!(answers(), 0);
    }

    #[test]
    fn a_mirror_comes_back_and_its_packs_are_sealed_once() {
        let temp = tempfile::tempdir().unwrap();
        let vault = Vault::new(temp.path().to_owned());
        let repo = RepoId::new();
        let mirror = |place: &Place| place.mirrors().unwrap().named_by(&keys(1)).path(&repo);
        const PACK_FILE: &str = "objects/pack/pack-aa.pack";
        let place = vault.enter(&keys(1)).unwrap();
        let dir = mirror(&place);
        fs::create_dir_all(dir.join("objects/pack")).unwrap();
        fs::create_dir_all(dir.join("refs/heads")).unwrap();
        fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(dir.join("refs/heads/main"), "one").unwrap();
        fs::write(dir.join(PACK_FILE), vec![7; 2 << 20]).unwrap();
        drop(place);
        let unit = &sealed_units(temp.path())[0];
        let pack = || {
            fs::read_dir(unit)
                .unwrap()
                .flatten()
                .find(|file| file.file_name() != INDEX)
                .map(|file| (file.path(), file.metadata().unwrap().ino()))
        };
        let before = pack().expect("a file of its own");

        let place = vault.enter(&keys(1)).unwrap();
        place.open_mirror(&place.mirrors().unwrap().named_by(&keys(1)), &repo);
        assert_eq!(fs::read(dir.join(PACK_FILE)).unwrap(), vec![7; 2 << 20]);
        assert!(dir.join("refs/heads").is_dir());
        fs::write(dir.join("refs/heads/main"), "two").unwrap();
        drop(place);
        assert_eq!(pack(), Some(before.clone()));

        let place = vault.enter(&keys(1)).unwrap();
        place.open_mirror(&place.mirrors().unwrap().named_by(&keys(1)), &repo);
        assert_eq!(fs::read(dir.join("refs/heads/main")).unwrap(), b"two");
        drop(place);
        let whole = fs::metadata(&before.0).unwrap().len();
        File::options()
            .write(true)
            .open(&before.0)
            .unwrap()
            .set_len(whole / 2)
            .unwrap();
        let place = vault.enter(&keys(1)).unwrap();
        place.open_mirror(&place.mirrors().unwrap().named_by(&keys(1)), &repo);
        assert!(!dir.exists(), "half a mirror is none");
    }

    #[test]
    fn a_wipe_removes_what_the_other_state_kept_and_a_restart_what_was_open() {
        let temp = tempfile::tempdir().unwrap();
        let vault = Vault::new(temp.path().to_owned());
        assert!(!vault.unclean(true) && !vault.unclean(false));
        for dir in ["cache/scope/entry", "mirrors/one"] {
            fs::create_dir_all(temp.path().join(dir)).unwrap();
        }
        assert!(vault.unclean(true));
        vault.wipe(true).unwrap();
        assert!(!vault.unclean(true));
        assert!(temp.path().join("cache").is_dir());

        publish(
            &vault.enter(&keys(1)).unwrap(),
            ENTRY,
            "gen-1-0000000a",
            b"x",
        );
        assert!(!vault.unclean(true) && vault.unclean(false));
        assert!(vault.sweep(u64::MAX) > 0);
        assert_eq!(vault.sweep(0), 0);
        assert!(!vault.unclean(false));

        std::mem::forget(vault.enter(&keys(1)).unwrap());
        recover(temp.path()).unwrap();
        assert!(!temp.path().join(OPEN_DIR).exists());
    }
}
