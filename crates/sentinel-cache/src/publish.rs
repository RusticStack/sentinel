//! Job views are reopened beneath the workspace anchor with `O_NOFOLLOW`, so a job cannot redirect publication at host files.

use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    fs,
    io::{ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use sentinel_core::UnixMillis;
use sentinel_protocol::cache::{Class, Trust};

use crate::{
    attach::{Attached, Target, entry_key},
    clone,
    confined::{Base, Kind, Meta, Node, take},
    lease::{self, Lease, LeaseError, WriteLock, rand_u32},
    manifest::{
        Basis, DirEntry, FileEntry, FilesBlob, LinkEntry, MAX_FILE_ENTRIES, MAX_FILES_BLOB_BYTES,
        Manifest, linkable, listable, read_files,
    },
    scope, settled, times,
};

/// What storing any cache may take, whatever its size.
pub const CACHE_PUBLISH_TIMEOUT: Duration = Duration::from_secs(3 * 60);
/// What putting away everything one job left may take.
pub const PUT_AWAY_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// A disk that is slower than this while it serves other jobs loses a large cache.
const SLOWEST_BYTES_PER_SEC: u64 = 20_000_000;
/// How long a cache that took too long is not tried again. Bringing and storing it would cost the same each time.
const TOO_SLOW_PAUSE: Duration = Duration::from_secs(6 * 60 * 60);
const TOO_SLOW_NAME: &str = "too-slow";

/// When storing a cache has to be over: later for a large one, and never after `latest`.
#[derive(Clone, Copy, Debug)]
pub struct Deadline {
    empty: Instant,
    latest: Instant,
}

impl Deadline {
    /// For a cache that is stored from now on.
    pub fn by_size(latest: Instant) -> Deadline {
        Deadline {
            empty: Instant::now() + CACHE_PUBLISH_TIMEOUT,
            latest,
        }
    }

    fn passed(self, bytes: u64) -> bool {
        let sized = self.empty + Duration::from_secs(bytes / SLOWEST_BYTES_PER_SEC);
        Instant::now() >= sized.min(self.latest)
    }
}

impl From<Instant> for Deadline {
    fn from(at: Instant) -> Deadline {
        Deadline {
            empty: at,
            latest: at,
        }
    }
}

/// Whether the cache of this entry took too long to store not long ago.
pub fn too_slow(entry: &Path) -> bool {
    fs::symlink_metadata(entry.join(TOO_SLOW_NAME))
        .and_then(|meta| meta.modified())
        .is_ok_and(|at| at.elapsed().is_ok_and(|age| age < TOO_SLOW_PAUSE))
}

/// Has [`too_slow`] say so for a while.
pub fn note_too_slow(entry: &Path) {
    let _ = fs::create_dir_all(entry).and_then(|()| fs::write(entry.join(TOO_SLOW_NAME), b""));
}
pub const MAX_GENERATION_BYTES: u64 = max_generation_bytes(crate::gc::DEFAULT_BUDGET_BYTES);
pub const FREE_SPACE_RESERVE: u64 = 1 << 30;
const CHECK_EVERY: u32 = 256;
pub(crate) const MAX_WALK_DEPTH: usize = 64;
pub(crate) const COPY_BYTES: usize = 1 << 20;
pub(crate) const CURRENT_TMP: &str = "current.tmp";

pub(crate) const fn max_generation_bytes(budget_bytes: u64) -> u64 {
    budget_bytes / 4
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Published {
    Sealed {
        generation: String,
        files: u32,
        bytes: u64,
        reused_bytes: u64,
        skipped: u64,
        /// The manifest's `files_digest`.
        listing: [u8; 32],
    },
    Skipped(SkipReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    Busy,
    Canceled,
    Empty,
    Unchanged,
    Refused,
    /// The disk was too slow for a cache of this size, now or not long ago.
    TooSlow,
    /// A task result with an entry the store cannot hold: serving it would restore less than the run produced.
    Incomplete,
}

impl SkipReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::Canceled => "canceled",
            Self::Empty => "empty",
            Self::Unchanged => "unchanged",
            Self::Refused => "refused",
            Self::Incomplete => "incomplete",
            Self::TooSlow => "too_slow",
        }
    }
}

#[derive(Debug)]
pub enum PublishError {
    TrustMismatch,
    TimedOut,
    /// Logical payload over the byte cap, one quarter of the cache budget.
    TooLarge,
    /// More file entries than `MAX_FILE_ENTRIES`.
    TooManyFiles,
    /// The encoded listing is over `MAX_FILES_BLOB_BYTES`.
    FileListTooLarge,
    NoSpace,
    Lock(LeaseError),
    Io(std::io::Error),
}

impl PublishError {
    /// For the job's record.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::TimedOut => "too_slow",
            Self::TooLarge => "too_large",
            Self::TooManyFiles | Self::FileListTooLarge => "too_many_files",
            Self::NoSpace => "no_space",
            Self::TrustMismatch | Self::Lock(_) | Self::Io(_) => "failed",
        }
    }
}

impl std::fmt::Display for PublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TrustMismatch => f.write_str("scope trust is not the job's"),
            Self::TimedOut => f.write_str("publish exceeded its deadline"),
            Self::TooLarge => {
                f.write_str("generation exceeds the byte cap (one quarter of the cache budget)")
            }
            Self::TooManyFiles => f.write_str("generation exceeds the file entry cap"),
            Self::FileListTooLarge => f.write_str("generation file listing exceeds its size cap"),
            Self::NoSpace => f.write_str("not enough free space for the generation"),
            Self::Lock(e) => write!(f, "write lock: {e}"),
            Self::Io(e) => write!(f, "io: {e}"),
        }
    }
}
impl std::error::Error for PublishError {}
impl From<std::io::Error> for PublishError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<LeaseError> for PublishError {
    fn from(e: LeaseError) -> Self {
        Self::Lock(e)
    }
}

enum Stop {
    Canceled,
    Failed(PublishError),
}
impl From<std::io::Error> for Stop {
    fn from(e: std::io::Error) -> Self {
        Self::Failed(e.into())
    }
}
impl From<PublishError> for Stop {
    fn from(e: PublishError) -> Self {
        Self::Failed(e)
    }
}

/// Where a commit spent its time; a phase that never ran stays zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Phases {
    pub lock_ns: u64,
    pub plan_ns: u64,
    pub materialize_ns: u64,
    pub seal_ns: u64,
}

fn ns_since(started: Instant) -> u64 {
    started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64
}

pub fn commit(
    cache_root: &Path,
    attached: &Attached,
    trust: Trust,
    now: UnixMillis,
    deadline: impl Into<Deadline>,
    cancel: &dyn Fn() -> bool,
) -> Result<Published, PublishError> {
    commit_with_budget(
        cache_root,
        crate::gc::DEFAULT_BUDGET_BYTES,
        attached,
        trust,
        now,
        deadline,
        cancel,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn commit_with_budget(
    cache_root: &Path,
    budget_bytes: u64,
    attached: &Attached,
    trust: Trust,
    now: UnixMillis,
    deadline: impl Into<Deadline>,
    cancel: &dyn Fn() -> bool,
) -> Result<Published, PublishError> {
    commit_profiled_with_budget(
        cache_root,
        budget_bytes,
        attached,
        trust,
        now,
        deadline,
        cancel,
        &mut Phases::default(),
    )
}

pub fn commit_profiled(
    cache_root: &Path,
    attached: &Attached,
    trust: Trust,
    now: UnixMillis,
    deadline: impl Into<Deadline>,
    cancel: &dyn Fn() -> bool,
    phases: &mut Phases,
) -> Result<Published, PublishError> {
    commit_profiled_with_budget(
        cache_root,
        crate::gc::DEFAULT_BUDGET_BYTES,
        attached,
        trust,
        now,
        deadline,
        cancel,
        phases,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn commit_profiled_with_budget(
    cache_root: &Path,
    budget_bytes: u64,
    attached: &Attached,
    trust: Trust,
    now: UnixMillis,
    deadline: impl Into<Deadline>,
    cancel: &dyn Fn() -> bool,
    phases: &mut Phases,
) -> Result<Published, PublishError> {
    let deadline = deadline.into();
    if attached.scope.trust != trust {
        return Err(PublishError::TrustMismatch);
    }
    if attached.key.is_empty() || attached.refused {
        return Ok(Published::Skipped(SkipReason::Refused));
    }
    if cancel() || deadline.passed(0) {
        return Ok(Published::Skipped(SkipReason::Canceled));
    }
    let entry = attached
        .scope
        .entry_dir(cache_root, entry_key(attached.scope.class, &attached.key));
    // What is stored now is in use before the next job's output says so.
    if let Some(lease) = &attached.lease {
        lease.hold_only(None);
    }
    // Collection can move an entry aside while a pin is being taken, so the pin is re-checked under the lock.
    // A pin that went with the old directory is retaken, otherwise it guards nothing.
    let locking = Instant::now();
    let mut turns = 3;
    let (_pin, _lock) = loop {
        let pin = Lease::acquire(&entry, "publish", crate::lease::DEFAULT_TTL)?;
        let Some(lock) = WriteLock::acquire(&entry)? else {
            // Compiler output names what it was built beside, and without that the next job builds all of it again. So
            // whether the job left this cache as it was is found out also while another job writes to it.
            let looked = stage(
                &entry,
                None,
                attached,
                "",
                now,
                deadline,
                cancel,
                phases,
                budget_bytes,
            );
            return Ok(Published::Skipped(match looked {
                Ok(Published::Skipped(SkipReason::Unchanged)) => SkipReason::Unchanged,
                Err(Stop::Canceled) => SkipReason::Canceled,
                _ => SkipReason::Busy,
            }));
        };
        if pin.path().is_file() {
            break (pin, lock);
        }
        turns -= 1;
        if turns == 0 {
            return Err(PublishError::Lock(crate::lease::LeaseError::Io(
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "the entry kept moving under the pin",
                ),
            )));
        }
    };
    phases.lock_ns = ns_since(locking);
    let generation = scope::gen_name(now.0, rand_u32());
    let writing = entry.join(scope::WRITING_NAME);
    // Under the lock, a generation in here is one whose writer died. A partial transfer beside it can still go on.
    for left in fs::read_dir(&writing)?.flatten() {
        if left.file_name().to_string_lossy().starts_with("gen-") {
            let _ = fs::remove_dir_all(left.path());
        }
    }
    let staging = writing.join(&generation);
    let out = match stage(
        &entry,
        Some(&staging),
        attached,
        &generation,
        now,
        deadline,
        cancel,
        phases,
        budget_bytes,
    ) {
        Ok(done) => Ok(done),
        Err(Stop::Canceled) => Ok(Published::Skipped(SkipReason::Canceled)),
        Err(Stop::Failed(e)) => Err(e),
    };
    if !matches!(out, Ok(Published::Sealed { .. })) {
        let _ = fs::remove_dir_all(&staging);
    }
    match out {
        Err(PublishError::TimedOut) => note_too_slow(&entry),
        Ok(Published::Sealed { .. }) => {
            let _ = fs::remove_file(entry.join(TOO_SLOW_NAME));
        }
        _ => {}
    }
    out
}

/// Where the content of a planned file is.
enum Content {
    /// In the job's tree, below `bases[base]`.
    Job { base: usize, rel: String },
    /// In the restored generation, which showed it to the job through an overlay and still holds it as listed.
    Sealed,
}

struct Planned {
    content: Content,
    entry: String,
    size: u64,
    mode: u32,
    mtime: i64,
    shared: Option<(u64, u64)>,
    sparse: bool,
    digest: Option<[u8; 32]>,
}

struct Plan<'a> {
    listed: HashMap<&'a str, &'a FileEntry>,
    planned: Vec<Planned>,
    dirs: Vec<DirEntry>,
    links: Vec<LinkEntry>,
    /// What the links of the restored generation say.
    listed_links: HashMap<&'a str, &'a LinkEntry>,
    bases: Vec<Base>,
    bytes: u64,
    max_bytes: u64,
    /// Sockets, pipes and devices, which hold nothing a cache could bring back.
    skipped: u64,
    /// Whether something else of the tree was left out.
    lost: bool,
    since_check: u32,
    /// Whether a new time alone makes a file a change. It does for compiler output: the tool looked at the file
    /// again, and the next job is spared the same work only if the new time is what it restores.
    timed: bool,
    unchanged: bool,
    /// While an upper layer is walked: the paths below which it shows nothing of the layer under it.
    hidden: Option<HashSet<String>>,
    buf: Vec<u8>,
}

/// Whether the restored generation's own file can stand for this one: its inode carries the mode and the time too.
fn reusable(planned: &Planned, listed: &FileEntry) -> bool {
    planned.digest == Some(listed.digest)
        && planned.mode == listed.mode
        && planned.mtime == listed.mtime
}

impl Plan<'_> {
    fn check(&self, deadline: Deadline, cancel: &dyn Fn() -> bool) -> Result<(), Stop> {
        if cancel() {
            return Err(Stop::Canceled);
        }
        if deadline.passed(self.bytes) {
            return Err(Stop::Failed(PublishError::TimedOut));
        }
        Ok(())
    }

    fn tick(&mut self, deadline: Deadline, cancel: &dyn Fn() -> bool) -> Result<(), Stop> {
        self.since_check += 1;
        if self.since_check >= CHECK_EVERY {
            self.since_check = 0;
            self.check(deadline, cancel)?;
        }
        Ok(())
    }

    fn buf(&mut self) -> &mut [u8] {
        if self.buf.len() < COPY_BYTES {
            self.buf.resize(COPY_BYTES, 0);
        }
        &mut self.buf
    }

    fn copy_bytes(&self) -> u64 {
        self.planned
            .iter()
            .filter(|p| {
                let listed = self.listed.get(p.entry.as_str());
                !listed.is_some_and(|listed| reusable(p, listed))
            })
            .map(|p| p.size)
            .sum()
    }
}

/// Without `staging`, which takes the lock of the entry, it only tells whether the job changed anything.
#[allow(clippy::too_many_arguments)]
fn stage(
    entry: &Path,
    staging: Option<&Path>,
    attached: &Attached,
    generation: &str,
    now: UnixMillis,
    deadline: Deadline,
    cancel: &dyn Fn() -> bool,
    phases: &mut Phases,
    budget_bytes: u64,
) -> Result<Published, Stop> {
    let planning = Instant::now();
    let source = attached
        .generation
        .as_deref()
        .filter(|name| {
            name.starts_with("gen-") && !name.contains(['/', '\\']) && !name.contains("..")
        })
        .and_then(|name| {
            let dir = entry.join(name);
            read_files(&dir).ok().map(|blob| (dir, blob))
        })
        .map(|(dir, blob)| match attached.at {
            // What the job saw below its own changes, and with which times.
            Some(at) if attached.targets.iter().any(|t| t.overlay.is_some()) => {
                (settled::dated(&dir, at), blob.at(at))
            }
            _ => (dir, blob),
        });
    let listed: HashMap<&str, &FileEntry> = source
        .as_ref()
        .map(|(_, blob)| blob.entries.iter().map(|e| (e.path.as_str(), e)).collect())
        .unwrap_or_default();
    let listed_links = source
        .as_ref()
        .map(|(_, blob)| blob.links.iter().map(|l| (l.path.as_str(), l)).collect())
        .unwrap_or_default();
    let mut plan = Plan {
        listed,
        planned: Vec::new(),
        dirs: Vec::new(),
        links: Vec::new(),
        listed_links,
        bases: Vec::with_capacity(attached.targets.len()),
        bytes: 0,
        max_bytes: max_generation_bytes(budget_bytes),
        skipped: 0,
        lost: false,
        since_check: 0,
        timed: attached.scope.class == Class::Compiler,
        unchanged: true,
        hidden: None,
        buf: Vec::new(),
    };
    for (index, target) in attached.targets.iter().enumerate() {
        let below = match (&target.overlay, &source) {
            (None, _) => None,
            (Some(_), Some((_, blob))) => Some(blob),
            (Some(_), None) => return Err(std::io::Error::from(ErrorKind::NotFound).into()),
        };
        plan_target(&mut plan, index, target, below, deadline, cancel)?;
    }
    let whole = attached.scope.class == Class::Results;
    // What misses a part passes for whole: a build tool that finds the rest takes the part for one that never was.
    if plan.lost || whole && plan.skipped > 0 {
        return Ok(Published::Skipped(SkipReason::Incomplete));
    }
    if plan.planned.is_empty() && plan.links.is_empty() {
        return Ok(Published::Skipped(SkipReason::Empty));
    }
    if plan.unchanged
        && let Some((dir, blob)) = &source
        && blob.entries.len() == plan.planned.len()
        && blob.links.len() == plan.links.len()
    {
        if attached.finished
            && attached.keeps
            && let (Some(at), Some(staging)) = (attached.at, staging)
        {
            // Without it the next job only copies again.
            let _ = keep_dated(
                &mut plan,
                entry,
                staging,
                dir,
                &blob.at(at),
                at,
                1 + usize::from(attached.lease.is_some()),
                deadline,
                cancel,
                phases,
            );
        }
        return Ok(Published::Skipped(SkipReason::Unchanged));
    }
    let Some(staging) = staging else {
        return Ok(Published::Skipped(SkipReason::Busy));
    };
    plan.check(deadline, cancel)?;
    // Which files of a finished job have to be copied shows when each is taken, and the room for one is asked for then.
    if !attached.finished && short_of_space(free_bytes(entry), plan.copy_bytes()) {
        return Err(PublishError::NoSpace.into());
    }
    phases.plan_ns = ns_since(planning);
    fs::create_dir_all(staging)?;
    let (entries, bytes, reused_bytes) = materialize(
        &mut plan,
        staging,
        source.as_ref().map(|(dir, _)| dir.as_path()),
        attached.finished,
        deadline,
        cancel,
        phases,
    )?;
    let sealing = Instant::now();
    if plan.lost {
        return Ok(Published::Skipped(SkipReason::Incomplete));
    }
    let mut blob = FilesBlob {
        entries,
        dirs: std::mem::take(&mut plan.dirs),
        links: std::mem::take(&mut plan.links),
        basis: if plan.timed {
            attached.basis.clone()
        } else {
            Basis::default()
        },
    };
    blob.entries.sort_by(|a, b| a.path.cmp(&b.path));
    blob.dirs.sort_by(|a, b| a.path.cmp(&b.path));
    blob.links.sort_by(|a, b| a.path.cmp(&b.path));
    let mut encoded = blob.encode();
    // Without its sources a generation still serves: every checked-out file then counts as new.
    if encoded.len() as u64 > MAX_FILES_BLOB_BYTES && blob.basis.sources.take().is_some() {
        encoded = blob.encode();
    }
    if encoded.len() as u64 > MAX_FILES_BLOB_BYTES {
        return Err(PublishError::FileListTooLarge.into());
    }
    fs::write(staging.join(scope::FILES_NAME), &encoded)?;
    let mut manifest = Manifest::writing(
        &attached.scope,
        &attached.key,
        attached.compat.clone(),
        attached.paths(),
    );
    manifest.bytes = bytes;
    manifest.files = entries_len(&blob)?;
    manifest.files_digest = *blake3::hash(&encoded).as_bytes();
    manifest.seal(now);
    fs::write(staging.join(scope::MANIFEST_NAME), manifest.encode())?;
    settled::mark(staging);
    install(entry, staging, generation)?;
    phases.seal_ns = ns_since(sealing);
    Ok(Published::Sealed {
        generation: generation.to_owned(),
        files: manifest.files,
        bytes,
        reused_bytes,
        skipped: plan.skipped,
        listing: manifest.files_digest,
    })
}

/// The copies with other times a generation may have beside its own payload. Each is as large as that, and more than one
/// takes several compiler caches that were built with different dependencies. The one not used for longest makes room.
pub(crate) const MAX_DATED: usize = 2;

/// Keeps the job's unchanged copy of the generation at `dir`, in which `blob` gives everything the time `at`. `pins` are
/// the leases on the entry that are the job's own.
#[allow(clippy::too_many_arguments)]
fn keep_dated(
    plan: &mut Plan<'_>,
    entry: &Path,
    staging: &Path,
    dir: &Path,
    blob: &FilesBlob,
    at: i64,
    pins: usize,
    deadline: Deadline,
    cancel: &dyn Fn() -> bool,
    phases: &mut Phases,
) -> Result<(), Stop> {
    let place = settled::dated(dir, at);
    if !dir.is_dir() || plan.skipped > 0 || place.exists() {
        return Ok(());
    }
    let full = settled::count_dated(dir) >= MAX_DATED;
    // Spares the work below. What decides is the look right before the move.
    if full && lease::sweep(entry).map_or(true, |found| found.active > pins) {
        return Ok(());
    }
    plan.dirs.clone_from(&blob.dirs);
    fs::create_dir_all(staging)?;
    // Never by linking the generation's own files, which have to keep their times.
    materialize(plan, staging, None, true, deadline, cancel, phases)?;
    if plan.lost {
        return Ok(());
    }
    settled::date(staging, blob)?;
    if let Some(beside) = place.parent() {
        fs::create_dir_all(beside)?;
    }
    if full && let Some(old) = settled::oldest_dated(dir) {
        let aside = staging.with_extension("old");
        if !lease::set_aside(entry, pins, &old, &aside)? {
            return Ok(());
        }
        fs::remove_dir_all(&aside)?;
    }
    fs::rename(staging, &place)?;
    Ok(())
}

/// Puts a staged generation in place. `current` is swapped only after that, so readers see the old or the new one. Nothing
/// is synced, see `settled`.
pub(crate) fn install(entry: &Path, staging: &Path, generation: &str) -> std::io::Result<()> {
    fs::rename(staging, entry.join(generation))?;
    let tmp = entry.join(CURRENT_TMP);
    fs::write(&tmp, generation)?;
    fs::rename(&tmp, entry.join(scope::CURRENT_NAME))
}

fn slash_path(rel: &Path) -> Option<String> {
    let mut out = String::new();
    for comp in rel.iter() {
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(comp.to_str()?);
    }
    (!out.is_empty()).then_some(out)
}

/// Plans one target. With `below`, the target's directory is the upper layer of an overlay over that listing, so only
/// what the job changed is walked and read.
fn plan_target(
    plan: &mut Plan<'_>,
    index: usize,
    target: &Target,
    below: Option<&FilesBlob>,
    deadline: Deadline,
    cancel: &dyn Fn() -> bool,
) -> Result<(), Stop> {
    let prefix = format!("payload/{index}");
    let Some(rel) = target
        .dir
        .strip_prefix(&target.root)
        .ok()
        .and_then(slash_path)
    else {
        plan.lost = true;
        return Ok(());
    };
    let anchor = match Base::anchor(&target.root) {
        Ok(anchor) => anchor,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    match anchor.resolve(Path::new(&rel))? {
        Node::Missing => Ok(()),
        Node::Dir(dir) => {
            let base = plan.bases.len();
            let mut walked = String::new();
            let shown = plan.dirs.len();
            plan.hidden = below.map(|_| HashSet::new());
            plan.walk(&dir, base, &prefix, &mut walked, 0, deadline, cancel)?;
            plan.bases.push(dir);
            if let (Some(blob), Some(hidden)) = (below, plan.hidden.take()) {
                plan.show_through(blob, &prefix, &hidden, shown)?;
            }
            Ok(())
        }
        Node::Other => {
            plan.lost = true;
            Ok(())
        }
    }
}

fn beneath(hidden: &HashSet<String>, path: &str) -> bool {
    !hidden.is_empty()
        && (hidden.contains(path)
            || path
                .match_indices('/')
                .any(|(end, _)| hidden.contains(&path[..end])))
}

impl Plan<'_> {
    fn hide(&mut self, path: impl FnOnce() -> String) {
        if let Some(hidden) = &mut self.hidden {
            hidden.insert(path());
        }
    }

    /// Adds what the job saw of the layer under the walked one. `shown` is where the walked directories begin: a
    /// directory both layers have is the upper one's.
    fn show_through(
        &mut self,
        blob: &FilesBlob,
        prefix: &str,
        hidden: &HashSet<String>,
        shown: usize,
    ) -> Result<(), Stop> {
        let ours = |path: &str| {
            path.strip_prefix(prefix)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        let upper: HashSet<String> = self.dirs[shown..].iter().map(|d| d.path.clone()).collect();
        for dir in blob.dirs.iter().filter(|d| ours(&d.path)) {
            if !upper.contains(&dir.path) && !beneath(hidden, &dir.path) {
                self.dirs.push(dir.clone());
            }
        }
        for entry in blob.entries.iter().filter(|e| ours(&e.path)) {
            if beneath(hidden, &entry.path) {
                continue;
            }
            self.count(entry.size)?;
            self.planned.push(Planned {
                content: Content::Sealed,
                entry: entry.path.clone(),
                size: entry.size,
                mode: entry.mode,
                mtime: entry.mtime,
                shared: None,
                sparse: false,
                digest: Some(entry.digest),
            });
        }
        for link in blob.links.iter().filter(|l| ours(&l.path)) {
            if !beneath(hidden, &link.path) {
                self.count(0)?;
                self.links.push(link.clone());
            }
        }
        Ok(())
    }

    fn count(&mut self, size: u64) -> Result<(), Stop> {
        if self.planned.len() + self.dirs.len() + self.links.len() >= MAX_FILE_ENTRIES as usize {
            return Err(PublishError::TooManyFiles.into());
        }
        self.bytes = self.bytes.saturating_add(size);
        if self.bytes > self.max_bytes {
            return Err(PublishError::TooLarge.into());
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn walk(
        &mut self,
        dir: &Base,
        base: usize,
        prefix: &str,
        rel: &mut String,
        depth: usize,
        deadline: Deadline,
        cancel: &dyn Fn() -> bool,
    ) -> Result<(), Stop> {
        if depth >= MAX_WALK_DEPTH {
            self.lost = true;
            return Ok(());
        }
        let path = if rel.is_empty() {
            prefix.to_owned()
        } else {
            format!("{prefix}/{rel}")
        };
        if !listable(&path) {
            self.lost = true;
            return Ok(());
        }
        if self.hidden.is_some() && depth > 0 && dir.opaque()? {
            self.hide(|| path.clone());
        }
        self.dirs.push(DirEntry {
            path,
            mtime: dir.mtime()?,
        });
        let children = dir.entries()?;
        for (name, kind) in children {
            self.tick(deadline, cancel)?;
            let Some(text) = name.to_str() else {
                self.lost = true;
                continue;
            };
            let saved = rel.len();
            if !rel.is_empty() {
                rel.push('/');
            }
            rel.push_str(text);
            if kind != Kind::Dir {
                self.hide(|| format!("{prefix}/{rel}"));
            }
            let out = match kind {
                Kind::Dir => match dir.dir(&name)? {
                    Some(child) => {
                        self.walk(&child, base, prefix, rel, depth + 1, deadline, cancel)
                    }
                    None => {
                        // What it holds, removals included, is unknown, so nothing of the layer under it may show.
                        self.hide(|| format!("{prefix}/{rel}"));
                        self.lost = true;
                        Ok(())
                    }
                },
                Kind::File => match dir.stat(&name)? {
                    Some(meta) => {
                        let entry = format!("{prefix}/{rel}");
                        self.plan_file(
                            base,
                            rel.clone(),
                            entry,
                            meta,
                            || dir.open_child(&name),
                            deadline,
                            cancel,
                        )
                    }
                    None => {
                        self.lost = true;
                        Ok(())
                    }
                },
                Kind::Link => {
                    let link = dir.link(&name)?;
                    self.plan_link(format!("{prefix}/{rel}"), link)
                }
                Kind::Whiteout if self.hidden.is_some() => Ok(()),
                Kind::Whiteout | Kind::Other => {
                    self.skipped += 1;
                    Ok(())
                }
            };
            rel.truncate(saved);
            out?;
        }
        Ok(())
    }

    fn plan_link(&mut self, path: String, link: Option<(OsString, i64)>) -> Result<(), Stop> {
        let Some((target, mtime)) = link
            .and_then(|(target, mtime)| Some((target.into_string().ok()?, mtime)))
            .filter(|(target, _)| listable(&path) && linkable(target))
        else {
            self.lost = true;
            return Ok(());
        };
        self.count(0)?;
        let same = self
            .listed_links
            .get(path.as_str())
            .is_some_and(|l| l.target == target && (!self.timed || l.mtime == mtime));
        if !same {
            self.unchanged = false;
        }
        self.links.push(LinkEntry {
            path,
            target,
            mtime,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_file(
        &mut self,
        base: usize,
        rel: String,
        entry: String,
        meta: Meta,
        open: impl FnOnce() -> std::io::Result<Option<(fs::File, Meta)>>,
        deadline: Deadline,
        cancel: &dyn Fn() -> bool,
    ) -> Result<(), Stop> {
        if !listable(&entry) {
            self.lost = true;
            return Ok(());
        }
        let size = meta.size;
        self.count(size)?;
        let mode = meta.mode;
        let listed_size = self.listed.get(entry.as_str()).map(|l| l.size);
        let digest = match listed_size {
            Some(listed) if listed == size => match open()? {
                Some((mut file, opened)) if opened.size == size => {
                    Some(hash_reader(&mut file, size, self.buf())?)
                }
                _ => {
                    self.lost = true;
                    return Ok(());
                }
            },
            _ => None,
        };
        let same = match (self.listed.get(entry.as_str()), digest) {
            (Some(listed), Some(digest)) => {
                listed.digest == digest
                    && listed.mode == mode
                    && (!self.timed || listed.mtime == meta.mtime)
            }
            _ => false,
        };
        if !same {
            self.unchanged = false;
        }
        self.planned.push(Planned {
            content: Content::Job { base, rel },
            entry,
            size,
            mode,
            mtime: meta.mtime,
            shared: meta.shared,
            sparse: meta.sparse(),
            digest,
        });
        self.tick(deadline, cancel)
    }
}

/// Digest, size, mode and modification time of a file that is in place.
type Staged = ([u8; 32], u64, u32, i64);

fn materialize(
    plan: &mut Plan<'_>,
    staging: &Path,
    source_dir: Option<&Path>,
    finished: bool,
    deadline: Deadline,
    cancel: &dyn Fn() -> bool,
    phases: &mut Phases,
) -> Result<(Vec<FileEntry>, u64, u64), Stop> {
    let started = Instant::now();
    let planned = std::mem::take(&mut plan.planned);
    let mut names: HashMap<(u64, u64), u64> = HashMap::new();
    for file in planned.iter().filter_map(|planned| planned.shared) {
        *names.entry(file).or_default() += 1;
    }
    let mut entries = Vec::with_capacity(planned.len());
    let mut bytes = 0u64;
    let mut reused = 0u64;
    let mut made: Option<PathBuf> = None;
    // Names the job gave one file stay names of one file. A build tool that finds them so has nothing to link again,
    // and behind an overlay every link it makes first copies the whole file up.
    let mut shared: HashMap<(u64, u64), (PathBuf, Staged)> = HashMap::new();
    for planned in planned {
        plan.tick(deadline, cancel)?;
        let dst = staging.join(&planned.entry);
        if let Some(parent) = dst.parent()
            && made.as_deref() != Some(parent)
        {
            fs::create_dir_all(parent)?;
            made = Some(parent.to_path_buf());
        }
        let listed = plan.listed.get(planned.entry.as_str()).copied();
        let mut staged: Option<Staged> = None;
        if let Some((first, sealed)) = planned.shared.and_then(|file| shared.get(&file))
            && fs::hard_link(first, &dst).is_ok()
        {
            staged = Some(*sealed);
            reused += sealed.1;
        }
        if staged.is_none()
            && let (Some(source_dir), Some(proof), Some(listed)) =
                (source_dir, planned.digest, listed)
            && reusable(&planned, listed)
            && fs::hard_link(source_dir.join(&listed.path), &dst).is_ok()
        {
            // What an overlay showed the job is the sealed file itself. Of a copy only the copy was read, so the file
            // it came from is read too; a drifted link is removed, never copied into: writing through it would
            // truncate the source's inode.
            let verified = match planned.content {
                Content::Sealed => Ok(proof),
                Content::Job { .. } => fs::File::open(&dst)
                    .and_then(|mut f| hash_reader(&mut f, planned.size, plan.buf())),
            };
            match verified {
                Ok(digest) if digest == proof => {
                    staged = Some((proof, planned.size, planned.mode, planned.mtime));
                    reused += planned.size;
                }
                _ => {
                    let _ = fs::remove_file(&dst);
                }
            }
        }
        let (digest, size, mode, mtime) = match staged {
            Some(staged) => staged,
            None => {
                let opened = match (&planned.content, source_dir) {
                    (Content::Job { base, rel }, _) => plan.bases[*base].open(rel)?,
                    // No link: the file system allows only so many to one file.
                    (Content::Sealed, Some(source_dir)) => {
                        let file = fs::File::open(source_dir.join(&planned.entry))?;
                        let meta = Meta {
                            size: planned.size,
                            mode: planned.mode,
                            mtime: planned.mtime,
                            allocated: None,
                            shared: None,
                        };
                        Some((file, meta))
                    }
                    (Content::Sealed, None) => None,
                };
                let Some((file, opened)) = opened else {
                    plan.lost = true;
                    break;
                };
                let sparse = planned.sparse || opened.sparse();
                let names = planned.shared.map_or(1, |file| names[&file]);
                let (digest, written, out) = if finished
                    && matches!(planned.content, Content::Job { .. })
                    && opened.size == planned.size
                    && take(&file, names, &dst)
                {
                    let digest = match planned.digest {
                        Some(digest) => digest,
                        None => hash_reader(&mut &file, planned.size, plan.buf())?,
                    };
                    (digest, planned.size, file)
                } else {
                    if finished && short_of_space(free_bytes(staging), planned.size) {
                        return Err(PublishError::NoSpace.into());
                    }
                    copy_hashed(file, &dst, planned.size, sparse, plan.buf())?
                };
                if matches!(planned.content, Content::Sealed) && planned.digest != Some(digest) {
                    return Err(std::io::Error::from(ErrorKind::InvalidData).into());
                }
                stamp_file_mode(&out, opened.mode)?;
                out.set_modified(times::from_ns(opened.mtime))?;
                (digest, written, opened.mode, opened.mtime)
            }
        };
        if let Some(file) = planned.shared {
            shared
                .entry(file)
                .or_insert_with(|| (dst, (digest, size, mode, mtime)));
        }
        bytes += size;
        entries.push(FileEntry {
            path: planned.entry,
            size,
            digest,
            mode,
            mtime,
        });
    }
    for link in &plan.links {
        let path = staging.join(&link.path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        clone::link(&path, &link.target, times::from_ns(link.mtime))?;
    }
    settled::date_dirs(staging, &plan.dirs)?;
    phases.materialize_ns = ns_since(started);
    Ok((entries, bytes, reused))
}

pub(crate) fn hash_reader(
    reader: &mut impl Read,
    limit: u64,
    buf: &mut [u8],
) -> std::io::Result<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    let mut left = limit;
    while left > 0 {
        let want = left.min(buf.len() as u64) as usize;
        let read = match reader.read(&mut buf[..want]) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            other => other?,
        };
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
        left -= read as u64;
    }
    Ok(*hasher.finalize().as_bytes())
}

fn copy_hashed(
    input: fs::File,
    to: &Path,
    limit: u64,
    sparse: bool,
    buf: &mut [u8],
) -> std::io::Result<([u8; 32], u64, fs::File)> {
    let mut input = input.take(limit);
    let mut output = fs::File::create(to)?;
    let mut hasher = blake3::Hasher::new();
    let mut written = 0u64;
    loop {
        let read = match input.read(buf) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            other => other?,
        };
        if read == 0 {
            break;
        }
        let block = &buf[..read];
        hasher.update(block);
        if sparse && block.iter().all(|b| *b == 0) {
            output.seek(SeekFrom::Current(read as i64))?;
        } else {
            output.write_all(block)?;
        }
        written += read as u64;
    }
    if sparse {
        output.set_len(written)?;
    }
    Ok((*hasher.finalize().as_bytes(), written, output))
}

pub(crate) fn reserve(total: u64) -> u64 {
    (total / 20).min(FREE_SPACE_RESERVE)
}

/// Whether a file system, measured as `(free, total)` by [`free_bytes`], lacks room for `need` bytes
/// and its reserve. An unmeasurable file system never refuses.
pub(crate) fn short_of_space(space: Option<(u64, u64)>, need: u64) -> bool {
    space.is_some_and(|(free, total)| free < need.saturating_add(reserve(total)))
}

pub(crate) fn free_bytes(path: &Path) -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        let st = rustix::fs::statvfs(path).ok()?;
        Some((
            st.f_bavail.saturating_mul(st.f_frsize),
            st.f_blocks.saturating_mul(st.f_frsize),
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
}

pub(crate) fn write_synced(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = fs::File::create(path)?;
    file.write_all(bytes)?;
    file.sync_data()
}

#[cfg(unix)]
pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    fs::File::open(dir)?.sync_all()
}
#[cfg(not(unix))]
pub(crate) fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

pub(crate) fn stamp_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o777))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

pub(crate) fn stamp_file_mode(file: &fs::File, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode & 0o777))
    }
    #[cfg(not(unix))]
    {
        let _ = (file, mode);
        Ok(())
    }
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(crate) fn file_mode(meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        if meta.permissions().readonly() {
            0o444
        } else {
            0o644
        }
    }
}

fn entries_len(blob: &FilesBlob) -> Result<u32, PublishError> {
    u32::try_from(blob.entries.len()).map_err(|_| PublishError::TooManyFiles)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_is_the_need_plus_a_twentieth_of_the_file_system_capped_at_the_reserve() {
        assert!(
            !short_of_space(None, u64::MAX),
            "an unmeasured file system never refuses"
        );
        // 1000-byte file system: reserve 50.
        assert!(!short_of_space(Some((100, 1000)), 50));
        assert!(short_of_space(Some((100, 1000)), 51));
        // A huge file system caps the reserve at FREE_SPACE_RESERVE.
        let total = 100 * FREE_SPACE_RESERVE;
        assert_eq!(reserve(total), FREE_SPACE_RESERVE);
        assert!(!short_of_space(Some((FREE_SPACE_RESERVE + 7, total)), 7));
        assert!(short_of_space(Some((FREE_SPACE_RESERVE + 6, total)), 7));
        // A need that overflows is short, never wrapped into room.
        assert!(short_of_space(Some((u64::MAX - 1, total)), u64::MAX));
    }

    #[test]
    fn a_large_cache_has_longer_but_none_longer_than_the_rest() {
        let now = Instant::now();
        let hour = Duration::from_secs(60 * 60);
        // Three minutes and one second ago.
        let begun = Deadline {
            empty: now - Duration::from_secs(1),
            latest: now + hour,
        };
        assert!(begun.passed(0));
        assert!(!begun.passed(60 * SLOWEST_BYTES_PER_SEC));
        let over = Deadline {
            latest: now,
            ..begun
        };
        assert!(over.passed(60 * SLOWEST_BYTES_PER_SEC));
        assert!(!Deadline::by_size(now + hour).passed(0));
    }

    #[test]
    fn the_byte_cap_is_a_quarter_of_the_budget() {
        assert_eq!(max_generation_bytes(0), 0);
        assert_eq!(max_generation_bytes(3), 0);
        assert_eq!(max_generation_bytes(4), 1);
        assert_eq!(max_generation_bytes(64 << 20), 16 << 20);
        assert_eq!(MAX_GENERATION_BYTES, (50u64 << 30) / 4);
    }

    #[test]
    fn each_bound_names_itself() {
        let named: Vec<String> = [
            PublishError::TooLarge,
            PublishError::TooManyFiles,
            PublishError::FileListTooLarge,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert!(named[0].contains("byte cap") && named[0].contains("quarter"));
        assert!(named[1].contains("file entry"));
        assert!(named[2].contains("listing"));
    }
}
