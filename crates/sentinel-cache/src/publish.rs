//! Job views are reopened beneath the workspace anchor with `O_NOFOLLOW`, so a job cannot redirect publication at host files.

use std::{
    collections::HashMap,
    fs,
    io::{ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use sentinel_core::UnixMillis;
use sentinel_pipeline::schema::valid_relative_path;
use sentinel_protocol::cache::Trust;

use crate::{
    attach::{Attached, Target, entry_key},
    confined::{Base, Kind, Meta, Node},
    lease::{Lease, LeaseError, WriteLock, rand_u32},
    manifest::{
        FileEntry, FilesBlob, MAX_FILE_ENTRIES, MAX_FILES_BLOB_BYTES, Manifest, read_files,
    },
    outcome::{Miss, Outcome},
    scope,
};

pub const CACHE_PUBLISH_TIMEOUT: Duration = Duration::from_secs(3 * 60);
pub const MAX_GENERATION_BYTES: u64 = max_generation_bytes(crate::gc::DEFAULT_BUDGET_BYTES);
pub const FREE_SPACE_RESERVE: u64 = 1 << 30;
const CHECK_EVERY: u32 = 256;
pub(crate) const MAX_WALK_DEPTH: usize = 64;
const COPY_BYTES: usize = 1 << 20;
const SYNC_FDS: usize = 64;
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
}

impl SkipReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::Canceled => "canceled",
            Self::Empty => "empty",
            Self::Unchanged => "unchanged",
            Self::Refused => "refused",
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
    pub settle_ns: u64,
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
    deadline: Instant,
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
    deadline: Instant,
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
    deadline: Instant,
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
    deadline: Instant,
    cancel: &dyn Fn() -> bool,
    phases: &mut Phases,
) -> Result<Published, PublishError> {
    commit_profiled_sync(
        cache_root,
        budget_bytes,
        attached,
        trust,
        now,
        deadline,
        cancel,
        phases,
        DurabilityMode::Automatic,
    )
}

#[allow(clippy::too_many_arguments)]
fn commit_profiled_sync(
    cache_root: &Path,
    budget_bytes: u64,
    attached: &Attached,
    trust: Trust,
    now: UnixMillis,
    deadline: Instant,
    cancel: &dyn Fn() -> bool,
    phases: &mut Phases,
    durability_mode: DurabilityMode,
) -> Result<Published, PublishError> {
    if attached.scope.trust != trust {
        return Err(PublishError::TrustMismatch);
    }
    if attached.key.is_empty() || attached.outcome == Outcome::Miss(Miss::Invalid) {
        return Ok(Published::Skipped(SkipReason::Refused));
    }
    if cancel() || Instant::now() >= deadline {
        return Ok(Published::Skipped(SkipReason::Canceled));
    }
    let entry = attached
        .scope
        .entry_dir(cache_root, entry_key(attached.scope.class, &attached.key));
    // Collection can move an entry aside while a pin is being taken, so the pin is re-checked under the lock.
    // A pin that went with the old directory is retaken, otherwise it guards nothing.
    let locking = Instant::now();
    let mut turns = 3;
    let (_pin, _lock) = loop {
        let pin = Lease::acquire(&entry, "publish", crate::lease::DEFAULT_TTL)?;
        let Some(lock) = WriteLock::acquire(&entry, "publish")? else {
            return Ok(Published::Skipped(SkipReason::Busy));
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
    let staging = entry.join(scope::WRITING_NAME).join(&generation);
    let out = match stage(
        &entry,
        &staging,
        attached,
        &generation,
        now,
        deadline,
        cancel,
        phases,
        budget_bytes,
        durability_mode,
    ) {
        Ok(done) => Ok(done),
        Err(Stop::Canceled) => Ok(Published::Skipped(SkipReason::Canceled)),
        Err(Stop::Failed(e)) => Err(e),
    };
    if !matches!(out, Ok(Published::Sealed { .. })) {
        let _ = fs::remove_dir_all(&staging);
    }
    out
}

struct Planned {
    base: usize,
    rel: String,
    entry: String,
    size: u64,
    mode: u32,
    sparse: bool,
    digest: Option<[u8; 32]>,
}

struct Plan<'a> {
    listed: HashMap<&'a str, &'a FileEntry>,
    planned: Vec<Planned>,
    bases: Vec<Base>,
    bytes: u64,
    max_bytes: u64,
    skipped: u64,
    since_check: u32,
    unchanged: bool,
    buf: Vec<u8>,
}

impl Plan<'_> {
    fn check(&self, deadline: Instant, cancel: &dyn Fn() -> bool) -> Result<(), Stop> {
        if cancel() {
            return Err(Stop::Canceled);
        }
        if Instant::now() >= deadline {
            return Err(Stop::Failed(PublishError::TimedOut));
        }
        Ok(())
    }

    fn tick(&mut self, deadline: Instant, cancel: &dyn Fn() -> bool) -> Result<(), Stop> {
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
                !matches!(
                    (p.digest, self.listed.get(p.entry.as_str())),
                    (Some(d), Some(l)) if l.digest == d && l.mode == p.mode
                )
            })
            .map(|p| p.size)
            .sum()
    }
}

#[allow(clippy::too_many_arguments)]
fn stage(
    entry: &Path,
    staging: &Path,
    attached: &Attached,
    generation: &str,
    now: UnixMillis,
    deadline: Instant,
    cancel: &dyn Fn() -> bool,
    phases: &mut Phases,
    budget_bytes: u64,
    durability_mode: DurabilityMode,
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
        });
    let listed: HashMap<&str, &FileEntry> = source
        .as_ref()
        .map(|(_, blob)| blob.entries.iter().map(|e| (e.path.as_str(), e)).collect())
        .unwrap_or_default();
    let mut plan = Plan {
        listed,
        planned: Vec::new(),
        bases: Vec::with_capacity(attached.targets.len()),
        bytes: 0,
        max_bytes: max_generation_bytes(budget_bytes),
        skipped: 0,
        since_check: 0,
        unchanged: true,
        buf: Vec::new(),
    };
    for (index, target) in attached.targets.iter().enumerate() {
        plan_target(&mut plan, index, target, deadline, cancel)?;
    }
    if plan.planned.is_empty() {
        return Ok(Published::Skipped(SkipReason::Empty));
    }
    if plan.unchanged
        && let Some((_, blob)) = &source
        && blob.entries.len() == plan.planned.len()
    {
        return Ok(Published::Skipped(SkipReason::Unchanged));
    }
    plan.check(deadline, cancel)?;
    if short_of_space(free_bytes(entry), plan.copy_bytes()) {
        return Err(PublishError::NoSpace.into());
    }
    phases.plan_ns = ns_since(planning);
    fs::create_dir_all(staging)?;
    let (entries, bytes, reused_bytes) = materialize(
        &mut plan,
        staging,
        source.as_ref().map(|(dir, _)| dir.as_path()),
        deadline,
        cancel,
        phases,
        durability_mode,
    )?;
    let sealing = Instant::now();
    if entries.is_empty() {
        return Ok(Published::Skipped(SkipReason::Empty));
    }
    let mut blob = FilesBlob { entries };
    blob.entries.sort_by(|a, b| a.path.cmp(&b.path));
    let encoded = blob.encode();
    if encoded.len() as u64 > MAX_FILES_BLOB_BYTES {
        return Err(PublishError::FileListTooLarge.into());
    }
    write_synced(&staging.join(scope::FILES_NAME), &encoded)?;
    let mut manifest = Manifest::writing(&attached.scope, &attached.key, attached.compat.clone());
    manifest.bytes = bytes;
    manifest.files = entries_len(&blob)?;
    manifest.files_digest = *blake3::hash(&encoded).as_bytes();
    manifest.seal(now);
    write_synced(&staging.join(scope::MANIFEST_NAME), &manifest.encode())?;
    sync_dir(staging)?;
    fs::rename(staging, entry.join(generation))?;
    sync_dir(entry)?;
    let tmp = entry.join(CURRENT_TMP);
    write_synced(&tmp, generation.as_bytes())?;
    fs::rename(&tmp, entry.join(scope::CURRENT_NAME))?;
    sync_dir(entry)?;
    phases.seal_ns = ns_since(sealing);
    Ok(Published::Sealed {
        generation: generation.to_owned(),
        files: manifest.files,
        bytes,
        reused_bytes,
        skipped: plan.skipped,
    })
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

fn plan_target(
    plan: &mut Plan<'_>,
    index: usize,
    target: &Target,
    deadline: Instant,
    cancel: &dyn Fn() -> bool,
) -> Result<(), Stop> {
    let prefix = format!("payload/{index}");
    let Some(rel) = target
        .dir
        .strip_prefix(&target.root)
        .ok()
        .and_then(slash_path)
    else {
        plan.skipped += 1;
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
            let out = plan.walk(&dir, base, &prefix, &mut walked, 0, deadline, cancel);
            plan.bases.push(dir);
            out
        }
        Node::File(meta) => {
            let base = plan.bases.len();
            let out = plan.plan_file(
                base,
                rel.clone(),
                prefix,
                meta,
                || anchor.open(&rel),
                deadline,
                cancel,
            );
            plan.bases.push(anchor);
            out
        }
        Node::Other => {
            plan.skipped += 1;
            Ok(())
        }
    }
}

impl Plan<'_> {
    #[allow(clippy::too_many_arguments)]
    fn walk(
        &mut self,
        dir: &Base,
        base: usize,
        prefix: &str,
        rel: &mut String,
        depth: usize,
        deadline: Instant,
        cancel: &dyn Fn() -> bool,
    ) -> Result<(), Stop> {
        if depth >= MAX_WALK_DEPTH {
            self.skipped += 1;
            return Ok(());
        }
        let children = dir.entries()?;
        for (name, kind) in children {
            self.tick(deadline, cancel)?;
            let Some(text) = name.to_str() else {
                self.skipped += 1;
                continue;
            };
            let saved = rel.len();
            if !rel.is_empty() {
                rel.push('/');
            }
            rel.push_str(text);
            let out = match kind {
                Kind::Dir => match dir.dir(&name)? {
                    Some(child) => {
                        self.walk(&child, base, prefix, rel, depth + 1, deadline, cancel)
                    }
                    None => {
                        self.skipped += 1;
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
                        self.skipped += 1;
                        Ok(())
                    }
                },
                Kind::Other => {
                    self.skipped += 1;
                    Ok(())
                }
            };
            rel.truncate(saved);
            out?;
        }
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
        deadline: Instant,
        cancel: &dyn Fn() -> bool,
    ) -> Result<(), Stop> {
        if self.planned.len() as u32 >= MAX_FILE_ENTRIES {
            return Err(PublishError::TooManyFiles.into());
        }
        if !valid_relative_path(&entry) {
            self.skipped += 1;
            return Ok(());
        }
        let size = meta.size;
        self.bytes = self.bytes.saturating_add(size);
        if self.bytes > self.max_bytes {
            return Err(PublishError::TooLarge.into());
        }
        let mode = meta.mode;
        let listed_size = self.listed.get(entry.as_str()).map(|l| l.size);
        let digest = match listed_size {
            Some(listed) if listed == size => match open()? {
                Some((mut file, opened)) if opened.size == size => {
                    Some(hash_reader(&mut file, size, self.buf())?)
                }
                _ => {
                    self.skipped += 1;
                    return Ok(());
                }
            },
            _ => None,
        };
        let same = match (self.listed.get(entry.as_str()), digest) {
            (Some(listed), Some(digest)) => listed.digest == digest && listed.mode == mode,
            _ => false,
        };
        if !same {
            self.unchanged = false;
        }
        self.planned.push(Planned {
            base,
            rel,
            entry,
            size,
            mode,
            sparse: meta.sparse(),
            digest,
        });
        self.tick(deadline, cancel)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DurabilityMode {
    Automatic,
    EveryFile,
    WholeFilesystem,
}

struct Durability {
    pending: Vec<fs::File>,
    whole_fs: bool,
    mode: DurabilityMode,
}

impl Durability {
    fn staged(&mut self, file: fs::File) -> std::io::Result<()> {
        if cfg!(not(target_os = "linux")) || self.mode == DurabilityMode::EveryFile {
            return file.sync_data();
        }
        if self.mode == DurabilityMode::WholeFilesystem || self.whole_fs {
            return Ok(());
        }
        if self.pending.len() < SYNC_FDS {
            self.pending.push(file);
        } else {
            self.pending.clear();
            self.whole_fs = true;
        }
        Ok(())
    }

    fn settle(self, staging: &Path) -> std::io::Result<()> {
        if self.mode == DurabilityMode::WholeFilesystem || self.whole_fs {
            #[cfg(target_os = "linux")]
            rustix::fs::syncfs(fs::File::open(staging)?)?;
            #[cfg(not(target_os = "linux"))]
            let _ = staging;
            return Ok(());
        }
        for file in self.pending {
            file.sync_data()?;
        }
        Ok(())
    }
}

fn materialize(
    plan: &mut Plan<'_>,
    staging: &Path,
    source_dir: Option<&Path>,
    deadline: Instant,
    cancel: &dyn Fn() -> bool,
    phases: &mut Phases,
    durability_mode: DurabilityMode,
) -> Result<(Vec<FileEntry>, u64, u64), Stop> {
    let started = Instant::now();
    let planned = std::mem::take(&mut plan.planned);
    let mut entries = Vec::with_capacity(planned.len());
    let mut bytes = 0u64;
    let mut reused = 0u64;
    let mut durability = Durability {
        pending: Vec::new(),
        whole_fs: false,
        mode: durability_mode,
    };
    let mut made: Option<PathBuf> = None;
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
        let mut staged: Option<([u8; 32], u64, u32)> = None;
        if let (Some(source_dir), Some(proof), Some(listed)) = (source_dir, planned.digest, listed)
            && proof == listed.digest
            && listed.mode == planned.mode
            && fs::hard_link(source_dir.join(&listed.path), &dst).is_ok()
        {
            // A drifted link is removed, never copied into: writing through it would truncate the source's inode.
            let verified = fs::File::open(&dst)
                .and_then(|mut f| hash_reader(&mut f, planned.size, plan.buf()));
            match verified {
                Ok(digest) if digest == proof => {
                    staged = Some((proof, planned.size, planned.mode));
                    reused += planned.size;
                }
                _ => {
                    let _ = fs::remove_file(&dst);
                }
            }
        }
        let (digest, size, mode) = match staged {
            Some(staged) => staged,
            None => match plan.bases[planned.base].open(&planned.rel)? {
                Some((file, opened)) => {
                    let sparse = planned.sparse || opened.sparse();
                    let (digest, written, out) =
                        copy_hashed(file, &dst, planned.size, sparse, plan.buf())?;
                    stamp_file_mode(&out, opened.mode)?;
                    durability.staged(out)?;
                    (digest, written, opened.mode)
                }
                None => {
                    plan.skipped += 1;
                    continue;
                }
            },
        };
        bytes += size;
        entries.push(FileEntry {
            path: planned.entry,
            size,
            digest,
            mode,
        });
    }
    let settling = Instant::now();
    phases.materialize_ns = ns_since(started);
    durability.settle(staging)?;
    phases.settle_ns = ns_since(settling);
    Ok((entries, bytes, reused))
}

fn hash_reader(reader: &mut impl Read, limit: u64, buf: &mut [u8]) -> std::io::Result<[u8; 32]> {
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

fn stamp_file_mode(file: &fs::File, mode: u32) -> std::io::Result<()> {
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

    #[cfg(target_os = "linux")]
    fn sync_scope() -> crate::scope::Scope {
        use sentinel_core::{RepoId, TenantId};
        use sentinel_protocol::{cache::Class, negotiate::Arch};

        crate::scope::Scope::new(
            TenantId::new(),
            RepoId::new(),
            Class::Dependencies,
            Trust::Protected,
            crate::scope::Platform {
                os: crate::scope::Os::Linux,
                arch: Arch::X86_64,
            },
            crate::scope::Scope::toolchain_digest(b"publish sync cost"),
            "deps",
        )
        .unwrap()
    }

    #[cfg(target_os = "linux")]
    fn sync_attached(view: PathBuf) -> Attached {
        use crate::attach::Stats;
        use crate::manifest::Compat;

        let scope = sync_scope();
        Attached {
            name: scope.name.clone(),
            scope,
            key: "deps-sync-cost".to_owned(),
            compat: Compat::Dependencies {
                lock: *blake3::hash(b"publish sync cost").as_bytes(),
                installer: "measurement".to_owned(),
                flags: String::new(),
                abi: "test".to_owned(),
            },
            generation: None,
            outcome: Outcome::Miss(Miss::Absent),
            targets: vec![Target {
                declared: view.to_string_lossy().into_owned(),
                root: view.parent().unwrap().to_path_buf(),
                dir: view,
                container: "/workspace/cache".to_owned(),
                mount: false,
            }],
            lease: None,
            stats: Stats::default(),
        }
    }

    #[cfg(target_os = "linux")]
    fn env_u64(name: &str, default: u64) -> u64 {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    /// Measures the two durability policies over the same many-file publish. Ignored because it measures time:
    /// `cargo test --release -p sentinel-cache --lib publish_sync_cost -- --ignored --nocapture`.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "measurement; run explicitly in release"]
    fn publish_sync_cost_compares_per_file_and_one_syncfs() {
        let parent = std::env::var_os("SENTINEL_PUBLISH_SYNC_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        fs::create_dir_all(&parent).unwrap();
        let temp = tempfile::tempdir_in(parent).unwrap();
        let files = env_u64("SENTINEL_PUBLISH_SYNC_FILES", 20_000);
        let bytes = env_u64("SENTINEL_PUBLISH_SYNC_FILE_BYTES", 1024);
        let rounds = env_u64("SENTINEL_PUBLISH_SYNC_ROUNDS", 2);
        let seed_text =
            std::env::var("SENTINEL_PUBLISH_SYNC_SEED").unwrap_or_else(|_| "1".to_owned());
        assert!(
            !seed_text.is_empty()
                && seed_text.len() <= 64
                && seed_text.bytes().all(|b| b.is_ascii_hexdigit()),
            "SENTINEL_PUBLISH_SYNC_SEED must be up to 64 hex characters"
        );
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for byte in seed_text.bytes() {
            seed ^= u64::from(byte);
            seed = seed.wrapping_mul(0x1000_0000_01b3);
        }
        let view = temp.path().join("view");
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut buf = vec![0u8; bytes as usize];
        for chunk in buf.chunks_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            chunk.copy_from_slice(&state.to_le_bytes()[..chunk.len()]);
        }
        for i in 0..files {
            let path = view.join(format!("d{:03}/f{i:05}", i % 100));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, &buf).unwrap();
        }
        let payload = files * bytes;
        for round in 0..rounds {
            let mut modes = [DurabilityMode::EveryFile, DurabilityMode::WholeFilesystem];
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            if seed & 1 != 0 {
                modes.swap(0, 1);
            }
            for mode in modes {
                let attached = sync_attached(view.clone());
                let mut phases = Phases::default();
                let started = Instant::now();
                let published = commit_profiled_sync(
                    temp.path(),
                    crate::gc::DEFAULT_BUDGET_BYTES,
                    &attached,
                    Trust::Protected,
                    UnixMillis(1_700_000_000_000 + round as i64),
                    Instant::now() + CACHE_PUBLISH_TIMEOUT,
                    &|| false,
                    &mut phases,
                    mode,
                )
                .expect("publish");
                let wall_ns = started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
                let Published::Sealed {
                    files: sealed_files,
                    bytes: sealed_bytes,
                    ..
                } = published
                else {
                    panic!("the measurement publish did not seal: {published:?}");
                };
                assert_eq!(sealed_files as u64, files);
                assert_eq!(sealed_bytes, payload);
                let mode_name = match mode {
                    DurabilityMode::EveryFile => "per-file",
                    DurabilityMode::WholeFilesystem => "syncfs",
                    DurabilityMode::Automatic => "automatic",
                };
                println!(
                    concat!(
                        "{{\"test\":\"sentinel-cache/src/publish.rs::publish_sync_cost\",",
                        "\"round\":{},\"mode\":\"{}\",\"files\":{},",
                        "\"bytes_per_file\":{},\"payload_bytes\":{},\"sync_seed\":\"{}\",",
                        "\"wall_ns\":{},\"lock_ns\":{},\"plan_ns\":{},",
                        "\"materialize_ns\":{},\"settle_ns\":{},\"seal_ns\":{}}}"
                    ),
                    round,
                    mode_name,
                    files,
                    bytes,
                    payload,
                    seed_text,
                    wall_ns,
                    phases.lock_ns,
                    phases.plan_ns,
                    phases.materialize_ns,
                    phases.settle_ns,
                    phases.seal_ns,
                );
            }
        }
    }
}
