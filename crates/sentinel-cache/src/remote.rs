use std::{
    collections::HashMap,
    fmt, fs,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use sentinel_core::{RepoId, TenantId, UnixMillis};
use sentinel_protocol::{
    cache::{Class, Trust},
    negotiate::Arch,
};
use serde::{Deserialize, Serialize};

use crate::{
    attach::{self, Attached},
    clone,
    lease::{self, Lease},
    manifest::{
        FileEntry, FilesBlob, LinkEntry, MAX_FILES_BLOB_BYTES, MAX_MANIFEST_BYTES, Manifest,
        Request,
    },
    outcome::{Hit, Miss},
    publish,
    restore::{self, Context},
    scope::{self, Os, Platform, Scope},
    times,
};

const STREAM_MAGIC: &[u8; 12] = b"snc.cache.b1";
const STREAM_FORMAT: u8 = 2;
const STREAM_HEAD: usize = 40;
const BLOCK_BYTES: usize = 256 << 10;
/// What a job waits for copies of its caches at least, unless its timeout is short.
pub const BUDGET_MIN: Duration = Duration::from_secs(5);
/// Of a job that never ran. Doing the work again mostly takes longer than the wait.
pub const BUDGET_UNKNOWN: Duration = Duration::from_secs(15);
pub const BUDGET_MAX: Duration = Duration::from_secs(60);
pub const MAX_BUNDLE_BYTES: u64 = 64 << 30;
pub const MAX_CHUNK_BYTES: usize = 1 << 20;
/// One chunk per frame: a split chunk could not carry the running digest its pieces extend.
const CHUNK_BYTES: usize = sentinel_protocol::limits::MAX_CACHE_CHUNK_BYTES;
/// For all copies of one job. The controller takes them slowly ([`Pace`]), and the job has long been settled.
pub const OFFER_BUDGET: Duration = Duration::from_secs(10 * 60);
/// Shorter ones judge a line by how it starts.
const RATE_SAMPLE: Duration = Duration::from_secs(1);
const STAGE_NAME: &str = "remote.stage";
const PREFIX_NAME: &str = "prefix.part";
pub const MAX_RESUME_HASH: u64 = 1 << 30;
pub const STORE_BUDGET_BYTES: u64 = crate::gc::MAX_BUDGET_BYTES;
pub const STALE_UPLOAD: Duration = Duration::from_secs(60 * 60);
pub const STORE_FREE_RESERVE: u64 = publish::FREE_SPACE_RESERVE;

/// The largest bundle a cache of `budget_bytes` takes or serves: the payload bound a publish enforces (a quarter
/// of the budget) plus the largest prefix (head, manifest, listing), never past [`MAX_BUNDLE_BYTES`]. Applied
/// before any byte moves, so a bundle its owner could not have published is refused at the offer or the grant.
pub const fn max_bundle_bytes(budget_bytes: u64) -> u64 {
    let prefix = STREAM_HEAD as u64 + MAX_MANIFEST_BYTES + MAX_FILES_BLOB_BYTES;
    let cap = publish::max_generation_bytes(budget_bytes).saturating_add(prefix);
    if cap < MAX_BUNDLE_BYTES {
        cap
    } else {
        MAX_BUNDLE_BYTES
    }
}

pub const OS_LINUX: u8 = 0;
pub const OS_WINDOWS: u8 = 1;
pub const ARCH_X86_64: u8 = 0;
pub const ARCH_AARCH64: u8 = 1;

pub fn platform_code(platform: Platform) -> (u8, u8) {
    let os = match platform.os {
        Os::Linux => OS_LINUX,
        Os::Windows => OS_WINDOWS,
    };
    let arch = match platform.arch {
        Arch::X86_64 => ARCH_X86_64,
        Arch::Aarch64 => ARCH_AARCH64,
    };
    (os, arch)
}

pub fn platform_of(os: u8, arch: u8) -> Option<Platform> {
    let os = match os {
        OS_LINUX => Os::Linux,
        OS_WINDOWS => Os::Windows,
        _ => return None,
    };
    let arch = match arch {
        ARCH_X86_64 => Arch::X86_64,
        ARCH_AARCH64 => Arch::Aarch64,
        _ => return None,
    };
    Some(Platform { os, arch })
}

/// `key` is the entry key, not the rendered key: it alone names the entry directory on both sides.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Need {
    pub attempt: [u8; 16],
    pub tenant: [u8; 16],
    pub repo: [u8; 16],
    pub class: u8,
    pub trust: u8,
    pub os: u8,
    pub arch: u8,
    pub toolchain: [u8; 32],
    pub name: String,
    pub key: String,
    pub offset: u64,
    pub have: [u8; 32],
}

impl Need {
    /// The cache, whatever its key.
    pub fn family(&self) -> [u8; 32] {
        Entry::of_need(self).family()
    }

    pub fn cache(&self) -> [u8; 32] {
        Entry::of_need(self).id()
    }

    /// The size of the copy that lies below `root`.
    pub fn stored(&self, root: &Path) -> Option<u64> {
        Entry::of_need(self).stored(root)
    }

    pub fn of(attempt: [u8; 16], scope: &Scope, key: &str, offset: u64, have: [u8; 32]) -> Need {
        let (os, arch) = platform_code(scope.platform);
        Need {
            attempt,
            tenant: *scope.tenant.as_bytes(),
            repo: *scope.repo.as_bytes(),
            class: scope.class.to_u8(),
            trust: scope.trust.to_u8(),
            os,
            arch,
            toolchain: scope.toolchain,
            name: scope.name.clone(),
            key: key.to_owned(),
            offset,
            have,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upload {
    pub attempt: [u8; 16],
    pub tenant: [u8; 16],
    pub repo: [u8; 16],
    pub class: u8,
    pub trust: u8,
    pub os: u8,
    pub arch: u8,
    pub toolchain: [u8; 32],
    pub name: String,
    pub key: String,
    pub total: u64,
}

impl Upload {
    /// The same as [`Need::family`] of a job that uses the cache.
    pub fn family(&self) -> [u8; 32] {
        Entry::of_upload(self).family()
    }

    pub fn stored(&self, root: &Path) -> Option<u64> {
        Entry::of_upload(self).stored(root)
    }

    /// The cache it is a copy of, the same as [`Need::cache`] of a job that asks for it.
    pub fn cache(&self) -> [u8; 32] {
        Entry::of_upload(self).id()
    }

    pub fn of(attempt: [u8; 16], scope: &Scope, key: &str, total: u64) -> Upload {
        let (os, arch) = platform_code(scope.platform);
        Upload {
            attempt,
            tenant: *scope.tenant.as_bytes(),
            repo: *scope.repo.as_bytes(),
            class: scope.class.to_u8(),
            trust: scope.trust.to_u8(),
            os,
            arch,
            toolchain: scope.toolchain,
            name: scope.name.clone(),
            key: key.to_owned(),
            total,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub attempt: [u8; 16],
    pub total: u64,
    pub offset: u64,
    pub prefix: [u8; 32],
    pub digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chunk {
    pub attempt: [u8; 16],
    pub offset: u64,
    pub bytes: Vec<u8>,
    pub prefix: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Push {
    pub attempt: [u8; 16],
    pub offset: u64,
    #[serde(with = "sentinel_protocol::bytes")]
    pub bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct End {
    pub attempt: [u8; 16],
    pub digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refused {
    pub attempt: [u8; 16],
    pub code: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    NoBundle = 1,
    Denied = 2,
    WrongScope = 3,
    Busy = 4,
    TooLarge = 5,
    Store = 6,
    Aborted = 7,
}

impl Refusal {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<Refusal> {
        match code {
            1 => Some(Self::NoBundle),
            2 => Some(Self::Denied),
            3 => Some(Self::WrongScope),
            4 => Some(Self::Busy),
            5 => Some(Self::TooLarge),
            6 => Some(Self::Store),
            7 => Some(Self::Aborted),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoBundle => "no_bundle",
            Self::Denied => "denied",
            Self::WrongScope => "wrong_scope",
            Self::Busy => "busy",
            Self::TooLarge => "too_large",
            Self::Store => "store",
            Self::Aborted => "aborted",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

pub trait Remote: Send + Sync {
    fn fetch(&self, need: &Need, deadline: Instant, sink: &mut dyn Sink) -> Result<(), Refusal>;

    /// Sends a bundle and returns the digest it was sealed under, computed while it streams.
    fn offer(
        &self,
        upload: &Upload,
        deadline: Instant,
        source: &mut dyn Read,
    ) -> Result<[u8; 32], Refusal>;
}

pub trait Sink {
    fn plan(&mut self, grant: &Grant) -> Result<(), Refusal>;
    fn chunk(&mut self, chunk: &Chunk) -> Result<(), Refusal>;
    /// The job that wanted this is over, so nothing more is waited for.
    fn canceled(&self) -> bool;
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub source: &'a dyn Remote,
    pub attempt: [u8; 16],
    /// One deadline per job, so every cache restored by an attempt shares one hydration budget.
    pub deadline: Instant,
    /// Set when the job is canceled or its lease is lost.
    pub cancel: &'a AtomicBool,
    /// The worker's cache budget: a bundle past [`max_bundle_bytes`] of it is refused before it is staged.
    pub budget_bytes: u64,
}

impl Policy<'_> {
    /// What the caches save the job is not known, so a tenth of its usual time stands for it.
    pub fn budget(job_timeout: Duration, usual: Option<Duration>) -> Duration {
        usual
            .map_or(BUDGET_UNKNOWN, |usual| {
                (usual / 10).clamp(BUDGET_MIN, BUDGET_MAX)
            })
            .min(job_timeout / 4)
    }

    pub fn deadline_for(job_timeout: Duration, usual: Option<Duration>) -> Instant {
        Instant::now() + Self::budget(job_timeout, usual)
    }
}

pub(crate) enum Hydro {
    Served(Box<Hydrated>),
    Nothing,
    Refused(Miss),
}

pub(crate) struct Hydrated {
    pub hit: Hit,
    pub generation: String,
    pub lease: Lease,
}

pub(crate) fn hydrate(
    env: &Context<'_>,
    attached: &mut Attached,
    owner: &str,
    policy: Policy<'_>,
) -> Hydro {
    let deadline = policy.deadline;
    let started = Instant::now();
    if started >= deadline || policy.cancel.load(Ordering::Acquire) {
        return Hydro::Nothing;
    }
    let entry_key = attach::entry_key(attached.scope.class, &attached.key);
    let entry = attached.scope.entry_dir(env.cache_root, entry_key);
    let Ok(Some(_staging)) = lease::WriteLock::acquire(&entry) else {
        return Hydro::Nothing;
    };
    let Ok(lease) = Lease::acquire(&entry, owner, lease::DEFAULT_TTL) else {
        return Hydro::Nothing;
    };
    let writing = entry.join(scope::WRITING_NAME);
    let stage = writing.join(STAGE_NAME);
    let request = Req {
        scope: attached.scope.clone(),
        key: attached.key.clone(),
        compat: attached.compat.clone(),
        paths: attached.paths(),
        targets: attached.targets.len(),
    };
    let copies = env.backend == crate::clone::Backend::Copy;
    let Ok(mut sink) = Stager::open(
        stage.clone(),
        request,
        copies,
        policy.budget_bytes,
        deadline,
        policy.cancel,
        started,
    ) else {
        return Hydro::Nothing;
    };
    let need = Need::of(
        policy.attempt,
        &attached.scope,
        entry_key,
        sink.offset,
        sink.have(),
    );
    let fetched = policy.source.fetch(&need, deadline, &mut sink);
    attached.stats.remote_ns = Some(ns(started));
    attached.stats.remote_bytes = sink.received;
    attached.stats.remote_from = sink.grant.map(|g| g.offset).filter(|o| *o > 0);
    let halt = sink.halt;
    let drop_stage = || {
        let _ = fs::remove_dir_all(&stage);
    };

    match fetched {
        Ok(()) => {}
        Err(Refusal::NoBundle) => {
            drop(sink);
            drop_stage();
            return Hydro::Nothing;
        }
        Err(refusal @ (Refusal::Denied | Refusal::Busy)) => {
            let empty = sink.offset == 0;
            drop(sink);
            if empty {
                drop_stage();
            }
            return match refusal {
                Refusal::Busy => Hydro::Refused(Miss::TooSlow),
                _ => Hydro::Nothing,
            };
        }
        Err(_) => {
            return match halt {
                Some(Halt::Corrupt) => {
                    drop(sink);
                    drop_stage();
                    Hydro::Refused(Miss::Corrupt)
                }
                Some(Halt::Refused(miss)) => {
                    drop(sink);
                    drop_stage();
                    Hydro::Refused(miss)
                }
                Some(Halt::Budget) => Hydro::Refused(Miss::TooSlow),
                None if Instant::now() >= deadline => Hydro::Refused(Miss::TooSlow),
                Some(Halt::Io) | None => Hydro::Refused(Miss::Unavailable),
            };
        }
    }
    let complete = sink.grant.is_some_and(|grant| {
        sink.offset == grant.total && sink.hasher.clone().finalize().as_bytes() == &grant.digest
    });
    let layout = sink.finished();
    let (true, Some(layout)) = (complete, layout) else {
        drop_stage();
        return Hydro::Refused(Miss::Corrupt);
    };

    if policy.cancel.load(Ordering::Acquire) {
        return Hydro::Refused(Miss::Unavailable);
    }
    if Instant::now() >= deadline {
        return Hydro::Refused(Miss::TooSlow);
    }
    attached.stats.reflink = env.backend == crate::clone::Backend::Reflink;
    if make_links(&stage, &layout.links).is_err() {
        drop_stage();
        return Hydro::Refused(Miss::Unavailable);
    }
    // Every byte was checked against its digest as it arrived.
    crate::settled::mark(&stage);
    // A copy, because the stage moves to its place only after the job has what it asked for.
    let env = &Context {
        overlay: None,
        ..*env
    };
    let blob = match restore::materialize(env, &stage, &layout.manifest, attached) {
        Ok(blob) => blob,
        Err(miss) => {
            drop_stage();
            return Hydro::Refused(miss);
        }
    };
    attached.stats.first_touch_ns = restore::first_touch(&blob, &attached.targets);
    let generation = scope::gen_name(layout.manifest.sealed_ms as i64, lease::rand_u32());
    let installed = crate::settled::date(&stage, &blob)
        .and_then(|()| publish::install(&entry, &stage, &generation));
    attached.basis = blob.basis;
    if installed.is_err() {
        drop_stage();
    }
    let bytes = layout.bytes;
    Hydro::Served(Box::new(Hydrated {
        hit: Hit {
            manifest: layout.manifest,
            bytes,
        },
        generation,
        lease,
    }))
}

/// Only once every file is there: none is ever written where a link could lead it.
fn make_links(stage: &Path, links: &[LinkEntry]) -> io::Result<()> {
    for entry in links {
        let path = stage.join(&entry.path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        // A stage that an earlier attempt left may have it.
        clone::clear(&path)?;
        clone::link(&path, &entry.target, times::from_ns(entry.mtime))?;
    }
    Ok(())
}

fn ns(started: Instant) -> u64 {
    started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64
}

fn empty_digest() -> [u8; 32] {
    *blake3::Hasher::new().finalize().as_bytes()
}

fn hash_prefix(file: &mut fs::File, len: u64) -> io::Result<blake3::Hasher> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = blake3::Hasher::new();
    hash_into(file, len, &mut hasher, None, &|| false)?;
    Ok(hasher)
}

fn hash_into(
    file: &mut fs::File,
    len: u64,
    hasher: &mut blake3::Hasher,
    mut also: Option<&mut blake3::Hasher>,
    stop: &dyn Fn() -> bool,
) -> io::Result<()> {
    let mut buf = vec![0u8; BLOCK_BYTES.min(usize::try_from(len).unwrap_or(BLOCK_BYTES))];
    let mut left = len;
    while left > 0 {
        if stop() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "resume hash out of budget",
            ));
        }
        let want = left.min(buf.len() as u64) as usize;
        let read = file.read(&mut buf[..want])?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "partial ended early",
            ));
        }
        hasher.update(&buf[..read]);
        if let Some(also) = also.as_deref_mut() {
            also.update(&buf[..read]);
        }
        left -= read as u64;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Halt {
    Budget,
    Io,
    Corrupt,
    Refused(Miss),
}

struct Req {
    scope: Scope,
    key: String,
    compat: crate::manifest::Compat,
    paths: [u8; 32],
    targets: usize,
}

struct Layout {
    manifest: Manifest,
    entries: Vec<FileEntry>,
    links: Vec<LinkEntry>,
    bytes: u64,
    prefix: u64,
    payload: u64,
}

struct Cursor {
    index: usize,
    file: Option<fs::File>,
    left: u64,
    hasher: Box<blake3::Hasher>,
}

enum Phase {
    Prefix { buf: Vec<u8>, file: fs::File },
    Payload(Box<Layout>, Cursor),
    Done(Box<Layout>),
    Broken,
}

struct Stager<'a> {
    dir: PathBuf,
    request: Req,
    phase: Phase,
    hasher: blake3::Hasher,
    offset: u64,
    total: u64,
    grant: Option<Grant>,
    copies: bool,
    /// The worker's cache budget; bounds the bundle and its payload.
    budget_bytes: u64,
    deadline: Instant,
    cancel: &'a AtomicBool,
    started: Instant,
    received: u64,
    halt: Option<Halt>,
}

impl<'a> Stager<'a> {
    fn open(
        dir: PathBuf,
        request: Req,
        copies: bool,
        budget_bytes: u64,
        deadline: Instant,
        cancel: &'a AtomicBool,
        started: Instant,
    ) -> io::Result<Stager<'a>> {
        fs::create_dir_all(&dir)?;
        let mut stager = Stager {
            dir,
            request,
            phase: Phase::Broken,
            hasher: blake3::Hasher::new(),
            offset: 0,
            total: 0,
            grant: None,
            copies,
            budget_bytes,
            deadline,
            cancel,
            started,
            received: 0,
            halt: None,
        };
        match stager.resume() {
            Ok(true) => {}
            Ok(false) => stager.reset()?,
            Err(e) if e.kind() == io::ErrorKind::TimedOut => return Err(e),
            Err(_) => stager.reset()?,
        }
        Ok(stager)
    }

    fn have(&self) -> [u8; 32] {
        *self.hasher.clone().finalize().as_bytes()
    }

    fn resume(&mut self) -> io::Result<bool> {
        let manifest_path = self.dir.join(scope::MANIFEST_NAME);
        let files_path = self.dir.join(scope::FILES_NAME);
        if !manifest_path.exists() || !files_path.exists() {
            let mut file = fs::OpenOptions::new()
                .read(true)
                .append(true)
                .create(true)
                .open(self.dir.join(PREFIX_NAME))?;
            let len = file.metadata()?.len();
            if len > STREAM_HEAD as u64 + MAX_MANIFEST_BYTES + MAX_FILES_BLOB_BYTES {
                return Ok(false);
            }
            let mut buf = Vec::with_capacity(len as usize);
            file.read_to_end(&mut buf)?;
            self.hasher.update(&buf);
            self.offset = buf.len() as u64;
            self.phase = Phase::Prefix { buf, file };
            return Ok(true);
        }
        let _ = fs::remove_file(self.dir.join(PREFIX_NAME));
        let manifest_raw = read_bounded(&manifest_path, MAX_MANIFEST_BYTES)?;
        let files_raw = read_bounded(&files_path, MAX_FILES_BLOB_BYTES)?;
        let Ok(layout) = self.layout(&manifest_raw, &files_raw) else {
            return Ok(false);
        };
        let head = head_bytes(
            manifest_raw.len() as u64,
            files_raw.len() as u64,
            layout.payload,
        );
        self.hasher.update(&head);
        self.hasher.update(&manifest_raw);
        self.hasher.update(&files_raw);
        self.offset = layout.prefix;
        let (deadline, cancel) = (self.deadline, self.cancel);
        let stop = || Instant::now() >= deadline || cancel.load(Ordering::Acquire);
        for index in 0..layout.entries.len() {
            let entry = &layout.entries[index];
            let path = self.dir.join(&entry.path);
            let len = match fs::metadata(&path) {
                Ok(meta) => meta.len(),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    self.phase = Phase::Payload(
                        Box::new(layout),
                        Cursor {
                            index,
                            file: None,
                            left: 0,
                            hasher: Box::default(),
                        },
                    );
                    return Ok(true);
                }
                Err(e) => return Err(e),
            };
            if len > entry.size {
                return Ok(false);
            }
            let mut file = fs::OpenOptions::new().read(true).write(true).open(&path)?;
            if len == entry.size {
                hash_into(&mut file, len, &mut self.hasher, None, &stop)?;
                self.offset += len;
                continue;
            }
            let mut own = blake3::Hasher::new();
            hash_into(&mut file, len, &mut self.hasher, Some(&mut own), &stop)?;
            self.offset += len;
            let left = entry.size - len;
            self.phase = Phase::Payload(
                Box::new(layout),
                Cursor {
                    index,
                    file: Some(file),
                    left,
                    hasher: Box::new(own),
                },
            );
            return Ok(true);
        }
        self.phase = Phase::Done(Box::new(layout));
        Ok(true)
    }

    fn reset(&mut self) -> io::Result<()> {
        self.phase = Phase::Broken;
        match fs::remove_dir_all(&self.dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        fs::create_dir_all(&self.dir)?;
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join(PREFIX_NAME))?;
        self.phase = Phase::Prefix {
            buf: Vec::new(),
            file,
        };
        self.hasher = blake3::Hasher::new();
        self.offset = 0;
        Ok(())
    }

    fn layout(&self, manifest_raw: &[u8], files_raw: &[u8]) -> Result<Layout, Miss> {
        let manifest = Manifest::decode(manifest_raw)?;
        if !manifest.sealed() {
            return Err(Miss::Unsealed);
        }
        // Wrong scope, key or compat never serves, whatever the controller claimed.
        let bytes = manifest.compatible(&Request {
            scope: &self.request.scope,
            key: &self.request.key,
            compat: &self.request.compat,
            paths: self.request.paths,
        })?;
        if blake3::hash(files_raw).as_bytes() != &manifest.files_digest {
            return Err(Miss::Corrupt);
        }
        let blob = FilesBlob::decode(files_raw)?;
        if blob.entries.len() as u32 != manifest.files {
            return Err(Miss::Corrupt);
        }
        let mut entries = blob.entries;
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        let inside =
            |path: &str| payload_index(path).is_some_and(|index| index < self.request.targets);
        if !blob.links.iter().all(|link| inside(&link.path)) {
            return Err(Miss::Invalid);
        }
        let mut payload = 0u64;
        for entry in &entries {
            if !inside(&entry.path) {
                return Err(Miss::Invalid);
            }
            payload = payload.checked_add(entry.size).ok_or(Miss::Corrupt)?;
        }
        // The manifest's byte count feeds the budget and the cost figures: it is believed only when it is the
        // listing's own sum (the digests cover what the sealer wrote, not that it was honest).
        if bytes != payload {
            return Err(Miss::Corrupt);
        }
        if payload > publish::max_generation_bytes(self.budget_bytes) {
            return Err(Miss::Invalid);
        }
        let prefix = STREAM_HEAD as u64 + manifest_raw.len() as u64 + files_raw.len() as u64;
        Ok(Layout {
            manifest,
            entries,
            links: blob.links,
            bytes,
            prefix,
            payload,
        })
    }

    fn finished(&mut self) -> Option<Layout> {
        match std::mem::replace(&mut self.phase, Phase::Broken) {
            Phase::Done(layout) => Some(*layout),
            _ => None,
        }
    }

    fn feed(&mut self, mut bytes: &[u8]) -> Result<(), Halt> {
        while !bytes.is_empty() {
            match &mut self.phase {
                Phase::Prefix { buf, file } => {
                    let want = prefix_want(buf, self.total)?;
                    let take = want.min(bytes.len());
                    buf.extend_from_slice(&bytes[..take]);
                    file.write_all(&bytes[..take]).map_err(|_| Halt::Io)?;
                    bytes = &bytes[take..];
                    if buf.len() >= STREAM_HEAD && prefix_want(buf, self.total)? == 0 {
                        self.enter_payload()?;
                    }
                }
                Phase::Payload(layout, cursor) => {
                    let entry = &layout.entries[cursor.index];
                    if cursor.file.is_none() {
                        let path = self.dir.join(&entry.path);
                        if let Some(parent) = path.parent() {
                            fs::create_dir_all(parent).map_err(|_| Halt::Io)?;
                        }
                        cursor.file = Some(fs::File::create(&path).map_err(|_| Halt::Io)?);
                        cursor.left = entry.size;
                        cursor.hasher.reset();
                    }
                    let take = usize::try_from(cursor.left)
                        .unwrap_or(usize::MAX)
                        .min(bytes.len());
                    if let Some(file) = cursor.file.as_mut() {
                        file.write_all(&bytes[..take]).map_err(|_| Halt::Io)?;
                    }
                    cursor.hasher.update(&bytes[..take]);
                    cursor.left -= take as u64;
                    bytes = &bytes[take..];
                    if cursor.left == 0 {
                        self.close_file()?;
                    }
                }
                Phase::Done(_) | Phase::Broken => return Err(Halt::Corrupt),
            }
        }
        Ok(())
    }

    fn enter_payload(&mut self) -> Result<(), Halt> {
        let Phase::Prefix { buf, .. } = std::mem::replace(&mut self.phase, Phase::Broken) else {
            return Err(Halt::Corrupt);
        };
        let manifest_len = u64_at(&buf, 16) as usize;
        let manifest_raw = &buf[STREAM_HEAD..STREAM_HEAD + manifest_len];
        let files_raw = &buf[STREAM_HEAD + manifest_len..];
        let layout = self
            .layout(manifest_raw, files_raw)
            .map_err(Halt::Refused)?;
        if u64_at(&buf, 32) != layout.payload
            || layout.prefix.checked_add(layout.payload) != Some(self.total)
        {
            return Err(Halt::Corrupt);
        }
        fs::write(self.dir.join(scope::MANIFEST_NAME), manifest_raw).map_err(|_| Halt::Io)?;
        fs::write(self.dir.join(scope::FILES_NAME), files_raw).map_err(|_| Halt::Io)?;
        let _ = fs::remove_file(self.dir.join(PREFIX_NAME));
        self.phase = Phase::Payload(
            Box::new(layout),
            Cursor {
                index: 0,
                file: None,
                left: 0,
                hasher: Box::default(),
            },
        );
        self.skip_empty()
    }

    fn close_file(&mut self) -> Result<(), Halt> {
        self.seal_current()?;
        self.skip_empty()
    }

    fn seal_current(&mut self) -> Result<(), Halt> {
        let Phase::Payload(layout, cursor) = &mut self.phase else {
            return Err(Halt::Corrupt);
        };
        let entry = &layout.entries[cursor.index];
        cursor.file = None;
        if cursor.hasher.finalize().as_bytes() != &entry.digest {
            return Err(Halt::Corrupt);
        }
        publish::stamp_mode(&self.dir.join(&entry.path), entry.mode).map_err(|_| Halt::Io)?;
        cursor.index += 1;
        Ok(())
    }

    fn skip_empty(&mut self) -> Result<(), Halt> {
        loop {
            let Phase::Payload(layout, cursor) = &mut self.phase else {
                return Ok(());
            };
            match layout.entries.get(cursor.index) {
                None => {
                    if let Phase::Payload(layout, _) =
                        std::mem::replace(&mut self.phase, Phase::Broken)
                    {
                        self.phase = Phase::Done(layout);
                    }
                    return Ok(());
                }
                Some(entry) if entry.size > 0 => return Ok(()),
                Some(entry) => {
                    let path = self.dir.join(&entry.path);
                    cursor.hasher.reset();
                    if let Some(parent) = path.parent() {
                        fs::create_dir_all(parent).map_err(|_| Halt::Io)?;
                    }
                    fs::File::create(&path).map_err(|_| Halt::Io)?;
                    self.seal_current()?;
                }
            }
        }
    }
}

fn prefix_want(buf: &[u8], total: u64) -> Result<usize, Halt> {
    if buf.len() < STREAM_HEAD {
        return Ok(STREAM_HEAD - buf.len());
    }
    if &buf[..12] != STREAM_MAGIC || buf[13..16] != [0, 0, 0] {
        return Err(Halt::Corrupt);
    }
    if buf[12] != STREAM_FORMAT {
        return Err(Halt::Refused(Miss::UnsupportedVersion));
    }
    let manifest_len = u64_at(buf, 16);
    let files_len = u64_at(buf, 24);
    if manifest_len > MAX_MANIFEST_BYTES || files_len > MAX_FILES_BLOB_BYTES {
        return Err(Halt::Corrupt);
    }
    let whole = STREAM_HEAD as u64 + manifest_len + files_len;
    if whole > total {
        return Err(Halt::Corrupt);
    }
    Ok((whole - buf.len() as u64) as usize)
}

fn read_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut file = fs::File::open(path)?;
    if file.metadata()?.len() > limit {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "oversize"));
    }
    let mut out = Vec::new();
    file.read_to_end(&mut out)?;
    Ok(out)
}

impl Sink for Stager<'_> {
    fn canceled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    fn plan(&mut self, grant: &Grant) -> Result<(), Refusal> {
        if grant.offset > grant.total {
            return Err(Refusal::TooLarge);
        }
        // Refused before a byte is staged, whatever the link could move inside the deadline. The stage is
        // dropped with the refusal: a bundle that cannot be taken now has nothing to resume.
        if grant.total > max_bundle_bytes(self.budget_bytes) {
            self.halt = Some(Halt::Refused(Miss::Invalid));
            return Err(Refusal::TooLarge);
        }
        let install = if self.copies { grant.total } else { 0 };
        let written = (grant.total - grant.offset).saturating_add(install);
        if publish::short_of_space(publish::free_bytes(&self.dir), written) {
            self.halt = Some(Halt::Refused(Miss::NoSpace));
            return Err(Refusal::TooLarge);
        }
        if grant.offset > self.offset {
            self.halt = Some(Halt::Corrupt);
            return Err(Refusal::Aborted);
        }
        if grant.offset < self.offset {
            if grant.offset != 0 {
                self.halt = Some(Halt::Corrupt);
                return Err(Refusal::Aborted);
            }
            self.reset().map_err(|_| Refusal::Store)?;
        }
        if self.have() != grant.prefix {
            self.halt = Some(Halt::Corrupt);
            return Err(Refusal::Aborted);
        }
        // The rate is that of the transfer, not of finding out what is staged.
        self.started = Instant::now();
        self.total = grant.total;
        self.grant = Some(*grant);
        let fits = match &self.phase {
            Phase::Payload(layout, _) | Phase::Done(layout) => {
                layout.prefix.checked_add(layout.payload) == Some(grant.total)
            }
            Phase::Prefix { buf, .. } => prefix_want(buf, grant.total).is_ok(),
            Phase::Broken => false,
        };
        if !fits {
            self.halt = Some(Halt::Corrupt);
            return Err(Refusal::Aborted);
        }
        if let Phase::Prefix { buf, .. } = &self.phase
            && buf.len() >= STREAM_HEAD
            && prefix_want(buf, grant.total) == Ok(0)
            && let Err(halt) = self.enter_payload()
        {
            self.halt = Some(halt);
            return Err(Refusal::Aborted);
        }
        Ok(())
    }

    fn chunk(&mut self, chunk: &Chunk) -> Result<(), Refusal> {
        if chunk.offset != self.offset || chunk.bytes.len() > MAX_CHUNK_BYTES {
            return Err(Refusal::Store);
        }
        let next = self
            .offset
            .checked_add(chunk.bytes.len() as u64)
            .ok_or(Refusal::TooLarge)?;
        if next > self.total {
            return Err(Refusal::Store);
        }
        self.hasher.update(&chunk.bytes);
        if self.have() != chunk.prefix {
            self.halt = Some(Halt::Corrupt);
            return Err(Refusal::Aborted);
        }
        if let Err(halt) = self.feed(&chunk.bytes) {
            self.halt = Some(halt);
            return Err(if halt == Halt::Io {
                Refusal::Store
            } else {
                Refusal::Aborted
            });
        }
        self.offset = next;
        self.received += chunk.bytes.len() as u64;
        if self.canceled() {
            return Err(Refusal::Aborted);
        }
        let now = Instant::now();
        if now >= self.deadline {
            self.halt = Some(Halt::Budget);
            return Err(Refusal::Aborted);
        }
        let elapsed = now.duration_since(self.started).as_nanos();
        if elapsed >= RATE_SAMPLE.as_nanos() && self.received > 0 {
            // Integer ns-per-byte would truncate to zero on a fast link, so the check cross-multiplies.
            let install = if self.copies { self.total } else { 0 };
            let remaining = u128::from(self.total - self.offset) + u128::from(install);
            let left = self.deadline.saturating_duration_since(now).as_nanos();
            if remaining.saturating_mul(elapsed) > left.saturating_mul(u128::from(self.received)) {
                self.halt = Some(Halt::Budget);
                return Err(Refusal::Aborted);
            }
        }
        Ok(())
    }
}

fn payload_index(path: &str) -> Option<usize> {
    let rest = path.strip_prefix("payload/")?;
    let (index, rel) = rest.split_once('/')?;
    if rel.is_empty() {
        return None;
    }
    index.parse().ok()
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[at..at + 8]);
    u64::from_be_bytes(raw)
}

/// Sends a sealed generation to the controller and answers the digest of what was sent, or nothing when the controller
/// already has this content from this worker.
pub fn offer_generation(
    cache_root: &Path,
    attached: &Attached,
    generation: &str,
    attempt: [u8; 16],
    source: &dyn Remote,
    deadline: Instant,
    cancel: &dyn Fn() -> bool,
) -> Result<Option<[u8; 32]>, Refusal> {
    if !generation.starts_with("gen-") || generation.contains(['/', '\\']) {
        return Err(Refusal::Store);
    }
    let entry = attached.scope.entry_dir(
        cache_root,
        attach::entry_key(attached.scope.class, &attached.key),
    );
    let generation_dir = entry.join(generation);
    let bundle = bundle_of(&generation_dir).map_err(|_| Refusal::Store)?;
    let now = UnixMillis::now();
    let sent = attached
        .generation
        .as_deref()
        .and_then(|restored| Sent::read(&entry.join(restored)));
    if let Some(sent) = sent
        && sent.content == bundle.content
        && (0..RESEND_AFTER.as_millis() as i64).contains(&(now.0 - sent.at))
    {
        sent.write(&generation_dir);
        return Ok(None);
    }
    let sent = Sent {
        content: bundle.content,
        at: now.0,
    };
    let total = bundle.total().ok_or(Refusal::Store)?;
    if cancel() {
        return Err(Refusal::Aborted);
    }
    let key = attach::entry_key(attached.scope.class, &attached.key);
    let upload = Upload::of(attempt, &attached.scope, key, total);
    let mut reader = BundleReader {
        bundle,
        dir: generation_dir.clone(),
        part: 0,
        cur: None,
        cancel,
    };
    let digest = source.offer(&upload, deadline, &mut reader)?;
    sent.write(&generation_dir);
    Ok(Some(digest))
}

/// How long the controller is taken to keep what it was sent. It may evict an entry nobody asks for, and then only
/// sending it again helps the next worker that does.
const RESEND_AFTER: Duration = Duration::from_secs(24 * 60 * 60);
const SENT_NAME: &str = "sent";

/// In a generation's directory: the content the controller has of it, and since when. Unsynced: without it the
/// generation is sent once more.
struct Sent {
    content: [u8; 32],
    at: i64,
}

impl Sent {
    fn read(generation: &Path) -> Option<Sent> {
        let bytes: [u8; 40] = fs::read(generation.join(SENT_NAME)).ok()?.try_into().ok()?;
        let (content, at) = bytes.split_first_chunk()?;
        Some(Sent {
            content: *content,
            at: i64::from_be_bytes(at.try_into().ok()?),
        })
    }

    fn write(&self, generation: &Path) {
        let bytes = [&self.content[..], &self.at.to_be_bytes()].concat();
        let _ = fs::write(generation.join(SENT_NAME), bytes);
    }
}

/// Covers what a listing says but its times: build tools renew those on files they write unchanged, and a generation
/// with older times serves the same. The sources count, because a build of others is what the next job can skip.
fn content_digest(blob: &FilesBlob) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    let path = |hasher: &mut blake3::Hasher, path: &str| {
        hasher.update(&(path.len() as u64).to_be_bytes());
        hasher.update(path.as_bytes());
    };
    hasher.update(&(blob.entries.len() as u64).to_be_bytes());
    for entry in &blob.entries {
        path(&mut hasher, &entry.path);
        hasher.update(&entry.size.to_be_bytes());
        hasher.update(&entry.digest);
        hasher.update(&entry.mode.to_be_bytes());
    }
    hasher.update(&(blob.dirs.len() as u64).to_be_bytes());
    for dir in &blob.dirs {
        path(&mut hasher, &dir.path);
    }
    hasher.update(&(blob.links.len() as u64).to_be_bytes());
    for link in &blob.links {
        path(&mut hasher, &link.path);
        path(&mut hasher, &link.target);
    }
    if let Some(sources) = &blob.basis.sources {
        hasher.update(&sources.tree);
        for file in &sources.files {
            hasher.update(&file.id);
        }
    }
    *hasher.finalize().as_bytes()
}

struct Bundle {
    /// What the generation holds, without the times of it.
    content: [u8; 32],
    head: [u8; STREAM_HEAD],
    manifest: Vec<u8>,
    files: Vec<u8>,
    entries: Vec<FileEntry>,
    payload: u64,
}

impl Bundle {
    fn total(&self) -> Option<u64> {
        (STREAM_HEAD as u64)
            .checked_add(self.manifest.len() as u64)
            .and_then(|total| total.checked_add(self.files.len() as u64))
            .and_then(|total| total.checked_add(self.payload))
            .filter(|total| *total <= MAX_BUNDLE_BYTES)
    }
}

fn bundle_of(generation_dir: &Path) -> Result<Bundle, Miss> {
    let manifest =
        fs::read(generation_dir.join(scope::MANIFEST_NAME)).map_err(|_| Miss::Corrupt)?;
    if manifest.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(Miss::Corrupt);
    }
    let files = fs::read(generation_dir.join(scope::FILES_NAME)).map_err(|_| Miss::Corrupt)?;
    if files.len() as u64 > MAX_FILES_BLOB_BYTES {
        return Err(Miss::Corrupt);
    }
    let blob = FilesBlob::decode(&files)?;
    let content = content_digest(&blob);
    let mut entries = blob.entries;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let payload = entries
        .iter()
        .try_fold(0u64, |total, entry| total.checked_add(entry.size))
        .ok_or(Miss::Corrupt)?;
    let head = head_bytes(manifest.len() as u64, files.len() as u64, payload);
    Ok(Bundle {
        content,
        head,
        manifest,
        files,
        entries,
        payload,
    })
}

fn head_bytes(manifest_len: u64, files_len: u64, payload_len: u64) -> [u8; STREAM_HEAD] {
    let mut head = [0u8; STREAM_HEAD];
    head[..12].copy_from_slice(STREAM_MAGIC);
    head[12] = STREAM_FORMAT;
    head[16..24].copy_from_slice(&manifest_len.to_be_bytes());
    head[24..32].copy_from_slice(&files_len.to_be_bytes());
    head[32..40].copy_from_slice(&payload_len.to_be_bytes());
    head
}

struct BundleReader<'a> {
    bundle: Bundle,
    dir: PathBuf,
    part: usize,
    cur: Option<Cur>,
    cancel: &'a dyn Fn() -> bool,
}

enum Cur {
    Mem(usize, usize),
    File(fs::File, u64),
}

impl BundleReader<'_> {
    fn next_part(&mut self) -> io::Result<bool> {
        self.cur = match self.part {
            part @ 0..=2 => Some(Cur::Mem(part, 0)),
            n => match self.bundle.entries.get(n - 3) {
                Some(entry) => Some(Cur::File(
                    fs::File::open(self.dir.join(&entry.path))?,
                    entry.size,
                )),
                None => None,
            },
        };
        self.part += 1;
        Ok(self.cur.is_some())
    }

    fn mem(&self, part: usize) -> &[u8] {
        match part {
            0 => &self.bundle.head,
            1 => &self.bundle.manifest,
            _ => &self.bundle.files,
        }
    }
}

impl Read for BundleReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if (self.cancel)() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "offer canceled"));
        }
        loop {
            match self.cur.take() {
                None => {
                    if !self.next_part()? {
                        return Ok(0);
                    }
                }
                Some(Cur::Mem(part, at)) => {
                    let bytes = self.mem(part);
                    if at >= bytes.len() {
                        continue;
                    }
                    let n = (bytes.len() - at).min(buf.len());
                    buf[..n].copy_from_slice(&bytes[at..at + n]);
                    self.cur = Some(Cur::Mem(part, at + n));
                    return Ok(n);
                }
                Some(Cur::File(mut file, left)) => {
                    if left == 0 {
                        continue;
                    }
                    let want = left.min(buf.len() as u64) as usize;
                    let read = file.read(&mut buf[..want])?;
                    if read == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "bundle file ended early",
                        ));
                    }
                    self.cur = Some(Cur::File(file, left - read as u64));
                    return Ok(read);
                }
            }
        }
    }
}

fn hex32(id: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    scope::push_hex(&mut out, id);
    out
}

fn unhex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        let hi = text.as_bytes()[i * 2];
        let lo = text.as_bytes()[i * 2 + 1];
        *byte = (hex_nibble(hi)? << 4) | hex_nibble(lo)?;
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Repository, scope and entry.
const ENTRY_DEPTH: u32 = 3;

struct Entry {
    tenant: [u8; 16],
    repo: [u8; 16],
    class: u8,
    trust: u8,
    os: u8,
    arch: u8,
    toolchain: [u8; 32],
    name: String,
    key: String,
}

impl Entry {
    fn of_need(need: &Need) -> Entry {
        Entry {
            tenant: need.tenant,
            repo: need.repo,
            class: need.class,
            trust: need.trust,
            os: need.os,
            arch: need.arch,
            toolchain: need.toolchain,
            name: need.name.clone(),
            key: need.key.clone(),
        }
    }

    fn of_upload(upload: &Upload) -> Entry {
        Entry {
            tenant: upload.tenant,
            repo: upload.repo,
            class: upload.class,
            trust: upload.trust,
            os: upload.os,
            arch: upload.arch,
            toolchain: upload.toolchain,
            name: upload.name.clone(),
            key: upload.key.clone(),
        }
    }

    /// Names the entry without asking whether it is valid.
    fn id(&self) -> [u8; 32] {
        self.digest(Some(&self.key))
    }

    fn family(&self) -> [u8; 32] {
        self.digest(None)
    }

    fn digest(&self, key: Option<&str>) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        for part in [
            &self.tenant[..],
            &self.repo,
            &[self.class, self.trust, self.os, self.arch],
            &self.toolchain,
            self.name.as_bytes(),
        ]
        .into_iter()
        .chain(key.map(str::as_bytes))
        {
            hasher.update(&(part.len() as u64).to_be_bytes());
            hasher.update(part);
        }
        *hasher.finalize().as_bytes()
    }

    fn stored(&self, root: &Path) -> Option<u64> {
        let entry = self.dir(root).ok()?;
        let id = read_current(&entry)?;
        let mut file = fs::File::open(bundle_path(&entry, &id)).ok()?;
        let size = file.metadata().ok()?.len();
        (!outdated(&mut file).ok()?).then_some(size)
    }

    fn dir(&self, root: &Path) -> Result<PathBuf, Refusal> {
        if self.key.is_empty() || self.key.len() > attach::MAX_KEY_BYTES {
            return Err(Refusal::WrongScope);
        }
        let platform = platform_of(self.os, self.arch).ok_or(Refusal::WrongScope)?;
        let tenant = TenantId::from_bytes(self.tenant).map_err(|_| Refusal::WrongScope)?;
        let repo = RepoId::from_bytes(self.repo).map_err(|_| Refusal::WrongScope)?;
        let class = Class::from_u8(self.class).ok_or(Refusal::WrongScope)?;
        let trust = Trust::from_u8(self.trust).ok_or(Refusal::WrongScope)?;
        let scope = Scope::new(
            tenant,
            repo,
            class,
            trust,
            platform,
            self.toolchain,
            &self.name,
        )
        .map_err(|_| Refusal::WrongScope)?;
        // The controller's own copies lie below their repository, which is what a tenant's eviction walks.
        Ok(scope.entry_dir(&root.join(repo.to_string()), &self.key))
    }
}

fn read_current(entry: &Path) -> Option<[u8; 32]> {
    let raw = fs::read_to_string(entry.join(scope::CURRENT_NAME)).ok()?;
    unhex32(raw.trim())
}

/// Whether no worker takes this bundle any more. As long as it counted as there, nobody would be asked for another.
fn outdated(file: &mut fs::File) -> io::Result<bool> {
    let mut head = [0u8; STREAM_MAGIC.len() + 1];
    Ok(match file.read_exact(&mut head) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => false,
        read => {
            read?;
            head.starts_with(STREAM_MAGIC) && head[STREAM_MAGIC.len()] != STREAM_FORMAT
        }
    })
}

fn bundle_path(entry: &Path, id: &[u8; 32]) -> PathBuf {
    entry.join(format!("{}.bundle", hex32(id)))
}

pub struct Serving {
    file: fs::File,
    plan: Grant,
    hasher: blake3::Hasher,
    offset: u64,
}

impl Serving {
    pub fn open(store_root: &Path, need: &Need) -> Result<Serving, Refusal> {
        let entry = Entry::of_need(need).dir(store_root)?;
        let id = read_current(&entry).ok_or(Refusal::NoBundle)?;
        let mut file = fs::File::open(bundle_path(&entry, &id)).map_err(|_| Refusal::NoBundle)?;
        if outdated(&mut file).map_err(|_| Refusal::Store)? {
            return Err(Refusal::NoBundle);
        }
        let total = file.metadata().map_err(|_| Refusal::Store)?.len();
        if total > MAX_BUNDLE_BYTES {
            return Err(Refusal::Store);
        }
        let requested = need.offset.min(total);
        let (offset, prefix, hasher) = if requested == 0 || requested > MAX_RESUME_HASH {
            (0, empty_digest(), blake3::Hasher::new())
        } else {
            let hasher = hash_prefix(&mut file, requested).map_err(|_| Refusal::Store)?;
            let prefix = *hasher.clone().finalize().as_bytes();
            if prefix == need.have {
                (requested, prefix, hasher)
            } else {
                (0, empty_digest(), blake3::Hasher::new())
            }
        };
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| Refusal::Store)?;
        crate::gc::touch(&entry);
        Ok(Serving {
            file,
            plan: Grant {
                attempt: need.attempt,
                total,
                offset,
                prefix,
                digest: id,
            },
            hasher,
            offset,
        })
    }

    pub fn plan(&self) -> Grant {
        self.plan
    }

    pub fn next_chunk(&mut self) -> Result<Option<Chunk>, Refusal> {
        let mut chunk = Chunk {
            attempt: self.plan.attempt,
            offset: 0,
            bytes: Vec::new(),
            prefix: [0; 32],
        };
        Ok(self.next_chunk_into(&mut chunk)?.then_some(chunk))
    }

    pub fn next_chunk_into(&mut self, chunk: &mut Chunk) -> Result<bool, Refusal> {
        if self.offset >= self.plan.total {
            return Ok(false);
        }
        let remaining = usize::try_from(self.plan.total - self.offset).unwrap_or(usize::MAX);
        let want = CHUNK_BYTES.min(remaining);
        chunk.bytes.resize(want, 0);
        let read = loop {
            match self.file.read(&mut chunk.bytes[..want]) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => break other.map_err(|_| Refusal::Store)?,
            }
        };
        if read == 0 {
            return Err(Refusal::Store);
        }
        chunk.bytes.truncate(read);
        chunk.attempt = self.plan.attempt;
        chunk.offset = self.offset;
        self.hasher.update(&chunk.bytes);
        self.offset += read as u64;
        chunk.prefix = *self.hasher.clone().finalize().as_bytes();
        Ok(true)
    }
}

/// How much a copy that fell behind may write at once to be on time again.
const ARREARS: u64 = 768 << 10;

/// Spreads what the controller writes of all copies over time. The store mostly shares its file system with other
/// programs, and there a burst of unwritten pages holds up every sync.
pub struct Pace {
    bytes_per_sec: u64,
    free_at: Mutex<Option<Instant>>,
}

impl Default for Pace {
    fn default() -> Pace {
        Pace::new(20 << 20)
    }
}

impl Pace {
    pub const fn new(bytes_per_sec: u64) -> Pace {
        Pace {
            bytes_per_sec,
            free_at: Mutex::new(None),
        }
    }

    /// How long so many bytes take when nothing else is written.
    pub fn takes(&self, bytes: u64) -> Duration {
        Duration::from_secs_f64(bytes as f64 / self.bytes_per_sec.max(1) as f64)
    }

    /// Returns once `bytes` may follow what was written before.
    pub fn wait(&self, bytes: u64) {
        let now = Instant::now();
        std::thread::sleep(self.due(bytes, now).saturating_duration_since(now));
    }

    /// Counted from when the last bytes were due and not from when somebody came to ask: a thread that wakes up late
    /// would otherwise lose that time with every piece.
    fn due(&self, bytes: u64, now: Instant) -> Instant {
        let earliest = now.checked_sub(self.takes(ARREARS)).unwrap_or(now);
        let mut free_at = self.free_at.lock().unwrap_or_else(|p| p.into_inner());
        let due = free_at.map_or(now, |at| at.max(earliest));
        *free_at = Some(due + self.takes(bytes));
        due
    }
}

pub struct Receiving {
    _lock: lease::WriteLock,
    file: fs::File,
    part: PathBuf,
    entry: PathBuf,
    total: u64,
    offset: u64,
    /// How far the disk has it.
    written: u64,
    hasher: blake3::Hasher,
    done: bool,
}

impl Drop for Receiving {
    fn drop(&mut self) {
        if !self.done {
            let _ = fs::remove_file(&self.part);
        }
    }
}

impl Receiving {
    /// `budget_bytes` is the store's own budget: a bundle past [`max_bundle_bytes`] of it is refused up front
    /// rather than accepted and then evicted last-to-first with everything else.
    pub fn begin(
        store_root: &Path,
        upload: &Upload,
        budget_bytes: u64,
    ) -> Result<Receiving, Refusal> {
        let entry = Entry::of_upload(upload).dir(store_root)?;
        if upload.total > max_bundle_bytes(budget_bytes) {
            return Err(Refusal::TooLarge);
        }
        if publish::short_of_space(publish::free_bytes(store_root), upload.total) {
            return Err(Refusal::TooLarge);
        }
        let Some(lock) = lease::WriteLock::acquire(&entry).map_err(|_| Refusal::Store)? else {
            return Err(Refusal::Busy);
        };
        let name = format!("offer-{:032x}.part", u128::from_be_bytes(upload.attempt));
        let part = entry.join(scope::WRITING_NAME).join(name);
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&part)
            .map_err(|_| Refusal::Store)?;
        Ok(Receiving {
            _lock: lock,
            file,
            part,
            entry,
            total: upload.total,
            offset: 0,
            written: 0,
            hasher: blake3::Hasher::new(),
            done: false,
        })
    }

    /// Returns once the disk has what was pushed, without a commit of the file system. Refuses the rest when other writers
    /// have taken the room it needs.
    pub fn write_back(&mut self) -> Result<(), Refusal> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let range = |at: u64| i64::try_from(at).unwrap_or(i64::MAX);
            // SAFETY: the descriptor is open for as long as `self.file` is borrowed, and the call takes no pointers.
            let failed = unsafe {
                libc::sync_file_range(
                    self.file.as_raw_fd(),
                    range(self.written),
                    range(self.offset - self.written),
                    libc::SYNC_FILE_RANGE_WAIT_BEFORE
                        | libc::SYNC_FILE_RANGE_WRITE
                        | libc::SYNC_FILE_RANGE_WAIT_AFTER,
                ) != 0
            };
            // The kernel tells a descriptor of a failed write once, so the sync at the end would succeed after this one.
            // Where the call is not supported, the pages wait for that sync.
            if failed
                && !matches!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::ENOSYS | libc::EINVAL | libc::ESPIPE | libc::EOPNOTSUPP)
                )
            {
                return Err(Refusal::Store);
            }
        }
        self.written = self.offset;
        if publish::short_of_space(publish::free_bytes(&self.entry), self.total - self.offset) {
            return Err(Refusal::TooLarge);
        }
        Ok(())
    }

    pub fn grant(&self, upload: &Upload) -> Grant {
        Grant {
            attempt: upload.attempt,
            total: self.total,
            offset: self.offset,
            prefix: empty_digest(),
            digest: [0; 32],
        }
    }

    pub fn push(&mut self, offset: u64, bytes: &[u8]) -> Result<(), Refusal> {
        if offset != self.offset || bytes.len() > MAX_CHUNK_BYTES {
            return Err(Refusal::Store);
        }
        let next = self
            .offset
            .checked_add(bytes.len() as u64)
            .ok_or(Refusal::TooLarge)?;
        if next > self.total {
            return Err(Refusal::Store);
        }
        self.file.write_all(bytes).map_err(|_| Refusal::Store)?;
        self.hasher.update(bytes);
        self.offset = next;
        Ok(())
    }

    pub fn end(&mut self, digest: [u8; 32]) -> Result<(), Refusal> {
        if self.offset != self.total || self.hasher.finalize().as_bytes() != &digest {
            return Err(Refusal::Store);
        }
        self.file.sync_all().map_err(|_| Refusal::Store)?;
        let previous = read_current(&self.entry).filter(|id| *id != digest);
        fs::rename(&self.part, bundle_path(&self.entry, &digest)).map_err(|_| Refusal::Store)?;
        self.done = true;
        publish::sync_dir(&self.entry).map_err(|_| Refusal::Store)?;
        let tmp = self.entry.join(publish::CURRENT_TMP);
        publish::write_synced(&tmp, hex32(&digest).as_bytes()).map_err(|_| Refusal::Store)?;
        fs::rename(&tmp, self.entry.join(scope::CURRENT_NAME)).map_err(|_| Refusal::Store)?;
        publish::sync_dir(&self.entry).map_err(|_| Refusal::Store)?;
        if let Some(previous) = previous {
            let _ = fs::remove_file(bundle_path(&self.entry, &previous));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoreSweep {
    pub entries: u64,
    pub bytes: u64,
    /// What each repository's entries keep after the pass, for the tenant accounting; repositories whose directory is
    /// not a repository id are left out. Only a `complete` walk makes these totals.
    pub repos: Vec<(RepoId, u64)>,
    /// The walk reached every directory of the store: false when it stopped at `max_entries` or could not read a directory.
    pub complete: bool,
    pub bundles_removed: u64,
    pub parts_removed: u64,
    pub entries_evicted: u64,
    pub bytes_freed: u64,
    pub errors: u64,
}

pub fn sweep_store(root: &Path, budget_bytes: u64, max_entries: u64, now_ms: i64) -> StoreSweep {
    let mut out = StoreSweep {
        complete: true,
        ..StoreSweep::default()
    };
    let mut kept: Vec<(i64, u64, PathBuf)> = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0u32)];
    while let Some((dir, depth)) = stack.pop() {
        if out.entries >= max_entries {
            out.complete = false;
            break;
        }
        if depth == ENTRY_DEPTH {
            out.entries += 1;
            if lease::writing_lock_live(&dir) {
                continue;
            }
            if let Some(entry) = sweep_entry(&dir, now_ms, &mut out) {
                kept.push(entry);
            }
            continue;
        }
        let children = match fs::read_dir(&dir) {
            Ok(children) => children,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                out.complete = false;
                continue;
            }
        };
        for child in children.flatten() {
            if child.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push((child.path(), depth + 1));
            }
        }
    }
    let repo_of = |entry: &Path| {
        entry
            .strip_prefix(root)
            .ok()
            .and_then(|rel| rel.components().next())
            .and_then(|first| first.as_os_str().to_str())
            .and_then(|name| name.parse::<RepoId>().ok())
    };
    let mut per_repo: HashMap<RepoId, u64> = HashMap::new();
    for (_, bytes, entry) in &kept {
        if let Some(repo) = repo_of(entry) {
            let held = per_repo.entry(repo).or_insert(0);
            *held = held.saturating_add(*bytes);
        }
    }
    let mut total = kept
        .iter()
        .fold(0u64, |sum, (_, bytes, _)| sum.saturating_add(*bytes));
    if total > budget_bytes {
        // An entry bigger than the whole budget goes first: kept for last it would outlive every entry that fits,
        // and still be evicted, so the sweep would empty the store to no end.
        kept.sort_unstable_by_key(|(used, bytes, _)| (*bytes <= budget_bytes, *used));
        for (_, bytes, entry) in kept {
            if total <= budget_bytes {
                break;
            }
            if lease::writing_lock_live(&entry) {
                continue;
            }
            match fs::remove_dir_all(&entry) {
                Ok(()) => {
                    out.entries_evicted += 1;
                    out.bytes_freed = out.bytes_freed.saturating_add(bytes);
                    total = total.saturating_sub(bytes);
                    if let Some(held) = repo_of(&entry).and_then(|repo| per_repo.get_mut(&repo)) {
                        *held = held.saturating_sub(bytes);
                    }
                }
                Err(_) => out.errors += 1,
            }
        }
    }
    out.bytes = total;
    out.repos = per_repo.into_iter().collect();
    out
}

/// What a tenant-scoped eviction removed: whole entries of the named repositories, least recently served first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Evicted {
    pub entries: u64,
    pub bytes: u64,
    pub errors: u64,
    /// The walk reached every entry of the named repositories: false when it stopped at `max_entries`.
    pub complete: bool,
}

/// Evict the entries of `repos` from the store, least recently served first, until they keep at most
/// `keep_bytes`. A serve touches the entry's `current`, so its mtime is the last time a worker fetched the bundle
/// and the entry that answered longest ago goes first — the bundle least likely to be needed again. The order is
/// the byte budget's ([`sweep_store`]); what differs is the scope: one tenant's repositories, which the tenant's
/// own policy reached, rather than every tenant's because the whole store is over its budget.
///
/// An entry with a live upload is a transfer in flight and is left alone: the push's staging and its lock live
/// under it, and removing them would fail a worker's transfer mid-stream. A serve is not a pin — a reader holds
/// the bundle's descriptor open, so unlinking the directory takes the entry out of the store while the transfer
/// that already opened it finishes from its own descriptor.
pub fn evict_repos(root: &Path, repos: &[RepoId], keep_bytes: u64, max_entries: u64) -> Evicted {
    let mut out = Evicted {
        complete: true,
        ..Evicted::default()
    };
    let mut candidates: Vec<(i64, u64, PathBuf)> = Vec::new();
    for repo in repos {
        let mut stack = vec![(root.join(repo.to_string()), 1u32)];
        while let Some((dir, depth)) = stack.pop() {
            if candidates.len() as u64 >= max_entries {
                out.complete = false;
                break;
            }
            if depth == ENTRY_DEPTH {
                if lease::writing_lock_live(&dir) {
                    continue;
                }
                let Some(id) = read_current(&dir) else {
                    continue;
                };
                let Ok(meta) = fs::metadata(bundle_path(&dir, &id)) else {
                    continue;
                };
                let used = fs::metadata(dir.join(scope::CURRENT_NAME))
                    .map(|m| mtime_ms(&m))
                    .unwrap_or(0);
                candidates.push((used, meta.len(), dir));
                continue;
            }
            match fs::read_dir(&dir) {
                Ok(children) => {
                    for child in children.flatten() {
                        if child.file_type().is_ok_and(|t| t.is_dir()) {
                            stack.push((child.path(), depth + 1));
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => out.errors += 1,
            }
        }
    }
    let mut held = candidates
        .iter()
        .fold(0u64, |sum, (_, bytes, _)| sum.saturating_add(*bytes));
    if held <= keep_bytes {
        return out;
    }
    candidates.sort_unstable_by_key(|(used, _, _)| *used);
    for (_, bytes, entry) in candidates {
        if held <= keep_bytes {
            break;
        }
        if lease::writing_lock_live(&entry) {
            continue;
        }
        match fs::remove_dir_all(&entry) {
            Ok(()) => {
                out.entries += 1;
                out.bytes = out.bytes.saturating_add(bytes);
                held = held.saturating_sub(bytes);
            }
            Err(_) => out.errors += 1,
        }
    }
    out
}

fn mtime_ms(m: &fs::Metadata) -> i64 {
    m.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_millis() as i64)
}

fn sweep_entry(entry: &Path, now_ms: i64, out: &mut StoreSweep) -> Option<(i64, u64, PathBuf)> {
    let stale_ms = STALE_UPLOAD.as_millis() as i64;
    let mtime_ms = |m: &fs::Metadata| {
        m.modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_millis() as i64)
    };
    if let Ok(parts) = fs::read_dir(entry.join(scope::WRITING_NAME)) {
        for part in parts.flatten() {
            let name = part.file_name();
            let is_part = name.to_str().is_some_and(|n| n.ends_with(".part"));
            if is_part
                && part
                    .metadata()
                    .is_ok_and(|m| mtime_ms(&m) + stale_ms <= now_ms)
            {
                match fs::remove_file(part.path()) {
                    Ok(()) => out.parts_removed += 1,
                    Err(_) => out.errors += 1,
                }
            }
        }
    }
    let current = read_current(entry);
    let mut kept = None;
    for child in fs::read_dir(entry).ok()?.flatten() {
        let name = child.file_name();
        let Some(id) = name
            .to_str()
            .and_then(|n| n.strip_suffix(".bundle"))
            .and_then(unhex32)
        else {
            continue;
        };
        let Ok(meta) = child.metadata() else {
            continue;
        };
        if Some(id) == current {
            kept = Some(meta.len());
            continue;
        }
        match fs::remove_file(child.path()) {
            Ok(()) => {
                out.bundles_removed += 1;
                out.bytes_freed = out.bytes_freed.saturating_add(meta.len());
            }
            Err(_) => out.errors += 1,
        }
    }
    let used = fs::metadata(entry.join(scope::CURRENT_NAME))
        .map(|m| mtime_ms(&m))
        .unwrap_or(0);
    match kept {
        Some(bytes) => Some((used, bytes, entry.to_path_buf())),
        None => {
            let _ = fs::remove_dir_all(entry);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_codes_round_trip_and_nothing_new_decodes() {
        for code in [1u8, 2, 3, 4, 5, 6, 7] {
            let refusal = Refusal::from_code(code).unwrap();
            assert_eq!(refusal.code(), code);
        }
        for code in [0u8, 8, 255] {
            assert!(Refusal::from_code(code).is_none());
        }
    }

    #[test]
    fn a_copy_keeps_its_rate_when_every_wait_ends_late_and_makes_up_for_no_more_than_its_arrears() {
        const PIECE: u64 = 192 << 10;
        let (pace, start) = (Pace::default(), Instant::now());
        let (mut now, late) = (start, Duration::from_millis(5));
        for _ in 0..100 {
            now = pace.due(PIECE, now).max(now) + late;
        }
        assert!(now - start < pace.takes(99 * PIECE) + 2 * late);

        now += Duration::from_secs(60);
        let at_once = (0..100).take_while(|_| pace.due(PIECE, now) <= now).count() as u64;
        assert_eq!(at_once, ARREARS / PIECE + 1);
    }

    #[test]
    fn stream_head_is_big_endian_and_zero_reserved() {
        let head = head_bytes(1, 2, 3);
        assert_eq!(&head[..12], STREAM_MAGIC);
        assert_eq!(head[12], STREAM_FORMAT);
        assert_eq!(&head[13..16], &[0, 0, 0]);
        assert_eq!(u64_at(&head, 16), 1);
        assert_eq!(u64_at(&head, 24), 2);
        assert_eq!(u64_at(&head, 32), 3);
    }

    #[test]
    fn bundle_ids_hex_encode_to_the_lower_case_names_the_store_uses() {
        let mut id = [0u8; 32];
        id[0] = 0x0f;
        id[1] = 0xa5;
        id[31] = 0xff;
        let text = hex32(&id);
        assert_eq!(text.len(), 64);
        assert!(text.starts_with("0fa5000000"));
        assert!(text.ends_with("00ff"));
        assert_eq!(unhex32(&text), Some(id));
    }

    #[test]
    fn bundle_ids_round_trip_through_hex() {
        let id = *blake3::hash(b"bundle").as_bytes();
        assert_eq!(unhex32(&hex32(&id)), Some(id));
        assert!(unhex32("nope").is_none());
        assert!(unhex32(&"z".repeat(64)).is_none());
    }
}
