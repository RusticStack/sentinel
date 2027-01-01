//! ```text
//! objects/<tenant>/<hex[0..2]>/<hex-digest>        committed objects
//! manifests/<tenant>/<kind>/<name-hash>/<version>  manifest files
//! tmp/<unique>                                     staging, never committed
//! ```
//! Files are fsynced and renamed before their row commits, so a crash leaves only orphans.
//! Object bytes go only through [`Objects::discard`] or [`Objects::unlink`], which skip any digest
//! that a live stage or reader pins or a committed row names.

mod manifests;
mod pins;
mod quota;
mod reading;
mod reclaim;
mod recovery;
mod staging;
mod uploads;

use std::{
    collections::{HashMap, HashSet},
    fmt,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

use sentinel_core::{RepoId, TenantId, UploadId};

use crate::{Error, Result, space::Admission};

pub use manifests::{
    Entry, Kind, MAX_ENTRY_PATH, MAX_MANIFEST_ENTRIES, MAX_MANIFEST_NAME, Manifest, StagedManifest,
    valid_entry_path,
};
pub use pins::ObjectPins;
pub use reading::{Meta, Reader};
pub use reclaim::{
    Doomed, FILE_ORPHAN_GRACE_MS, MAX_LEASE_TTL_MS, RECLAIM_CANDIDATES, Reclaimed,
    UNREFERENCED_GRACE_MS,
};
pub use recovery::{Corrupt, Recovery};
pub use staging::{Expect, Staged, Staging};
pub use uploads::{
    ChunkWritten, MAX_UPLOAD_BYTES, MAX_UPLOAD_RANGES, MAX_UPLOAD_TTL_MS, SealPlan, StagedUpload,
    Touch, UploadSession, UploadState, UploadStatus,
};

use pins::Pins;
use uploads::InFlight;

pub const OBJECTS_DIR: &str = "objects";
pub const MANIFESTS_DIR: &str = "manifests";
pub const TMP_DIR: &str = "tmp";
pub const INCOMING_DIR: &str = "incoming";
const CHUNK: usize = 128 << 10;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest([u8; 32]);

impl Digest {
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn from_bytes(bytes: [u8; 32]) -> Digest {
        Digest(bytes)
    }
    pub fn parse(hex: &str) -> Result<Digest> {
        if hex.len() != 64 {
            return Err(Error::InvalidInput("digest"));
        }
        let mut bytes = [0u8; 32];
        for (i, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let hi = (pair[0] as char)
                .to_digit(16)
                .ok_or(Error::InvalidInput("digest"))?;
            let lo = (pair[1] as char)
                .to_digit(16)
                .ok_or(Error::InvalidInput("digest"))?;
            bytes[i] = ((hi << 4) | lo) as u8;
        }
        Ok(Digest(bytes))
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&blake3::Hash::from_bytes(self.0).to_hex())
    }
}
impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

pub struct Objects {
    root: PathBuf,
    durable_dirs: Mutex<HashSet<PathBuf>>,
    tmp_seq: AtomicU64,
    pins: Pins,
    in_flight: InFlight,
    sweep_cursor: Mutex<Option<String>>,
    admission: OnceLock<Arc<Admission>>,
    deployment: Mutex<crate::retention::Deployment>,
    maintenance: Mutex<()>,
    backups: OnceLock<Arc<dyn crate::backup::Control>>,
    shared_cache: Mutex<Option<Arc<HashMap<RepoId, u64>>>>,
}

pub fn manifest_relpath(tenant: TenantId, kind: u8, name: &[u8], version: u64) -> PathBuf {
    PathBuf::from(MANIFESTS_DIR)
        .join(tenant.to_string())
        .join(kind.to_string())
        .join(blake3::hash(name).to_hex().to_string())
        .join(version.to_string())
}

pub fn object_relpath(tenant: TenantId, digest: &Digest) -> PathBuf {
    let hex = digest.to_string();
    PathBuf::from(OBJECTS_DIR)
        .join(tenant.to_string())
        .join(&hex[..2])
        .join(hex)
}

impl Objects {
    pub fn open(root: impl Into<PathBuf>) -> Result<Objects> {
        let root = root.into();
        for dir in [OBJECTS_DIR, MANIFESTS_DIR, TMP_DIR, INCOMING_DIR] {
            fs::create_dir_all(root.join(dir))?;
        }
        sync_dir(&root)?;
        Ok(Objects {
            root,
            durable_dirs: Mutex::new(HashSet::new()),
            tmp_seq: AtomicU64::new(0),
            pins: Arc::new(Mutex::new(HashMap::new())),
            in_flight: InFlight::default(),
            sweep_cursor: Mutex::new(None),
            admission: OnceLock::new(),
            deployment: Mutex::new(crate::retention::Deployment::default()),
            maintenance: Mutex::new(()),
            backups: OnceLock::new(),
            shared_cache: Mutex::new(None),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn try_maintenance(&self) -> Option<std::sync::MutexGuard<'_, ()>> {
        match self.maintenance.try_lock() {
            Ok(guard) => Some(guard),
            Err(std::sync::TryLockError::Poisoned(p)) => Some(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    pub fn hold_maintenance(&self) -> std::sync::MutexGuard<'_, ()> {
        self.maintenance.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn set_backups(&self, backups: Arc<dyn crate::backup::Control>) {
        let _ = self.backups.set(backups);
    }

    pub fn backups(&self) -> Option<&Arc<dyn crate::backup::Control>> {
        self.backups.get()
    }

    /// What each repository holds in the shared cache, as a complete walk of it found.
    pub fn set_shared_cache(&self, repos: Vec<(RepoId, u64)>) {
        *self.shared_cache.lock().unwrap_or_else(|p| p.into_inner()) =
            Some(Arc::new(repos.into_iter().collect()));
    }

    /// None until the cache was walked once. A repository that is not named holds nothing.
    pub fn shared_cache(&self) -> Option<Arc<HashMap<RepoId, u64>>> {
        self.shared_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn set_admission(&self, admission: Arc<Admission>) {
        let _ = self.admission.set(admission);
    }

    pub fn admission(&self) -> Option<&Arc<Admission>> {
        self.admission.get()
    }

    fn objects_root(&self) -> PathBuf {
        self.root.join(OBJECTS_DIR)
    }

    fn manifests_root(&self) -> PathBuf {
        self.root.join(MANIFESTS_DIR)
    }

    fn tmp(&self) -> PathBuf {
        let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        self.root
            .join(TMP_DIR)
            .join(format!("{:x}.{}.part", std::process::id(), seq))
    }

    fn object_path(&self, tenant: TenantId, digest: &Digest) -> PathBuf {
        let hex = digest.to_string();
        self.objects_root()
            .join(tenant.to_string())
            .join(&hex[..2])
            .join(&hex)
    }

    fn manifest_path(&self, tenant: TenantId, kind: Kind, name: &[u8], version: u64) -> PathBuf {
        self.root
            .join(manifest_relpath(tenant, kind.code(), name, version))
    }

    fn upload_path(&self, upload: UploadId) -> PathBuf {
        self.root.join(INCOMING_DIR).join(upload.to_string())
    }

    fn ensure_dir(&self, dir: &Path) -> Result<()> {
        {
            let known = self.durable_dirs.lock().unwrap_or_else(|p| p.into_inner());
            if known.contains(dir) {
                return Ok(());
            }
        }
        fs::create_dir_all(dir)?;
        let mut known = self.durable_dirs.lock().unwrap_or_else(|p| p.into_inner());
        let mut at = Some(dir);
        while let Some(d) = at {
            if !d.starts_with(&self.root) || !known.insert(d.to_path_buf()) {
                break;
            }
            if let Err(e) = sync_dir(d) {
                self.doubt(&mut known, dir);
                return Err(e);
            }
            at = d.parent();
        }
        Ok(())
    }

    /// After a failed sync: nothing up to the root counts as durable until it was synced again.
    fn doubt(&self, known: &mut HashSet<PathBuf>, dir: &Path) {
        for d in dir.ancestors().take_while(|d| d.starts_with(&self.root)) {
            known.remove(d);
        }
    }

    /// Syncs the directory an object was just moved to. The object is found there from now on, so after a failure the
    /// next one to look for it syncs the directory first.
    fn sync_placed(&self, dir: &Path) -> Result<()> {
        sync_dir(dir).inspect_err(|_| {
            let mut known = self.durable_dirs.lock().unwrap_or_else(|p| p.into_inner());
            self.doubt(&mut known, dir);
        })
    }
}

pub(crate) fn tenant_from(bytes: Vec<u8>) -> Result<TenantId> {
    TenantId::from_bytes(
        <[u8; 16]>::try_from(bytes.as_slice()).map_err(|_| Error::Corrupt("tenant id"))?,
    )
    .map_err(|_| Error::Corrupt("tenant id"))
}

/// Writes the first `len` bytes of `from` to `to` again. Not `io::copy`: on some file systems that shares the blocks of
/// the source, and the caller writes anew because those may never have reached the disk.
pub(crate) fn rewrite(from: &mut File, to: &mut File, len: u64) -> std::io::Result<()> {
    let mut buf = vec![0u8; CHUNK];
    let mut left = len;
    while left > 0 {
        let want = left.min(CHUNK as u64) as usize;
        from.read_exact(&mut buf[..want])?;
        to.write_all(&buf[..want])?;
        left -= want as u64;
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}
#[cfg(not(unix))]
pub(crate) fn sync_dir(_dir: &Path) -> Result<()> {
    Ok(())
}
