use std::{
    collections::HashSet,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{TenantId, UnixMillis};
use sentinel_protocol::binary;

use super::{Digest, Objects, sync_dir};
use crate::{Error, Result, space::Admission};

const MANIFEST_FORMAT: u16 = 1;
const MANIFEST_MAGIC: &[u8; 4] = b"SNMF";
pub const MAX_MANIFEST_ENTRIES: usize = 65_536;
pub const MAX_ENTRY_PATH: usize = 1024;
pub const MAX_MANIFEST_NAME: usize = 255;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Artifact = 0,
    Cache = 1,
}

impl Kind {
    pub(super) fn code(self) -> u8 {
        self as u8
    }
    pub(super) fn from_code(code: u8) -> Result<Kind> {
        match code {
            0 => Ok(Kind::Artifact),
            1 => Ok(Kind::Cache),
            _ => Err(Error::Corrupt("manifest kind")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub digest: Digest,
    pub len: u64,
    pub mode: u32,
}

#[derive(Clone, Debug)]
pub struct Manifest {
    pub version: u64,
    pub digest: Digest,
    pub payload_len: u64,
    pub created_ms: UnixMillis,
    pub entries: Vec<Entry>,
}

impl Objects {
    /// [`Objects::stage_manifest`] and [`Objects::commit_staged_manifest`] in one call, for a caller whose
    /// transaction may wait for the disk.
    pub fn commit_manifest(
        &self,
        tx: &Transaction<'_>,
        tenant: TenantId,
        kind: Kind,
        name: &str,
        entries: &[Entry],
    ) -> Result<u64> {
        let staged = self.stage_manifest(tenant, kind, name, entries)?;
        self.commit_staged_manifest(tx, staged)
    }

    /// Validates a manifest and writes and syncs its file, all before the transaction that records it, so the
    /// store's only writer never waits for that I/O. The file is removed again if the manifest is never committed.
    pub fn stage_manifest(
        &self,
        tenant: TenantId,
        kind: Kind,
        name: &str,
        entries: &[Entry],
    ) -> Result<StagedManifest> {
        if name.is_empty() || name.len() > MAX_MANIFEST_NAME {
            return Err(Error::InvalidInput("manifest name"));
        }
        if entries.len() > MAX_MANIFEST_ENTRIES {
            return Err(Error::InvalidInput("manifest entries"));
        }
        let mut seen: HashSet<&str> = HashSet::with_capacity(entries.len());
        for entry in entries {
            if !valid_entry_path(&entry.path) {
                return Err(Error::InvalidInput("entry path"));
            }
            if !seen.insert(entry.path.as_str()) {
                return Err(Error::InvalidInput("duplicate entry path"));
            }
        }
        // A path that is also a directory of another entry would fail an extract halfway.
        for entry in entries {
            let mut end = 0;
            while let Some(slash) = entry.path[end..].find('/') {
                end += slash;
                if seen.contains(&entry.path[..end]) {
                    return Err(Error::InvalidInput("entry path is also a directory"));
                }
                end += 1;
            }
        }
        let body = encode_manifest(kind, name, entries);
        let _charge = match self.admission.get() {
            Some(admission) => {
                admission.admit(tenant, body.len() as u64)?;
                Some(Charge {
                    admission: Arc::clone(admission),
                    tenant,
                    bytes: body.len() as u64,
                })
            }
            None => None,
        };
        let first = self.manifest_path(tenant, kind, name.as_bytes(), 1);
        let dir = first.parent().expect("manifest path has a parent");
        self.ensure_dir(dir)?;
        let mut version = newest_version(dir)? + 1;
        let (mut file, path) = loop {
            let path = dir.join(version.to_string());
            match OpenOptions::new().create_new(true).write(true).open(&path) {
                Ok(file) => break (file, path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => version += 1,
                Err(e) => return Err(Error::Io(e)),
            }
        };
        let staged = StagedManifest {
            tenant,
            kind,
            name: name.to_owned(),
            version,
            digest: Digest(*blake3::hash(&body).as_bytes()),
            refs: entries.iter().map(|e| (e.digest, e.len)).collect(),
            path,
            committed: false,
        };
        file.write_all(&body).and_then(|()| file.sync_data())?;
        sync_dir(dir)?;
        Ok(staged)
    }

    /// Records a staged manifest under the next version of its name; every object it lists must be committed.
    pub fn commit_staged_manifest(
        &self,
        tx: &Transaction<'_>,
        mut staged: StagedManifest,
    ) -> Result<u64> {
        let (tenant, kind) = (staged.tenant, staged.kind.code() as i64);
        let mut payload_len = 0u64;
        let mut stored = tx.prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM objects
                WHERE tenant_id = ?1 AND digest = ?2 AND len = ?3)",
        )?;
        for (digest, len) in &staged.refs {
            let committed: bool = stored.query_row(
                (
                    tenant.as_bytes().as_slice(),
                    digest.as_bytes().as_slice(),
                    *len as i64,
                ),
                |row| row.get(0),
            )?;
            if !committed {
                return Err(Error::InvalidInput("uncommitted object"));
            }
            payload_len = payload_len.saturating_add(*len);
        }
        let newest = tx
            .prepare_cached(
                "SELECT COALESCE(MAX(version), 0) FROM manifests
             WHERE tenant_id = ?1 AND kind = ?2 AND name = ?3",
            )?
            .query_row(
                (tenant.as_bytes().as_slice(), kind, staged.name.as_bytes()),
                |row| row.get::<_, i64>(0),
            )? as u64;
        if staged.version <= newest {
            staged.renumber(newest + 1)?;
        } else if !staged.path.try_exists()? {
            return Err(Error::Corrupt("manifest missing"));
        }
        let version = staged.version as i64;
        tx.prepare_cached("INSERT INTO manifests(tenant_id, kind, name, version, digest, entries, payload_len, created_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)")?.execute(
            (
                tenant.as_bytes().as_slice(),
                kind,
                staged.name.as_bytes(),
                version,
                staged.digest.as_bytes().as_slice(),
                staged.refs.len() as i64,
                payload_len as i64,
                UnixMillis::now().0,
            ),
        )?;
        let mut ref_stmt = tx.prepare_cached(
            "INSERT OR IGNORE INTO manifest_refs(tenant_id, kind, name, version, digest)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for (digest, _) in &staged.refs {
            ref_stmt.execute(params![
                tenant.as_bytes().as_slice(),
                kind,
                staged.name.as_bytes(),
                version,
                digest.as_bytes().as_slice(),
            ])?;
        }
        staged.committed = true;
        Ok(staged.version)
    }

    pub fn manifest(
        &self,
        conn: &Connection,
        tenant: TenantId,
        kind: Kind,
        name: &str,
        version: Option<u64>,
    ) -> Result<Manifest> {
        let (version, digest, payload_len, created_ms) = match version {
            Some(version) => conn
                .prepare_cached(
                    "SELECT version, digest, payload_len, created_ms FROM manifests
                     WHERE tenant_id = ?1 AND kind = ?2 AND name = ?3 AND version = ?4",
                )?
                .query_row(
                    (
                        tenant.as_bytes().as_slice(),
                        kind.code() as i64,
                        name.as_bytes(),
                        version as i64,
                    ),
                    manifest_row,
                )
                .optional()?,
            None => conn
                .prepare_cached(
                    "SELECT version, digest, payload_len, created_ms FROM manifests
                     WHERE tenant_id = ?1 AND kind = ?2 AND name = ?3
                     ORDER BY version DESC LIMIT 1",
                )?
                .query_row(
                    (
                        tenant.as_bytes().as_slice(),
                        kind.code() as i64,
                        name.as_bytes(),
                    ),
                    manifest_row,
                )
                .optional()?,
        }
        .ok_or(Error::NotFound)?;
        let path = self.manifest_path(tenant, kind, name.as_bytes(), version);
        let bytes = fs::read(&path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Error::Corrupt("manifest missing"),
            _ => Error::Io(e),
        })?;
        if Digest(*blake3::hash(&bytes).as_bytes()) != digest {
            return Err(Error::Corrupt("manifest content"));
        }
        let (found_kind, found_name, entries) = decode_manifest(&bytes)?;
        if found_kind != kind || found_name != name.as_bytes() {
            return Err(Error::Corrupt("manifest identity"));
        }
        Ok(Manifest {
            version,
            digest,
            payload_len,
            created_ms,
            entries,
        })
    }
}

/// A manifest whose file is on disk and whose row is not yet written.
pub struct StagedManifest {
    tenant: TenantId,
    kind: Kind,
    name: String,
    version: u64,
    digest: Digest,
    refs: Vec<(Digest, u64)>,
    path: PathBuf,
    committed: bool,
}

impl StagedManifest {
    pub fn is_for(&self, tenant: TenantId, name: &str) -> bool {
        self.tenant == tenant && self.name == name
    }

    /// Another manifest of this name committed since the file was written: moves it to the first free version
    /// from `version` on, never over a file that is there.
    fn renumber(&mut self, mut version: u64) -> Result<()> {
        let dir = self.path.parent().expect("manifest path has a parent");
        let path = loop {
            let path = dir.join(version.to_string());
            match fs::hard_link(&self.path, &path) {
                Ok(()) => break path,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => version += 1,
                Err(e) => return Err(Error::Io(e)),
            }
        };
        let synced = sync_dir(dir);
        let _ = fs::remove_file(std::mem::replace(&mut self.path, path));
        self.version = version;
        synced
    }
}

impl Drop for StagedManifest {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// The highest version with a file in one manifest's directory, or 0.
fn newest_version(dir: &Path) -> Result<u64> {
    let mut newest = 0;
    for entry in fs::read_dir(dir)? {
        if let Some(version) = entry?.file_name().to_str().and_then(|n| n.parse().ok()) {
            newest = newest.max(version);
        }
    }
    Ok(newest)
}

struct Charge {
    admission: Arc<Admission>,
    tenant: TenantId,
    bytes: u64,
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.admission.release(self.tenant, self.bytes);
    }
}

fn manifest_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<(u64, Digest, u64, UnixMillis)> {
    let digest: Vec<u8> = row.get(1)?;
    Ok((
        row.get::<_, i64>(0)? as u64,
        Digest::from_bytes(
            <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| rusqlite::Error::InvalidQuery)?,
        ),
        row.get::<_, i64>(2)? as u64,
        UnixMillis(row.get(3)?),
    ))
}

/// A job chooses these names. They become paths on whatever system downloads the artifact, Windows included, and lines on
/// the terminal of whoever lists it.
pub fn valid_entry_path(path: &str) -> bool {
    if path.is_empty() || path.len() > MAX_ENTRY_PATH || path.starts_with('/') {
        return false;
    }
    path.split('/').all(|part| {
        let unsafe_char = |c: char| c.is_control() || matches!(c, '\\' | ':');
        !part.is_empty() && part != "." && part != ".." && !part.contains(unsafe_char)
    })
}

fn encode_manifest(kind: Kind, name: &str, entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + entries.len() * 48);
    out.extend_from_slice(MANIFEST_MAGIC);
    out.extend_from_slice(&MANIFEST_FORMAT.to_le_bytes());
    out.push(kind.code());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for entry in entries {
        out.extend_from_slice(&(entry.path.len() as u16).to_le_bytes());
        out.extend_from_slice(entry.path.as_bytes());
        out.extend_from_slice(entry.digest.as_bytes());
        out.extend_from_slice(&entry.len.to_le_bytes());
        out.extend_from_slice(&entry.mode.to_le_bytes());
    }
    out
}

fn decode_manifest(bytes: &[u8]) -> Result<(Kind, Vec<u8>, Vec<Entry>)> {
    fn next<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N]> {
        binary::take(rest).ok_or(Error::Corrupt("manifest record"))
    }
    // A text behind its length.
    fn text(rest: &mut &[u8]) -> Result<Vec<u8>> {
        let len = usize::from(u16::from_le_bytes(next(rest)?));
        let text = rest.split_off(..len);
        text.map(<[u8]>::to_vec)
            .ok_or(Error::Corrupt("manifest record"))
    }

    let mut rest = bytes;
    if next(&mut rest)? != *MANIFEST_MAGIC {
        return Err(Error::Corrupt("manifest magic"));
    }
    if u16::from_le_bytes(next(&mut rest)?) != MANIFEST_FORMAT {
        return Err(Error::Corrupt("manifest format"));
    }
    let [kind] = next(&mut rest)?;
    let kind = Kind::from_code(kind)?;
    let name = text(&mut rest)?;
    let count = u32::from_le_bytes(next(&mut rest)?) as usize;
    if count > MAX_MANIFEST_ENTRIES {
        return Err(Error::Corrupt("manifest entries"));
    }
    let mut entries = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let path =
            String::from_utf8(text(&mut rest)?).map_err(|_| Error::Corrupt("manifest path"))?;
        if !valid_entry_path(&path) {
            return Err(Error::Corrupt("manifest path"));
        }
        entries.push(Entry {
            path,
            digest: Digest::from_bytes(next(&mut rest)?),
            len: u64::from_le_bytes(next(&mut rest)?),
            mode: u32::from_le_bytes(next(&mut rest)?),
        });
    }
    if !rest.is_empty() {
        return Err(Error::Corrupt("manifest trailing bytes"));
    }
    Ok((kind, name, entries))
}
