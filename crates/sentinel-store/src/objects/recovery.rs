use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
};

use rusqlite::Connection;
use sentinel_core::{TenantId, UploadId};

use super::{CHUNK, Digest, INCOMING_DIR, Kind, Objects, TMP_DIR, tenant_from};
use crate::{Error, Result};

#[derive(Debug, Default)]
pub struct Recovery {
    pub staged: u32,
    pub orphans: Vec<PathBuf>,
    pub corrupt: Vec<PathBuf>,
    pub missing: Vec<PathBuf>,
}

#[derive(Debug)]
pub struct Corrupt {
    pub tenant: TenantId,
    pub digest: Digest,
    pub path: PathBuf,
}

fn content_matches(path: &Path, len: u64, digest: Digest, buf: &mut [u8]) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut hasher = blake3::Hasher::new();
    let mut got_total = 0u64;
    loop {
        match file.read(buf) {
            Ok(0) => break,
            Ok(got) => {
                got_total += got as u64;
                hasher.update(&buf[..got]);
            }
            Err(_) => return false,
        }
    }
    got_total == len && Digest(*hasher.finalize().as_bytes()) == digest
}

impl Objects {
    /// Orphans are reported, never deleted: staged and leaked files look identical.
    /// Hashes every stored object, so what it costs at start grows with the bytes held.
    pub fn recover(&self, conn: &Connection) -> Result<Recovery> {
        let mut report = Recovery::default();
        let tmp = self.root.join(TMP_DIR);
        for entry in fs::read_dir(&tmp)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                fs::remove_file(entry.path())?;
                report.staged += 1;
            }
        }
        let mut committed: HashMap<(TenantId, Digest), u64> = HashMap::new();
        let mut rows = conn.prepare("SELECT tenant_id, digest, len FROM objects")?;
        let mut query = rows.query([])?;
        while let Some(row) = query.next()? {
            let tenant = tenant_from(row.get::<_, Vec<u8>>(0)?)?;
            let digest = Digest::from_bytes(
                <[u8; 32]>::try_from(row.get::<_, Vec<u8>>(1)?.as_slice())
                    .map_err(|_| Error::Corrupt("object digest"))?,
            );
            committed.insert((tenant, digest), row.get::<_, i64>(2)? as u64);
        }
        drop(query);
        drop(rows);
        let mut buf = vec![0u8; CHUNK];
        let objects = self.objects_root();
        for entry in fs::read_dir(&objects)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                report.orphans.push(entry.path());
                continue;
            }
            let Ok(tenant) = entry.file_name().to_string_lossy().parse::<TenantId>() else {
                report.orphans.push(entry.path());
                continue;
            };
            self.walk_objects(&entry.path(), tenant, &mut committed, &mut report, &mut buf)?;
        }
        for (tenant, digest) in committed.into_keys() {
            report.missing.push(self.object_path(tenant, &digest));
        }
        self.recover_manifests(conn, &mut report)?;
        let mut open = HashSet::new();
        let mut rows = conn.prepare("SELECT id FROM uploads WHERE state_code = 0")?;
        let mut query = rows.query([])?;
        while let Some(row) = query.next()? {
            if let Ok(id) = <[u8; 16]>::try_from(row.get::<_, Vec<u8>>(0)?.as_slice())
                && let Ok(id) = UploadId::from_bytes(id)
            {
                open.insert(self.upload_path(id));
            }
        }
        drop(query);
        drop(rows);
        for entry in fs::read_dir(self.root.join(INCOMING_DIR))? {
            let entry = entry?;
            if entry.file_type()?.is_file() && !open.contains(&entry.path()) {
                fs::remove_file(entry.path())?;
                report.staged += 1;
            }
        }
        Ok(report)
    }

    fn walk_objects(
        &self,
        dir: &Path,
        tenant: TenantId,
        committed: &mut HashMap<(TenantId, Digest), u64>,
        report: &mut Recovery,
        buf: &mut [u8],
    ) -> Result<()> {
        for prefix in fs::read_dir(dir)? {
            let prefix = prefix?;
            if !prefix.file_type()?.is_dir() {
                report.orphans.push(prefix.path());
                continue;
            }
            for entry in fs::read_dir(prefix.path())? {
                let entry = entry?;
                let path = entry.path();
                let name = entry.file_name();
                let valid_name = prefix.file_name().to_string_lossy().len() == 2
                    && name
                        .to_string_lossy()
                        .starts_with(prefix.file_name().to_string_lossy().as_ref());
                let digest = Digest::parse(&name.to_string_lossy());
                match (valid_name, digest) {
                    (true, Ok(digest)) => match committed.remove(&(tenant, digest)) {
                        Some(len) if entry.metadata()?.len() == len => {
                            if !content_matches(&path, len, digest, buf) {
                                report.corrupt.push(path);
                            }
                        }
                        Some(_) => report.corrupt.push(path),
                        None => report.orphans.push(path),
                    },
                    _ => report.orphans.push(path),
                }
            }
        }
        Ok(())
    }

    fn recover_manifests(&self, conn: &Connection, report: &mut Recovery) -> Result<()> {
        let mut rows = conn.prepare("SELECT tenant_id, kind, name, version FROM manifests")?;
        let mut query = rows.query([])?;
        let mut committed = HashSet::new();
        while let Some(row) = query.next()? {
            let tenant = tenant_from(row.get::<_, Vec<u8>>(0)?)?;
            let kind = Kind::from_code(row.get::<_, i64>(1)? as u8)?;
            let name = row.get::<_, Vec<u8>>(2)?;
            let version = row.get::<_, i64>(3)? as u64;
            committed.insert(self.manifest_path(tenant, kind, &name, version));
        }
        drop(query);
        drop(rows);
        let root = self.manifests_root();
        if !root.exists() {
            return Ok(());
        }
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let path = entry.path();
                if entry.file_type()?.is_dir() {
                    stack.push(path);
                } else if !committed.remove(&path) {
                    report.orphans.push(path);
                }
            }
        }
        for path in committed {
            report.missing.push(path);
        }
        Ok(())
    }

    pub fn verify(&self, conn: &Connection) -> Result<Vec<Corrupt>> {
        let mut rows = conn.prepare("SELECT tenant_id, digest, len FROM objects")?;
        let mut query = rows.query([])?;
        let mut listed = Vec::new();
        while let Some(row) = query.next()? {
            listed.push((
                tenant_from(row.get::<_, Vec<u8>>(0)?)?,
                Digest::from_bytes(
                    <[u8; 32]>::try_from(row.get::<_, Vec<u8>>(1)?.as_slice())
                        .map_err(|_| Error::Corrupt("object digest"))?,
                ),
                row.get::<_, i64>(2)? as u64,
            ));
        }
        drop(query);
        drop(rows);
        let mut corrupt = Vec::new();
        let mut buf = vec![0u8; CHUNK];
        for (tenant, digest, len) in listed {
            let path = self.object_path(tenant, &digest);
            if !content_matches(&path, len, digest, &mut buf) {
                corrupt.push(Corrupt {
                    tenant,
                    digest,
                    path,
                });
            }
        }
        Ok(corrupt)
    }
}
