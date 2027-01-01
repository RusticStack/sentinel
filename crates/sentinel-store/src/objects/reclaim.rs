//! Removing what nothing refers to: objects without a reference or a lease, retired manifests, and files no row names.

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use rusqlite::{Connection, Transaction, params};
use sentinel_core::{TenantId, UnixMillis};

use super::{Digest, Kind, Objects, TMP_DIR, pins::lock_pins, tenant_from};
use crate::{Error, Result};

#[derive(Debug)]
pub struct Doomed {
    path: PathBuf,
    owner: Owner,
    aged: bool,
}

#[derive(Debug)]
pub(super) enum Owner {
    Object(TenantId, Digest),
    Manifest {
        tenant: TenantId,
        kind: Kind,
        name: Vec<u8>,
        version: u64,
    },
    ManifestFile {
        tenant: TenantId,
        kind: Kind,
        name_hash: String,
        version: u64,
    },
    Stray,
}

struct Walk {
    found: Vec<Doomed>,
    seen: u32,
    limit: usize,
    budget: u32,
}

impl Walk {
    fn full(&self) -> bool {
        self.found.len() >= self.limit || self.seen >= self.budget
    }
    fn stray(&mut self, path: PathBuf) {
        if older_than_grace(&path) {
            self.found.push(Doomed {
                path,
                owner: Owner::Stray,
                aged: true,
            });
        }
    }
}

fn sorted_entries(dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(read) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<(String, PathBuf)> = read
        .flatten()
        .filter_map(|e| Some((e.file_name().into_string().ok()?, e.path())))
        .collect();
    out.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    out
}

fn manifest_owner(tenant: TenantId, path: &Path) -> Owner {
    let parse = || -> Option<Owner> {
        let version = path.file_name()?.to_str()?.parse::<u64>().ok()?;
        let hash_dir = path.parent()?;
        let name_hash = hash_dir.file_name()?.to_str()?.to_owned();
        let kind = hash_dir
            .parent()?
            .file_name()?
            .to_str()?
            .parse::<u8>()
            .ok()?;
        Some(Owner::ManifestFile {
            tenant,
            kind: Kind::from_code(kind).ok()?,
            name_hash,
            version,
        })
    };
    parse().unwrap_or(Owner::Stray)
}

#[doc(hidden)]
pub const RECLAIM_CANDIDATES: &str = "SELECT u.tenant_id, u.digest, o.len
     FROM object_unreferenced u
     JOIN objects o ON o.tenant_id = u.tenant_id AND o.digest = u.digest
     WHERE u.created_ms <= ?1
       AND NOT EXISTS(SELECT 1 FROM manifest_refs r
                      WHERE r.tenant_id = u.tenant_id AND r.digest = u.digest)
       AND NOT EXISTS(SELECT 1 FROM object_leases l
                      WHERE l.tenant_id = u.tenant_id AND l.digest = u.digest
                        AND l.until_ms > ?2)
     ORDER BY u.created_ms
     LIMIT ?3";

impl Doomed {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// How long a client has to attach what it uploaded. An upload sealed onto the same bytes starts it again.
pub const UNREFERENCED_GRACE_MS: i64 = 24 * 3_600_000;
/// A file without a row may belong to a stage that has not committed yet.
pub const FILE_ORPHAN_GRACE_MS: i64 = 3_600_000;
pub const MAX_LEASE_TTL_MS: i64 = 30 * 24 * 3_600_000;
const RECLAIM_BATCH: i64 = 256;

/// Files one writer transaction removes: it holds the only writer, so a long sweep yields between batches.
const UNLINK_BATCH: usize = 32;

#[derive(Debug, Default)]
pub struct Reclaimed {
    pub objects: u32,
    pub bytes: u64,
    pub doomed: Vec<Doomed>,
}

impl Objects {
    pub fn lease(
        &self,
        tx: &Transaction<'_>,
        tenant: TenantId,
        digest: Digest,
        holder: &str,
        ttl_ms: i64,
        now: UnixMillis,
    ) -> Result<()> {
        if holder.is_empty() || holder.len() > 255 {
            return Err(Error::InvalidInput("lease holder"));
        }
        if ttl_ms <= 0 || ttl_ms > MAX_LEASE_TTL_MS {
            return Err(Error::InvalidInput("lease ttl"));
        }
        tx.prepare_cached(
            "INSERT INTO object_leases(tenant_id, digest, holder, until_ms, created_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(tenant_id, digest, holder)
             DO UPDATE SET until_ms = excluded.until_ms",
        )?
        .execute(params![
            tenant.as_bytes().as_slice(),
            digest.as_bytes().as_slice(),
            holder,
            now.0 + ttl_ms,
            now.0,
        ])?;
        Ok(())
    }

    pub fn release_lease(
        &self,
        tx: &Transaction<'_>,
        tenant: TenantId,
        digest: Digest,
        holder: &str,
    ) -> Result<()> {
        tx.prepare_cached(
            "DELETE FROM object_leases
             WHERE tenant_id = ?1 AND digest = ?2 AND holder = ?3",
        )?
        .execute(params![
            tenant.as_bytes().as_slice(),
            digest.as_bytes().as_slice(),
            holder
        ])?;
        Ok(())
    }

    pub fn sweep_leases(&self, tx: &Transaction<'_>, now: UnixMillis) -> Result<u32> {
        let mut stmt = tx.prepare(
            "SELECT tenant_id, digest, holder FROM object_leases
             WHERE until_ms <= ?1 LIMIT ?2",
        )?;
        let expired: Vec<(Vec<u8>, Vec<u8>, String)> = stmt
            .query_map(params![now.0, RECLAIM_BATCH], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        drop(stmt);
        let mut swept = 0u32;
        for (tenant, digest, holder) in expired {
            swept += tx
                .prepare_cached(
                    "DELETE FROM object_leases
                 WHERE tenant_id = ?1 AND digest = ?2 AND holder = ?3",
                )?
                .execute(params![tenant, digest, holder])? as u32;
        }
        Ok(swept)
    }

    pub fn unlink(&self, tx: &Transaction<'_>, doomed: &[Doomed]) -> Result<u32> {
        let mut removed = 0u32;
        for d in doomed {
            // Taken per file: every reader that opens or closes an object waits for this lock.
            let pins = lock_pins(&self.pins);
            if self.remove_unowned(tx, &pins, &d.owner, &d.path, d.aged)? {
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// [`Objects::unlink`] for a list of any length, in writer transactions of [`UNLINK_BATCH`] files.
    pub fn unlink_all(
        self: &Arc<Self>,
        writer: &crate::Writer,
        mut doomed: Vec<Doomed>,
    ) -> Result<u32> {
        let mut removed = 0u32;
        while !doomed.is_empty() {
            let batch = doomed.split_off(doomed.len().saturating_sub(UNLINK_BATCH));
            let objects = Arc::clone(self);
            removed += writer.write(move |tx| objects.unlink(tx, &batch))?;
        }
        Ok(removed)
    }

    pub(super) fn remove_unowned(
        &self,
        tx: &Connection,
        pins: &HashMap<(TenantId, Digest), u64>,
        owner: &Owner,
        path: &Path,
        aged: bool,
    ) -> Result<bool> {
        let owned = match owner {
            Owner::Object(tenant, digest) => {
                pins.contains_key(&(*tenant, *digest))
                    || tx
                        .prepare_cached(
                            "SELECT EXISTS(SELECT 1 FROM objects
                             WHERE tenant_id = ?1 AND digest = ?2)",
                        )?
                        .query_row(
                            params![tenant.as_bytes().as_slice(), digest.as_bytes().as_slice()],
                            |r| r.get::<_, bool>(0),
                        )?
            }
            Owner::Manifest {
                tenant,
                kind,
                name,
                version,
            } => tx
                .prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM manifests
                     WHERE tenant_id = ?1 AND kind = ?2 AND name = ?3 AND version = ?4)",
                )?
                .query_row(
                    params![
                        tenant.as_bytes().as_slice(),
                        kind.code() as i64,
                        name.as_slice(),
                        *version as i64
                    ],
                    |r| r.get::<_, bool>(0),
                )?,
            Owner::ManifestFile {
                tenant,
                kind,
                name_hash,
                version,
            } => {
                let mut stmt = tx.prepare_cached(
                    "SELECT name FROM manifests
                     WHERE tenant_id = ?1 AND kind = ?2 AND version = ?3",
                )?;
                let mut rows = stmt.query(params![
                    tenant.as_bytes().as_slice(),
                    kind.code() as i64,
                    *version as i64
                ])?;
                let mut named = false;
                while let Some(row) = rows.next()? {
                    if blake3::hash(&row.get::<_, Vec<u8>>(0)?).to_hex().as_str() == name_hash {
                        named = true;
                        break;
                    }
                }
                named
            }
            Owner::Stray => false,
        };
        if owned || (aged && !older_than_grace(path)) {
            return Ok(false);
        }
        Ok(fs::remove_file(path).is_ok())
    }

    pub fn retire_manifest(
        &self,
        tx: &Transaction<'_>,
        tenant: TenantId,
        kind: Kind,
        name: &str,
        version: u64,
    ) -> Result<Option<Doomed>> {
        let deleted = tx
            .prepare_cached(
                "DELETE FROM manifests
             WHERE tenant_id = ?1 AND kind = ?2 AND name = ?3 AND version = ?4",
            )?
            .execute(params![
                tenant.as_bytes().as_slice(),
                kind.code() as i64,
                name.as_bytes(),
                version as i64
            ])?;
        Ok((deleted == 1).then(|| Doomed {
            path: self.manifest_path(tenant, kind, name.as_bytes(), version),
            owner: Owner::Manifest {
                tenant,
                kind,
                name: name.as_bytes().to_vec(),
                version,
            },
            aged: false,
        }))
    }

    pub fn reclaim(&self, tx: &Transaction<'_>, now: UnixMillis, limit: i64) -> Result<Reclaimed> {
        let cutoff = now.0 - UNREFERENCED_GRACE_MS;
        let candidates: Vec<(Vec<u8>, Vec<u8>, i64)> = tx
            .prepare_cached(RECLAIM_CANDIDATES)?
            .query_map(params![cutoff, now.0, limit.min(RECLAIM_BATCH)], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        let mut reclaimed = Reclaimed::default();
        for (tenant, digest, len) in candidates {
            let tenant = tenant_from(tenant)?;
            let digest = Digest::from_bytes(
                <[u8; 32]>::try_from(digest.as_slice())
                    .map_err(|_| Error::Corrupt("object digest"))?,
            );
            if self.reader_active(tenant, digest) {
                continue;
            }
            tx.prepare_cached("DELETE FROM objects WHERE tenant_id = ?1 AND digest = ?2")?
                .execute(params![
                    tenant.as_bytes().as_slice(),
                    digest.as_bytes().as_slice()
                ])?;
            reclaimed.objects += 1;
            reclaimed.bytes += len as u64;
            reclaimed.doomed.push(Doomed {
                path: self.object_path(tenant, &digest),
                owner: Owner::Object(tenant, digest),
                aged: false,
            });
        }
        Ok(reclaimed)
    }

    /// Stops after a bounded number of directory entries; the next call goes on behind the last shard.
    pub fn orphans(
        &self,
        conn: &Connection,
        limit: u32,
        budget: u32,
    ) -> Result<(Vec<Doomed>, bool)> {
        let resume = self
            .sweep_cursor
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let mut walk = Walk {
            found: Vec::new(),
            seen: 0,
            limit: limit as usize,
            budget,
        };
        let stopped = self.walk_shards(conn, resume.as_deref(), &mut walk)?;
        let done = stopped.is_none();
        *self.sweep_cursor.lock().unwrap_or_else(|p| p.into_inner()) = stopped;
        Ok((walk.found, done))
    }

    fn walk_shards(
        &self,
        conn: &Connection,
        resume: Option<&str>,
        walk: &mut Walk,
    ) -> Result<Option<String>> {
        let after = |key: &str| resume.is_none_or(|r| key > r);
        for (name, path) in sorted_entries(&self.manifests_root()) {
            let key = format!("m/{name}");
            if !after(&key) {
                continue;
            }
            walk.seen += 1;
            match name.parse::<TenantId>() {
                Ok(tenant) if path.is_dir() => self.manifest_shard(conn, tenant, &path, walk)?,
                _ => walk.stray(path),
            }
            if walk.full() {
                return Ok(Some(key));
            }
        }
        let mut has_row = conn.prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM objects WHERE tenant_id = ?1 AND digest = ?2)",
        )?;
        for (name, tenant_path) in sorted_entries(&self.objects_root()) {
            let tenant_key = format!("o/{name}");
            if resume.is_some_and(|r| format!("{tenant_key}/~").as_str() <= r) {
                continue;
            }
            let Ok(tenant) = name.parse::<TenantId>() else {
                walk.seen += 1;
                walk.stray(tenant_path);
                continue;
            };
            let resuming_inside = resume.is_some_and(|r| r.starts_with(&tenant_key));
            for (prefix, prefix_path) in sorted_entries(&tenant_path) {
                let key = format!("{tenant_key}/{prefix}");
                if !after(&key) {
                    continue;
                }
                walk.seen += 1;
                if !prefix_path.is_dir() {
                    if !resuming_inside {
                        walk.stray(prefix_path);
                    }
                    continue;
                }
                for (file, path) in sorted_entries(&prefix_path) {
                    walk.seen += 1;
                    let digest = match Digest::parse(&file) {
                        Ok(digest) if file.starts_with(prefix.as_str()) => digest,
                        _ => {
                            walk.stray(path);
                            continue;
                        }
                    };
                    if self.reader_active(tenant, digest) {
                        continue;
                    }
                    let committed = has_row
                        .query_row(
                            params![tenant.as_bytes().as_slice(), digest.as_bytes().as_slice()],
                            |r| r.get::<_, bool>(0),
                        )
                        .unwrap_or(true);
                    if !committed && older_than_grace(&path) {
                        walk.found.push(Doomed {
                            path,
                            owner: Owner::Object(tenant, digest),
                            aged: true,
                        });
                    }
                }
                if walk.full() {
                    return Ok(Some(key));
                }
            }
        }
        if after("t") {
            for (_, path) in sorted_entries(&self.root.join(TMP_DIR)) {
                walk.seen += 1;
                if path.is_file() {
                    walk.stray(path);
                }
                if walk.found.len() >= walk.limit {
                    return Ok(Some("t".into()));
                }
            }
        }
        Ok(None)
    }

    fn manifest_shard(
        &self,
        conn: &Connection,
        tenant: TenantId,
        dir: &Path,
        walk: &mut Walk,
    ) -> Result<()> {
        let mut committed = HashSet::new();
        let mut rows =
            conn.prepare_cached("SELECT kind, name, version FROM manifests WHERE tenant_id = ?1")?;
        let mut query = rows.query([tenant.as_bytes().as_slice()])?;
        while let Some(row) = query.next()? {
            committed.insert(self.manifest_path(
                tenant,
                Kind::from_code(row.get::<_, i64>(0)? as u8)?,
                &row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)? as u64,
            ));
        }
        drop(query);
        drop(rows);
        let mut stack = vec![dir.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                walk.seen += 1;
                let path = entry.path();
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    stack.push(path);
                } else if !committed.contains(&path) && older_than_grace(&path) {
                    let owner = manifest_owner(tenant, &path);
                    walk.found.push(Doomed {
                        path,
                        owner,
                        aged: true,
                    });
                }
            }
        }
        Ok(())
    }

    pub fn sweep_orphans(&self, conn: &mut Connection, limit: u32) -> Result<u32> {
        *self.sweep_cursor.lock().unwrap_or_else(|p| p.into_inner()) = None;
        let mut removed = 0u32;
        while removed < limit {
            let (doomed, done) = self.orphans(conn, limit - removed, u32::MAX)?;
            let tx = conn.transaction()?;
            removed += self.unlink(&tx, &doomed)?;
            tx.commit()?;
            if done || doomed.is_empty() {
                break;
            }
        }
        Ok(removed)
    }
}

fn older_than_grace(path: &Path) -> bool {
    let cutoff = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
        - FILE_ORPHAN_GRACE_MS;
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
        .is_some_and(|age| (age.as_millis() as i64) < cutoff)
}
