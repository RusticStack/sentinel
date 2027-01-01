use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
    sync::{Arc, Condvar, Mutex},
};

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{TenantId, UnixMillis, UploadId};
use sentinel_protocol::binary;

use super::{CHUNK, Digest, INCOMING_DIR, Objects, Staged, pins::lock_pins, tenant_from};
use crate::{Error, Result, space::Admission};

pub const MAX_UPLOAD_RANGES: usize = 256;
pub const MAX_UPLOAD_TTL_MS: i64 = 24 * 3_600_000;
const SWEEP_BATCH: i64 = 256;

#[derive(Debug)]
pub enum Touch<T> {
    Ready(T),
    Expired,
}

pub struct ChunkWritten {
    tenant: TenantId,
    id: UploadId,
    start: u64,
    end: u64,
    admitted: u64,
    admission: Option<Arc<Admission>>,
}

impl Drop for ChunkWritten {
    fn drop(&mut self) {
        if let Some(a) = self.admission.take()
            && self.admitted > 0
        {
            a.release_upload_delta(self.id, self.admitted);
        }
    }
}

pub struct SealPlan {
    tenant: TenantId,
    id: UploadId,
    digest: Digest,
    len: u64,
    staged: Option<Staged>,
    dedup: bool,
    done: bool,
}

impl SealPlan {
    pub fn digest(&self) -> Digest {
        self.digest
    }
}

pub const MAX_UPLOAD_BYTES: u64 = sentinel_protocol::limits::MAX_ARTIFACT_BYTES;

impl Objects {
    pub fn begin_upload(
        &self,
        tx: &Transaction<'_>,
        tenant: TenantId,
        declared_len: u64,
        digest: Option<Digest>,
        ttl_ms: i64,
        now: UnixMillis,
    ) -> Result<UploadId> {
        let staged = self.stage_upload(declared_len)?;
        self.open_upload(tx, staged, tenant, digest, ttl_ms, now)
    }

    /// Creates and syncs the file of an upload before the transaction that opens it; it is removed again if the
    /// upload is never opened.
    pub fn stage_upload(&self, declared_len: u64) -> Result<StagedUpload> {
        if declared_len > MAX_UPLOAD_BYTES {
            return Err(Error::InvalidInput("upload length"));
        }
        self.ensure_dir(&self.root.join(INCOMING_DIR))?;
        let id = UploadId::new();
        let path = self.upload_path(id);
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)?;
        let staged = StagedUpload {
            id,
            declared_len,
            path,
            opened: false,
        };
        file.set_len(declared_len).and_then(|()| file.sync_data())?;
        Ok(staged)
    }

    pub fn open_upload(
        &self,
        tx: &Transaction<'_>,
        mut staged: StagedUpload,
        tenant: TenantId,
        digest: Option<Digest>,
        ttl_ms: i64,
        now: UnixMillis,
    ) -> Result<UploadId> {
        if ttl_ms <= 0 || ttl_ms > MAX_UPLOAD_TTL_MS {
            return Err(Error::InvalidInput("upload ttl"));
        }
        let (id, declared_len) = (staged.id, staged.declared_len);
        let owed = self.owed(tx, tenant)?;
        crate::retention::check_tenant(tx, &self.deployment(), tenant, owed, declared_len)?;
        if let Some(a) = self.admission.get() {
            a.check(declared_len)?;
        }
        tx.prepare_cached("INSERT INTO uploads(id, tenant_id, declared_len, digest, ranges, expires_ms, created_ms)
             VALUES (?1, ?2, ?3, ?4, X'', ?5, ?6)")?.execute(
            params![
                id.as_bytes().as_slice(),
                tenant.as_bytes().as_slice(),
                declared_len as i64,
                digest.map(|d| d.as_bytes().to_vec()),
                now.0 + ttl_ms,
                now.0,
            ],
        )?;
        staged.opened = true;
        Ok(id)
    }

    pub fn upload_owner(&self, conn: &Connection, id: UploadId) -> Result<TenantId> {
        conn.prepare_cached("SELECT tenant_id FROM uploads WHERE id = ?1")?
            .query_row(params![id.as_bytes().as_slice()], |row| {
                row.get::<_, Vec<u8>>(0)
            })
            .optional()?
            .map(tenant_from)
            .transpose()?
            .ok_or(Error::NotFound)
    }

    pub fn upload(
        &self,
        conn: &Connection,
        tenant: TenantId,
        id: UploadId,
    ) -> Result<UploadStatus> {
        let row = upload_row(conn, tenant, id)?.ok_or(Error::NotFound)?;
        Ok(UploadStatus {
            state: row.state,
            declared_len: row.declared_len,
            received: row.received,
            ranges: row.ranges,
            expires_ms: row.expires_ms,
        })
    }

    /// What the file work of a chunk or a seal needs of the session, read before that work so it runs with no
    /// database connection held. [`Objects::record_chunk`] and [`Objects::finish_seal`] read the row again.
    pub fn upload_session(
        &self,
        conn: &Connection,
        tenant: TenantId,
        id: UploadId,
    ) -> Result<UploadSession> {
        let row = upload_row(conn, tenant, id)?.ok_or(Error::NotFound)?;
        Ok(UploadSession { tenant, id, row })
    }

    pub fn write_chunk(
        &self,
        session: UploadSession,
        offset: u64,
        bytes: &[u8],
        now: UnixMillis,
    ) -> Result<Touch<ChunkWritten>> {
        let UploadSession { tenant, id, row } = session;
        if row.state != UploadState::Open {
            return Err(Error::Conflict);
        }
        if row.expires_ms <= now.0 {
            return Ok(Touch::Expired);
        }
        let end = offset
            .checked_add(bytes.len() as u64)
            .filter(|end| *end <= row.declared_len)
            .ok_or(Error::InvalidInput("chunk range"))?;
        let mut ranges = row.ranges;
        ranges_insert(&mut ranges, offset, end)?;
        let received: u64 = ranges.iter().map(|(s, e)| e - s).sum();
        let admitted = received - row.received;
        let admission = self.admission.get().cloned();
        if let Some(a) = &admission {
            a.admit_untracked(id, admitted)?;
        }
        let chunk = ChunkWritten {
            tenant,
            id,
            start: offset,
            end,
            admitted,
            admission,
        };
        {
            let _io = self.in_flight.enter(id);
            // Synced before the range is recorded, so a recorded range is always on disk.
            let mut file = OpenOptions::new().write(true).open(self.upload_path(id))?;
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(bytes)?;
            file.sync_data()?;
        }
        Ok(Touch::Ready(chunk))
    }

    pub fn record_chunk(&self, tx: &Transaction<'_>, mut chunk: ChunkWritten) -> Result<u64> {
        let row = upload_row(tx, chunk.tenant, chunk.id)?.ok_or(Error::NotFound)?;
        if row.state != UploadState::Open {
            return Err(Error::Conflict);
        }
        let mut ranges = row.ranges;
        ranges_insert(&mut ranges, chunk.start, chunk.end)?;
        let received: u64 = ranges.iter().map(|(s, e)| e - s).sum();
        tx.prepare_cached(
            "UPDATE uploads SET ranges = ?2, received = ?3 WHERE id = ?1 AND state_code = 0",
        )?
        .execute(params![
            chunk.id.as_bytes().as_slice(),
            encode_ranges(&ranges),
            received as i64
        ])?;
        let delta = received - row.received;
        if let Some(a) = chunk.admission.take() {
            let excess = chunk.admitted.saturating_sub(delta);
            if excess > 0 {
                a.release_upload_delta(chunk.id, excess);
            }
        }
        Ok(received)
    }

    pub fn put_chunk(
        &self,
        tx: &Transaction<'_>,
        tenant: TenantId,
        id: UploadId,
        offset: u64,
        bytes: &[u8],
        now: UnixMillis,
    ) -> Result<u64> {
        let session = self.upload_session(tx, tenant, id)?;
        match self.write_chunk(session, offset, bytes, now)? {
            Touch::Ready(chunk) => self.record_chunk(tx, chunk),
            Touch::Expired => Err(Error::InvalidInput("upload expired")),
        }
    }

    /// For a transaction of its own: inside the one that refuses the request it would roll back with it.
    pub fn retire_expired(
        &self,
        tx: &Transaction<'_>,
        tenant: TenantId,
        id: UploadId,
        now: UnixMillis,
    ) -> Result<bool> {
        Ok(tx
            .prepare_cached(
                "UPDATE uploads SET state_code = 2
             WHERE id = ?1 AND tenant_id = ?2 AND state_code = 0 AND expires_ms <= ?3",
            )?
            .execute(params![
                id.as_bytes().as_slice(),
                tenant.as_bytes().as_slice(),
                now.0
            ])?
            == 1)
    }

    pub fn drop_upload(&self, id: UploadId) {
        if let Some(a) = self.admission.get() {
            a.release_upload(id);
        }
        let _ = fs::remove_file(self.upload_path(id));
    }

    pub fn prepare_seal(&self, session: UploadSession, now: UnixMillis) -> Result<Touch<SealPlan>> {
        let UploadSession { tenant, id, row } = session;
        if row.state == UploadState::Committed {
            let digest = row.object_digest.ok_or(Error::Corrupt("upload digest"))?;
            return Ok(Touch::Ready(SealPlan {
                tenant,
                id,
                digest,
                len: row.declared_len,
                staged: None,
                dedup: false,
                done: true,
            }));
        }
        if row.state == UploadState::Aborted {
            return Err(Error::Conflict);
        }
        if row.expires_ms <= now.0 {
            return Ok(Touch::Expired);
        }
        let complete = row.ranges.as_slice() == [(0, row.declared_len)]
            || row.declared_len == 0 && row.ranges.is_empty();
        if !complete {
            return Err(Error::InvalidInput("upload incomplete"));
        }
        let path = self.upload_path(id);
        // A chunk sent again must not change bytes that were already hashed.
        let _io = self.in_flight.enter(id);
        // Gone when an earlier seal renamed it and its transaction never committed: the object then lies under the
        // digest the client declared.
        let recovered = !path.exists();
        let digest = if recovered {
            row.digest.ok_or(Error::Corrupt("upload file"))?
        } else {
            let mut file = File::open(&path)?;
            let mut hasher = blake3::Hasher::new();
            let mut buf = vec![0u8; CHUNK];
            let mut len = 0u64;
            loop {
                let got = file.read(&mut buf)?;
                if got == 0 {
                    break;
                }
                len += got as u64;
                hasher.update(&buf[..got]);
            }
            if len != row.declared_len {
                return Err(Error::Corrupt("upload length"));
            }
            Digest(*hasher.finalize().as_bytes())
        };
        if row.digest.is_some_and(|declared| declared != digest) {
            return Err(Error::InvalidInput("upload digest"));
        }
        let object = self.object_path(tenant, &digest);
        let dir = object.parent().expect("object path has a parent");
        self.ensure_dir(dir)?;
        let exists = {
            let mut pins = lock_pins(&self.pins);
            let exists = object.exists();
            *pins.entry((tenant, digest)).or_insert(0) += 1;
            exists
        };
        let staged = Staged {
            tenant,
            digest,
            len: row.declared_len,
            pin: Some(Arc::clone(&self.pins)),
            charge: None,
        };
        if !exists {
            if recovered {
                return Err(Error::Corrupt("upload file"));
            }
            fs::rename(&path, &object)?;
            self.sync_placed(dir)?;
        }
        Ok(Touch::Ready(SealPlan {
            tenant,
            id,
            digest,
            len: row.declared_len,
            staged: Some(staged),
            dedup: exists && !recovered,
            done: false,
        }))
    }

    pub fn finish_seal(&self, tx: &Transaction<'_>, plan: SealPlan) -> Result<Digest> {
        if plan.done {
            return Ok(plan.digest);
        }
        let row = upload_row(tx, plan.tenant, plan.id)?.ok_or(Error::NotFound)?;
        match row.state {
            UploadState::Committed => {
                return row.object_digest.ok_or(Error::Corrupt("upload digest"));
            }
            UploadState::Aborted => return Err(Error::Conflict),
            UploadState::Open => {}
        }
        // Close the upload first: its reservation leaves usage as the object row's length enters it.
        tx.prepare_cached("UPDATE uploads SET state_code = 1, object_digest = ?2 WHERE id = ?1")?
            .execute(params![
                plan.id.as_bytes().as_slice(),
                plan.digest.as_bytes().as_slice()
            ])?;
        let staged = plan.staged.as_ref().ok_or(Error::Corrupt("upload seal"))?;
        debug_assert_eq!(staged.len, plan.len);
        if !self.commit(tx, staged)? {
            // The bytes were already stored. If nothing references them their grace ran from their first creation and may be spent:
            // restart it here, or the next pass could reclaim an object this committed session authorizes reads of.
            tx.prepare_cached(
                "UPDATE object_unreferenced SET created_ms = ?3 WHERE tenant_id = ?1 AND digest = ?2",
            )?
            .execute(params![
                plan.tenant.as_bytes().as_slice(),
                plan.digest.as_bytes().as_slice(),
                UnixMillis::now().0
            ])?;
        }
        if plan.dedup {
            let _ = fs::remove_file(self.upload_path(plan.id));
        }
        if let Some(a) = self.admission.get() {
            a.release_upload(plan.id);
        }
        Ok(plan.digest)
    }

    pub fn seal_upload(
        &self,
        tx: &Transaction<'_>,
        tenant: TenantId,
        id: UploadId,
        now: UnixMillis,
    ) -> Result<Digest> {
        let session = self.upload_session(tx, tenant, id)?;
        match self.prepare_seal(session, now)? {
            Touch::Ready(plan) => self.finish_seal(tx, plan),
            Touch::Expired => Err(Error::InvalidInput("upload expired")),
        }
    }

    pub fn abort_upload(&self, tx: &Transaction<'_>, tenant: TenantId, id: UploadId) -> Result<()> {
        let row = upload_row(tx, tenant, id)?.ok_or(Error::NotFound)?;
        if row.state != UploadState::Open {
            return Err(Error::Conflict);
        }
        tx.prepare_cached("UPDATE uploads SET state_code = 2 WHERE id = ?1")?
            .execute(params![id.as_bytes().as_slice()])?;
        if let Some(a) = self.admission.get() {
            a.release_upload(id);
        }
        let _ = fs::remove_file(self.upload_path(id));
        Ok(())
    }

    pub fn sweep_uploads(&self, tx: &Transaction<'_>, now: UnixMillis) -> Result<u32> {
        let mut stmt = tx
            .prepare("SELECT id FROM uploads WHERE state_code = 0 AND expires_ms <= ?1 LIMIT ?2")?;
        let expired: Vec<UploadId> = stmt
            .query_map(params![now.0, SWEEP_BATCH], |row| row.get::<_, Vec<u8>>(0))?
            .map(|id| {
                UploadId::from_bytes(
                    <[u8; 16]>::try_from(id?.as_slice())
                        .map_err(|_| rusqlite::Error::InvalidQuery)?,
                )
                .map_err(|_| rusqlite::Error::InvalidQuery)
            })
            .collect::<std::result::Result<_, _>>()?;
        drop(stmt);
        let mut swept = 0u32;
        for id in expired {
            tx.prepare_cached("UPDATE uploads SET state_code = 2 WHERE id = ?1")?
                .execute(params![id.as_bytes().as_slice()])?;
            if let Some(a) = self.admission.get() {
                a.release_upload(id);
            }
            let _ = fs::remove_file(self.upload_path(id));
            swept += 1;
        }
        Ok(swept)
    }
}

/// An upload whose file is on disk and whose row is not yet written.
pub struct StagedUpload {
    id: UploadId,
    declared_len: u64,
    path: PathBuf,
    opened: bool,
}

impl Drop for StagedUpload {
    fn drop(&mut self) {
        if !self.opened {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// The uploads whose file work runs now, which must not run twice at once. Work on one waits for that one
/// alone, however long another takes to hash.
#[derive(Default)]
pub(super) struct InFlight {
    uploads: Mutex<HashSet<UploadId>>,
    done: Condvar,
}

impl InFlight {
    fn enter(&self, upload: UploadId) -> Entered<'_> {
        let mut uploads = self.uploads.lock().unwrap_or_else(|p| p.into_inner());
        while !uploads.insert(upload) {
            uploads = self.done.wait(uploads).unwrap_or_else(|p| p.into_inner());
        }
        Entered { all: self, upload }
    }
}

struct Entered<'a> {
    all: &'a InFlight,
    upload: UploadId,
}

impl Drop for Entered<'_> {
    fn drop(&mut self) {
        self.all
            .uploads
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.upload);
        self.all.done.notify_all();
    }
}

/// One upload's row as read before its file work.
pub struct UploadSession {
    tenant: TenantId,
    id: UploadId,
    row: UploadRow,
}

struct UploadRow {
    state: UploadState,
    declared_len: u64,
    digest: Option<Digest>,
    received: u64,
    ranges: Vec<(u64, u64)>,
    expires_ms: i64,
    object_digest: Option<Digest>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UploadState {
    Open = 0,
    Committed = 1,
    Aborted = 2,
}

#[derive(Clone, Debug)]
pub struct UploadStatus {
    pub state: UploadState,
    pub declared_len: u64,
    pub received: u64,
    pub ranges: Vec<(u64, u64)>,
    pub expires_ms: i64,
}

fn upload_row(conn: &Connection, tenant: TenantId, id: UploadId) -> Result<Option<UploadRow>> {
    conn.prepare_cached(
        "SELECT state_code, declared_len, digest, received, ranges, expires_ms, object_digest
         FROM uploads WHERE id = ?1 AND tenant_id = ?2",
    )?
    .query_row(
        params![id.as_bytes().as_slice(), tenant.as_bytes().as_slice()],
        |row| {
            let blob = |index: usize| -> std::result::Result<Option<Digest>, rusqlite::Error> {
                row.get::<_, Option<Vec<u8>>>(index)?
                    .map(|d| {
                        <[u8; 32]>::try_from(d.as_slice())
                            .map(Digest::from_bytes)
                            .map_err(|_| rusqlite::Error::InvalidQuery)
                    })
                    .transpose()
            };
            Ok(UploadRow {
                state: match row.get::<_, i64>(0)? {
                    0 => UploadState::Open,
                    1 => UploadState::Committed,
                    _ => UploadState::Aborted,
                },
                declared_len: row.get::<_, i64>(1)? as u64,
                digest: blob(2)?,
                received: row.get::<_, i64>(3)? as u64,
                ranges: decode_ranges(&row.get::<_, Vec<u8>>(4)?)
                    .map_err(|_| rusqlite::Error::InvalidQuery)?,
                expires_ms: row.get(5)?,
                object_digest: blob(6)?,
            })
        },
    )
    .optional()
    .map_err(Error::from)
}

fn encode_ranges(ranges: &[(u64, u64)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ranges.len() * 16);
    binary::put_ranges(&mut out, ranges);
    out
}

fn decode_ranges(bytes: &[u8]) -> Result<Vec<(u64, u64)>> {
    if !bytes.len().is_multiple_of(16) || bytes.len() / 16 > MAX_UPLOAD_RANGES {
        return Err(Error::Corrupt("upload ranges"));
    }
    Ok(binary::ranges(bytes).collect())
}

fn ranges_insert(ranges: &mut Vec<(u64, u64)>, start: u64, end: u64) -> Result<()> {
    if start >= end {
        return Err(Error::InvalidInput("chunk range"));
    }
    let (mut start, mut end) = (start, end);
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(ranges.len() + 1);
    let mut placed = false;
    for &(s, e) in ranges.iter() {
        if e < start {
            out.push((s, e));
        } else if s > end {
            if !placed {
                out.push((start, end));
                placed = true;
            }
            out.push((s, e));
        } else {
            start = start.min(s);
            end = end.max(e);
        }
    }
    if !placed {
        out.push((start, end));
    }
    if out.len() > MAX_UPLOAD_RANGES {
        return Err(Error::InvalidInput("upload fragmentation"));
    }
    *ranges = out;
    Ok(())
}
