use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    sync::Arc,
};

use rusqlite::{Connection, OptionalExtension};
use sentinel_core::{TenantId, UnixMillis};

use super::{
    CHUNK, Digest, Objects,
    pins::{Pins, lock_pins, unpin},
};
use crate::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meta {
    pub len: u64,
    pub created_ms: UnixMillis,
}

impl Objects {
    fn open_file(&self, tenant: TenantId, digest: Digest) -> Result<File> {
        File::open(self.object_path(tenant, &digest)).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Error::Corrupt("object missing"),
            _ => Error::Io(e),
        })
    }

    /// Opens one manifest entry for streaming without a metadata round trip: the manifest already names the
    /// object's digest and length. The file is pinned while the reader lives. The caller verifies the bytes;
    /// nothing here does.
    pub fn open_entry(&self, tenant: TenantId, digest: Digest) -> Result<Reader> {
        let file = self.open_file(tenant, digest)?;
        *lock_pins(&self.pins).entry((tenant, digest)).or_insert(0) += 1;
        Ok(Reader {
            file,
            key: (tenant, digest),
            pins: Arc::clone(&self.pins),
        })
    }

    pub fn meta(&self, conn: &Connection, tenant: TenantId, digest: Digest) -> Result<Meta> {
        conn.prepare_cached(
            "SELECT len, created_ms FROM objects WHERE tenant_id = ?1 AND digest = ?2",
        )?
        .query_row(
            (tenant.as_bytes().as_slice(), digest.as_bytes().as_slice()),
            |row| {
                Ok(Meta {
                    len: row.get::<_, i64>(0)? as u64,
                    created_ms: UnixMillis(row.get(1)?),
                })
            },
        )
        .optional()?
        .ok_or(Error::NotFound)
    }

    /// Whether this tenant already holds exactly these bytes: the question digest-first publication asks before a
    /// body travels. The lookup is tenant-scoped, so another tenant's object answers `false` and neither a body
    /// nor the answer says anything about it.
    pub fn holds(conn: &Connection, tenant: TenantId, digest: Digest, len: u64) -> Result<bool> {
        Ok(conn
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM objects WHERE tenant_id = ?1 AND digest = ?2 AND len = ?3)",
            )?
            .query_row(
                (
                    tenant.as_bytes().as_slice(),
                    digest.as_bytes().as_slice(),
                    len as i64,
                ),
                |r| r.get::<_, bool>(0),
            )?)
    }

    pub fn read(
        &self,
        conn: &Connection,
        tenant: TenantId,
        digest: Digest,
        out: &mut impl Write,
    ) -> Result<u64> {
        let meta = self.meta(conn, tenant, digest)?;
        let mut file = self.open_file(tenant, digest)?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; CHUNK];
        let mut len = 0u64;
        loop {
            let got = file.read(&mut buf)?;
            if got == 0 {
                break;
            }
            len += got as u64;
            if len > meta.len {
                return Err(Error::Corrupt("object length"));
            }
            hasher.update(&buf[..got]);
            out.write_all(&buf[..got])?;
        }
        if len != meta.len || Digest(*hasher.finalize().as_bytes()) != digest {
            return Err(Error::Corrupt("object content"));
        }
        Ok(len)
    }

    pub fn open_read(
        &self,
        conn: &Connection,
        tenant: TenantId,
        digest: Digest,
    ) -> Result<(Reader, u64)> {
        let meta = self.meta(conn, tenant, digest)?;
        Ok((self.open_entry(tenant, digest)?, meta.len))
    }
}

pub struct Reader {
    file: File,
    key: (TenantId, Digest),
    pins: Pins,
}

impl Read for Reader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.file.read(buf)
    }
}

impl Seek for Reader {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.file.seek(pos)
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        unpin(&mut lock_pins(&self.pins), self.key);
    }
}
