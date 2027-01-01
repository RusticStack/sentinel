use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

use rusqlite::Transaction;
use sentinel_core::{TenantId, UnixMillis};

use super::{
    CHUNK, Digest, Objects,
    pins::{Pins, lock_pins, unpin},
    reclaim::Owner,
};
use crate::{Error, Result, space::Admission};

#[derive(Clone, Copy, Debug, Default)]
pub struct Expect {
    pub len: Option<u64>,
    pub digest: Option<Digest>,
}

pub struct Staged {
    pub(super) tenant: TenantId,
    pub(super) digest: Digest,
    pub(super) len: u64,
    pub(super) pin: Option<Pins>,
    pub(super) charge: Option<(Arc<Admission>, u64)>,
}

impl Drop for Staged {
    fn drop(&mut self) {
        if let Some((admission, bytes)) = self.charge.take() {
            admission.release(self.tenant, bytes);
        }
        if let Some(pins) = self.pin.take() {
            unpin(&mut lock_pins(&pins), (self.tenant, self.digest));
        }
    }
}

pub struct Staging {
    file: File,
    tmp: PathBuf,
    hasher: blake3::Hasher,
    written: u64,
    limit: u64,
    tenant: TenantId,
    admission: Option<Arc<Admission>>,
    charged: u64,
}

impl Staging {
    pub fn written(&self) -> u64 {
        self.written
    }
    fn into_parts(self) -> (File, PathBuf, Option<(Arc<Admission>, u64)>) {
        let this = std::mem::ManuallyDrop::new(self);
        // SAFETY: every field is read at most once and `this` is never
        // dropped, so nothing is released twice.
        unsafe {
            (
                std::ptr::read(&this.file),
                std::ptr::read(&this.tmp),
                std::ptr::read(&this.admission).map(|a| (a, this.charged)),
            )
        }
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        if let Some(admission) = &self.admission {
            admission.release(self.tenant, self.charged);
        }
        let _ = fs::remove_file(&self.tmp);
    }
}

impl Staged {
    pub fn digest(&self) -> Digest {
        self.digest
    }
    pub fn len(&self) -> u64 {
        self.len
    }
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Objects {
    pub fn stage(
        &self,
        tenant: TenantId,
        mut reader: impl Read,
        limit: u64,
        expect: Expect,
    ) -> Result<Staged> {
        let admission = self.admission.get().cloned();
        let mut charged = 0u64;
        let tmp = self.tmp();
        let outcome = (|| -> Result<Staged> {
            let mut file = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
            let mut hasher = blake3::Hasher::new();
            let mut buf = vec![0u8; CHUNK];
            let mut len = 0u64;
            loop {
                let got = reader.read(&mut buf)?;
                if got == 0 {
                    break;
                }
                len += got as u64;
                if len > limit {
                    return Err(Error::InvalidInput("object size"));
                }
                if let Some(a) = &admission {
                    a.admit(tenant, got as u64)?;
                    charged += got as u64;
                }
                hasher.update(&buf[..got]);
                file.write_all(&buf[..got])?;
            }
            let digest = Digest(*hasher.finalize().as_bytes());
            if let Some(declared) = expect.len
                && declared != len
            {
                return Err(Error::InvalidInput("object length"));
            }
            if let Some(declared) = expect.digest
                && declared != digest
            {
                return Err(Error::InvalidInput("object digest"));
            }
            self.place(tenant, digest, len, file, &tmp)
        })();
        match outcome {
            Ok(mut staged) => {
                staged.charge = admission.map(|a| (a, charged));
                Ok(staged)
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                if let Some(a) = &admission {
                    a.release(tenant, charged);
                }
                Err(e)
            }
        }
    }

    fn place(
        &self,
        tenant: TenantId,
        digest: Digest,
        len: u64,
        file: File,
        tmp: &Path,
    ) -> Result<Staged> {
        let path = self.object_path(tenant, &digest);
        let dir = path.parent().expect("object path has a parent");
        self.ensure_dir(dir)?;
        // Looked up and pinned under one lock, so no removal can take the file between the two. The pin lasts until the
        // stage is dropped, after its row committed.
        let exists = {
            let mut pins = lock_pins(&self.pins);
            let exists = path.exists();
            *pins.entry((tenant, digest)).or_insert(0) += 1;
            exists
        };
        let staged = Staged {
            tenant,
            digest,
            len,
            pin: Some(Arc::clone(&self.pins)),
            charge: None,
        };
        if exists {
            drop(file);
            let _ = fs::remove_file(tmp);
        } else {
            file.sync_data()?;
            drop(file);
            fs::rename(tmp, &path)?;
            self.sync_placed(dir)?;
        }
        Ok(staged)
    }

    pub fn stage_begin(&self, tenant: TenantId, limit: u64) -> Result<Staging> {
        let tmp = self.tmp();
        let file = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        Ok(Staging {
            file,
            tmp,
            hasher: blake3::Hasher::new(),
            written: 0,
            limit,
            tenant,
            admission: self.admission.get().cloned(),
            charged: 0,
        })
    }

    pub fn stage_write(&self, staging: &mut Staging, bytes: &[u8]) -> Result<()> {
        let next = staging
            .written
            .checked_add(bytes.len() as u64)
            .ok_or(Error::InvalidInput("object size"))?;
        if next > staging.limit {
            return Err(Error::InvalidInput("object size"));
        }
        if let Some(a) = &staging.admission {
            a.admit(staging.tenant, bytes.len() as u64)?;
        }
        if let Err(e) = staging.file.write_all(bytes) {
            if let Some(a) = &staging.admission {
                a.release(staging.tenant, bytes.len() as u64);
            }
            return Err(e.into());
        }
        staging.charged += bytes.len() as u64;
        staging.hasher.update(bytes);
        staging.written = next;
        Ok(())
    }

    pub fn stage_seal(&self, tenant: TenantId, staging: Staging, expected: u64) -> Result<Staged> {
        if staging.written != expected {
            return Err(Error::InvalidInput("object length"));
        }
        let digest = Digest(*staging.hasher.finalize().as_bytes());
        let (file, tmp, charge) = staging.into_parts();
        match self.place(tenant, digest, expected, file, &tmp) {
            Ok(mut staged) => {
                staged.charge = charge;
                Ok(staged)
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                if let Some((admission, bytes)) = charge {
                    admission.release(tenant, bytes);
                }
                Err(e)
            }
        }
    }

    /// An error leaves the transaction uncommitted; the caller must not swallow it.
    pub fn commit(&self, tx: &Transaction<'_>, staged: &Staged) -> Result<bool> {
        let changed = tx
            .prepare_cached(
                "INSERT OR IGNORE INTO objects(tenant_id, digest, len, created_ms)
             VALUES (?1, ?2, ?3, ?4)",
            )?
            .execute((
                staged.tenant.as_bytes().as_slice(),
                staged.digest.as_bytes().as_slice(),
                staged.len as i64,
                UnixMillis::now().0,
            ))?;
        // A sealed upload swaps its reservation for the object: a check would count the bytes twice.
        if changed == 1 && staged.charge.is_some() {
            let owned = self.owed(tx, staged.tenant)?.saturating_sub(staged.len);
            crate::retention::check_tenant(tx, &self.deployment(), staged.tenant, owned, 0)?;
        }
        Ok(changed == 1)
    }

    pub fn discard(&self, tx: &Transaction<'_>, mut staged: Staged) -> Result<bool> {
        let key = (staged.tenant, staged.digest);
        let path = self.object_path(key.0, &key.1);
        let mut pins = lock_pins(&self.pins);
        if staged.pin.take().is_some() {
            unpin(&mut pins, key);
        }
        let removed = self.remove_unowned(tx, &pins, &Owner::Object(key.0, key.1), &path, false);
        drop(pins);
        drop(staged);
        removed
    }
}
