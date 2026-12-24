//! Payload bytes are never synced: a cache that a power loss damages only has to be noticed. Every generation names
//! the boot its payload was written or last verified in. Within that boot the page cache is what was written; after
//! it, the payload is read against its digests once before it is served.

use std::{fs, path::Path, sync::OnceLock};

use crate::{
    manifest::FilesBlob,
    outcome::Miss,
    publish::{COPY_BYTES, hash_reader},
};

pub(crate) const BOOT_NAME: &str = "boot";

fn boot() -> Option<&'static [u8]> {
    static BOOT: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    BOOT.get_or_init(|| {
        fs::read("/proc/sys/kernel/random/boot_id")
            .ok()
            .filter(|id| !id.is_empty())
    })
    .as_deref()
}

/// Unsynced on purpose: a marker that is lost or torn means the payload is verified again.
pub(crate) fn mark(generation: &Path) {
    if let Some(boot) = boot() {
        let _ = fs::write(generation.join(BOOT_NAME), boot);
    }
}

pub(crate) fn ensure(generation: &Path, blob: &FilesBlob) -> Result<(), Miss> {
    let written = fs::read(generation.join(BOOT_NAME)).ok();
    if written.is_some() && written.as_deref() == boot() {
        return Ok(());
    }
    let mut buf = vec![0u8; COPY_BYTES];
    for entry in &blob.entries {
        let digest = fs::File::open(generation.join(&entry.path))
            .and_then(|mut file| hash_reader(&mut file, entry.size, &mut buf))
            .map_err(|_| Miss::Corrupt)?;
        if digest != entry.digest {
            return Err(Miss::Corrupt);
        }
    }
    mark(generation);
    Ok(())
}
