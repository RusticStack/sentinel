//! What one worker keeps for one tenant on its disk is named, and on a machine where others have root encrypted, under a key that the
//! controller derives and sends with each job. The worker holds it in memory only, so nobody reading the disk learns
//! from a name whose it is, and two workers do not share a name.

use std::sync::LazyLock;

use zeroize::{Zeroize, Zeroizing};

use crate::sealed::Key;

const NAME_CONTEXT: &str = "sentinel 2026-12 worker storage name";

const DIRECTORY_CONTEXT: &str = "sentinel 2026-12 worker storage directory";

/// One worker's key for one tenant. The default is no secret; it names what no tenant has asked for.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct StorageKey([u8; 32]);

impl Drop for StorageKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for StorageKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StorageKey(..)")
    }
}

impl StorageKey {
    /// A controller without a key file derives from a key of its process, so its workers' caches last as long as it runs.
    pub fn derive(key: Option<&Key>, worker: &[u8; 16], tenant: &[u8; 16]) -> StorageKey {
        static PROCESS: LazyLock<[u8; 32]> = LazyLock::new(|| {
            let mut key = [0; 32];
            getrandom::fill(&mut key).expect("operating system entropy");
            key
        });
        let root = key.map_or(&*PROCESS, Key::storage_key);
        let mut hasher = blake3::Hasher::new_keyed(root);
        hasher.update(worker).update(tenant);
        let derived = StorageKey(*hasher.finalize().as_bytes());
        hasher.zeroize();
        derived
    }

    pub fn from_bytes(bytes: [u8; 32]) -> StorageKey {
        StorageKey(bytes)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// What the file system encrypts the tenant's directory under.
    pub fn directory(&self) -> Zeroizing<[u8; 64]> {
        let mut key = Zeroizing::new([0; 64]);
        let mut hasher = blake3::Hasher::new_derive_key(DIRECTORY_CONTEXT);
        hasher.update(&self.0).finalize_xof().fill(&mut *key);
        hasher.zeroize();
        key
    }

    /// A file name of 32 hexadecimal digits for `parts`, which say what is named. Their borders count.
    pub fn name(&self, parts: &[&[u8]]) -> String {
        let mut key = blake3::derive_key(NAME_CONTEXT, &self.0);
        let mut hasher = blake3::Hasher::new_keyed(&key);
        for part in parts {
            hasher
                .update(&(part.len() as u64).to_le_bytes())
                .update(part);
        }
        let mut name = hasher.finalize().to_hex();
        key.zeroize();
        hasher.zeroize();
        name.truncate(32);
        name.as_str().to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_depends_on_worker_tenant_and_every_part() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        Key::create(&path).unwrap();
        let key = Key::load(&path).unwrap();
        let of =
            |worker: u8, tenant: u8| StorageKey::derive(Some(&key), &[worker; 16], &[tenant; 16]);
        let name = of(1, 1).name(&[b"mirror", b"repository"]);
        assert_eq!(name, of(1, 1).name(&[b"mirror", b"repository"]));
        assert_eq!(name.len(), 32);
        for other in [
            of(2, 1).name(&[b"mirror", b"repository"]),
            of(1, 2).name(&[b"mirror", b"repository"]),
            of(1, 1).name(&[b"mirrorr", b"epository"]),
            StorageKey::derive(None, &[1; 16], &[1; 16]).name(&[b"mirror", b"repository"]),
        ] {
            assert_ne!(name, other);
        }
        assert_ne!(of(1, 1).directory(), of(1, 2).directory());
        assert_eq!(format!("{:?}", of(1, 1)), "StorageKey(..)");
    }
}
