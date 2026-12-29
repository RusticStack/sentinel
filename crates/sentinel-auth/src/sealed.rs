//! The key lives outside the database, so a stolen `metadata.sqlite` yields no TOTP seed and cannot mint codes.
//! A value is sealed together with the identity of the row that owns it, so it does not open in another row.

use std::{io::Write, path::Path};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, AeadInOut, Payload},
};
use zeroize::Zeroize;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
/// The leading byte of a sealed value: version, key id, nonce, ciphertext with its tag.
const VERSION: u8 = 1;
const HEADER_LEN: usize = 5;
/// The key file: magic, active key id, key count, then every key as id and bytes, ascending.
const MAGIC: &[u8; 8] = b"SNTLKEY1";
const MAX_KEYS: usize = 32;
const MAX_KEY_FILE: usize = 13 + MAX_KEYS * 36;
const TAG_LEN: usize = 16;
/// Changing it makes every stored retry fingerprint stop matching. No sealed value depends on it.
const FINGERPRINT_CONTEXT: &str = "sentinel 2026-09-26 stored request fingerprint v1";
/// Changing it ends every outstanding download link.
const LINK_CONTEXT: &str = "sentinel 2026-11-19 short-lived download link v1";
const STORAGE_CONTEXT: &str = "sentinel 2026-12-29 worker storage v1";

/// The optional repository is flagged and the name has its length before it, so no two owners, names or versions share
/// a context.
pub fn secret_context(
    tenant: &[u8; 16],
    repo: Option<&[u8; 16]>,
    name: &str,
    version: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(11 + 16 + 1 + 16 + 4 + name.len() + 8);
    out.extend_from_slice(b"secret/v1:\x00");
    out.extend_from_slice(tenant);
    match repo {
        Some(repo) => {
            out.push(1);
            out.extend_from_slice(repo);
        }
        None => out.push(0),
    }
    out.extend_from_slice(
        &u32::try_from(name.len())
            .expect("bounded secret name")
            .to_be_bytes(),
    );
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&version.to_be_bytes());
    out
}

/// The key a sealed value was written under, or `None` for bytes that are not one.
pub fn key_id(sealed: &[u8]) -> Option<u32> {
    match sealed.first_chunk::<HEADER_LEN>()? {
        [VERSION, id @ ..] => Some(u32::from_be_bytes(*id)),
        _ => None,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum SealError {
    Key(&'static str),
    Unsealable,
}

pub struct Key {
    active: u32,
    keys: Vec<(u32, chacha20poly1305::Key)>,
    fingerprint_key: [u8; 32],
    link_key: [u8; 32],
    storage_key: [u8; 32],
}

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key(redacted)")
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        for (_, key) in &mut self.keys {
            key.as_mut_slice().zeroize();
        }
        self.fingerprint_key.zeroize();
        self.link_key.zeroize();
        self.storage_key.zeroize();
    }
}

/// Keyed, because a plain hash of a low-entropy secret could be guessed from the database alone. The key follows the
/// active one, so a rotation makes earlier fingerprints stop matching.
pub struct Fingerprinter(blake3::Hasher);

impl Fingerprinter {
    pub fn update(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(bytes);
        self
    }

    pub fn finish(self) -> u128 {
        let mut out = [0u8; 16];
        out.copy_from_slice(&self.0.finalize().as_bytes()[..16]);
        u128::from_le_bytes(out)
    }
}

impl Drop for Fingerprinter {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

struct KeyBytes(Vec<u8>);

impl Drop for KeyBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The file a key file is copied to before it changes. It is open before the caller gives up the rights it takes to
/// write there.
pub struct KeyBackup {
    file: std::fs::File,
    path: std::path::PathBuf,
    #[cfg(unix)]
    dir: std::fs::File,
    written: bool,
}

impl KeyBackup {
    /// An empty file is taken over: an attempt that failed may have left it.
    pub fn create(path: &Path) -> Result<KeyBackup, SealError> {
        const REFUSED: SealError = SealError::Key("cannot create key backup");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
            options.mode(0o600).custom_flags(flags.bits() as i32);
        }
        let file = options.open(path).map_err(|_| REFUSED)?;
        let meta = file.metadata().map_err(|_| REFUSED)?;
        if !meta.is_file() || meta.len() != 0 {
            return Err(SealError::Key("the key backup exists already"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.mode() & 0o077 != 0 || meta.uid() != rustix::process::geteuid().as_raw() {
                return Err(SealError::Key("the key backup exists already"));
            }
        }
        Ok(KeyBackup {
            file,
            path: path.to_owned(),
            #[cfg(unix)]
            dir: std::fs::File::open(path.parent().unwrap_or(Path::new(".")))
                .map_err(|_| REFUSED)?,
            written: false,
        })
    }

    fn write(mut self, bytes: &KeyBytes) -> Result<(), SealError> {
        self.file
            .write_all(&bytes.0)
            .and_then(|()| self.file.sync_all())
            .map_err(|_| SealError::Key("cannot write key backup"))?;
        self.written = true;
        #[cfg(unix)]
        self.dir
            .sync_all()
            .map_err(|_| SealError::Key("cannot sync key backup directory"))?;
        Ok(())
    }
}

impl Drop for KeyBackup {
    fn drop(&mut self) {
        // Without the right to remove it, an empty file stays, which the next attempt takes over.
        if !self.written {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

impl Key {
    pub fn load(path: &Path) -> Result<Key, SealError> {
        let bytes = read_key_file(path)?;
        Self::decode(&bytes.0)
    }

    fn from_keys(active: u32, keys: Vec<(u32, chacha20poly1305::Key)>) -> Self {
        let active_key = &keys.last().expect("at least one key").1;
        let mut material = [0u8; KEY_LEN];
        material.copy_from_slice(active_key.as_slice());
        let fingerprint_key = blake3::derive_key(FINGERPRINT_CONTEXT, &material);
        let link_key = blake3::derive_key(LINK_CONTEXT, &material);
        let storage_key = blake3::derive_key(STORAGE_CONTEXT, &material);
        material.zeroize();
        Self {
            active,
            keys,
            fingerprint_key,
            link_key,
            storage_key,
        }
    }

    fn decode(bytes: &[u8]) -> Result<Self, SealError> {
        if bytes.len() < 13 || &bytes[..8] != MAGIC {
            return Err(SealError::Key("invalid key file"));
        }
        let active = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
        let count = bytes[12] as usize;
        if count == 0 || count > MAX_KEYS || bytes.len() != 13 + count * 36 {
            return Err(SealError::Key("invalid key file"));
        }
        let mut keys: Vec<(u32, chacha20poly1305::Key)> = Vec::with_capacity(count);
        for entry in bytes[13..].as_chunks::<36>().0 {
            let id = u32::from_be_bytes(entry[..4].try_into().unwrap());
            if keys.last().is_some_and(|(previous, _)| id <= *previous) {
                for (_, key) in &mut keys {
                    key.as_mut_slice().zeroize();
                }
                return Err(SealError::Key("unordered key identifiers"));
            }
            keys.push((id, chacha20poly1305::Key::try_from(&entry[4..]).unwrap()));
        }
        if keys.last().is_none_or(|(id, _)| *id != active) {
            for (_, key) in &mut keys {
                key.as_mut_slice().zeroize();
            }
            return Err(SealError::Key("active key missing"));
        }
        Ok(Self::from_keys(active, keys))
    }

    fn encode(&self) -> KeyBytes {
        let mut out = Vec::with_capacity(13 + self.keys.len() * 36);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.active.to_be_bytes());
        out.push(self.keys.len() as u8);
        for (id, key) in &self.keys {
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(key);
        }
        KeyBytes(out)
    }

    /// Refuses to overwrite: replacing a key makes every sealed value unreadable.
    pub fn create(path: &Path) -> Result<(), SealError> {
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes).expect("operating system entropy");
        let key = Self::from_keys(
            1,
            vec![(1, chacha20poly1305::Key::try_from(&bytes[..]).unwrap())],
        );
        bytes.zeroize();
        let encoded = key.encode();
        write_private(path, &encoded.0).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                SealError::Key("key file already exists")
            } else {
                SealError::Key("cannot write the key file")
            }
        })?;
        sync_parent(path).map_err(|_| SealError::Key("cannot sync key directory"))?;
        Ok(())
    }

    /// Writes the same key file elsewhere, in place of one that is there.
    pub fn save(&self, path: &Path) -> Result<(), SealError> {
        let staged = pending_path(path, self.active);
        clear_pending(&staged)?;
        replace(path, &staged, &self.encode())
    }

    /// Keeps every earlier key, so what they sealed still opens: an exposed key is out of use only after a reseal and
    /// `retire`. The controller must be stopped, or it goes on sealing under the key it has in memory.
    pub fn rotate(path: &Path, backup: KeyBackup) -> Result<u32, SealError> {
        let old = read_key_file(path)?;
        let mut key = Self::decode(&old.0)?;
        if key.keys.len() == MAX_KEYS {
            return Err(SealError::Key(
                "the key file holds 32 keys; reseal and retire old keys first",
            ));
        }
        if key.active == u32::MAX {
            return Err(SealError::Key("key identifiers are exhausted"));
        }
        let new_id = key.active + 1;
        let staged = pending_path(path, new_id);
        clear_pending(&staged)?;
        backup.write(&old)?;
        let mut fresh = [0u8; KEY_LEN];
        getrandom::fill(&mut fresh).expect("operating system entropy");
        let mut keys = std::mem::take(&mut key.keys);
        keys.push((new_id, chacha20poly1305::Key::try_from(&fresh[..]).unwrap()));
        fresh.zeroize();
        let rotated = Self::from_keys(new_id, keys);
        replace(path, &staged, &rotated.encode())?;
        Ok(new_id)
    }

    /// Drops every key but the active one. The caller has made sure that no stored value needs them; older database
    /// snapshots then open only with `backup`.
    pub fn retire(path: &Path, backup: KeyBackup) -> Result<usize, SealError> {
        let old = read_key_file(path)?;
        let mut key = Self::decode(&old.0)?;
        let retired = key.keys.len() - 1;
        if retired == 0 {
            return Ok(0);
        }
        let staged = pending_path(path, key.active);
        clear_pending(&staged)?;
        backup.write(&old)?;
        let mut keys = std::mem::take(&mut key.keys);
        let active = keys.pop().expect("an active key");
        for (_, retired) in &mut keys {
            retired.as_mut_slice().zeroize();
        }
        let kept = Self::from_keys(key.active, vec![active]);
        replace(path, &staged, &kept.encode())?;
        Ok(retired)
    }

    pub fn active_id(&self) -> u32 {
        self.active
    }

    pub fn contains(&self, id: u32) -> bool {
        self.keys
            .binary_search_by_key(&id, |(candidate, _)| *candidate)
            .is_ok()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Signs short-lived download links. Derived from the active key alone, so rotating the key retires every link a
    /// previous epoch minted, and the epoch in a token names the key that has to verify it.
    pub fn link_key(&self) -> &[u8; 32] {
        &self.link_key
    }

    /// What [`crate::storage::StorageKey`] is derived from. A rotation empties the workers' caches.
    pub(crate) fn storage_key(&self) -> &[u8; 32] {
        &self.storage_key
    }

    pub fn fingerprinter(&self) -> Fingerprinter {
        Fingerprinter(blake3::Hasher::new_keyed(&self.fingerprint_key))
    }

    pub fn reseal(&self, context: &[u8], sealed: &[u8]) -> Result<Option<Vec<u8>>, SealError> {
        if key_id(sealed) == Some(self.active) {
            return Ok(None);
        }
        let mut plain = self.open(context, sealed)?;
        let fresh = self.seal(context, &plain);
        plain.zeroize();
        Ok(Some(fresh))
    }

    fn active_key(&self) -> &chacha20poly1305::Key {
        &self.keys.last().unwrap().1
    }
    pub fn seal(&self, context: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).expect("operating system entropy");
        let mut header = [0u8; HEADER_LEN];
        header[0] = VERSION;
        header[1..].copy_from_slice(&self.active.to_be_bytes());
        let mut aad = Vec::with_capacity(header.len() + context.len());
        aad.extend_from_slice(&header);
        aad.extend_from_slice(context);
        let mut out = Vec::with_capacity(HEADER_LEN + NONCE_LEN + plaintext.len() + TAG_LEN);
        out.extend_from_slice(&header);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(plaintext);
        let tag = XChaCha20Poly1305::new(self.active_key())
            .encrypt_inout_detached(
                &XNonce::from(nonce),
                &aad,
                (&mut out[HEADER_LEN + NONCE_LEN..]).into(),
            )
            .expect("xchacha20-poly1305 encryption");
        out.extend_from_slice(&tag);
        out
    }

    pub fn open(&self, context: &[u8], sealed: &[u8]) -> Result<Vec<u8>, SealError> {
        let id = key_id(sealed).ok_or(SealError::Unsealable)?;
        if sealed.len() < HEADER_LEN + NONCE_LEN + TAG_LEN {
            return Err(SealError::Unsealable);
        }
        let index = self
            .keys
            .binary_search_by_key(&id, |(candidate, _)| *candidate)
            .map_err(|_| SealError::Unsealable)?;
        let key = &self.keys[index].1;
        let (header, rest) = sealed.split_at(HEADER_LEN);
        let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
        let aad = [header, context].concat();
        XChaCha20Poly1305::new(key)
            .decrypt(
                &XNonce::try_from(nonce).map_err(|_| SealError::Unsealable)?,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| SealError::Unsealable)
    }
}

fn read_key_file(path: &Path) -> Result<KeyBytes, SealError> {
    use crate::secret_file::{self, Refusal};
    let mut file = secret_file::open(path).map_err(|refusal| {
        SealError::Key(match refusal {
            Refusal::NotRegular => "key path is not a regular file",
            Refusal::Unreadable => "unreadable key file",
            Refusal::GroupOrOtherAccess => "key file must be owner-only",
            Refusal::WrongOwner => "key file must be owned by this user",
        })
    })?;
    match secret_file::read(&mut file, MAX_KEY_FILE) {
        Ok(Some(bytes)) => Ok(KeyBytes(bytes)),
        Ok(None) => Err(SealError::Key("invalid key file")),
        Err(_) => Err(SealError::Key("unreadable key file")),
    }
}

fn pending_path(path: &Path, id: u32) -> std::path::PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(format!("-{id}-pending"));
    path.with_file_name(name)
}

fn clear_pending(staged: &Path) -> Result<(), SealError> {
    match std::fs::remove_file(staged) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(SealError::Key(
            "cannot remove a stale pending key file beside the key",
        )),
    }
}

fn replace(path: &Path, staged: &Path, encoded: &KeyBytes) -> Result<(), SealError> {
    if write_private(staged, &encoded.0).is_err() {
        let _ = std::fs::remove_file(staged);
        return Err(SealError::Key("cannot stage the new key file"));
    }
    if std::fs::rename(staged, path).is_err() {
        let _ = std::fs::remove_file(staged);
        return Err(SealError::Key("cannot activate the new key file"));
    }
    sync_parent(path).map_err(|_| SealError::Key("cannot sync key directory"))
}

/// Created owner-only from the start: the key is never briefly world-readable.
#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> std::io::Result<()> {
    std::fs::File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    fn backup_to(path: &Path) -> KeyBackup {
        KeyBackup::create(path).unwrap()
    }

    fn scratch() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn a_sealed_value_opens_only_with_its_key_and_its_context() {
        let dir = scratch();
        let path = dir.path().join("master.key");
        Key::create(&path).unwrap();
        let key = Key::load(&path).unwrap();

        let sealed = key.seal(b"usr_a", b"a totp seed");
        assert_eq!(key.open(b"usr_a", &sealed).unwrap(), b"a totp seed");
        assert_eq!(key.open(b"usr_b", &sealed), Err(SealError::Unsealable));
        assert!(!sealed.windows(4).any(|w| w == b"totp"), "plaintext leaked");

        assert_ne!(sealed, key.seal(b"usr_a", b"a totp seed"));

        let other = dir.path().join("other.key");
        Key::create(&other).unwrap();
        let other = Key::load(&other).unwrap();
        assert_eq!(other.open(b"usr_a", &sealed), Err(SealError::Unsealable));
        assert!(!format!("{key:?}").contains("Key(["));
    }

    #[test]
    fn the_link_key_follows_the_active_epoch_and_no_other_subkey() {
        let dir = scratch();
        let path = dir.path().join("master.key");
        let other_path = dir.path().join("other.key");
        Key::create(&path).unwrap();
        Key::create(&other_path).unwrap();
        let key = Key::load(&path).unwrap();
        let first = *key.link_key();
        // Not the master key itself, and not any value a fingerprint of "link" would produce.
        let mut fingerprinter = key.fingerprinter();
        fingerprinter.update(b"link");
        let fingerprint = fingerprinter.finish().to_le_bytes();
        assert_ne!(&first[..16], &fingerprint[..]);
        assert_eq!(first, *Key::load(&path).unwrap().link_key());
        assert_ne!(first, *Key::load(&other_path).unwrap().link_key());
        let epoch = key.active_id();
        assert_eq!(
            Key::rotate(&path, backup_to(&dir.path().join("backup"))).unwrap(),
            epoch + 1
        );
        let rotated = Key::load(&path).unwrap();
        assert_eq!(rotated.active_id(), epoch + 1);
        assert_ne!(first, *rotated.link_key());
    }

    #[test]
    fn damaged_truncated_or_unknown_versions_are_refused() {
        let dir = scratch();
        let path = dir.path().join("master.key");
        Key::create(&path).unwrap();
        let key = Key::load(&path).unwrap();
        let sealed = key.seal(b"ctx", b"seed");

        for damaged in [
            Vec::new(),
            sealed[..1].to_vec(),
            sealed[..sealed.len() - 1].to_vec(),
            {
                let mut v = sealed.clone();
                v[0] = 3;
                v
            },
            {
                let mut v = sealed.clone();
                *v.last_mut().unwrap() ^= 1;
                v
            },
        ] {
            assert_eq!(key.open(b"ctx", &damaged), Err(SealError::Unsealable));
        }
    }

    #[test]
    fn a_key_file_is_created_once_and_must_be_the_right_size() {
        let dir = scratch();
        let path = dir.path().join("master.key");
        Key::create(&path).unwrap();
        assert_eq!(
            Key::create(&path),
            Err(SealError::Key("key file already exists"))
        );
        std::fs::write(&path, b"too short").unwrap();
        assert_matches!(Key::load(&path), Err(SealError::Key(_)));
        std::fs::write(&path, vec![0u8; MAX_KEY_FILE + 1]).unwrap();
        assert_eq!(
            Key::load(&path).err(),
            Some(SealError::Key("invalid key file"))
        );
        std::fs::remove_file(&path).unwrap();
        assert_matches!(Key::load(&path), Err(SealError::Key(_)));
        std::fs::create_dir(&path).unwrap();
        assert_matches!(Key::load(&path), Err(SealError::Key(_)));
    }

    #[test]
    fn rotation_preserves_old_values_and_backup_restores_matching_snapshot() {
        let dir = scratch();
        let path = dir.path().join("master.key");
        let backup = dir.path().join("master.backup");
        Key::create(&path).unwrap();
        let old = Key::load(&path).unwrap();
        let before = old.seal(b"tenant/repo/name/version", b"before");
        assert_eq!(Key::rotate(&path, backup_to(&backup)).unwrap(), 2);
        let current = Key::load(&path).unwrap();
        assert_eq!(
            current.open(b"tenant/repo/name/version", &before).unwrap(),
            b"before"
        );
        let after = current.seal(b"tenant/repo/name/version", b"after");
        assert_eq!(after[0], VERSION);
        assert_eq!(&after[1..5], &2u32.to_be_bytes());
        assert_eq!(
            Key::load(&backup)
                .unwrap()
                .open(b"tenant/repo/name/version", &before)
                .unwrap(),
            b"before"
        );
        assert_eq!(
            Key::load(&backup)
                .unwrap()
                .open(b"tenant/repo/name/version", &after),
            Err(SealError::Unsealable)
        );
        assert_eq!(
            KeyBackup::create(&backup).err(),
            Some(SealError::Key("the key backup exists already"))
        );
        let mut swapped = after.clone();
        swapped[4] = 1;
        assert_eq!(
            current.open(b"tenant/repo/name/version", &swapped),
            Err(SealError::Unsealable)
        );
        assert_eq!(
            current.open(b"tenant/other/name/version", &after),
            Err(SealError::Unsealable)
        );
    }

    #[test]
    fn bytes_that_are_not_this_format_are_refused() {
        let dir = scratch();
        let path = dir.path().join("master.key");
        Key::create(&path).unwrap();
        let key = Key::load(&path).unwrap();
        let sealed = key.seal(b"row", b"value");
        assert_eq!((sealed[0], key_id(&sealed)), (VERSION, Some(1)));
        let mut other = sealed.clone();
        other[0] = VERSION + 1;
        assert_eq!(key_id(&other), None);
        for bad in [
            &other[..],
            &sealed[..HEADER_LEN - 1],
            &sealed[..HEADER_LEN + NONCE_LEN],
            b"",
        ] {
            assert_eq!(key.open(b"row", bad), Err(SealError::Unsealable));
        }

        let mut file = std::fs::read(&path).unwrap();
        assert_eq!(&file[..8], MAGIC);
        file[7] += 1;
        assert_matches!(Key::decode(&file), Err(SealError::Key(_)));
        assert_matches!(Key::decode(&[7; KEY_LEN]), Err(SealError::Key(_)));
    }

    #[test]
    fn secret_context_binds_every_owner_and_version_component() {
        let dir = scratch();
        let path = dir.path().join("master.key");
        Key::create(&path).unwrap();
        let key = Key::load(&path).unwrap();
        let tenant = [1; 16];
        let repo = [2; 16];
        let context = secret_context(&tenant, Some(&repo), "TOKEN", 4);
        let sealed = key.seal(&context, b"value");
        assert_eq!(key.open(&context, &sealed).unwrap(), b"value");
        for wrong in [
            secret_context(&[3; 16], Some(&repo), "TOKEN", 4),
            secret_context(&tenant, Some(&[3; 16]), "TOKEN", 4),
            secret_context(&tenant, None, "TOKEN", 4),
            secret_context(&tenant, Some(&repo), "TOKEN2", 4),
            secret_context(&tenant, Some(&repo), "TOKEN", 5),
        ] {
            assert_eq!(key.open(&wrong, &sealed), Err(SealError::Unsealable));
        }
    }

    #[test]
    fn a_stale_pending_key_file_does_not_block_rotation() {
        let dir = scratch();
        let path = dir.path().join("master.key");
        Key::create(&path).unwrap();
        let stale = dir.path().join("master.key-2-pending");
        std::fs::write(&stale, b"left behind by a crash").unwrap();
        assert_eq!(
            Key::rotate(&path, backup_to(&dir.path().join("backup"))).unwrap(),
            2
        );
        assert!(!stale.exists());
        assert_eq!(Key::load(&path).unwrap().active_id(), 2);
    }

    #[test]
    fn reseal_then_retire_drops_old_keys_and_lifts_the_rotation_ceiling() {
        let dir = scratch();
        let path = dir.path().join("master.key");
        Key::create(&path).unwrap();
        let original = Key::load(&path).unwrap();
        let old = original.seal(b"row", b"value");
        for n in 0..(MAX_KEYS - 1) {
            Key::rotate(&path, backup_to(&dir.path().join(format!("rotate-{n}")))).unwrap();
        }
        assert_eq!(
            Key::rotate(&path, backup_to(&dir.path().join("full"))),
            Err(SealError::Key(
                "the key file holds 32 keys; reseal and retire old keys first"
            ))
        );
        let full = Key::load(&path).unwrap();
        assert_eq!(full.len(), MAX_KEYS);
        let resealed = full.reseal(b"row", &old).unwrap().unwrap();
        assert_eq!(key_id(&resealed), Some(full.active_id()));
        assert_eq!(full.reseal(b"row", &resealed).unwrap(), None);
        assert_eq!(full.reseal(b"other", &old), Err(SealError::Unsealable));

        let backup = dir.path().join("retire-backup");
        assert_eq!(
            Key::retire(&path, backup_to(&backup)).unwrap(),
            MAX_KEYS - 1
        );
        let kept = Key::load(&path).unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept.active_id(), full.active_id());
        assert_eq!(kept.open(b"row", &resealed).unwrap(), b"value");
        assert_eq!(kept.open(b"row", &old), Err(SealError::Unsealable));
        assert_eq!(
            Key::load(&backup).unwrap().open(b"row", &old).unwrap(),
            b"value"
        );
        let again = dir.path().join("again");
        assert_eq!(Key::retire(&path, backup_to(&again)).unwrap(), 0);
        assert!(!again.exists());
        assert!(Key::rotate(&path, backup_to(&dir.path().join("after-retire"))).is_ok());
    }

    #[test]
    fn fingerprints_are_keyed_by_the_master_key() {
        let dir = scratch();
        let (a, b) = (dir.path().join("a.key"), dir.path().join("b.key"));
        Key::create(&a).unwrap();
        Key::create(&b).unwrap();
        let (a, b) = (Key::load(&a).unwrap(), Key::load(&b).unwrap());
        let mac = |key: &Key, value: &[u8]| {
            let mut f = key.fingerprinter();
            f.update(b"TOKEN").update(value);
            f.finish()
        };
        assert_eq!(mac(&a, b"hunter2"), mac(&a, b"hunter2"));
        assert_ne!(mac(&a, b"hunter2"), mac(&a, b"hunter3"));
        assert_ne!(mac(&a, b"hunter2"), mac(&b, b"hunter2"));
        let unkeyed = blake3::hash(b"TOKENhunter2");
        assert_ne!(
            &mac(&a, b"hunter2").to_le_bytes()[..],
            &unkeyed.as_bytes()[..16]
        );
    }

    #[cfg(unix)]
    #[test]
    fn loose_key_permissions_and_links_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch();
        let path = dir.path().join("master.key");
        Key::create(&path).unwrap();
        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(
            Key::load(&link).err(),
            Some(SealError::Key("key path is not a regular file"))
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_matches!(
            Key::load(&path),
            Err(SealError::Key("key file must be owner-only"))
        );
    }
}
