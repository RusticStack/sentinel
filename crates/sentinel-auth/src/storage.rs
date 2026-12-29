//! What one worker keeps for one tenant on its disk is named, and on a machine where others have root sealed, under a key that the
//! controller derives and sends with each job. The worker holds it in memory only, so nobody reading the disk learns
//! from a name whose it is, and two workers do not share a name.

use std::{
    io::{self, Read, Write},
    sync::LazyLock,
};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use zeroize::Zeroize;

use crate::sealed::Key;

const NAME_CONTEXT: &str = "sentinel 2026-12 worker storage name";

const SEAL_CONTEXT: &str = "sentinel 2026-12 worker storage seal";
const SEAL_MAGIC: &[u8; 8] = b"SNTLSF01";
const SALT_LEN: usize = 32;
/// Plain bytes in every block of a sealed file but the last.
const BLOCK: usize = 256 << 10;
const TAG: usize = 16;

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

/// A sealed file: magic, salt, then blocks of AES-256-GCM. Its key comes from the storage key, its name and its salt, so
/// it is used for this file alone and a nonce can be the number of the block. The nonce also says which block is the
/// last. A file that was moved, cut, extended or put together from others therefore does not open.
struct Blocks {
    key: LessSafeKey,
    count: u64,
}

impl Blocks {
    fn new(storage: &StorageKey, name: &str, salt: &[u8; SALT_LEN]) -> Blocks {
        let mut root = blake3::derive_key(SEAL_CONTEXT, &storage.0);
        let mut hasher = blake3::Hasher::new_keyed(&root);
        hasher.update(salt).update(name.as_bytes());
        let mut key = *hasher.finalize().as_bytes();
        let blocks = Blocks {
            key: LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).expect("a key of 32 bytes")),
            count: 0,
        };
        root.zeroize();
        hasher.zeroize();
        key.zeroize();
        blocks
    }

    fn nonce(&mut self, last: bool) -> Nonce {
        let mut nonce = [0; 12];
        nonce[..8].copy_from_slice(&self.count.to_be_bytes());
        nonce[11] = u8::from(last);
        self.count += 1;
        Nonce::assume_unique_for_key(nonce)
    }
}

/// Seals what is written to it. Without [`Sealer::finish`] the file does not open.
pub struct Sealer<W: Write> {
    out: W,
    blocks: Blocks,
    block: Vec<u8>,
}

impl<W: Write> Sealer<W> {
    fn put(&mut self, last: bool) -> io::Result<()> {
        let nonce = self.blocks.nonce(last);
        self.blocks
            .key
            .seal_in_place_append_tag(nonce, Aad::empty(), &mut self.block)
            .map_err(|_| io::Error::other("sealing failed"))?;
        self.out.write_all(&self.block)?;
        self.block.clear();
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<W> {
        self.put(true)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

impl<W: Write> Write for Sealer<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.block.len() == BLOCK {
            self.put(false)?;
        }
        let taken = bytes.len().min(BLOCK - self.block.len());
        self.block.extend_from_slice(&bytes[..taken]);
        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Reads a sealed file. Every byte it hands out was checked, and the end is an error unless it is the sealed one.
pub struct Opener<R: Read> {
    from: R,
    blocks: Blocks,
    block: Vec<u8>,
    at: usize,
    end: usize,
    /// Read ahead, because only what follows tells whether a block is the last.
    ahead: Vec<u8>,
    ahead_len: usize,
}

fn read_full(from: &mut impl Read, into: &mut [u8]) -> io::Result<usize> {
    let mut len = 0;
    while len < into.len() {
        match from.read(&mut into[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(len)
}

impl<R: Read> Opener<R> {
    fn next(&mut self) -> io::Result<bool> {
        if self.ahead_len == 0 {
            return Ok(false);
        }
        std::mem::swap(&mut self.block, &mut self.ahead);
        let sealed = self.ahead_len;
        self.ahead_len = read_full(&mut self.from, &mut self.ahead)?;
        let nonce = self.blocks.nonce(self.ahead_len == 0);
        let plain = self
            .blocks
            .key
            .open_in_place(nonce, Aad::empty(), &mut self.block[..sealed])
            .map_err(|_| refused())?;
        self.end = plain.len();
        self.at = 0;
        Ok(true)
    }
}

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "not what was sealed under this name",
    )
}

impl<R: Read> Read for Opener<R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        while self.at == self.end {
            if !self.next()? {
                return Ok(0);
            }
        }
        let len = into.len().min(self.end - self.at);
        into[..len].copy_from_slice(&self.block[self.at..self.at + len]);
        self.at += len;
        Ok(len)
    }
}

impl StorageKey {
    /// Seals a file that only [`StorageKey::open`] with the same key and name reads.
    pub fn seal<W: Write>(&self, name: &str, mut out: W) -> io::Result<Sealer<W>> {
        let mut salt = [0; SALT_LEN];
        getrandom::fill(&mut salt).map_err(|_| io::Error::other("no entropy"))?;
        out.write_all(SEAL_MAGIC)?;
        out.write_all(&salt)?;
        Ok(Sealer {
            out,
            blocks: Blocks::new(self, name, &salt),
            block: Vec::with_capacity(BLOCK + TAG),
        })
    }

    pub fn open<R: Read>(&self, name: &str, mut from: R) -> io::Result<Opener<R>> {
        let mut head = [0; SEAL_MAGIC.len() + SALT_LEN];
        if read_full(&mut from, &mut head)? != head.len() {
            return Err(refused());
        }
        let (magic, salt) = head.split_first_chunk().expect("a longer header");
        if magic != SEAL_MAGIC {
            return Err(refused());
        }
        let salt = salt.first_chunk().expect("the rest is the salt");
        let mut opener = Opener {
            from,
            blocks: Blocks::new(self, name, salt),
            block: vec![0; BLOCK + TAG],
            at: 0,
            end: 0,
            ahead: vec![0; BLOCK + TAG],
            ahead_len: 0,
        };
        opener.ahead_len = read_full(&mut opener.from, &mut opener.ahead)?;
        if opener.ahead_len == 0 {
            return Err(refused());
        }
        Ok(opener)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealed(key: &StorageKey, name: &str, plain: &[u8]) -> Vec<u8> {
        let mut sealer = key.seal(name, Vec::new()).unwrap();
        sealer.write_all(plain).unwrap();
        sealer.finish().unwrap()
    }

    fn opened(key: &StorageKey, name: &str, sealed: &[u8]) -> io::Result<Vec<u8>> {
        let mut plain = Vec::new();
        key.open(name, sealed)?.read_to_end(&mut plain)?;
        Ok(plain)
    }

    #[test]
    fn a_sealed_file_opens_whole_and_under_its_own_key_and_name_only() {
        let key = StorageKey::from_bytes([7; 32]);
        for len in [0, 1, BLOCK - 1, BLOCK, BLOCK + 1, 3 * BLOCK, 3 * BLOCK + 5] {
            let plain: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let file = sealed(&key, "one", &plain);
            assert_eq!(opened(&key, "one", &file).unwrap(), plain, "{len}");
            assert!(opened(&key, "two", &file).is_err(), "moved: {len}");
            assert!(
                opened(&StorageKey::from_bytes([8; 32]), "one", &file).is_err(),
                "another tenant's: {len}"
            );
            let head = SEAL_MAGIC.len() + SALT_LEN;
            let sealed_block = BLOCK + TAG;
            // Cut anywhere, at the borders of blocks above all.
            for cut in [0, 8, head, head + sealed_block, file.len() - 1] {
                if cut < file.len() {
                    assert!(opened(&key, "one", &file[..cut]).is_err(), "{len} at {cut}");
                }
            }
            for at in [0, 8, head, file.len() / 2, file.len() - 1] {
                let mut changed = file.clone();
                changed[at] ^= 1;
                assert!(opened(&key, "one", &changed).is_err(), "{len} at {at}");
            }
            let mut longer = file.clone();
            longer.push(0);
            assert!(opened(&key, "one", &longer).is_err(), "extended: {len}");
            // Blocks of the same file in another order, and a block of another file of the same name.
            if len == 3 * BLOCK {
                let (a, b) = (head, head + sealed_block);
                let mut swapped = file.clone();
                swapped[a..b].copy_from_slice(&file[b..b + sealed_block]);
                swapped[b..b + sealed_block].copy_from_slice(&file[a..b]);
                assert!(opened(&key, "one", &swapped).is_err());
                let other = sealed(&key, "one", &plain);
                let mut mixed = file.clone();
                mixed[a..b].copy_from_slice(&other[a..b]);
                assert!(opened(&key, "one", &mixed).is_err());
            }
        }
        let unfinished = {
            let mut out = Vec::new();
            let mut sealer = key.seal("one", &mut out).unwrap();
            sealer.write_all(&vec![1; 2 * BLOCK]).unwrap();
            drop(sealer);
            out
        };
        assert!(opened(&key, "one", &unfinished).is_err());
        assert_ne!(sealed(&key, "one", b"same"), sealed(&key, "one", b"same"));
    }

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
        assert_eq!(format!("{:?}", of(1, 1)), "StorageKey(..)");
    }
}
