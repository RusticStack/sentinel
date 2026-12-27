//! Hashing costs ~19 MiB and tens of milliseconds: never run it inside a database write transaction.

use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::phc::{Output, ParamsString, PasswordHash, Salt},
};

/// OWASP's second Argon2id option. One lane keeps a login from taking a core from job scheduling.
const M_COST: u32 = 19 * 1024;
const T_COST: u32 = 2;
const P_COST: u32 = 1;
const SALT_LEN: usize = 16;

pub const MIN_LEN: usize = 12;
pub const MAX_LEN: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordError {
    Unacceptable,
    Hashing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accepted,
    Rejected,
    Unusable,
}

fn argon2() -> Argon2<'static> {
    let params = Params::new(M_COST, T_COST, P_COST, None).expect("constant argon2 parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn acceptable(password: &[u8]) -> Result<(), PasswordError> {
    if password.len() < MIN_LEN
        || password.len() > MAX_LEN
        || password.iter().all(|b| b.is_ascii_whitespace())
    {
        return Err(PasswordError::Unacceptable);
    }
    Ok(())
}

pub fn hash(password: &[u8]) -> Result<String, PasswordError> {
    acceptable(password)?;
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).expect("operating system entropy");
    record(&argon2(), password, &salt)
        .map(|record| record.to_string())
        .ok_or(PasswordError::Hashing)
}

fn record(argon2: &Argon2<'_>, password: &[u8], salt: &[u8]) -> Option<PasswordHash> {
    let mut out = [0u8; Params::DEFAULT_OUTPUT_LEN];
    derive(argon2, password, salt, &mut out)?;
    Some(PasswordHash {
        algorithm: Algorithm::Argon2id.ident(),
        version: Some(Version::V0x13.into()),
        params: ParamsString::try_from(argon2.params()).ok()?,
        salt: Some(Salt::new(salt).ok()?),
        hash: Some(Output::new(&out).ok()?),
    })
}

/// Works in a mapping of its own: the allocator would keep the memory of the last sign-in for as long as the process
/// lives, which is more than an idle controller needs for everything else.
fn derive(argon2: &Argon2<'_>, password: &[u8], salt: &[u8], out: &mut [u8]) -> Option<()> {
    cfg_select! {
        unix => {
            use std::{mem::DropGuard, ptr, slice};

            use argon2::Block;
            use rustix::mm::{MapFlags, ProtFlags, mmap_anonymous, munmap};

            let count = argon2.params().block_count();
            let len = count * size_of::<Block>();
            let access = ProtFlags::READ | ProtFlags::WRITE;
            // SAFETY: a new private mapping where the kernel finds room for it touches no other memory.
            let map = unsafe { mmap_anonymous(ptr::null_mut(), len, access, MapFlags::PRIVATE) };
            let map = DropGuard::new(map.ok()?, |map| {
                // SAFETY: it was mapped above with this length, and what borrowed it is gone.
                let _ = unsafe { munmap(map, len) };
            });
            // SAFETY: the mapping holds `count` blocks, is aligned to a page, belongs to nobody else and is zeroed,
            // which is a valid value of the integers a block is made of.
            let blocks = unsafe { slice::from_raw_parts_mut(map.cast::<Block>(), count) };
            argon2.hash_password_into_with_memory(password, salt, out, blocks).ok()
        }
        _ => { argon2.hash_password_into(password, salt, out).ok() }
    }
}

pub fn verify(stored: &str, password: &[u8]) -> Verdict {
    let Ok(parsed) = PasswordHash::new(stored) else {
        return Verdict::Unusable;
    };
    let (Ok(algorithm), Ok(params), Some(salt), Some(hash)) = (
        Algorithm::try_from(parsed.algorithm.as_str()),
        Params::try_from(&parsed),
        parsed.salt,
        parsed.hash,
    ) else {
        return Verdict::Unusable;
    };
    let version = parsed.version.map_or(Ok(Version::V0x13), Version::try_from);
    let Ok(version) = version else {
        return Verdict::Unusable;
    };
    let mut out = [0u8; Output::MAX_LENGTH];
    let out = &mut out[..hash.len()];
    let argon2 = Argon2::new(algorithm, version, params);
    // `Output` compares in constant time.
    if derive(&argon2, password, &salt, out).is_some() && Output::new(out) == Ok(hash) {
        Verdict::Accepted
    } else {
        Verdict::Rejected
    }
}

pub fn needs_rehash(stored: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored) else {
        return true;
    };
    if parsed.algorithm != Algorithm::Argon2id.ident() {
        return true;
    }
    match Params::try_from(&parsed) {
        Ok(params) => {
            params.m_cost() < M_COST || params.t_cost() < T_COST || params.p_cost() < P_COST
        }
        Err(_) => true,
    }
}

/// Makes an unknown account cost the same wall-clock time as a wrong password.
pub fn spend_equal_work(password: &[u8]) {
    let _ = verify(placeholder(), password);
}

fn placeholder() -> &'static str {
    use std::sync::OnceLock;
    static PLACEHOLDER: OnceLock<String> = OnceLock::new();
    PLACEHOLDER.get_or_init(|| {
        let mut unknown = [0u8; 32];
        getrandom::fill(&mut unknown).expect("operating system entropy");
        hash(&unknown).expect("placeholder record")
    })
}

#[cfg(test)]
mod tests {
    use argon2::{PasswordHasher, PasswordVerifier};

    use super::*;

    #[test]
    fn a_stored_record_accepts_only_its_own_password() {
        let stored = hash(b"correct horse battery staple").unwrap();
        assert_eq!(
            verify(&stored, b"correct horse battery staple"),
            Verdict::Accepted
        );
        assert_eq!(
            verify(&stored, b"correct horse battery stapl"),
            Verdict::Rejected
        );
        assert_eq!(verify(&stored, b""), Verdict::Rejected);
        let library = argon2().verify_password(b"correct horse battery staple", stored.as_str());
        assert_eq!(library, Ok(()), "a record is what every Argon2 reads");
    }

    #[test]
    fn records_are_salted_argon2id_under_current_parameters() {
        let (a, b) = (
            hash(b"same password here").unwrap(),
            hash(b"same password here").unwrap(),
        );
        assert_ne!(a, b, "each record must carry its own salt");
        assert!(a.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{a}");
        assert!(!needs_rehash(&a));
        assert!(!a.contains("same password"));
    }

    #[test]
    fn weaker_or_unreadable_records_verify_but_ask_for_rehash() {
        let params = Params::new(8 * 1024, 1, 1, None).unwrap();
        let weak = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_with_salt(b"legacy password", b"sixteen-byte-sal")
            .unwrap()
            .to_string();
        assert_eq!(verify(&weak, b"legacy password"), Verdict::Accepted);
        assert!(needs_rehash(&weak));
        assert_eq!(
            verify("not a phc string", b"legacy password"),
            Verdict::Unusable
        );
        assert!(needs_rehash("not a phc string"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hashing_leaves_no_memory_behind() {
        let resident = || {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let line = status.lines().find_map(|l| l.strip_prefix("RssAnon:"));
            let kib = line.unwrap().trim().trim_suffix(" kB");
            kib.parse::<u64>().unwrap()
        };
        let before = resident();
        // The allocator keeps a freed block from the second time on that it is asked for one as large.
        for _ in 0..3 {
            let stored = hash(b"same password here").unwrap();
            assert_eq!(verify(&stored, b"same password here"), Verdict::Accepted);
        }
        let kept = resident().saturating_sub(before);
        assert!(kept < 4 * 1024, "{kept} KiB");
    }

    #[test]
    fn unacceptable_passwords_never_reach_the_kdf() {
        assert_eq!(hash(b"short").unwrap_err(), PasswordError::Unacceptable);
        assert_eq!(
            hash(b"              ").unwrap_err(),
            PasswordError::Unacceptable
        );
        assert_eq!(
            hash(&[b'x'; MAX_LEN + 1]).unwrap_err(),
            PasswordError::Unacceptable
        );
        assert!(hash(&[b'x'; MAX_LEN]).is_ok());
    }
}
