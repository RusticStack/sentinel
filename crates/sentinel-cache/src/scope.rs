use std::path::{Path, PathBuf};

use sentinel_auth::storage::StorageKey;
use sentinel_core::{RepoId, TenantId};
use sentinel_pipeline::schema::valid_id;
use sentinel_protocol::{
    cache::{Class, Trust},
    negotiate::Arch,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Os {
    Linux = 0,
    Windows = 1,
}

impl Os {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Platform {
    pub os: Os,
    pub arch: Arch,
}

impl Platform {
    pub fn component(self) -> String {
        let mut s = String::with_capacity(12);
        s.push_str(self.os.as_str());
        s.push('-');
        s.push_str(self.arch.as_str());
        s
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeError {
    BadName,
}

impl std::fmt::Display for ScopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadName => f.write_str("cache name is not [a-z0-9][a-z0-9_-]*"),
        }
    }
}
impl std::error::Error for ScopeError {}

/// The path says nothing of what lies there. The manifest does, so a moved directory cannot serve another tenant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant: TenantId,
    pub repo: RepoId,
    pub class: Class,
    pub trust: Trust,
    pub platform: Platform,
    pub toolchain: [u8; 32],
    pub name: String,
    names: StorageKey,
}

impl Scope {
    pub fn new(
        tenant: TenantId,
        repo: RepoId,
        class: Class,
        trust: Trust,
        platform: Platform,
        toolchain: [u8; 32],
        name: &str,
    ) -> Result<Scope, ScopeError> {
        if !valid_id(name) {
            return Err(ScopeError::BadName);
        }
        Ok(Scope {
            tenant,
            repo,
            class,
            trust,
            platform,
            toolchain,
            name: name.to_owned(),
            names: StorageKey::default(),
        })
    }

    /// With the tenant's key for this worker, without which the names could be guessed.
    pub fn named_by(mut self, names: &StorageKey) -> Scope {
        self.names = names.clone();
        self
    }

    pub fn toolchain_digest(descriptor: &[u8]) -> [u8; 32] {
        *blake3::hash(descriptor).as_bytes()
    }

    pub fn rel_path(&self) -> PathBuf {
        PathBuf::from(self.names.name(&[
            b"cache",
            self.repo.as_bytes(),
            self.class.as_str().as_bytes(),
            self.trust.as_str().as_bytes(),
            self.platform.component().as_bytes(),
            &self.toolchain,
            self.name.as_bytes(),
        ]))
    }

    pub fn dir(&self, cache_root: &Path) -> PathBuf {
        cache_root.join(self.rel_path())
    }

    pub fn entry_dir(&self, cache_root: &Path, key: &str) -> PathBuf {
        self.dir(cache_root)
            .join(self.names.name(&[b"entry", key.as_bytes()]))
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Lower-case hex of `bytes` appended to `out`; a table lookup, so no per-digit conversion can fail.
pub(crate) fn push_hex(out: &mut String, bytes: &[u8]) {
    out.reserve(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0F)]));
    }
}

/// Collection takes this name's order for the order of creation, so the time has to stay first and keep its width.
pub fn gen_name(unix_ms: i64, rand: u32) -> String {
    format!("gen-{unix_ms}-{rand:08x}")
}

pub const MANIFEST_NAME: &str = "manifest";
pub const FILES_NAME: &str = "files";
pub const CURRENT_NAME: &str = "current";
pub const WRITING_NAME: &str = "writing";
pub const LEASE_NAME: &str = "lease";
/// In an entry: which generation each compiler output was built beside, one file for each, see `gc::note_use`.
pub const USES_NAME: &str = "used-by";
/// Before the name of a generation that is being removed.
pub const GONE_PREFIX: &str = "gone-";
/// In a generation that no further job is to find. It stays for those that have it.
pub const WITHDRAWN_NAME: &str = "withdrawn";

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(
        tenant: TenantId,
        repo: RepoId,
        class: Class,
        trust: Trust,
        platform: Platform,
        toolchain: u8,
        name: &str,
    ) -> Scope {
        Scope::new(tenant, repo, class, trust, platform, [toolchain; 32], name).unwrap()
    }

    fn base() -> Scope {
        scope(
            TenantId::new(),
            RepoId::new(),
            Class::Dependencies,
            Trust::Protected,
            Platform {
                os: Os::Linux,
                arch: Arch::X86_64,
            },
            7,
            "deps",
        )
    }

    #[test]
    fn every_boundary_dimension_isolates_the_scope() {
        let a = base();
        assert_eq!(a.rel_path(), a.rel_path(), "same inputs, same path");
        let isolated = |f: &dyn Fn(&mut Scope)| {
            let mut other = a.clone();
            f(&mut other);
            other.rel_path()
        };
        assert_ne!(a.rel_path(), isolated(&|s| s.repo = RepoId::new()), "repo");
        assert_eq!(
            a.rel_path(),
            isolated(&|s| s.tenant = TenantId::new()),
            "tenant only lives in the manifest"
        );
        assert_ne!(
            a.rel_path(),
            isolated(&|s| s.class = Class::Compiler),
            "class"
        );
        assert_ne!(
            a.rel_path(),
            isolated(&|s| s.trust = Trust::PullRequest),
            "trust"
        );
        assert_ne!(
            a.rel_path(),
            isolated(&|s| s.platform.arch = Arch::Aarch64),
            "platform"
        );
        assert_ne!(
            a.rel_path(),
            isolated(&|s| s.toolchain[0] ^= 1),
            "toolchain"
        );
        assert_ne!(
            a.rel_path(),
            isolated(&|s| s.name = "other".to_string()),
            "name"
        );
    }

    #[test]
    fn a_path_names_nothing_and_follows_the_workers_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        sentinel_auth::sealed::Key::create(&path).unwrap();
        let key = sentinel_auth::sealed::Key::load(&path).unwrap();
        let s = base();
        let on = |worker: u8| {
            let names = StorageKey::derive(Some(&key), &[worker; 16], s.tenant.as_bytes());
            s.clone()
                .named_by(&names)
                .entry_dir(Path::new(""), "deps-lock-9f8e7d6c")
        };
        let entry = on(1);
        assert_eq!(entry, on(1));
        assert_eq!(entry.iter().count(), 2);
        for part in &entry {
            let part = part.to_str().unwrap();
            assert!(
                part.len() == 32 && part.bytes().all(|b| b.is_ascii_hexdigit()),
                "{part}"
            );
        }
        let other = on(2);
        assert!(entry.iter().zip(&other).all(|(a, b)| a != b));
    }

    #[test]
    fn names_must_be_schema_valid() {
        let t = TenantId::new();
        let r = RepoId::new();
        let p = Platform {
            os: Os::Linux,
            arch: Arch::X86_64,
        };
        for bad in ["", "Upper", "a/b", "-x", "..", "a b", &"a".repeat(65)] {
            assert_eq!(
                Scope::new(t, r, Class::Downloads, Trust::Protected, p, [0; 32], bad),
                Err(ScopeError::BadName),
                "{bad}"
            );
        }
        assert!(
            Scope::new(
                t,
                r,
                Class::Downloads,
                Trust::Protected,
                p,
                [0; 32],
                "ok-name_1"
            )
            .is_ok()
        );
    }

    #[test]
    fn generation_names_order_and_differ() {
        assert_eq!(gen_name(1_700_000_000_000, 1), "gen-1700000000000-00000001");
        assert_ne!(gen_name(1, 1), gen_name(1, 2));
        assert!(gen_name(1_700_000_000_000, 9) < gen_name(1_700_000_000_001, 0));
    }
}
