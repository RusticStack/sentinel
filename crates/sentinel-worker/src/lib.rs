#[cfg(target_os = "linux")]
pub mod artifacts;
/// The cache crate the executor's notices are typed in, for roles that count them.
#[cfg(target_os = "linux")]
pub use sentinel_cache as cache;
#[cfg(target_os = "linux")]
pub mod attempt;
#[cfg(target_os = "linux")]
pub mod checkout;
#[cfg(target_os = "linux")]
pub mod context;
#[cfg(target_os = "linux")]
pub mod executor;
#[cfg(target_os = "linux")]
mod fscrypt;
pub mod handoff;
pub mod host;
#[cfg(target_os = "linux")]
pub mod images;
mod job_token;
#[cfg(target_os = "linux")]
pub mod logpipe;
#[cfg(target_os = "linux")]
mod memory;
#[cfg(target_os = "linux")]
pub mod microvm;
/// Declared outputs: what a step wrote for the steps after it, bounded and plain text.
pub mod outputs;
#[cfg(target_os = "linux")]
pub mod podman;
#[cfg(target_os = "linux")]
pub mod prefetch;
#[cfg(target_os = "linux")]
mod process;
#[cfg(target_os = "linux")]
mod pull_error;
#[cfg(target_os = "linux")]
pub mod quota;
/// A step's output callback, public for the tests that read it.
#[cfg(target_os = "linux")]
pub use process::Sink as OutputSink;
#[cfg(target_os = "linux")]
pub mod recovery;
mod registries;
#[cfg(target_os = "linux")]
pub mod reuse;
/// The worker's own redactor is the protocol crate's: a stored log never holds a registered value.
pub use sentinel_protocol::redact;
#[cfg(target_os = "linux")]
pub mod room;
pub mod runner;
#[cfg(target_os = "linux")]
pub mod sandbox;
#[cfg(target_os = "linux")]
pub mod seals;
#[cfg(target_os = "linux")]
mod selinux;
#[cfg(target_os = "linux")]
pub mod services;
#[cfg(target_os = "linux")]
mod silence;
#[cfg(target_os = "linux")]
mod sources;
pub mod spool;
#[cfg(target_os = "linux")]
pub mod step_agent;
#[cfg(target_os = "linux")]
pub mod step_files;
#[cfg(target_os = "linux")]
pub mod tenants;
#[cfg(target_os = "linux")]
mod unwritten;
#[cfg(target_os = "linux")]
pub mod workspace;

use std::fmt;

#[derive(Debug)]
pub enum Error {
    /// The repository or its pipeline asks for something that no worker could do: the job's own failure.
    Repository(String),
    Preparation(String),
    Runtime(String),
    Timeout(&'static str),
    Workspace(String),
    /// A start failed, and what it had made could not be removed either.
    Unremoved(String),
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Repository(what) => f.write_str(what),
            Self::Preparation(what) => write!(f, "preparation: {what}"),
            Self::Runtime(what) => write!(f, "runtime: {what}"),
            Self::Timeout(what) => write!(f, "{what} exceeded its deadline"),
            Self::Workspace(what) => write!(f, "workspace: {what}"),
            Self::Unremoved(what) => f.write_str(what),
            Self::Io(e) => write!(f, "io: {e}"),
        }
    }
}
impl Drop for Error {
    fn drop(&mut self) {
        let text = match self {
            Self::Repository(text)
            | Self::Preparation(text)
            | Self::Runtime(text)
            | Self::Workspace(text)
            | Self::Unremoved(text) => text,
            Self::Timeout(_) | Self::Io(_) => return,
        };
        let mut bytes = std::mem::take(text).into_bytes();
        bytes.fill(0);
        core::hint::black_box(&mut bytes);
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Entries created, renamed or removed survive power loss only once their directory is synced.
#[cfg(unix)]
pub(crate) fn sync_dir(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
pub(crate) fn sync_dir(_dir: &std::path::Path) -> std::io::Result<()> {
    Ok(())
}

/// Only directories this user owns are tightened; others are left as they are.
pub(crate) fn private_dir_all(dir: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::symlink_metadata(dir)?;
        if meta.is_dir() && meta.uid() == euid() && meta.mode() & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(meta.mode() & 0o7700))?;
        }
    }
    Ok(())
}

/// Lets jobs read what the worker makes for them: from here on files and directories get the modes that Git and the steps
/// of a GitHub runner give them. A job's image can have a user of its own, and an image built from the checkout takes its
/// modes along. No other account of the machine gets to any of it, because the data directory above it is closed first.
/// What holds a secret is made with a mode of its own, for the other users of a sandbox, and never counts on the umask.
#[cfg(target_os = "linux")]
pub fn open_to_jobs(data_dir: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    private_dir_all(data_dir)?;
    // Behind a link it is the directory itself that has to be closed.
    let data_dir = data_dir.canonicalize()?;
    private_dir_all(&data_dir)?;
    if std::fs::metadata(&data_dir)?.mode() & 0o077 != 0 {
        return Err(Error::Preparation(
            "the data directory is open to other accounts and does not belong to this one".into(),
        ));
    }
    // SAFETY: `umask` has no preconditions and cannot fail.
    unsafe { libc::umask(0o022) };
    Ok(())
}

/// Keeps secrets and private run roots off persistent disk: a tmpfs on systemd hosts, keyed per data directory.
#[cfg(target_os = "linux")]
pub fn runtime_dir(data_dir: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::ffi::OsStrExt;
    match xdg_runtime_dir() {
        Some(dir) => {
            let key = blake3::hash(data_dir.as_os_str().as_bytes());
            dir.join(format!("sentinel-{}", &key.to_hex()[..16]))
        }
        None => data_dir.join("run"),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn xdg_runtime_dir() -> Option<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let dir = std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?);
    let meta = std::fs::symlink_metadata(&dir).ok()?;
    (dir.is_absolute() && meta.is_dir() && meta.uid() == euid() && meta.mode() & 0o077 == 0)
        .then_some(dir)
}

#[cfg(target_os = "linux")]
pub(crate) fn euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(target_os = "linux")]
pub fn cache_reflink(data_dir: &std::path::Path) -> bool {
    sentinel_cache::clone::detect(&data_dir.join(sentinel_cache::attach::ROOT_DIR))
        == sentinel_cache::clone::Backend::Reflink
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    #[test]
    fn private_dir_all_preserves_a_symlink_targets_mode() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target");
        let link = temp.path().join("link");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&target, &link).unwrap();

        private_dir_all(&link).unwrap();

        assert_eq!(
            std::fs::metadata(target).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }
}
