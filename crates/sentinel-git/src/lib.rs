//! Bounded Git access, Unix only: host Git configuration is never read and Git never prompts.
//! Credentials live in owner-only files removed after the fetch; failure excerpts are redacted before a diagnostic.

#[cfg(unix)]
mod destination;

#[cfg(unix)]
mod remote;

#[cfg(unix)]
mod submodules;

#[cfg(unix)]
mod unix;

#[cfg(unix)]
pub mod mirror;

#[cfg(unix)]
pub use submodules::{
    Submodule, anonymous, assume_unchanged, lfs_files, same_repository, submodules,
};

#[cfg(unix)]
pub use unix::{
    CHECKOUT_TIMEOUT, Checkout, Credential, ExitWatch, FetchedFile, MAX_PATH_BYTES, Output,
    SHALLOW, branches, cancel_scope, changed_files, checkout, checkout_at, checkout_authorized,
    checkout_authorized_at, die_with_parent, fetch_limit_scope, file_at, file_at_merge,
    file_at_parent, head, is_ancestor, ls_remote, ls_remote_ref, overview, run, wait_step,
    windows_scope,
};

#[cfg(not(unix))]
mod stub;

#[cfg(not(unix))]
pub use stub::{
    CHECKOUT_TIMEOUT, Checkout, Credential, FetchedFile, Output, SHALLOW, branches, cancel_scope,
    changed_files, checkout, checkout_at, checkout_authorized, checkout_authorized_at,
    fetch_limit_scope, file_at, file_at_merge, file_at_parent, head, is_ancestor, ls_remote,
    ls_remote_ref, overview, run, windows_scope,
};

use std::fmt;

#[derive(Debug, Clone, Copy)]
pub struct Merge<'a> {
    pub r#ref: &'a str,
    pub head: &'a str,
    /// What it has to be merged into, where a merge for another base may still be there.
    pub base: Option<Base<'a>>,
}

/// A base branch and the commit the event named as its tip. The branch may have moved on before the merge was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Base<'a> {
    pub r#ref: &'a str,
    pub sha: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefTip {
    pub name: String,
    pub oid: String,
    pub peeled: Option<String>,
}

/// What a remote says of one ref, and beside it which branch is its default one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Asked {
    /// `None` when the remote has no such ref.
    pub tip: Option<RefTip>,
    /// Without `refs/heads/`; `None` when the remote's HEAD is no branch.
    pub default: Option<String>,
}

/// What a repository's default branch holds: one file, and the names in its root directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Overview {
    /// Without `refs/heads/`; `None` when the remote's HEAD is no branch.
    pub branch: Option<String>,
    pub commit: String,
    pub file: Option<Vec<u8>>,
    pub root: Vec<String>,
}

/// The branches a remote has now, without `refs/heads/`, each with its tip.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Branches {
    /// `None` when the remote's HEAD is no branch.
    pub default: Option<String>,
    /// In the order of their names.
    pub tips: Vec<(String, String)>,
}

/// Why a remote did not give Git what was asked of it, read once from what Git printed when it failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The remote refused the credential, or hides the repository from it.
    Auth,
    /// The remote could not be reached or broke off: asking again may work.
    Network,
    RefMissing,
    ObjectMissing,
    /// The remote gives out only what a ref names, and no ref names this object. A ref's history may still hold it.
    Unadvertised,
    /// The same, and the whole history of the ref it was on does not hold the object: asking again changes nothing.
    NotOnRef,
    Other,
}

#[derive(Debug)]
pub enum Error {
    /// Refused before or apart from any remote: input, access or a local Git step.
    Preparation(String),
    Remote {
        cause: Cause,
        what: String,
    },
    /// Never about the requested revision, so callers may fall back to a direct checkout.
    Mirror(String),
    Missing,
    Merge,
    Timeout(&'static str),
    TooLarge(&'static str),
    /// A fetch needs more than the bytes [`fetch_limit_scope`] allows.
    FetchLimit(u64),
    UnsupportedPlatform,
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Preparation(what) | Self::Remote { what, .. } => write!(f, "git: {what}"),
            Self::Mirror(what) => write!(f, "git mirror: {what}"),
            Self::Missing => f.write_str("git: path is not present at that revision"),
            Self::Merge => f.write_str("git: the tested merge is absent or names another head"),
            Self::Timeout(what) => write!(f, "{what} exceeded its deadline"),
            Self::TooLarge(what) => write!(f, "{what} produced too much output"),
            Self::FetchLimit(bytes) => write!(
                f,
                "git: this takes more than the {} MiB the controller fetches for one commit (`storage.source_fetch_bytes`); on an SSH server of your own, `AcceptEnv GIT_PROTOCOL` in sshd_config saves fetching the history",
                bytes >> 20
            ),
            Self::UnsupportedPlatform => f.write_str("git access requires a Unix host"),
            Self::Io(e) => write!(f, "io: {e}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
