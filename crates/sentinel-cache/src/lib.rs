//! `downloads` survive compatible lockfile edits, `dependencies` need every recorded input to match, and `compiler` relies on input-level invalidation.
//! Corruption, incompatibility and truncation are misses, never build failures.

pub mod attach;
pub mod clone;
mod confined;
pub mod cost;
pub mod gc;
pub mod lease;
pub mod manifest;
pub mod outcome;
pub mod publish;
pub mod remote;
pub mod restore;
pub mod scope;
mod settled;
pub mod times;

pub use attach::{Attached, Committed, Costly, Stats, Target};
pub use clone::Backend;
pub use cost::{ClassFigures, CostBook, Estimate};
pub use manifest::{
    Basis, Beside, Boundary, Compat, DirEntry, FileEntry, FilesBlob, Manifest, Request, Source,
    Sources,
};
pub use outcome::{Hit, Miss, Outcome};
pub use scope::{Os, Platform, Scope};
pub use settled::mark as mark_verified;

pub const CACHE_DIR: &str = "cache";
