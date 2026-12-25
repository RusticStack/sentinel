use std::collections::BTreeSet;

use sentinel_cache::{DirEntry, FileEntry, FilesBlob};

/// The listing a publication of these files would seal: sorted, with every directory above them.
pub fn listing(mut entries: Vec<FileEntry>) -> FilesBlob {
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let mut dirs = BTreeSet::new();
    for entry in &entries {
        let mut path = entry.path.as_str();
        while let Some((parent, _)) = path.rsplit_once('/') {
            if parent != "payload" {
                dirs.insert(parent.to_owned());
            }
            path = parent;
        }
    }
    FilesBlob {
        entries,
        dirs: dirs
            .into_iter()
            .map(|path| DirEntry { path, mtime: 0 })
            .collect(),
        ..FilesBlob::default()
    }
}
