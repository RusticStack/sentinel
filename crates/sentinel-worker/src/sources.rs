//! Which files of a checkout are the ones a restored compiler output was built from. Git writes every file at checkout
//! time, so to a tool that compares times a fresh checkout has changed completely. A file whose content is the one the
//! output was built from gets the time it had then; every other file stays as new as the checkout, which is newer than
//! anything restored. Only container jobs can use this: a microVM changes its own copy of the files.

use std::{
    fs,
    ops::Range,
    os::unix::fs::MetadataExt,
    path::Path,
    time::{Duration, UNIX_EPOCH},
};

use sentinel_cache::{Source, Sources, manifest::MAX_FILE_ENTRIES};

const MAX_INDEX_BYTES: u64 = 256 << 20;

/// The stat fields that tell whether anything has written a file since they were taken.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    mtime: (i64, i64),
    ctime: (i64, i64),
    size: u64,
}

impl Stamp {
    fn of(meta: &fs::Metadata) -> Self {
        Self {
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
            size: meta.size(),
        }
    }

    fn mtime_ns(&self) -> i64 {
        self.mtime
            .0
            .saturating_mul(1_000_000_000)
            .saturating_add(self.mtime.1)
    }
}

struct Tracked {
    path: Range<usize>,
    id: [u8; 20],
    stamp: Stamp,
}

/// The regular files of a workspace's checkout as Git left them.
pub(crate) struct Checkout {
    index: Vec<u8>,
    files: Vec<Tracked>,
    tree: [u8; 32],
}

impl Checkout {
    /// Reads the index the checkout wrote, which already holds every file's times. `None` when there is none this
    /// can read: nothing is then recorded, and every file counts as new.
    pub(crate) fn read(workspace: &Path) -> Option<Self> {
        let path = workspace.join(".git/index");
        if fs::metadata(&path).ok()?.len() > MAX_INDEX_BYTES {
            return None;
        }
        Self::parse(fs::read(path).ok()?)
    }

    fn parse(index: Vec<u8>) -> Option<Self> {
        const FIXED: usize = 62;
        let word = |at: usize| -> Option<u32> {
            Some(u32::from_be_bytes(index.get(at..at + 4)?.try_into().ok()?))
        };
        let version = word(4)?;
        let count = word(8)?;
        if index.get(..4)? != b"DIRC" || !matches!(version, 2 | 3) || count > MAX_FILE_ENTRIES {
            return None;
        }
        let mut files = Vec::with_capacity((count as usize).min(index.len() / FIXED));
        let mut tree = blake3::Hasher::new();
        let mut at = 12;
        for _ in 0..count {
            let mode = word(at + 24)?;
            let id: [u8; 20] = index.get(at + 40..at + 60)?.try_into().ok()?;
            let flags = u16::from_be_bytes(index.get(at + 60..at + 62)?.try_into().ok()?);
            let start = at + FIXED + if flags & 0x4000 != 0 { 2 } else { 0 };
            let len = index.get(start..)?.iter().position(|byte| *byte == 0)?;
            let path = start..start + len;
            let regular = matches!(mode, 0o100644 | 0o100755);
            // A merge stage, a sparse directory or another object format is not a checkout this wrote.
            if flags & 0x3000 != 0 || !(regular || matches!(mode, 0o120000 | 0o160000)) {
                return None;
            }
            let name = &index[path.clone()];
            tree.update(&(len as u64).to_le_bytes());
            tree.update(name);
            tree.update(&mode.to_le_bytes());
            // What a link or a submodule is, and what the attributes make of every other file, is not a file's id.
            if !regular || name.rsplit(|b| *b == b'/').next() == Some(b".gitattributes".as_slice())
            {
                tree.update(&id);
            }
            if regular {
                files.push(Tracked {
                    path,
                    id,
                    stamp: Stamp {
                        ctime: (word(at)?.into(), word(at + 4)?.into()),
                        mtime: (word(at + 8)?.into(), word(at + 12)?.into()),
                        size: word(at + 36)?.into(),
                    },
                });
            }
            // Entries are padded with one to eight NUL bytes to a multiple of eight.
            at += (start - at + len + 8) & !7;
        }
        Some(Self {
            tree: *tree.finalize().as_bytes(),
            index,
            files,
        })
    }

    fn path(&self, file: &Tracked) -> &std::ffi::OsStr {
        std::os::unix::ffi::OsStrExt::from_bytes(&self.index[file.path.clone()])
    }

    /// Gives every file that each of `built` was built from the latest time it had there. A file added, removed or
    /// renamed since leaves the whole checkout new.
    pub(crate) fn date(&mut self, workspace: &Path, built: &[&Sources]) {
        if built.is_empty()
            || built
                .iter()
                .any(|s| s.tree != self.tree || s.files.len() != self.files.len())
        {
            return;
        }
        for at in 0..self.files.len() {
            let file = &self.files[at];
            let mut latest = i64::MIN;
            if !built.iter().all(|sources| {
                let source = &sources.files[at];
                latest = latest.max(source.mtime);
                source.id == file.id
            }) {
                continue;
            }
            let Ok(nanos) = u64::try_from(latest) else {
                continue;
            };
            let Ok(open) = fs::File::open(workspace.join(self.path(file))) else {
                continue;
            };
            // A cache or a handoff may have replaced it since the checkout.
            if open.metadata().map(|m| Stamp::of(&m)).ok() != Some(file.stamp) {
                continue;
            }
            if open
                .set_modified(UNIX_EPOCH + Duration::from_nanos(nanos))
                .is_ok()
                && let Ok(meta) = open.metadata()
            {
                self.files[at].stamp = Stamp::of(&meta);
            }
        }
    }

    /// What the job's outputs were built from. A file written since matches no later checkout.
    pub(crate) fn finish(self, workspace: &Path) -> Sources {
        let files = self
            .files
            .iter()
            .map(
                |file| match fs::symlink_metadata(workspace.join(self.path(file))) {
                    Ok(meta) if Stamp::of(&meta) == file.stamp => Source {
                        id: file.id,
                        mtime: file.stamp.mtime_ns(),
                    },
                    _ => Source::default(),
                },
            )
            .collect();
        Sources {
            tree: self.tree,
            files,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    fn git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
    }

    struct Repo(tempfile::TempDir);

    impl Repo {
        fn new() -> Self {
            let repo = Self(tempfile::tempdir().unwrap());
            fs::create_dir_all(repo.0.path().join("origin/src")).unwrap();
            git(&repo.origin(), &["init", "-q", "-b", "main", "."]);
            repo.commit(&[
                ("src/lib.rs", "one"),
                ("src/main.rs", "two"),
                ("a-name-as-long-as-the-padding-needs/x", "three"),
            ]);
            repo
        }

        fn origin(&self) -> std::path::PathBuf {
            self.0.path().join("origin")
        }

        fn commit(&self, files: &[(&str, &str)]) {
            for (rel, body) in files {
                let path = self.origin().join(rel);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, body).unwrap();
            }
            git(&self.origin(), &["add", "-A"]);
            git(&self.origin(), &["commit", "-q", "-m", "x"]);
        }

        fn checkout(&self, name: &str) -> std::path::PathBuf {
            let ws = self.0.path().join(name);
            git(self.0.path(), &["clone", "-q", "origin", name]);
            // Later than any earlier checkout, whatever the file system's clock tick.
            std::thread::sleep(Duration::from_millis(30));
            ws
        }
    }

    fn mtime(ws: &Path, rel: &str) -> i64 {
        Stamp::of(&fs::metadata(ws.join(rel)).unwrap()).mtime_ns()
    }

    #[test]
    fn only_the_files_an_output_was_built_from_get_their_times_back() {
        let repo = Repo::new();
        let first = repo.checkout("first");
        let built = Checkout::read(&first).unwrap();
        fs::write(first.join("src/main.rs"), "changed by the job").unwrap();
        let built = built.finish(&first);

        repo.commit(&[("src/lib.rs", "ONE")]);
        let second = repo.checkout("second");
        let mut checkout = Checkout::read(&second).unwrap();
        checkout.date(&second, &[&built]);
        let same = "a-name-as-long-as-the-padding-needs/x";
        assert_eq!(mtime(&second, same), mtime(&first, same));
        for rel in ["src/lib.rs", "src/main.rs"] {
            assert!(mtime(&second, rel) > mtime(&first, same), "{rel} is new");
        }

        // The files that got their old time back are still known to be unchanged.
        let again = checkout.finish(&second);
        let third = repo.checkout("third");
        Checkout::read(&third).unwrap().date(&third, &[&again]);
        for rel in [same, "src/lib.rs", "src/main.rs"] {
            assert_eq!(mtime(&third, rel), mtime(&second, rel), "{rel}");
        }
    }

    #[test]
    fn an_added_file_or_new_attributes_leave_the_whole_checkout_new() {
        for (rel, body) in [("src/new.rs", "new"), (".gitattributes", "* text=auto")] {
            let repo = Repo::new();
            let first = repo.checkout("first");
            let built = Checkout::read(&first).unwrap().finish(&first);
            repo.commit(&[(rel, body)]);
            let second = repo.checkout("second");
            Checkout::read(&second).unwrap().date(&second, &[&built]);
            assert!(mtime(&second, "src/lib.rs") > mtime(&first, "src/lib.rs"));
        }
    }

    #[test]
    fn a_file_replaced_after_the_checkout_stays_new() {
        let repo = Repo::new();
        let first = repo.checkout("first");
        let built = Checkout::read(&first).unwrap().finish(&first);
        let second = repo.checkout("second");
        fs::remove_file(second.join("src/lib.rs")).unwrap();
        fs::write(second.join("src/lib.rs"), "one").unwrap();
        let mut checkout = Checkout::read(&second).unwrap();
        checkout.date(&second, &[&built]);
        assert!(mtime(&second, "src/lib.rs") > mtime(&first, "src/lib.rs"));
        assert_eq!(mtime(&second, "src/main.rs"), mtime(&first, "src/main.rs"));
    }

    #[test]
    fn an_index_that_cannot_be_read_records_nothing() {
        let repo = Repo::new();
        let first = repo.checkout("first");
        let index = fs::read(first.join(".git/index")).unwrap();
        for len in 0..index.len().min(200) {
            let _ = Checkout::parse(index[..len].to_vec());
        }
        assert!(Checkout::parse(b"DIRC\0\0\0\x04\0\0\0\0".to_vec()).is_none());
        assert!(Checkout::parse(b"DIRC\0\0\0\x02\0\0\0\x01".to_vec()).is_none());
        assert!(Checkout::read(repo.0.path()).is_none());
    }
}
