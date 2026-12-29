//! Which files of a checkout are the ones a restored compiler output was built from. Git writes every file at checkout
//! time, so to a tool that compares times a fresh checkout has changed completely. A file whose content is the one the
//! output was built from gets the time it had then; every other file is made newer than anything restored, which may be
//! younger than the checkout. A directory counts as one more thing a tool may have looked at: it gets its old time only when
//! what the checkout put in it is the same, file for file, and nothing else had touched it by the end of the job that
//! recorded it. A microVM changes its own copy of the files, so there the agent says what the job touched.

use std::{
    collections::{HashMap, HashSet},
    fs, io,
    ops::Range,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use sentinel_cache::{Source, Sources, manifest::MAX_FILE_ENTRIES, times};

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
    /// `None` once something other than the checkout has written it.
    stamp: Option<Stamp>,
    /// Where its directory is in `Checkout::dirs`.
    dir: usize,
    /// It has the time it had when what is restored was built from it.
    unchanged: bool,
}

struct Directory {
    path: Range<usize>,
    /// Taken just before the job starts; `None` when it could not be.
    stamp: Option<Stamp>,
    unchanged: bool,
}

/// The regular files of a workspace's checkout as Git left them, and the directories that hold tracked entries, the
/// root first.
pub(crate) struct Checkout {
    index: Vec<u8>,
    /// In the order of their names, as Git writes them.
    files: Vec<Tracked>,
    dirs: Vec<Directory>,
    /// `dirs` in the order of their names.
    dirs_by_name: Vec<usize>,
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
        let root = 0..0;
        let mut dirs = vec![root];
        let mut seen: HashMap<&[u8], usize> = HashMap::from([(&[][..], 0)]);
        let mut tree = blake3::Hasher::new();
        let mut at = 12;
        let mut last = None;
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
            // [`Checkout::touched`] searches by name.
            if last.is_some_and(|last: Range<usize>| index[last] >= *name) {
                return None;
            }
            last = Some(path.clone());
            tree.update(&(len as u64).to_le_bytes());
            tree.update(name);
            tree.update(&mode.to_le_bytes());
            // What a link or a submodule is, and what the attributes make of every other file, is not a file's id.
            if !regular || name.rsplit(|b| *b == b'/').next() == Some(b".gitattributes".as_slice())
            {
                tree.update(&id);
            }
            // Every directory above it, outermost first, so that the order depends on the tracked paths alone.
            let mut dir = 0;
            for (end, _) in name.iter().enumerate().filter(|(_, b)| **b == b'/') {
                dir = *seen.entry(&name[..end]).or_insert_with(|| {
                    dirs.push(start..start + end);
                    dirs.len() - 1
                });
            }
            if regular {
                files.push(Tracked {
                    path,
                    id,
                    dir,
                    unchanged: false,
                    stamp: Some(Stamp {
                        ctime: (word(at)?.into(), word(at + 4)?.into()),
                        mtime: (word(at + 8)?.into(), word(at + 12)?.into()),
                        size: word(at + 36)?.into(),
                    }),
                });
            }
            // Entries are padded with one to eight NUL bytes to a multiple of eight.
            at += (start - at + len + 8) & !7;
        }
        let mut dirs_by_name: Vec<(&[u8], usize)> = seen.into_iter().collect();
        dirs_by_name.sort_unstable();
        let dirs_by_name = dirs_by_name.into_iter().map(|(_, dir)| dir).collect();
        let directory = |path| Directory {
            path,
            stamp: None,
            unchanged: false,
        };
        Some(Self {
            tree: *tree.finalize().as_bytes(),
            files,
            dirs: dirs.into_iter().map(directory).collect(),
            dirs_by_name,
            index,
        })
    }

    fn path(&self, path: &Range<usize>) -> &std::ffi::OsStr {
        std::os::unix::ffi::OsStrExt::from_bytes(&self.index[path.clone()])
    }

    /// Gives every file that each of `built` was built from the latest time it had there, then the directories none of
    /// whose files changed. A file added, removed or renamed since leaves the whole checkout new. Call it when nothing
    /// but the job writes to the workspace any more.
    pub(crate) fn date(&mut self, workspace: &Path, built: &[&Sources]) {
        let same = !built.is_empty()
            && built.iter().all(|s| {
                s.tree == self.tree
                    && s.files.len() == self.files.len()
                    && s.dirs.len() == self.dirs.len()
            });
        let mut unchanged = vec![same; self.dirs.len()];
        if same {
            for at in 0..self.files.len() {
                let id = self.files[at].id;
                let then = built
                    .iter()
                    .map(|s| (s.files[at].id == id).then_some(s.files[at].mtime));
                if !self.date_file(workspace, at, latest(then)) {
                    unchanged[self.files[at].dir] = false;
                }
            }
        }
        for (at, unchanged) in unchanged.into_iter().enumerate() {
            let then = built.iter().map(|s| s.dirs.get(at).copied().flatten());
            let time = if unchanged { latest(then) } else { None };
            let open = open_dir(&workspace.join(self.path(&self.dirs[at].path)));
            let mut dated = false;
            self.dirs[at].stamp = open.and_then(|open| {
                if let Some(time) = time {
                    open.set_modified(time).ok()?;
                    dated = true;
                }
                open.metadata().map(|m| Stamp::of(&m)).ok()
            });
            self.dirs[at].unchanged = dated;
        }
    }

    /// Gives what `date` did not find unchanged the time `at`, also where it lies in the directory of a cache. What a
    /// cache or a handoff put in its place is left alone.
    fn renew(&mut self, workspace: &Path, at: SystemTime) -> io::Result<()> {
        for file in 0..self.files.len() {
            let tracked = &self.files[file];
            let path = workspace.join(self.path(&tracked.path));
            if tracked.unchanged
                || !fs::symlink_metadata(&path).is_ok_and(|m| Some(Stamp::of(&m)) == tracked.stamp)
            {
                continue;
            }
            self.files[file].stamp = Some(renew(&path, at)?);
        }
        for dir in 0..self.dirs.len() {
            let path = workspace.join(self.path(&self.dirs[dir].path));
            if !self.dirs[dir].unchanged && fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                let stamp = renew(&path, at)?;
                self.dirs[dir].stamp = self.dirs[dir].stamp.and(Some(stamp));
            }
        }
        Ok(())
    }

    fn unchanged(&self) -> impl Iterator<Item = &std::ffi::OsStr> {
        let files = self.files.iter().filter(|f| f.unchanged).map(|f| &f.path);
        let dirs = self.dirs.iter().filter(|d| d.unchanged).map(|d| &d.path);
        files.chain(dirs).map(|path| self.path(path))
    }

    /// Whether the file is the one it was, and has the time it had then.
    fn date_file(&mut self, workspace: &Path, at: usize, time: Option<SystemTime>) -> bool {
        let file = &self.files[at];
        let Some(time) = time else {
            return false;
        };
        let Ok(open) = fs::File::open(workspace.join(self.path(&file.path))) else {
            return false;
        };
        // A cache or a handoff may have replaced it since the checkout.
        if !open
            .metadata()
            .is_ok_and(|m| Some(Stamp::of(&m)) == file.stamp)
            || open.set_modified(time).is_err()
        {
            return false;
        }
        let Ok(meta) = open.metadata() else {
            return false;
        };
        self.files[at].stamp = Some(Stamp::of(&meta));
        self.files[at].unchanged = true;
        true
    }

    /// Forgets what something else has written since it was looked at last.
    pub(crate) fn recheck(&mut self, workspace: &Path) {
        let now = |index: &[u8], path: &Range<usize>| {
            let path: &std::ffi::OsStr =
                std::os::unix::ffi::OsStrExt::from_bytes(&index[path.clone()]);
            fs::symlink_metadata(workspace.join(path))
                .map(|meta| Stamp::of(&meta))
                .ok()
        };
        for file in &mut self.files {
            file.stamp = file
                .stamp
                .filter(|then| now(&self.index, &file.path) == Some(*then));
        }
        for dir in &mut self.dirs {
            dir.stamp = dir
                .stamp
                .filter(|then| now(&self.index, &dir.path) == Some(*then));
        }
    }

    /// What the job's outputs were built from. What was written since matches no later checkout.
    pub(crate) fn finish(mut self, workspace: &Path) -> Sources {
        self.recheck(workspace);
        self.into_sources()
    }

    /// Forgets the file or directory of this name, the workspace itself by the empty one: a job that had a copy of the
    /// workspace has written to it there.
    pub(crate) fn touched(&mut self, name: &[u8]) {
        let index = &self.index;
        if let Ok(at) = self
            .files
            .binary_search_by(|file| index[file.path.clone()].cmp(name))
        {
            self.files[at].stamp = None;
        } else if let Ok(at) = self
            .dirs_by_name
            .binary_search_by(|dir| index[self.dirs[*dir].path.clone()].cmp(name))
        {
            self.dirs[self.dirs_by_name[at]].stamp = None;
        }
    }

    /// The same as [`Checkout::finish`] where nothing else has to be looked at: `recheck` saw the workspace as it was
    /// copied, and [`Checkout::touched`] was told of every change to the copy.
    pub(crate) fn into_sources(self) -> Sources {
        let kept = |stamp: Option<Stamp>| Some(stamp?.mtime_ns());
        let files = self
            .files
            .iter()
            .map(|file| kept(file.stamp).map_or_default(|mtime| Source { id: file.id, mtime }));
        let dirs = self.dirs.iter().map(|dir| kept(dir.stamp));
        Sources {
            tree: self.tree,
            files: files.collect(),
            dirs: dirs.collect(),
        }
    }
}

/// Makes everything in the workspace that is not known to be unchanged newer than `newest`, the latest time of anything
/// restored: a source that an output may not have been built from must not look older than it. A job that was still
/// building when this one checked out leaves such an output, and so does a machine whose clock is ahead. Waits until
/// that time has come, because tools take a file from the future for changed for ever.
///
/// `caches` are the directories the restored files are in.
pub(crate) fn renew_all(
    workspace: &Path,
    checkout: Option<&mut Checkout>,
    began: SystemTime,
    newest: i64,
    caches: &HashSet<PathBuf>,
) -> io::Result<()> {
    let at = times::from_ns(times::second_after(newest));
    if at <= began - times::TICK {
        return Ok(());
    }
    // What the job writes is stamped from the last tick, and must not be older than its sources.
    while let Ok(left) = (at + times::TICK).duration_since(SystemTime::now()) {
        std::thread::sleep(left.max(Duration::from_millis(1)));
    }
    let mut read;
    let checkout = match checkout {
        Some(checkout) => Some(checkout),
        None => {
            read = Checkout::read(workspace);
            read.as_mut()
        }
    };
    let mut unchanged = HashSet::new();
    if let Some(checkout) = checkout {
        checkout.renew(workspace, at)?;
        unchanged.extend(checkout.unchanged().map(|path| workspace.join(path)));
    }
    let older = |path: &Path| -> io::Result<bool> {
        Ok(times::from_ns(Stamp::of(&fs::symlink_metadata(path)?).mtime_ns()) < at)
    };
    let mut pending = vec![workspace.to_path_buf()];
    while let Some(dir) = pending.pop() {
        if !unchanged.contains(&dir) && older(&dir)? {
            renew(&dir, at)?;
        }
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            // Git's objects can be shared with the mirror, and no build tool looks at their times.
            if caches.contains(&path) || path.ends_with(".git/objects") {
                continue;
            }
            if entry.file_type()?.is_dir() {
                pending.push(path);
            } else if !unchanged.contains(&path) && older(&path)? {
                renew(&path, at)?;
            }
        }
    }
    Ok(())
}

fn renew(path: &Path, at: SystemTime) -> io::Result<Stamp> {
    fs::set_times_nofollow(path, fs::FileTimes::new().set_modified(at))?;
    fs::symlink_metadata(path).map(|meta| Stamp::of(&meta))
}

/// The latest of the times, when there is one in every record.
fn latest(times: impl Iterator<Item = Option<i64>>) -> Option<SystemTime> {
    let latest = times.reduce(|a, b| Some(a?.max(b?)))??;
    Some(UNIX_EPOCH + Duration::from_nanos(u64::try_from(latest).ok()?))
}

/// The checkout wrote these directories, but a tracked link could still have been put where one was.
fn open_dir(path: &Path) -> Option<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .ok()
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
    fn what_a_guest_touched_in_its_copy_stays_new() {
        let repo = Repo::new();
        let first = repo.checkout("first");
        let mut built = Checkout::read(&first).unwrap();
        built.date(&first, &[]);
        // Replaced on the host before the copy was made.
        fs::write(first.join("src/lib.rs"), "two").unwrap();
        built.recheck(&first);
        for name in [&b"src/main.rs"[..], b"src", b"src/not-tracked"] {
            built.touched(name);
        }
        let built = built.into_sources();
        let second = repo.checkout("second");
        Checkout::read(&second).unwrap().date(&second, &[&built]);
        let same = "a-name-as-long-as-the-padding-needs/x";
        assert_eq!(mtime(&second, same), mtime(&first, same));
        for rel in ["src/lib.rs", "src/main.rs", "src"] {
            assert!(mtime(&second, rel) > mtime(&first, same), "{rel} is new");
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

    #[test]
    fn a_directory_is_as_old_as_what_the_checkout_put_in_it() {
        let repo = Repo::new();
        repo.commit(&[("lib/a", "a"), ("lib/deep/b", "b"), ("gen/in", "in")]);
        let first = repo.checkout("first");
        let mut built = Checkout::read(&first).unwrap();
        built.date(&first, &[]);
        fs::write(first.join("gen/out"), "made by the job").unwrap();
        let built = built.finish(&first);

        repo.commit(&[("lib/deep/b", "B")]);
        let second = repo.checkout("second");
        Checkout::read(&second).unwrap().date(&second, &[&built]);
        for same in ["", "lib", "src"] {
            assert_eq!(mtime(&second, same), mtime(&first, same), "{same:?}");
        }
        let checked_out = mtime(&second, "lib/deep/b");
        for (changed, why) in [
            ("lib/deep", "a file in it changed"),
            ("gen", "the job wrote in it"),
        ] {
            assert!(mtime(&second, changed) > mtime(&first, "src"), "{why}");
        }
        assert!(checked_out > mtime(&first, "lib"));
    }

    #[test]
    fn a_directory_written_to_and_dated_back_is_not_taken_for_untouched() {
        let repo = Repo::new();
        let first = repo.checkout("first");
        let mut built = Checkout::read(&first).unwrap();
        built.date(&first, &[]);
        let src = fs::File::open(first.join("src")).unwrap();
        let before = src.metadata().unwrap().modified().unwrap();
        fs::write(first.join("src/generated.rs"), "x").unwrap();
        src.set_modified(before).unwrap();
        let built = built.finish(&first);
        let second = repo.checkout("second");
        Checkout::read(&second).unwrap().date(&second, &[&built]);
        assert!(mtime(&second, "src") > mtime(&first, "src"));
        assert_eq!(mtime(&second, "src/lib.rs"), mtime(&first, "src/lib.rs"));
    }
}
