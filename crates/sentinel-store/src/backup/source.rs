//! Where a restore reads from: a backup directory, and what in it was opened beforehand.

use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

pub struct Source {
    root: PathBuf,
    /// Files the process could not open any more, by their path in the backup.
    held: BTreeMap<PathBuf, File>,
    /// Directories it could not enter any more. What they had is in `held`.
    closed: HashSet<PathBuf>,
    /// What `root` leads through when the backup's own path may be closed too.
    _dir: Option<File>,
}

impl Source {
    pub fn open(dir: &Path) -> Source {
        Source {
            root: dir.to_owned(),
            held: BTreeMap::new(),
            closed: HashSet::new(),
            _dir: None,
        }
    }

    pub(super) fn file(&self, rel: &Path) -> io::Result<File> {
        match self.held.get(rel) {
            Some(file) => {
                let mut file = file.try_clone()?;
                io::Seek::rewind(&mut file)?;
                Ok(file)
            }
            None => File::open(self.root.join(rel)),
        }
    }

    pub(super) fn has(&self, rel: &Path) -> bool {
        self.held.contains_key(rel) || self.root.join(rel).exists()
    }

    /// Every file below `rel`, which need not exist.
    pub(super) fn each_file(
        &self,
        rel: &Path,
        mut visit: impl FnMut(&Path) -> crate::Result<()>,
    ) -> crate::Result<()> {
        for path in self.held.keys().filter(|path| path.starts_with(rel)) {
            visit(path)?;
        }
        let mut stack = vec![rel.to_owned()];
        while let Some(dir) = stack.pop() {
            if self.closed.contains(&dir) {
                continue;
            }
            let entries = match fs::read_dir(self.root.join(&dir)) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                entries => entries?,
            };
            for entry in entries {
                let entry = entry?;
                let path = dir.join(entry.file_name());
                if entry.file_type()?.is_dir() {
                    stack.push(path);
                } else if !self.held.contains_key(&path) {
                    visit(&path)?;
                }
            }
        }
        Ok(())
    }
}

/// The account a process is about to become for good.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug)]
pub struct Reader {
    pub uid: u32,
    pub gid: u32,
}

#[cfg(target_os = "linux")]
impl Reader {
    fn may(self, wanted: u32, uid: u32, gid: u32, mode: u32) -> bool {
        let shift = if uid == self.uid {
            6
        } else if gid == self.gid {
            3
        } else {
            0
        };
        (mode >> shift) & wanted == wanted
    }
}

/// Directories inside one another. A backup has far fewer.
#[cfg(target_os = "linux")]
const MAX_DEPTH: usize = 16;

#[cfg(target_os = "linux")]
impl Source {
    /// Opens now what `reader` could not open later. Links are not followed: the account that wrote the backup must not
    /// choose what somebody with more rights reads.
    pub fn open_for(dir: &Path, id: &str, reader: Reader) -> io::Result<Source> {
        use std::os::{fd::AsRawFd, unix::fs::MetadataExt};

        use rustix::fs::{Mode, OFlags, openat};

        let root = File::open(dir)?;
        let meta = root.metadata()?;
        let open = reader.may(0o5, meta.uid(), meta.gid(), meta.mode());
        let mut source = Source::open(Path::new(&format!("/proc/self/fd/{}", root.as_raw_fd())));
        let shared = [
            crate::objects::OBJECTS_DIR,
            crate::objects::MANIFESTS_DIR,
            crate::logs::LOGS_DIR,
        ];
        for name in shared.into_iter().chain([id]) {
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            match openat(&root, name, flags, Mode::empty()) {
                Ok(dir) => source.hold(dir.into(), Path::new(name), open, reader, 1)?,
                // The reader would be told that it may not look, not that nothing is there.
                Err(rustix::io::Errno::NOENT) if !open => {
                    source.closed.insert(name.into());
                }
                Err(rustix::io::Errno::NOENT) => {}
                Err(error) => return Err(error.into()),
            }
        }
        source._dir = Some(root);
        Ok(source)
    }

    fn hold(
        &mut self,
        dir: File,
        rel: &Path,
        reachable: bool,
        reader: Reader,
        depth: usize,
    ) -> io::Result<()> {
        use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};

        use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, openat, statat};

        if depth > MAX_DEPTH {
            return Err(io::Error::other("the backup has directories too deep"));
        }
        let meta = dir.metadata()?;
        let reachable = reachable && reader.may(0o5, meta.uid(), meta.gid(), meta.mode());
        if !reachable {
            self.closed.insert(rel.to_owned());
        }
        for entry in Dir::read_from(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            let path = rel.join(std::ffi::OsStr::from_bytes(name.to_bytes()));
            let stat = statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
            let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::Directory => {
                    let inner = openat(&dir, name, flags | OFlags::DIRECTORY, Mode::empty())?;
                    self.hold(inner.into(), &path, reachable, reader, depth + 1)?;
                }
                FileType::RegularFile
                    if !reachable || !reader.may(0o4, stat.st_uid, stat.st_gid, stat.st_mode) =>
                {
                    let file = File::from(openat(&dir, name, flags, Mode::empty())?);
                    if file.metadata()?.is_file() {
                        self.held.insert(path, file);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}
