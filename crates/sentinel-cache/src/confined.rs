//! Every step is descriptor-relative and never follows a symlink, so a component swapped for one between two steps
//! cannot redirect a read out of the declared tree. Off Linux the checks are path-based and not race-free.

use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io,
    path::Path,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Dir,
    File,
    Link,
    /// What the upper layer of an overlay holds where the job removed something of the lower one.
    #[cfg_attr(
        not(target_os = "linux"),
        expect(dead_code, reason = "only Linux has overlays")
    )]
    Whiteout,
    Other,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Meta {
    pub size: u64,
    pub mode: u32,
    pub mtime: i64,
    pub allocated: Option<u64>,
    /// Which file this is, where it has more than one name.
    pub shared: Option<(u64, u64)>,
}

impl Meta {
    pub fn sparse(&self) -> bool {
        self.allocated
            .is_some_and(|a| a.saturating_mul(2) < self.size)
    }
}

pub(crate) enum Node {
    Missing,
    Dir(Base),
    /// A file, a link or a special file where the target directory was.
    Other,
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use rustix::{
        fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, ResolveFlags, Stat},
        io::Errno,
    };
    use std::{
        ffi::CStr,
        os::{
            fd::{AsRawFd, OwnedFd},
            unix::ffi::{OsStrExt, OsStringExt},
        },
    };

    pub(crate) struct Base {
        fd: OwnedFd,
    }

    const DIR_FLAGS: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    /// NONBLOCK so a fifo swapped in after classification cannot block the open; fstat re-checks before reads.
    const FILE_FLAGS: OFlags = OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::NONBLOCK)
        .union(OFlags::CLOEXEC);

    #[allow(
        clippy::unnecessary_cast,
        reason = "the field types differ per architecture"
    )]
    fn mtime(stat: &Stat) -> i64 {
        (stat.st_mtime as i64)
            .saturating_mul(1_000_000_000)
            .saturating_add(stat.st_mtime_nsec as i64)
    }

    #[allow(
        clippy::unnecessary_cast,
        reason = "the field types differ per architecture"
    )]
    fn meta(stat: &Stat) -> Meta {
        Meta {
            size: stat.st_size as u64,
            mode: stat.st_mode & 0o7777,
            mtime: mtime(stat),
            allocated: Some((stat.st_blocks as u64).saturating_mul(512)),
            shared: (stat.st_nlink > 1).then_some((stat.st_dev as u64, stat.st_ino as u64)),
        }
    }

    fn kind(stat: &Stat) -> Kind {
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => Kind::Dir,
            FileType::RegularFile => Kind::File,
            FileType::Symlink => Kind::Link,
            FileType::CharacterDevice if stat.st_rdev == 0 => Kind::Whiteout,
            _ => Kind::Other,
        }
    }

    fn refused(e: Errno) -> bool {
        matches!(e, Errno::LOOP | Errno::NOTDIR | Errno::XDEV | Errno::NOENT)
    }

    impl Base {
        pub(crate) fn anchor(path: &Path) -> io::Result<Base> {
            let fd = rustix::fs::openat(
                CWD,
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            Ok(Base { fd })
        }

        pub(crate) fn mtime(&self) -> io::Result<i64> {
            Ok(mtime(&rustix::fs::fstat(&self.fd)?))
        }

        /// Whether this directory of an upper layer hides the lower one of its name instead of adding to it. No job
        /// can set the attribute: an overlay refuses its own names, and the layer itself is masked from the job.
        pub(crate) fn opaque(&self) -> io::Result<bool> {
            let mut value = [0u8; 1];
            match rustix::fs::fgetxattr(&self.fd, "user.overlay.opaque", &mut value[..]) {
                Ok(read) => Ok(read == 1 && value == *b"y"),
                Err(Errno::NODATA | Errno::OPNOTSUPP | Errno::RANGE) => Ok(false),
                Err(e) => Err(e.into()),
            }
        }

        pub(crate) fn resolve(&self, rel: &Path) -> io::Result<Node> {
            let comps: Vec<&OsStr> = rel.iter().collect();
            let Some((last, parents)) = comps.split_last() else {
                return Ok(Node::Other);
            };
            let mut owned: Option<OwnedFd> = None;
            for comp in parents {
                let at = owned.as_ref().unwrap_or(&self.fd);
                match rustix::fs::openat(at, *comp, DIR_FLAGS, Mode::empty()) {
                    Ok(fd) => owned = Some(fd),
                    Err(Errno::NOENT) => return Ok(Node::Missing),
                    Err(Errno::LOOP | Errno::NOTDIR | Errno::XDEV) => return Ok(Node::Other),
                    Err(e) => return Err(e.into()),
                }
            }
            let at = owned.as_ref().unwrap_or(&self.fd);
            let stat = match rustix::fs::statat(at, *last, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(Errno::NOENT) => return Ok(Node::Missing),
                Err(e) => return Err(e.into()),
            };
            Ok(match kind(&stat) {
                Kind::Dir => match rustix::fs::openat(at, *last, DIR_FLAGS, Mode::empty()) {
                    Ok(fd) => Node::Dir(Base { fd }),
                    Err(e) if refused(e) => Node::Other,
                    Err(e) => return Err(e.into()),
                },
                Kind::File | Kind::Link | Kind::Whiteout | Kind::Other => Node::Other,
            })
        }

        pub(crate) fn entries(&self) -> io::Result<Vec<(OsString, Kind)>> {
            let mut out = Vec::new();
            for entry in Dir::read_from(&self.fd)? {
                let entry = entry?;
                let name = entry.file_name().to_bytes();
                if name == b"." || name == b".." {
                    continue;
                }
                let kind = match entry.file_type() {
                    FileType::Directory => Kind::Dir,
                    FileType::RegularFile => Kind::File,
                    FileType::Symlink => Kind::Link,
                    FileType::Unknown | FileType::CharacterDevice => {
                        match rustix::fs::statat(
                            &self.fd,
                            entry.file_name(),
                            AtFlags::SYMLINK_NOFOLLOW,
                        ) {
                            Ok(stat) => kind(&stat),
                            Err(Errno::NOENT) => continue,
                            Err(e) => return Err(e.into()),
                        }
                    }
                    _ => Kind::Other,
                };
                out.push((OsStr::from_bytes(name).to_owned(), kind));
            }
            out.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            Ok(out)
        }

        pub(crate) fn dir(&self, name: &OsStr) -> io::Result<Option<Base>> {
            match rustix::fs::openat(&self.fd, name, DIR_FLAGS, Mode::empty()) {
                Ok(fd) => Ok(Some(Base { fd })),
                Err(e) if refused(e) => Ok(None),
                Err(e) => Err(e.into()),
            }
        }

        pub(crate) fn stat(&self, name: &OsStr) -> io::Result<Option<Meta>> {
            match rustix::fs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) if kind(&stat) == Kind::File => Ok(Some(meta(&stat))),
                Ok(_) | Err(Errno::NOENT) => Ok(None),
                Err(e) => Err(e.into()),
            }
        }

        /// What the link `name` says, and its time.
        pub(crate) fn link(&self, name: &OsStr) -> io::Result<Option<(OsString, i64)>> {
            let target = match rustix::fs::readlinkat(&self.fd, name, Vec::new()) {
                Ok(target) => OsString::from_vec(target.into_bytes()),
                // INVAL: no link any more.
                Err(Errno::INVAL | Errno::NOENT) => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            match rustix::fs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) if kind(&stat) == Kind::Link => Ok(Some((target, mtime(&stat)))),
                Ok(_) | Err(Errno::NOENT) => Ok(None),
                Err(e) => Err(e.into()),
            }
        }

        pub(crate) fn open_child(&self, name: &OsStr) -> io::Result<Option<(File, Meta)>> {
            match rustix::fs::openat(&self.fd, name, FILE_FLAGS, Mode::empty()) {
                Ok(fd) => regular(fd),
                Err(e) if refused(e) => Ok(None),
                Err(e) => Err(e.into()),
            }
        }

        pub(crate) fn open(&self, rel: &str) -> io::Result<Option<(File, Meta)>> {
            let flags = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV;
            match rustix::fs::openat2(&self.fd, rel, FILE_FLAGS, Mode::empty(), flags) {
                Ok(fd) => return regular(fd),
                Err(e) if refused(e) => return Ok(None),
                Err(Errno::NOSYS | Errno::PERM | Errno::INVAL) => {}
                Err(e) => return Err(e.into()),
            }
            let comps: Vec<&str> = rel.split('/').collect();
            let Some((last, parents)) = comps.split_last() else {
                return Ok(None);
            };
            let mut owned: Option<OwnedFd> = None;
            for comp in parents {
                let at = owned.as_ref().unwrap_or(&self.fd);
                match rustix::fs::openat(at, *comp, DIR_FLAGS, Mode::empty()) {
                    Ok(fd) => owned = Some(fd),
                    Err(e) if refused(e) => return Ok(None),
                    Err(e) => return Err(e.into()),
                }
            }
            let at = owned.as_ref().unwrap_or(&self.fd);
            match rustix::fs::openat(at, *last, FILE_FLAGS, Mode::empty()) {
                Ok(fd) => regular(fd),
                Err(e) if refused(e) => Ok(None),
                Err(e) => Err(e.into()),
            }
        }
    }

    /// Gives the file a job left another name at `to`, if from then on nobody but its owner can tell it from a copy: it
    /// is this user's, it has no attributes that would come along, it takes no more of the disk than its size says, and
    /// `names` are all it has. One with a name elsewhere could still be written through that.
    pub(crate) fn take(file: &File, names: u64, to: &Path) -> bool {
        let Ok(stat) = rustix::fs::fstat(file) else {
            return false;
        };
        // SAFETY: neither call can fail or touches memory.
        let user = unsafe { (libc::geteuid(), libc::getegid()) };
        #[allow(
            clippy::unnecessary_cast,
            reason = "the field types differ per architecture"
        )]
        let (links, size, stored, block) = (
            stat.st_nlink as u64,
            stat.st_size as u64,
            (stat.st_blocks as u64).saturating_mul(512),
            stat.st_blksize as u64,
        );
        // A job can reserve blocks past the end of a file, which nothing would count. What the file system keeps about
        // the file itself is among its blocks too: one, and more only for one in many pieces.
        let expected = size
            .checked_next_multiple_of(block.max(512))
            .and_then(|whole| whole.checked_add(block + size / 64));
        (stat.st_uid, stat.st_gid) == user
            && links == names
            && expected.is_some_and(|expected| stored <= expected)
            && without_attributes(file)
            && rustix::fs::linkat(
                CWD,
                format!("/proc/self/fd/{}", file.as_raw_fd()),
                CWD,
                to,
                AtFlags::SYMLINK_FOLLOW,
            )
            .is_ok()
    }

    /// Whether the file has no extended attributes, after those are gone that an overlay notes on what it copies up. On a
    /// host with SELinux every file has a label, and that of a job must not stay on a stored file.
    fn without_attributes(file: &File) -> bool {
        let mut names = [0u8; 512];
        let Ok(len) = rustix::fs::flistxattr(file, &mut names[..]) else {
            return false;
        };
        names[..len].split_inclusive(|byte| *byte == 0).all(|name| {
            name.starts_with(b"user.overlay.")
                && CStr::from_bytes_with_nul(name)
                    .is_ok_and(|name| rustix::fs::fremovexattr(file, name).is_ok())
        })
    }

    fn regular(fd: OwnedFd) -> io::Result<Option<(File, Meta)>> {
        let stat = rustix::fs::fstat(&fd)?;
        if kind(&stat) != Kind::File {
            return Ok(None);
        }
        Ok(Some((File::from(fd), meta(&stat))))
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;
    use std::{fs, path::PathBuf};

    pub(crate) struct Base {
        path: PathBuf,
    }

    pub(crate) fn take(_file: &File, _names: u64, _to: &Path) -> bool {
        false
    }

    fn meta(m: &fs::Metadata) -> Meta {
        Meta {
            size: m.len(),
            mode: crate::publish::file_mode(m),
            mtime: m.modified().map_or(0, crate::times::to_ns),
            allocated: None,
            shared: None,
        }
    }

    fn kind(t: fs::FileType) -> Kind {
        if t.is_dir() {
            Kind::Dir
        } else if t.is_file() {
            Kind::File
        } else if t.is_symlink() {
            Kind::Link
        } else {
            Kind::Other
        }
    }

    impl Base {
        pub(crate) fn anchor(path: &Path) -> io::Result<Base> {
            if !fs::metadata(path)?.is_dir() {
                return Err(io::Error::new(io::ErrorKind::NotADirectory, "anchor"));
            }
            Ok(Base {
                path: path.to_path_buf(),
            })
        }

        pub(crate) fn mtime(&self) -> io::Result<i64> {
            fs::metadata(&self.path)?
                .modified()
                .map(crate::times::to_ns)
        }

        pub(crate) fn opaque(&self) -> io::Result<bool> {
            Ok(false)
        }

        pub(crate) fn resolve(&self, rel: &Path) -> io::Result<Node> {
            let comps: Vec<&OsStr> = rel.iter().collect();
            if comps.is_empty() {
                return Ok(Node::Other);
            }
            let mut cur = self.path.clone();
            for (i, comp) in comps.iter().enumerate() {
                cur.push(comp);
                let m = match fs::symlink_metadata(&cur) {
                    Ok(m) => m,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Node::Missing),
                    Err(e) => return Err(e),
                };
                let last = i + 1 == comps.len();
                match kind(m.file_type()) {
                    Kind::Dir if last => return Ok(Node::Dir(Base { path: cur })),
                    Kind::Dir => {}
                    _ => return Ok(Node::Other),
                }
            }
            Ok(Node::Other)
        }

        pub(crate) fn entries(&self) -> io::Result<Vec<(OsString, Kind)>> {
            let mut out = Vec::new();
            for entry in fs::read_dir(&self.path)? {
                let entry = entry?;
                let kind = match entry.file_type() {
                    Ok(t) => kind(t),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                };
                out.push((entry.file_name(), kind));
            }
            out.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            Ok(out)
        }

        pub(crate) fn dir(&self, name: &OsStr) -> io::Result<Option<Base>> {
            let path = self.path.join(name);
            match fs::symlink_metadata(&path) {
                Ok(m) if m.is_dir() => Ok(Some(Base { path })),
                Ok(_) => Ok(None),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        }

        pub(crate) fn stat(&self, name: &OsStr) -> io::Result<Option<Meta>> {
            match fs::symlink_metadata(self.path.join(name)) {
                Ok(m) if m.is_file() => Ok(Some(meta(&m))),
                Ok(_) => Ok(None),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        }

        pub(crate) fn link(&self, name: &OsStr) -> io::Result<Option<(OsString, i64)>> {
            let path = self.path.join(name);
            match fs::symlink_metadata(&path) {
                Ok(m) if m.is_symlink() => Ok(Some((
                    fs::read_link(&path)?.into_os_string(),
                    m.modified().map_or(0, crate::times::to_ns),
                ))),
                Ok(_) => Ok(None),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        }

        pub(crate) fn open_child(&self, name: &OsStr) -> io::Result<Option<(File, Meta)>> {
            match self.stat(name)? {
                Some(_) => open_regular(&self.path.join(name)),
                None => Ok(None),
            }
        }

        pub(crate) fn open(&self, rel: &str) -> io::Result<Option<(File, Meta)>> {
            let path = self.path.join(rel);
            match path.parent().map(fs::symlink_metadata) {
                Some(Ok(parent)) if parent.is_dir() => open_regular(&path),
                _ => Ok(None),
            }
        }
    }

    fn open_regular(path: &Path) -> io::Result<Option<(File, Meta)>> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let m = file.metadata()?;
        if !m.is_file() {
            return Ok(None);
        }
        Ok(Some((file, meta(&m))))
    }
}

pub(crate) use imp::{Base, take};
