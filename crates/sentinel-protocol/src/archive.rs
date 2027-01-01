//! The tar streams the worker and the guest agent exchange directories in. A plain tar header holds whole seconds and
//! `tar` restores no directory time, but a build tool compares both to the nanosecond, so the fraction travels in the
//! standard PAX `mtime` record.

use std::{
    cell::Cell,
    collections::HashMap,
    fs::{self, FileTimes},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
#[cfg(unix)]
use std::{collections::hash_map::Entry, os::unix::fs::MetadataExt};

/// The most a `mtime` record adds to one entry: its header and its one block of data.
pub const TIME_RECORD_BYTES: u64 = 1024;

/// What the reader may take in to reach the next entry: headers, long names, records and the map of a sparse file, all
/// of which it holds in memory. A map this long describes some 700,000 pieces.
pub const MAX_ENTRY_METADATA: u64 = 16 << 20;
/// Directories one stream may hold. Their entries are kept until the files are in place, so that a read-only one does
/// not refuse its own contents.
const MAX_STREAM_DIRS: usize = 1 << 18;

/// The PAX record of a directory that hides the one of its name in the layer below. A plain [`unpack`] ignores it.
const HIDES_BELOW: &str = "SENTINEL.opaque";
/// What the kernel's overlay reads the same from.
#[cfg(unix)]
const OPAQUE: &str = "user.overlay.opaque";

pub struct Packer<W: Write> {
    builder: tar::Builder<W>,
    /// The first name of every file that has several, by device and inode, when links are kept.
    linked: Option<HashMap<(u64, u64), PathBuf>>,
}

impl<W: Write> Packer<W> {
    pub fn new(out: W) -> Self {
        let mut builder = tar::Builder::new(out);
        builder.follow_symlinks(false);
        Self {
            builder,
            linked: None,
        }
    }

    /// Packs a file with several names once and its other names as links to the first, for a reader that wants the tree
    /// and not single files.
    pub fn keep_links(mut self) -> Self {
        self.linked = Some(HashMap::new());
        self
    }

    /// Adds `path` as `name`, and everything below it when it is a directory.
    pub fn append_all(&mut self, name: &Path, path: &Path) -> io::Result<()> {
        let mut stack = vec![(name.to_path_buf(), path.to_path_buf())];
        while let Some((name, path)) = stack.pop() {
            let directory = match self.append(&name, &path) {
                // Something of the job's still runs and has removed it since its directory was read.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                appended => appended?,
            };
            if directory {
                for child in fs::read_dir(&path)? {
                    let child = child?;
                    stack.push((name.join(child.file_name()), child.path()));
                }
            }
        }
        Ok(())
    }

    /// Adds `path` alone as `name` and says whether it is a directory. A FIFO, socket or device becomes a FIFO
    /// entry, so the reader learns that something without content is there.
    pub fn append(&mut self, name: &Path, path: &Path) -> io::Result<bool> {
        let meta = fs::symlink_metadata(path)?;
        let kind = meta.file_type();
        if !(kind.is_file() || kind.is_dir() || kind.is_symlink()) {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Fifo);
            header.set_size(0);
            header.set_mode(0o600);
            self.builder.append_data(&mut header, name, io::empty())?;
            return Ok(false);
        }
        #[cfg(unix)]
        if let Some(linked) = &mut self.linked
            && kind.is_file()
            && meta.nlink() > 1
        {
            match linked.entry((meta.dev(), meta.ino())) {
                Entry::Occupied(first) => {
                    let mut header = tar::Header::new_gnu();
                    header.set_metadata(&meta);
                    header.set_entry_type(tar::EntryType::Link);
                    header.set_size(0);
                    self.builder.append_link(&mut header, name, first.get())?;
                    return Ok(false);
                }
                Entry::Vacant(first) => {
                    first.insert(name.to_path_buf());
                }
            }
        }
        #[cfg(windows)]
        if kind.is_symlink() {
            self.link(name, path, &meta)?;
            return Ok(false);
        }
        self.time_record(&meta, &[])?;
        self.builder.append_path_with_name(path, name)?;
        Ok(kind.is_dir())
    }

    /// Adds a link of Windows. That one leads to a directory is part of the link there, and a slash at the end of its
    /// target says so. A junction goes as such a link.
    #[cfg(windows)]
    fn link(&mut self, name: &Path, path: &Path, meta: &fs::Metadata) -> io::Result<()> {
        use std::os::windows::fs::FileTypeExt;
        let target = fs::read_link(path)?;
        let target = target.to_str().ok_or(io::ErrorKind::InvalidData)?;
        // A junction's target is always whole, in the form that Windows leaves as it is.
        let plain = target
            .strip_prefix(r"\\?\")
            .filter(|rest| rest.as_bytes().get(1) == Some(&b':'));
        let mut target = plain.unwrap_or(target).replace('\\', "/");
        if meta.file_type().is_symlink_dir() && !target.ends_with('/') {
            target.push('/');
        }
        // The crate takes a target with a drive apart.
        self.time_record(meta, &[("linkpath", target.as_bytes())])?;
        let mut header = tar::Header::new_gnu();
        header.set_metadata(meta);
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        self.builder.append_data(&mut header, name, io::empty())
    }

    /// Adds the directory `path` alone as `name`. In an [`unpack_layer`] it hides whatever the layer below has there.
    pub fn append_hiding(&mut self, name: &Path, path: &Path) -> io::Result<()> {
        self.time_record(&fs::symlink_metadata(path)?, &[(HIDES_BELOW, b"y")])?;
        self.builder.append_path_with_name(path, name)
    }

    /// Says that `name` is gone. Only an [`unpack_layer`] understands it.
    pub fn append_removed(&mut self, name: &Path) -> io::Result<()> {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Char);
        header.set_device_major(0)?;
        header.set_device_minor(0)?;
        header.set_size(0);
        header.set_mode(0);
        self.builder.append_data(&mut header, name, io::empty())
    }

    /// The records before an entry: `more`, and the fraction of its time.
    fn time_record(&mut self, meta: &fs::Metadata, more: &[(&str, &[u8])]) -> io::Result<()> {
        let mut time = String::new();
        if let Ok(since) = meta.modified()?.duration_since(UNIX_EPOCH)
            && since.subsec_nanos() != 0
        {
            time = format!("{}.{:09}", since.as_secs(), since.subsec_nanos());
        }
        let time = (!time.is_empty()).then_some(("mtime", time.as_bytes()));
        let records = more.iter().copied().chain(time);
        if records.clone().next().is_some() {
            self.builder.append_pax_extensions(records)?;
        }
        Ok(())
    }

    /// Adds a file of root's with these bytes.
    pub fn append_bytes(&mut self, name: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(bytes.len() as u64);
        header.set_mode(mode);
        header.set_uid(0);
        header.set_gid(0);
        self.builder.append_data(&mut header, name, bytes)
    }

    /// Ends the archive and gives back what it was written to.
    pub fn finish(self) -> io::Result<W> {
        self.builder.into_inner()
    }
}

/// A reader that fails once more than `allowance` bytes came through it while it is set.
struct Metered<'a, R> {
    inner: R,
    allowance: &'a Cell<Option<u64>>,
}

impl<R: Read> Read for Metered<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(out)?;
        if let Some(left) = self.allowance.get() {
            let left = left
                .checked_sub(n as u64)
                .ok_or_else(|| io::Error::other("the archive describes an entry without end"))?;
            self.allowance.set(Some(left));
        }
        Ok(n)
    }
}

/// Unpacks a stream into `root`. Nothing is written outside it: an entry that names a parent directory is skipped and
/// one that lies behind a link is refused. A stream may be as long as a guest's disk, so what it can make this hold in
/// memory has bounds of its own.
pub fn unpack(stream: impl Read, root: &Path) -> io::Result<()> {
    unpack_as(stream, root, false)
}

/// Unpacks what a [`Packer`] made of the changes to a tree, under the same rules, as the upper layer of an overlay over
/// that tree: what was removed becomes a whiteout, and a directory that hides the one below is marked opaque.
pub fn unpack_layer(stream: impl Read, root: &Path) -> io::Result<()> {
    unpack_as(stream, root, true)
}

/// An entry that could not be put in place. The error under it can hold the entry's name, which is the job's; what is
/// said here does not.
#[derive(Debug)]
pub struct Refused {
    /// What it was, for example "a hard link".
    pub entry: &'static str,
    source: io::Error,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.entry, self.source)
    }
}

impl std::error::Error for Refused {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

fn refused(entry: &'static str) -> impl FnOnce(io::Error) -> io::Error {
    move |source| io::Error::new(source.kind(), Refused { entry, source })
}

fn entry_kind(kind: tar::EntryType) -> &'static str {
    match kind {
        tar::EntryType::Symlink => "a symbolic link",
        tar::EntryType::Link => "a hard link",
        tar::EntryType::GNUSparse => "a sparse file",
        tar::EntryType::Directory => "a directory",
        tar::EntryType::Fifo | tar::EntryType::Char | tar::EntryType::Block => "a special file",
        _ => "a file",
    }
}

fn unpack_as(stream: impl Read, root: &Path, layer: bool) -> io::Result<()> {
    fs::create_dir_all(root)?;
    let root = &root.canonicalize()?;
    let allowance = Cell::new(None);
    let mut archive = tar::Archive::new(Metered {
        inner: stream,
        allowance: &allowance,
    });
    archive.set_preserve_permissions(true);
    archive.set_preserve_mtime(false);
    archive.set_overwrite(true);
    let mut directories = Vec::new();
    #[cfg(windows)]
    let mut links = Vec::new();
    let mut entries = archive.entries()?;
    loop {
        allowance.set(Some(MAX_ENTRY_METADATA));
        let Some(entry) = entries.next() else { break };
        allowance.set(None);
        let mut entry = entry?;
        let kind = entry.header().entry_type();
        let (time, hides) = records_of(&mut entry)?;
        let Some(path) = destination(root, &entry.path()?) else {
            continue;
        };
        if !kind.is_dir()
            && fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir())
            && lies_in_directories(root, &path)
        {
            fs::remove_dir_all(&path)?;
        }
        // The crate would leave an empty regular file in its place, which could pass for the job's.
        if matches!(
            kind,
            tar::EntryType::Fifo | tar::EntryType::Char | tar::EntryType::Block
        ) {
            special(root, &path, layer && kind == tar::EntryType::Char)
                .map_err(refused(entry_kind(kind)))?;
        } else if cfg!(windows) && kind.is_symlink() {
            #[cfg(windows)]
            links.push(windows::Link::of(&entry, path, time)?);
        } else if !kind.is_dir() {
            // A link shares the time its file came with.
            entry
                .unpack_in(root)
                .and_then(|there| match there && kind != tar::EntryType::Link {
                    true => set_times(&path, time),
                    false => Ok(()),
                })
                .map_err(refused(entry_kind(kind)))?;
        } else if directories.len() < MAX_STREAM_DIRS {
            directories.push((path, time, layer && hides, entry));
        } else {
            return Err(io::Error::other("the archive holds too many directories"));
        }
    }
    #[cfg(windows)]
    windows::make(root, links).map_err(refused(entry_kind(tar::EntryType::Symlink)))?;
    // Children first: writing into a directory renews its time, and its mode may forbid it.
    directories.sort_by(|a, b| b.0.cmp(&a.0));
    for (path, time, hides, mut entry) in directories {
        entry
            .unpack_in(root)
            .and_then(|there| {
                if there && hides {
                    hide_below(&path)?;
                }
                if there {
                    set_times(&path, time)
                } else {
                    Ok(())
                }
            })
            .map_err(refused(entry_kind(tar::EntryType::Directory)))?;
    }
    Ok(())
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::os::windows::fs::{symlink_dir, symlink_file};

    /// The crate makes every link one to a file, with the slashes of the archive, and Windows follows neither a link of
    /// the wrong kind nor such a target.
    pub(super) struct Link {
        path: PathBuf,
        target: PathBuf,
        /// Whether its target says that it is a directory.
        directory: bool,
        time: SystemTime,
    }

    impl Link {
        pub(super) fn of(
            entry: &tar::Entry<'_, impl Read>,
            path: PathBuf,
            time: SystemTime,
        ) -> io::Result<Self> {
            let target = entry.link_name()?.ok_or(io::ErrorKind::InvalidData)?;
            Ok(Self {
                path,
                directory: target.as_os_str().as_encoded_bytes().ends_with(b"/"),
                // Put together again with the separators of Windows.
                target: target.components().collect(),
                time,
            })
        }

        /// Whether it leads to a directory, once that can be told.
        fn leads_to_directory(&self) -> Option<bool> {
            if self.directory {
                return Some(true);
            }
            let target = self.path.parent()?.join(&self.target);
            fs::metadata(target).ok().map(|meta| meta.is_dir())
        }

        fn make(&self, root: &Path, directory: bool) -> io::Result<()> {
            fs::create_dir_all(parent_within(root, &self.path)?)?;
            let gone = fs::remove_file(&self.path).or_else(|_| fs::remove_dir(&self.path));
            match gone {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            match directory {
                true => symlink_dir(&self.target, &self.path)?,
                false => symlink_file(&self.target, &self.path)?,
            }
            set_times(&self.path, self.time)
        }
    }

    /// Makes the links when everything they may lead to is there. A link can lead to another, so this goes on for as long
    /// as one more can be told. What leads nowhere becomes a link to a file.
    pub(super) fn make(root: &Path, mut links: Vec<Link>) -> io::Result<()> {
        loop {
            let before = links.len();
            let mut left = Vec::new();
            for link in links {
                match link.leads_to_directory() {
                    Some(directory) => link.make(root, directory)?,
                    None => left.push(link),
                }
            }
            if left.len() == before {
                return left.iter().try_for_each(|link| link.make(root, false));
            }
            links = left;
        }
    }
}

/// What a stream that should carry one small file carried.
#[derive(Debug, PartialEq, Eq)]
pub enum Single {
    Missing,
    File(Vec<u8>),
    NotAFile,
    TooLarge,
}

/// Reads the archive's one regular file into memory, at most `max` bytes of it. The entries are raw: of the headers
/// that only extend the next one, a [`Packer`]'s time record is passed over and any other is refused unread.
pub fn read_file(stream: impl Read, max: usize) -> io::Result<Single> {
    let mut archive = tar::Archive::new(stream);
    let mut entries = archive.entries()?.raw(true);
    let mut next = entries.next();
    if let Some(Ok(record)) = &next
        && record.header().entry_type() == tar::EntryType::XHeader
        && record.size() <= TIME_RECORD_BYTES / 2
    {
        next = entries.next();
    }
    match next {
        Some(entry) => single(entry?, max),
        None => Ok(Single::Missing),
    }
}

/// Reads the archive's entries into memory by name, at most `max` bytes of each and `count` of them, under the same
/// rules as [`read_file`].
pub fn read_files(
    stream: impl Read,
    max: usize,
    count: usize,
) -> io::Result<Vec<(String, Single)>> {
    let mut archive = tar::Archive::new(stream);
    let mut files = Vec::new();
    for entry in archive.entries()?.raw(true) {
        let entry = entry?;
        if entry.header().entry_type() == tar::EntryType::XHeader
            && entry.size() <= TIME_RECORD_BYTES / 2
        {
            continue;
        }
        if files.len() == count {
            break;
        }
        let name = String::from_utf8_lossy_owned(entry.path_bytes().into_owned());
        files.push((name, single(entry, max)?));
    }
    Ok(files)
}

fn single(entry: tar::Entry<'_, impl Read>, max: usize) -> io::Result<Single> {
    if entry.header().entry_type() != tar::EntryType::Regular {
        return Ok(Single::NotAFile);
    }
    let len = entry.size();
    if len > max as u64 {
        return Ok(Single::TooLarge);
    }
    let mut bytes = Vec::with_capacity(len as usize + 1);
    entry.take(len).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != len {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(Single::File(bytes))
}

/// Whether every directory between `root`, a canonical path, and `path` is one, and not a link.
fn lies_in_directories(root: &Path, path: &Path) -> bool {
    path.ancestors()
        .skip(1)
        .take_while(|above| *above != root)
        .all(|above| fs::symlink_metadata(above).is_ok_and(|meta| meta.is_dir()))
}

/// The directory of `path`, which may not be there yet, unless a link on the way leads out of `root`.
fn parent_within<'a>(root: &Path, path: &'a Path) -> io::Result<&'a Path> {
    let there = |parent: &&Path| {
        let there = parent.ancestors().find(|above| above.exists());
        there.is_some_and(|there| there == root || lies_in_directories(root, &there.join("_")))
    };
    path.parent()
        .filter(there)
        .ok_or_else(|| io::Error::other("an entry of the archive lies behind a link"))
}

#[cfg(not(unix))]
fn hide_below(_path: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(unix)]
fn hide_below(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // Only who may write to a directory may give it an attribute, and Go takes that right from its modules.
    let mode = fs::symlink_metadata(path)?.permissions().mode();
    let closed = mode & 0o200 == 0;
    if closed {
        fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o200))?;
    }
    let hidden = rustix::fs::lsetxattr(path, OPAQUE, b"y", rustix::fs::XattrFlags::empty());
    if closed {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(hidden?)
}

#[cfg(not(unix))]
fn special(_root: &Path, _path: &Path, _whiteout: bool) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Makes a FIFO, or a whiteout: a character device of number 0, which the kernel lets anybody make.
#[cfg(unix)]
fn special(root: &Path, path: &Path, whiteout: bool) -> io::Result<()> {
    use rustix::fs::{CWD, FileType, Mode, mknodat};
    fs::create_dir_all(parent_within(root, path)?)?;
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let (kind, mode) = if whiteout {
        (FileType::CharacterDevice, 0)
    } else {
        (FileType::Fifo, 0o600)
    };
    Ok(mknodat(CWD, path, kind, Mode::from_raw_mode(mode), 0)?)
}

/// Where `tar` puts an entry of this name; `None` for one it skips.
fn destination(root: &Path, name: &Path) -> Option<PathBuf> {
    let mut path = root.to_path_buf();
    for part in name.components() {
        match part {
            Component::Normal(part) => path.push(part),
            Component::ParentDir => return None,
            _ => {}
        }
    }
    Some(path)
}

fn set_times(path: &Path, time: SystemTime) -> io::Result<()> {
    fs::set_times_nofollow(path, FileTimes::new().set_accessed(time).set_modified(time))
}

/// The entry's time, and whether it is a directory that hides the one below.
fn records_of(entry: &mut tar::Entry<'_, impl Read>) -> io::Result<(SystemTime, bool)> {
    let (mut time, mut hides) = (None, false);
    if let Some(records) = entry.pax_extensions()? {
        for record in records {
            let record = record?;
            match record.key_bytes() {
                b"mtime" => time = time.or(record.value().ok().and_then(parse)),
                key => hides |= key == HIDES_BELOW.as_bytes(),
            }
        }
    }
    let time = time.unwrap_or_else(|| at(entry.header().mtime().unwrap_or(0), 0));
    Ok((time, hides))
}

/// A time past what the clock can hold is not one a file left with.
fn at(seconds: u64, nanos: u32) -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::new(seconds, nanos))
        .unwrap_or(UNIX_EPOCH)
}

fn parse(text: &str) -> Option<SystemTime> {
    let (seconds, fraction) = text.split_once('.').unwrap_or((text, ""));
    if fraction.len() > 9 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let nanos = format!("{fraction:0<9}").parse().ok()?;
    Some(at(seconds.parse().ok()?, nanos))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn packed(name: &Path, path: &Path) -> Vec<u8> {
        let mut out = Vec::new();
        let mut packer = Packer::new(&mut out);
        packer.append_all(name, path).unwrap();
        packer.finish().unwrap();
        out
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_directory_that_takes_no_attribute_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        // The kernel gives user attributes to files and directories only.
        let pipe = temp.path().join("pipe");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &pipe,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o400),
            0,
        )
        .unwrap();
        hide_below(&pipe).unwrap_err();
        let mode = fs::symlink_metadata(&pipe).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o400);
    }

    fn time(path: &Path) -> SystemTime {
        fs::symlink_metadata(path).unwrap().modified().unwrap()
    }

    fn entry(kind: tar::EntryType, size: u64, content: impl Read) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_path("step.out").unwrap();
        if kind == tar::EntryType::Symlink {
            header.set_link_name("/etc/passwd").unwrap();
        }
        header.set_size(size);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, content).unwrap();
        builder.into_inner().unwrap()
    }

    #[test]
    fn an_output_file_is_read_from_the_stream_only_as_a_small_regular_file() {
        let read = |bytes: Vec<u8>| read_file(io::Cursor::new(bytes), 16);
        let regular = tar::EntryType::Regular;
        assert_eq!(
            read(entry(regular, 9, &b"version=1"[..])).unwrap(),
            Single::File(b"version=1".to_vec())
        );
        // The guest had no such file: the archive is empty.
        assert_eq!(
            read(tar::Builder::new(Vec::new()).into_inner().unwrap()).unwrap(),
            Single::Missing
        );
        assert_eq!(
            read(entry(regular, 17, &[b'x'; 17][..])).unwrap(),
            Single::TooLarge
        );
        for kind in [
            tar::EntryType::Symlink,
            tar::EntryType::Fifo,
            tar::EntryType::Directory,
            tar::EntryType::Char,
        ] {
            assert_eq!(
                read(entry(kind, 0, io::empty())).unwrap(),
                Single::NotAFile,
                "{kind:?}"
            );
        }
        // A name record of any length is refused by its type, not read first.
        assert_eq!(
            read(entry(
                tar::EntryType::GNULongName,
                4096,
                io::repeat(b'n').take(4096)
            ))
            .unwrap(),
            Single::NotAFile
        );
        // The record the packer puts before a file with a fraction in its time is not the file.
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("step.out");
        fs::write(&path, b"version=1").unwrap();
        set_times(&path, at(1_600_000_000, 1)).unwrap();
        assert_eq!(
            read(packed(Path::new("step.out"), &path)).unwrap(),
            Single::File(b"version=1".to_vec())
        );
        // Cut short.
        let mut cut = entry(regular, 9, &b"version=1"[..]);
        cut.truncate(515);
        assert!(read(cut).is_err());
    }

    #[test]
    fn several_small_files_are_read_by_name_and_each_is_judged_alone() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("0.md"), b"# built").unwrap();
        fs::write(temp.path().join("1.md"), [b'x'; 65]).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", temp.path().join("2.md")).unwrap();
        let mut packer = Packer::new(Vec::new());
        for name in ["0.md", "1.md", "2.md"] {
            packer
                .append_all(Path::new(name), &temp.path().join(name))
                .unwrap();
        }
        let stream = packer.finish().unwrap();
        let read = |count| read_files(stream.as_slice(), 64, count).unwrap();
        assert_eq!(
            read(8),
            [
                ("0.md".to_owned(), Single::File(b"# built".to_vec())),
                ("1.md".to_owned(), Single::TooLarge),
                ("2.md".to_owned(), Single::NotAFile),
            ]
        );
        assert_eq!(read(1).len(), 1);
    }

    #[test]
    fn a_tree_arrives_with_every_time_it_left_with() {
        let temp = tempfile::tempdir().unwrap();
        let from = temp.path().join("from");
        let long = format!("sub/{}", "n".repeat(180));
        fs::create_dir_all(from.join("sub/empty")).unwrap();
        fs::write(from.join("sub/file"), b"body").unwrap();
        fs::write(from.join(&long), b"long name").unwrap();
        std::os::unix::fs::symlink("file", from.join("sub/link")).unwrap();
        let entries = ["sub/file", &long, "sub/link", "sub/empty", "sub", "."];
        for (index, rel) in entries.iter().enumerate() {
            let time = at(1_600_000_000, 100_000_007 * index as u32);
            set_times(&from.join(rel), time).unwrap();
        }
        let to = temp.path().join("to");
        unpack(packed(Path::new("."), &from).as_slice(), &to).unwrap();
        for rel in entries {
            assert_eq!(time(&to.join(rel)), time(&from.join(rel)), "{rel}");
        }
        assert_eq!(fs::read(to.join("sub/file")).unwrap(), b"body");
        assert_eq!(fs::read(to.join(&long)).unwrap(), b"long name");
    }

    #[test]
    fn a_stream_without_time_records_keeps_whole_seconds() {
        let temp = tempfile::tempdir().unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o644);
        header.set_mtime(1_600_000_000);
        header.set_cksum();
        let mut builder = tar::Builder::new(Vec::new());
        builder.append_data(&mut header, "a", &b"x"[..]).unwrap();
        unpack(builder.into_inner().unwrap().as_slice(), temp.path()).unwrap();
        assert_eq!(time(&temp.path().join("a")), at(1_600_000_000, 0));
    }

    #[test]
    fn a_link_leads_neither_a_file_nor_a_time_out_of_the_root() {
        let temp = tempfile::tempdir().unwrap();
        let outside = temp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let before = time(&outside);
        let from = temp.path().join("from");
        fs::create_dir(&from).unwrap();
        std::os::unix::fs::symlink(&outside, from.join("way")).unwrap();
        let mut stream = packed(Path::new("."), &from);
        stream.truncate(stream.len() - 1024);
        let source = temp.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("f"), b"x").unwrap();
        stream.extend(packed(Path::new("way"), &source));
        let root = temp.path().join("root");
        assert!(unpack(stream.as_slice(), &root).is_err());
        assert_eq!(time(&outside), before);
        assert!(!outside.join("f").exists());
    }

    /// What a hostile guest may send in place of its changes: none of it reaches out of the layer.
    #[test]
    fn nothing_in_a_layer_reaches_out_of_it() {
        type Archive = tar::Builder<Vec<u8>>;
        let temp = tempfile::tempdir().unwrap();
        let outside = temp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret"), b"x").unwrap();
        let root = temp.path().join("root");
        let stream = |fill: &dyn Fn(&mut Archive)| {
            let mut builder = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            builder.append_link(&mut header, "way", &outside).unwrap();
            fill(&mut builder);
            builder.into_inner().unwrap()
        };
        let special = |name: &'static str, kind| {
            move |builder: &mut Archive| {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(kind);
                header.set_size(0);
                builder.append_data(&mut header, name, io::empty()).unwrap();
            }
        };
        let link = |to: PathBuf| {
            move |builder: &mut Archive| {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Link);
                header.set_size(0);
                builder.append_link(&mut header, "taken", &to).unwrap();
            }
        };
        let hostile: [&dyn Fn(&mut Archive); 4] = [
            &special("way/secret", tar::EntryType::Char),
            &special("way/new", tar::EntryType::Char),
            &link(outside.join("secret")),
            &link(PathBuf::from("way/secret")),
        ];
        for (at, fill) in hostile.iter().enumerate() {
            let _ = fs::remove_dir_all(&root);
            assert!(
                unpack_layer(stream(fill).as_slice(), &root).is_err(),
                "{at}"
            );
            assert!(!root.join("taken").exists(), "{at}");
            assert_eq!(fs::read(outside.join("secret")).unwrap(), b"x");
            assert_eq!(fs::read_dir(&outside).unwrap().count(), 1, "{at}");
        }

        // Only a layer has whiteouts; to a tree the same entry is a thing without content.
        for (layer, whiteout) in [(true, true), (false, false)] {
            let _ = fs::remove_dir_all(&root);
            let bytes = stream(&special("gone", tar::EntryType::Char));
            unpack_as(bytes.as_slice(), &root, layer).unwrap();
            let meta = fs::symlink_metadata(root.join("gone")).unwrap();
            let kind = std::os::unix::fs::FileTypeExt::is_char_device(&meta.file_type());
            assert_eq!((kind, meta.rdev()), (whiteout, 0));
        }
    }

    /// Go leaves every module it unpacks so that nobody may write to it.
    #[test]
    fn a_new_directory_nobody_may_write_to_fits_into_a_layer() {
        use std::os::unix::fs::PermissionsExt;
        for mode in [0o755, 0o555, 0o500, 0o000] {
            let temp = tempfile::tempdir().unwrap();
            let (from, to) = (temp.path().join("from"), temp.path().join("to"));
            fs::create_dir_all(from.join("mod@v1")).unwrap();
            fs::set_permissions(from.join("mod@v1"), fs::Permissions::from_mode(mode)).unwrap();
            let mut packer = Packer::new(Vec::new());
            packer
                .append_hiding(Path::new("mod@v1"), &from.join("mod@v1"))
                .unwrap();
            unpack_layer(packer.finish().unwrap().as_slice(), &to).unwrap();
            let made = to.join("mod@v1");
            let left = fs::metadata(&made).unwrap().permissions().mode() & 0o777;
            assert_eq!(left, mode, "{mode:o}");
            fs::set_permissions(&made, fs::Permissions::from_mode(0o700)).unwrap();
            let mut value = [0u8; 2];
            let read = rustix::fs::lgetxattr(&made, OPAQUE, &mut value[..]).unwrap();
            assert_eq!(&value[..read], b"y", "{mode:o}");
        }
    }

    /// A guest may name one thing twice and as two kinds. What lies outside keeps its content, its mode and its entries.
    #[test]
    fn no_order_of_links_and_directories_leads_out_of_a_layer() {
        use std::os::unix::fs::PermissionsExt;
        use tar::EntryType as T;
        type Archive = tar::Builder<Vec<u8>>;
        type Case<'a> = (&'a str, &'a dyn Fn(&mut Archive));
        let temp = tempfile::tempdir().unwrap();
        let outside = temp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret"), b"x").unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o700)).unwrap();
        let put = |archive: &mut Archive, kind, name: &str, link: Option<&Path>| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_size(0);
            header.set_mode(0o777);
            match link {
                Some(to) => archive.append_link(&mut header, name, to).unwrap(),
                None => archive.append_data(&mut header, name, io::empty()).unwrap(),
            }
        };
        let record = |archive: &mut Archive, key: &str, value: &[u8]| {
            archive.append_pax_extensions([(key, value)]).unwrap();
        };
        let cases: [Case<'_>; 6] = [
            ("a directory, then a link of its name", &|a| {
                record(a, HIDES_BELOW, b"y");
                put(a, T::Directory, "d", None);
                put(a, T::Symlink, "d", Some(&outside));
            }),
            ("a link, then a directory of its name", &|a| {
                put(a, T::Symlink, "d", Some(&outside));
                record(a, HIDES_BELOW, b"y");
                put(a, T::Directory, "d", None);
            }),
            ("a directory below a link", &|a| {
                put(a, T::Symlink, "d", Some(&outside));
                put(a, T::Directory, "d/new", None);
            }),
            ("a path that leads up", &|a| {
                record(a, "path", b"../outside/new");
                put(a, T::Regular, "f", None);
            }),
            ("an absolute path", &|a| {
                record(
                    a,
                    "path",
                    outside.join("new").as_os_str().as_encoded_bytes(),
                );
                put(a, T::Regular, "f", None);
            }),
            ("a second name of a link", &|a| {
                put(a, T::Symlink, "s", Some(&outside.join("secret")));
                put(a, T::Link, "h", Some(Path::new("s")));
                put(a, T::Regular, "h", None);
            }),
        ];
        for (what, fill) in cases {
            let root = temp.path().join("root");
            let _ = fs::remove_dir_all(&root);
            let mut archive = tar::Builder::new(Vec::new());
            fill(&mut archive);
            let _ = unpack_layer(archive.into_inner().unwrap().as_slice(), &root);
            assert_eq!(fs::read(outside.join("secret")).unwrap(), b"x", "{what}");
            assert_eq!(fs::read_dir(&outside).unwrap().count(), 1, "{what}");
            let mode = fs::metadata(&outside).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "{what}");
        }
    }

    #[test]
    fn a_file_with_several_names_travels_once() {
        let temp = tempfile::tempdir().unwrap();
        let (from, to) = (temp.path().join("from"), temp.path().join("to"));
        fs::create_dir_all(from.join("sub")).unwrap();
        fs::write(from.join("a"), vec![7; 100_000]).unwrap();
        fs::hard_link(from.join("a"), from.join("sub/b")).unwrap();
        set_times(&from.join("a"), at(1_600_000_000, 7)).unwrap();
        let mut packer = Packer::new(Vec::new()).keep_links();
        packer.append_all(Path::new("."), &from).unwrap();
        let stream = packer.finish().unwrap();
        assert!(stream.len() < 150_000);
        unpack(stream.as_slice(), &to).unwrap();
        for name in ["a", "sub/b"] {
            let meta = fs::metadata(to.join(name)).unwrap();
            assert_eq!((meta.nlink(), meta.len()), (2, 100_000));
            assert_eq!(meta.modified().unwrap(), at(1_600_000_000, 7));
        }
    }

    #[test]
    fn only_a_decimal_time_is_a_time() {
        assert_eq!(parse("12.5"), Some(at(12, 500_000_000)));
        assert_eq!(parse("12"), Some(at(12, 0)));
        assert_eq!(parse("18446744073709551615"), Some(UNIX_EPOCH));
        for text in ["", "x", "1.x", "1.0000000001", "1.-5"] {
            assert_eq!(parse(text), None, "{text:?}");
        }
    }
}
