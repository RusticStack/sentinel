//! The tar streams the worker and the guest agent exchange directories in. A plain tar header holds whole seconds and
//! `tar` restores no directory time, but a build tool compares both to the nanosecond, so the fraction travels in the
//! standard PAX `mtime` record.

use std::{
    fs,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    time::UNIX_EPOCH,
};

use filetime::FileTime;

/// The most a `mtime` record adds to one entry: its header and its one block of data.
pub const TIME_RECORD_BYTES: u64 = 1024;

pub struct Packer<W: Write> {
    builder: tar::Builder<W>,
}

impl<W: Write> Packer<W> {
    pub fn new(out: W) -> Self {
        let mut builder = tar::Builder::new(out);
        builder.follow_symlinks(false);
        Self { builder }
    }

    /// Adds `path` as `name`, and everything below it when it is a directory.
    pub fn append_all(&mut self, name: &Path, path: &Path) -> io::Result<()> {
        let mut stack = vec![(name.to_path_buf(), path.to_path_buf())];
        while let Some((name, path)) = stack.pop() {
            if self.append(&name, &path)? {
                for child in fs::read_dir(&path)? {
                    let child = child?;
                    stack.push((name.join(child.file_name()), child.path()));
                }
            }
        }
        Ok(())
    }

    /// Adds `path` alone as `name` and says whether it is a directory.
    pub fn append(&mut self, name: &Path, path: &Path) -> io::Result<bool> {
        let meta = fs::symlink_metadata(path)?;
        if let Ok(since) = meta.modified()?.duration_since(UNIX_EPOCH)
            && since.subsec_nanos() != 0
        {
            let time = format!("{}.{:09}", since.as_secs(), since.subsec_nanos());
            self.builder
                .append_pax_extensions([("mtime", time.as_bytes())])?;
        }
        self.builder.append_path_with_name(path, name)?;
        Ok(meta.is_dir())
    }

    pub fn finish(mut self) -> io::Result<()> {
        self.builder.finish()
    }
}

/// Unpacks a stream into `root`. Nothing is written outside it: an entry that names a parent directory is skipped and
/// one that lies behind a link is refused.
pub fn unpack(stream: impl Read, root: &Path) -> io::Result<()> {
    fs::create_dir_all(root)?;
    let root = &root.canonicalize()?;
    let mut archive = tar::Archive::new(stream);
    archive.set_preserve_permissions(true);
    archive.set_preserve_mtime(false);
    archive.set_overwrite(true);
    let mut directories = Vec::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let time = time_of(&mut entry)?;
        let Some(path) = destination(root, &entry.path()?) else {
            continue;
        };
        if entry.header().entry_type().is_dir() {
            directories.push((path, time, entry));
        } else if entry.unpack_in(root)? {
            filetime::set_symlink_file_times(&path, time, time)?;
        }
    }
    // Children first: writing into a directory renews its time, and its mode may forbid it.
    directories.sort_by(|a, b| b.0.cmp(&a.0));
    for (path, time, mut entry) in directories {
        if entry.unpack_in(root)? {
            filetime::set_symlink_file_times(&path, time, time)?;
        }
    }
    Ok(())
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

fn time_of(entry: &mut tar::Entry<'_, impl Read>) -> io::Result<FileTime> {
    if let Some(records) = entry.pax_extensions()? {
        for record in records {
            let record = record?;
            if record.key_bytes() == b"mtime"
                && let Some(time) = record.value().ok().and_then(parse)
            {
                return Ok(time);
            }
        }
    }
    let seconds = entry.header().mtime().unwrap_or(0);
    Ok(FileTime::from_unix_time(
        i64::try_from(seconds).unwrap_or(0),
        0,
    ))
}

fn parse(text: &str) -> Option<FileTime> {
    let (seconds, fraction) = text.split_once('.').unwrap_or((text, ""));
    if fraction.len() > 9 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let nanos = format!("{fraction:0<9}").parse().ok()?;
    Some(FileTime::from_unix_time(seconds.parse().ok()?, nanos))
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

    fn time(path: &Path) -> FileTime {
        FileTime::from_last_modification_time(&fs::symlink_metadata(path).unwrap())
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
            let at = FileTime::from_unix_time(1_600_000_000, 100_000_007 * index as u32);
            filetime::set_symlink_file_times(from.join(rel), at, at).unwrap();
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
        let expected = FileTime::from_unix_time(1_600_000_000, 0);
        assert_eq!(time(&temp.path().join("a")), expected);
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

    #[test]
    fn only_a_decimal_time_is_a_time() {
        let at = |s, n| Some(FileTime::from_unix_time(s, n));
        assert_eq!(parse("12.5"), at(12, 500_000_000));
        assert_eq!(parse("12"), at(12, 0));
        for text in ["", "x", "1.x", "1.0000000001", "1.-5"] {
            assert_eq!(parse(text), None, "{text:?}");
        }
    }
}
