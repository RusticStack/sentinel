//! Tells what a job wrote in a tree it was given. The worker's copy cannot show it: a source that a job changed before it
//! built would pass for the one its output was made from, and of a cache only the changes are sent back.

use std::{
    collections::{BTreeSet, HashMap},
    fs, io,
    io::Write,
    path::{Path, PathBuf},
};

use sentinel_protocol::archive::Packer;

/// A time as the system counts it.
type Time = cfg_select! {
    windows => { i64 }
    _ => { (i64, i64) }
};

/// A job can set a file's modification time, but its change time moves with every write and rename. The inode number is
/// left out: an overlay may give a directory another one when it is looked up again.
#[derive(PartialEq, Eq)]
struct Stamp {
    dir: bool,
    size: u64,
    mtime: Time,
    ctime: Time,
}

impl Stamp {
    cfg_select! {
        windows => {
            fn of(path: &Path) -> io::Result<Self> {
                use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
                use windows_sys::Win32::Storage::FileSystem::{
                    FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
                    FILE_READ_ATTRIBUTES, FileBasicInfo, GetFileInformationByHandleEx,
                };
                // The link itself, and a directory too.
                let file = fs::OpenOptions::new()
                    .access_mode(FILE_READ_ATTRIBUTES)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(path)?;
                let meta = file.metadata()?;
                let mut basic = FILE_BASIC_INFO::default();
                // SAFETY: `file` is open and `basic` is a writable place of the size given for this class.
                let ok = unsafe {
                    GetFileInformationByHandleEx(
                        file.as_raw_handle(),
                        FileBasicInfo,
                        (&raw mut basic).cast(),
                        size_of::<FILE_BASIC_INFO>() as u32,
                    )
                };
                if ok == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Self {
                    dir: meta.is_dir(),
                    size: meta.len(),
                    mtime: basic.LastWriteTime,
                    ctime: basic.ChangeTime,
                })
            }
        }
        _ => {
            fn of(path: &Path) -> io::Result<Self> {
                use std::os::unix::fs::MetadataExt;
                let meta = fs::symlink_metadata(path)?;
                Ok(Self {
                    dir: meta.is_dir(),
                    size: meta.size(),
                    mtime: (meta.mtime(), meta.mtime_nsec()),
                    ctime: (meta.ctime(), meta.ctime_nsec()),
                })
            }
        }
    }
}

/// Everything below a directory as it was, the directory itself under the empty path.
pub(crate) struct Noted(HashMap<PathBuf, Stamp>);

impl Noted {
    pub(crate) fn take(root: &Path) -> io::Result<Self> {
        let mut noted = HashMap::new();
        walk(root, |path, stamp| {
            noted.insert(path, stamp);
        })?;
        Ok(Self(noted))
    }

    pub(crate) fn write_touched(&self, root: &Path, out: &mut impl Write) -> io::Result<()> {
        for (path, then) in &self.0 {
            // What cannot be looked at any more is not known to be the same.
            if !Stamp::of(&root.join(path)).is_ok_and(|now| now == *then) {
                write_name(path, out)?;
                out.write_all(b"\0")?;
            }
        }
        Ok(())
    }

    /// Packs what an overlay's upper layer over the noted tree would hold: every file and directory that is new or was
    /// written, the directories above them, and what is gone.
    pub(crate) fn pack_changes<W: Write>(&self, root: &Path, out: W) -> io::Result<W> {
        let mut packer = Packer::new(out).keep_links();
        if !fs::symlink_metadata(root).is_ok_and(|meta| meta.is_dir()) {
            for path in self.0.keys().filter(|path| path.components().count() == 1) {
                packer.append_removed(path)?;
            }
            return packer.finish();
        }
        let mut now = HashMap::new();
        walk(root, |path, stamp| {
            now.insert(path, stamp);
        })?;
        let mut changed: BTreeSet<&Path> = BTreeSet::new();
        let mut above = |path: &Path| {
            for dir in path.ancestors().skip(1) {
                // The rest were added with it.
                if !changed.insert(
                    now.get_key_value(dir)
                        .expect("walked before what it holds")
                        .0,
                ) {
                    break;
                }
            }
        };
        let is_dir =
            |tree: &HashMap<PathBuf, Stamp>, path: &Path| tree.get(path).is_some_and(|s| s.dir);
        let mut gone = Vec::new();
        for path in self.0.keys().filter(|path| !now.contains_key(*path)) {
            // Below something that is gone or was replaced, nothing of the old tree shows anyway.
            if path
                .parent()
                .is_some_and(|dir| is_dir(&now, dir) && is_dir(&self.0, dir))
            {
                gone.push(path);
                above(path);
            }
        }
        let written: Vec<&PathBuf> = now
            .iter()
            .filter(|(path, stamp)| self.0.get(*path) != Some(*stamp))
            .map(|(path, _)| path)
            .collect();
        for path in &written {
            above(path);
        }
        changed.extend(written.iter().map(|path| path.as_path()));

        for path in changed {
            let (name, full) = (name(path), root.join(path));
            if is_dir(&now, path) && !is_dir(&self.0, path) {
                packer.append_hiding(name, &full)?;
            } else {
                packer.append(name, &full)?;
            }
        }
        for path in gone {
            packer.append_removed(path)?;
        }
        packer.finish()
    }
}

/// Writes a name as the worker knows it, with a slash between its parts.
fn write_name(path: &Path, out: &mut impl Write) -> io::Result<()> {
    cfg_select! {
        windows => { out.write_all(path.to_string_lossy().replace('\\', "/").as_bytes()) }
        _ => { out.write_all(std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str())) }
    }
}

/// Makes a change to the file at `path` that is not the job's, such as of its owner: what was as noted before, in any of
/// `noted` with the directory each is of, stays so.
#[cfg(target_os = "linux")]
pub(crate) fn unnoticed(noted: &mut [(&Path, &mut Noted)], path: &Path, change: impl FnOnce()) {
    let before = Stamp::of(path).ok();
    change();
    let (Some(before), Ok(now)) = (before, Stamp::of(path)) else {
        return;
    };
    for (root, noted) in noted {
        if let Ok(name) = path.strip_prefix(root)
            && let Some(then) = noted.0.get_mut(name)
            && *then == before
        {
            // Only this, so that a write in the meantime still shows.
            then.ctime = now.ctime;
        }
    }
}

/// An archive has no empty name.
fn name(path: &Path) -> &Path {
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}

/// Hands `root`, as the empty path, and everything below it to `seen`, each directory before what it holds.
fn walk(root: &Path, mut seen: impl FnMut(PathBuf, Stamp)) -> io::Result<()> {
    seen(PathBuf::new(), Stamp::of(root)?);
    let mut pending = vec![PathBuf::new()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(root.join(&dir))? {
            let entry = entry?;
            let path = dir.join(entry.file_name());
            let stamp = Stamp::of(&entry.path())?;
            if stamp.dir {
                pending.push(path.clone());
            }
            seen(path, stamp);
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    use sentinel_protocol::archive;

    use super::*;

    /// A layer holds exactly the changes, in the form in which the kernel's overlay reads them.
    #[test]
    fn a_layer_holds_what_changed_and_what_is_gone_and_nothing_else() {
        let temp = tempfile::tempdir().unwrap();
        let (root, layer) = (temp.path().join("root"), temp.path().join("layer"));
        for name in [
            "same/a",
            "deep/er/edited",
            "deep/er/same",
            "deep/gone",
            "gone/x/y",
            "file",
            "dir/x",
            "mode",
        ] {
            let path = root.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "one").unwrap();
        }
        let noted = Noted::take(&root).unwrap();
        let unpacked = || {
            let _ = fs::remove_dir_all(&layer);
            let stream = noted.pack_changes(&root, Vec::new()).unwrap();
            archive::unpack_layer(stream.as_slice(), &layer).unwrap();
            let mut names = Vec::new();
            walk(&layer, |path, _| {
                names.push(path.to_str().unwrap().to_owned())
            })
            .unwrap();
            names.sort();
            names
        };
        assert_eq!(unpacked(), [""]);
        std::thread::sleep(std::time::Duration::from_millis(30));

        fs::write(root.join("deep/er/edited"), "two").unwrap();
        fs::remove_file(root.join("deep/gone")).unwrap();
        fs::remove_dir_all(root.join("gone")).unwrap();
        fs::remove_file(root.join("file")).unwrap();
        fs::create_dir(root.join("file")).unwrap();
        fs::write(root.join("file/new"), "new").unwrap();
        fs::remove_dir_all(root.join("dir")).unwrap();
        fs::write(root.join("dir"), "now a file").unwrap();
        fs::set_permissions(root.join("mode"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(root.join("first"), "linked").unwrap();
        fs::hard_link(root.join("first"), root.join("second")).unwrap();

        let expected = [
            "",
            "deep",
            "deep/er",
            "deep/er/edited",
            "deep/gone",
            "dir",
            "file",
            "file/new",
            "first",
            "gone",
            "mode",
            "second",
        ];
        assert_eq!(unpacked(), expected);
        for gone in ["deep/gone", "gone"] {
            let meta = fs::symlink_metadata(layer.join(gone)).unwrap();
            assert!(
                meta.file_type().is_char_device() && meta.rdev() == 0,
                "{gone}"
            );
        }
        assert_eq!(fs::read(layer.join("deep/er/edited")).unwrap(), b"two");
        assert_eq!(fs::read(layer.join("dir")).unwrap(), b"now a file");
        assert_eq!(
            fs::metadata(layer.join("mode"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        let ino = |name: &str| fs::metadata(layer.join(name)).unwrap().ino();
        assert_eq!(ino("first"), ino("second"));
        for name in ["", "deep", "deep/er", "deep/er/edited", "first", "second"] {
            let time = |tree: &Path| fs::metadata(tree.join(name)).unwrap().modified().unwrap();
            assert_eq!(time(&layer), time(&root), "{name:?}");
        }

        fs::remove_dir_all(&root).unwrap();
        let top = ["", "deep", "dir", "file", "gone", "mode", "same"];
        assert_eq!(unpacked(), top, "the job removed the directory itself");
    }

    #[test]
    fn a_change_that_is_not_the_jobs_is_not_told_and_hides_none_that_is() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::create_dir(root.join("cache")).unwrap();
        for name in ["same", "edited", "cache/same"] {
            fs::write(root.join(name), "one").unwrap();
        }
        let mut noted = Noted::take(root).unwrap();
        // A cache in the workspace is noted by itself too.
        let cache = root.join("cache");
        let mut inner = Noted::take(&cache).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        fs::write(root.join("edited"), "two").unwrap();
        for name in ["same", "edited", "cache/same"] {
            let path = root.join(name);
            let both = &mut [(root, &mut noted), (&*cache, &mut inner)];
            unnoticed(both, &path, || {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            });
        }
        let mut out = Vec::new();
        noted.write_touched(root, &mut out).unwrap();
        assert_eq!(out, b"edited\0");
        out.clear();
        inner.write_touched(&cache, &mut out).unwrap();
        assert_eq!(out, b"");
    }

    #[test]
    fn whatever_was_written_replaced_or_removed_is_told_and_nothing_else() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::create_dir_all(root.join("src/kept")).unwrap();
        for name in [
            "same",
            "edited",
            "dated back",
            "replaced",
            "removed",
            "src/kept/x",
        ] {
            fs::write(root.join(name), "one").unwrap();
        }
        let noted = Noted::take(root).unwrap();
        let told = || {
            let mut out = Vec::new();
            noted.write_touched(root, &mut out).unwrap();
            let text = String::from_utf8(out).unwrap();
            let mut names: Vec<_> = text.split_terminator('\0').map(str::to_owned).collect();
            names.sort();
            names
        };
        assert!(told().is_empty());
        std::thread::sleep(std::time::Duration::from_millis(30));

        fs::write(root.join("edited"), "two").unwrap();
        assert_eq!(told(), ["edited"]);
        let dated = root.join("dated back");
        let time = fs::metadata(&dated).unwrap().modified().unwrap();
        fs::write(&dated, "two").unwrap();
        fs::File::open(&dated).unwrap().set_modified(time).unwrap();
        fs::write(root.join("src/kept/new"), "new").unwrap();
        assert_eq!(told(), ["dated back", "edited", "src/kept"]);

        fs::write(root.join("other"), "one").unwrap();
        fs::rename(root.join("other"), root.join("replaced")).unwrap();
        fs::remove_file(root.join("removed")).unwrap();
        assert_eq!(
            told(),
            [
                "",
                "dated back",
                "edited",
                "removed",
                "replaced",
                "src/kept"
            ]
        );
    }
}
