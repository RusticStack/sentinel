//! Tells what a job wrote in the workspace it was given. The worker's copy cannot show it, and a source that a job changed
//! before it built would otherwise pass for the one its output was made from.

use std::{
    fs, io,
    io::Write,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
};

/// A job can set a file's modification time, but its change time moves with every write and rename. The inode number is
/// left out: an overlay may give a directory another one when it is looked up again.
#[derive(PartialEq, Eq)]
struct Stamp {
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl Stamp {
    fn of(path: &Path) -> io::Result<Self> {
        let meta = fs::symlink_metadata(path)?;
        Ok(Self {
            size: meta.size(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        })
    }
}

/// Everything below a directory as it was, the directory itself under the empty path.
pub(super) struct Noted(Vec<(PathBuf, Stamp)>);

impl Noted {
    pub(super) fn take(root: &Path) -> io::Result<Self> {
        let mut noted = vec![(PathBuf::new(), Stamp::of(root)?)];
        let mut pending = vec![PathBuf::new()];
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(root.join(&dir))? {
                let entry = entry?;
                let path = dir.join(entry.file_name());
                if entry.file_type()?.is_dir() {
                    pending.push(path.clone());
                }
                let stamp = Stamp::of(&entry.path())?;
                noted.push((path, stamp));
            }
        }
        Ok(Self(noted))
    }

    pub(super) fn write_touched(&self, root: &Path, out: &mut impl Write) -> io::Result<()> {
        for (path, then) in &self.0 {
            // What cannot be looked at any more is not known to be the same.
            if !Stamp::of(&root.join(path)).is_ok_and(|now| now == *then) {
                out.write_all(path.as_os_str().as_bytes())?;
                out.write_all(b"\0")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
