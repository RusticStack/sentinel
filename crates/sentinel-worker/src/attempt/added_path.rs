//! The directories a job's steps put on the `PATH` of the steps after them, each in a file of its own beside its summary.

use std::ffi::CString;

use sentinel_protocol::{agent::Tools, step_summary};

use super::SummaryDirectory;
use crate::{
    Error, Result,
    outputs::{self, Contents, Unread},
    sandbox::Sandbox,
};

/// The environment variable that names the step's own file.
pub(super) const FILE_VAR: &str = "SENTINEL_PATH";
const MAX_FILE_BYTES: usize = 8 << 10;
/// What the steps of a job may add together. Windows gives all variables of a process 32,767 characters.
const MAX_DIRS: usize = 32;
const MAX_BYTES: usize = 8 << 10;
const _: () = assert!(MAX_FILE_BYTES == 8 << 10 && MAX_BYTES == 8 << 10);

const NOT_A_FILE: &str =
    "left something in place of its file of directories for `PATH` that is not a file";
const TOO_LARGE: &str = "wrote more than 8 KiB into its file of directories for `PATH`";
const NOT_TEXT: &str = "wrote something for `PATH` that is not text";
const NOT_ABSOLUTE: &str = "wrote a line for `PATH` that is not the absolute path of one directory";
const TOO_MANY: &str = "added more to `PATH` than the 32 directories or 8 KiB a job may add";

/// The name of a step's file in [`step_summary::MOUNT`].
pub(super) fn file(index: usize) -> String {
    format!("{index}.path")
}

/// Adds what the step `index` left. The inner error is the step's own doing and says what it did, without quoting it.
pub(super) fn take(
    dirs: &mut Vec<String>,
    sandbox: &Sandbox,
    directory: Option<&SummaryDirectory>,
    index: usize,
) -> Result<std::result::Result<(), &'static str>> {
    let name = file(index);
    let left: Contents = match (directory, sandbox) {
        (Some(directory), _) => {
            let name = CString::new(name).map_err(|_| Error::Runtime("file name".into()))?;
            match directory.read(&name, MAX_FILE_BYTES) {
                Ok(bytes) => Ok(bytes),
                Err(Unread::Violation(violation)) => Err(violation),
                Err(Unread::Runtime(error)) => return Err(error),
            }
        }
        (None, Sandbox::Vm(vm)) => vm
            .take_files(step_summary::MOUNT, vec![name], MAX_FILE_BYTES)?
            .pop()
            .map_or_else(|| Ok(Vec::new()), |(_, file)| file),
        (None, Sandbox::Container(_)) => return Ok(Ok(())),
    };
    Ok(match left {
        Ok(bytes) => add(dirs, &bytes, sandbox.is_windows()),
        Err(outputs::Violation::FileTooLarge) => Err(TOO_LARGE),
        Err(_) => Err(NOT_A_FILE),
    })
}

/// Puts the directories of `bytes` before those that are there, the last line first. One that is there already moves.
fn add(
    dirs: &mut Vec<String>,
    bytes: &[u8],
    windows: bool,
) -> std::result::Result<(), &'static str> {
    if bytes.is_empty() {
        return Ok(());
    }
    let text = outputs::text(bytes).ok_or(NOT_TEXT)?;
    for line in outputs::lines(&text) {
        // `echo C:\tool >> file` in cmd leaves the blank before the arrows, and no directory of Windows ends with one.
        let dir = if windows {
            line.trim_end_matches(' ')
        } else {
            line
        };
        if dir.is_empty() {
            continue;
        }
        if !outputs::is_text(dir) {
            return Err(NOT_TEXT);
        }
        if !is_one_directory(dir, windows) {
            return Err(NOT_ABSOLUTE);
        }
        dirs.retain(|known| known != dir);
        dirs.insert(0, dir.to_owned());
        if dirs.len() > MAX_DIRS || dirs.iter().map(|dir| dir.len() + 1).sum::<usize>() > MAX_BYTES
        {
            return Err(TOO_MANY);
        }
    }
    Ok(())
}

/// Absolute, and without what separates the entries of `PATH`.
fn is_one_directory(dir: &str, windows: bool) -> bool {
    if windows {
        matches!(dir.as_bytes(), [drive, b':', b'\\' | b'/', rest @ ..]
            if drive.is_ascii_alphabetic() && !rest.iter().any(|b| b";:\"".contains(b)))
    } else {
        dir.starts_with('/') && !dir.contains(':')
    }
}

/// What a step is given of it. One with secrets of its own finds the tools, but no step before it, which had none of them,
/// decides which program it runs under a name that its `PATH` had already.
pub(super) fn for_step(dirs: &[String], secrets: bool) -> Tools {
    Tools {
        dirs: dirs.to_vec(),
        last: secrets,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn added(windows: bool, files: &[&str]) -> std::result::Result<Vec<String>, &'static str> {
        let mut dirs = Vec::new();
        for file in files {
            add(&mut dirs, file.as_bytes(), windows)?;
        }
        Ok(dirs)
    }

    #[test]
    fn the_directory_added_last_is_searched_first_and_none_twice() {
        assert_eq!(
            added(false, &["/a\n\n/b c\n", "/d\n/a"]).unwrap(),
            ["/a", "/d", "/b c"]
        );
        assert_eq!(
            added(true, &["C:\\a\r\n", "d:/b c \r\n"]).unwrap(),
            ["d:/b c", "C:\\a"]
        );
        assert_eq!(added(false, &[""]), Ok(Vec::new()));
    }

    #[test]
    fn a_line_that_is_more_or_less_than_one_absolute_directory_is_refused() {
        for line in [
            "bin",
            "./bin",
            "~/bin",
            "$HOME/bin",
            "/a:/b",
            "/a:",
            "C:\\a",
        ] {
            assert_eq!(added(false, &[line]), Err(NOT_ABSOLUTE), "{line}");
        }
        for line in [
            "bin",
            "\\a",
            "/c/a",
            "C:a",
            "C:\\a;C:\\b",
            "C:\\a\"",
            "C:\\a:b",
            "\\\\host\\a",
        ] {
            assert_eq!(added(true, &[line]), Err(NOT_ABSOLUTE), "{line}");
        }
        for line in ["/a\0b", "/a\x1b[2J", "/a\rb"] {
            assert_eq!(added(false, &[line]), Err(NOT_TEXT), "{line:?}");
        }
        assert_eq!(add(&mut Vec::new(), b"/a\xff", false), Err(NOT_TEXT));
    }

    #[test]
    fn what_the_steps_of_a_job_add_together_has_a_bound() {
        let line = |i| format!("/opt/{i}\n");
        let full: String = (0..MAX_DIRS).map(line).collect();
        assert_eq!(added(false, &[&full]).unwrap().len(), MAX_DIRS);
        assert_eq!(added(false, &[&full, "/opt/0"]).unwrap().len(), MAX_DIRS);
        assert_eq!(added(false, &[&full, "/opt/more"]), Err(TOO_MANY));
        let long = |c: &str| format!("/{}", c.repeat(MAX_BYTES / 2));
        assert_eq!(added(false, &[&long("a"), &long("b")]), Err(TOO_MANY));
    }

    #[test]
    fn a_link_in_place_of_the_file_is_not_followed() {
        let temp = tempfile::tempdir().unwrap();
        let (directory, mount) = SummaryDirectory::create(&temp.path().join("attempt")).unwrap();
        let host = temp.path().join("host");
        std::fs::write(&host, "/of/the/host\n").unwrap();
        std::os::unix::fs::symlink(&host, mount.host.join(file(0))).unwrap();
        std::fs::write(mount.host.join(file(1)), "/tool\n").unwrap();
        let read = |name| directory.read(name, MAX_FILE_BYTES);
        std::assert_matches!(
            read(c"0.path"),
            Err(Unread::Violation(outputs::Violation::NotAFile))
        );
        assert_eq!(read(c"1.path").unwrap(), b"/tool\n");
    }
}
