//! Where a job's steps write their declared outputs and read the ones before them.
//!
//! The job owns the directory it writes into: its root is the worker's own account, so it may replace, delete or
//! re-mode anything there at any time. The worker therefore holds the directory open from before the job starts,
//! names only [`outputs::FILE`] beneath it and never follows, truncates or waits on what it finds there.

use std::{
    ffi::CStr,
    fs::{File, OpenOptions, Permissions},
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{FileExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

use super::{create_mounted_dir, create_mounted_file, ensure_mounted_dir};
use crate::{
    Error, Result,
    outputs::{self, Unread, Violation},
    podman::Mount,
    sandbox::Sandbox,
    workspace::outputs_beside,
};

/// [`outputs::FILE`] as the system calls take it.
const FILE_NAME: &CStr = c"step.out";

/// How an attempt's sandbox and the worker exchange step outputs.
pub(super) enum OutputExchange {
    /// A container's steps write into a directory of the host.
    Host(OutputDirectory),
    /// A microVM's steps write into the guest's own file system; the bytes travel over the agent connection and
    /// never become a file of the host.
    Guest,
}

impl OutputExchange {
    /// Puts `values` where the next step reads them and gives it an empty file to write, so a step never reads an
    /// earlier step's outputs as its own.
    pub(super) fn prepare(
        &self,
        sandbox: &Sandbox,
        values: &[(String, Option<String>)],
    ) -> Result<()> {
        match (self, sandbox) {
            (OutputExchange::Host(directory), _) => directory.prepare(values),
            (OutputExchange::Guest, Sandbox::Vm(vm)) => vm.put_outputs(&outputs::script(values)),
            (OutputExchange::Guest, Sandbox::Container(_)) => Err(mismatched()),
        }
    }

    /// What the step that just ended wrote; nothing when it removed the file.
    pub(super) fn read(&self, sandbox: &Sandbox) -> std::result::Result<Vec<u8>, Unread> {
        match (self, sandbox) {
            (OutputExchange::Host(directory), _) => directory.read(),
            (OutputExchange::Guest, Sandbox::Vm(vm)) => vm.take_output(),
            (OutputExchange::Guest, Sandbox::Container(_)) => Err(mismatched().into()),
        }
    }
}

fn mismatched() -> Error {
    Error::Runtime("a container has no output directory".into())
}

/// The host side of a container's exchange, beside its workspace.
pub(super) struct OutputDirectory {
    base: PathBuf,
    /// The directory mounted into the job, held so that no path is walked once the job runs.
    steps: File,
    /// The values file, in a directory the job only has a read-only mount of.
    values: File,
}

impl OutputDirectory {
    pub(super) fn create(workspace: &Path) -> Result<Self> {
        let base = outputs_beside(workspace);
        ensure_mounted_dir(&base)?;
        let values_dir = base.join("values");
        create_mounted_dir(&values_dir)?;
        let values = create_mounted_file(&values_dir.join(outputs::VALUES))?;
        let steps_dir = base.join("steps");
        create_mounted_dir(&steps_dir)?;
        let steps = hold(&steps_dir)?;
        Ok(Self {
            base,
            steps,
            values,
        })
    }

    /// The directory the job writes into.
    pub(super) fn steps_dir(&self) -> PathBuf {
        self.base.join("steps")
    }

    pub(super) fn mounts(&self) -> [Mount; 2] {
        [
            Mount {
                host: self.steps_dir(),
                container: outputs::MOUNT.into(),
                read_only: false,
                overlay: None,
            },
            Mount {
                host: self.base.join("values"),
                container: outputs::VALUES_MOUNT.into(),
                read_only: true,
                overlay: None,
            },
        ]
    }

    pub(super) fn prepare(&self, values: &[(String, Option<String>)]) -> Result<()> {
        if !values.is_empty() {
            let script = outputs::script(values);
            self.values.set_len(0)?;
            self.values.write_all_at(&script, 0)?;
        }
        // SAFETY: `steps` is a live descriptor and the name is NUL-terminated; `unlinkat` never follows a link.
        if unsafe { libc::unlinkat(self.steps.as_raw_fd(), FILE_NAME.as_ptr(), 0) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::NotFound {
                return Err(error.into());
            }
        }
        // A new file every time: an existing one could be a link, or be held open by an earlier step.
        self.open(libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?
            // The step may run as the image's own user, who does not own the file.
            .set_permissions(Permissions::from_mode(0o666))?;
        Ok(())
    }

    pub(super) fn read(&self) -> std::result::Result<Vec<u8>, Unread> {
        read_left(&self.steps, FILE_NAME, outputs::MAX_FILE_BYTES)
    }

    fn open(&self, flags: libc::c_int) -> io::Result<File> {
        open_beneath(&self.steps, FILE_NAME, flags)
    }
}

/// The file `name` a job may have left in `directory`, at most `max` bytes of it; empty when it is not there.
pub(super) fn read_left(
    directory: &File,
    name: &CStr,
    max: usize,
) -> std::result::Result<Vec<u8>, Unread> {
    // `O_NONBLOCK`: opening a FIFO nobody writes to would wait for a writer.
    let file = match open_beneath(directory, name, libc::O_RDONLY | libc::O_NONBLOCK) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        // A link, a file or directory the job made unreadable, a socket, a device without a driver.
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ELOOP | libc::EACCES | libc::ENXIO | libc::ENODEV)
            ) =>
        {
            return Err(Violation::NotAFile.into());
        }
        Err(e) => return Err(e.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(Violation::NotAFile.into());
    }
    let bound = max as u64;
    if metadata.len() > bound {
        return Err(Violation::FileTooLarge.into());
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize + 1);
    // One byte past the bound tells a file that grew since from one that just fits.
    file.take(bound + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > bound {
        return Err(Violation::FileTooLarge.into());
    }
    Ok(bytes)
}

/// Opens `name` relative to the held directory, never through a link.
fn open_beneath(directory: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: `directory` is a live descriptor and the name is NUL-terminated; the mode is only read with
    // `O_CREAT`.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a non-negative `openat` result is a descriptor this call owns.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Holds a directory a job may write into, so that no path is walked once the job runs.
pub(super) fn hold(directory: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(directory)
}
