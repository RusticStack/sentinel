//! A step's script, handed to its container by file: the host's process list shows the arguments of every process, those of
//! a job included. The files lie in a directory of the worker's private runtime, mounted read-only, while the step runs.

use std::{
    fs,
    io::Write,
    mem::DropGuard,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use sentinel_core::AttemptId;

use crate::{
    Result,
    attempt::{
        create_delivery_root, create_mounted_dir, create_mounted_file, create_private_dir,
        wipe_file,
    },
    podman::Mount,
};

pub const MOUNT: &str = "/run/sentinel-step";

pub fn root(data_dir: &Path) -> PathBuf {
    crate::runtime_dir(data_dir).join("step-delivery")
}

/// The directory of an attempt's files, or with `beside` one next to it, made for it alone.
fn private_dir(
    data_dir: &Path,
    attempt: AttemptId,
    tenant: &[u8; 16],
    beside: &str,
) -> Result<PathBuf> {
    let base = root(data_dir);
    create_delivery_root(&base)?;
    let private = base.join(format!("{attempt}{beside}"));
    create_private_dir(&private, false)?;
    crate::selinux::keep_to_tenant(&private, tenant)?;
    Ok(private)
}

/// Where the services of an attempt write their logs: Podman waits until the end of one is on the disk before it
/// removes the container.
pub fn service_logs(data_dir: &Path, attempt: AttemptId, tenant: &[u8; 16]) -> Result<PathBuf> {
    private_dir(data_dir, attempt, tenant, "-services")
}

#[derive(Debug)]
pub struct StepFiles {
    /// The worker's alone. The directory in it is the one mounted, readable by whatever user the image runs as.
    private: PathBuf,
    mounted: PathBuf,
    next: AtomicU64,
}

impl StepFiles {
    pub fn create(data_dir: &Path, attempt: AttemptId, tenant: &[u8; 16]) -> Result<StepFiles> {
        let private = private_dir(data_dir, attempt, tenant, "")?;
        let files = StepFiles {
            mounted: private.join("step"),
            private,
            next: AtomicU64::new(0),
        };
        create_mounted_dir(&files.mounted)?;
        Ok(files)
    }

    pub fn mount(&self) -> Mount {
        Mount {
            host: self.mounted.clone(),
            container: MOUNT.into(),
            read_only: true,
            overlay: None,
        }
    }

    /// Where the runtime writes the pid of the container's first process.
    pub fn pid_file(&self) -> PathBuf {
        self.private.join("pid")
    }

    /// The command with the text of a shell's `-c` in a file, which goes when the guard does.
    pub fn stage(&self, argv: &[String]) -> Result<(Vec<String>, Option<impl Drop + use<>>)> {
        let mut argv = argv.to_vec();
        let mut staged = None;
        if let [.., flag, text] = argv.as_mut_slice()
            && flag == "-c"
        {
            let name = format!("{}.sh", self.next.fetch_add(1, Ordering::Relaxed));
            let path =
                &**staged.insert(DropGuard::new(self.mounted.join(&name), |path: PathBuf| {
                    wipe_file(&path);
                    let _ = fs::remove_file(path);
                }));
            create_mounted_file(path)?.write_all(text.as_bytes())?;
            *flag = format!("{MOUNT}/{name}");
            argv.pop();
        }
        Ok((argv, staged))
    }
}

impl Drop for StepFiles {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.private);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_steps_files_go_with_it_and_the_directory_with_the_container() {
        let temp = tempfile::tempdir().unwrap();
        let files = StepFiles::create(temp.path(), AttemptId::new(), &[0; 16]).unwrap();
        let (argv, staged) = files
            .stage(&["sh", "-e", "-c", "make"].map(str::to_owned))
            .unwrap();
        assert_eq!(argv, ["sh", "-e", "/run/sentinel-step/0.sh"]);
        assert_eq!(fs::read(files.mounted.join("0.sh")).unwrap(), b"make");
        drop(staged);
        assert_eq!(fs::read_dir(&files.mounted).unwrap().count(), 0);
        let (argv, _) = files.stage(&["make".to_owned()]).unwrap();
        assert_eq!(argv, ["make"]);
        let private = files.private.clone();
        drop(files);
        assert!(!private.exists());
    }
}
