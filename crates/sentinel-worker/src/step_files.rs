//! What a step runs, handed to its container by file.
//!
//! `podman exec` keeps the arguments, the environment and the working directory of every exec in its database, and the
//! host's process list shows them while the step runs. So Podman is told constants only: a launcher and the step's
//! script lie in a directory of the worker's private runtime, mounted read-only, for as long as the step runs.

use std::{
    fs,
    io::Write,
    mem::DropGuard,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use sentinel_core::AttemptId;
use sentinel_pipeline::run::StepCommand;

use crate::{
    Result,
    attempt::{
        create_mounted_dir, create_mounted_file, create_private_dir, push_export, wipe_file,
    },
    podman::{Mount, WORKSPACE_MOUNT},
};

pub const MOUNT: &str = "/run/sentinel-step";

/// Shells derived from bash refuse to assign these, and end when asked to; the step's own shell sets them itself.
const SHELL_OWNED: [&str; 7] = [
    "BASHOPTS",
    "BASH_VERSINFO",
    "EUID",
    "OPTIND",
    "PPID",
    "SHELLOPTS",
    "UID",
];

pub fn root(data_dir: &Path) -> PathBuf {
    crate::runtime_dir(data_dir).join("step-delivery")
}

#[derive(Debug)]
pub struct StepFiles {
    /// The worker's alone. The directory in it is the one mounted, readable by whatever user the image runs as.
    private: PathBuf,
    mounted: PathBuf,
    next: AtomicU64,
}

impl StepFiles {
    pub fn create(data_dir: &Path, attempt: AttemptId) -> Result<StepFiles> {
        let base = root(data_dir);
        if let Some(runtime) = base.parent() {
            create_private_dir(runtime, true)?;
        }
        create_private_dir(&base, true)?;
        let private = base.join(attempt.to_string());
        create_private_dir(&private, false)?;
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

    /// Writes the step's files and answers the launcher's path in the container. They go when the guard does.
    pub fn stage(
        &self,
        step: &StepCommand,
        extra: &[(String, String)],
    ) -> Result<(String, impl Drop + use<>)> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let launcher = format!("{id}.start");
        let script = format!("{id}.sh");
        let staged = DropGuard::new(
            [self.mounted.join(&launcher), self.mounted.join(&script)],
            |paths: [PathBuf; 2]| {
                for path in &paths {
                    wipe_file(path);
                    let _ = fs::remove_file(path);
                }
            },
        );
        let in_container = format!("{MOUNT}/{script}");
        let (start, text) = launch(step, extra, &in_container);
        create_mounted_file(&staged[0])?.write_all(&start)?;
        if let Some(text) = text {
            create_mounted_file(&staged[1])?.write_all(text.as_bytes())?;
        }
        Ok((format!("{MOUNT}/{launcher}"), staged))
    }
}

impl Drop for StepFiles {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.private);
    }
}

/// The launcher, and the text it runs from `script` when the command is a shell with `-c`.
fn launch<'a>(
    step: &'a StepCommand,
    extra: &[(String, String)],
    script: &'a str,
) -> (Vec<u8>, Option<&'a str>) {
    let mut out = Vec::with_capacity(512);
    if let Some(dir) = &step.workdir {
        out.extend_from_slice(b"cd -P -- ");
        push_quoted(&mut out, format!("{WORKSPACE_MOUNT}/{dir}").as_bytes());
        // The form a failure of the runtime itself has, which is how the attempt tells it from the step's own.
        out.extend_from_slice(
            b" || { echo 'Error: the working directory cannot be entered' >&2; exit 126; }\nunset OLDPWD\n",
        );
    }
    // The worker's variables come last and win, so a pipeline cannot spoof them.
    for (name, value) in step.env.iter().chain(extra) {
        if SHELL_OWNED.contains(&name.as_str()) {
            out.extend_from_slice(b"(");
            push_export(&mut out, name, value.as_bytes());
            out.extend_from_slice(b") 2>/dev/null && ");
        }
        push_export(&mut out, name, value.as_bytes());
    }
    let (argv, text) = match step.argv.as_slice() {
        [argv @ .., flag, text] if flag == "-c" => (argv, Some(text.as_str())),
        argv => (argv, None),
    };
    out.extend_from_slice(b"exec");
    for arg in argv
        .iter()
        .map(String::as_str)
        .chain(text.is_some().then_some(script))
    {
        out.push(b' ');
        push_quoted(&mut out, arg.as_bytes());
    }
    out.push(b'\n');
    (out, text)
}

/// One shell word, whatever the bytes are.
pub(crate) fn push_quoted(out: &mut Vec<u8>, value: &[u8]) {
    out.push(b'\'');
    for &byte in value {
        if byte == b'\'' {
            out.extend_from_slice(b"'\\''");
        } else {
            out.push(byte);
        }
    }
    out.push(b'\'');
}

#[cfg(test)]
mod tests {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    use super::*;

    fn step(argv: &[&str], env: &[(&str, &str)]) -> StepCommand {
        StepCommand {
            argv: argv.iter().map(|&arg| arg.to_owned()).collect(),
            env: env
                .iter()
                .map(|&(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
            values: Vec::new(),
            secrets: Vec::new(),
            secret_files: Vec::new(),
            workdir: None,
            timeout_secs: 5,
        }
    }

    /// `/bin/sh` is bash in some images, where assigning one of its own variables ends the shell.
    #[test]
    fn a_name_the_shell_keeps_for_itself_does_not_stop_the_step() {
        let env: Vec<(&str, &str)> = SHELL_OWNED.iter().map(|&name| (name, "1")).collect();
        let mut step = step(&["/usr/bin/env", "sh", "-c", "text"], &env);
        step.env.push(("LAST".into(), "pipeline".into()));
        let temp = tempfile::tempdir().unwrap();
        let script = temp.path().join("script");
        fs::write(&script, "printf %s \"$LAST\"").unwrap();
        let (launcher, text) = launch(
            &step,
            &[("LAST".into(), "worker".into())],
            script.to_str().unwrap(),
        );
        assert_eq!(text, Some("text"));
        for shell in [&["bash", "--posix"][..], &["sh"]] {
            let output = std::process::Command::new(shell[0])
                .args(&shell[1..])
                .arg("-c")
                .arg(OsStr::from_bytes(&launcher))
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{shell:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(output.stdout, b"worker", "{shell:?}");
        }
    }

    #[test]
    fn a_steps_files_go_with_it_and_the_directory_with_the_container() {
        let temp = tempfile::tempdir().unwrap();
        let files = StepFiles::create(temp.path(), AttemptId::new()).unwrap();
        let (_, staged) = files.stage(&step(&["sh", "-c", "make"], &[]), &[]).unwrap();
        assert_eq!(fs::read(files.mounted.join("0.sh")).unwrap(), b"make");
        drop(staged);
        assert_eq!(fs::read_dir(&files.mounted).unwrap().count(), 0);
        let private = files.private.clone();
        drop(files);
        assert!(!private.exists());
    }
}
