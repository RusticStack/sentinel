//! Installing, upgrading and removing the worker service of this machine.
//!
//! The controller's install script checks a downloaded release and hands over to `sentinel worker install`. The
//! installer refuses what cannot work before it changes anything ([`preflight`]), proves that this machine can reach
//! the controller's link, and only then creates the account and files, spends the enrollment secret ([`enroll`]) and
//! starts the service. "Done" means that the service says it can run jobs, not that a process exists.
//!
//! Whatever is created is written down first, in [`State`]. A failed install, an interrupted one that a later run
//! finds, and an uninstall therefore all end in the same removal ([`remove`]), which leaves nothing of the worker.

mod enroll;
mod install;
mod preflight;
mod remove;

use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};

use crate::cli::WorkerHostCommand;

pub const ACCOUNT: &str = "sentinel-worker";
const SERVICE: &str = "sentinel-worker.service";

/// Why a command did not finish: the exit status and what the operator reads.
#[derive(Debug)]
pub struct Failure {
    pub code: u8,
    pub message: String,
}

impl Failure {
    /// This machine or the request cannot work; nothing was changed.
    fn refused(message: impl Into<String>) -> Self {
        Self {
            code: 2,
            message: message.into(),
        }
    }

    fn failed(message: impl Into<String>) -> Self {
        Self {
            code: 1,
            message: message.into(),
        }
    }

    /// The worker is installed and stays, but cannot take jobs yet.
    fn not_ready(message: impl Into<String>) -> Self {
        Self {
            code: 4,
            message: message.into(),
        }
    }
}

type Result<T> = std::result::Result<T, Failure>;

/// Context for an I/O error the operator has to act on.
fn at<'a>(what: &'a str, path: &'a Path) -> impl FnOnce(io::Error) -> Failure + 'a {
    move |error| Failure::failed(format!("cannot {what} {}: {error}", path.display()))
}

pub fn run(command: WorkerHostCommand) -> Result<()> {
    if let WorkerHostCommand::Enroll(args) = &command {
        return enroll::run(args);
    }
    let layout = Layout::under(Path::new("/"));
    let mut host = System;
    if !host.is_root() {
        return Err(Failure::refused("run it as root, for example with sudo"));
    }
    // What is installed is for every account to read and run; the few private files are given their mode explicitly.
    // SAFETY: `umask` has no preconditions and cannot fail.
    unsafe { libc::umask(0o022) };
    // Held until the process ends. The directory exists on every machine this can work on, so nothing is left behind.
    // An upgrade that still has to fetch its release leaves the lock to the installer in that release.
    let fetches = matches!(&command, WorkerHostCommand::Upgrade(args) if args.source.is_none());
    let lock = (!fetches)
        .then(|| fs::File::open(&layout.units).ok())
        .flatten();
    if let Some(Err(fs::TryLockError::WouldBlock)) = lock.as_ref().map(fs::File::try_lock) {
        return Err(Failure::refused(
            "another run of the installer is not finished",
        ));
    }
    let _ = ctrlc::set_handler(|| INTERRUPTED.store(true, Ordering::Release));
    match command {
        WorkerHostCommand::Enroll(_) => unreachable!("handled above"),
        WorkerHostCommand::Install(args) => install::install(&layout, &mut host, &args),
        WorkerHostCommand::Upgrade(args) => install::upgrade(&layout, &mut host, &args),
        WorkerHostCommand::Rollback => install::rollback(&layout, &mut host),
        WorkerHostCommand::Uninstall(args) => {
            for line in remove::uninstall(&layout, &mut host, args.keep_data)? {
                sentinel::outln!("{line}");
            }
            Ok(())
        }
    }
}

/// One line of progress, in the columns the install script starts.
fn say(step: &str, what: impl std::fmt::Display) {
    sentinel::outln!("{step:<10}{what}");
}

/// Where an installed worker lives. Tests put it under a directory of their own.
struct Layout {
    root: PathBuf,
    /// Releases, the `current` and `previous` links and the install record.
    prefix: PathBuf,
    conf: PathBuf,
    data: PathBuf,
    units: PathBuf,
    /// The `sentinel-worker` command.
    command: PathBuf,
}

impl Layout {
    fn under(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            prefix: root.join("opt/sentinel-worker"),
            conf: root.join("etc/sentinel-worker"),
            data: root.join("var/lib/sentinel-worker"),
            units: root.join("etc/systemd/system"),
            command: root.join("usr/local/bin/sentinel-worker"),
        }
    }

    fn config(&self) -> PathBuf {
        self.conf.join("worker.toml")
    }

    fn unit(&self) -> PathBuf {
        self.units.join(SERVICE)
    }

    fn state(&self) -> PathBuf {
        self.prefix.join("install.state")
    }

    fn release(&self, name: &str) -> PathBuf {
        self.prefix.join("releases").join(name)
    }

    /// The release a link points at.
    fn linked(&self, link: &str) -> Option<String> {
        let target = fs::read_link(self.prefix.join(link)).ok()?;
        Some(target.file_name()?.to_string_lossy().into_owned())
    }
}

/// The install record. A key is written before the thing it names is created, so that a removal knows of everything
/// an interrupted run may have made. It goes last.
#[derive(Default)]
struct State(BTreeMap<String, String>);

impl State {
    const CONTROLLER_URL: &str = "controller_url";
    const CREATED_ACCOUNT: &str = "created_account";
    const ENABLED_LINGER: &str = "enabled_linger";
    const PACKAGES: &str = "packages";
    const COMPLETE: &str = "complete";

    fn load(layout: &Layout) -> Result<Option<State>> {
        let path = layout.state();
        match fs::read_to_string(&path) {
            Ok(text) => Ok(Some(State(
                text.lines()
                    .filter_map(|line| line.split_once('='))
                    .map(|(key, value)| (key.to_owned(), value.to_owned()))
                    .collect(),
            ))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(at("read", &path)(error)),
        }
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    fn set(&mut self, layout: &Layout, key: &str, value: &str) -> Result<()> {
        self.0.insert(key.to_owned(), value.to_owned());
        let text: String = self.0.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
        replace(&layout.state(), text.as_bytes(), 0o644)
    }
}

/// Replaces a file as a whole: readers see the old content or the new one.
fn replace(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut staged = path.as_os_str().to_owned();
    staged.push(".new");
    let staged = PathBuf::from(staged);
    let _ = fs::remove_file(&staged);
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&staged)
        .and_then(|mut file| {
            file.write_all(bytes)?;
            // The mode above is cut by the umask.
            file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&staged, path))
        .map_err(at("write", path))
}

/// What a command did: whether it succeeded, and what it printed.
struct Ran {
    ok: bool,
    out: String,
}

/// The parts of the machine that only commands can change or tell.
trait Host {
    fn is_root(&self) -> bool;
    fn run(&mut self, command: &[&str]) -> Ran;
    fn pause(&mut self, wait: Duration);
    /// Whether the operator wants the run to end.
    fn interrupted(&self) -> bool;
}

struct System;

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

impl Host for System {
    fn is_root(&self) -> bool {
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }

    fn run(&mut self, command: &[&str]) -> Ran {
        let ran = Command::new(command[0])
            .args(&command[1..])
            .stdin(Stdio::null())
            .output();
        match ran {
            Ok(output) => Ran {
                ok: output.status.success(),
                out: String::from_utf8_lossy(&output.stdout).into_owned()
                    + &String::from_utf8_lossy(&output.stderr),
            },
            Err(error) => Ran {
                ok: false,
                out: format!("{}: {error}", command[0]),
            },
        }
    }

    fn pause(&mut self, wait: Duration) {
        thread::sleep(wait);
    }

    fn interrupted(&self) -> bool {
        INTERRUPTED.load(Ordering::Acquire)
    }
}

/// Runs a command that has to succeed; its output is the reason when it does not.
fn must(host: &mut dyn Host, command: &[&str]) -> Result<String> {
    let ran = host.run(command);
    if ran.ok {
        return Ok(ran.out);
    }
    Err(Failure::failed(format!(
        "`{}` failed: {}",
        command.join(" "),
        tail(&ran.out, 5)
    )))
}

fn tail(text: &str, lines: usize) -> String {
    let all: Vec<&str> = text.trim().lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

#[cfg(test)]
mod testing {
    use super::*;

    /// Answers by the start of a command line; the first match wins, and a command nothing matches succeeds.
    #[derive(Default)]
    pub struct Fake {
        pub answers: Vec<(&'static str, bool, String)>,
        pub ran: Vec<String>,
        pub interrupt_after: Option<usize>,
    }

    impl Fake {
        pub fn answer(mut self, command: &'static str, ok: bool, out: &str) -> Self {
            self.answers.push((command, ok, out.to_owned()));
            self
        }

        pub fn did(&self, command: &str) -> bool {
            self.ran.iter().any(|ran| ran.starts_with(command))
        }
    }

    impl Host for Fake {
        fn is_root(&self) -> bool {
            true
        }
        fn run(&mut self, command: &[&str]) -> Ran {
            let line = command.join(" ");
            let answer = self
                .answers
                .iter()
                .find(|(start, _, _)| line.starts_with(start));
            let (ok, out) = answer.map_or((true, String::new()), |(_, ok, out)| (*ok, out.clone()));
            self.ran.push(line);
            Ran { ok, out }
        }
        fn pause(&mut self, _: Duration) {}
        fn interrupted(&self) -> bool {
            self.interrupt_after.is_some_and(|n| self.ran.len() >= n)
        }
    }
}
