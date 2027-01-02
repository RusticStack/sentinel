//! What the installers of the worker and of the controller share: a machine that is changed one recorded step at a time.
//!
//! An installer refuses what cannot work before it changes anything. Whatever it creates is written down first, in
//! [`State`]. A failed installation, an interrupted one that a later run finds, and an uninstall therefore all end in the
//! same removal ([`remove`]), which leaves nothing behind. Releases lie side by side ([`release`]), so an upgrade is a
//! switch and can be switched back.

#[cfg(feature = "worker")]
pub mod disk;
pub mod packages;
pub mod release;
pub mod remove;

use std::{
    collections::BTreeMap,
    fs, io,
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};

/// What is installed.
pub struct Product {
    /// What messages call it.
    pub what: &'static str,
    /// The name of its directories and of its command.
    pub name: &'static str,
    pub accounts: &'static [&'static str],
    /// In the order they start.
    pub services: &'static [&'static str],
    /// The units that update it, the one that waits for a request last. An update runs in them, so an upgrade stops none.
    pub helpers: &'static [&'static str],
    /// How an operator calls its installer.
    pub installer: &'static str,
}

/// Why a command did not finish: the exit status and what the operator reads.
#[derive(Debug)]
pub struct Failure {
    pub code: u8,
    pub message: String,
}

impl Failure {
    /// This machine or the request cannot work; nothing was changed.
    pub fn refused(message: impl Into<String>) -> Self {
        Self {
            code: 2,
            message: message.into(),
        }
    }

    pub fn failed(message: impl Into<String>) -> Self {
        Self {
            code: 1,
            message: message.into(),
        }
    }

    pub const NOT_READY: u8 = 4;

    /// It is installed and stays, but cannot do all of its work yet.
    pub fn not_ready(message: impl Into<String>) -> Self {
        Self {
            code: Self::NOT_READY,
            message: message.into(),
        }
    }
}

pub type Result<T> = std::result::Result<T, Failure>;

/// Context for an I/O error the operator has to act on.
pub fn at<'a>(what: &'a str, path: &'a Path) -> impl FnOnce(io::Error) -> Failure + 'a {
    move |error| Failure::failed(format!("cannot {what} {}: {error}", path.display()))
}

/// Makes this process ready to change the machine: root, the only installer if it has to be `alone`, and stopped by a
/// signal only between two steps. What it returns is held until the process ends.
pub fn claim(layout: &Layout, host: &dyn Host, alone: bool) -> Result<Option<fs::File>> {
    if !host.is_root() {
        return Err(Failure::refused("run it as root, for example with sudo"));
    }
    // What is installed is for every account to read and run; the few private files are given their mode explicitly.
    // SAFETY: `umask` has no preconditions and cannot fail.
    unsafe { libc::umask(0o022) };
    let lock = if alone { lock(layout)? } else { None };
    let _ = ctrlc::set_handler(|| INTERRUPTED.store(true, Ordering::Release));
    Ok(lock)
}

/// Nobody else installs, upgrades or removes this product until the file is closed.
pub fn lock(layout: &Layout) -> Result<Option<fs::File>> {
    // The directory exists on every machine this can work on, so nothing is left behind.
    let lock = fs::File::open(&layout.units).ok();
    if let Some(Err(fs::TryLockError::WouldBlock)) = lock.as_ref().map(fs::File::try_lock) {
        return Err(Failure::refused(
            "another run of the installer is not finished",
        ));
    }
    Ok(lock)
}

pub fn go_on(host: &dyn Host) -> Result<()> {
    if host.interrupted() {
        return Err(Failure::failed("interrupted"));
    }
    Ok(())
}

/// One line of progress, in columns.
pub fn say(step: &str, what: impl std::fmt::Display) {
    sentinel::outln!("{step:<10}{what}");
}

/// Where an installed product lives. Tests put it under a directory of their own.
pub struct Layout {
    pub product: &'static Product,
    pub root: PathBuf,
    /// Releases, the `current` and `previous` links and the install record.
    pub prefix: PathBuf,
    pub conf: PathBuf,
    pub data: PathBuf,
    pub units: PathBuf,
    pub command: PathBuf,
}

impl Layout {
    pub fn under(root: &Path, product: &'static Product) -> Self {
        Self {
            product,
            root: root.to_owned(),
            prefix: root.join("opt").join(product.name),
            conf: root.join("etc").join(product.name),
            data: root.join("var/lib").join(product.name),
            units: root.join("etc/systemd/system"),
            command: root.join("usr/local/bin").join(product.name),
        }
    }

    pub fn unit(&self, service: &str) -> PathBuf {
        self.units.join(service)
    }

    /// Where root writes how updates went, for the service to read.
    pub fn updates(&self) -> PathBuf {
        self.data
            .with_file_name(format!("{}-update", self.product.name))
    }

    pub fn state(&self) -> PathBuf {
        self.prefix.join("install.state")
    }

    pub fn release(&self, name: &str) -> PathBuf {
        self.prefix.join("releases").join(name)
    }

    /// The release a link points at.
    pub fn linked(&self, link: &str) -> Option<String> {
        let target = fs::read_link(self.prefix.join(link)).ok()?;
        Some(target.file_name()?.to_string_lossy().into_owned())
    }

    /// A program that logs nobody in.
    fn nologin(&self) -> String {
        ["usr/sbin/nologin", "sbin/nologin", "usr/bin/nologin"]
            .into_iter()
            .find(|path| self.root.join(path).exists())
            .map_or_else(|| "/bin/false".to_owned(), |path| format!("/{path}"))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Account {
    pub uid: u32,
    pub gid: u32,
}

/// Makes a system account with a group of its own and no login.
pub fn account(layout: &Layout, host: &mut dyn Host, name: &str, home: &str) -> Result<Account> {
    must(
        host,
        &[
            "useradd",
            "--system",
            "--user-group",
            "--no-create-home",
            "--home-dir",
            home,
            "--shell",
            &layout.nologin(),
            name,
        ],
    )?;
    ids(host, name)
}

pub fn ids(host: &mut dyn Host, name: &str) -> Result<Account> {
    let mut id = |flag| -> Result<u32> {
        must(host, &["id", flag, name])?
            .trim()
            .parse()
            .map_err(|_| Failure::failed(format!("the {name} account has no id")))
    };
    Ok(Account {
        uid: id("-u")?,
        gid: id("-g")?,
    })
}

pub fn directory(path: &Path, mode: u32) -> Result<()> {
    fs::create_dir_all(path)
        .and_then(|()| {
            fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))
        })
        .map_err(at("create", path))
}

/// Gives a directory with everything in it to an account.
pub fn hand_over(path: &Path, to: Account) -> io::Result<()> {
    if fs::symlink_metadata(path)?.is_dir() {
        for entry in fs::read_dir(path)? {
            hand_over(&entry?.path(), to)?;
        }
    }
    std::os::unix::fs::lchown(path, Some(to.uid), Some(to.gid))
}

/// Refuses a machine that has the product, and clears what an unfinished run left. `adopts` says that data without an
/// installation is welcome. Returns what else is in the way, for a refusal that names everything at once.
pub fn leftovers(layout: &Layout, host: &mut dyn Host, adopts: bool) -> Result<Vec<String>> {
    let Product {
        what, installer, ..
    } = layout.product;
    if let Some(state) = State::load(layout)? {
        if state.get(State::COMPLETE).is_some() {
            return Err(Failure::refused(format!(
                "a {what} is installed here already. Upgrade it with `{installer} upgrade`, or remove it first with `{installer} uninstall`"
            )));
        }
        say("cleaning", "an unfinished installation of an earlier run");
        remove::everything(layout, host, &state, false)?;
    }
    let mut in_the_way = Vec::new();
    for account in layout.product.accounts {
        if host.run(&["getent", "passwd", account]).ok {
            in_the_way.push(format!(
                "an account named {account} exists that this installer did not create; remove it first with `userdel {account}` if nothing uses it"
            ));
        }
    }
    let mut paths = vec![
        layout.prefix.clone(),
        layout.conf.clone(),
        layout.command.clone(),
    ];
    let units = layout.product.services.iter().chain(layout.product.helpers);
    paths.extend(units.map(|unit| layout.unit(unit)));
    paths.push(layout.updates());
    if !adopts {
        paths.push(layout.data.clone());
        #[cfg(feature = "worker")]
        paths.push(disk::image(layout));
    }
    for path in paths {
        if path.symlink_metadata().is_ok() {
            in_the_way.push(format!(
                "{path} exists, but no installation record does. It may belong to a {what} that was removed; delete it first with `rm -r {path}`",
                path = path.display()
            ));
        }
    }
    Ok(in_the_way)
}

/// The install record. A key is written before the thing it names is created, so that a removal knows of everything
/// an interrupted run may have made. It goes last.
#[derive(Default)]
pub struct State(BTreeMap<String, String>);

impl State {
    /// The address this installation belongs to: of the controller a worker works for, or of the controller itself.
    pub const URL: &str = "url";
    /// The accounts this installation made, by name.
    pub const ACCOUNTS: &str = "accounts";
    pub const ENABLED_LINGER: &str = "enabled_linger";
    /// The data was there before, and is not the installer's to remove.
    pub const ADOPTED_DATA: &str = "adopted_data";
    /// The reverse proxy's configuration names ours.
    pub const PROXY: &str = "proxy";
    pub const PACKAGES: &str = "packages";
    /// The data directory is a file system in a file beside it.
    pub const DISK: &str = "disk";
    pub const COMPLETE: &str = "complete";

    pub fn load(layout: &Layout) -> Result<Option<State>> {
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

    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    pub fn forget(&mut self, key: &str) {
        self.0.remove(key);
    }

    pub fn set(&mut self, layout: &Layout, key: &str, value: &str) -> Result<()> {
        self.0.insert(key.to_owned(), value.to_owned());
        let text: String = self.0.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
        replace(&layout.state(), text.as_bytes(), 0o644)
    }
}

/// Replaces a file as a whole: readers see the old content or the new one.
pub fn replace(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let staged = staged(path);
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
        .and_then(|()| rename(&staged, path))
        .map_err(at("write", path))
}

/// Where a file is written before it takes its place. One that stayed there was cut off.
pub fn staged(path: &Path) -> PathBuf {
    let mut staged = path.as_os_str().to_owned();
    staged.push(".new");
    PathBuf::from(staged)
}

/// Renames within a directory, and returns once a power cut cannot undo it: what is done next may rely on it.
pub fn rename(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)?;
    fs::File::open(to.parent().unwrap_or(Path::new("/")))?.sync_all()
}

/// What a command did: whether it succeeded, and what it printed.
pub struct Ran {
    pub ok: bool,
    pub out: String,
}

/// The parts of the machine that only commands can change or tell.
pub trait Host {
    fn is_root(&self) -> bool;
    fn run(&mut self, command: &[&str]) -> Ran;
    fn pause(&mut self, wait: Duration);
    /// Whether a process of this program is at work, whoever started it.
    fn running(&mut self, program: &str) -> bool;
    /// Whether the operator wants the run to end.
    fn interrupted(&self) -> bool;
    /// Whether nobody listens at an address of this machine.
    fn free(&mut self, address: SocketAddr) -> bool;
    /// Whether a service on this machine answers an HTTP request with success.
    fn answers(&mut self, url: &str) -> bool;
}

pub struct System;

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

fn spoken(command: &[&str]) -> Command {
    let mut spoken = Command::new(command[0]);
    // The tools of systemd report their exit to the socket, and it complains about every message but the service's own.
    spoken
        .args(&command[1..])
        .env_remove("NOTIFY_SOCKET")
        .stdin(Stdio::null());
    spoken
}

impl Host for System {
    fn is_root(&self) -> bool {
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }

    fn run(&mut self, command: &[&str]) -> Ran {
        match spoken(command).output() {
            Ok(output) => Ran {
                ok: output.status.success(),
                out: String::from_utf8_lossy_owned(output.stdout)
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

    fn running(&mut self, program: &str) -> bool {
        // A process that has ended and that nobody has waited for is listed too, as a zombie.
        let works = |stat: &str| {
            stat.split_once('(')
                .and_then(|(_, rest)| rest.rsplit_once(") "))
                .is_some_and(|(name, state)| name == program && !state.starts_with(['Z', 'X']))
        };
        fs::read_dir("/proc").is_ok_and(|entries| {
            entries.flatten().any(|entry| {
                fs::read_to_string(entry.path().join("stat")).is_ok_and(|stat| works(&stat))
            })
        })
    }

    fn interrupted(&self) -> bool {
        INTERRUPTED.load(Ordering::Acquire)
    }

    fn free(&mut self, address: SocketAddr) -> bool {
        TcpListener::bind(address).is_ok()
    }

    fn answers(&mut self, url: &str) -> bool {
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(2)))
                .build(),
        );
        agent.get(url).call().is_ok()
    }
}

/// Runs a command that has to succeed; its output is the reason when it does not.
pub fn must(host: &mut dyn Host, command: &[&str]) -> Result<String> {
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

pub fn tail(text: &str, lines: usize) -> String {
    let all: Vec<&str> = text.trim().lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

#[cfg(test)]
pub mod testing {
    use super::*;

    /// Answers by the start of a command line; the first match wins, and a command nothing matches succeeds.
    #[derive(Default)]
    pub struct Fake {
        pub answers: Vec<(&'static str, bool, String)>,
        pub ran: Vec<String>,
        pub interrupt_after: Option<usize>,
        pub taken: Vec<u16>,
        /// The command with this number fails.
        pub fail_at: Option<usize>,
        /// At the command with this number the machine goes off: nothing of ours runs any more.
        pub dies_at: Option<usize>,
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
            if self.dies_at == Some(self.ran.len()) {
                std::panic::resume_unwind(Box::new("the machine went off"));
            }
            if self.fail_at == Some(self.ran.len()) {
                self.ran.push(line);
                return Ran {
                    ok: false,
                    out: "it failed\n".into(),
                };
            }
            let answer = self
                .answers
                .iter()
                .find(|(start, _, _)| line.starts_with(start));
            let (ok, out) = answer.map_or((true, String::new()), |(_, ok, out)| (*ok, out.clone()));
            self.ran.push(line);
            Ran { ok, out }
        }
        fn pause(&mut self, _: Duration) {}
        fn running(&mut self, _: &str) -> bool {
            false
        }
        fn interrupted(&self) -> bool {
            self.interrupt_after.is_some_and(|n| self.ran.len() >= n)
        }
        fn free(&mut self, address: SocketAddr) -> bool {
            !self.taken.contains(&address.port())
        }
        fn answers(&mut self, _: &str) -> bool {
            true
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_command_does_not_speak_for_the_service_that_runs_it() {
        let command = super::spoken(&["systemctl", "show"]);
        let removed = command
            .get_envs()
            .any(|(name, value)| name == "NOTIFY_SOCKET" && value.is_none());
        assert!(removed, "{command:?}");
    }
}
