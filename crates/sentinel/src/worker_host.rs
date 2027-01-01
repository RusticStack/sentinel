//! Installing, upgrading and removing the worker service of this machine.
//!
//! The controller's install script checks a downloaded release and hands over to `sentinel worker install`. The
//! installer refuses what cannot work before it changes anything ([`preflight`]), proves that this machine can reach
//! the controller's link, and only then creates the account and files, spends the enrollment secret ([`enroll`]) and
//! starts the service. "Done" means that the service says it can run jobs, not that a process exists.

mod enroll;
mod guard;
mod install;
mod preflight;

use std::{
    ffi::OsString,
    fs,
    os::unix::process::CommandExt,
    path::Path,
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
};

use crate::{
    cli::{WindowsImageArgs, WorkerHostCommand},
    host::{self, Failure, Layout, Product, Result, State, System, release, remove},
};

pub const ACCOUNT: &str = "sentinel-worker";
const SERVICE: &str = "sentinel-worker.service";
const UPDATE_SERVICE: &str = "sentinel-worker-update.service";
const UPDATE_PATH: &str = sentinel_protocol::update::WORKER_UNIT;
pub const PRODUCT: Product = Product {
    what: "worker",
    name: "sentinel-worker",
    accounts: &[ACCOUNT],
    services: &[SERVICE],
    helpers: &[UPDATE_SERVICE, UPDATE_PATH],
    installer: "sentinel-worker",
};

fn config(layout: &Layout) -> std::path::PathBuf {
    layout.conf.join("worker.toml")
}

pub fn run(command: WorkerHostCommand) -> Result<()> {
    if let WorkerHostCommand::Enroll(args) = &command {
        return enroll::run(args);
    }
    let layout = Layout::under(Path::new("/"), &PRODUCT);
    let mut host = System;
    if let WorkerHostCommand::Podman(args) = &command {
        let own = rustix::process::geteuid().as_raw().to_string();
        if account(&mut host).is_ok_and(|uid| uid == own) {
            // Podman ends at an interrupt by itself, and what it brought until then is still to be written.
            let _ = ctrlc::set_handler(|| ());
            let status = sentinel_worker::podman::run_by_hand(
                &sentinel_worker::podman::Store::Shared,
                &args.args,
            )
            .map_err(|error| Failure::failed(error.to_string()))?;
            std::process::exit(status.code().unwrap_or(1));
        }
        let error = podman(&layout, &mut host, &args.args)?.exec();
        return Err(Failure::failed(format!("cannot run setpriv: {error}")));
    }
    if let WorkerHostCommand::WindowsImage(args) = &command {
        let own = rustix::process::geteuid().as_raw().to_string();
        if account(&mut host).is_ok_and(|uid| uid == own) {
            // The build ends at an interrupt by itself, and what it made until then is still to be removed. A change is told.
            static INTERRUPTED: AtomicBool = AtomicBool::new(false);
            let _ = ctrlc::set_handler(|| INTERRUPTED.store(true, Ordering::Release));
            return crate::service::windows_image(args, &INTERRUPTED).map_err(|error| Failure {
                code: error.code,
                message: error.message,
            });
        }
        let error = windows_image(&layout, &mut host, args)?.exec();
        return Err(Failure::failed(format!("cannot run setpriv: {error}")));
    }
    // Without the lock: an upgrade holds it while the service starts, which runs this.
    match command {
        WorkerHostCommand::BoundWrites => return bound_writes(&layout, &mut host),
        WorkerHostCommand::GuardWrites => return guard::run(&layout, &mut host),
        _ => {}
    }
    // An upgrade that still has to fetch its release leaves the lock to the installer in that release.
    let fetches = matches!(&command, WorkerHostCommand::Upgrade(args) if args.source.is_none());
    let _lock = host::claim(&layout, &host, !fetches)?;
    match command {
        WorkerHostCommand::Enroll(_)
        | WorkerHostCommand::Podman(_)
        | WorkerHostCommand::WindowsImage(_)
        | WorkerHostCommand::BoundWrites
        | WorkerHostCommand::GuardWrites => {
            unreachable!("handled above")
        }
        WorkerHostCommand::Install(args) => install::install(&layout, &mut host, &args),
        WorkerHostCommand::JobNetwork(args) => {
            install::set_job_network(&layout, &mut host, args.network, args.with_packages)
        }
        WorkerHostCommand::Upgrade(args) => install::upgrade(&layout, &mut host, &args),
        WorkerHostCommand::Rollback => release::rollback(&layout, &mut host, &install::Worker),
        WorkerHostCommand::Uninstall(args) => {
            for line in uninstall(&layout, &mut host, args.keep_data)? {
                sentinel::outln!("{line}");
            }
            Ok(())
        }
    }
}

/// The user id of the worker's account.
fn account(host: &mut dyn host::Host) -> Result<String> {
    let uid = host.run(&["id", "-u", ACCOUNT]);
    if !uid.ok {
        return Err(Failure::refused("no worker is installed on this machine"));
    }
    Ok(uid.out.trim().to_owned())
}

fn bound_writes(layout: &Layout, host: &mut dyn host::Host) -> Result<()> {
    if !host.is_root() {
        return Err(Failure::refused("run it as root, for example with sudo"));
    }
    let uid = host::ids(host, ACCOUNT)?.uid;
    let Some(waiting) = host::disk::Waiting::at(&layout.data, uid) else {
        host::say(
            "writes",
            "not bounded: the worker has no file system of its own",
        );
        return Ok(());
    };
    let bound = waiting.bound(host);
    // It is needed all the more where the bound cannot be set.
    guard::start(layout, host, &waiting)?;
    match bound? {
        Some(bytes) => host::say(
            "writes",
            format_args!("at most {} MB wait for the limited disk", bytes / 1_000_000),
        ),
        None => host::say("writes", "the kernel alone bounds what waits for the disk"),
    }
    Ok(())
}

/// What can bring an image. This program then runs once more as the account, to see it onto the disk.
const BRING: &[&str] = &[
    "build", "commit", "create", "import", "load", "play", "pull", "run",
];

/// The start of a command that root runs as the worker's account.
fn as_account(layout: &Layout, host: &mut dyn host::Host) -> Result<Command> {
    if !host.is_root() {
        return Err(Failure::refused("run it as root, for example with sudo"));
    }
    let uid = account(host)?;
    let mut command = Command::new("setpriv");
    command
        .arg(format!("--reuid={ACCOUNT}"))
        .arg(format!("--regid={ACCOUNT}"))
        .args(["--init-groups", "--"])
        // The operator's directory may be closed to the account.
        .current_dir("/")
        .env("HOME", &layout.data)
        // In Podman's namespace runc takes itself for the machine's root while the name is still root's.
        .env("USER", ACCOUNT)
        .env("LOGNAME", ACCOUNT)
        .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
        .env_remove("DBUS_SESSION_BUS_ADDRESS");
    Ok(command)
}

fn this_program() -> Result<std::path::PathBuf> {
    std::env::current_exe()
        .map_err(|error| Failure::failed(format!("cannot find this program: {error}")))
}

fn windows_image(
    layout: &Layout,
    host: &mut dyn host::Host,
    args: &WindowsImageArgs,
) -> Result<Command> {
    let mut command = as_account(layout, host)?;
    command
        .arg(this_program()?)
        .args(["worker", "windows-image"]);
    // The account starts in another directory.
    let whole = |path: &Path| {
        std::path::absolute(path)
            .map_err(|error| Failure::refused(format!("{}: {error}", path.display())))
    };
    command.arg("--config").arg(whole(&args.config)?);
    for (option, path) in [("--medium", &args.medium), ("--script", &args.script)] {
        if let Some(path) = path {
            command.arg(option).arg(whole(path)?);
        }
    }
    for (option, value) in [("--name", &args.name), ("--rust", &args.rust)] {
        if let Some(value) = value {
            command.arg(format!("{option}={value}"));
        }
    }
    for (option, set) in [
        ("--change", args.change),
        ("--windows-updates", args.windows_updates),
        ("--build-tools", args.build_tools),
        ("--discard-activation", args.discard_activation),
        ("--accept-microsoft-terms", args.accept_microsoft_terms),
    ] {
        if set {
            command.arg(option);
        }
    }
    Ok(command)
}

/// Without the option, any command of Podman takes the image from under jobs that are just starting.
fn podman(layout: &Layout, host: &mut dyn host::Host, args: &[OsString]) -> Result<Command> {
    let mut command = as_account(layout, host)?;
    // An option may come before the word, and one word too many costs a moment.
    if args.iter().any(|arg| BRING.iter().any(|word| arg == word)) {
        command.arg(this_program()?).args(["worker", "podman"]);
    } else {
        command.args(["podman", "--transient-store"]);
    }
    command.args(args);
    Ok(command)
}

fn uninstall(layout: &Layout, host: &mut dyn host::Host, keep_data: bool) -> Result<Vec<String>> {
    let Some(state) = State::load(layout)? else {
        return Err(Failure::refused("no worker is installed on this machine"));
    };
    // Read before the data directory goes: the controller knows this machine by it.
    let worker = fs::read_to_string(layout.data.join("worker.id"))
        .ok()
        .and_then(|text| text.trim().parse::<sentinel_core::WorkerId>().ok());
    remove::everything(layout, host, &state, keep_data)?;
    let mut said = vec!["removed   the worker, its service, its account and its files".to_owned()];
    if keep_data {
        let image = host::disk::image(layout);
        let kept = if image.exists() { &image } else { &layout.data };
        said.push(format!("kept      {}", kept.display()));
    }
    if let Some(packages) = state.get(State::PACKAGES) {
        said.push(format!(
            "kept      packages the installer added: {packages}"
        ));
    }
    if let Some(worker) = worker {
        said.push(format!(
            "The controller still lists worker {worker}. Remove it there on the Workers page."
        ));
    }
    Ok(said)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::testing::Fake;

    fn installed() -> (tempfile::TempDir, Layout) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path(), &PRODUCT);
        for path in [&layout.prefix, &layout.conf, &layout.data, &layout.units] {
            fs::create_dir_all(path).unwrap();
        }
        fs::create_dir_all(layout.command.parent().unwrap()).unwrap();
        let mut state = State::default();
        for (key, value) in [
            (State::ACCOUNTS, ACCOUNT),
            (State::ENABLED_LINGER, "1"),
            (State::COMPLETE, "1"),
        ] {
            state
                .set(&layout, key, value)
                .map_err(|f| f.message)
                .unwrap();
        }
        fs::write(config(&layout), "").unwrap();
        fs::write(layout.unit(SERVICE), "").unwrap();
        fs::write(&layout.command, "").unwrap();
        fs::write(layout.data.join("worker.key"), "KEY").unwrap();
        (dir, layout)
    }

    #[test]
    fn an_operator_looks_at_the_jobs_with_the_worker_s_account_and_option() {
        let (_dir, layout) = installed();
        let mut host = Fake::default().answer("id -u", true, "998\n");
        let command = podman(&layout, &mut host, &["ps".into(), "-a".into()]).unwrap();
        let args: Vec<_> = command.get_args().filter_map(|arg| arg.to_str()).collect();
        assert_eq!(
            args.join(" "),
            "--reuid=sentinel-worker --regid=sentinel-worker --init-groups -- podman --transient-store ps -a"
        );
        let given = |wanted: &str| {
            let mut all = command.get_envs();
            all.find(|(name, _)| *name == wanted)
                .and_then(|(_, value)| value?.to_str())
        };
        assert_eq!(given("XDG_RUNTIME_DIR"), Some("/run/user/998"));
        // Whoever runs it, root's own name does not stay.
        assert_eq!(given("USER"), Some("sentinel-worker"));
        assert_eq!(given("LOGNAME"), Some("sentinel-worker"));

        let brings = ["--log-level".into(), "debug".into(), "load".into()];
        let command = podman(&layout, &mut host, &brings).unwrap();
        let args: Vec<_> = command.get_args().filter_map(|arg| arg.to_str()).collect();
        let this = std::env::current_exe().unwrap();
        assert_eq!(args[3..5], ["--", this.to_str().unwrap()]);
        // The path is that of `sentinel`, which takes a worker's commands after a word of their own.
        let again = <crate::cli::Cli as clap::Parser>::try_parse_from(&args[4..]).unwrap();
        let crate::cli::Command::Worker(crate::cli::WorkerRoleArgs {
            command: Some(WorkerHostCommand::Podman(again)),
            ..
        }) = again.command
        else {
            panic!("another command: {args:?}");
        };
        assert_eq!(again.args, brings);

        let mut host = Fake::default().answer("id -u", false, "no such user");
        assert_eq!(podman(&layout, &mut host, &[]).unwrap_err().code, 2);
    }

    #[test]
    fn the_account_builds_the_image_that_root_asked_for() {
        let (_dir, layout) = installed();
        let words = |args: &[&str]| {
            let line = ["sentinel", "worker", "windows-image"].iter().chain(args);
            let cli = <crate::cli::Cli as clap::Parser>::try_parse_from(line).unwrap();
            let crate::cli::Command::Worker(crate::cli::WorkerRoleArgs {
                command: Some(WorkerHostCommand::WindowsImage(args)),
                ..
            }) = cli.command
            else {
                panic!("another command");
            };
            args
        };
        let asked = words(&[
            "--name=server",
            "--medium=here.iso",
            "--script=/root/more.ps1",
            "--rust=1.101.0",
            "--build-tools",
            "--accept-microsoft-terms",
        ]);
        let mut host = Fake::default().answer("id -u", true, "998\n");
        let command = windows_image(&layout, &mut host, &asked).unwrap();
        let args: Vec<_> = command.get_args().filter_map(|arg| arg.to_str()).collect();
        assert_eq!(args[5..7], ["worker", "windows-image"]);
        let again = words(&args[7..]);
        assert_eq!(
            again.medium.unwrap(),
            std::env::current_dir().unwrap().join("here.iso")
        );
        assert_eq!(again.script, asked.script);
        assert_eq!(again.name, asked.name);
        assert_eq!(again.rust, asked.rust);
        assert_eq!(again.config, asked.config);
        assert!(again.build_tools && again.accept_microsoft_terms);
        assert!(!again.change && !again.windows_updates);
        let asked = words(&["--change", "--windows-updates"]);
        let command = windows_image(&layout, &mut host, &asked).unwrap();
        let args: Vec<_> = command.get_args().filter_map(|arg| arg.to_str()).collect();
        let again = words(&args[7..]);
        assert!(again.change && again.windows_updates);
        let command = windows_image(&layout, &mut host, &words(&["--discard-activation"])).unwrap();
        assert!(command.get_args().any(|arg| arg == "--discard-activation"));
    }

    #[test]
    fn an_uninstall_leaves_nothing_and_keep_data_leaves_the_data() {
        for keep in [false, true] {
            let (dir, layout) = installed();
            let mut host = Fake::default().answer("id -u", true, "998\n");
            uninstall(&layout, &mut host, keep)
                .map_err(|f| f.message)
                .unwrap();
            for command in [
                "systemctl disable --now sentinel-worker.service",
                "loginctl disable-linger sentinel-worker",
                "systemctl stop user@998.service",
                "userdel sentinel-worker",
            ] {
                assert!(host.did(command), "{command}: {:?}", host.ran);
            }
            assert_eq!(layout.data.exists(), keep);
            for path in [
                &layout.prefix,
                &layout.conf,
                &layout.command,
                &layout.unit(SERVICE),
            ] {
                assert!(!path.exists(), "{}", path.display());
            }
            drop(dir);
        }
    }

    #[test]
    fn an_uninstall_takes_the_disk_away_after_the_account_and_keeps_it_when_told() {
        for keep in [false, true] {
            let (_dir, layout) = installed();
            State::load(&layout)
                .map_err(|f| f.message)
                .unwrap()
                .unwrap()
                .set(&layout, State::DISK, "1")
                .map_err(|f| f.message)
                .unwrap();
            let image = host::disk::image(&layout);
            fs::write(&image, "").unwrap();
            let unit = layout.unit("sentinel-worker-disk.service");
            fs::write(&unit, "").unwrap();
            let mut host = Fake::default().answer("id -u", true, "998\n");
            let said = uninstall(&layout, &mut host, keep)
                .map_err(|f| f.message)
                .unwrap();
            let at = |command: &str| host.ran.iter().position(|ran| ran.starts_with(command));
            let unmounted = at("systemctl disable --now sentinel-worker-disk.service");
            assert!(unmounted.is_some() && unmounted > at("userdel"));
            assert!(!unit.exists());
            assert_eq!(image.exists(), keep);
            assert_eq!(said.concat().contains(&*image.to_string_lossy()), keep);
            // The stand-in unmounts nothing, so what is to be kept is still in the directory.
            assert_eq!(layout.data.join("worker.key").exists(), keep);
        }
    }

    #[test]
    fn a_removal_that_fails_says_what_is_left_and_can_be_repeated() {
        let (_dir, layout) = installed();
        let mut host = Fake::default().answer("id -u", true, "998\n").answer(
            "userdel",
            false,
            "user is currently used by process 42",
        );
        let failure = uninstall(&layout, &mut host, false).unwrap_err();
        assert_eq!(failure.code, 1);
        assert!(
            failure.message.contains("process 42"),
            "{}",
            failure.message
        );
        assert!(layout.state().exists(), "the record outlives the failure");

        let mut host = Fake::default().answer("id -u", true, "998\n");
        uninstall(&layout, &mut host, false)
            .map_err(|f| f.message)
            .unwrap();
        assert!(!layout.prefix.exists());
        assert_eq!(uninstall(&layout, &mut host, false).unwrap_err().code, 2);
    }
}
