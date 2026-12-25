//! Putting a worker release in place and starting it: a first installation, an upgrade, and the way back.

use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::{PermissionsExt, chown, symlink},
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;

use super::{
    ACCOUNT, Failure, Host, Layout, Result, SERVICE, State, at,
    enroll::{Controller, Enrolled, read_secret, worker_name},
    must, preflight, remove, replace, say, tail,
};
use crate::cli::{InstallArgs, UpgradeArgs};

/// The unit, with the account's numeric id left open: systemd has no specifier for the id of `User=`.
const UNIT: &str = include_str!("../../../../examples/sentinel-worker.service");
const UID: &str = "@UID@";
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Subordinate ids one worker gets, above every range the machine already uses.
const SUBIDS: u64 = 65_536;
const SUBID_FLOOR: u64 = 100_000;
/// Seconds the account's user manager has to come up.
const BUS_WAIT: u32 = 20;
/// Seconds the service has to say it can run jobs and is connected.
const READY_WAIT: u32 = 90;
const MAX_ARCHIVE_BYTES: u64 = 512 << 20;

pub fn install(layout: &Layout, host: &mut dyn Host, args: &InstallArgs) -> Result<()> {
    let secret = read_secret()?;
    let controller = Controller::new(&args.controller_url)?;
    let name = worker_name(args.name.as_deref())?;
    let machine = preflight::check(layout, host, args.with_packages)?;
    controller.inspect(&secret)?.reach()?;
    go_on(host)?;

    // Everything below changes the machine. The record comes first.
    let mut state = State::default();
    let releases = layout.prefix.join("releases");
    fs::create_dir_all(&releases).map_err(at("create", &releases))?;
    let mut enrolled = None;
    let started = (|| {
        state.set(layout, State::CONTROLLER_URL, &controller.url)?;
        if !machine.installed.is_empty() {
            state.set(layout, State::PACKAGES, &machine.installed.join(" "))?;
        }
        let account = account(layout, host, &mut state)?;
        let release = place(layout, &args.source)?;
        let microvm = layout.release(&release).join("microvm");
        let microvm = (machine.kvm && microvm.is_dir()).then_some(microvm);
        if microvm.is_some()
            && let Some(group) = preflight::kvm_group(&layout.root.join("dev/kvm"), host)
        {
            must(host, &["usermod", "--append", "--groups", &group, ACCOUNT])?;
        }
        go_on(host)?;
        directory(&layout.data, 0o700)?;
        directory(&layout.data.join("tmp"), 0o700)?;
        let worker = enrolled.insert(controller.redeem(&secret, &layout.data, &name)?);
        say("enrolled", worker.summary());
        configure(layout, account, worker, microvm.is_some())?;
        write_unit(layout, account.uid)?;
        point(layout, "current", &release)?;
        command(layout)?;
        let runtime = accepts(layout, host, &release)?;
        go_on(host)?;
        must(host, &["systemctl", "daemon-reload"])?;
        must(host, &["systemctl", "enable", "--quiet", SERVICE])?;
        must(host, &["systemctl", "start", "--no-block", SERVICE])?;
        say("started", SERVICE);
        state.set(layout, State::COMPLETE, "1")?;
        Ok(runtime)
    })();
    let runtime = match started {
        Ok(runtime) => runtime,
        Err(failure) => return Err(undo(layout, host, &state, enrolled.as_ref(), failure)),
    };
    let name = enrolled.as_ref().map_or("", |worker| &worker.name);
    match wait(host, READY_WAIT) {
        Readiness::Ready => {
            say(
                "connected",
                format_args!("{name} is ready for jobs ({runtime})"),
            );
            say("remove", "sudo sentinel-worker uninstall");
            Ok(())
        }
        Readiness::Dead(why) => Err(undo(
            layout,
            host,
            &state,
            enrolled.as_ref(),
            Failure::failed(format!("the worker does not start:\n{why}")),
        )),
        Readiness::Broken(why) => Err(Failure::not_ready(format!(
            "{name} is installed but cannot run jobs: {why}. It tries again on its own; see `systemctl status {SERVICE}`"
        ))),
        Readiness::Disconnected(why) => Err(Failure::not_ready(format!(
            "{name} is installed but not connected: {why}. It tries again on its own; see `systemctl status {SERVICE}`"
        ))),
    }
}

/// Takes a failed installation off the machine and says what is left elsewhere.
fn undo(
    layout: &Layout,
    host: &mut dyn Host,
    state: &State,
    enrolled: Option<&Enrolled>,
    failure: Failure,
) -> Failure {
    let mut message = failure.message;
    match remove::everything(layout, host, state, false) {
        Ok(()) => message.push_str("\nWhat this run created was removed."),
        Err(left) => {
            message.push('\n');
            message.push_str(&left.message);
        }
    }
    if let Some(worker) = enrolled {
        message.push('\n');
        message.push_str(&worker.remains());
        message.push('.');
    }
    Failure::failed(message)
}

fn go_on(host: &dyn Host) -> Result<()> {
    if host.interrupted() {
        return Err(Failure::failed("interrupted"));
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Account {
    uid: u32,
    gid: u32,
}

/// The worker's own account: no login, a range of subordinate ids for rootless Podman, and a user manager that is
/// up without a session, because the limits of a job are scopes in it.
fn account(layout: &Layout, host: &mut dyn Host, state: &mut State) -> Result<Account> {
    let nologin = ["usr/sbin/nologin", "sbin/nologin", "usr/bin/nologin"]
        .into_iter()
        .find(|path| layout.root.join(path).exists())
        .map_or_else(|| "/bin/false".to_owned(), |path| format!("/{path}"));
    state.set(layout, State::CREATED_ACCOUNT, "1")?;
    must(
        host,
        &[
            "useradd",
            "--system",
            "--user-group",
            "--no-create-home",
            "--home-dir",
            "/var/lib/sentinel-worker",
            "--shell",
            &nologin,
            ACCOUNT,
        ],
    )?;
    let first = ["etc/subuid", "etc/subgid"]
        .iter()
        .map(|file| fs::read_to_string(layout.root.join(file)).unwrap_or_default())
        .map(|text| first_free(&text))
        .max()
        .unwrap_or(SUBID_FLOOR);
    let range = format!("{first}-{}", first + SUBIDS - 1);
    must(
        host,
        &[
            "usermod",
            "--add-subuids",
            &range,
            "--add-subgids",
            &range,
            ACCOUNT,
        ],
    )?;
    let id = |host: &mut dyn Host, flag| -> Result<u32> {
        must(host, &["id", flag, ACCOUNT])?
            .trim()
            .parse()
            .map_err(|_| Failure::failed(format!("the new {ACCOUNT} account has no id")))
    };
    let account = Account {
        uid: id(host, "-u")?,
        gid: id(host, "-g")?,
    };
    state.set(layout, State::ENABLED_LINGER, "1")?;
    must(host, &["loginctl", "enable-linger", ACCOUNT])?;
    let bus = layout.root.join(format!("run/user/{}/bus", account.uid));
    for _ in 0..BUS_WAIT {
        if bus.exists() {
            return Ok(account);
        }
        go_on(host)?;
        host.pause(Duration::from_secs(1));
    }
    Err(Failure::failed(format!(
        "the user manager of {ACCOUNT} did not start: {} did not appear",
        bus.display()
    )))
}

/// The first id above every range in an `/etc/subuid` file.
fn first_free(text: &str) -> u64 {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split(':').skip(1);
            let start: u64 = fields.next()?.trim().parse().ok()?;
            let count: u64 = fields.next()?.trim().parse().ok()?;
            Some(start + count)
        })
        .fold(SUBID_FLOOR, u64::max)
}

fn directory(path: &Path, mode: u32) -> Result<()> {
    fs::create_dir_all(path)
        .and_then(|()| fs::set_permissions(path, fs::Permissions::from_mode(mode)))
        .map_err(at("create", path))
}

/// Copies an unpacked release to its place, named by version and content, and returns that name.
fn place(layout: &Layout, source: &Path) -> Result<String> {
    let binary = source.join("bin/sentinel");
    let mut hasher = blake3::Hasher::new();
    fs::File::open(&binary)
        .and_then(|file| hasher.update_reader(file).map(drop))
        .map_err(at("read", &binary))?;
    let name = format!("{VERSION}-{}", &hasher.finalize().to_hex()[..12]);
    let release = layout.release(&name);
    if release.is_dir() {
        return Ok(name);
    }
    let staged = layout.release(&format!("{name}.new"));
    let copied = (|| {
        if staged.exists() {
            fs::remove_dir_all(&staged)?;
        }
        fs::create_dir_all(&staged)?;
        fs::copy(&binary, staged.join("sentinel"))?;
        for file in ["LICENSE", "THIRD-PARTY-LICENSES.md"] {
            if source.join(file).is_file() {
                fs::copy(source.join(file), staged.join(file))?;
            }
        }
        if source.join("microvm").is_dir() {
            copy_tree(&source.join("microvm"), &staged.join("microvm"))?;
        }
        fs::rename(&staged, &release)
    })();
    copied.map_err(at("write", &release))?;
    Ok(name)
}

/// Regular files and directories only: a release has nothing else.
fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else if kind.is_file() {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// Writes the configuration, readable to the account and writable to root alone, and gives the account its data. The
/// directory goes last: until then only root can put anything in it.
fn configure(layout: &Layout, account: Account, worker: &Enrolled, microvm: bool) -> Result<()> {
    let microvm = microvm.then(|| layout.prefix.join("current/microvm"));
    let text = worker.config(&layout.data, microvm.as_ref())?;
    directory(&layout.conf, 0o750)?;
    let config = layout.config();
    replace(&config, text.as_bytes(), 0o640)?;
    for path in [&layout.conf, &config] {
        chown(path, None, Some(account.gid)).map_err(at("hand over", path))?;
    }
    let mut owned: Vec<PathBuf> = fs::read_dir(&layout.data)
        .map_err(at("read", &layout.data))?
        .flatten()
        .map(|entry| entry.path())
        .collect();
    owned.push(layout.data.clone());
    for path in &owned {
        chown(path, Some(account.uid), Some(account.gid)).map_err(at("hand over", path))?;
    }
    Ok(())
}

fn write_unit(layout: &Layout, uid: u32) -> Result<()> {
    let unit = UNIT.find("[Unit]").map_or(UNIT, |at| &UNIT[at..]);
    let text = format!(
        "# Written by the worker's installer; change it with `systemctl edit {SERVICE}`.\n{}",
        unit.replace(UID, &uid.to_string())
    );
    replace(&layout.unit(), text.as_bytes(), 0o644)
}

/// Replaces a symbolic link as a whole.
fn point(layout: &Layout, link: &str, release: &str) -> Result<()> {
    let path = layout.prefix.join(link);
    let staged = layout.prefix.join(format!("{link}.new"));
    let _ = fs::remove_file(&staged);
    symlink(format!("releases/{release}"), &staged)
        .and_then(|()| fs::rename(&staged, &path))
        .map_err(at("write", &path))
}

/// The `sentinel-worker` command: the installed binary, which goes by the name it is called with.
fn command(layout: &Layout) -> Result<()> {
    if let Some(dir) = layout.command.parent() {
        fs::create_dir_all(dir).map_err(at("create", dir))?;
    }
    symlink(layout.prefix.join("current/sentinel"), &layout.command)
        .map_err(at("write", &layout.command))
}

/// Lets a release judge the configuration as the account it will run under, and says how it would isolate jobs.
fn accepts(layout: &Layout, host: &mut dyn Host, release: &str) -> Result<&'static str> {
    let binary = layout.release(release).join("sentinel");
    let said = must(
        host,
        &[
            "runuser",
            "-u",
            ACCOUNT,
            "--",
            &binary.display().to_string(),
            "worker",
            "--check",
            "--config",
            &layout.config().display().to_string(),
        ],
    )?;
    if said.contains("isolation.microvm") {
        return Ok("microVM and container isolation");
    }
    if let Some((_, why)) = said.split_once("microvm=unavailable: ") {
        let why = why.split(';').next().unwrap_or(why).trim();
        say("microvm", format_args!("not available here: {why}"));
    }
    Ok("container isolation")
}

/// What the started service says about itself.
enum Readiness {
    Ready,
    /// It can run jobs and has no controller.
    Disconnected(String),
    /// It runs, but no job could.
    Broken(String),
    Dead(String),
}

/// Follows the service until it reports the outcome the operator waits for, for at most `seconds`.
fn wait(host: &mut dyn Host, seconds: u32) -> Readiness {
    let mut last = Readiness::Broken("it has not said anything yet".into());
    for _ in 0..seconds {
        let shown = host
            .run(&[
                "systemctl",
                "show",
                SERVICE,
                "--property=ActiveState,StatusText,NRestarts",
            ])
            .out;
        let value = |key: &str| {
            shown
                .lines()
                .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
                .unwrap_or("")
        };
        let status = value("StatusText");
        // systemd starts a worker that ended again; one that ended this early will end again.
        if value("ActiveState") == "failed" || !matches!(value("NRestarts"), "" | "0") {
            let log = host
                .run(&[
                    "journalctl",
                    "--unit",
                    SERVICE,
                    "--lines=12",
                    "--no-pager",
                    "--output=cat",
                ])
                .out;
            return Readiness::Dead(tail(&log, 12));
        }
        if value("ActiveState") == "active" {
            if status.starts_with(crate::service::CONNECTED) {
                return Readiness::Ready;
            }
            last = Readiness::Disconnected(status.to_owned());
        } else if !status.is_empty() {
            last = Readiness::Broken(status.to_owned());
        }
        if host.interrupted() {
            break;
        }
        host.pause(Duration::from_secs(1));
    }
    last
}

/// Restarts the service on what `current` points at. An error means it cannot run jobs.
fn restart(host: &mut dyn Host) -> Result<()> {
    // Stopped first, and not restarted: the old process's status must not pass for the new one's.
    must(host, &["systemctl", "daemon-reload"])?;
    must(host, &["systemctl", "stop", SERVICE])?;
    host.run(&["systemctl", "reset-failed", SERVICE]);
    must(host, &["systemctl", "start", "--no-block", SERVICE])?;
    match wait(host, READY_WAIT) {
        Readiness::Ready => Ok(()),
        Readiness::Disconnected(why) => {
            say("waiting", format_args!("not connected yet: {why}"));
            Ok(())
        }
        Readiness::Broken(why) | Readiness::Dead(why) => Err(Failure::failed(why)),
    }
}

fn installed(layout: &Layout) -> Result<State> {
    State::load(layout)?
        .filter(|state| state.get(State::COMPLETE).is_some())
        .ok_or_else(|| Failure::refused("no worker is installed on this machine"))
}

pub fn upgrade(layout: &Layout, host: &mut dyn Host, args: &UpgradeArgs) -> Result<()> {
    let state = installed(layout)?;
    let Some(source) = &args.source else {
        return fetch(&state);
    };
    let old = layout.linked("current").ok_or_else(|| {
        Failure::failed("the installed release is missing; uninstall and enroll again")
    })?;
    let before = layout.linked("previous");
    let new = place(layout, source)?;
    if new == old {
        say("upgrade", format_args!("{VERSION} runs here already"));
        return Ok(());
    }
    let unit = fs::read(layout.unit()).map_err(at("read", &layout.unit()))?;
    let uid = must(host, &["id", "-u", ACCOUNT])?;
    let uid = uid
        .trim()
        .parse()
        .map_err(|_| Failure::failed(format!("the {ACCOUNT} account has no id")))?;
    let upgraded = (|| {
        accepts(layout, host, &new)?;
        write_unit(layout, uid)?;
        point(layout, "previous", &old)?;
        point(layout, "current", &new)?;
        restart(host)
    })();
    if let Err(failure) = upgraded {
        // Best effort in this order: whatever fails here is worse than the failure being reported.
        let _ = replace(&layout.unit(), &unit, 0o644);
        let _ = point(layout, "current", &old);
        match &before {
            Some(before) => drop(point(layout, "previous", before)),
            None => drop(fs::remove_file(layout.prefix.join("previous"))),
        }
        let back = restart(host);
        if before.as_ref() != Some(&new) {
            let _ = fs::remove_dir_all(layout.release(&new));
        }
        return Err(Failure::failed(match back {
            _ if host.interrupted() => format!("interrupted; {old} was started again"),
            Ok(()) => format!(
                "{new} does not work here, so {old} runs again: {}",
                failure.message
            ),
            Err(also) => format!(
                "{new} does not work here: {}\n{old} was put back and does not come up either: {}",
                failure.message, also.message
            ),
        }));
    }
    prune(layout, [&new, &old]);
    say(
        "upgraded",
        format_args!("{new}; `sentinel-worker rollback` returns to {old}"),
    );
    Ok(())
}

/// Removes releases that neither link names.
fn prune(layout: &Layout, keep: [&String; 2]) {
    let releases = layout.prefix.join("releases");
    for entry in fs::read_dir(releases).into_iter().flatten().flatten() {
        if !keep.iter().any(|name| entry.file_name() == name.as_str()) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// Goes back to the release before the last upgrade; again, and it goes forward.
pub fn rollback(layout: &Layout, host: &mut dyn Host) -> Result<()> {
    installed(layout)?;
    let (Some(current), Some(previous)) = (layout.linked("current"), layout.linked("previous"))
    else {
        return Err(Failure::refused(
            "there is no previous release to go back to",
        ));
    };
    let switch = |to: &str, from: &str| {
        point(layout, "current", to)?;
        point(layout, "previous", from)
    };
    switch(&previous, &current)?;
    if let Err(failure) = restart(host) {
        switch(&current, &previous)?;
        let back = restart(host).err().map(|f| format!(" ({})", f.message));
        return Err(Failure::failed(format!(
            "{previous} does not work here, so {current} runs again{}: {}",
            back.unwrap_or_default(),
            failure.message
        )));
    }
    say(
        "rolled",
        format_args!("back to {previous}; {current} is kept"),
    );
    Ok(())
}

#[derive(Deserialize)]
struct Release {
    version: String,
    archives: Vec<Archive>,
}

#[derive(Deserialize)]
struct Archive {
    arch: String,
    sha256: String,
    url: String,
}

/// Downloads the controller's release and lets it upgrade this machine itself: the new release knows its own unit.
fn fetch(state: &State) -> Result<()> {
    let controller = Controller::new(state.get(State::CONTROLLER_URL).unwrap_or(""))?;
    let answer = controller.call(|agent| {
        agent
            .get(format!("{}/api/v1/worker/release", controller.url))
            .call()
    })?;
    let release: Release = serde_json::from_slice(&answer).map_err(|_| {
        Failure::failed(format!("{} did not answer with a release", controller.url))
    })?;
    if release.version == VERSION {
        say(
            "upgrade",
            format_args!("{VERSION} is the controller's release too"),
        );
        return Ok(());
    }
    let archive = release
        .archives
        .iter()
        .find(|a| a.arch == std::env::consts::ARCH)
        .ok_or_else(|| {
            Failure::refused(format!(
                "the controller has no worker for {}",
                std::env::consts::ARCH
            ))
        })?;
    let stage = Stage::new()?;
    let file = stage.0.join("worker.tar.gz");
    download(archive, &file)?;
    say(
        "download",
        format_args!("sentinel worker {}, digest verified", release.version),
    );
    let unpacked = std::process::Command::new("tar")
        .args(["--strip-components=1", "--no-same-owner", "-xzf"])
        .arg(&file)
        .arg("-C")
        .arg(&stage.0)
        .status();
    if !unpacked.is_ok_and(|status| status.success()) {
        return Err(Failure::failed("the downloaded worker cannot be unpacked"));
    }
    let status = std::process::Command::new(stage.0.join("bin/sentinel"))
        .args(["worker", "upgrade", "--source"])
        .arg(&stage.0)
        .status()
        .map_err(|error| Failure::failed(format!("the downloaded worker does not run: {error}")))?;
    match status.code() {
        Some(0) => Ok(()),
        // It has said why.
        code => Err(Failure {
            code: code.and_then(|c| u8::try_from(c).ok()).unwrap_or(1),
            message: String::new(),
        }),
    }
}

/// A directory of its own under `/var/tmp`, which unlike `/tmp` is seldom mounted `noexec`.
struct Stage(PathBuf);

impl Stage {
    fn new() -> Result<Stage> {
        use std::os::unix::fs::DirBuilderExt;
        let path = PathBuf::from(format!("/var/tmp/sentinel-worker.{}", uuid::Uuid::new_v4()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(at("create", &path))?;
        Ok(Stage(path))
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn download(archive: &Archive, to: &Path) -> Result<()> {
    let failed = |why: String| Failure::failed(format!("cannot download {}: {why}", archive.url));
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .max_redirects(3)
            .timeout_connect(Some(Duration::from_secs(20)))
            .timeout_global(Some(Duration::from_secs(1800)))
            .build(),
    );
    let mut response = agent
        .get(&archive.url)
        .call()
        .map_err(|error| failed(error.to_string()))?;
    let mut body = response.body_mut().as_reader().take(MAX_ARCHIVE_BYTES);
    let mut file = fs::File::create(to).map_err(at("create", to))?;
    let mut digest = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut buf = vec![0u8; 256 << 10];
    loop {
        let n = body
            .read(&mut buf)
            .map_err(|error| failed(error.to_string()))?;
        if n == 0 {
            break;
        }
        digest.update(&buf[..n]);
        file.write_all(&buf[..n]).map_err(at("write", to))?;
    }
    let found: String = digest
        .finish()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if found != archive.sha256 {
        return Err(failed(format!(
            "it does not match the published digest (expected {}, got {found})",
            archive.sha256
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{super::testing::Fake, *};

    /// A machine with one release installed, and the unpacked archive of another.
    fn machine() -> (tempfile::TempDir, Layout, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        for path in [&layout.units, &layout.conf, &layout.release("0.0.1-old")] {
            fs::create_dir_all(path).unwrap();
        }
        fs::write(layout.release("0.0.1-old").join("sentinel"), "old").unwrap();
        point(&layout, "current", "0.0.1-old")
            .map_err(|f| f.message)
            .unwrap();
        fs::write(layout.unit(), "[Unit]\n# old\n").unwrap();
        let mut state = State::default();
        state
            .set(&layout, State::COMPLETE, "1")
            .map_err(|f| f.message)
            .unwrap();
        let source = dir.path().join("source");
        fs::create_dir_all(source.join("bin")).unwrap();
        fs::write(source.join("bin/sentinel"), "new").unwrap();
        (dir, layout, source)
    }

    const SHOW: &str = "systemctl show";

    fn up() -> Fake {
        Fake::default().answer("id -u", true, "998\n").answer(
            SHOW,
            true,
            "ActiveState=active\nStatusText=connected to ci:7443\nNRestarts=0\n",
        )
    }

    fn upgrade_to(layout: &Layout, host: &mut Fake, source: &Path) -> Result<()> {
        upgrade(
            layout,
            host,
            &UpgradeArgs {
                source: Some(source.to_owned()),
            },
        )
    }

    #[test]
    fn an_upgrade_switches_the_release_and_the_unit_and_rollback_switches_back() {
        let (_dir, layout, source) = machine();
        upgrade_to(&layout, &mut up(), &source)
            .map_err(|f| f.message)
            .unwrap();
        let new = layout.linked("current").unwrap();
        assert!(new.starts_with(VERSION), "{new}");
        assert_eq!(layout.linked("previous").as_deref(), Some("0.0.1-old"));
        let unit = fs::read_to_string(layout.unit()).unwrap();
        assert!(unit.contains("/run/user/998") && !unit.contains(UID));

        // The same release again changes nothing.
        let mut host = up();
        upgrade_to(&layout, &mut host, &source)
            .map_err(|f| f.message)
            .unwrap();
        assert!(!host.did("systemctl stop"));

        rollback(&layout, &mut up()).map_err(|f| f.message).unwrap();
        assert_eq!(layout.linked("current").as_deref(), Some("0.0.1-old"));
        assert_eq!(layout.linked("previous"), Some(new));
    }

    #[test]
    fn an_upgrade_that_cannot_run_jobs_is_taken_back() {
        for state in [
            "ActiveState=failed\nStatusText=\nNRestarts=0\n",
            "ActiveState=activating\nStatusText=\nNRestarts=3\n",
            "ActiveState=activating\nStatusText=cannot run jobs: no Podman\nNRestarts=0\n",
        ] {
            let (_dir, layout, source) = machine();
            let mut host = Fake::default()
                .answer("id -u", true, "998\n")
                .answer("journalctl", true, "the reason\n")
                .answer(SHOW, true, state);
            let failure = upgrade_to(&layout, &mut host, &source).unwrap_err();
            assert_eq!(failure.code, 1);
            assert_eq!(layout.linked("current").as_deref(), Some("0.0.1-old"));
            assert_eq!(layout.linked("previous"), None);
            assert!(fs::read_to_string(layout.unit()).unwrap().contains("# old"));
            assert_eq!(
                fs::read_dir(layout.prefix.join("releases"))
                    .unwrap()
                    .count(),
                1
            );
        }
    }

    #[test]
    fn readiness_is_what_the_service_says_and_not_that_it_runs() {
        let of = |out: &str| wait(&mut Fake::default().answer(SHOW, true, out), 2);
        assert!(matches!(
            of("ActiveState=active\nStatusText=retrying ci:7443: refused\nNRestarts=0\n"),
            Readiness::Disconnected(why) if why.contains("refused")
        ));
        assert!(matches!(
            of("ActiveState=activating\nStatusText=cannot run jobs: no bus\nNRestarts=0\n"),
            Readiness::Broken(why) if why.contains("no bus")
        ));
        assert!(matches!(
            of("ActiveState=active\nStatusText=\n"),
            Readiness::Disconnected(_)
        ));
    }

    #[test]
    fn subordinate_ids_start_above_every_range_in_use() {
        assert_eq!(first_free(""), SUBID_FLOOR);
        assert_eq!(first_free("a:1000:10\n"), SUBID_FLOOR);
        assert_eq!(
            first_free("a:100000:65536\nb:300000:65536\nbad\nc:200000:1\n"),
            365_536
        );
    }
}
