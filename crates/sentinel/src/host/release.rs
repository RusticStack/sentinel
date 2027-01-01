//! Releases on this machine: side by side, one of them `current`.

use std::{
    fs,
    io::{self, Read},
    os::unix::fs::symlink,
    path::Path,
    time::Duration,
};

use serde::{Deserialize, Serialize};

use super::{Failure, Host, Layout, Result, State, at, must, rename, replace, say, staged, tail};
use crate::update::{ask, manifest, version_of};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// What an upgrade has to know about a product.
pub trait Service {
    /// Lets a release judge this machine's configuration, as the account it will run under.
    fn accepts(&self, layout: &Layout, host: &mut dyn Host, release: &str) -> Result<()>;
    /// The units this release brings, by service.
    fn units(&self, host: &mut dyn Host) -> Result<Vec<(&'static str, String)>>;
    /// Starts what `current` points at. An error means it does not work, and [`Failure::not_ready`] that it has done
    /// work already, which a way back could lose.
    fn start(&self, layout: &Layout, host: &mut dyn Host) -> Result<()>;
    /// Whether the way back to `old` would lose what the new release has done.
    fn loses(&self, _: &Layout, _: &mut dyn Host, _old: &str) -> bool {
        false
    }
    /// Undoes what a release that did not work, and is stopped, changed outside its own files. `again` says that this was
    /// begun before and may have been cut off anywhere.
    fn take_back(&self, _: &Layout, _: &mut dyn Host, _old: &str, _again: bool) -> Result<()> {
        Ok(())
    }
}

/// Copies files and directories of an unpacked release to their place, named by version and by the content of the first
/// one, and returns that name. What the package does not have is left out, except for the first. Nothing else is changed
/// yet, so what goes wrong is a refusal.
pub fn place(layout: &Layout, source: &Path, entries: &[(&str, &str)]) -> Result<String> {
    placed(layout, source, entries).map_err(|failure| Failure::refused(failure.message))
}

fn placed(layout: &Layout, source: &Path, entries: &[(&str, &str)]) -> Result<String> {
    let program = source.join(entries[0].0);
    let mut hasher = blake3::Hasher::new();
    fs::File::open(&program)
        .and_then(|file| hasher.update_reader(file).map(drop))
        .map_err(at("read", &program))?;
    // Two packages can hold the same program and differ in the rest.
    if let Ok(mut info) = fs::File::open(source.join("BUILD-INFO")) {
        let mut text = Vec::new();
        info.by_ref()
            .take(1 << 16)
            .read_to_end(&mut text)
            .map_err(at("read", &source.join("BUILD-INFO")))?;
        hasher.update(&text);
    }
    let name = format!("{VERSION}-{}", &hasher.finalize().to_hex()[..12]);
    let release = layout.release(&name);
    if release.is_dir() {
        // It may have come without them before, and the workers follow only what is signed.
        for (from, to) in entries {
            if [manifest::FILE, manifest::SIGNATURE].contains(from)
                && let Ok(bytes) = fs::read(source.join(from))
            {
                replace(&release.join(to), &bytes, 0o644)?;
            }
        }
        return Ok(name);
    }
    let staged = staged(&release);
    let copied = (|| {
        if staged.exists() {
            fs::remove_dir_all(&staged)?;
        }
        fs::create_dir_all(&staged)?;
        for (from, to) in entries {
            let (from, to) = (source.join(from), staged.join(to));
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent)?;
            }
            if from.is_dir() {
                copy_tree(&from, &to)?;
            } else if from.is_file() {
                fs::copy(&from, &to)?;
            }
        }
        // Before a link can name it: after a power cut the machine would start programs that are empty files.
        rustix::fs::syncfs(fs::File::open(&staged)?)?;
        rename(&staged, &release)
    })();
    if copied.is_err() {
        // A disk that is full of it would stay full.
        let _ = fs::remove_dir_all(&staged);
    }
    copied.map_err(at("write", &release))?;
    Ok(name)
}

/// Regular files and directories, and links that stay inside: a web server built by Next.js has those.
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
        } else if kind.is_symlink() {
            let link = fs::read_link(entry.path())?;
            if link.is_relative() {
                symlink(link, target)?;
            }
        }
    }
    Ok(())
}

/// Replaces a symbolic link as a whole.
pub fn point(layout: &Layout, link: &str, release: &str) -> Result<()> {
    let path = layout.prefix.join(link);
    let staged = staged(&path);
    let _ = fs::remove_file(&staged);
    symlink(format!("releases/{release}"), &staged)
        .and_then(|()| rename(&staged, &path))
        .map_err(at("write", &path))
}

/// The product's command: the installed program.
pub fn command(layout: &Layout, program: &str) -> Result<()> {
    if let Some(dir) = layout.command.parent() {
        fs::create_dir_all(dir).map_err(at("create", dir))?;
    }
    symlink(layout.prefix.join("current").join(program), &layout.command)
        .map_err(at("write", &layout.command))
}

pub fn write_units(layout: &Layout, units: &[(&str, String)]) -> Result<()> {
    for (service, text) in units {
        // The comments above the first section are for whoever writes the unit by hand.
        let body = text.find("[Unit]").map_or(text.as_str(), |at| &text[at..]);
        let text = format!(
            "# Written by the installer; change it with `systemctl edit {service}`.\n{body}"
        );
        replace(&layout.unit(service), text.as_bytes(), 0o644)?;
    }
    Ok(())
}

pub fn installed(layout: &Layout) -> Result<State> {
    State::load(layout)?
        .filter(|state| state.get(State::COMPLETE).is_some())
        .ok_or_else(|| {
            Failure::refused(format!(
                "no {} is installed on this machine",
                layout.product.what
            ))
        })
}

/// What a service says about itself.
pub struct Shown {
    pub state: String,
    pub status: String,
    pub restarted: bool,
}

pub fn show(host: &mut dyn Host, service: &str) -> Shown {
    let shown = host
        .run(&[
            "systemctl",
            "show",
            service,
            "--property=ActiveState,StatusText,NRestarts",
        ])
        .out;
    let value = |key: &str| {
        shown
            .lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
            .unwrap_or("")
            .to_owned()
    };
    Shown {
        state: value("ActiveState"),
        status: value("StatusText"),
        restarted: !matches!(&*value("NRestarts"), "" | "0"),
    }
}

/// The last lines of a service's log.
pub fn last_words(host: &mut dyn Host, service: &str) -> String {
    let log = host
        .run(&[
            "journalctl",
            "--unit",
            service,
            "--lines=12",
            "--no-pager",
            "--output=cat",
        ])
        .out;
    tail(&log, 12)
}

/// Stops the services and makes systemd forget what they said: the status of the old process must not pass for the new
/// one's.
pub fn stop(layout: &Layout, host: &mut dyn Host) -> Result<()> {
    must(host, &["systemctl", "daemon-reload"])?;
    for service in layout.product.services.iter().rev() {
        must(host, &["systemctl", "stop", service])?;
        host.run(&["systemctl", "reset-failed", service]);
    }
    Ok(())
}

/// What was switched, in a file of root's from before the services stop until it is known how it went. A machine that goes
/// off in between would otherwise start a release that nobody knows to work, with no way back.
#[derive(Serialize, Deserialize)]
struct Switch {
    from: String,
    to: String,
    /// The release before `from`.
    before: Option<String>,
    units: Vec<(String, Option<Vec<u8>>)>,
    /// The way back has begun.
    back: bool,
}

/// The unit that waits for requests waits for it too, which at a start of the machine finds it.
const SWITCH: &str = "switch.json";

impl Switch {
    fn write(&self, layout: &Layout) -> Result<()> {
        let text = serde_json::to_vec(self)
            .map_err(|error| Failure::failed(format!("cannot write {SWITCH}: {error}")))?;
        replace(&layout.prefix.join(SWITCH), &text, 0o600)
    }

    fn over(layout: &Layout) {
        let path = layout.prefix.join(SWITCH);
        if fs::remove_file(&path).is_ok() {
            let _ = fs::File::open(&layout.prefix).and_then(|dir| dir.sync_all());
        }
    }

    /// Best effort in this order: whatever fails here is worse than the failure being reported. It can be cut off and begin
    /// again.
    fn take_back(
        &mut self,
        layout: &Layout,
        host: &mut dyn Host,
        service: &dyn Service,
    ) -> Result<()> {
        let again = std::mem::replace(&mut self.back, true);
        let _ = self.write(layout);
        let _ = stop(layout, host);
        for (name, text) in &self.units {
            let path = layout.unit(name);
            match text {
                Some(text) => drop(replace(&path, text, 0o644)),
                None => {
                    host.run(&["systemctl", "disable", name]);
                    drop(fs::remove_file(path));
                }
            }
        }
        let _ = point(layout, "current", &self.from);
        match &self.before {
            Some(before) => drop(point(layout, "previous", before)),
            None => drop(fs::remove_file(layout.prefix.join("previous"))),
        }
        let back = service
            .take_back(layout, host, &self.from, again)
            .and_then(|()| must(host, &["systemctl", "daemon-reload"]))
            .and_then(|_| service.start(layout, host));
        forget(layout, &self.to, self.before.as_ref());
        Switch::over(layout);
        rearm(layout, host);
        back
    }

    /// The new release stays.
    fn stays(&self, layout: &Layout, host: &mut dyn Host) {
        Switch::over(layout);
        prune(layout, [&self.to, &self.from]);
        if let Err(failure) = await_requests(layout, host) {
            say(
                "updates",
                format_args!(
                    "only by hand, because their unit does not start: {}",
                    failure.message
                ),
            );
        }
    }

    /// Why a release stays although not all of it works.
    fn half(&self, layout: &Layout, why: &str) -> Failure {
        Failure::not_ready(format!(
            "{} runs and has taken work already, so it stays, but not all of it works: {why}\n{} can be brought back only with a loss; `{} rollback` says of what",
            self.to, self.from, layout.product.installer
        ))
    }
}

/// Ends an upgrade that was cut off, by a power cut for example: a release that works stays, and one that does not is
/// taken back and not installed again unasked. There is one attempt, and nothing is left of it. The caller is the only
/// installer.
pub fn settle(layout: &Layout, host: &mut dyn Host, service: &dyn Service) -> Result<()> {
    let path = layout.prefix.join(SWITCH);
    let mut switch: Switch = match fs::read(&path) {
        Ok(bytes) => match serde_json::from_slice(&bytes) {
            Ok(switch) => switch,
            Err(_) => {
                Switch::over(layout);
                return Ok(());
            }
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(at("read", &path)(error)),
    };
    let to = switch.to.clone();
    say(
        "settling",
        format_args!("the upgrade to {to}, which was cut off"),
    );
    let runs = !switch.back && layout.linked("current").as_ref() == Some(&to);
    let started = if runs {
        // A start of the whole machine is slow, and a service that had to be started twice in it is none that fails.
        service.start(layout, host).or_else(|failure| {
            if failure.code == Failure::NOT_READY || host.interrupted() {
                return Err(failure);
            }
            stop(layout, host)?;
            service.start(layout, host)
        })
    } else {
        Err(Failure::failed("the machine went off during the upgrade"))
    };
    if let Err(failure) = &started
        && host.interrupted()
    {
        // The next start of the machine, or the next upgrade, finds it again.
        return Err(Failure::failed(failure.message.clone()));
    }
    let ended = match started {
        Ok(()) => {
            switch.stays(layout, host);
            say("upgraded", &to);
            Ok(None)
        }
        Err(failure)
            if failure.code == Failure::NOT_READY && service.loses(layout, host, &switch.from) =>
        {
            switch.stays(layout, host);
            let half = switch.half(layout, &failure.message).message;
            say("upgraded", &half);
            Ok(Some(half))
        }
        Err(failure) => {
            let why = match switch.take_back(layout, host, service) {
                Ok(()) => failure.message,
                Err(also) => format!(
                    "{}\n{} was put back and does not come up either: {}",
                    failure.message, switch.from, also.message
                ),
            };
            say("returned", format_args!("to {}: {why}", switch.from));
            Err(why)
        }
    };
    if let Some(version) = version_of(&to) {
        ask::settled(&layout.updates(), version, ended);
    }
    Ok(())
}

/// Switches to `new`, a release that is in place, and back when it does not work.
pub fn upgrade(
    layout: &Layout,
    host: &mut dyn Host,
    service: &dyn Service,
    new: &String,
) -> Result<()> {
    let old = layout.linked("current").ok_or_else(|| {
        Failure::refused("the installed release is missing; uninstall and install again")
    })?;
    if *new == old {
        say("upgrade", format_args!("{new} runs here already"));
        return Ok(());
    }
    let units = layout.product.services.iter().chain(layout.product.helpers);
    let mut switch = Switch {
        from: old.clone(),
        to: new.clone(),
        before: layout.linked("previous"),
        units: units
            .map(|name| ((*name).to_owned(), fs::read(layout.unit(name)).ok()))
            .collect(),
        back: false,
    };
    let prepared = (|| {
        service.accepts(layout, host, new)?;
        let written = service.units(host)?;
        // It would take what is written next for an upgrade that was cut off.
        if let Some(unit) = waits(layout)
            && layout.unit(unit).exists()
        {
            must(host, &["systemctl", "stop", unit])?;
        }
        switch.write(layout)?;
        Ok(written)
    })();
    let written = prepared.map_err(|failure: Failure| {
        Switch::over(layout);
        forget(layout, new, switch.before.as_ref());
        rearm(layout, host);
        Failure::refused(failure.message)
    })?;
    let upgraded = (|| {
        stop(layout, host)?;
        write_units(layout, &written)?;
        must(host, &["systemctl", "daemon-reload"])?;
        if let Some(unit) = waits(layout) {
            must(host, &["systemctl", "enable", "--quiet", unit])?;
        }
        // A start of the machine must find that unit wherever it finds the new release.
        fs::File::open(&layout.units)
            .and_then(|dir| Ok(rustix::fs::syncfs(dir)?))
            .map_err(at("write", &layout.units))?;
        point(layout, "previous", &old)?;
        point(layout, "current", new)?;
        service.start(layout, host)
    })();
    match upgraded {
        Ok(()) => {
            switch.stays(layout, host);
            say(
                "upgraded",
                format_args!(
                    "{new}; `{} rollback` returns to {old}",
                    layout.product.installer
                ),
            );
            Ok(())
        }
        Err(failure) if failure.code == Failure::NOT_READY && service.loses(layout, host, &old) => {
            switch.stays(layout, host);
            Err(switch.half(layout, &failure.message))
        }
        Err(failure) => Err(Failure::failed(
            match switch.take_back(layout, host, service) {
                _ if host.interrupted() => format!("interrupted; {old} was started again"),
                Ok(()) => format!(
                    "{new} does not work here, so {old} runs again: {}",
                    failure.message
                ),
                Err(also) => format!(
                    "{new} does not work here: {}\n{old} was put back and does not come up either: {}",
                    failure.message, also.message
                ),
            },
        )),
    }
}

/// The unit that waits for an update to be asked for.
fn waits(layout: &Layout) -> Option<&'static str> {
    layout.product.helpers.last().copied()
}

/// Has that unit wait again, where there is one.
fn rearm(layout: &Layout, host: &mut dyn Host) {
    if let Some(unit) = waits(layout)
        && layout.unit(unit).exists()
    {
        host.run(&["systemctl", "start", unit]);
    }
}

/// Starts the unit that waits for an update to be asked for. One that runs goes on with what it was told before, so it
/// is started again.
pub fn await_requests(layout: &Layout, host: &mut dyn Host) -> Result<()> {
    let Some(unit) = waits(layout) else {
        return Ok(());
    };
    must(host, &["systemctl", "enable", "--quiet", unit])?;
    must(host, &["systemctl", "restart", unit]).map(drop)
}

/// Removes a release that was tried in vain, unless it is the one before.
fn forget(layout: &Layout, new: &String, before: Option<&String>) {
    if before != Some(new) {
        let _ = fs::remove_dir_all(layout.release(new));
    }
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
pub fn rollback(layout: &Layout, host: &mut dyn Host, service: &dyn Service) -> Result<()> {
    installed(layout)?;
    settle(layout, host, service)?;
    let (Some(current), Some(previous)) = (layout.linked("current"), layout.linked("previous"))
    else {
        return Err(Failure::refused(
            "there is no previous release to go back to",
        ));
    };
    service.accepts(layout, host, &previous)?;
    let switch = |to: &str, from: &str| {
        point(layout, "current", to)?;
        point(layout, "previous", from)
    };
    stop(layout, host)?;
    switch(&previous, &current)?;
    if let Err(failure) = service.start(layout, host) {
        let _ = stop(layout, host);
        switch(&current, &previous)?;
        let back = service
            .start(layout, host)
            .err()
            .map(|f| format!(" ({})", f.message));
        return Err(Failure::failed(format!(
            "{previous} does not work here, so {current} runs again{}: {}",
            back.unwrap_or_default(),
            failure.message
        )));
    }
    ask::went_back(
        &layout.updates(),
        version_of(&current),
        version_of(&previous),
    );
    say(
        "rolled",
        format_args!("back to {previous}; {current} is kept"),
    );
    Ok(())
}

/// Waits a second at a time, for at most `seconds`, until `done` has an answer.
pub fn wait<T>(
    host: &mut dyn Host,
    seconds: u32,
    mut done: impl FnMut(&mut dyn Host) -> Option<T>,
) -> Option<T> {
    for _ in 0..seconds {
        if let Some(answer) = done(host) {
            return Some(answer);
        }
        if host.interrupted() {
            break;
        }
        host.pause(Duration::from_secs(1));
    }
    None
}
