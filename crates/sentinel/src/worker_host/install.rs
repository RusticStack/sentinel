//! Putting a worker release in place and starting it.

use std::{
    fs,
    os::unix::fs::{MetadataExt, chown},
    path::PathBuf,
    time::Duration,
};

use sentinel_protocol::update::{Phase, Request};
use serde::Deserialize;

use super::{
    ACCOUNT, SERVICE, UPDATE_PATH, UPDATE_SERVICE,
    enroll::{Controller, Enrolled, read_secret, worker_name},
    preflight,
};
use crate::{
    cli::{InstallArgs, JobNetwork, UpgradeArgs},
    host::{
        self, Account, Failure, Host, Layout, Result, State, at, directory, disk, go_on, must,
        packages,
        release::{self, Service, Shown},
        remove, replace, say,
    },
    update::{
        Origin,
        ask::{self, Journal},
        forward,
        manifest::{self, Manifest},
        package,
    },
};

/// The unit, with the account's numeric id left open: systemd has no specifier for the id of `User=`.
const UNIT: &str = include_str!("../../../../examples/sentinel-worker.service");
const UID: &str = "@UID@";
const UPDATE_UNIT: &str = include_str!("../../../../examples/sentinel-worker-update.service");
const UPDATE_PATH_UNIT: &str = include_str!("../../../../examples/sentinel-worker-update.path");
/// Where the worker asks for an update: a directory of its service, and not its data directory, which can be a file system
/// that is mounted after somebody began to watch the directory below it.
const REQUEST: &str = "run/sentinel-worker/update-request";
/// What a release is made of, and where it goes.
const PACKAGE: &[(&str, &str)] = &[
    ("bin/sentinel", "sentinel"),
    ("bin/sentinel-agent", "sentinel-agent"),
    ("LICENSE", "LICENSE"),
    ("THIRD-PARTY-LICENSES.md", "THIRD-PARTY-LICENSES.md"),
    ("microvm", "microvm"),
];
/// Subordinate ids one worker gets, above every range the machine already uses.
const SUBIDS: u64 = 65_536;
const SUBID_FLOOR: u64 = 100_000;
/// Seconds the account's user manager has to come up.
const BUS_WAIT: u32 = 20;
/// Seconds the service has to say it can run jobs and is connected.
const READY_WAIT: u32 = 90;

pub fn install(layout: &Layout, host: &mut dyn Host, args: &InstallArgs) -> Result<()> {
    // The machine's owner may change their mind with the same command; its secret stays unspent.
    if let Some(wanted) = args.job_network
        && State::load(layout)?.is_some_and(|state| state.get(State::COMPLETE).is_some())
        && job_network(&configuration(layout)?)? != wanted
    {
        return set_job_network(layout, host, wanted, args.with_packages);
    }
    let network = args.job_network.unwrap_or_default();
    let secret = read_secret()?;
    let controller = Controller::new(&args.controller_url)?;
    let name = worker_name(args.name.as_deref())?;
    let machine = preflight::check(layout, host, network, args.with_packages)?;
    controller.inspect(&secret)?.reach()?;
    go_on(host)?;

    // Everything below changes the machine. The record comes first.
    let mut state = State::default();
    let releases = layout.prefix.join("releases");
    fs::create_dir_all(&releases).map_err(at("create", &releases))?;
    let mut enrolled = None;
    let started = (|| {
        state.set(layout, State::URL, &controller.url)?;
        if !machine.installed.is_empty() {
            state.set(layout, State::PACKAGES, &machine.installed.join(" "))?;
        }
        let account = account(layout, host, &mut state)?;
        let release = release::place(layout, &args.source, PACKAGE)?;
        let microvm = layout.release(&release).join("microvm");
        let microvm = (machine.kvm && microvm.is_dir()).then_some(microvm);
        if microvm.is_some()
            && let Some(group) = preflight::kvm_group(&layout.root.join("dev/kvm"), host)
        {
            must(host, &["usermod", "--append", "--groups", &group, ACCOUNT])?;
        }
        go_on(host)?;
        disk::make(layout, host, &mut state, account, args.disk)?;
        directory(&layout.data, 0o700)?;
        directory(&layout.data.join("tmp"), 0o700)?;
        let worker = enrolled.insert(controller.redeem(&secret, &layout.data, &name)?);
        say("enrolled", worker.summary());
        configure(layout, account, worker, network, microvm.is_some())?;
        release::write_units(layout, &units(account.uid))?;
        release::point(layout, "current", &release)?;
        release::command(layout, "sentinel")?;
        let runtime = isolation(layout, host, &release)?;
        go_on(host)?;
        must(host, &["systemctl", "daemon-reload"])?;
        must(host, &["systemctl", "enable", "--quiet", SERVICE])?;
        must(host, &["systemctl", "start", "--no-block", SERVICE])?;
        say("started", SERVICE);
        release::await_requests(layout, host)?;
        state.set(layout, State::COMPLETE, "1")?;
        Ok(runtime)
    })();
    let runtime = match started {
        Ok(runtime) => runtime,
        Err(failure) => return Err(undo(layout, host, &state, enrolled.as_ref(), failure)),
    };
    let name = enrolled.as_ref().map_or("", |worker| &worker.name);
    match readiness(host, READY_WAIT) {
        Readiness::Ready => {
            say(
                "connected",
                format_args!("{name} is ready for jobs ({runtime})"),
            );
            say("remove", "sudo sentinel-worker uninstall");
            tell(network);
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
    let mut failure = remove::undo(layout, host, state, failure);
    if let Some(worker) = enrolled {
        failure.message.push('\n');
        failure.message.push_str(&worker.remains());
        failure.message.push('.');
    }
    failure
}

/// The worker's own account: no login, a range of subordinate ids for rootless Podman, and a user manager that is
/// up without a session, because the limits of a job are scopes in it.
fn account(layout: &Layout, host: &mut dyn Host, state: &mut State) -> Result<Account> {
    state.set(layout, State::ACCOUNTS, ACCOUNT)?;
    let account = host::account(layout, host, ACCOUNT, "/var/lib/sentinel-worker")?;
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

/// Writes the configuration, readable to the account and writable to root alone, and gives the account its data. The
/// directory goes last: until then only root can put anything in it.
fn configure(
    layout: &Layout,
    account: Account,
    worker: &Enrolled,
    network: JobNetwork,
    microvm: bool,
) -> Result<()> {
    let microvm = microvm.then(|| layout.prefix.join("current/microvm"));
    let text = worker.config(&layout.data, network, microvm.as_ref())?;
    directory(&layout.conf, 0o750)?;
    let config = super::config(layout);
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

/// Says what the jobs of this worker can reach, and how to change it.
fn tell(network: JobNetwork) {
    say(
        "network",
        match network {
            JobNetwork::None => {
                "Jobs on this worker have no network. To allow it: sudo sentinel-worker job-network egress --with-packages"
            }
            JobNetwork::Egress => {
                "Jobs on this worker can use the network. To take it away: sudo sentinel-worker job-network none"
            }
        },
    );
}

fn configuration(layout: &Layout) -> Result<String> {
    let path = super::config(layout);
    fs::read_to_string(&path).map_err(at("read", &path))
}

/// What a configuration says about the network of jobs.
fn job_network(text: &str) -> Result<JobNetwork> {
    let table: toml::Table = toml::from_str(text)
        .map_err(|_| Failure::refused("the worker's configuration is not valid TOML"))?;
    Ok(match table.get("job_network").and_then(|v| v.as_str()) {
        Some("egress") => JobNetwork::Egress,
        _ => JobNetwork::None,
    })
}

/// `text` with another `job_network` and everything else as its owner wrote it.
fn with_job_network(text: &str, network: JobNetwork) -> String {
    let line = &*format!("job_network = \"{}\"", network.as_str());
    let is_key = |line: &str| {
        line.split_once('=')
            .is_some_and(|(key, _)| key.trim() == "job_network")
    };
    let mut lines: Vec<&str> = text.lines().collect();
    // A key after the first table would be that table's.
    let top = lines
        .iter()
        .position(|line| line.trim_start().starts_with('['))
        .unwrap_or(lines.len());
    match lines[..top].iter().position(|line| is_key(line)) {
        Some(at) => lines[at] = line,
        None => lines.insert(top, line),
    }
    lines.join("\n") + "\n"
}

/// Changes what jobs can reach and restarts the worker, or leaves everything as it was.
pub fn set_job_network(
    layout: &Layout,
    host: &mut dyn Host,
    wanted: JobNetwork,
    with_packages: bool,
) -> Result<()> {
    let mut state = release::installed(layout)?;
    let release = layout.linked("current").ok_or_else(|| {
        Failure::failed("the installed release is missing; uninstall and install again")
    })?;
    let path = super::config(layout);
    let text = configuration(layout)?;
    let now = job_network(&text)?;
    if now == wanted {
        tell(now);
        return Ok(());
    }
    let changed = with_job_network(&text, wanted);
    if job_network(&changed).ok() != Some(wanted) {
        return Err(Failure::refused(format!(
            "set job_network = \"{}\" in {} yourself and restart {SERVICE}",
            wanted.as_str(),
            path.display()
        )));
    }
    if wanted == JobNetwork::Egress {
        let lacks = preflight::network_lacks(layout);
        let mut installed = packages::provide(layout, host, lacks, with_packages, Vec::new())?;
        if !installed.is_empty() {
            let before = state.get(State::PACKAGES).unwrap_or("").to_owned();
            installed.splice(..0, before.split_whitespace());
            state.set(layout, State::PACKAGES, &installed.join(" "))?;
        }
    }
    let group = fs::metadata(&path).map_err(at("read", &path))?.gid();
    let put = |text: &str| {
        replace(&path, text.as_bytes(), 0o640)?;
        chown(&path, None, Some(group)).map_err(at("hand over", &path))
    };
    let mut stopped = false;
    let restarted = put(&changed)
        .and_then(|()| Worker.accepts(layout, host, &release))
        .and_then(|()| {
            stopped = true;
            release::stop(layout, host)
        })
        .and_then(|()| Worker.start(layout, host));
    if let Err(failure) = restarted {
        let mut back = put(&text);
        if stopped {
            back = back
                .and_then(|()| release::stop(layout, host))
                .and_then(|()| Worker.start(layout, host));
        }
        let also = back.err().map(|f| {
            format!(
                ". Neither does it with \"{}\" again: {}",
                now.as_str(),
                f.message
            )
        });
        return Err(Failure::failed(format!(
            "the worker does not run with job_network \"{}\", so it is \"{}\" as before: {}{}",
            wanted.as_str(),
            now.as_str(),
            failure.message,
            also.unwrap_or_default()
        )));
    }
    say(
        "changed",
        format_args!(
            "job_network from \"{}\" to \"{}\", and restarted the worker",
            now.as_str(),
            wanted.as_str()
        ),
    );
    tell(wanted);
    Ok(())
}

fn units(uid: u32) -> Vec<(&'static str, String)> {
    vec![
        (SERVICE, UNIT.replace(UID, &uid.to_string())),
        (UPDATE_SERVICE, UPDATE_UNIT.to_owned()),
        (UPDATE_PATH, UPDATE_PATH_UNIT.to_owned()),
    ]
}

/// Lets a release judge the configuration as the account it will run under, and says how it would isolate jobs.
fn isolation(layout: &Layout, host: &mut dyn Host, release: &str) -> Result<&'static str> {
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
            &super::config(layout).display().to_string(),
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
#[cfg_attr(test, derive(Debug))]
enum Readiness {
    Ready,
    /// It can run jobs and has no controller.
    Disconnected(String),
    /// It runs, but no job could.
    Broken(String),
    Dead(String),
}

/// Follows the service until it reports the outcome the operator waits for, for at most `seconds`.
fn readiness(host: &mut dyn Host, seconds: u32) -> Readiness {
    let mut last = Readiness::Broken("it has not said anything yet".into());
    for _ in 0..seconds {
        let Shown {
            state,
            status,
            restarted,
        } = release::show(host, SERVICE);
        // systemd starts a worker that ended again; one that ended this early will end again.
        if state == "failed" || restarted {
            return Readiness::Dead(release::last_words(host, SERVICE));
        }
        if state == "active" {
            if status.starts_with(crate::service::CONNECTED) {
                return Readiness::Ready;
            }
            last = Readiness::Disconnected(status);
        } else if !status.is_empty() {
            last = Readiness::Broken(status);
        }
        if host.interrupted() {
            break;
        }
        host.pause(Duration::from_secs(1));
    }
    last
}

/// How a worker release is judged and started.
pub struct Worker;

impl Service for Worker {
    fn accepts(&self, layout: &Layout, host: &mut dyn Host, release: &str) -> Result<()> {
        isolation(layout, host, release).map(drop)
    }

    fn units(&self, host: &mut dyn Host) -> Result<Vec<(&'static str, String)>> {
        Ok(units(host::ids(host, ACCOUNT)?.uid))
    }

    fn start(&self, _: &Layout, host: &mut dyn Host) -> Result<()> {
        must(host, &["systemctl", "start", "--no-block", SERVICE])?;
        match readiness(host, READY_WAIT) {
            Readiness::Ready => Ok(()),
            Readiness::Disconnected(why) => {
                say("waiting", format_args!("not connected yet: {why}"));
                Ok(())
            }
            Readiness::Broken(why) | Readiness::Dead(why) => Err(Failure::failed(why)),
        }
    }
}

pub fn upgrade(layout: &Layout, host: &mut dyn Host, args: &UpgradeArgs) -> Result<()> {
    if args.asked {
        return asked(layout, host);
    }
    let state = release::installed(layout)?;
    let Some(source) = &args.source else {
        return fetch(&state);
    };
    // A release may need more for the network of jobs than the one before. Without it the worker starts and every job
    // fails, so nothing would take the release back.
    if job_network(&configuration(layout)?)? == JobNetwork::Egress {
        let lacks = preflight::network_lacks(layout);
        if !lacks.is_empty() {
            return Err(Failure::refused(packages::lacking(layout, &lacks)));
        }
    }
    release::settle(layout, host, &Worker)?;
    let new = release::place(layout, source, PACKAGE)?;
    release::upgrade(layout, host, &Worker, &new)?;
    // The unit that has just started the worker sees to it that this stays.
    disk::keep(&layout.data);
    Ok(())
}

#[derive(Deserialize)]
struct Release {
    version: String,
    archives: Vec<Archive>,
    /// The manifest as it was signed.
    #[serde(default)]
    manifest: Option<String>,
    #[serde(default)]
    signature: Option<String>,
}

#[derive(Deserialize)]
struct Archive {
    arch: String,
    sha256: String,
    /// Another server's where the controller has a mirror.
    url: String,
}

/// Where the controller that this machine was enrolled at has the package of this digest. An update that only the
/// controller wants does not go where its answer says: that could be anywhere this machine reaches.
fn archive(controller: &Controller, sha256: &str) -> String {
    format!("{}/api/v1/worker/releases/{sha256}", controller.url)
}

/// What the controller hands out, and who it is.
fn offered(state: &State) -> Result<(Controller, Release, Archive)> {
    let controller = Controller::new(state.get(State::URL).unwrap_or(""))?;
    let answer = controller.call(|agent| {
        agent
            .get(format!("{}/api/v1/worker/release", controller.url))
            .call()
    })?;
    let mut release: Release = serde_json::from_slice(&answer).map_err(|_| {
        Failure::failed(format!("{} did not answer with a release", controller.url))
    })?;
    let at = release
        .archives
        .iter()
        .position(|a| a.arch == std::env::consts::ARCH)
        .ok_or_else(|| {
            Failure::refused(format!(
                "the controller has no worker for {}",
                std::env::consts::ARCH
            ))
        })?;
    let archive = release.archives.swap_remove(at);
    Ok((controller, release, archive))
}

/// Downloads the controller's release and lets it upgrade this machine itself: the new release knows its own unit. That
/// it is the controller's is enough here, because somebody with root wants it now.
fn fetch(state: &State) -> Result<()> {
    let (_, release, archive) = offered(state)?;
    let stage = package::stage("sentinel-worker")?;
    let file = stage.join("worker.tar.gz");
    package::download(
        &package::agent(true, 3),
        &archive.url,
        &archive.sha256,
        None,
        &file,
    )?;
    say(
        "download",
        format_args!("sentinel worker {}, digest verified", release.version),
    );
    package::unpack(&file, &stage)?;
    package::run(
        &stage,
        &[
            "worker",
            "upgrade",
            "--source",
            &stage.display().to_string(),
        ],
    )
    .0
}

/// Does what the worker, and through it the controller, asked for. Neither is believed: the controller names a version and
/// hands the package out, and the signed manifest decides.
fn asked(layout: &Layout, host: &mut dyn Host) -> Result<()> {
    // Before anything can go wrong: while the request lies there, the unit that waits for it starts this again and again.
    let request = ask::take(&layout.root.join(REQUEST))?;
    let state = release::installed(layout)?;
    let (alone, installed) = ask::prepare(layout, host, &Worker, request.as_ref())?;
    let Some(request) = request else {
        say("update", "nobody has asked for one");
        return Ok(());
    };
    let Request {
        number,
        version,
        again,
    } = request;
    let journal = Journal::begin(&layout.updates(), alone, Some(number), version.clone())?;
    journal.keep(host, |journal| {
        // A candidate too: the administrator who chose it for the controller chose it for its workers.
        forward(&installed, &version, false)?;
        journal.may(again)?;
        let origin = Origin::read(&layout.conf).map_err(Failure::refused)?;
        let (controller, release, _) = offered(&state)?;
        let (Some(text), Some(signature)) = (release.manifest, release.signature) else {
            return Err(Failure::refused(
                "the controller runs a build without a signed manifest. Run `sudo sentinel-worker upgrade` on this machine",
            ));
        };
        if text.len() as u64 > manifest::MAX_BYTES {
            return Err(Failure::refused("the controller's manifest is too long"));
        }
        let manifest = Manifest::verified(&origin.keys, text.as_bytes(), signature.as_bytes())?;
        if manifest.version != version {
            return Err(Failure::refused(format!(
                "the controller asked for {version} and hands out {}",
                manifest.version
            )));
        }
        let signed = manifest.package("worker", std::env::consts::ARCH)?;
        journal.phase(Phase::Downloading)?;
        let stage = package::stage("sentinel-worker")?;
        let file = stage.join("worker.tar.gz");
        // A controller on this machine itself may be reached without TLS, as at the enrollment.
        let plain = state.get(State::URL).is_some_and(|url| url.starts_with("http://"));
        package::download(
            &package::agent(plain, 0),
            &archive(&controller, &signed.sha256),
            &signed.sha256,
            Some(signed.bytes),
            &file,
        )?;
        say(
            "download",
            format_args!("sentinel worker {version}, signature and digest verified"),
        );
        package::unpack(&file, &stage)?;
        go_on(host)?;
        journal.run(&stage, &["worker", "upgrade", "--source", &stage.display().to_string()])
    })
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::{
        host::{
            release::{point, rollback},
            testing::Fake,
        },
        worker_host::PRODUCT,
    };

    /// A machine with one release installed, and the unpacked archive of another.
    fn machine() -> (tempfile::TempDir, Layout, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path(), &PRODUCT);
        for path in [&layout.units, &layout.conf, &layout.release("0.0.1-old")] {
            fs::create_dir_all(path).unwrap();
        }
        fs::write(layout.release("0.0.1-old").join("sentinel"), "old").unwrap();
        point(&layout, "current", "0.0.1-old")
            .map_err(|f| f.message)
            .unwrap();
        fs::write(layout.unit(SERVICE), "[Unit]\n# old\n").unwrap();
        fs::write(super::super::config(&layout), "data_dir = \"/x\"\n").unwrap();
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
        Fake::default()
            .answer("id -u", true, "998\n")
            .answer("id -g", true, "998\n")
            .answer(
                SHOW,
                true,
                "ActiveState=active\nStatusText=connected to ci:7443\nNRestarts=0\n",
            )
    }

    fn upgrade_to(layout: &Layout, host: &mut Fake, source: &std::path::Path) -> Result<()> {
        upgrade(
            layout,
            host,
            &UpgradeArgs {
                source: Some(source.to_owned()),
                asked: false,
            },
        )
    }

    #[test]
    fn an_upgrade_switches_the_release_and_the_unit_and_rollback_switches_back() {
        let (_dir, layout, source) = machine();
        let disk = layout.unit("sentinel-worker-disk.service");
        fs::write(&disk, "[Service]\nType=oneshot\n").unwrap();
        upgrade_to(&layout, &mut up(), &source)
            .map_err(|f| f.message)
            .unwrap();
        let new = layout.linked("current").unwrap();
        assert!(new.starts_with(release::VERSION), "{new}");
        assert_eq!(layout.linked("previous").as_deref(), Some("0.0.1-old"));
        let unit = fs::read_to_string(layout.unit(SERVICE)).unwrap();
        assert!(unit.contains("/run/user/998") && !unit.contains(UID));
        // An installation from before the guard gets it with this alone: its disk keeps the unit it was made with.
        assert!(unit.contains("/current/sentinel worker bound-writes\n"));
        let disk = fs::read_to_string(disk).unwrap();
        assert_eq!(disk, "[Service]\nType=oneshot\n");

        // The same release again changes nothing.
        let mut host = up();
        upgrade_to(&layout, &mut host, &source)
            .map_err(|f| f.message)
            .unwrap();
        assert!(!host.did("systemctl stop"));

        rollback(&layout, &mut up(), &Worker)
            .map_err(|f| f.message)
            .unwrap();
        assert_eq!(layout.linked("current").as_deref(), Some("0.0.1-old"));
        assert_eq!(layout.linked("previous"), Some(new));
    }

    #[test]
    fn an_upgrade_without_the_programs_of_the_network_is_refused_before_anything_is_exchanged() {
        let (dir, layout, source) = machine();
        fs::write(super::super::config(&layout), "job_network = \"egress\"\n").unwrap();
        fs::write(dir.path().join("etc/os-release"), "ID=ubuntu\n").unwrap();
        let bin = dir.path().join("usr/sbin");
        fs::create_dir_all(&bin).unwrap();
        for tool in ["ip", "pasta"] {
            fs::write(bin.join(tool), "").unwrap();
        }
        let mut host = up();
        let refused = upgrade_to(&layout, &mut host, &source).unwrap_err();
        assert_eq!(refused.code, 2);
        assert!(
            refused.message.contains("this machine lacks nft")
                && refused.message.ends_with("--no-remove nftables"),
            "{}",
            refused.message
        );
        assert!(!host.did("systemctl"));
        assert_eq!(layout.linked("current").as_deref(), Some("0.0.1-old"));

        fs::write(bin.join("nft"), "").unwrap();
        upgrade_to(&layout, &mut up(), &source)
            .map_err(|f| f.message)
            .unwrap();
        assert_ne!(layout.linked("current").as_deref(), Some("0.0.1-old"));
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
                .answer("id -g", true, "998\n")
                .answer("journalctl", true, "the reason\n")
                .answer(SHOW, true, state);
            let failure = upgrade_to(&layout, &mut host, &source).unwrap_err();
            assert_eq!(failure.code, 1);
            assert_eq!(layout.linked("current").as_deref(), Some("0.0.1-old"));
            assert_eq!(layout.linked("previous"), None);
            assert!(
                fs::read_to_string(layout.unit(SERVICE))
                    .unwrap()
                    .contains("# old")
            );
            assert_eq!(
                fs::read_dir(layout.prefix.join("releases"))
                    .unwrap()
                    .count(),
                1
            );
        }
    }

    #[test]
    fn the_network_of_jobs_changes_in_the_owners_configuration_and_back_when_the_worker_cannot_run()
    {
        const OWNERS: &str = "# mine\ndata_dir = \"/x\"\n  job_network='none' # for now\n\n[microvm]\njob_network = \"not this\"\n";
        let (_dir, layout, _) = machine();
        let config = crate::worker_host::config(&layout);
        let network = |text: &str| job_network(text).map_err(|f| f.message).unwrap();
        fs::write(&config, OWNERS).unwrap();
        for tool in ["ip", "nft", "pasta"] {
            let path = layout.root.join("usr/bin").join(tool);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "").unwrap();
        }
        let set = |host: &mut Fake, wanted| set_job_network(&layout, host, wanted, false);

        let mut host = up();
        set(&mut host, JobNetwork::Egress)
            .map_err(|f| f.message)
            .unwrap();
        let text = fs::read_to_string(&config).unwrap();
        assert_eq!(
            text,
            OWNERS.replace("  job_network='none' # for now", "job_network = \"egress\"")
        );
        assert!(host.did("systemctl stop") && host.did("systemctl start"));

        let mut host = up();
        set(&mut host, JobNetwork::Egress)
            .map_err(|f| f.message)
            .unwrap();
        assert!(host.ran.is_empty(), "{:?}", host.ran);

        // The release refuses the configuration: the running worker is not touched.
        let mut host = up().answer("runuser", false, "runner mode needs the network");
        assert_eq!(set(&mut host, JobNetwork::None).unwrap_err().code, 1);
        assert_eq!(fs::read_to_string(&config).unwrap(), text);
        assert!(!host.did("systemctl stop"));

        let mut host = Fake::default()
            .answer("journalctl", true, "the reason\n")
            .answer(SHOW, true, "ActiveState=failed\nStatusText=\nNRestarts=0\n");
        assert_eq!(set(&mut host, JobNetwork::None).unwrap_err().code, 1);
        assert_eq!(fs::read_to_string(&config).unwrap(), text);

        let bare = "data_dir = \"/x\"\n[microvm]\nkernel = \"k\"\n";
        assert_eq!(network(bare), JobNetwork::None);
        assert_eq!(
            network(&with_job_network(bare, JobNetwork::Egress)),
            JobNetwork::Egress
        );
        assert_eq!(
            network(&with_job_network("", JobNetwork::Egress)),
            JobNetwork::Egress
        );
    }

    #[test]
    fn readiness_is_what_the_service_says_and_not_that_it_runs() {
        let of = |out: &str| readiness(&mut Fake::default().answer(SHOW, true, out), 2);
        assert_matches!(
            of("ActiveState=active\nStatusText=retrying ci:7443: refused\nNRestarts=0\n"),
            Readiness::Disconnected(why) if why.contains("refused")
        );
        assert_matches!(
            of("ActiveState=activating\nStatusText=cannot run jobs: no bus\nNRestarts=0\n"),
            Readiness::Broken(why) if why.contains("no bus")
        );
        assert_matches!(
            of("ActiveState=active\nStatusText=\n"),
            Readiness::Disconnected(_)
        );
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

    #[test]
    fn a_worker_believes_the_signature_and_not_its_controller() {
        use crate::update::manifest::testing::{Signer, manifest, package, serve};
        const ARCH: &str = std::env::consts::ARCH;
        let (dir, layout, _) = machine();
        let signer = Signer::new();
        fs::write(
            layout.conf.join("update.toml"),
            format!("key = '{}'\n", signer.key()),
        )
        .unwrap();
        let mark = dir.path().join("mark");
        let bytes = package(&format!("echo \"$1 $2 $3\" >{}", mark.display()));
        let (address, files) = serve(|_| Vec::new());
        let mut state = release::installed(&layout).map_err(|f| f.message).unwrap();
        state
            .set(&layout, State::URL, &address)
            .map_err(|f| f.message)
            .unwrap();
        let request = layout.root.join(REQUEST);
        fs::create_dir_all(request.parent().unwrap()).unwrap();
        // What the controller says it hands out, and what it hands out.
        let offer = |text: Option<&str>, signature: &str, version: &str, package: &[u8]| {
            let digest = package::hex(
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, package).as_ref(),
            );
            let release = serde_json::json!({
                "version": version,
                "archives": [{ "arch": ARCH, "sha256": digest, "url": format!("{address}/elsewhere") }],
                "manifest": text,
                "signature": text.map(|_| signature),
            });
            *files.lock().unwrap() = vec![
                (
                    "/api/v1/worker/release".into(),
                    release.to_string().into_bytes(),
                ),
                // Where the controller has it, whatever it says.
                (
                    format!(
                        "/api/v1/worker/releases/{}",
                        package::hex(
                            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes).as_ref(),
                        )
                    ),
                    package.to_vec(),
                ),
            ];
        };
        let ask = |version: &str| {
            let asked = Request {
                number: 1,
                version: version.parse().unwrap(),
                again: false,
            };
            ask::leave(&request, &asked).unwrap();
            let args = UpgradeArgs {
                source: None,
                asked: true,
            };
            let outcome = upgrade(&layout, &mut Fake::default(), &args).map_err(|f| f.message);
            assert!(!request.exists(), "taken once");
            outcome
        };
        let signed = |version: &str| {
            let text = manifest(version, &[("worker", ARCH, &bytes)]);
            (signer.sign(text.as_bytes()), text)
        };
        let refused = |version: &str, why: &str| {
            let told = ask(version).unwrap_err();
            assert!(told.contains(why), "{told}");
            assert!(!mark.exists(), "{why}");
        };

        let (signature, text) = signed("1.1.0");
        offer(None, "", "1.1.0", &bytes);
        refused("1.1.0", "without a signed manifest");
        let bad = package("exit 0");
        offer(Some(&text), &signature, "1.1.0", &bad);
        refused("1.1.0", "cannot download");
        // As long as the signed one, and another: what came instead stays unsaid.
        let mut changed = bytes.clone();
        *changed.last_mut().unwrap() ^= 1;
        offer(Some(&text), &signature, "1.1.0", &changed);
        refused("1.1.0", "does not match the published digest");
        let said = ask::read(&layout.updates()).unwrap().message;
        let found = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &changed);
        assert!(!said.contains(&package::hex(found.as_ref())), "{said}");
        let own = manifest("1.1.0", &[("worker", ARCH, &bad)]);
        offer(Some(&own), &signature, "1.1.0", &bad);
        refused("1.1.0", "from no key");
        offer(
            Some(&own),
            &Signer::new().sign(own.as_bytes()),
            "1.1.0",
            &bad,
        );
        refused("1.1.0", "from no key");
        // A release that was signed once, and is older or another one than was asked for.
        let (before, older) = signed("0.0.0");
        offer(Some(&older), &before, "1.1.0", &bytes);
        refused("1.1.0", "hands out 0.0.0");
        refused("0.0.0", "older");
        refused("1.2.0-rc.1", "hands out 0.0.0");

        // A candidate like any other: its controller runs it because its administrator chose it by name.
        for version in ["1.1.0", "1.2.0-rc.1"] {
            let (signature, text) = signed(version);
            offer(Some(&text), &signature, version, &bytes);
            ask(version).unwrap();
            assert_eq!(
                fs::read_to_string(&mark).unwrap(),
                "worker upgrade --source\n"
            );
            fs::remove_file(&mark).unwrap();
        }
    }

    #[test]
    fn a_release_that_somebody_went_back_from_is_not_installed_again_unasked() {
        use crate::update::manifest::testing::{Signer, manifest, package, serve};
        const ARCH: &str = std::env::consts::ARCH;
        let (dir, layout, _) = machine();
        let (signer, mark) = (Signer::new(), dir.path().join("mark"));
        let key = format!("key = '{}'\n", signer.key());
        fs::write(layout.conf.join("update.toml"), key).unwrap();
        let bytes = package(&format!("echo ran >{}", mark.display()));
        let text = manifest("1.1.0", &[("worker", ARCH, &bytes)]);
        let (address, _files) = serve(|_| {
            let release = serde_json::json!({
                "version": "1.1.0",
                "archives": [{ "arch": ARCH, "sha256": "", "url": "" }],
                "manifest": text,
                "signature": signer.sign(text.as_bytes()),
            });
            vec![
                (
                    "/api/v1/worker/release".into(),
                    release.to_string().into_bytes(),
                ),
                (
                    format!(
                        "/api/v1/worker/releases/{}",
                        package::hex(
                            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes).as_ref()
                        )
                    ),
                    bytes.clone(),
                ),
            ]
        });
        let mut state = release::installed(&layout).map_err(|f| f.message).unwrap();
        state
            .set(&layout, State::URL, &address)
            .map_err(|f| f.message)
            .unwrap();
        // What `sentinel-worker rollback` notes. The controller sees an older worker, and tells it to follow.
        let version = |text: &str| Some(text.parse().unwrap());
        ask::went_back(&layout.updates(), version("1.1.0"), version("0.0.1"));
        let request = layout.root.join(REQUEST);
        fs::create_dir_all(request.parent().unwrap()).unwrap();
        let ask = |again| {
            let asked = Request {
                number: 1,
                version: "1.1.0".parse().unwrap(),
                again,
            };
            ask::leave(&request, &asked).unwrap();
            let args = UpgradeArgs {
                source: None,
                asked: true,
            };
            upgrade(&layout, &mut Fake::default(), &args).map_err(|f| f.message)
        };
        let refused = ask(false).unwrap_err();
        assert!(!mark.exists(), "the rollback lasted until the next look");
        assert!(refused.contains("went back"), "{refused}");
        ask(true).unwrap();
        assert!(mark.exists(), "somebody pressed the button");
    }
}
