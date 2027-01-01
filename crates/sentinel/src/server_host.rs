//! Installing, upgrading and removing the controller of this machine: `sentinel server install` and its siblings.
//!
//! They come with a release: the program in an unpacked server package installs that package, or upgrades to it. The
//! controller and the web interface are two services under two accounts, because the second one parses what strangers
//! send and must not reach the key and the database of the first.

mod proxy;
mod update;

use std::{
    fs, io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::unix::fs::chown,
    path::{Path, PathBuf},
};

use sentinel_store::{METADATA_FILE, setup::TOKEN_FILE, upgrade};

use crate::{
    cli::{RollbackArgs, ServerHostCommand, ServerInstallArgs},
    host::{
        self, Failure, Host, Layout, Product, Result, State, System, at, directory, go_on,
        hand_over, must,
        packages::{self, Lack, Packager},
        release::{self, Service},
        remove, replace, say,
    },
    update::manifest,
};

const ACCOUNT: &str = "sentinel-server";
const WEB_ACCOUNT: &str = "sentinel-web";
const SERVICE: &str = "sentinel-server.service";
const WEB_SERVICE: &str = "sentinel-web.service";
const UPDATE_SERVICE: &str = "sentinel-update.service";
const UPDATE_PATH: &str = sentinel_protocol::update::SERVER_UNIT;
const PRODUCT: Product = Product {
    what: "controller",
    name: "sentinel",
    accounts: &[ACCOUNT, WEB_ACCOUNT],
    services: &[SERVICE, WEB_SERVICE],
    helpers: &[UPDATE_SERVICE, UPDATE_PATH],
    installer: "sentinel server",
};
const UNIT: &str = include_str!("../../../examples/sentinel-server.service");
const WEB_UNIT: &str = include_str!("../../../examples/sentinel-web.service");
const UPDATE_UNIT: &str = include_str!("../../../examples/sentinel-update.service");
const UPDATE_PATH_UNIT: &str = include_str!("../../../examples/sentinel-update.path");
/// What a release is made of. An update adds the manifest and its signature, for the workers. The controller finds the worker packages beside the directory of its program.
const PACKAGE: &[(&str, &str)] = &[
    ("bin/sentinel", "bin/sentinel"),
    ("LICENSE", "LICENSE"),
    ("THIRD-PARTY-LICENSES.md", "THIRD-PARTY-LICENSES.md"),
    ("web", "web"),
    ("workers", "workers"),
    (manifest::FILE, manifest::FILE),
    (manifest::SIGNATURE, manifest::SIGNATURE),
];
const API: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7080);
const WEB: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7081);
/// Seconds a start may take. An upgrade copies the database first and migrates it, which its size decides.
const START_LIMIT: u32 = 1_800;
const WEB_LIMIT: u32 = 60;

pub fn run(command: ServerHostCommand) -> Result<()> {
    let layout = Layout::under(Path::new("/"), &PRODUCT);
    let mut host = System;
    // An update leaves the lock to the installer in the release it fetches.
    let updates = matches!(command, ServerHostCommand::Update(_));
    let _lock = host::claim(&layout, &host, !updates)?;
    match command {
        ServerHostCommand::Update(args) => update::update(&layout, &mut host, &args),
        ServerHostCommand::Install(args) => install(&layout, &mut host, &source(&layout)?, &args),
        ServerHostCommand::Upgrade => {
            release::installed(&layout)?;
            upgrade_to(&layout, &mut host, &source(&layout)?)
        }
        ServerHostCommand::Rollback(args) => rollback(&layout, &mut host, &args),
        ServerHostCommand::Uninstall(args) => uninstall(&layout, &mut host, args.keep_data),
    }
}

/// The unpacked package this program is in.
fn source(layout: &Layout) -> Result<PathBuf> {
    let program = std::env::current_exe()
        .and_then(fs::canonicalize)
        .map_err(|error| Failure::failed(format!("cannot find this program's file: {error}")))?;
    let package = program
        .parent()
        .and_then(Path::parent)
        .filter(|package| !package.starts_with(&layout.prefix));
    let whole = |package: &&Path| {
        [
            "bin/sentinel",
            "web/server.mjs",
            "web/bin/node",
            "workers/SHA256SUMS",
        ]
        .iter()
        .all(|file| package.join(file).is_file())
    };
    package.filter(whole).map(Path::to_owned).ok_or_else(|| {
        Failure::refused(
            "this program is not in a complete server package. Unpack the package of the release and run the bin/sentinel in it",
        )
    })
}

fn config(layout: &Layout) -> PathBuf {
    layout.conf.join("server.toml")
}

/// What an installation was asked for, checked.
struct Site {
    url: String,
    listen: SocketAddr,
}

impl Site {
    fn new(args: &ServerInstallArgs) -> Result<Site> {
        let url = sentinel::client::normalize_server(args.public_url.trim_end_matches('/'))
            .ok()
            .filter(|url| sentinel_github::manifest::is_origin(url))
            .ok_or_else(|| {
                Failure::refused(
                    "--public-url must be an address without a path, such as https://ci.example.com (http:// only for this machine itself)",
                )
            })?;
        Ok(Site {
            url,
            listen: args.listen,
        })
    }

    fn config(&self, layout: &Layout) -> String {
        format!(
            "# Written by `sentinel server install`. What may be added is in docs/configuration.md; everything else is on the\n\
             # Settings page. After a change: systemctl restart sentinel-server\n\
             data_dir = \"{}\"\n\
             public_url = \"{}\"\n\
             listen = \"{}\"\n\
             api_listen = \"{API}\"\n",
            layout.data.display(),
            self.url,
            self.listen,
        )
    }

    /// The host of the public address, without a port.
    fn name(&self) -> &str {
        self.authority().0
    }

    /// Where browsers reach it.
    fn port(&self) -> u16 {
        self.authority().1
    }

    fn authority(&self) -> (&str, u16) {
        let authority = self.url.split_once("://").map_or_default(|(_, rest)| rest);
        authority
            .rsplit_once(':')
            .and_then(|(name, port)| Some((name, port.parse().ok()?)))
            .unwrap_or((authority, 443))
    }
}

/// What this machine must have before anything on it changes. Returns the packages that were installed for it.
fn check(
    layout: &Layout,
    host: &mut dyn Host,
    site: &Site,
    args: &ServerInstallArgs,
) -> Result<Vec<&'static str>> {
    if !layout.root.join("run/systemd/system").is_dir() {
        return Err(Failure::refused(
            "this machine does not run systemd, which the services need",
        ));
    }
    let mut in_the_way = host::leftovers(layout, host, true)?;
    let mut lacks = Vec::new();
    if !packages::has(layout, "git") {
        lacks.push(Lack {
            name: "git",
            packages: vec![Packager::GIT],
        });
    }
    if !packages::has(layout, "ssh") {
        lacks.push(Lack {
            name: "an SSH client",
            packages: packages::of(layout).map_or_default(|p| vec![p.ssh]),
        });
    }
    if !packages::has_library(layout, "libatomic.so.1") {
        lacks.push(Lack {
            name: "libatomic, which the web interface's Node needs",
            packages: packages::of(layout).map_or_default(|p| vec![p.atomic]),
        });
    }
    if args.caddy && !packages::has(layout, "caddy") {
        lacks.push(Lack {
            name: "Caddy",
            packages: vec![Packager::CADDY],
        });
    }
    let caddy_runs = args.caddy && host.run(&["systemctl", "is-active", "--quiet", "caddy"]).ok;
    if args.caddy
        && !caddy_runs
        && layout.root.join("sys/fs/selinux/enforce").is_file()
        && !packages::has(layout, "semanage")
        && let Some(package) = packages::of(layout).and_then(|p| p.semanage)
    {
        lacks.push(Lack {
            name: "semanage, without which SELinux does not let Caddy start",
            packages: vec![package],
        });
    }
    let mut ports = vec![
        (API, "for the controller's API"),
        (WEB, "for the web interface"),
        (site.listen, "for workers; name another one with --listen"),
    ];
    if args.caddy && !caddy_runs {
        let any = |port| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
        ports.push((any(80), "for Caddy"));
        ports.push((any(443), "for Caddy"));
    }
    for (address, purpose) in ports {
        if !host.free(address) {
            in_the_way.push(format!(
                "{address} cannot be used on this machine, probably because another program has it; it is needed {purpose}"
            ));
        }
    }
    let installed = packages::provide(layout, host, lacks, args.with_packages, in_the_way)?;
    say(
        "checked",
        format_args!(
            "{}, {}, systemd, git, ports free",
            packages::system(layout),
            std::env::consts::ARCH
        ),
    );
    Ok(installed)
}

fn install(
    layout: &Layout,
    host: &mut dyn Host,
    source: &Path,
    args: &ServerInstallArgs,
) -> Result<()> {
    let site = Site::new(args)?;
    let installed = check(layout, host, &site, args)?;
    go_on(host)?;

    // Everything below changes the machine. The record comes first.
    let mut state = State::default();
    let releases = layout.prefix.join("releases");
    fs::create_dir_all(&releases).map_err(at("create", &releases))?;
    let done = (|| {
        state.set(layout, State::URL, &site.url)?;
        if !installed.is_empty() {
            state.set(layout, State::PACKAGES, &installed.join(" "))?;
        }
        if layout.data.symlink_metadata().is_ok() {
            state.set(layout, State::ADOPTED_DATA, "1")?;
            say(
                "adopted",
                format_args!("the data in {}", layout.data.display()),
            );
        }
        state.set(layout, State::ACCOUNTS, &PRODUCT.accounts.join(" "))?;
        let account = host::account(layout, host, ACCOUNT, "/var/lib/sentinel")?;
        host::account(layout, host, WEB_ACCOUNT, "/nonexistent")?;
        let new = release::place(layout, source, PACKAGE)?;
        go_on(host)?;
        directory(&layout.data, 0o700)?;
        hand_over(&layout.data, account).map_err(at("hand over", &layout.data))?;
        directory(&layout.conf, 0o750)?;
        replace(&config(layout), site.config(layout).as_bytes(), 0o640)?;
        for path in [&layout.conf, &config(layout)] {
            chown(path, None, Some(account.gid)).map_err(at("hand over", path))?;
        }
        proxy::write(layout, &site)?;
        release::write_units(layout, &units())?;
        release::point(layout, "current", &new)?;
        release::command(layout, "bin/sentinel")?;
        say("placed", format_args!("sentinel {new}"));
        Controller.accepts(layout, host, &new)?;
        go_on(host)?;
        must(host, &["systemctl", "daemon-reload"])?;
        must(
            host,
            &["systemctl", "enable", "--quiet", SERVICE, WEB_SERVICE],
        )?;
        Controller
            .start(layout, host)
            .map_err(|failure| Failure::failed(failure.message))?;
        release::await_requests(layout, host)?;
        if args.caddy {
            state.set(layout, State::PROXY, "caddy")?;
            proxy::set_up(layout, host, &site)?;
        }
        state.set(layout, State::COMPLETE, "1")
    })();
    if let Err(failure) = done {
        proxy::take_down(layout, host, &state);
        return Err(remove::undo(layout, host, &state, failure));
    }
    report(layout, &site, args.caddy)
}

/// What the operator does next.
fn report(layout: &Layout, site: &Site, caddy: bool) -> Result<()> {
    let name = site.name();
    if caddy {
        say(
            "proxy",
            format_args!(
                "Caddy answers for {name}. It obtains the certificate once the name leads here and ports 80 and 443 are open"
            ),
        );
    } else {
        say(
            "proxy",
            format_args!(
                "yours to set up: {name} has to lead to {API} and {WEB}. {} has it for Caddy, for nginx and for the proxy of Coolify; the one for Caddy is:",
                layout.conf.join("proxy").display()
            ),
        );
        sentinel::outln!("\n{}", proxy::caddyfile(site));
    }
    if site.listen.ip().is_loopback() {
        say("workers", "only on this machine, as --listen says");
    } else {
        say(
            "workers",
            format_args!(
                "connect to port {}; open it in this machine's firewall",
                site.listen.port()
            ),
        );
    }
    say(
        "backup",
        format_args!(
            "none yet: name a directory on another disk in {} (docs/operate.md)",
            config(layout).display()
        ),
    );
    let token = layout.data.join(TOKEN_FILE);
    match fs::read_to_string(&token) {
        Ok(mut text) => {
            say("setup", format_args!("{}/setup", site.url));
            say(
                "token",
                format_args!(
                    "{}   (works for an hour; a restart of the service writes a new one to {})",
                    text.trim(),
                    token.display()
                ),
            );
            sentinel_auth::secret::wipe_string(&mut text);
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            say(
                "sign in",
                format_args!("{}; its administrators are the ones it had", site.url),
            );
            Ok(())
        }
        Err(error) => Err(at("read", &token)(error)),
    }
}

fn units() -> Vec<(&'static str, String)> {
    vec![
        (SERVICE, UNIT.to_owned()),
        (WEB_SERVICE, WEB_UNIT.to_owned()),
        (UPDATE_SERVICE, UPDATE_UNIT.to_owned()),
        (UPDATE_PATH, UPDATE_PATH_UNIT.to_owned()),
    ]
}

/// Runs a release's program as the controller's account.
fn as_account<'a>(program: &'a str, args: &[&'a str]) -> Vec<&'a str> {
    let mut command = vec!["runuser", "-u", ACCOUNT, "--", program];
    command.extend(args);
    command
}

fn program(layout: &Layout, release: &str) -> String {
    layout
        .release(release)
        .join("bin/sentinel")
        .display()
        .to_string()
}

/// Why a release cannot work with the database.
struct Unreadable {
    why: String,
    /// A later release migrated it. Only then is the copy from before that migration what this release needs; after any
    /// other failure it would replace good data with old.
    migrated: bool,
}

/// Whether a release can work with the database as it is now.
fn reads(
    layout: &Layout,
    host: &mut dyn Host,
    release: &str,
) -> std::result::Result<(), Unreadable> {
    let data = layout.data.display().to_string();
    let program = program(layout, release);
    let ran = host.run(&as_account(
        &program,
        &["admin", "upgrade", "check", "--data-dir", &data],
    ));
    if ran.ok {
        return Ok(());
    }
    let report = ran
        .out
        .lines()
        .find_map(|line| serde_json::from_str::<serde_json::Value>(line).ok());
    let blocking: Vec<&str> = report
        .as_ref()
        .and_then(|report| report["blocking"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|reason| reason.as_str())
        .collect();
    Err(Unreadable {
        migrated: report
            .as_ref()
            .is_some_and(|report| report["newer_database"] == true),
        why: if blocking.is_empty() {
            host::tail(&ran.out, 5)
        } else {
            blocking.join("; ")
        },
    })
}

/// The copy of the database on its way back. While it is there, the database itself may lack its log.
fn restoring(layout: &Layout) -> PathBuf {
    layout.data.join(format!("{METADATA_FILE}.restoring"))
}

/// Puts back the copy of the database that the last migration made before it ran. The database it replaces stays beside
/// it. The controller must not run.
fn unmigrate(layout: &Layout) -> Result<()> {
    let database = layout.data.join(METADATA_FILE);
    let Some((version, copy)) = upgrade::snapshots(&database).pop() else {
        return Err(Failure::failed(format!(
            "there is no copy of {} from before the upgrade; restore a backup",
            database.display()
        )));
    };
    host::rename(&copy, &restoring(layout)).map_err(at("put back", &copy))?;
    put_back(layout)?;
    say(
        "database",
        format_args!("as it was before the upgrade (schema {version})"),
    );
    Ok(())
}

/// Every step of it can be the last before the machine goes off, and the first after that.
fn put_back(layout: &Layout) -> Result<()> {
    let database = layout.data.join(METADATA_FILE);
    let beside = |suffix: &str| {
        let mut path = database.clone().into_os_string();
        path.push(suffix);
        PathBuf::from(path)
    };
    // The log belongs to the database it was written for: applied to the copy, it would corrupt it.
    for suffix in ["-wal", "-shm"] {
        match host::rename(&beside(suffix), &beside(&format!(".discarded{suffix}"))) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(at("set aside", &beside(suffix))(error));
            }
            _ => {}
        }
    }
    // A link and not a move: a controller that starts in between would make a new database where there is none.
    let discarded = beside(".discarded");
    let _ = fs::remove_file(&discarded);
    match fs::hard_link(&database, &discarded) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            return Err(at("set aside", &database)(error));
        }
        _ => {}
    }
    host::rename(&restoring(layout), &database).map_err(at("put back", &database))?;
    say(
        "database",
        format_args!("the one of the newer release is {}", discarded.display()),
    );
    Ok(())
}

/// How a release of the controller is judged, started and taken back.
struct Controller;

impl Service for Controller {
    fn accepts(&self, layout: &Layout, host: &mut dyn Host, release: &str) -> Result<()> {
        let config = config(layout).display().to_string();
        let program = program(layout, release);
        must(
            host,
            &as_account(&program, &["server", "--check", "--config", &config]),
        )?;
        reads(layout, host, release).map_err(|bad| {
            Failure::refused(format!(
                "{release} cannot work with this database: {}",
                bad.why
            ))
        })
    }

    fn units(&self, _: &mut dyn Host) -> Result<Vec<(&'static str, String)>> {
        Ok(units())
    }

    fn start(&self, _: &Layout, host: &mut dyn Host) -> Result<()> {
        // Both before waiting for either: whoever stops the waiting wants the web interface to run too.
        for service in PRODUCT.services {
            must(host, &["systemctl", "start", "--no-block", service])?;
        }
        let mut told = String::new();
        let started = release::wait(host, START_LIMIT, |host| {
            let shown = release::show(host, SERVICE);
            if shown.state == "failed" || shown.restarted {
                return Some(Err(release::last_words(host, SERVICE)));
            }
            if shown.state == "active" {
                return Some(Ok(()));
            }
            if shown.status != told {
                say("waiting", &shown.status);
                told = shown.status;
            }
            None
        });
        if let Err(failure) = up(SERVICE, started, host) {
            let serves = release::show(host, SERVICE).state == "active";
            return Err(if serves {
                Failure::not_ready(failure.message)
            } else {
                failure
            });
        }
        let health = format!("http://{WEB}/healthz");
        let started = release::wait(host, WEB_LIMIT, |host| {
            let shown = release::show(host, WEB_SERVICE);
            if shown.state == "failed" || shown.restarted {
                return Some(Err(release::last_words(host, WEB_SERVICE)));
            }
            (shown.state == "active" && host.answers(&health)).then_some(Ok(()))
        });
        // The controller has taken webhooks and the results of jobs by now.
        up(WEB_SERVICE, started, host).map_err(|failure| Failure::not_ready(failure.message))
    }

    /// The release before can read the database only as it was before the migration, without what was written since.
    fn loses(&self, layout: &Layout, host: &mut dyn Host, old: &str) -> bool {
        matches!(reads(layout, host, old), Err(bad) if bad.migrated)
    }

    fn take_back(
        &self,
        layout: &Layout,
        host: &mut dyn Host,
        old: &str,
        again: bool,
    ) -> Result<()> {
        if again && restoring(layout).exists() {
            return put_back(layout);
        }
        match reads(layout, host, old) {
            Err(bad) if bad.migrated => unmigrate(layout),
            // Its start says what is wrong, if anything is.
            _ => Ok(()),
        }
    }
}

fn up(
    service: &str,
    started: Option<std::result::Result<(), String>>,
    host: &dyn Host,
) -> Result<()> {
    match started {
        Some(Ok(())) => {
            say("started", service);
            Ok(())
        }
        Some(Err(why)) => Err(Failure::failed(format!("{service} does not start:\n{why}"))),
        None => {
            go_on(host)?;
            Err(Failure::failed(format!(
                "{service} was not ready in time; see `journalctl --unit {service}`"
            )))
        }
    }
}

fn upgrade_to(layout: &Layout, host: &mut dyn Host, source: &Path) -> Result<()> {
    release::settle(layout, host, &Controller)?;
    let new = release::place(layout, source, PACKAGE)?;
    release::upgrade(layout, host, &Controller, &new)
}

fn rollback(layout: &Layout, host: &mut dyn Host, args: &RollbackArgs) -> Result<()> {
    release::installed(layout)?;
    release::settle(layout, host, &Controller)?;
    if let Some(previous) = layout.linked("previous")
        && let Err(Unreadable { why, migrated }) = reads(layout, host, &previous)
    {
        if !migrated {
            return Err(Failure::refused(format!(
                "{previous} cannot work with this database: {why}"
            )));
        }
        if !args.discard_changes {
            return Err(Failure::refused(format!(
                "{previous} cannot read this database any more: {why}. With --discard-changes the copy from before the upgrade is put back, and everything that happened since is lost"
            )));
        }
        release::stop(layout, host)?;
        unmigrate(layout)?;
    }
    release::rollback(layout, host, &Controller)
}

fn uninstall(layout: &Layout, host: &mut dyn Host, keep_data: bool) -> Result<()> {
    let Some(mut state) = State::load(layout)? else {
        return Err(Failure::refused(
            "no controller is installed on this machine",
        ));
    };
    // Asked for by name, so it goes even if it was there before the installation.
    state.forget(State::ADOPTED_DATA);
    proxy::take_down(layout, host, &state);
    remove::everything(layout, host, &state, keep_data)?;
    say(
        "removed",
        "the controller, the web interface, their services, accounts and files",
    );
    if keep_data {
        say(
            "kept",
            format_args!(
                "{}; it holds the key and the database, readable to root",
                layout.data.display()
            ),
        );
    }
    if let Some(packages) = state.get(State::PACKAGES) {
        say(
            "kept",
            format_args!("packages the installer added: {packages}"),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests;
