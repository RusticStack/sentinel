//! Programs that come from the distribution.

use std::fs;

use super::{Failure, Host, Layout, Result, say, tail};

/// A package manager and what it calls the packages an installer may ask for.
pub struct Packager {
    /// Brings the list of packages up to date, where installing does not: a new cloud image comes without one.
    refresh: Option<&'static [&'static str]>,
    command: &'static [&'static str],
    pub podman: &'static [&'static str],
    pub uidmap: &'static str,
    pub user_bus: &'static str,
    pub ssh: &'static str,
    pub ip: &'static str,
    /// Holds libatomic.so.1, which Node is linked to.
    pub atomic: &'static str,
    /// Holds `semanage`, where SELinux has to be told of Caddy's port and Caddy's package does it only with this one.
    pub semanage: Option<&'static str>,
}

impl Packager {
    /// Packages that have the name of their program everywhere.
    pub const GIT: &str = "git";
    pub const CADDY: &str = "caddy";
    pub const NFTABLES: &str = "nftables";
    pub const PASST: &str = "passt";
}

/// Something the machine lacks: its name for people, and the packages that bring it.
pub struct Lack {
    pub name: &'static str,
    pub packages: Vec<&'static str>,
}

/// Each of these fails, rather than replace a package that is installed, when a new one conflicts with it.
fn packager(os_release: &str) -> Option<Packager> {
    let field = |name: &str| {
        os_release
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .map(|value| value.trim_matches('"').to_owned())
            .unwrap_or_default()
    };
    let ids = format!("{} {}", field("ID"), field("ID_LIKE"));
    let is = |names: &[&str]| ids.split_whitespace().any(|id| names.contains(&id));
    if is(&["debian", "ubuntu"]) {
        Some(Packager {
            refresh: Some(&["apt-get", "update"]),
            command: &["apt-get", "install", "--yes", "--no-remove"],
            podman: &["podman"],
            uidmap: "uidmap",
            user_bus: "dbus-user-session",
            ssh: "openssh-client",
            ip: "iproute2",
            atomic: "libatomic1",
            semanage: None,
        })
    } else if is(&["fedora", "rhel", "centos"]) {
        Some(Packager {
            refresh: None,
            command: &["dnf", "install", "--assumeyes"],
            podman: &["podman"],
            uidmap: "shadow-utils",
            user_bus: "dbus-broker",
            ssh: "openssh-clients",
            ip: "iproute",
            atomic: "libatomic",
            semanage: Some("policycoreutils-python-utils"),
        })
    } else if is(&["suse", "opensuse"]) {
        Some(Packager {
            refresh: None,
            command: &[
                "zypper",
                "--non-interactive",
                "install",
                "--no-force-resolution",
            ],
            podman: &["podman"],
            uidmap: "shadow",
            user_bus: "dbus-1",
            ssh: "openssh-clients",
            ip: "iproute2",
            atomic: "libatomic1",
            semanage: None,
        })
    } else if is(&["arch"]) {
        Some(Packager {
            refresh: None,
            command: &["pacman", "-S", "--needed", "--noconfirm"],
            podman: &["podman", "crun"],
            uidmap: "shadow",
            user_bus: "dbus",
            ssh: "openssh",
            ip: "iproute2",
            atomic: "gcc-libs",
            semanage: None,
        })
    } else {
        None
    }
}

/// The package manager of this machine, when it is a known one.
pub fn of(layout: &Layout) -> Option<Packager> {
    packager(&read(layout, "etc/os-release"))
}

pub fn read(layout: &Layout, path: &str) -> String {
    fs::read_to_string(layout.root.join(path)).unwrap_or_default()
}

/// Whether a directory of the usual search path holds `tool`.
pub fn has(layout: &Layout, tool: &str) -> bool {
    [
        "usr/local/sbin",
        "usr/local/bin",
        "usr/sbin",
        "usr/bin",
        "sbin",
        "bin",
    ]
    .iter()
    .any(|dir| layout.root.join(dir).join(tool).is_file())
}

/// Whether a directory of the loader holds `library`.
pub fn has_library(layout: &Layout, library: &str) -> bool {
    let multiarch = format!("usr/lib/{}-linux-gnu", std::env::consts::ARCH);
    [&multiarch, "usr/lib64", "usr/lib"]
        .iter()
        .any(|dir| layout.root.join(dir).join(library).is_file())
}

/// How the machine calls itself.
pub fn system(layout: &Layout) -> String {
    read(layout, "etc/os-release")
        .lines()
        .find_map(|line| line.strip_prefix("PRETTY_NAME="))
        .map_or("Linux", |name| name.trim_matches('"'))
        .to_owned()
}

/// What the machine lacks, and the command that brings it.
pub fn lacking(layout: &Layout, lacks: &[Lack]) -> String {
    let names: Vec<&str> = lacks.iter().map(|lack| lack.name).collect();
    let names = names.join(", ");
    let packages: Vec<&str> = lacks
        .iter()
        .flat_map(|lack| lack.packages.iter().copied())
        .collect();
    let Some(packager) = of(layout).filter(|_| !packages.is_empty()) else {
        return format!(
            "this machine lacks {names}; install it with the distribution's packages, then run the same command again"
        );
    };
    let refresh = packager
        .refresh
        .map_or_default(|refresh| format!("{} && ", refresh.join(" ")));
    format!(
        "this machine lacks {names}. Install it and run the same command again:\n  {refresh}{} {}",
        packager.command.join(" "),
        packages.join(" ")
    )
}

/// Installs what is lacking, or says how to. Returns the packages it installed. Installs nothing while something else is
/// in the way, and then names all of it.
pub fn provide(
    layout: &Layout,
    host: &mut dyn Host,
    lacks: Vec<Lack>,
    with_packages: bool,
    mut in_the_way: Vec<String>,
) -> Result<Vec<&'static str>> {
    if !in_the_way.is_empty() {
        if !with_packages && let Err(lacking) = provide(layout, host, lacks, false, Vec::new()) {
            in_the_way.push(lacking.message);
        }
        return Err(Failure::refused(in_the_way.join("\n")));
    }
    if lacks.is_empty() {
        return Ok(Vec::new());
    }
    let lacking = lacking(layout, &lacks);
    let names: Vec<&str> = lacks.iter().map(|lack| lack.name).collect();
    let names = names.join(", ");
    let packages: Vec<&'static str> = lacks.into_iter().flat_map(|lack| lack.packages).collect();
    let Some(packager) = of(layout).filter(|_| !packages.is_empty()) else {
        return Err(Failure::refused(lacking));
    };
    if !with_packages {
        return Err(Failure::refused(format!(
            "{lacking}\nor add --with-packages to have it done"
        )));
    }
    let command: Vec<&str> = packager.command.iter().chain(&packages).copied().collect();
    say("packages", packages.join(" "));
    if let Some(refresh) = packager.refresh {
        // One source that does not answer fails this, and the package may well be in another.
        host.run(refresh);
    }
    let ran = host.run(&command);
    if !ran.ok {
        return Err(Failure::refused(format!(
            "the package manager did not install {names}. If it names a conflict with an installed package, such as Docker's, that is for you to resolve; no package was replaced:\n{}",
            tail(&ran.out, 12)
        )));
    }
    Ok(packages)
}
