//! What this machine must have before anything on it changes.

use std::{fs, path::Path};

use super::{ACCOUNT, Failure, Host, Layout, Result, State, remove, say, tail};

/// What the checks found, for the installer and for the operator to read.
pub struct Machine {
    pub kvm: bool,
    /// Packages the operator let this run install.
    pub installed: Vec<&'static str>,
}

/// A package manager and what it calls the packages a worker needs.
struct Packager {
    command: &'static [&'static str],
    podman: &'static [&'static str],
    uidmap: &'static str,
    user_bus: &'static str,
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
            command: &["apt-get", "install", "--yes", "--no-remove"],
            podman: &["podman"],
            uidmap: "uidmap",
            user_bus: "dbus-user-session",
        })
    } else if is(&["fedora", "rhel", "centos"]) {
        Some(Packager {
            command: &["dnf", "install", "--assumeyes"],
            podman: &["podman"],
            uidmap: "shadow-utils",
            user_bus: "dbus-broker",
        })
    } else if is(&["suse", "opensuse"]) {
        Some(Packager {
            command: &[
                "zypper",
                "--non-interactive",
                "install",
                "--no-force-resolution",
            ],
            podman: &["podman"],
            uidmap: "shadow",
            user_bus: "dbus-1",
        })
    } else if is(&["arch"]) {
        Some(Packager {
            command: &["pacman", "-S", "--needed", "--noconfirm"],
            podman: &["podman", "crun"],
            uidmap: "shadow",
            user_bus: "dbus",
        })
    } else {
        None
    }
}

fn read(layout: &Layout, path: &str) -> String {
    fs::read_to_string(layout.root.join(path)).unwrap_or_default()
}

/// Whether a directory of the usual search path holds `tool`.
fn has(layout: &Layout, tool: &str) -> bool {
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

fn podman_version(host: &mut dyn Host) -> Option<(u32, String)> {
    let out = host.run(&["podman", "--version"]).out;
    let version = out
        .split_whitespace()
        .find(|word| word.contains('.') && word.starts_with(|c: char| c.is_ascii_digit()))?;
    let major = version.split('.').next()?.parse().ok()?;
    Some((major, version.to_owned()))
}

/// Judges the machine and prints the line that sums it up. Installs missing packages only with `with_packages`.
pub fn check(layout: &Layout, host: &mut dyn Host, with_packages: bool) -> Result<Machine> {
    let refuse = |why: String| Err(Failure::refused(why));
    if !layout.root.join("run/systemd/system").is_dir() {
        return refuse(
            "this machine does not run systemd, which the worker's service needs".into(),
        );
    }
    if !layout
        .root
        .join("sys/fs/cgroup/cgroup.controllers")
        .is_file()
    {
        return refuse(
            "this machine runs cgroup v1; the limits of a job need cgroup v2 (boot with systemd.unified_cgroup_hierarchy=1)"
                .into(),
        );
    }
    for (path, setting) in [
        (
            "proc/sys/user/max_user_namespaces",
            "user.max_user_namespaces",
        ),
        (
            "proc/sys/kernel/unprivileged_userns_clone",
            "kernel.unprivileged_userns_clone",
        ),
    ] {
        if read(layout, path).trim() == "0" {
            return refuse(format!(
                "user namespaces are switched off ({setting} is 0), and rootless Podman needs them"
            ));
        }
    }
    leftovers(layout, host)?;

    let os_release = read(layout, "etc/os-release");
    let packager = packager(&os_release);
    let mut missing: Vec<&'static str> = Vec::new();
    let mut names = Vec::new();
    let packages = |select: fn(&Packager) -> Vec<&'static str>| {
        packager.as_ref().map(select).unwrap_or_default()
    };
    if !has(layout, "podman") {
        names.push("Podman");
        missing.extend(packages(|p| p.podman.to_vec()));
    }
    if !has(layout, "newuidmap") || !has(layout, "newgidmap") {
        names.push("newuidmap");
        missing.extend(packages(|p| vec![p.uidmap]));
    }
    if ![
        "usr/lib/systemd/user",
        "lib/systemd/user",
        "etc/systemd/user",
    ]
    .iter()
    .any(|dir| layout.root.join(dir).join("dbus.socket").exists())
    {
        names.push("the D-Bus user session");
        missing.extend(packages(|p| vec![p.user_bus]));
    }
    if !names.is_empty() {
        let names = names.join(", ");
        let Some(packager) = packager.filter(|_| !missing.is_empty()) else {
            return refuse(format!(
                "this machine lacks {names}; install it with the distribution's packages, then run the same command again"
            ));
        };
        let command: Vec<&str> = packager.command.iter().chain(&missing).copied().collect();
        if !with_packages {
            return refuse(format!(
                "this machine lacks {names}. Install it and run the same command again:\n  {}\nor add --with-packages to have it done",
                command.join(" ")
            ));
        }
        say("packages", missing.join(" "));
        let ran = host.run(&command);
        if !ran.ok {
            return refuse(format!(
                "the package manager did not install {names}. If it names a conflict with an installed package, such as Docker's, that is for you to resolve; no package was replaced:\n{}",
                tail(&ran.out, 12)
            ));
        }
    }
    let podman = match podman_version(host) {
        Some((major, version)) if major >= 4 => version,
        Some((_, version)) => {
            return refuse(format!(
                "Podman 4 or newer is needed, and this is {version}"
            ));
        }
        None => return refuse("`podman --version` does not work on this machine".into()),
    };
    let kvm = layout.root.join("dev/kvm").exists();
    let pretty = os_release
        .lines()
        .find_map(|line| line.strip_prefix("PRETTY_NAME="))
        .map_or("Linux", |name| name.trim_matches('"'));
    say(
        "checked",
        format_args!(
            "{pretty}, {}, Podman {podman}, cgroup v2, {}",
            std::env::consts::ARCH,
            if kvm { "KVM available" } else { "no KVM" }
        ),
    );
    Ok(Machine {
        kvm,
        installed: missing,
    })
}

/// Refuses a machine that has a worker, and clears what an unfinished run left.
fn leftovers(layout: &Layout, host: &mut dyn Host) -> Result<()> {
    if let Some(state) = State::load(layout)? {
        if state.get(State::COMPLETE).is_some() {
            return Err(Failure::refused(
                "a worker is installed here already. Upgrade it with `sentinel-worker upgrade`, or remove it first with `sentinel-worker uninstall`",
            ));
        }
        say("cleaning", "an unfinished installation of an earlier run");
        remove::everything(layout, host, &state, false)?;
    }
    if host.run(&["getent", "passwd", ACCOUNT]).ok {
        return Err(Failure::refused(format!(
            "an account named {ACCOUNT} exists that this installer did not create; remove it first with `userdel {ACCOUNT}` if nothing uses it"
        )));
    }
    let unit = layout.unit();
    for path in [
        &layout.prefix,
        &layout.conf,
        &layout.data,
        &unit,
        &layout.command,
    ] {
        if path.symlink_metadata().is_ok() {
            return Err(Failure::refused(format!(
                "{path} exists, but no installation record does. It may hold the identity of a worker that was removed; delete it first with `rm -r {path}`",
                path = path.display()
            )));
        }
    }
    Ok(())
}

/// The group that may open `/dev/kvm`, unless everybody or only root may.
pub fn kvm_group(device: &Path, host: &mut dyn Host) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(device).ok()?;
    if meta.mode() & 0o006 == 0o006 || meta.mode() & 0o060 != 0o060 || meta.gid() == 0 {
        return None;
    }
    let entry = host.run(&["getent", "group", &meta.gid().to_string()]);
    entry
        .ok
        .then(|| entry.out.split(':').next().map(str::to_owned))
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::{super::testing::Fake, *};

    fn write(root: &Path, path: &str, text: &str) {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// A machine every check passes on.
    fn machine() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("run/systemd/system")).unwrap();
        for (path, text) in [
            ("sys/fs/cgroup/cgroup.controllers", "cpu memory\n"),
            ("proc/sys/user/max_user_namespaces", "12345\n"),
            ("etc/os-release", "ID=debian\nPRETTY_NAME=\"Debian 12\"\n"),
            ("usr/bin/podman", ""),
            ("usr/bin/newuidmap", ""),
            ("usr/bin/newgidmap", ""),
            ("usr/lib/systemd/user/dbus.socket", ""),
        ] {
            write(root, path, text);
        }
        dir
    }

    fn fake() -> Fake {
        Fake::default()
            .answer("podman --version", true, "podman version 4.9.3\n")
            .answer("getent passwd", false, "")
    }

    fn refusal(dir: &tempfile::TempDir, host: &mut Fake, with_packages: bool) -> String {
        let failure = check(&Layout::under(dir.path()), host, with_packages)
            .err()
            .expect("a refusal");
        assert_eq!(failure.code, 2, "{}", failure.message);
        failure.message
    }

    #[test]
    fn a_machine_that_has_everything_passes() {
        let dir = machine();
        let found = check(&Layout::under(dir.path()), &mut fake(), false)
            .map_err(|f| f.message)
            .unwrap();
        assert!(!found.kvm && found.installed.is_empty());
    }

    #[test]
    fn what_cannot_work_is_refused_with_its_reason() {
        type Change = fn(&Path);
        let cases: [(Change, &str); 5] = [
            (
                |r| fs::remove_dir_all(r.join("run/systemd")).unwrap(),
                "systemd",
            ),
            (
                |r| fs::remove_file(r.join("sys/fs/cgroup/cgroup.controllers")).unwrap(),
                "cgroup v1",
            ),
            (
                |r| write(r, "proc/sys/user/max_user_namespaces", "0\n"),
                "user.max_user_namespaces",
            ),
            (
                |r| write(r, "etc/sentinel-worker/worker.toml", ""),
                "etc/sentinel-worker exists",
            ),
            (
                |r| write(r, "opt/sentinel-worker/install.state", "complete=1\n"),
                "sentinel-worker upgrade",
            ),
        ];
        for (change, reason) in cases {
            let dir = machine();
            change(dir.path());
            let message = refusal(&dir, &mut fake(), false);
            assert!(message.contains(reason), "{reason}: {message}");
        }
        let old = Fake::default()
            .answer("podman --version", true, "podman version 3.4.2")
            .answer("getent passwd", false, "");
        assert!(refusal(&machine(), &mut { old }, false).contains("3.4.2"));
        let foreign = Fake::default().answer("getent passwd", true, "sentinel-worker:x:998:");
        assert!(refusal(&machine(), &mut { foreign }, false).contains("did not create"));
    }

    #[test]
    fn missing_packages_are_named_for_the_distribution_and_installed_only_on_request() {
        for (os, command) in [
            (
                "ID=ubuntu\nID_LIKE=debian\n",
                "apt-get install --yes --no-remove podman uidmap",
            ),
            (
                "ID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\n",
                "dnf install --assumeyes podman shadow-utils",
            ),
        ] {
            let dir = machine();
            write(dir.path(), "etc/os-release", os);
            for tool in ["podman", "newuidmap"] {
                fs::remove_file(dir.path().join("usr/bin").join(tool)).unwrap();
            }
            let mut host = fake();
            let message = refusal(&dir, &mut host, false);
            assert!(message.contains(command), "{message}");
            assert!(!host.did(command));

            let mut host = fake();
            let found = check(&Layout::under(dir.path()), &mut host, true)
                .map_err(|f| f.message)
                .unwrap();
            assert!(host.did(command));
            assert_eq!(found.installed[0], "podman");

            let mut host = fake().answer(command, false, "podman : Conflicts: containerd.io");
            assert!(refusal(&dir, &mut host, true).contains("containerd.io"));
        }
        let dir = machine();
        write(dir.path(), "etc/os-release", "ID=nixos\n");
        fs::remove_file(dir.path().join("usr/bin/podman")).unwrap();
        assert!(refusal(&dir, &mut fake(), true).contains("lacks Podman"));
    }

    #[test]
    fn an_unfinished_installation_is_cleared_and_the_checks_go_on() {
        let dir = machine();
        write(
            dir.path(),
            "opt/sentinel-worker/install.state",
            "created_account=1\n",
        );
        write(dir.path(), "var/lib/sentinel-worker/worker.key", "KEY");
        check(&Layout::under(dir.path()), &mut fake(), false)
            .map_err(|f| f.message)
            .unwrap();
        for path in ["opt/sentinel-worker", "var/lib/sentinel-worker"] {
            assert!(!dir.path().join(path).exists(), "{path}");
        }
    }
}
