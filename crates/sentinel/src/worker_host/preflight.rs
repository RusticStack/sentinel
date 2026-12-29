//! What this machine must have before anything on it changes.

use std::{fs, path::Path};

use crate::{
    cli::JobNetwork,
    host::{
        self, Failure, Host, Layout, Result,
        packages::{self, Lack, Packager},
        say,
    },
};

/// What the checks found, for the installer and for the operator to read.
pub struct Machine {
    pub kvm: bool,
    /// Packages the operator let this run install.
    pub installed: Vec<&'static str>,
}

/// The oldest Podman jobs are tested with.
const PODMAN: (u32, u32) = (4, 9);

/// What `podman --version` prints ("podman version 4.9.4-rhel"), as numbers to compare and as it stands there.
fn podman_version(printed: &str) -> Option<((u32, u32), &str)> {
    let version = printed
        .split_whitespace()
        .find(|word| word.contains('.') && word.starts_with(|c: char| c.is_ascii_digit()))?;
    let mut numbers = version.split('.');
    let number = |part: Option<&str>| part?.parse().ok();
    Some(((number(numbers.next())?, number(numbers.next())?), version))
}

/// What jobs with a network need besides: the tap and the address of a microVM, its rules, and the way out.
pub fn network_lacks(layout: &Layout) -> Vec<Lack> {
    let ip = packages::of(layout).map_or_default(|p| vec![p.ip]);
    [
        ("ip", ip),
        ("nft", vec![Packager::NFTABLES]),
        ("pasta", vec![Packager::PASST]),
    ]
    .into_iter()
    .filter(|(tool, _)| !packages::has(layout, tool))
    .map(|(name, packages)| Lack { name, packages })
    .collect()
}

/// Judges the machine and prints the line that sums it up. Installs missing packages only with `with_packages`.
pub fn check(
    layout: &Layout,
    host: &mut dyn Host,
    network: JobNetwork,
    with_packages: bool,
) -> Result<Machine> {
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
        if packages::read(layout, path).trim() == "0" {
            return refuse(format!(
                "user namespaces are switched off ({setting} is 0), and rootless Podman needs them"
            ));
        }
    }
    let in_the_way = host::leftovers(layout, host, false)?;

    let packager = packages::of(layout);
    let named = |select: fn(&Packager) -> Vec<&'static str>| {
        packager.as_ref().map(select).unwrap_or_default()
    };
    let mut lacks = Vec::new();
    if !packages::has(layout, "podman") {
        lacks.push(Lack {
            name: "Podman",
            packages: named(|p| p.podman.to_vec()),
        });
    }
    if !packages::has(layout, "newuidmap") || !packages::has(layout, "newgidmap") {
        lacks.push(Lack {
            name: "newuidmap",
            packages: named(|p| vec![p.uidmap]),
        });
    }
    if ![
        "usr/lib/systemd/user",
        "lib/systemd/user",
        "etc/systemd/user",
    ]
    .iter()
    .any(|dir| layout.root.join(dir).join("dbus.socket").exists())
    {
        lacks.push(Lack {
            name: "the D-Bus user session",
            packages: named(|p| vec![p.user_bus]),
        });
    }
    // The worker fetches a job's source itself.
    if !packages::has(layout, "git") {
        lacks.push(Lack {
            name: "git",
            packages: vec![Packager::GIT],
        });
    }
    if !packages::has(layout, "ssh") {
        lacks.push(Lack {
            name: "an SSH client",
            packages: named(|p| vec![p.ssh]),
        });
    }
    if network == JobNetwork::Egress {
        lacks.extend(network_lacks(layout));
    }
    let installed = packages::provide(layout, host, lacks, with_packages, in_the_way)?;
    let printed = host.run(&["podman", "--version"]).out;
    let podman = match podman_version(&printed) {
        Some((numbers, version)) if numbers >= PODMAN => version,
        Some((_, version)) => {
            return refuse(format!(
                "Podman {}.{} or newer is needed, and this is {version}. Debian 13, Ubuntu 24.04, Fedora and Enterprise Linux 9.4 have it, and so have later releases: use one of them, or install a newer Podman and run the same command again",
                PODMAN.0, PODMAN.1
            ));
        }
        None => return refuse("`podman --version` does not work on this machine".into()),
    };
    let kvm = layout.root.join("dev/kvm").exists();
    say(
        "checked",
        format_args!(
            "{}, {}, Podman {podman}, cgroup v2, {}",
            packages::system(layout),
            std::env::consts::ARCH,
            if kvm { "KVM available" } else { "no KVM" }
        ),
    );
    Ok(Machine { kvm, installed })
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
    use super::*;
    use crate::{host::testing::Fake, worker_host::PRODUCT};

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
            ("usr/bin/git", ""),
            ("usr/bin/ssh", ""),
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
        let layout = Layout::under(dir.path(), &PRODUCT);
        let failure = check(&layout, host, JobNetwork::None, with_packages)
            .err()
            .expect("a refusal");
        assert_eq!(failure.code, 2, "{}", failure.message);
        failure.message
    }

    #[test]
    fn a_machine_that_has_everything_passes() {
        let dir = machine();
        let found = check(
            &Layout::under(dir.path(), &PRODUCT),
            &mut fake(),
            JobNetwork::None,
            false,
        )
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
        let foreign = Fake::default().answer("getent passwd", true, "sentinel-worker:x:998:");
        assert!(refusal(&machine(), &mut { foreign }, false).contains("did not create"));
    }

    #[test]
    fn podman_is_judged_by_what_distributions_print() {
        let judge = |printed: &str| {
            let mut host = Fake::default()
                .answer("podman --version", true, printed)
                .answer("getent passwd", false, "");
            let dir = machine();
            let layout = Layout::under(dir.path(), &PRODUCT);
            check(&layout, &mut host, JobNetwork::None, false)
                .map(drop)
                .map_err(|f| f.message)
        };
        for works in [
            "4.9.3",
            "4.9.4-rhel",
            "4.10.0",
            "5.4.2",
            "5.8.0-dev",
            "10.0.1",
        ] {
            judge(&format!("podman version {works}\n")).unwrap();
        }
        // Ubuntu 22.04, Debian 12 and Enterprise Linux 9.2.
        for old in ["3.4.4", "4.3.1", "4.4.1"] {
            let refused = judge(&format!("podman version {old}\n")).unwrap_err();
            assert!(
                refused.contains(&format!(
                    "4.9 or newer is needed, and this is {old}. Debian 13"
                )),
                "{refused}"
            );
        }
        assert!(
            judge("sh: podman: not found\n")
                .unwrap_err()
                .contains("does not work")
        );
    }

    #[test]
    fn missing_packages_are_named_for_the_distribution_and_installed_only_on_request() {
        for (os, refresh, command) in [
            (
                "ID=ubuntu\nID_LIKE=debian\n",
                true,
                "apt-get install --yes --no-remove podman uidmap",
            ),
            (
                "ID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\n",
                false,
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
            assert_eq!(message.contains("apt-get update && "), refresh, "{message}");
            assert!(!host.did(command));

            let mut host = fake();
            let found = check(
                &Layout::under(dir.path(), &PRODUCT),
                &mut host,
                JobNetwork::None,
                true,
            )
            .map_err(|f| f.message)
            .unwrap();
            assert!(host.did(command));
            assert_eq!(host.did("apt-get update"), refresh);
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
    fn what_fetches_the_source_is_asked_for_and_what_the_network_needs_only_with_it() {
        let dir = machine();
        let layout = Layout::under(dir.path(), &PRODUCT);
        for tool in ["git", "ssh"] {
            fs::remove_file(dir.path().join("usr/bin").join(tool)).unwrap();
        }
        let message = refusal(&dir, &mut fake(), false);
        assert!(
            message.contains("--no-remove git openssh-client\n"),
            "{message}"
        );
        let mut host = fake();
        let found = check(&layout, &mut host, JobNetwork::Egress, true)
            .map_err(|f| f.message)
            .unwrap();
        assert_eq!(
            found.installed,
            ["git", "openssh-client", "iproute2", "nftables", "passt"]
        );
    }

    #[test]
    fn an_unfinished_installation_is_cleared_and_the_checks_go_on() {
        let dir = machine();
        write(
            dir.path(),
            "opt/sentinel-worker/install.state",
            "accounts=sentinel-worker\n",
        );
        write(dir.path(), "var/lib/sentinel-worker/worker.key", "KEY");
        check(
            &Layout::under(dir.path(), &PRODUCT),
            &mut fake(),
            JobNetwork::None,
            false,
        )
        .map_err(|f| f.message)
        .unwrap();
        for path in ["opt/sentinel-worker", "var/lib/sentinel-worker"] {
            assert!(!dir.path().join(path).exists(), "{path}");
        }
    }
}
