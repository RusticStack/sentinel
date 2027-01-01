//! How a machine becomes a worker. [`enroll`] is the part without a service; the tests here are
//! the pasted command from end to end: a real controller, its script, its release and the installer in it, on a machine
//! that is a throw-away container.
//!
//! systemd, linger and Podman are stand-ins, since a container has none of them: the service "says" what a test wrote
//! to `/stub/show`. Everything else is the real thing, accounts and subordinate ids included. Needs rootless Podman and
//! network access once, to build the image: `SENTINEL_PODMAN_TESTS=1 cargo nextest run -p sentinel --all-features
//! --test worker_install --run-ignored only`.

#![cfg(all(target_os = "linux", feature = "server", feature = "worker"))]

mod controller;
mod enroll;
#[path = "../machine/mod.rs"]
mod machine;

use std::{fs, path::Path, process::Command, sync::OnceLock};

use controller::{Deployment, deploy};
use machine::{BASE, Machine, copy_program, podman};

const SHELLCHECK: &str = "docker.io/koalaman/shellcheck:v0.10.0";

const SYSTEMCTL: &str = r#"#!/bin/sh
echo "systemctl $*" >>/stub/log
case $1 in
    start)
        [ ! -e /stub/start-fails ] || { echo "Failed to start sentinel-worker.service" >&2; exit 1; }
        ;;
    show) . /stub/show ;;
esac
"#;

const LOGINCTL: &str = r#"#!/bin/sh
echo "loginctl $*" >>/stub/log
bus=/run/user/$(id -u "$2")
case $1 in
    enable-linger)
        [ ! -e /stub/hold ] || { touch /stub/held; sleep 600; }
        [ -e /stub/no-bus ] || { mkdir -p "$bus" && touch "$bus/bus"; }
        ;;
    disable-linger) rm -rf "$bus" ;;
esac
"#;

const PODMAN: &str = "#!/bin/sh\necho 'podman version 5.7.0'\n";
/// A container mounts nothing, and the machine below keeps its disk.
const FALLOCATE: &str = "#!/bin/sh\necho 'not in a container'\nexit 1\n";
const JOURNALCTL: &str = "#!/bin/sh\necho 'the last words of the worker'\n";
const CONNECTED: &str =
    "printf 'ActiveState=active\\nStatusText=connected to it\\nNRestarts=0\\n'\n";
const SETTLED: [&str; 11] = [
    "/opt/sentinel-worker",
    "/var/lib/sentinel-worker.img",
    "/etc/sentinel-worker",
    "/var/lib/sentinel-worker",
    "/etc/systemd/system/sentinel-worker.service",
    "/etc/systemd/system/sentinel-worker-update.service",
    "/etc/systemd/system/sentinel-worker-update.path",
    "/var/lib/sentinel-worker-update",
    "/usr/local/bin/sentinel-worker",
    "/run/user/*/bus",
    "/var/tmp/sentinel-worker.*",
];

/// An image of a machine that has everything a worker needs, stand-ins included.
fn image() -> &'static str {
    static IMAGE: OnceLock<String> = OnceLock::new();
    IMAGE.get_or_init(|| {
        machine::image(
            "sentinel-install-test",
            &format!(
                "FROM {BASE}\n\
                 RUN apt-get update && apt-get install -y --no-install-recommends curl uidmap dbus-user-session git openssh-client iproute2 nftables passt\n\
                 COPY --chmod=0755 systemctl loginctl podman journalctl fallocate /usr/local/bin/\n\
                 RUN mkdir -p /run/systemd/system /etc/systemd/system /stub\n"
            ),
            &[
                ("systemctl", SYSTEMCTL),
                ("loginctl", LOGINCTL),
                ("podman", PODMAN),
                ("journalctl", JOURNALCTL),
                ("fallocate", FALLOCATE),
            ],
        )
    })
}

fn machine() -> Machine {
    let machine = Machine::start(image(), "--network=host");
    machine.write("/stub/show", CONNECTED);
    // A range another account holds.
    machine.ok("echo podman:100000:65536 | tee /etc/subuid >/etc/subgid");
    machine
}

/// A worker release as the packaging makes it, from the binary under test. `mark` tells one from another.
fn release(dir: &Path, mark: &str) -> Vec<u8> {
    let top = dir.join(format!("release-{mark}/sentinel-worker"));
    copy_program(&top.join("bin/sentinel"), mark);
    fs::write(top.join("LICENSE"), "licence\n").unwrap();
    let archive = dir.join(format!("{mark}.tar.gz"));
    let packed = Command::new("tar")
        .args(["--use-compress-program=gzip -1", "-cf"])
        .arg(&archive)
        .arg("-C")
        .arg(top.parent().unwrap())
        .arg("sentinel-worker")
        .status()
        .unwrap();
    assert!(packed.success());
    fs::read(archive).unwrap()
}

struct Site {
    dir: tempfile::TempDir,
    controller: Deployment,
}

fn site(address: Option<&str>) -> Site {
    let dir = tempfile::tempdir().unwrap();
    let controller = deploy(dir.path(), &release(dir.path(), "one"), address);
    Site { dir, controller }
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn the_pasted_command_makes_a_worker_and_uninstall_leaves_nothing() {
    let site = site(None);
    let d = &site.controller;
    let machine = self::machine();
    let before = machine.state();
    let secret = d.secret();
    let done = machine.sh(&format!("umask 077; {}", d.command(&secret)));
    assert_eq!(done.code, Some(0), "{}", done.text);
    for step in [
        "download ",
        "checked ",
        "reach ",
        "enrolled ",
        "started ",
        "connected ",
    ] {
        assert!(done.text.contains(step), "{step}: {}", done.text);
    }
    assert!(!done.text.contains(&secret[5..]));
    assert_eq!(d.workers().len(), 1);
    assert_eq!(d.workers()[0].1, "box");
    // The secret is nowhere on the machine, and other accounts can run the worker and read nothing of it.
    let kept = machine.sh(&format!(
        "grep -rl {} /etc /opt /var /tmp /root /stub",
        &secret[5..]
    ));
    assert_eq!(kept.code, Some(1), "{}", kept.text);
    machine.ok("runuser -u nobody -- sentinel-worker --version");
    for private in [
        "/etc/sentinel-worker/worker.toml",
        "/var/lib/sentinel-worker/worker.key",
    ] {
        let read = machine.sh(&format!("runuser -u nobody -- cat {private}"));
        assert_ne!(read.code, Some(0), "{private}");
    }
    machine.ok("runuser -u sentinel-worker -- cat /var/lib/sentinel-worker/worker.key >/dev/null");
    machine.ok("runuser -u sentinel-worker -- sentinel-worker --check --config /etc/sentinel-worker/worker.toml");
    let config = machine.ok("cat /etc/sentinel-worker/worker.toml");
    assert!(
        config.contains(&d.controller.local_addr().to_string()),
        "{config}"
    );
    let ids = machine.ok("cat /etc/subuid");
    assert!(ids.contains("sentinel-worker:165536:65536"), "{ids}");
    let unit = machine.ok("cat /etc/systemd/system/sentinel-worker.service");
    let uid = machine.ok("id -u sentinel-worker");
    assert!(unit.contains(&format!("/run/user/{}/bus", uid.trim())) && !unit.contains("@UID@"));

    // A second secret is not wasted on a machine that is a worker already.
    let second = d.secret();
    let again = machine.sh(&d.command(&second));
    assert_eq!(again.code, Some(2), "{}", again.text);
    assert!(
        again.text.contains("installed here already"),
        "{}",
        again.text
    );
    assert!(d.unspent(&second));

    // Unless it says something else about the network of jobs, which the owner may change at any time.
    let hint = "To allow it: sudo sentinel-worker job-network egress --with-packages";
    assert!(done.text.contains(hint), "{}", done.text);
    assert!(config.contains("job_network = \"none\""), "{config}");
    let network = |to: &str| {
        machine.ok(&format!(
            "grep -qx 'job_network = \"{to}\"' /etc/sentinel-worker/worker.toml"
        ));
        machine.ok("runuser -u sentinel-worker -- sentinel-worker --check --config /etc/sentinel-worker/worker.toml");
    };
    let command = d.command(&second);
    let changed = machine.sh(&command.replace("install ", "install --job-network egress "));
    assert_eq!(changed.code, Some(0), "{}", changed.text);
    assert!(
        changed.text.contains("from \"none\" to \"egress\""),
        "{}",
        changed.text
    );
    assert!(d.unspent(&second));
    network("egress");
    machine.ok("sentinel-worker job-network none");
    network("none");

    let gone = machine.sh("sentinel-worker uninstall");
    assert_eq!(gone.code, Some(0), "{}", gone.text);
    assert!(
        gone.text.contains(&d.workers()[0].0.to_string()),
        "{}",
        gone.text
    );
    machine.assert_clean(&before, &SETTLED);
}

/// Everything that can be known before the machine changes is refused with the secret unspent.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_machine_or_path_that_cannot_work_is_refused_untouched() {
    let site_ = site(None);
    let d = &site_.controller;
    // (what is wrong, how to make it so, how to undo it, what the operator reads)
    let cases = [
        (
            "no systemd",
            "mv /run/systemd /stub/x",
            "mv /stub/x /run/systemd",
            "does not run systemd",
        ),
        (
            "no newuidmap",
            "mv /usr/bin/newuidmap /stub/x",
            "mv /stub/x /usr/bin/newuidmap",
            "apt-get install --yes --no-remove uidmap",
        ),
        (
            "old Podman",
            "cp /usr/local/bin/podman /stub/x; printf '#!/bin/sh\\necho podman version 3.4.4\\n' >/usr/local/bin/podman",
            "cp /stub/x /usr/local/bin/podman",
            "Podman 4.9 or newer",
        ),
        (
            "a foreign account",
            "useradd sentinel-worker",
            "userdel sentinel-worker",
            "userdel sentinel-worker",
        ),
        (
            "a leftover identity",
            "mkdir /var/lib/sentinel-worker",
            "rmdir /var/lib/sentinel-worker",
            "rm -r /var/lib/sentinel-worker",
        ),
    ];
    let machine = self::machine();
    let secret = d.secret();
    for (what, make, unmake, reason) in cases {
        machine.ok(make);
        let before = machine.state();
        let refused = machine.sh(&d.command(&secret).replace(" --with-packages", ""));
        assert_eq!(refused.code, Some(2), "{what}: {}", refused.text);
        assert!(refused.text.contains(reason), "{what}: {}", refused.text);
        assert_eq!(machine.state(), before, "{what}");
        assert!(d.unspent(&secret), "{what}");
        machine.ok(unmake);
    }

    let before = machine.state();
    // An altered script, and one cut short, do nothing.
    let altered = d.command(&secret).replacen("  $f", "0  $f", 1);
    assert_ne!(machine.sh(&altered).code, Some(0));
    let url = format!("{}/api/v1/worker/install.sh", d.url);
    let cut = machine.sh(&format!(
        "curl -fsS {url} | head -c 3000 | sh -s install </dev/null"
    ));
    assert!(!cut.text.contains("download"), "{}", cut.text);
    // Not root.
    let user = machine.sh(&d.command(&secret).replace(
        "$(command -v sudo) sh",
        "chmod 644 $f && runuser -u nobody -- sh",
    ));
    assert_eq!(user.code, Some(2), "{}", user.text);
    assert!(user.text.contains("as root"), "{}", user.text);
    // An archive that is not the one the script names.
    let archive = site_
        .dir
        .path()
        .join("workers")
        .join(sentinel_api::archive_name(std::env::consts::ARCH));
    let good = fs::read(&archive).unwrap();
    fs::write(&archive, b"other bytes").unwrap();
    let wrong = machine.sh(&d.command(&secret));
    assert_eq!(wrong.code, Some(2), "{}", wrong.text);
    assert!(
        wrong.text.contains("does not match the published digest"),
        "{}",
        wrong.text
    );
    fs::write(&archive, good).unwrap();
    // A secret nobody issued.
    let foreign = machine.sh(&d.command(&format!("sntl_{}", "ab".repeat(32))));
    assert_eq!(foreign.code, Some(2), "{}", foreign.text);
    assert!(foreign.text.contains("already used"), "{}", foreign.text);
    assert_eq!(machine.state(), before);
    assert!(d.unspent(&secret));
    assert!(d.workers().is_empty());

    // A link that cannot be reached from here.
    for (address, reason) in [
        ("127.0.0.1:1", "Open TCP 1 on the controller's firewall"),
        ("10.255.255.1:1", "join this machine to it first"),
        (
            "no-such-host.invalid:7443",
            "cannot resolve no-such-host.invalid",
        ),
    ] {
        let site = site(Some(address));
        let secret = site.controller.secret();
        let refused = machine.sh(&site.controller.command(&secret));
        assert_eq!(refused.code, Some(2), "{address}: {}", refused.text);
        assert!(refused.text.contains(reason), "{address}: {}", refused.text);
        assert!(site.controller.unspent(&secret), "{address}");
        assert_eq!(machine.state(), before, "{address}");
    }
}

/// A failure after the first change takes everything back, before and after the secret was spent.
#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_failed_installation_is_taken_back() {
    let site = site(None);
    let d = &site.controller;
    let machine = self::machine();
    let before = machine.state();

    let secret = d.secret();
    machine.ok("touch /stub/no-bus");
    let failed = machine.sh(&d.command(&secret));
    assert_eq!(failed.code, Some(1), "{}", failed.text);
    assert!(failed.text.contains("user manager"), "{}", failed.text);
    assert!(d.unspent(&secret));
    machine.assert_clean(&before, &SETTLED);
    machine.ok("rm /stub/no-bus");

    machine.ok("touch /stub/start-fails");
    let failed = machine.sh(&d.command(&secret));
    assert_eq!(failed.code, Some(1), "{}", failed.text);
    let (id, _) = d.workers().remove(0);
    assert!(
        failed.text.contains(&format!("enrolled worker {id}")),
        "{}",
        failed.text
    );
    assert!(!d.unspent(&secret));
    machine.assert_clean(&before, &SETTLED);
    machine.ok("rm /stub/start-fails");

    // It starts and ends again: the operator reads its last words.
    machine.write(
        "/stub/show",
        "printf 'ActiveState=activating\\nStatusText=\\nNRestarts=2\\n'\n",
    );
    let failed = machine.sh(&d.command(&d.secret()));
    assert_eq!(failed.code, Some(1), "{}", failed.text);
    assert!(
        failed.text.contains("the last words of the worker"),
        "{}",
        failed.text
    );
    machine.assert_clean(&before, &SETTLED);

    // It runs and no job could: it stays, and is not called a success.
    machine.write(
        "/stub/show",
        "printf 'ActiveState=activating\\nStatusText=cannot run jobs: no overlay\\nNRestarts=0\\n'\n",
    );
    let kept = machine.sh(&d.command(&d.secret()));
    assert_eq!(kept.code, Some(4), "{}", kept.text);
    assert!(
        kept.text.contains("cannot run jobs: no overlay"),
        "{}",
        kept.text
    );
    machine.ok("test -e /etc/systemd/system/sentinel-worker.service");
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn an_interrupted_installation_is_cleared_by_itself_or_by_the_next_run() {
    let site = site(None);
    let d = &site.controller;
    for signal in ["INT", "KILL"] {
        let machine = self::machine();
        let before = machine.state();
        let secret = d.secret();
        machine.write("/stub/command", &d.command(&secret));
        machine.ok("touch /stub/hold; setsid sh /stub/command >/stub/said 2>&1 &");
        machine.ok("for i in $(seq 600); do [ -e /stub/held ] && exit 0; sleep 0.1; done; cat /stub/said; exit 1");
        let stop = format!(
            "rm /stub/hold; pkill -{signal} -f '^/var/tmp/.*/sentinel worker install'; pkill -x sleep; \
             for i in $(seq 300); do pgrep -f '^/var/tmp/.*/sentinel worker install' >/dev/null || exit 0; sleep 0.1; done; exit 1"
        );
        let stopped = machine.sh(&stop);
        assert_eq!(stopped.code, Some(0), "{signal}: {}", stopped.text);
        assert!(d.unspent(&secret), "{signal}");
        if signal == "INT" {
            machine.ok("for i in $(seq 100); do pgrep -f '[/]stub/command' >/dev/null || exit 0; sleep 0.1; done; exit 1");
            machine.assert_clean(&before, &SETTLED);
            continue;
        }
        machine.ok("test -s /opt/sentinel-worker/install.state");
        let done = machine.sh(&d.command(&secret));
        assert_eq!(done.code, Some(0), "{}", done.text);
        assert!(
            done.text.contains("unfinished installation"),
            "{}",
            done.text
        );
        machine.ok("sentinel-worker uninstall");
        machine.ok("rm -rf /var/tmp/sentinel-worker.*");
        machine.assert_clean(&before, &SETTLED);
    }
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn an_upgrade_that_works_can_be_rolled_back_and_one_that_does_not_is() {
    let site = site(None);
    let machine = self::machine();
    let installed = machine.sh(&site.controller.command(&site.controller.secret()));
    assert_eq!(installed.code, Some(0), "{}", installed.text);
    let current = || machine.ok("readlink /opt/sentinel-worker/current");
    let first = current();

    // The controller has the same version, so nothing is fetched.
    let same = machine.sh("sentinel-worker upgrade");
    assert_eq!(same.code, Some(0), "{}", same.text);
    assert_eq!(current(), first);

    // The script upgrades to whatever its controller serves.
    let next = tempfile::tempdir().unwrap();
    let newer = deploy(next.path(), &release(next.path(), "two"), None);
    let upgrade = format!(
        "curl -fsS {}/api/v1/worker/install.sh | sh -s upgrade",
        newer.url
    );
    machine.write(
        "/stub/show",
        &format!(
            "case $(readlink /opt/sentinel-worker/current) in {}) {} ;; *) printf 'ActiveState=failed\\n' ;; esac\n",
            first.trim(),
            CONNECTED.trim()
        ),
    );
    let failed = machine.sh(&upgrade);
    assert_eq!(failed.code, Some(1), "{}", failed.text);
    assert!(failed.text.contains("runs again"), "{}", failed.text);
    assert_eq!(current(), first);
    assert_eq!(
        machine
            .ok("ls /opt/sentinel-worker/releases | wc -l")
            .trim(),
        "1"
    );

    machine.write("/stub/show", CONNECTED);
    let done = machine.sh(&upgrade);
    assert_eq!(done.code, Some(0), "{}", done.text);
    let second = current();
    assert_ne!(second, first);
    machine.ok("sentinel-worker rollback");
    assert_eq!(current(), first);
    machine.ok("sentinel-worker rollback");
    assert_eq!(current(), second);
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn the_install_script_passes_shellcheck() {
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../sentinel-api/src/worker_install.sh");
    let mount = format!(
        "{}:/install.sh:ro",
        script.canonicalize().unwrap().display()
    );
    let checked = podman(&[
        "run",
        "--rm",
        "--network=none",
        "--volume",
        &mount,
        SHELLCHECK,
        "--shell=sh",
        "/install.sh",
    ]);
    assert_eq!(checked.code, Some(0), "{}", checked.text);
}
