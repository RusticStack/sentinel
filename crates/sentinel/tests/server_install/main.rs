//! How a machine becomes a controller, from the unpacked package to a running controller and back to nothing.
//!
//! The machine is a throw-away container with a stand-in for systemd that starts the real controller under its real
//! account, from the line in its unit. Node is a stand-in that answers the health check; Caddy is the real one, and
//! judges the configuration it is given. Needs rootless Podman, and network access once to build the image:
//! `SENTINEL_PODMAN_TESTS=1 cargo nextest run -p sentinel --all-features --test server_install --run-ignored only`.

#![cfg(all(target_os = "linux", feature = "server"))]

#[path = "../machine/mod.rs"]
mod machine;

use std::{fs, os::unix::fs::PermissionsExt, path::Path, sync::OnceLock};

use machine::{BASE, Machine, copy_program, podman};

/// Starts and stops what units describe. A unit in `/stub/fails` ends at once; a file `/stub/only-with` names the release
/// that works.
const SYSTEMCTL: &str = r#"#!/bin/bash
echo "systemctl $*" >>/stub/log
units=()
for word in "${@:2}"; do case $word in -*) ;; *) units+=("$word") ;; esac; done
command=$1
[[ $command = disable && " $* " = *" --now "* ]] && command=stop
broken() {
    grep -qx "$1" /stub/fails 2>/dev/null && return
    [ -e /stub/only-with ] && [ "$(readlink /opt/sentinel/current)" != "$(cat /stub/only-with)" ]
}
for unit in "${units[@]}"; do
    file=/etc/systemd/system/$unit pid=/stub/$unit.pid
    alive() { [ -s "$pid" ] && kill -0 "$(cat "$pid")" 2>/dev/null; }
    case $command in
        start)
            alive && continue
            if broken "$unit"; then echo 'the last words of the service' >"/stub/$unit.log"; : >"$pid"; continue; fi
            account=$(sed -n 's/^User=//p' "$file")
            mapfile -t environment < <(sed -n 's/^Environment=//p' "$file")
            read -ra line < <(sed -n 's/^ExecStart=//p' "$file")
            setsid setpriv --reuid "$account" --regid "$account" --clear-groups \
                env "${environment[@]}" "${line[@]}" >"/stub/$unit.log" 2>&1 </dev/null &
            echo $! >"$pid"
            ;;
        stop)
            alive || { rm -f "$pid"; continue; }
            kill "$(cat "$pid")"
            for _ in $(seq 300); do alive || break; sleep 0.1; done
            rm -f "$pid"
            ;;
        reload-or-restart)
            # Caddy itself, with the configuration the installer left.
            alive && kill "$(cat "$pid")"
            HOME=/stub setsid caddy run --adapter caddyfile --config /etc/caddy/Caddyfile >"/stub/$unit.log" 2>&1 </dev/null &
            echo $! >"$pid"
            ;;
        is-active) exit 3 ;;
        show)
            state=inactive
            if [ -e "$pid" ]; then
                state=active
                if ! alive; then state=failed
                elif [ "$unit" = sentinel-server.service ]; then
                    curl -fsS http://127.0.0.1:7080/api/v1/health >/dev/null 2>&1 || state=activating
                fi
            fi
            printf 'ActiveState=%s\nStatusText=\nNRestarts=0\n' "$state"
            ;;
    esac
done
exit 0
"#;
const JOURNALCTL: &str = "#!/bin/sh\ntail -n 12 \"/stub/$2.log\"\n";
const NODE: &str = r#"#!/usr/bin/perl
use IO::Socket::INET;
my $server = IO::Socket::INET->new(LocalAddr => $ENV{HOST}, LocalPort => $ENV{PORT}, Listen => 5, ReuseAddr => 1) or die;
while (my $client = $server->accept) {
    while (<$client>) { last if /^\r?$/ }
    print $client "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    close $client;
}
"#;
const PATHS: [&str; 10] = [
    "/opt/sentinel",
    "/etc/sentinel",
    "/var/lib/sentinel",
    "/etc/systemd/system/sentinel-server.service",
    "/etc/systemd/system/sentinel-web.service",
    "/etc/systemd/system/sentinel-update.service",
    "/etc/systemd/system/sentinel-update.path",
    "/var/lib/sentinel-update",
    "/usr/local/bin/sentinel",
    "/etc/caddy/sentinel.caddyfile",
];

fn machine() -> Machine {
    static IMAGE: OnceLock<String> = OnceLock::new();
    let image = IMAGE.get_or_init(|| {
        machine::image(
            "sentinel-server-install-test",
            &format!(
                "FROM {BASE}\n\
                 RUN apt-get update && apt-get install -y --no-install-recommends curl git openssh-client caddy libatomic1\n\
                 COPY --chmod=0755 systemctl journalctl /usr/local/bin/\n\
                 RUN mkdir -p /run/systemd/system /etc/systemd/system /stub\n"
            ),
            &[("systemctl", SYSTEMCTL), ("journalctl", JOURNALCTL)],
        )
    });
    // Its own loopback: the addresses of the controller are fixed, and this host may use them.
    let machine = Machine::start(image, "--network=none");
    machine.put_package("one");
    machine
}

impl Machine {
    /// Unpacks a server package at `/stub/<mark>`.
    fn put_package(&self, mark: &str) {
        let dir = tempfile::tempdir().unwrap();
        let package = dir.path().join(mark);
        copy_program(&package.join("bin/sentinel"), mark);
        let write = |path: &str, text: &str, mode: u32| {
            let path = package.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        };
        write("web/server.mjs", "", 0o644);
        write("web/bin/node", NODE, 0o755);
        write("workers/SHA256SUMS", "", 0o644);
        write("BUILD-INFO", mark, 0o644);
        let copied = podman(&[
            "cp",
            &package.display().to_string(),
            &format!("{}:/stub/{mark}", self.id),
        ]);
        assert_eq!(copied.code, Some(0), "{}", copied.text);
    }
}

const INSTALL: &str = "/stub/one/bin/sentinel server install --public-url https://ci.example.com";

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn one_command_makes_a_controller_that_is_set_up_while_it_runs_and_uninstall_leaves_nothing() {
    let machine = machine();
    let before = machine.state();
    let done = machine.sh(&format!("umask 077; {INSTALL} --caddy"));
    assert_eq!(done.code, Some(0), "{}", done.text);
    for line in [
        "checked   ",
        "started   sentinel-server.service",
        "started   sentinel-web.service",
        "proxy     Caddy answers for ci.example.com",
        "setup     https://ci.example.com/setup",
    ] {
        assert!(done.text.contains(line), "{line}: {}", done.text);
    }
    let token = done
        .text
        .lines()
        .find_map(|line| line.strip_prefix("token")?.split_whitespace().next())
        .expect("the setup token");
    assert_eq!(machine.ok("cat /var/lib/sentinel/setup-token"), token);
    let accepted = machine.ok(&format!(
        "curl -sS -o /dev/null -w '%{{http_code}}' -H 'content-type: application/json' \
         -d '{{\"token\":\"{token}\",\"to\":\"nobody\"}}' http://127.0.0.1:7080/api/v1/setup/mail-test"
    ));
    assert_eq!(accepted, "200");

    // Root administers the controller while it runs, up to the first machine's secret.
    machine.ok("printf 'correct horse battery staple' | sentinel admin bootstrap --username root");
    machine.ok("sentinel admin tenant create --slug acme && sentinel admin pool create --name builders --tenant acme");
    let secret = machine.ok("sentinel admin worker enroll --pool builders 2>/dev/null");
    assert!(secret.starts_with("sntl_"), "{secret}");
    // Nothing root did took a file away from the service.
    let foreign = machine.ok("find /var/lib/sentinel ! -user sentinel-server");
    assert_eq!(foreign, "", "{foreign}");

    for account in ["nobody", "sentinel-web"] {
        for private in ["/var/lib/sentinel/master.key", "/etc/sentinel/server.toml"] {
            let read = machine.sh(&format!(
                "setpriv --reuid {account} --regid {account} --clear-groups cat {private}"
            ));
            assert_ne!(read.code, Some(0), "{account} reads {private}");
        }
    }
    let again = machine.sh(INSTALL);
    assert_eq!(again.code, Some(2), "{}", again.text);
    assert!(
        again.text.contains("installed here already"),
        "{}",
        again.text
    );

    let bare = machine.sh("sentinel server uninstall");
    assert_eq!(
        bare.code,
        Some(2),
        "what becomes of the data has to be said"
    );
    let gone = machine.sh("sentinel server uninstall --delete-data");
    assert_eq!(gone.code, Some(0), "{}", gone.text);
    machine.assert_clean(&before, &PATHS);
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn a_failed_or_killed_installation_is_taken_back() {
    let machine = machine();
    let before = machine.state();
    for service in ["sentinel-server.service", "sentinel-web.service"] {
        machine.write("/stub/fails", &format!("{service}\n"));
        let failed = machine.sh(INSTALL);
        assert_eq!(failed.code, Some(1), "{}", failed.text);
        assert!(
            failed.text.contains("the last words of the service"),
            "{}",
            failed.text
        );
        assert!(
            failed.text.contains("What this run created was removed."),
            "{}",
            failed.text
        );
        machine.assert_clean(&before, &PATHS);
    }
    machine.ok("rm /stub/fails");

    machine.ok("setsid perl -MIO::Socket::INET -e 'my $s = IO::Socket::INET->new(LocalAddr => \"127.0.0.1\", LocalPort => 7081, Listen => 1); sleep 600' >/dev/null 2>&1 </dev/null & sleep 1");
    let refused = machine.sh(INSTALL);
    assert_eq!(refused.code, Some(2), "{}", refused.text);
    assert!(refused.text.contains("127.0.0.1:7081"), "{}", refused.text);
    assert_eq!(machine.state(), before);
    machine.ok("pkill perl; sleep 0.2");

    // Killed while it makes an account, which goes on without it; the next run clears what is there and goes on.
    machine.write(
        "/usr/local/sbin/useradd",
        "#!/bin/sh\ntouch /stub/adds\nsleep 2\nexec /usr/sbin/useradd \"$@\"\n",
    );
    machine.ok(&format!(
        "chmod +x /usr/local/sbin/useradd; setsid {INSTALL} >/stub/said 2>&1 </dev/null & \
         for i in $(seq 600); do [ -e /stub/adds ] && break; sleep 0.1; done; pkill -KILL -x sentinel"
    ));
    machine.ok("test -s /opt/sentinel/install.state");
    let done = machine.sh(INSTALL);
    machine.ok("rm /usr/local/sbin/useradd");
    assert_eq!(done.code, Some(0), "{}", done.text);
    assert!(
        done.text.contains("unfinished installation"),
        "{}",
        done.text
    );
    assert!(
        done.text.contains("reverse_proxy 127.0.0.1:7080"),
        "{}",
        done.text
    );
    machine.ok("sentinel server uninstall --delete-data");
    machine.assert_clean(&before, &PATHS);
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn an_upgrade_keeps_the_data_and_goes_back_when_it_does_not_work_and_data_outlives_an_uninstall() {
    let machine = machine();
    let installed = machine.sh(INSTALL);
    assert_eq!(installed.code, Some(0), "{}", installed.text);
    machine.ok("printf 'correct horse battery staple' | sentinel admin bootstrap --username root");
    let admins = || {
        machine
            .ok("sentinel admin status")
            .contains("active super admins: 1")
    };
    let current = || machine.ok("readlink /opt/sentinel/current");
    let first = current();

    let same = machine.sh("sentinel server upgrade");
    assert_eq!(same.code, Some(2), "{}", same.text);
    assert!(same.text.contains("Unpack the package"), "{}", same.text);

    // An installation from before there were units of the updater.
    let units =
        "/etc/systemd/system/sentinel-update.path /etc/systemd/system/sentinel-update.service";
    machine.ok(&format!("rm {units}"));
    machine.put_package("two");
    machine.write("/stub/only-with", first.trim());
    let failed = machine.sh("/stub/two/bin/sentinel server upgrade");
    assert_eq!(failed.code, Some(1), "{}", failed.text);
    assert!(failed.text.contains("runs again"), "{}", failed.text);
    assert_eq!(current(), first);
    assert!(admins());
    assert_eq!(machine.sh(&format!("ls {units}")).code, Some(2));
    machine.ok("rm /stub/only-with; : >/stub/log");

    let done = machine.sh("/stub/two/bin/sentinel server upgrade");
    assert_eq!(done.code, Some(0), "{}", done.text);
    let second = current();
    assert_ne!(second, first);
    assert!(admins());
    machine.ok(&format!("ls {units}"));
    machine.ok("grep -x 'systemctl restart sentinel-update.path' /stub/log");
    machine.ok("sentinel server rollback");
    assert_eq!(current(), first);
    assert!(admins());

    machine.ok("sentinel server uninstall --keep-data");
    let owner = machine.ok("stat -c %U /var/lib/sentinel /var/lib/sentinel/metadata.sqlite");
    assert_eq!(owner, "root\nroot\n");
    let adopted = machine.sh(INSTALL);
    assert_eq!(adopted.code, Some(0), "{}", adopted.text);
    assert!(
        adopted.text.contains("sign in   https://ci.example.com"),
        "{}",
        adopted.text
    );
    assert!(admins());
}

#[test]
#[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
fn root_restores_and_changes_the_key_as_the_owner_of_the_data() {
    let machine = machine();
    let installed = machine.sh(INSTALL);
    assert_eq!(installed.code, Some(0), "{}", installed.text);
    machine.ok("printf 'correct horse battery staple' | sentinel admin bootstrap --username root");
    machine.ok(
        "install -d -m 700 -o sentinel-server -g sentinel-server /srv/backup \
         && sentinel admin backup create --to /srv/backup \
         && systemctl stop sentinel-server.service",
    );
    let foreign = || machine.ok("find /var/lib/sentinel ! -user sentinel-server");

    // The key goes where only root can write.
    machine.ok("install -d -m 700 /root/keys && cp /var/lib/sentinel/master.key /root/keys/now");
    machine.ok("sentinel admin key rotate --backup /root/keys/old");
    machine.ok("cmp /root/keys/old /root/keys/now");
    machine.ok("sentinel admin key reseal --retire --backup /root/keys/both");
    assert_eq!(
        machine.ok("stat -c '%U %a' /root/keys/old /root/keys/both"),
        "root 600\nroot 600\n"
    );
    let inside = machine.sh("sentinel admin key rotate --backup /var/lib/sentinel/old");
    assert_eq!(inside.code, Some(2), "{}", inside.text);
    assert_eq!(foreign(), "");

    // A backup only root can read.
    machine.ok("mkdir /root/backup && mv /srv/backup /root/backup/taken \
         && chown -R root:root /root/backup && chmod -R go= /root/backup");
    let restore = "sentinel admin restore --from /root/backup/taken --key /root/keys/now 2>&1";
    machine.ok("mv /var/lib/sentinel /var/lib/broken && install -d -m 700 /var/lib/sentinel");
    let of_root = machine.sh(restore);
    assert_eq!(of_root.code, Some(2), "{}", of_root.text);
    assert!(of_root.text.contains("belongs to root"), "{}", of_root.text);
    machine.ok("chown sentinel-server:sentinel-server /var/lib/sentinel && chmod o+w /var/lib");
    let exchangeable = machine.sh(restore);
    assert_eq!(exchangeable.code, Some(2), "{}", exchangeable.text);
    assert!(
        exchangeable.text.contains("could be exchanged"),
        "{}",
        exchangeable.text
    );
    machine.ok("chmod o-w /var/lib");
    assert_eq!(machine.ok("ls -A /var/lib/sentinel"), "");

    // The owner cannot have its place taken: what it is not allowed to do, root does not do for it.
    machine.ok("touch /root/target && ln -s /root/target /var/lib/sentinel/master.key");
    machine.ok(restore);
    assert_eq!(machine.ok("cat /root/target"), "");
    assert_eq!(foreign(), "");
    machine.ok("cmp /var/lib/sentinel/master.key /root/keys/now");
    // The stand-in does not wait as systemd does, and a controller that is starting takes no commands.
    machine.ok(
        "systemctl start sentinel-server.service; for i in $(seq 300); do \
         curl -fsS http://127.0.0.1:7080/api/v1/health >/dev/null 2>&1 && exit 0; sleep 0.1; done; exit 1",
    );
    assert!(
        machine
            .ok("sentinel admin status")
            .contains("active super admins: 1")
    );
}

/// The checks nobody asked a machine about.
#[test]
fn the_units_run_what_the_installer_puts_in_place() {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    for (unit, program) in [
        (
            "sentinel-server.service",
            "/opt/sentinel/current/bin/sentinel",
        ),
        ("sentinel-web.service", "/opt/sentinel/current/web/bin/node"),
        (
            "sentinel-update.service",
            "/opt/sentinel/current/bin/sentinel",
        ),
        (
            "sentinel-worker-update.service",
            "/opt/sentinel-worker/current/sentinel",
        ),
    ] {
        let text = fs::read_to_string(examples.join(unit)).unwrap();
        assert!(text.contains(&format!("\nExecStart={program} ")), "{unit}");
    }
}
