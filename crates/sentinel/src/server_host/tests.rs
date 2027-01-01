use std::collections::BTreeMap;

use super::*;
use crate::host::{staged, testing::Fake};

fn write(root: &Path, path: &str, text: &str) {
    let path = root.join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// A machine every check passes on, and an unpacked package beside it.
fn machine() -> (tempfile::TempDir, Layout, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("machine");
    fs::create_dir_all(root.join("run/systemd/system")).unwrap();
    fs::create_dir_all(root.join("etc/systemd/system")).unwrap();
    fs::create_dir_all(root.join("opt")).unwrap();
    fs::create_dir_all(root.join("var/lib")).unwrap();
    fs::create_dir_all(root.join("usr/local/bin")).unwrap();
    for (path, text) in [
        ("etc/os-release", "ID=debian\nPRETTY_NAME=\"Debian 13\"\n"),
        ("etc/caddy/Caddyfile", "old.example.com {\n}\n"),
        ("usr/bin/git", ""),
        ("usr/bin/ssh", ""),
        ("usr/lib/libatomic.so.1", ""),
        ("usr/bin/caddy", ""),
    ] {
        write(&root, path, text);
    }
    let layout = Layout::under(&root, &PRODUCT);
    let source = package(dir.path(), "one");
    (dir, layout, source)
}

fn package(dir: &Path, mark: &str) -> PathBuf {
    let source = dir.join(mark);
    for (path, text) in [
        ("bin/sentinel", mark),
        ("web/server.mjs", "web"),
        ("web/bin/node", "node"),
        ("workers/SHA256SUMS", ""),
    ] {
        write(&source, path, text);
    }
    std::os::unix::fs::symlink("server.mjs", source.join("web/link")).unwrap();
    source
}

const ACTIVE: &str = "ActiveState=active\nStatusText=serving\nNRestarts=0\n";

fn up() -> Fake {
    // SAFETY: neither call has preconditions or can fail.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    // Caddy runs already.
    let machine = Fake {
        taken: vec![443],
        ..Fake::default()
    };
    machine
        .answer("getent passwd", false, "")
        .answer("id -u", true, &format!("{uid}\n"))
        .answer("id -g", true, &format!("{gid}\n"))
        .answer("systemctl show", true, ACTIVE)
}

fn args(caddy: bool) -> ServerInstallArgs {
    ServerInstallArgs {
        public_url: "https://ci.example.com".into(),
        listen: "0.0.0.0:7443".parse().unwrap(),
        caddy,
        with_packages: false,
    }
}

/// Every path under a directory with what it holds.
fn state(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut todo = vec![root.to_owned()];
    while let Some(dir) = todo.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let kind = fs::symlink_metadata(&path).unwrap();
            if kind.is_dir() {
                todo.push(path.clone());
            }
            found.insert(path.clone(), fs::read(&path).unwrap_or_default());
        }
    }
    found
}

fn ok<T>(result: Result<T>) -> T {
    result.map_err(|failure| failure.message).unwrap()
}

#[test]
fn an_installation_that_fails_or_is_interrupted_at_any_step_leaves_nothing() {
    for stop in [
        (|host: &mut Fake, n| host.fail_at = Some(n)) as fn(&mut Fake, usize),
        |host, n| host.interrupt_after = Some(n),
    ] {
        let mut step = 0;
        loop {
            let (_dir, layout, source) = machine();
            let before = state(&layout.root);
            let mut host = up();
            stop(&mut host, step);
            let done = install(&layout, &mut host, &source, &args(true));
            if done.is_ok() && host.ran.len() <= step {
                break;
            }
            step += 1;
            // Some commands may fail: a check whose answer is no, or a wait that is over before the signal.
            if done.is_ok() {
                continue;
            }
            assert_eq!(state(&layout.root), before, "after {:?}", host.ran.last());
        }
        assert!(step > 12, "only {step} steps were tried");
    }
}

#[test]
fn an_installation_is_complete_and_uninstall_takes_all_of_it_away() {
    let (_dir, layout, source) = machine();
    let before = state(&layout.root);
    let mut host = up();
    ok(install(&layout, &mut host, &source, &args(true)));
    let text = fs::read_to_string(config(&layout)).unwrap();
    assert!(
        text.contains("public_url = \"https://ci.example.com\"\n"),
        "{text}"
    );
    for service in PRODUCT.services {
        assert!(layout.unit(service).exists(), "{service}");
    }
    let web = layout.prefix.join("current/web/link");
    assert_eq!(
        fs::read_to_string(web).unwrap(),
        "web",
        "links inside a release stay links"
    );
    let caddy = fs::read_to_string(layout.root.join("etc/caddy/Caddyfile")).unwrap();
    assert_eq!(caddy, "old.example.com {\n}\nimport sentinel.caddyfile\n");
    let nginx = fs::read_to_string(layout.conf.join("proxy/nginx.conf")).unwrap();
    assert!(nginx.contains("server_name ci.example.com;"), "{nginx}");
    let coolify =
        |name: &str| fs::read_to_string(layout.conf.join("proxy/coolify").join(name)).unwrap();
    let (traefik, caddy) = (coolify("sentinel.yaml"), coolify("sentinel.caddy"));
    let socket = coolify("sentinel-bridge@.socket");
    let listens = socket.split_once("ListenStream=").unwrap().1;
    let gateway = listens.split_once(':').unwrap().0;
    for port in [7080, 7081] {
        assert!(
            traefik.contains(&format!("url: http://{gateway}:{port}")),
            "{traefik}"
        );
        assert!(
            caddy.contains(&format!("reverse_proxy {gateway}:{port}")),
            "{caddy}"
        );
    }
    assert!(!caddy.contains("127.0.0.1"), "{caddy}");

    let again = install(&layout, &mut up(), &source, &args(true)).unwrap_err();
    assert_eq!(again.code, 2);
    assert!(
        again.message.contains("sentinel server upgrade"),
        "{}",
        again.message
    );

    // What a power cut leaves while a file is replaced.
    for path in [
        layout.unit(PRODUCT.services[0]),
        layout.root.join("etc/caddy/sentinel.caddyfile"),
    ] {
        fs::write(staged(&path), "half").unwrap();
    }
    ok(uninstall(&layout, &mut up(), false));
    assert_eq!(state(&layout.root), before);
}

#[test]
fn an_installation_does_not_say_that_caddy_answers_when_it_does_not_run() {
    // Fedora 45, where SELinux does not know Caddy's port: systemd takes the start for a success, and Caddy is gone.
    let said = "listen tcp 127.0.0.1:2019: bind: permission denied";
    let ended = ("systemctl show caddy", true, "ActiveState=failed\n".into());
    for (answers, reason) in [(vec![ended], said), (vec![], "does not listen on port 443")] {
        let (_dir, layout, source) = machine();
        let before = state(&layout.root);
        let mut host = up().answer("journalctl --unit caddy", true, said);
        host.answers.splice(0..0, answers);
        host.taken.clear();
        let failed = install(&layout, &mut host, &source, &args(true)).unwrap_err();
        assert_eq!(failed.code, 1, "{}", failed.message);
        assert!(failed.message.contains(reason), "{}", failed.message);
        assert_eq!(state(&layout.root), before);
    }
}

#[test]
fn selinux_is_told_of_caddys_port_before_caddy_starts() {
    let (_dir, layout, source) = machine();
    write(&layout.root, "etc/os-release", "ID=fedora\n");
    write(&layout.root, "sys/fs/selinux/enforce", "1");
    let stopped = || {
        let mut host = up().answer("systemctl is-active --quiet caddy", false, "");
        host.taken.clear();
        host
    };
    let refused = install(&layout, &mut stopped(), &source, &args(true)).unwrap_err();
    assert!(
        refused
            .message
            .contains("dnf install --assumeyes policycoreutils-python-utils"),
        "{}",
        refused.message
    );
    ok(install(&layout, &mut stopped(), &source, &args(false)));
    ok(uninstall(&layout, &mut up(), false));

    write(&layout.root, "usr/sbin/semanage", "");
    let mut host = up();
    ok(install(&layout, &mut host, &source, &args(true)));
    let at = |command: &str| host.ran.iter().position(|ran| ran.starts_with(command));
    let told = at("semanage port --add --type http_port_t --proto tcp 2019");
    assert!(told.is_some() && told < at("systemctl reload-or-restart caddy"));
}

#[test]
fn data_that_is_there_is_taken_over_and_survives_a_failure_and_an_uninstall() {
    let (_dir, layout, source) = machine();
    write(&layout.data, "metadata.sqlite", "a database");
    let kept = || fs::read_to_string(layout.data.join("metadata.sqlite")).unwrap();
    let mut host = up();
    host.answers
        .insert(0, ("systemctl start", false, "no".into()));
    assert!(install(&layout, &mut host, &source, &args(false)).is_err());
    assert_eq!(kept(), "a database");
    ok(install(&layout, &mut up(), &source, &args(false)));
    ok(uninstall(&layout, &mut up(), true));
    assert_eq!(kept(), "a database");
    ok(install(&layout, &mut up(), &source, &args(false)));
    ok(uninstall(&layout, &mut up(), false));
    assert!(!layout.data.exists());
}

#[test]
fn what_cannot_work_is_refused_untouched() {
    type Change = fn(&Path, &mut Fake, &mut ServerInstallArgs);
    let cases: [(Change, &str); 9] = [
        (
            |r, _, _| fs::remove_dir_all(r.join("run/systemd")).unwrap(),
            "systemd",
        ),
        (
            |r, _, _| fs::remove_file(r.join("usr/bin/git")).unwrap(),
            "apt-get install --yes --no-remove git",
        ),
        (
            |r, _, _| fs::remove_file(r.join("usr/lib/libatomic.so.1")).unwrap(),
            "apt-get install --yes --no-remove libatomic1",
        ),
        (|_, h, _| h.taken.push(7080), "127.0.0.1:7080"),
        (|_, h, _| h.taken.push(7443), "--listen"),
        (
            |r, _, _| write(r, "etc/sentinel/server.toml", ""),
            "etc/sentinel exists",
        ),
        (
            |_, h, _| {
                h.answers
                    .insert(0, ("getent passwd sentinel-web", true, "x".into()))
            },
            "sentinel-web",
        ),
        (
            |_, _, a| a.public_url = "http://ci.example.com".into(),
            "--public-url",
        ),
        (
            |_, _, a| a.public_url = "https://ci.example.com/sentinel".into(),
            "--public-url",
        ),
    ];
    for (change, reason) in cases {
        let (_dir, layout, source) = machine();
        let (mut host, mut args) = (up(), args(false));
        change(&layout.root, &mut host, &mut args);
        let before = state(&layout.root);
        let refused = install(&layout, &mut host, &source, &args).unwrap_err();
        assert_eq!(refused.code, 2, "{reason}: {}", refused.message);
        assert!(
            refused.message.contains(reason),
            "{reason}: {}",
            refused.message
        );
        assert_eq!(state(&layout.root), before, "{reason}");
    }
}

#[test]
fn a_refusal_names_everything_that_is_in_the_way() {
    for with_packages in [false, true] {
        let (_dir, layout, source) = machine();
        let (mut host, mut args) = (up(), args(false));
        args.with_packages = with_packages;
        for account in PRODUCT.accounts {
            let asked: &'static str = format!("getent passwd {account}").leak();
            host.answers.insert(0, (asked, true, "x".into()));
        }
        host.taken.extend([7080, 7443]);
        write(&layout.root, "etc/sentinel/server.toml", "");
        fs::remove_file(layout.root.join("usr/bin/git")).unwrap();
        let before = state(&layout.root);
        let refused = install(&layout, &mut host, &source, &args).unwrap_err();
        assert_eq!(refused.code, 2);
        for reason in [
            "account named sentinel-server exists",
            "account named sentinel-web exists",
            "etc/sentinel exists",
            "127.0.0.1:7080",
            ":7443",
        ] {
            assert!(
                refused.message.contains(reason),
                "{reason}: {}",
                refused.message
            );
        }
        assert_eq!(refused.message.contains("lacks git"), !with_packages);
        assert_eq!(state(&layout.root), before);
        assert!(
            !host.ran.iter().any(|ran| ran.contains("apt-get")),
            "{:?}",
            host.ran
        );
    }
}

/// The database and the copy an upgrade made of it.
fn migrate(layout: &Layout) {
    write(&layout.data, "metadata.sqlite", "new schema");
    write(&layout.data, "metadata.sqlite-wal", "of the new schema");
    write(&layout.data, "metadata.sqlite.v001", "old schema");
}

const UNREADABLE: &str =
    "{\"newer_database\":true,\"blocking\":[\"needs schema 9\"]}\nerror: 1 blocking finding(s)\n";

#[test]
fn a_check_that_fails_for_another_reason_never_brings_an_old_copy_back() {
    let (dir, layout, source) = machine();
    ok(install(&layout, &mut up(), &source, &args(false)));
    let old = layout.linked("current").unwrap();
    // The copy is of an upgrade long ago.
    migrate(&layout);
    let database = layout.data.join("metadata.sqlite");
    let old_check: &str = format!(
        "runuser -u sentinel-server -- {} admin upgrade check",
        program(&layout, &old)
    )
    .leak();
    for said in [
        "the disk did not answer\n",
        "{\"newer_database\":false,\"blocking\":[\"master.key is missing\"]}\n",
    ] {
        let two = package(dir.path(), "two");
        let mut host = up().answer("journalctl", true, "its last words\n");
        host.answers.insert(0, (old_check, false, said.into()));
        host.answers
            .insert(0, ("systemctl show", true, "ActiveState=failed\n".into()));
        upgrade_to(&layout, &mut host, &two).unwrap_err();
        assert_eq!(layout.linked("current"), Some(old.clone()));
        assert_eq!(fs::read_to_string(&database).unwrap(), "new schema");
        fs::remove_dir_all(two).unwrap();
    }

    ok(upgrade_to(&layout, &mut up(), &package(dir.path(), "two")));
    let mut host = up();
    host.answers
        .insert(0, (old_check, false, "the disk did not answer\n".into()));
    let discard = RollbackArgs {
        discard_changes: true,
    };
    let refused = rollback(&layout, &mut host, &discard).unwrap_err();
    assert_eq!(refused.code, 2, "{}", refused.message);
    assert_eq!(fs::read_to_string(&database).unwrap(), "new schema");
}

#[test]
fn an_upgrade_that_is_interrupted_starts_the_web_interface_again_too() {
    let (dir, layout, source) = machine();
    ok(install(&layout, &mut up(), &source, &args(false)));
    let mut host = up();
    // No service is up at the first look.
    host.answers.insert(
        0,
        ("systemctl show", true, "ActiveState=activating\n".into()),
    );
    host.interrupt_after = Some(40);
    upgrade_to(&layout, &mut host, &package(dir.path(), "two")).unwrap_err();
    let last = |what: &str| {
        host.ran
            .iter()
            .rposition(|ran| ran.starts_with(what) && ran.contains(WEB_SERVICE))
    };
    assert!(last("systemctl stop").is_some());
    assert!(
        last("systemctl start") > last("systemctl stop"),
        "{:?}",
        host.ran
    );
}

/// The release before, started to look at the database.
fn checks(layout: &Layout, release: &str) -> &'static str {
    format!(
        "runuser -u sentinel-server -- {} admin upgrade check",
        program(layout, release)
    )
    .leak()
}

#[test]
fn a_controller_that_has_served_keeps_its_database_when_the_web_interface_does_not_come_up() {
    for migrated in [true, false] {
        let (dir, layout, source) = machine();
        ok(install(&layout, &mut up(), &source, &args(false)));
        let old = layout.linked("current").unwrap();
        migrate(&layout);
        let mut host = up().answer("journalctl", true, "its last words\n");
        let web = (
            "systemctl show sentinel-web",
            true,
            "ActiveState=failed\n".into(),
        );
        host.answers.insert(0, web);
        if migrated {
            let check = checks(&layout, &old);
            host.answers.insert(0, (check, false, UNREADABLE.into()));
        }
        let failed = upgrade_to(&layout, &mut host, &package(dir.path(), "two")).unwrap_err();
        assert!(
            failed.message.contains("its last words"),
            "{}",
            failed.message
        );
        let database = fs::read_to_string(layout.data.join("metadata.sqlite")).unwrap();
        assert_eq!(database, "new schema", "what it took is not thrown away");
        let stays = layout.linked("current") != Some(old);
        assert_eq!(
            (stays, failed.code == 4),
            (migrated, migrated),
            "{}",
            failed.message
        );
        assert!(!layout.prefix.join("switch.json").exists());
    }
}

#[test]
fn a_machine_that_goes_off_during_an_upgrade_has_one_release_or_the_other_afterwards() {
    let marked = |layout: &Layout| {
        fs::read_to_string(layout.unit(SERVICE))
            .unwrap()
            .contains("# of one")
    };
    for works in [true, false] {
        let (mut kept, mut returned, mut step) = (0, 0, 0);
        loop {
            let (dir, layout, source) = machine();
            ok(install(&layout, &mut up(), &source, &args(false)));
            let old = layout.linked("current").unwrap();
            let unit = fs::read_to_string(layout.unit(SERVICE)).unwrap();
            fs::write(layout.unit(SERVICE), unit + "# of one\n").unwrap();
            let two = package(dir.path(), "two");
            let mut host = up();
            host.dies_at = Some(step);
            let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                drop(upgrade_to(&layout, &mut host, &two));
            }));
            if died.is_ok() {
                break;
            }
            let was_switched = layout.prefix.join("switch.json").exists();
            let mut host = if works {
                up()
            } else {
                Fake::default().answer("systemctl show", true, "ActiveState=failed\n")
            };
            ok(release::settle(&layout, &mut host, &Controller));
            let now = layout.linked("current").unwrap();
            assert_eq!(
                marked(&layout),
                now == old,
                "the units of the other, at {step}"
            );
            assert!(layout.release(&now).join("bin/sentinel").exists());
            assert!(!layout.prefix.join("switch.json").exists());
            let status = crate::update::ask::read(&layout.updates());
            if now == old {
                returned += usize::from(was_switched);
                let avoid = status.and_then(|status| status.avoid);
                assert_eq!(avoid.is_some(), was_switched, "at {step}");
            } else {
                kept += 1;
                // Without the marker it had come up before the machine went off.
                assert!(works || !was_switched, "at {step}");
                assert_eq!(status.is_some(), was_switched, "at {step}");
                assert_eq!(status.and_then(|status| status.avoid), None);
            }
            // It is settled for good.
            let mut host = Fake::default();
            ok(release::settle(&layout, &mut host, &Controller));
            assert!(host.ran.is_empty(), "{:?}", host.ran);
            step += 1;
        }
        assert!(returned > 3 && (kept > 3) == works, "{returned} {kept}");
    }
}

#[test]
fn a_database_is_put_back_from_wherever_the_machine_went_off() {
    for done in 0..4 {
        let (_dir, layout, _) = machine();
        migrate(&layout);
        let at = |suffix: &str| layout.data.join(format!("metadata.sqlite{suffix}"));
        fs::write(at(".v000"), "older still").unwrap();
        fs::write(at(".discarded"), "of an upgrade long ago").unwrap();
        fs::rename(at(".v001"), at(".restoring")).unwrap();
        if done > 0 {
            fs::rename(at("-wal"), at(".discarded-wal")).unwrap();
        }
        if done > 1 {
            fs::remove_file(at(".discarded")).unwrap();
            fs::hard_link(at(""), at(".discarded")).unwrap();
        }
        if done > 2 {
            fs::rename(at(".restoring"), at("")).unwrap();
        }
        ok(Controller.take_back(&layout, &mut up(), "one", true));
        let text = |suffix: &str| fs::read_to_string(at(suffix)).unwrap();
        assert_eq!(
            (&*text(""), &*text(".discarded")),
            ("old schema", "new schema")
        );
        assert!(!at("-wal").exists() && !at(".restoring").exists());
        assert!(at(".v000").exists());
    }
}

#[test]
fn a_package_that_cannot_be_put_in_place_is_refused_and_leaves_nothing() {
    let (dir, layout, source) = machine();
    ok(install(&layout, &mut up(), &source, &args(false)));
    let two = package(dir.path(), "two");
    let before = state(&layout.root);
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let unreadable = std::os::unix::fs::PermissionsExt::from_mode(0o000);
    fs::set_permissions(two.join("web/bin/node"), unreadable).unwrap();
    let refused = upgrade_to(&layout, &mut up(), &two).unwrap_err();
    assert_eq!(refused.code, 2, "{}", refused.message);
    assert_eq!(state(&layout.root), before);
}

#[test]
fn a_release_that_is_there_already_gets_its_signature() {
    let (_dir, layout, source) = machine();
    ok(install(&layout, &mut up(), &source, &args(false)));
    for name in [manifest::FILE, manifest::SIGNATURE] {
        fs::write(source.join(name), name).unwrap();
    }
    ok(upgrade_to(&layout, &mut up(), &source));
    for name in [manifest::FILE, manifest::SIGNATURE] {
        let path = layout.prefix.join("current").join(name);
        assert_eq!(fs::read_to_string(path).unwrap(), name);
    }
}

#[test]
fn an_upgrade_that_migrates_and_then_fails_is_taken_back_with_the_database() {
    let (dir, layout, source) = machine();
    ok(install(&layout, &mut up(), &source, &args(false)));
    let old = layout.linked("current").unwrap();
    let database = layout.data.join("metadata.sqlite");

    // Refused by the new release before anything stops.
    let two = package(dir.path(), "two");
    let mut host = up();
    host.answers
        .insert(0, ("runuser", false, UNREADABLE.into()));
    let refused = upgrade_to(&layout, &mut host, &two).unwrap_err();
    assert_eq!(refused.code, 2, "{}", refused.message);
    assert!(!host.did("systemctl stop sentinel-server"));
    assert_eq!(layout.linked("current"), Some(old.clone()));

    // It starts, migrates and dies; the old release cannot read what it left.
    migrate(&layout);
    let mut host = up().answer("journalctl", true, "its last words\n");
    let old_check = format!(
        "runuser -u sentinel-server -- {} admin upgrade check",
        program(&layout, &old)
    );
    host.answers
        .insert(0, (old_check.leak(), false, UNREADABLE.into()));
    host.answers
        .insert(0, ("systemctl show", true, "ActiveState=failed\n".into()));
    let failed = upgrade_to(&layout, &mut host, &two).unwrap_err();
    assert!(
        failed.message.contains("its last words"),
        "{}",
        failed.message
    );
    assert_eq!(layout.linked("current"), Some(old.clone()));
    assert_eq!(fs::read_to_string(&database).unwrap(), "old schema");
    assert!(!layout.data.join("metadata.sqlite-wal").exists());
    let aside = layout.data.join("metadata.sqlite.discarded");
    assert_eq!(fs::read_to_string(aside).unwrap(), "new schema");

    // It works, and going back later costs what happened since, which has to be said.
    ok(upgrade_to(&layout, &mut up(), &two));
    let new = layout.linked("current").unwrap();
    assert_ne!(new, old);
    migrate(&layout);
    let unreadable = || {
        let mut host = up();
        host.answers
            .insert(0, ("runuser", false, UNREADABLE.into()));
        host
    };
    let keep = RollbackArgs {
        discard_changes: false,
    };
    let refused = rollback(&layout, &mut unreadable(), &keep).unwrap_err();
    assert_eq!(refused.code, 2);
    assert!(
        refused.message.contains("needs schema 9"),
        "{}",
        refused.message
    );
    assert_eq!(fs::read_to_string(&database).unwrap(), "new schema");
    ok(rollback(&layout, &mut up(), &keep));
    assert_eq!(layout.linked("current"), Some(old));
    assert_eq!(layout.linked("previous"), Some(new));
}
