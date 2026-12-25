//! Taking the worker off this machine: everything the installer makes, and nothing else.

use std::{fs, io, path::Path};

use super::{ACCOUNT, Failure, Host, Layout, Result, SERVICE, State};

pub fn uninstall(layout: &Layout, host: &mut dyn Host, keep_data: bool) -> Result<Vec<String>> {
    let Some(state) = State::load(layout)? else {
        return Err(Failure::refused("no worker is installed on this machine"));
    };
    // Read before the data directory goes: the controller knows this machine by it.
    let worker = fs::read_to_string(layout.data.join("worker.id"))
        .ok()
        .and_then(|text| text.trim().parse::<sentinel_core::WorkerId>().ok());
    everything(layout, host, &state, keep_data)?;
    let mut said = vec!["removed   the worker, its service, its account and its files".to_owned()];
    if keep_data {
        said.push(format!("kept      {}", layout.data.display()));
    }
    if let Some(packages) = state.get(State::PACKAGES) {
        said.push(format!(
            "kept      packages the installer added: {packages}"
        ));
    }
    if let Some(worker) = worker {
        said.push(format!(
            "The controller still lists worker {worker}. Remove it there on the Workers page."
        ));
    }
    Ok(said)
}

/// Removes what `state` says may exist, in an order that leaves the record until everything else is gone: a removal
/// that fails can be repeated.
pub fn everything(
    layout: &Layout,
    host: &mut dyn Host,
    state: &State,
    keep_data: bool,
) -> Result<()> {
    let mut left = Vec::new();
    if layout.unit().symlink_metadata().is_ok() {
        host.run(&["systemctl", "disable", "--now", SERVICE]);
        gone(&layout.unit(), &mut left);
        host.run(&["systemctl", "daemon-reload"]);
        host.run(&["systemctl", "reset-failed", SERVICE]);
    }
    let uid = host.run(&["id", "-u", ACCOUNT]);
    let uid = uid.ok.then(|| uid.out.trim().to_owned());
    if state.get(State::ENABLED_LINGER).is_some() && uid.is_some() {
        host.run(&["loginctl", "disable-linger", ACCOUNT]);
    }
    if let Some(uid) = uid.filter(|_| state.get(State::CREATED_ACCOUNT).is_some()) {
        // Its processes would keep the account in use and Podman's mounts in place.
        host.run(&["systemctl", "stop", &format!("user@{uid}.service")]);
        let removed = host.run(&["userdel", ACCOUNT]);
        if !removed.ok && host.run(&["getent", "passwd", ACCOUNT]).ok {
            left.push(format!("the {ACCOUNT} account: {}", removed.out.trim()));
        }
    }
    gone(&layout.command, &mut left);
    gone(&layout.conf, &mut left);
    if !keep_data {
        gone(&layout.data, &mut left);
    }
    for entry in fs::read_dir(&layout.prefix).into_iter().flatten().flatten() {
        if entry.path() != layout.state() {
            gone(&entry.path(), &mut left);
        }
    }
    if left.is_empty() {
        gone(&layout.prefix, &mut left);
    }
    if left.is_empty() {
        return Ok(());
    }
    Err(Failure::failed(format!(
        "the worker is only partly removed; run `uninstall` again once this is resolved: {}",
        left.join("; ")
    )))
}

fn gone(path: &Path, left: &mut Vec<String>) {
    let removed = match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) => Err(error),
    };
    match removed {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            left.push(format!("{}: {error}", path.display()));
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{super::testing::Fake, *};

    fn installed() -> (tempfile::TempDir, Layout) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        for path in [&layout.prefix, &layout.conf, &layout.data, &layout.units] {
            fs::create_dir_all(path).unwrap();
        }
        fs::create_dir_all(layout.command.parent().unwrap()).unwrap();
        let mut state = State::default();
        for key in [
            State::CREATED_ACCOUNT,
            State::ENABLED_LINGER,
            State::COMPLETE,
        ] {
            state.set(&layout, key, "1").map_err(|f| f.message).unwrap();
        }
        fs::write(layout.config(), "").unwrap();
        fs::write(layout.unit(), "").unwrap();
        fs::write(&layout.command, "").unwrap();
        fs::write(layout.data.join("worker.key"), "KEY").unwrap();
        (dir, layout)
    }

    #[test]
    fn an_uninstall_leaves_nothing_and_keep_data_leaves_the_data() {
        for keep in [false, true] {
            let (dir, layout) = installed();
            let mut host = Fake::default().answer("id -u", true, "998\n");
            uninstall(&layout, &mut host, keep)
                .map_err(|f| f.message)
                .unwrap();
            for command in [
                "systemctl disable --now sentinel-worker.service",
                "loginctl disable-linger sentinel-worker",
                "systemctl stop user@998.service",
                "userdel sentinel-worker",
            ] {
                assert!(host.did(command), "{command}: {:?}", host.ran);
            }
            assert_eq!(layout.data.exists(), keep);
            for path in [
                &layout.prefix,
                &layout.conf,
                &layout.command,
                &layout.unit(),
            ] {
                assert!(!path.exists(), "{}", path.display());
            }
            drop(dir);
        }
    }

    #[test]
    fn a_removal_that_fails_says_what_is_left_and_can_be_repeated() {
        let (_dir, layout) = installed();
        let mut host = Fake::default().answer("id -u", true, "998\n").answer(
            "userdel",
            false,
            "user is currently used by process 42",
        );
        let failure = uninstall(&layout, &mut host, false).unwrap_err();
        assert_eq!(failure.code, 1);
        assert!(
            failure.message.contains("process 42"),
            "{}",
            failure.message
        );
        assert!(layout.state().exists(), "the record outlives the failure");

        let mut host = Fake::default().answer("id -u", true, "998\n");
        uninstall(&layout, &mut host, false)
            .map_err(|f| f.message)
            .unwrap();
        assert!(!layout.prefix.exists());
        assert_eq!(uninstall(&layout, &mut host, false).unwrap_err().code, 2);
    }
}
