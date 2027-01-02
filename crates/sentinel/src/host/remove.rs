//! Taking a product off this machine: everything the installer makes, and nothing else.

use std::{fs, io, path::Path, time::Duration};

use super::{Account, Failure, Host, Layout, Result, State, hand_over, staged};

/// Removes what `state` says may exist, in an order that leaves the record until everything else is gone: a removal
/// that fails can be repeated.
pub fn everything(
    layout: &Layout,
    host: &mut dyn Host,
    state: &State,
    keep_data: bool,
) -> Result<()> {
    let mut left = Vec::new();
    let mut units = 0;
    // What could start an update goes first.
    let all = || layout.product.services.iter().chain(layout.product.helpers);
    for service in all().rev() {
        if layout.unit(service).symlink_metadata().is_ok() {
            host.run(&["systemctl", "disable", "--now", service]);
            gone(&layout.unit(service), &mut left);
            units += 1;
        }
        gone(&staged(&layout.unit(service)), &mut left);
    }
    if units > 0 {
        host.run(&["systemctl", "daemon-reload"]);
        for service in all() {
            host.run(&["systemctl", "reset-failed", service]);
        }
    }
    // What a killed run had started goes on, and would add the account after its removal.
    for _ in 0..100 {
        if !host.running("useradd") {
            break;
        }
        host.pause(Duration::from_millis(100));
    }
    let lingers = state.get(State::ENABLED_LINGER).is_some();
    for account in state.get(State::ACCOUNTS).unwrap_or("").split(' ') {
        // Not from the record alone: the names there become arguments of a command that runs as root.
        if layout.product.accounts.contains(&account) {
            dismiss(host, account, lingers, &mut left);
        }
    }
    gone(&layout.command, &mut left);
    gone(&layout.conf, &mut left);
    gone(&layout.updates(), &mut left);
    let keeps = keep_data || state.get(State::ADOPTED_DATA).is_some();
    if keeps {
        // Its account is gone, and another one may get that id one day.
        let _ = hand_over(&layout.data, Account { uid: 0, gid: 0 });
    }
    #[cfg(feature = "worker")]
    if state.get(State::DISK).is_some() {
        super::disk::unmount(layout, host, &mut left);
        if keeps {
            // Only where it was mounted: a directory that is not empty stays.
            let _ = fs::remove_dir(&layout.data);
        } else {
            gone(&super::disk::image(layout), &mut left);
        }
    }
    if !keeps {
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
        "the {} is only partly removed; run `uninstall` again once this is resolved: {}",
        layout.product.what,
        left.join("; ")
    )))
}

/// Takes a failed installation off the machine. The failure says so.
pub fn undo(layout: &Layout, host: &mut dyn Host, state: &State, failure: Failure) -> Failure {
    let mut message = failure.message;
    match everything(layout, host, state, false) {
        Ok(()) => message.push_str("\nWhat this run created was removed."),
        Err(left) => {
            message.push('\n');
            message.push_str(&left.message);
        }
    }
    Failure::failed(message)
}

fn dismiss(host: &mut dyn Host, account: &str, lingers: bool, left: &mut Vec<String>) {
    let uid = host.run(&["id", "-u", account]);
    if !uid.ok {
        return;
    }
    if lingers {
        host.run(&["loginctl", "disable-linger", account]);
        // Its processes would keep the account in use and Podman's mounts in place.
        let manager = format!("user@{}.service", uid.out.trim());
        host.run(&["systemctl", "stop", &manager]);
    }
    let removed = host.run(&["userdel", account]);
    if !removed.ok && host.run(&["getent", "passwd", account]).ok {
        left.push(format!("the {account} account: {}", removed.out.trim()));
    }
}

pub fn gone(path: &Path, left: &mut Vec<String>) {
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
