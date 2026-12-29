//! The remote is given to Git in its environment. Every user of a machine can read the arguments of every process, and
//! Git copies the address it was given into `FETCH_HEAD`; both see only [`GIVEN`].

use std::process::Command;

/// An address for a remote helper of our own, which an alias defines for the one command.
pub(crate) const GIVEN: &str = "sentinel::source";

/// The configured remote stands for the address left out of the arguments: git-remote-ext and its kind get both, and
/// `git remote-https` reads the address from the configuration when it gets only a name.
const HTTPS: &str = "!f() { exec git remote-https source; }; f";
const SSH: &str = "!f() { exec \"$SENTINEL_GIT_CONNECT\"; }; f";

/// Answers Git as gitremote-helpers(7) says for `connect`; from then on Git and `git-upload-pack` speak to each other.
/// The shell reads a pipe byte by byte, so nothing of that is lost.
pub(crate) const CONNECT: &[u8] = b"#!/bin/sh
while read -r line; do
case $line in
capabilities) printf 'connect\\n\\n' ;;
'connect git-upload-pack')
printf '\\n'
GIT_PROTOCOL=version=2 exec ssh -F \"$SENTINEL_GIT_SSH\" source ;;
connect*) printf 'fallback\\n' ;;
*) exit 0 ;;
esac
done
";

/// Gives the password to Git over a pipe. An askpass program would get the server's name as an argument.
const CREDENTIAL: &str = "credential.helper=!f() { test \"$1\" != get || \
     printf 'username=%s\\npassword=%s\\n' \"$SENTINEL_GIT_USERNAME\" \"$SENTINEL_GIT_SECRET\"; }; f";

fn hosted(remote: &str) -> bool {
    remote.starts_with("https://") || remote.starts_with("ssh://")
}

/// What stands for `remote` in arguments and files. A path on this machine stands for itself.
pub(crate) fn given(remote: &str) -> &str {
    if hosted(remote) { GIVEN } else { remote }
}

/// Lets `cmd` reach `remote` under its given name, and only at the addresses of `pin` if there is one.
pub(crate) fn hide(cmd: &mut Command, remote: &str, pin: Option<&str>, ssh_key: bool) {
    if !hosted(remote) {
        return;
    }
    let (helper, allow) = match remote.starts_with("ssh://") {
        false => (HTTPS, "always"),
        true if ssh_key => (SSH, "always"),
        true => (SSH, "never"),
    };
    let config = [
        ("remote.source.url", remote),
        ("alias.remote-sentinel", helper),
        ("protocol.sentinel.allow", allow),
    ]
    .into_iter()
    .chain(pin.map(|pin| ("http.curloptResolve", pin)));
    let mut count = 0;
    for (key, value) in config {
        cmd.env(format!("GIT_CONFIG_KEY_{count}"), key)
            .env(format!("GIT_CONFIG_VALUE_{count}"), value);
        count += 1;
    }
    cmd.env("GIT_CONFIG_COUNT", count.to_string());
}

/// Comes before the subcommand and after the argument that empties the list of credential helpers.
pub(crate) fn authenticate(cmd: &mut Command, username: &str, secret: &str) {
    cmd.args(["-c", CREDENTIAL])
        .env("SENTINEL_GIT_USERNAME", username)
        .env("SENTINEL_GIT_SECRET", secret);
}

/// The whole connection, so that `ssh` needs no argument that says where to. `None` for an address that is none.
pub(crate) fn ssh_config(remote: &str, key: &str, trust: &str) -> Option<String> {
    let rest = remote.strip_prefix("ssh://")?;
    let (authority, path) = rest.split_at(rest.find('/')?);
    let (user, host) = authority.split_once('@')?;
    let (host, port) = host
        .split_once(':')
        .map_or((host, None), |(host, port)| (host, Some(port)));
    // As Git does it: `/~name` is below a home directory.
    let path = if path.starts_with("/~") {
        &path[1..]
    } else {
        path
    };
    let path = path.replace('\'', r"'\''");
    let port = port.map_or_else(String::new, |port| format!("Port {port}\n"));
    // ssh_config(5) expands a percent sign in a file's name.
    let (key, trust) = (key.replace('%', "%%"), trust.replace('%', "%%"));
    Some(format!(
        "HostName {host}\nUser {user}\n{port}RemoteCommand git-upload-pack '{path}'\nRequestTTY no\n\
         SendEnv GIT_PROTOCOL\nBatchMode yes\nIdentityFile \"{key}\"\nIdentitiesOnly yes\n\
         IdentityAgent none\nStrictHostKeyChecking yes\nGlobalKnownHostsFile /dev/null\n\
         UserKnownHostsFile \"{trust}\"\nUpdateHostKeys no\nPasswordAuthentication no\n\
         KbdInteractiveAuthentication no\nClearAllForwardings yes\nPermitLocalCommand no\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ssh_address_becomes_a_configuration() {
        let of = |remote| ssh_config(remote, "/k%", "/t").unwrap();
        let config = of("ssh://git@git.example.org:2222/acme/it's.git");
        assert!(
            config.starts_with(
                "HostName git.example.org\nUser git\nPort 2222\n\
                 RemoteCommand git-upload-pack '/acme/it'\\''s.git'\n"
            ),
            "{config}"
        );
        assert!(config.contains("IdentityFile \"/k%%\"\n"));
        let home = of("ssh://git@git.example.org/~acme/app.git");
        assert!(home.contains("git-upload-pack '~acme/app.git'\n") && !home.contains("Port"));
        assert_eq!(ssh_config("https://git.example.org/a.git", "", ""), None);
    }
}
