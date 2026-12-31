//! What a step's shell is given of the job's GitHub token, so that `git` and `gh` use it by themselves.
//!
//! Git asks a credential helper that is set in the environment. A remote with the token in its address would work as well,
//! but would leave it in `.git/config`, and from there in caches and artifacts, in the output of `git remote -v`, in error
//! messages and in the arguments of Git's own processes. The helper holds no token: it prints the variable.

use std::io::Write;

use sentinel_pipeline::permissions::{Permission, Scope};

use crate::{Error, Result};

pub(crate) struct JobToken {
    /// The host with its port, as in the repository's address.
    host: String,
    /// The token reaches the repository's contents, so Git may use it.
    git: bool,
}

const HELPER: &str = r#"!f() { if test "$1" = get; then printf 'username=x-access-token\npassword=%s\n' "$GITHUB_TOKEN"; fi; }; f"#;

impl JobToken {
    /// `None` for a job without one.
    pub(crate) fn of(remote: &str, permissions: &[Permission]) -> Result<Option<Self>> {
        if permissions.is_empty() {
            return Ok(None);
        }
        let host = sentinel_protocol::source::remote(remote)
            .and_then(|_| remote.strip_prefix("https://"))
            .and_then(|rest| rest.split('/').next())
            .ok_or_else(|| Error::Preparation("a token for a repository without HTTPS".into()))?;
        Ok(Some(Self {
            host: host.to_owned(),
            git: permissions.iter().any(|p| p.scope == Scope::Contents),
        }))
    }

    /// `gh` reads `GH_TOKEN` for github.com and the subdomains of ghe.com, and `GH_ENTERPRISE_TOKEN` for every other host,
    /// which it takes from `GH_HOST` where no repository names it.
    fn named<'a>(&'a self, token: &'a [u8]) -> impl Iterator<Item = (&'static str, &'a [u8])> {
        let other = self.host != "github.com";
        let enterprise = other && !self.host.ends_with(".ghe.com");
        [
            Some(("GITHUB_TOKEN", token)),
            Some(("GH_TOKEN", token)),
            enterprise.then_some(("GH_ENTERPRISE_TOKEN", token)),
            other.then_some(("GH_HOST", self.host.as_bytes())),
        ]
        .into_iter()
        .flatten()
    }

    /// The same as variables, for a machine whose shell reads no file of exports. `count` is what the job itself set of
    /// Git's settings.
    pub(crate) fn variables(&self, token: &str, count: usize) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self
            .named(token.as_bytes())
            .map(|(name, value)| (name.to_owned(), String::from_utf8_lossy(value).into_owned()))
            .collect();
        if self.git {
            for (at, value) in [(count, ""), (count + 1, HELPER)] {
                let key = format!("credential.https://{}.helper", self.host);
                out.push((format!("GIT_CONFIG_KEY_{at}"), key));
                out.push((format!("GIT_CONFIG_VALUE_{at}"), value.to_owned()));
            }
            out.push(("GIT_CONFIG_COUNT".to_owned(), (count + 2).to_string()));
        }
        out
    }

    pub(crate) fn write(&self, file: &mut std::fs::File, token: &[u8]) -> Result<()> {
        for (name, value) in self.named(token) {
            super::attempt::write_export(file, name, value)?;
        }
        if !self.git {
            return Ok(());
        }
        // Behind what the job set itself. The empty helper drops those the image has for this host.
        let helper = HELPER.replace('\'', r"'\''");
        write!(
            file,
            r#"sentinel_n=$((${{GIT_CONFIG_COUNT:-0}}))
sentinel_m=$((sentinel_n + 1))
sentinel_h='{helper}'
export "GIT_CONFIG_KEY_$sentinel_n=credential.https://{host}.helper" "GIT_CONFIG_VALUE_$sentinel_n="
export "GIT_CONFIG_KEY_$sentinel_m=credential.https://{host}.helper" "GIT_CONFIG_VALUE_$sentinel_m=$sentinel_h"
export "GIT_CONFIG_COUNT=$((sentinel_n + 2))"
unset sentinel_n sentinel_m sentinel_h
"#,
            host = self.host,
        )?;
        Ok(())
    }
}

/// Names the repository's address as `origin` in a fresh checkout, before anything of the job ran: `git push origin` and
/// `gh` look there. The address holds no credential.
pub(crate) fn name_origin(workspace: &std::path::Path, remote: &str) -> Result<()> {
    if sentinel_protocol::source::remote(remote).is_none() || remote.contains('"') {
        return Err(Error::Preparation("the repository's address".into()));
    }
    let mut config = std::fs::OpenOptions::new()
        .append(true)
        .open(workspace.join(".git/config"))?;
    write!(
        config,
        "[remote \"origin\"]\n\turl = \"{remote}\"\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
    )?;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use std::{fs, process::Command};

    use sentinel_pipeline::permissions::Access;

    use super::*;

    const TOKEN: &str = "ghs_it's a \"token\" $HOME";

    fn permission(scope: Scope) -> Vec<Permission> {
        vec![Permission {
            scope,
            access: Access::Read,
        }]
    }

    /// What a shell with the job's own Git settings prints after reading the file.
    fn shell(remote: &str, scope: Scope, script: &str) -> String {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("env.sh");
        let token = JobToken::of(remote, &permission(scope)).unwrap().unwrap();
        token
            .write(&mut fs::File::create(&path).unwrap(), TOKEN.as_bytes())
            .unwrap();
        let out = Command::new("/bin/sh")
            .args(["-euc", &format!(". \"$1\"\n{script}"), "sh"])
            .arg(&path)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_COUNT", "2")
            .env("GIT_CONFIG_KEY_0", "user.name")
            .env("GIT_CONFIG_VALUE_0", "of the job")
            // A helper the image has for every host. Git asks it after ours, and before ours without the reset.
            .env("GIT_CONFIG_KEY_1", "credential.helper")
            .env(
                "GIT_CONFIG_VALUE_1",
                "!echo username=image; echo password=image; :",
            )
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    }

    const FILL: &str = "printf 'protocol=https\\nhost=%s\\n\\n' HOST | git credential fill";

    #[test]
    fn git_asks_the_helper_for_the_repository_s_host_alone() {
        let remote = "https://github.com/acme/app.git";
        let fill = |host| shell(remote, Scope::Contents, &FILL.replace("HOST", host));
        let own = fill("github.com");
        assert!(own.contains("username=x-access-token\n"), "{own}");
        assert!(own.contains(&format!("password={TOKEN}\n")), "{own}");
        let other = fill("git.example");
        assert!(other.contains("password=image\n"), "{other}");
        assert!(!other.contains(TOKEN), "{other}");
        let kept = shell(remote, Scope::Contents, "git config user.name");
        assert_eq!(kept, "of the job\n");
        // A token that does not reach the contents is none for Git.
        let without = shell(remote, Scope::Issues, "echo $GIT_CONFIG_COUNT");
        assert_eq!(without, "2\n");
    }

    /// From `gh help environment`: `GH_TOKEN` is for "github.com or a subdomain of ghe.com", `GH_ENTERPRISE_TOKEN` for
    /// "GitHub Enterprise Server".
    #[test]
    fn gh_finds_the_token_under_the_name_it_reads_for_the_host() {
        let print = "echo \"${GH_TOKEN:+t}${GH_ENTERPRISE_TOKEN:+e} ${GH_HOST-}\"";
        let of = |host: &str| shell(&format!("https://{host}/a/b.git"), Scope::Issues, print);
        assert_eq!(of("github.com"), "t \n");
        assert_eq!(of("acme.ghe.com"), "t acme.ghe.com\n");
        assert_eq!(of("git.example:8443"), "te git.example:8443\n");
    }

    #[test]
    fn as_variables_git_and_gh_find_the_same_token() {
        let of = |remote: &str| {
            JobToken::of(remote, &permission(Scope::Contents))
                .unwrap()
                .unwrap()
        };
        let mut git = Command::new("git");
        git.args(["credential", "fill"])
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_KEY_0", "credential.helper")
            .env("GIT_CONFIG_VALUE_0", "!echo password=image; :")
            .envs(of("https://github.com/acme/app.git").variables(TOKEN, 1))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped());
        let mut child = git.spawn().unwrap();
        let mut input = child.stdin.take().unwrap();
        input
            .write_all(b"protocol=https\nhost=github.com\n\n")
            .unwrap();
        drop(input);
        let out = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
        assert!(out.contains(&format!("password={TOKEN}\n")), "{out}");
        let names: Vec<String> = of("https://git.example/a/b.git")
            .variables(TOKEN, 0)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            names[..4],
            ["GITHUB_TOKEN", "GH_TOKEN", "GH_ENTERPRISE_TOKEN", "GH_HOST"]
        );
    }

    #[test]
    fn a_job_without_permissions_has_no_token_and_a_token_needs_https() {
        assert!(JobToken::of("/srv/app.git", &[]).unwrap().is_none());
        for remote in ["/srv/app.git", "ssh://git@github.com/acme/app.git"] {
            assert!(JobToken::of(remote, &permission(Scope::Contents)).is_err());
        }
    }

    #[test]
    fn origin_is_the_address_without_a_credential() {
        let dir = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args(args)
                .current_dir(dir.path())
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            String::from_utf8(out.stdout).unwrap()
        };
        git(&["init", "-q", "."]);
        let remote = "https://github.com/acme/app.git";
        name_origin(dir.path(), remote).unwrap();
        assert_eq!(git(&["remote", "get-url", "origin"]).trim(), remote);
        assert!(name_origin(dir.path(), "https://github.com/a\"/b").is_err());
    }
}
