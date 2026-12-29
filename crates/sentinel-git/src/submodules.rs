//! What a commit says about its submodules and its files in Git LFS. All of it is text a repository chose: no address leads
//! to a program or a file of this machine, no path out of the work tree, and nothing is unbounded.

use std::{
    collections::BTreeMap,
    path::Path,
    time::{Duration, Instant},
};

use sentinel_protocol::source;

use crate::{
    Error, Result,
    unix::{git, run_capped, step, valid_path, valid_sha},
};

const MAX_MODULES_BYTES: usize = 1 << 20;
const MAX_LISTED_BYTES: usize = 16 << 20;
/// Paths given to one command.
const PATHS_AT_ONCE: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submodule {
    /// Relative to the work tree that names it.
    pub path: String,
    pub commit: String,
    /// `https://` or `ssh://`, never with a password or a query.
    pub remote: String,
}

/// The submodules `HEAD` of `work` has, which was fetched from `remote`.
pub fn submodules(work: &Path, remote: &str, timeout: Duration) -> Result<Vec<Submodule>> {
    let deadline = Instant::now() + timeout;
    let mut exists = git(work);
    exists.args(["ls-tree", "-z", "HEAD", "--", ".gitmodules"]);
    let found = step(exists, deadline, "git ls-tree", &[])?;
    if found.stdout.is_empty() {
        return Ok(Vec::new());
    }
    if !found.stdout.starts_with(b"100") {
        return Err(refused(".gitmodules is not a file"));
    }
    let mut read = git(work);
    // A blob is read without the files it includes.
    read.args([
        "config",
        "-z",
        "--no-includes",
        "--blob=HEAD:.gitmodules",
        "--get-regexp",
        r"^submodule\..*\.(path|url|update)$",
    ]);
    let output = run_capped(read, deadline, "git config", Some(MAX_MODULES_BYTES))?;
    match output.code {
        Some(0) => {}
        // No key matched.
        Some(1) => return Ok(Vec::new()),
        _ => return Err(refused(".gitmodules cannot be read")),
    }
    let declared = declared(&output.stdout)?;
    let mut commits = BTreeMap::new();
    let paths: Vec<&str> = declared.keys().map(String::as_str).collect();
    for paths in paths.chunks(PATHS_AT_ONCE) {
        let mut tree = git(work);
        tree.env("GIT_LITERAL_PATHSPECS", "1")
            .args(["ls-tree", "-z", "HEAD", "--"])
            .args(paths);
        let output = run_capped(tree, deadline, "git ls-tree", Some(MAX_LISTED_BYTES))?;
        if !output.success() {
            return Err(refused("the submodules of the commit cannot be listed"));
        }
        for entry in output.stdout.split(|b| *b == 0) {
            if let Some((commit, path)) = gitlink(entry) {
                commits.insert(path, commit);
            }
        }
    }
    let mut found = Vec::new();
    for (path, url) in declared {
        // An entry of a submodule that was removed often stays behind.
        let Some(commit) = commits.remove(&path) else {
            continue;
        };
        let Some(remote) = address(&url, remote) else {
            return Err(refused(&format!(
                "submodule `{path}` has an address that is not used: only https and ssh ones without a password are"
            )));
        };
        found.push(Submodule {
            path,
            commit,
            remote,
        });
    }
    Ok(found)
}

fn refused(why: &str) -> Error {
    Error::Preparation(why.into())
}

fn gitlink(entry: &[u8]) -> Option<(String, String)> {
    let (meta, path) = str::from_utf8(entry).ok()?.split_once('\t')?;
    let commit = meta.strip_prefix("160000 commit ")?;
    valid_sha(commit).then(|| (commit.to_owned(), path.to_owned()))
}

/// Path to address, from what `git config -z` printed. A submodule that says it is not to be updated is left out.
fn declared(printed: &[u8]) -> Result<BTreeMap<String, String>> {
    #[derive(Default)]
    struct Entry<'a> {
        path: Option<&'a str>,
        url: Option<&'a str>,
        skipped: bool,
    }
    let text = str::from_utf8(printed).map_err(|_| refused(".gitmodules is not UTF-8"))?;
    let mut entries: BTreeMap<&str, Entry<'_>> = BTreeMap::new();
    for item in text.split('\0') {
        let (key, value) = item.split_once('\n').unwrap_or((item, ""));
        let Some((name, field)) = key
            .strip_prefix("submodule.")
            .and_then(|rest| rest.rsplit_once('.'))
        else {
            continue;
        };
        let entry = entries.entry(name).or_default();
        match field {
            "path" => entry.path = Some(value),
            "url" => entry.url = Some(value),
            _ => entry.skipped = value == "none",
        }
    }
    let mut declared = BTreeMap::new();
    for entry in entries.into_values() {
        let Entry {
            path: Some(path),
            url: Some(url),
            skipped: false,
        } = entry
        else {
            continue;
        };
        if !valid_path(path) {
            return Err(refused("a submodule has an unusable path"));
        }
        if declared.insert(path.to_owned(), url.to_owned()).is_some() {
            return Err(refused(&format!("two submodules are at `{path}`")));
        }
    }
    Ok(declared)
}

/// The address a submodule is fetched from, or nothing for one that is not used. A relative one stays on the server of
/// `parent`.
fn address(url: &str, parent: &str) -> Option<String> {
    let url = url.trim_end_matches('/');
    let found = if url.starts_with("./") || url.starts_with("../") {
        let authority = source::remote(parent)?;
        let mut path: Vec<&str> = parent[authority.len() + 1..].split('/').collect();
        for part in url.split('/') {
            match part {
                "." => {}
                ".." => {
                    path.pop()?;
                }
                part => path.push(part),
            }
        }
        format!("{authority}/{}", path.join("/"))
    } else if let Some((scheme, rest)) = url.split_once("://") {
        let (authority, path) = rest.split_once('/')?;
        format!("{scheme}://{}/{path}", authority.to_ascii_lowercase())
    } else {
        let (server, path) = url.split_once(':')?;
        let (user, host) = server.split_once('@')?;
        format!(
            "ssh://{user}@{}/{}",
            host.to_ascii_lowercase(),
            path.trim_start_matches('/')
        )
    };
    source::remote(&found)?;
    Some(found)
}

/// Server and path of `remote`, however it is reached. Forges do not tell upper from lower case.
fn place(remote: &str) -> Option<(&str, String)> {
    let authority = source::remote(remote)?;
    let host = authority.rsplit_once(['@', '/'])?.1;
    let path = &remote[authority.len() + 1..];
    let path = path.strip_suffix(".git").unwrap_or(path);
    Some((host, path.to_ascii_lowercase()))
}

pub fn same_repository(one: &str, other: &str) -> bool {
    let place = place(one);
    place.is_some() && place == self::place(other)
}

/// How `remote` is reached without a credential.
pub fn anonymous(remote: &str) -> Option<String> {
    if remote.starts_with("https://") {
        return Some(remote.to_owned());
    }
    let authority = source::remote(remote)?;
    let host = authority.rsplit_once('@')?.1;
    let host = host.split_once(':').map_or(host, |(host, _)| host);
    Some(format!("https://{host}/{}", &remote[authority.len() + 1..]))
}

/// The files of the checkout in `work` whose attributes put them into Git LFS.
pub fn lfs_files(work: &Path, timeout: Duration) -> Result<Vec<String>> {
    let mut list = git(work);
    list.args(["ls-files", "-z", "--", ":(attr:filter=lfs)"]);
    let deadline = Instant::now() + timeout;
    let output = run_capped(list, deadline, "git ls-files", Some(MAX_LISTED_BYTES))?;
    if !output.success() {
        return Err(refused("the files in Git LFS cannot be listed"));
    }
    str::from_utf8(&output.stdout)
        .map_err(|_| refused("a file in Git LFS has a name that is not UTF-8"))?
        .split_terminator('\0')
        .map(|path| Ok(path.to_owned()))
        .collect()
}

/// Has Git take `paths` for unchanged. A machine without git-lfs would see the pointers it has replaced by their content
/// as changes of the job.
pub fn assume_unchanged(work: &Path, paths: &[String], timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    for paths in paths.chunks(PATHS_AT_ONCE) {
        let mut mark = git(work);
        mark.args(["update-index", "--assume-unchanged", "--"])
            .args(paths);
        step(mark, deadline, "git update-index", &[])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARENT: &str = "https://git.example:8443/team/app.git";

    #[test]
    fn an_address_stays_https_or_ssh_and_a_relative_one_on_its_server() {
        for (url, expected) in [
            (
                "https://github.example/a/b.git",
                "https://github.example/a/b.git",
            ),
            ("https://GitHub.example/a/b/", "https://github.example/a/b"),
            ("../lib.git", "https://git.example:8443/team/lib.git"),
            ("../../other/lib", "https://git.example:8443/other/lib"),
            (
                "git@github.example:a/b.git",
                "ssh://git@github.example/a/b.git",
            ),
            (
                "ssh://git@github.example:22/a/b",
                "ssh://git@github.example:22/a/b",
            ),
        ] {
            assert_eq!(address(url, PARENT).as_deref(), Some(expected), "{url}");
        }
        for url in [
            "",
            "../../../../etc",
            "../..",
            "./",
            "/srv/repo.git",
            "file:///srv/repo.git",
            "ext::sh -c id",
            "--upload-pack=id",
            "-oProxyCommand=id@host:x",
            "https://user:token@host.example/a/b",
            "https://host.example/a?x=1",
            "https://host.example/a/%2e%2e/b",
            "https://host.example/a b",
            "http://host.example/a/b",
            "git://host.example/a/b",
            "ssh://host.example/a/b",
            "ssh://-oProxyCommand=id@host.example/a",
            "git@host.example:a/../b",
            "../x\ny",
        ] {
            assert_eq!(address(url, PARENT), None, "{url}");
        }
    }

    #[test]
    fn a_repository_is_the_same_by_https_and_by_ssh_and_never_on_another_server() {
        let own = "https://github.example/Team/Engine.git";
        for same in [
            "https://github.example/team/engine",
            "ssh://git@github.example/team/engine.git",
        ] {
            assert!(same_repository(own, same), "{same}");
        }
        for other in [
            "https://github.example.evil.example/team/engine",
            "https://github.example:8443/team/engine",
            "https://evil.example/team/engine",
            "https://github.example/team/engine2",
            "https://github.example/x/team/engine",
            "/team/engine",
        ] {
            assert!(!same_repository(own, other), "{other}");
        }
        assert!(!same_repository("/srv/a", "/srv/a"));
        assert_eq!(
            anonymous("ssh://git@github.example:22/a/b").as_deref(),
            Some("https://github.example/a/b")
        );
    }

    #[test]
    fn a_hostile_list_of_submodules_is_refused_as_a_whole() {
        let one = |path: &str| {
            declared(format!("submodule.x.path\n{path}\0submodule.x.url\nhttps://h/r\0").as_bytes())
        };
        assert_eq!(one("libs/x").unwrap().len(), 1);
        for path in ["../x", "/x", "a/../../x", "", "a//b"] {
            assert!(one(path).is_err(), "{path:?}");
        }
        let twice =
            b"submodule.a.path\nx\0submodule.a.url\nu\0submodule.b.path\nx\0submodule.b.url\nu\0";
        assert!(declared(twice).is_err());
        let left_out = b"submodule.a.b.path\nx\0submodule.a.b.url\nu\0submodule.a.b.update\nnone\0";
        assert!(declared(left_out).unwrap().is_empty());
        assert_eq!(gitlink(b"100644 blob 0123\tx"), None);
    }
}
