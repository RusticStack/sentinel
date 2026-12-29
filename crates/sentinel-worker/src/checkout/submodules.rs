//! The submodules of a checkout and theirs, each at the commit its parent names.
//!
//! A submodule gets a credential only when its address is that of a repository the job names, and then that repository's
//! own access, which leads to that address and no other. Every other one is fetched as anybody could.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::Instant,
};

use sentinel_git::Submodule;
use sentinel_link::session::CheckoutSource;
use sentinel_pipeline::{PinnedSource, schema::History};

use super::{Mirrors, map};
use crate::{Error, Result, workspace::checkout_dir};

const MAX_SUBMODULES: usize = 256;
/// Submodules inside submodules.
const MAX_LEVELS: usize = 8;
const AT_ONCE: usize = 8;

struct Found {
    /// Its path from the workspace.
    shown: String,
    dir: PathBuf,
    module: Submodule,
}

/// Fetches every submodule of `workspace`, which was fetched from `remote`. `accesses` are those of the repositories the
/// job named for this.
pub fn fetch(
    workspace: &Path,
    remote: &str,
    accesses: &[CheckoutSource],
    mirrors: Option<&Mirrors>,
    lease: &str,
    cancel: &Arc<AtomicBool>,
    deadline: Instant,
) -> Result<()> {
    // Their fetches keep the credential in a directory named after the submodule's, and two could get the same one.
    let private = Mutex::new(());
    place(workspace, remote, cancel, deadline, &|found, number| {
        let left = deadline.saturating_duration_since(Instant::now());
        let known = accesses.iter().find(|source| {
            sentinel_git::same_repository(&source.access.binding.remote, &found.module.remote)
        });
        if let Some(source) = known {
            let _one = private.lock().unwrap_or_else(PoisonError::into_inner);
            let pinned = pinned(&source.access.binding.remote, &found.module.commit)?;
            return super::checkout_extra(
                &found.dir,
                mirrors,
                &source.repo,
                &pinned,
                &source.access,
                Some(source.valid_until),
                History::Shallow,
                false,
                &format!("{lease}-m{number}"),
                left,
            )
            .map(|_| ());
        }
        let remote = sentinel_git::anonymous(&found.module.remote)
            .ok_or_else(|| Error::Preparation("its address is not usable".into()))?;
        let pinned = pinned(&remote, &found.module.commit)?;
        sentinel_git::checkout_at(&found.dir, &pinned, None, sentinel_git::SHALLOW, left)
            .map(|_| ())
            .map_err(|error| match map(error) {
                Error::Preparation(ref why) => Error::Preparation(format!(
                    "{why}; a private one has to be named under checkout.submodules.private"
                )),
                other => other,
            })
    })
}

fn pinned(remote: &str, commit: &str) -> Result<PinnedSource> {
    PinnedSource::new(remote, commit, None)
        .map_err(|_| Error::Preparation("its address or commit is not usable".into()))
}

type Fetch<'a> = dyn Fn(&Found, usize) -> Result<()> + Sync + 'a;

fn place(
    workspace: &Path,
    remote: &str,
    cancel: &Arc<AtomicBool>,
    deadline: Instant,
    fetch: &Fetch<'_>,
) -> Result<()> {
    let left = || deadline.saturating_duration_since(Instant::now());
    let mut parents = vec![(workspace.to_path_buf(), String::new(), remote.to_owned())];
    let mut total = 0;
    for level in 0.. {
        let mut level_found = Vec::new();
        for (dir, shown, remote) in &parents {
            let modules = sentinel_git::submodules(dir, remote, left()).map_err(map)?;
            total += modules.len();
            if total > MAX_SUBMODULES {
                return Err(Error::Preparation(format!(
                    "the checkout has more than {MAX_SUBMODULES} submodules"
                )));
            }
            for module in modules {
                let shown = match shown.as_str() {
                    "" => module.path.clone(),
                    parent => format!("{parent}/{}", module.path),
                };
                let dir = checkout_dir(dir, &module.path)?;
                if dir.read_dir()?.next().is_some() {
                    return Err(Error::Preparation(format!(
                        "submodule `{shown}`: something else is at its path"
                    )));
                }
                level_found.push(Found { shown, dir, module });
            }
        }
        if level_found.is_empty() {
            return Ok(());
        }
        if level == MAX_LEVELS {
            return Err(Error::Preparation(format!(
                "submodules are nested more than {MAX_LEVELS} deep"
            )));
        }
        all(&level_found, total - level_found.len(), cancel, fetch)?;
        parents = level_found
            .into_iter()
            .map(|found| (found.dir, found.shown, found.module.remote))
            .collect();
    }
    Ok(())
}

/// Fetches them side by side; the first failure ends the rest.
fn all(found: &[Found], first: usize, cancel: &Arc<AtomicBool>, fetch: &Fetch<'_>) -> Result<()> {
    let next = AtomicUsize::new(0);
    let failed: Mutex<Option<Error>> = Mutex::new(None);
    let one_after_the_other = || {
        sentinel_git::cancel_scope(Arc::clone(cancel), || {
            while failed.lock().is_ok_and(|failed| failed.is_none())
                && let at = next.fetch_add(1, Ordering::Relaxed)
                && let Some(module) = found.get(at)
            {
                if let Err(error) = fetch(module, first + at) {
                    let error = match error {
                        Error::Preparation(ref why) => {
                            Error::Preparation(format!("submodule `{}`: {why}", module.shown))
                        }
                        other => other,
                    };
                    if let Ok(mut failed) = failed.lock() {
                        failed.get_or_insert(error);
                    }
                }
            }
        });
    };
    thread::scope(|scope| {
        for _ in 1..found.len().min(AT_ONCE) {
            scope.spawn(one_after_the_other);
        }
        one_after_the_other();
    });
    match failed.into_inner() {
        Ok(None) => Ok(()),
        Ok(Some(error)) => Err(error),
        Err(_) => Err(Error::Preparation("the submodules were not fetched".into())),
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, fs, process::Command, time::Duration};

    use super::*;

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
            .args(["-c", "protocol.file.allow=always"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    /// Repositories on this disk that stand for the ones at the addresses.
    struct World {
        root: tempfile::TempDir,
        at: HashMap<String, PathBuf>,
    }

    impl World {
        fn new() -> Self {
            Self {
                root: tempfile::tempdir().unwrap(),
                at: HashMap::new(),
            }
        }

        /// A repository with one file and these submodules, given as path, address and the commit they are at.
        fn repo(&mut self, address: &str, modules: &[(&str, &str, &str)]) -> String {
            let dir = self.root.path().join(format!("r{}", self.at.len()));
            fs::create_dir(&dir).unwrap();
            git(&dir, &["init", "-q", "-b", "main", "."]);
            fs::write(dir.join("file"), address).unwrap();
            let mut text = String::new();
            for (n, (path, url, commit)) in modules.iter().enumerate() {
                text += &format!("[submodule \"m{n}\"]\n\tpath = {path}\n\turl = {url}\n");
                git(
                    &dir,
                    &[
                        "update-index",
                        "--add",
                        "--cacheinfo",
                        &format!("160000,{commit},{path}"),
                    ],
                );
            }
            if !text.is_empty() {
                fs::write(dir.join(".gitmodules"), text).unwrap();
                git(&dir, &["add", ".gitmodules"]);
            }
            git(&dir, &["add", "file"]);
            git(&dir, &["commit", "-q", "-m", "x"]);
            let commit = git(&dir, &["rev-parse", "HEAD"]);
            self.at.insert(address.to_owned(), dir);
            commit
        }

        fn checkout(&self, address: &str) -> PathBuf {
            let ws = self.root.path().join("ws");
            git(
                self.root.path(),
                &["clone", "-q", self.at[address].to_str().unwrap(), "ws"],
            );
            ws
        }

        fn place(&self, ws: &Path, address: &str) -> Result<()> {
            let deadline = Instant::now() + Duration::from_secs(60);
            place(ws, address, &Arc::default(), deadline, &|found, _| {
                let from = self.at.get(&found.module.remote).ok_or_else(|| {
                    Error::Preparation(format!("nothing at {}", found.module.remote))
                })?;
                let from = from.to_str().unwrap();
                let source = pinned(from, &found.module.commit)?;
                let left = deadline.saturating_duration_since(Instant::now());
                sentinel_git::checkout_at(&found.dir, &source, None, sentinel_git::SHALLOW, left)
                    .map(|_| ())
                    .map_err(map)
            })
        }
    }

    const APP: &str = "https://git.example/team/app.git";

    #[test]
    fn submodules_and_theirs_are_at_the_commit_their_parent_names() {
        let mut world = World::new();
        let leaf = world.repo("https://git.example/team/leaf.git", &[]);
        let lib = world.repo(
            "https://git.example/team/lib.git",
            &[("deep/leaf", "../leaf.git", &leaf)],
        );
        // The branch moves on; the commit the parent names does not.
        let dir = world.at["https://git.example/team/lib.git"].clone();
        fs::write(dir.join("file"), "later").unwrap();
        git(&dir, &["commit", "-qam", "later"]);
        world.repo(
            APP,
            &[
                ("libs/lib", "../lib.git", &lib),
                ("other", "https://git.example/team/leaf.git", &leaf),
            ],
        );
        let ws = world.checkout(APP);
        world.place(&ws, APP).unwrap();
        for (path, commit) in [
            ("libs/lib", &lib),
            ("libs/lib/deep/leaf", &leaf),
            ("other", &leaf),
        ] {
            assert_eq!(
                &git(&ws.join(path), &["rev-parse", "HEAD"]),
                commit,
                "{path}"
            );
            assert!(ws.join(path).join("file").is_file(), "{path}");
        }
        assert_eq!(git(&ws, &["status", "--porcelain"]), "");
    }

    #[test]
    fn what_has_no_end_or_no_place_is_refused() {
        let mut world = World::new();
        let mut inner = world.repo("https://git.example/n/0", &[]);
        for n in 1..=MAX_LEVELS + 1 {
            let of = format!("https://git.example/n/{}", n - 1);
            inner = world.repo(
                &format!("https://git.example/n/{n}"),
                &[("in", &of, &inner)],
            );
        }
        let outermost = format!("https://git.example/n/{}", MAX_LEVELS + 1);
        let ws = world.checkout(&outermost);
        let error = world.place(&ws, &outermost).unwrap_err().to_string();
        assert!(error.contains("nested"), "{error}");

        let mut world = World::new();
        let lib = world.repo("https://git.example/team/lib.git", &[]);
        let many: Vec<String> = (0..=MAX_SUBMODULES).map(|n| format!("m/{n}")).collect();
        let many: Vec<_> = many
            .iter()
            .map(|path| (path.as_str(), "../lib.git", lib.as_str()))
            .collect();
        world.repo(APP, &many);
        let ws = world.checkout(APP);
        let error = world.place(&ws, APP).unwrap_err().to_string();
        assert!(error.contains("more than"), "{error}");

        let mut world = World::new();
        let lib = world.repo("https://git.example/team/lib.git", &[]);
        world.repo(APP, &[("lib", "../lib.git", &lib)]);
        let ws = world.checkout(APP);
        let outside = world.root.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::remove_dir(ws.join("lib")).unwrap();
        std::os::unix::fs::symlink(&outside, ws.join("lib")).unwrap();
        assert!(world.place(&ws, APP).is_err());
        assert!(outside.read_dir().unwrap().next().is_none());
    }

    #[test]
    fn a_submodule_that_cannot_be_fetched_fails_the_checkout_and_is_named() {
        let mut world = World::new();
        let gone = "0123456789abcdef0123456789abcdef01234567";
        world.repo(APP, &[("libs/gone", "../gone.git", gone)]);
        let ws = world.checkout(APP);
        let error = world.place(&ws, APP).unwrap_err().to_string();
        assert!(error.contains("libs/gone"), "{error}");
    }
}
