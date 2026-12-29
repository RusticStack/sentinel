#![cfg(target_os = "linux")]

use std::{
    assert_matches, fs,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use sentinel_git::{Error, changed_files, file_at};

const BUDGET: Duration = Duration::from_secs(30);

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

struct Repo {
    dir: tempfile::TempDir,
    path: PathBuf,
}

impl Repo {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("origin");
        fs::create_dir(&path).unwrap();
        git(&path, &["init", "-q", "--initial-branch=main"]);
        git(&path, &["config", "uploadpack.allowFilter", "true"]);
        git(&path, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
        Self { dir, path }
    }

    fn commit(&self, files: &[(&str, &str)]) -> String {
        for (name, text) in files {
            let file = self.path.join(name);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, text).unwrap();
        }
        git(&self.path, &["add", "-A"]);
        git(&self.path, &["commit", "-qm", "change"]);
        git(&self.path, &["rev-parse", "HEAD"])
    }

    /// Reads `commit` as the resolver does before it asks what changed.
    fn changed(&self, base: Option<&str>, commit: &str, max: usize) -> Result<Vec<String>, Error> {
        let work = tempfile::tempdir_in(self.dir.path()).unwrap();
        let remote = self.path.to_str().unwrap();
        file_at(
            work.path(),
            remote,
            None,
            commit,
            None,
            "ci.yml",
            4096,
            BUDGET,
        )
        .unwrap();
        let mut files = changed_files(work.path(), remote, None, base, commit, max, BUDGET)?;
        files.sort();
        Ok(files)
    }
}

#[test]
fn every_changed_name_is_listed_and_a_moved_file_has_two() {
    let repo = Repo::new();
    let base = repo.commit(&[
        ("ci.yml", "x"),
        ("src/a.rs", "a long enough file to be recognized\n"),
        ("gone.txt", "gone"),
    ]);
    fs::remove_file(repo.path.join("gone.txt")).unwrap();
    git(&repo.path, &["mv", "src/a.rs", "src/b.rs"]);
    let middle = repo.commit(&[("docs/ü \"x\".md", "new")]);
    let tip = repo.commit(&[("README", "new")]);
    assert_eq!(
        repo.changed(Some(&base), &tip, 10).unwrap(),
        [
            "README",
            "docs/ü \"x\".md",
            "gone.txt",
            "src/a.rs",
            "src/b.rs"
        ]
    );
    assert_eq!(repo.changed(Some(&middle), &tip, 10).unwrap(), ["README"]);
    assert_eq!(repo.changed(Some(&tip), &tip, 10).unwrap(), [""; 0]);
}

#[test]
fn a_merge_is_compared_with_the_branch_it_goes_into() {
    let repo = Repo::new();
    repo.commit(&[("ci.yml", "x")]);
    git(&repo.path, &["checkout", "-qb", "feature"]);
    repo.commit(&[("feature.txt", "x")]);
    git(&repo.path, &["checkout", "-q", "main"]);
    repo.commit(&[("main.txt", "x")]);
    git(
        &repo.path,
        &["merge", "-q", "--no-ff", "-m", "merge", "feature"],
    );
    let merge = git(&repo.path, &["rev-parse", "HEAD"]);
    assert_eq!(repo.changed(None, &merge, 10).unwrap(), ["feature.txt"]);
}

#[test]
fn what_cannot_be_known_is_an_error_and_never_an_empty_list() {
    let repo = Repo::new();
    let base = repo.commit(&[("ci.yml", "x")]);
    let tip = repo.commit(&[("a", "x"), ("b", "x"), ("c", "x")]);
    assert_eq!(repo.changed(Some(&base), &tip, 3).unwrap().len(), 3);
    assert_matches!(repo.changed(Some(&base), &tip, 2), Err(Error::TooLarge(_)));
    assert!(repo.changed(Some(&"a".repeat(40)), &tip, 10).is_err());
    assert!(repo.changed(Some(&"0".repeat(40)), &tip, 10).is_err());
    assert!(repo.changed(Some("main"), &tip, 10).is_err());
    assert!(
        repo.changed(None, &base, 10).is_err(),
        "a first commit has no parent"
    );
}
