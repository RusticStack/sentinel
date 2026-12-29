#![cfg(unix)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use sentinel_git::{Asked, Cause, Error, head, ls_remote, ls_remote_ref};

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
    _dir: tempfile::TempDir,
    path: PathBuf,
    work: tempfile::TempDir,
    main: String,
    tag_object: String,
    tag_commit: String,
}

fn repository() -> Repo {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("origin");
    fs::create_dir(&path).unwrap();
    git(&path, &["init", "-q", "--initial-branch=main"]);
    fs::write(path.join("file"), "one").unwrap();
    git(&path, &["add", "."]);
    git(&path, &["commit", "-qm", "one"]);
    let main = git(&path, &["rev-parse", "HEAD"]);
    git(&path, &["tag", "-a", "v1", "-m", "release one"]);
    git(&path, &["tag", "light"]);
    let tag_object = git(&path, &["rev-parse", "refs/tags/v1"]);
    let tag_commit = git(&path, &["rev-parse", "refs/tags/v1^{commit}"]);
    Repo {
        work: tempfile::tempdir().unwrap(),
        _dir: dir,
        path,
        main,
        tag_object,
        tag_commit,
    }
}

#[test]
fn heads_and_tags_are_advertised_with_annotated_peels() {
    let repo = repository();
    let remote = repo.path.to_str().unwrap();
    let tips = ls_remote(repo.work.path(), remote, None, 64, Duration::from_secs(30)).unwrap();
    let by_name = |name: &str| tips.iter().find(|t| t.name == name);
    assert_eq!(by_name("refs/heads/main").unwrap().oid, repo.main);
    let v1 = by_name("refs/tags/v1").unwrap();
    assert_eq!(v1.oid, repo.tag_object);
    assert_eq!(v1.peeled.as_deref(), Some(repo.tag_commit.as_str()));
    assert_eq!(by_name("refs/tags/light").unwrap().peeled, None);
    assert!(tips.iter().all(|t| t.name != "HEAD"));
}

#[test]
fn advertisement_budgets_and_failures_are_explicit() {
    let repo = repository();
    let remote = repo.path.to_str().unwrap();
    assert!(matches!(
        ls_remote(repo.work.path(), remote, None, 1, Duration::from_secs(30)),
        Err(Error::TooLarge("git ls-remote"))
    ));
    assert!(matches!(
        ls_remote(
            repo.work.path(),
            repo.work.path().to_str().unwrap(),
            None,
            64,
            Duration::from_secs(30)
        ),
        Err(Error::Remote { .. })
    ));
    // Nothing listens there: worth asking again, unlike everything a remote answers.
    let unreachable = ls_remote(
        repo.work.path(),
        "https://127.0.0.1:1/x.git",
        None,
        64,
        Duration::from_secs(30),
    );
    assert!(
        matches!(
            unreachable,
            Err(Error::Remote {
                cause: Cause::Network,
                ..
            })
        ),
        "{unreachable:?}"
    );
    assert!(matches!(
        ls_remote(
            repo.work.path(),
            "--upload-pack=x",
            None,
            64,
            Duration::from_secs(1)
        ),
        Err(Error::Preparation(_))
    ));
    let started = std::time::Instant::now();
    let _ = ls_remote(
        repo.work.path(),
        "https://192.0.2.1:1/x.git",
        None,
        64,
        Duration::from_millis(500),
    );
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn one_ref_is_answered_exactly_and_an_annotated_tag_with_its_commit() {
    let repo = repository();
    let remote = repo.path.to_str().unwrap();
    // Git matches a name against the tail of a ref, so this branch answers to the tag's name too.
    git(
        &repo.path,
        &["update-ref", "refs/heads/refs/tags/v1", &repo.main],
    );
    let ask = |name: &str| {
        ls_remote_ref(
            repo.work.path(),
            remote,
            None,
            name,
            Duration::from_secs(30),
        )
        .unwrap()
        .tip
    };
    let v1 = ask("refs/tags/v1").unwrap();
    assert_eq!(v1.name, "refs/tags/v1");
    assert_eq!(v1.oid, repo.tag_object);
    assert_eq!(v1.peeled.as_deref(), Some(repo.tag_commit.as_str()));
    let light = ask("refs/tags/light").unwrap();
    assert_eq!((light.oid, light.peeled), (repo.main.clone(), None));
    assert_eq!(ask("refs/heads/main").unwrap().oid, repo.main);
    assert_eq!(ask("refs/tags/absent"), None);
}

#[test]
fn the_default_branch_comes_with_a_ref_or_alone_and_follows_head() {
    let repo = repository();
    let remote = repo.path.to_str().unwrap();
    let budget = Duration::from_secs(30);
    let ask = |name| ls_remote_ref(repo.work.path(), remote, None, name, budget).unwrap();
    let alone = || head(repo.work.path(), remote, None, budget).unwrap();
    let is = |name: Option<&str>| {
        assert_eq!(ask("refs/tags/v1").default.as_deref(), name);
        assert_eq!(alone().as_deref(), name);
    };
    is(Some("main"));
    // Neither answers to HEAD's name, though Git lists both beside it, and says that the second is a symbolic ref.
    git(&repo.path, &["update-ref", "refs/heads/HEAD", &repo.main]);
    git(
        &repo.path,
        &["symbolic-ref", "refs/remotes/x/HEAD", "refs/heads/HEAD"],
    );
    is(Some("main"));
    git(&repo.path, &["branch", "a/trunk"]);
    git(&repo.path, &["symbolic-ref", "HEAD", "refs/heads/a/trunk"]);
    is(Some("a/trunk"));
    assert_eq!(
        ask("refs/heads/absent"),
        Asked {
            tip: None,
            default: Some("a/trunk".into())
        }
    );
    git(&repo.path, &["checkout", "-q", "--detach"]);
    is(None);
    git(&repo.path, &["symbolic-ref", "HEAD", "refs/heads/unborn"]);
    is(None);
}
